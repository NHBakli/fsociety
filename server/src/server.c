#include "server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "controller.h"
#include "logger.h"
#include "session.h"
#include "utils.h"
#include "xor.h"

/** Per-agent connection thread argument. */
typedef struct agent_conn_arg_s {
    server_ctx_s *ctx; /**< server context */
    int client_sock;   /**< accepted agent socket */
} agent_conn_arg_s;

/* Load the shared traffic XOR key from the environment; empty disables
 * encryption so an unconfigured server stays compatible with plaintext. */
static void server_load_traffic_key(server_ctx_s *ctx) {
    const char *key = getenv("FS_TRAFFIC_KEY");
    if (key == NULL || key[0] == '\0') {
        ctx->traffic_key_len = 0U;
        return;
    }

    const size_t len = strlen(key);
    const size_t copy = len > FS_TRAFFIC_KEY_MAX ? FS_TRAFFIC_KEY_MAX : len;
    memcpy(ctx->traffic_key, key, copy);
    ctx->traffic_key_len = copy;
}

server_ctx_s *server_ctx_create(void) {
    server_ctx_s *ctx = (server_ctx_s *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        return NULL;
    }

    for (int i = 0; i < MAX_CLIENTS; i++) {
        ctx->agents[i].socket_fd = -1;
        ctx->agents[i].is_connected = false;
    }

    if (pthread_mutex_init(&ctx->agents_mutex, NULL) != 0) {
        free(ctx);
        return NULL;
    }

    server_load_traffic_key(ctx);
    return ctx;
}

void server_ctx_destroy(server_ctx_s *ctx) {
    if (ctx == NULL) {
        return;
    }

    (void)pthread_mutex_destroy(&ctx->agents_mutex);
    memset(ctx, 0, sizeof(*ctx));
    free(ctx);
}

static int listen_open(int port) {
    const int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        return -1;
    }

    int opt = 1;
    (void)setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((in_port_t)port);

    if (bind(srv, (const struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(srv, SOMAXCONN) != 0) {
        close(srv);
        return -1;
    }

    const struct timeval timeout = {RECV_TIMEOUT_SEC, 0};
    (void)setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    return srv;
}

static void *handle_agent_connection(void *arg) {
    agent_conn_arg_s *conn = (agent_conn_arg_s *)arg;
    server_ctx_s *ctx = conn->ctx;
    const int client_sock = conn->client_sock;
    char current_agent_id[AGENT_ID_MAX] = {0};
    char recv_buf[RECV_MAX] = {0};

    free(conn);
    conn = NULL;

    const struct timeval timeout = {RECV_TIMEOUT_SEC, 0};
    (void)setsockopt(client_sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    while (1) {
        memset(recv_buf, 0, sizeof(recv_buf));
        const ssize_t n = recv(client_sock, recv_buf, sizeof(recv_buf) - 1U, 0);
        if (n == 0) {
            break;
        }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            break;
        }
        if (ctx->traffic_key_len > 0U) {
            (void)xor_transform((const uint8_t *)recv_buf, (uint8_t *)recv_buf,
                                (size_t)n, ctx->traffic_key, ctx->traffic_key_len);
        }
        recv_buf[n] = '\0';

        char type[16] = {0};
        char agent_id[AGENT_ID_MAX] = {0};
        if (sscanf(recv_buf, "%15s %63s", type, agent_id) < 2) {
            continue;
        }

        if (strcmp(type, "BEACON") == 0) {
            if (current_agent_id[0] == '\0') {
                char msg[AGENT_ID_MAX + 32] = {0};
                (void)snprintf(msg, sizeof(msg), "agent connected: %s", agent_id);
                log_info(msg);
            }
            const int written =
                snprintf(current_agent_id, sizeof(current_agent_id), "%s", agent_id);
            if (written < 0 ||
                (size_t)written >= sizeof(current_agent_id)) {
                continue;
            }
            (void)handle_beacon(ctx, client_sock, agent_id);
        } else if (strcmp(type, "RESULT") == 0) {
            const size_t prefix_len = strlen("RESULT ") + strlen(agent_id) + 1U;
            const size_t received_len = (size_t)n;
            const char *res_start = recv_buf + received_len;
            if (prefix_len <= received_len) {
                res_start = recv_buf + prefix_len;
            }
            (void)handle_result(ctx, client_sock, agent_id, res_start);
        }
    }

    if (current_agent_id[0] != '\0') {
        char msg[AGENT_ID_MAX + 32] = {0};
        (void)snprintf(msg, sizeof(msg), "agent disconnected: %s", current_agent_id);
        log_info(msg);

        pthread_mutex_lock(&ctx->agents_mutex);
        agent_disconnect(ctx, current_agent_id);
        pthread_mutex_unlock(&ctx->agents_mutex);
    }

    close(client_sock);
    return NULL;
}

static void *listen_agents(void *arg) {
    server_listen_arg_s *listen_arg = (server_listen_arg_s *)arg;
    server_ctx_s *ctx = listen_arg->ctx;
    const int srv = listen_open(PORT_AGENTS);
    if (srv < 0) {
        log_error("listen_agents: socket/bind/listen failed");
        return NULL;
    }
    log_info("agents listener on 4444");

    while (1) {
        const int client = accept(srv, NULL, NULL);
        if (client < 0) {
            continue;
        }

        agent_conn_arg_s *conn = (agent_conn_arg_s *)calloc(1U, sizeof(*conn));
        if (conn == NULL) {
            close(client);
            continue;
        }

        conn->ctx = ctx;
        conn->client_sock = client;

        pthread_t tid;
        if (pthread_create(&tid, NULL, handle_agent_connection, conn) != 0) {
            close(client);
            free(conn);
            continue;
        }
        (void)pthread_detach(tid);
    }

    close(srv);
    return NULL;
}

int server_request_agent_reconnect_all(server_ctx_s *ctx) {
    if (ctx == NULL) {
        return 0;
    }

    int count = 0;
    pthread_mutex_lock(&ctx->agents_mutex);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        agent_slot_s *slot = &ctx->agents[i];
        if (!slot->is_connected || slot->socket_fd < 0) {
            continue;
        }
        if (send_all(slot->socket_fd, SERVER_RECONNECT, strlen(SERVER_RECONNECT))) {
            count++;
        }
    }
    pthread_mutex_unlock(&ctx->agents_mutex);
    return count;
}

int server_run(server_ctx_s *ctx) {
    if (ctx == NULL) {
        return -1;
    }

    server_listen_arg_s agents_arg = {ctx};
    server_listen_arg_s ctrl_arg = {ctx};
    pthread_t t_agents;
    pthread_t t_ctrl;

    if (pthread_create(&t_agents, NULL, listen_agents, &agents_arg) != 0) {
        return -1;
    }
    if (pthread_create(&t_ctrl, NULL, listen_controler, &ctrl_arg) != 0) {
        return -1;
    }

    (void)pthread_join(t_agents, NULL);
    (void)pthread_join(t_ctrl, NULL);
    return 0;
}
