#include "controller.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "logger.h"
#include "server.h"
#include "utils.h"
#include "xor.h"

static int controller_listen_open(int port) {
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

static void controller_send_list(server_ctx_s *ctx, int ctrl_sock) {
    char list[LIST_MAX] = {0};
    size_t used = 0U;

    pthread_mutex_lock(&ctx->agents_mutex);
    const time_t now = time(NULL);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        agent_slot_s *slot = &ctx->agents[i];
        /* A half-open socket (agent process killed, no FIN) never returns from
         * recv; drop agents that stopped beaconing. */
        if (slot->is_connected && slot->last_beacon != 0 &&
            now - slot->last_beacon > AGENT_STALE_TIMEOUT) {
            slot->is_connected = false;
            slot->socket_fd = -1;
        }
    }
    for (int i = 0; i < MAX_CLIENTS; i++) {
        const agent_slot_s *slot = &ctx->agents[i];
        if (!slot->is_connected || slot->agent_id[0] == '\0' || used + 1U >= sizeof(list)) {
            continue;
        }
        const int written = snprintf(list + used, sizeof(list) - used, "%s\n", slot->agent_id);
        if (written > 0 && (size_t)written < sizeof(list) - used) {
            used += (size_t)written;
        }
    }
    pthread_mutex_unlock(&ctx->agents_mutex);

    (void)send_wire(ctrl_sock, list, used, ctx);
}

static void controller_send_result(server_ctx_s *ctx, int ctrl_sock, const char *agent_id) {
    pthread_mutex_lock(&ctx->agents_mutex);
    const int idx = agent_find(ctx, agent_id);
    if (idx < 0 || !ctx->agents[idx].has_result) {
        pthread_mutex_unlock(&ctx->agents_mutex);
        (void)send_wire(ctrl_sock, "NONE", 4U, ctx);
        return;
    }

    agent_slot_s *slot = &ctx->agents[idx];
    (void)send_wire(ctrl_sock, slot->result, strlen(slot->result), ctx);
    memset(slot->result, 0, sizeof(slot->result));
    slot->has_result = 0;
    pthread_mutex_unlock(&ctx->agents_mutex);
}

void handle_task_injection(server_ctx_s *ctx, int ctrl_sock, const char *buf) {
    if (ctx == NULL || buf == NULL) {
        (void)send_wire(ctrl_sock, "ERROR", 5U, ctx);
        return;
    }

    char agent_id[AGENT_ID_MAX] = {0};
    if (sscanf(buf, "TASK %63s", agent_id) < 1) {
        (void)send_wire(ctrl_sock, "ERROR", 5U, ctx);
        return;
    }

    const char *cmd = buf + strlen("TASK ") + strlen(agent_id) + 1U;

    pthread_mutex_lock(&ctx->agents_mutex);
    const int idx = agent_find(ctx, agent_id);
    if (idx < 0 || !ctx->agents[idx].is_connected) {
        pthread_mutex_unlock(&ctx->agents_mutex);
        (void)send_wire(ctrl_sock, "UNKNOWN", 7U, ctx);
        return;
    }

    const int written = snprintf(ctx->agents[idx].task, sizeof(ctx->agents[idx].task), "%s", cmd);
    if (written < 0 || (size_t)written >= sizeof(ctx->agents[idx].task)) {
        pthread_mutex_unlock(&ctx->agents_mutex);
        (void)send_wire(ctrl_sock, "ERROR", 5U, ctx);
        return;
    }

    ctx->agents[idx].has_task = 1;
    pthread_mutex_unlock(&ctx->agents_mutex);
    (void)send_wire(ctrl_sock, "OK", 2U, ctx);
}

static void controller_dispatch(server_ctx_s *ctx, int ctrl_sock, const char *buf, ssize_t n) {
    if (strncmp(buf, "TASK ", 5U) == 0) {
        handle_task_injection(ctx, ctrl_sock, buf);
    } else if (strncmp(buf, "RECONNECT_ALL", 13U) == 0) {
        (void)send_wire(ctrl_sock, "OK", 2U, ctx);
        (void)server_request_agent_reconnect_all(ctx);
    } else if (strncmp(buf, "LIST", 4U) == 0) {
        controller_send_list(ctx, ctrl_sock);
    } else if (strncmp(buf, "RESULT ", 7U) == 0) {
        char agent_id[AGENT_ID_MAX] = {0};
        if (sscanf(buf, "RESULT %63s", agent_id) == 1) {
            controller_send_result(ctx, ctrl_sock, agent_id);
        } else {
            (void)send_wire(ctrl_sock, "NONE", 4U, ctx);
        }
    } else {
        (void)n;
        (void)send_wire(ctrl_sock, "UNKNOWN", 7U, ctx);
    }
}

void *listen_controler(void *arg) {
    server_listen_arg_s *listen_arg = (server_listen_arg_s *)arg;
    server_ctx_s *ctx = listen_arg->ctx;
    const int srv = controller_listen_open(PORT_CONTROLER);
    if (srv < 0) {
        log_error("listen_controler: socket/bind/listen failed");
        return NULL;
    }
    log_info("operators listener on 5555");

    while (1) {
        const int ctrl_sock = accept(srv, NULL, NULL);
        if (ctrl_sock < 0) {
            continue;
        }

        const struct timeval timeout = {RECV_TIMEOUT_SEC, 0};
        (void)setsockopt(ctrl_sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

        char buf[RECV_MAX] = {0};
        const ssize_t n = recv(ctrl_sock, buf, sizeof(buf) - 1U, 0);
        if (n > 0) {
            if (ctx->traffic_key_len > 0U) {
                (void)xor_transform((const uint8_t *)buf, (uint8_t *)buf,
                                    (size_t)n, ctx->traffic_key, ctx->traffic_key_len);
            }
            buf[n] = '\0';
            controller_dispatch(ctx, ctrl_sock, buf, n);
        }

        close(ctrl_sock);
    }

    close(srv);
    return NULL;
}
