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
#include "http.h"
#include "logger.h"
#include "session.h"
#include "utils.h"
#include "xor.h"

/** HTTP listener thread argument. */
typedef struct http_listen_arg_s {
    server_ctx_s *ctx; /**< server context */
    int port;          /**< listen port */
    bool is_operator;  /**< true for the operator channel */
} http_listen_arg_s;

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

/* Decrypt the request body and NUL-terminate it in place. */
static void http_body_decrypt(server_ctx_s *ctx, http_request_s *req) {
    if (ctx->traffic_key_len > 0U && req->body_len > 0U) {
        (void)xor_transform((const uint8_t *)req->body, (uint8_t *)req->body,
                            req->body_len, ctx->traffic_key, ctx->traffic_key_len);
    }
    req->body[req->body_len] = '\0';
}

/* Split an agent body "agent-id output" into its two parts. */
static void agent_parse_body(const char *body, char *agent_id, size_t agent_id_cap,
                             const char **output) {
    const char *space = strchr(body, ' ');
    if (space == NULL) {
        (void)snprintf(agent_id, agent_id_cap, "%s", body);
        *output = "";
        return;
    }

    const size_t id_len = (size_t)(space - body);
    if (id_len >= agent_id_cap) {
        agent_id[0] = '\0';
        *output = "";
        return;
    }
    memcpy(agent_id, body, id_len);
    agent_id[id_len] = '\0';
    *output = space + 1;
}

/* Dispatch one agent HTTP request (beacon/result). */
static void agent_dispatch(server_ctx_s *ctx, const http_request_s *req,
                           char *resp, size_t resp_cap, size_t *resp_len) {
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/beacon") == 0) {
        (void)handle_beacon(ctx, req->body, resp, resp_cap, resp_len);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/result") == 0) {
        char agent_id[AGENT_ID_MAX] = {0};
        const char *output = "";
        agent_parse_body(req->body, agent_id, sizeof(agent_id), &output);
        (void)handle_result(ctx, agent_id, output, resp, resp_cap, resp_len);
        return;
    }

    (void)snprintf(resp, resp_cap, "%s", "UNKNOWN");
    *resp_len = strlen(resp);
}

/* Handle one HTTP request/response exchange (both channels). */
static void handle_http(server_ctx_s *ctx, int client_sock, bool is_operator) {
    char raw[HTTP_MSG_MAX] = {0};
    const ssize_t n = http_read_message(client_sock, raw, sizeof(raw));
    if (n <= 0) {
        return;
    }

    http_request_s req;
    if (!http_parse_request(raw, &req)) {
        return;
    }
    http_body_decrypt(ctx, &req);

    char resp[HTTP_BODY_MAX] = {0};
    size_t resp_len = 0U;
    if (is_operator) {
        controller_dispatch(ctx, &req, resp, sizeof(resp), &resp_len);
    } else {
        agent_dispatch(ctx, &req, resp, sizeof(resp), &resp_len);
    }

    if (ctx->traffic_key_len > 0U && resp_len > 0U) {
        (void)xor_transform((const uint8_t *)resp, (uint8_t *)resp, resp_len,
                            ctx->traffic_key, ctx->traffic_key_len);
    }

    char out[HTTP_MSG_MAX] = {0};
    const size_t out_len = http_format_response(out, sizeof(out), resp, resp_len);
    (void)send_all(client_sock, out, out_len);
}

static void *listen_http(void *arg) {
    http_listen_arg_s *a = (http_listen_arg_s *)arg;
    server_ctx_s *ctx = a->ctx;
    const int port = a->port;
    const bool is_operator = a->is_operator;

    const int srv = listen_open(port);
    if (srv < 0) {
        log_error("listen_http: socket/bind/listen failed");
        return NULL;
    }

    char msg[64] = {0};
    (void)snprintf(msg, sizeof(msg), "HTTP %s listener on %d",
                   is_operator ? "operator" : "agent", port);
    log_info(msg);

    while (1) {
        const int client = accept(srv, NULL, NULL);
        if (client < 0) {
            continue;
        }
        handle_http(ctx, client, is_operator);
        close(client);
    }
}

int server_request_agent_reconnect_all(server_ctx_s *ctx) {
    if (ctx == NULL) {
        return 0;
    }

    int count = 0;
    pthread_mutex_lock(&ctx->agents_mutex);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        agent_slot_s *slot = &ctx->agents[i];
        if (!slot->is_connected) {
            continue;
        }
        slot->wants_reconnect = 1;
        count++;
    }
    pthread_mutex_unlock(&ctx->agents_mutex);
    return count;
}

int server_run(server_ctx_s *ctx) {
    if (ctx == NULL) {
        return -1;
    }

    http_listen_arg_s agents_arg = {ctx, PORT_AGENTS, false};
    http_listen_arg_s operators_arg = {ctx, PORT_CONTROLER, true};
    pthread_t t_agents;
    pthread_t t_operators;

    if (pthread_create(&t_agents, NULL, listen_http, &agents_arg) != 0) {
        return -1;
    }
    if (pthread_create(&t_operators, NULL, listen_http, &operators_arg) != 0) {
        return -1;
    }

    (void)pthread_join(t_agents, NULL);
    (void)pthread_join(t_operators, NULL);
    return 0;
}
