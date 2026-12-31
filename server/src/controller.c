#include "controller.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include "logger.h"
#include "server.h"
#include "utils.h"

/* Build the connected-agent list into resp. */
static void controller_build_list(server_ctx_s *ctx, char *resp, size_t resp_cap,
                                  size_t *resp_len) {
    size_t used = 0U;

    pthread_mutex_lock(&ctx->agents_mutex);
    const time_t now = time(NULL);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        agent_slot_s *slot = &ctx->agents[i];
        /* Drop agents that stopped beaconing (half-open equivalent). */
        if (slot->is_connected && slot->last_beacon != 0 &&
            now - slot->last_beacon > AGENT_STALE_TIMEOUT) {
            slot->is_connected = false;
        }
    }
    for (int i = 0; i < MAX_CLIENTS; i++) {
        const agent_slot_s *slot = &ctx->agents[i];
        if (!slot->is_connected || slot->agent_id[0] == '\0' ||
            used + 1U >= resp_cap) {
            continue;
        }
        const int written =
            snprintf(resp + used, resp_cap - used, "%s\n", slot->agent_id);
        if (written > 0 && (size_t)written < resp_cap - used) {
            used += (size_t)written;
        }
    }
    pthread_mutex_unlock(&ctx->agents_mutex);

    *resp_len = used;
}

/* Return the stored result (or NONE) for one agent. */
static void controller_build_result(server_ctx_s *ctx, const char *agent_id,
                                    char *resp, size_t resp_cap, size_t *resp_len) {
    pthread_mutex_lock(&ctx->agents_mutex);
    const int idx = agent_find(ctx, agent_id);
    if (idx < 0 || ctx->agents[idx].result_count == 0) {
        pthread_mutex_unlock(&ctx->agents_mutex);
        (void)snprintf(resp, resp_cap, "%s", "NONE");
        *resp_len = strlen(resp);
        return;
    }

    agent_slot_s *slot = &ctx->agents[idx];
    (void)snprintf(resp, resp_cap, "%s", slot->results[slot->result_head]);
    slot->result_head = (slot->result_head + 1) % RESULT_QUEUE_MAX;
    slot->result_count--;
    *resp_len = strlen(resp);
    pthread_mutex_unlock(&ctx->agents_mutex);
}

/* Inject a task from the operator body "agent-id cmd". */
static void controller_handle_task(server_ctx_s *ctx, const char *body,
                                   char *resp, size_t resp_cap, size_t *resp_len) {
    char agent_id[AGENT_ID_MAX] = {0};
    if (sscanf(body, "%63s", agent_id) < 1) {
        (void)snprintf(resp, resp_cap, "%s", "ERROR");
        *resp_len = strlen(resp);
        return;
    }

    const size_t id_len = strlen(agent_id);
    const char *cmd = body + id_len;
    while (*cmd == ' ') {
        cmd++;
    }

    pthread_mutex_lock(&ctx->agents_mutex);
    const int idx = agent_find(ctx, agent_id);
    if (idx < 0 || !ctx->agents[idx].is_connected) {
        pthread_mutex_unlock(&ctx->agents_mutex);
        (void)snprintf(resp, resp_cap, "%s", "UNKNOWN");
        *resp_len = strlen(resp);
        return;
    }

    const int written =
        snprintf(ctx->agents[idx].task, sizeof(ctx->agents[idx].task), "%s", cmd);
    if (written < 0 || (size_t)written >= sizeof(ctx->agents[idx].task)) {
        pthread_mutex_unlock(&ctx->agents_mutex);
        (void)snprintf(resp, resp_cap, "%s", "ERROR");
        *resp_len = strlen(resp);
        return;
    }

    ctx->agents[idx].has_task = 1;
    pthread_mutex_unlock(&ctx->agents_mutex);
    (void)snprintf(resp, resp_cap, "%s", "OK");
    *resp_len = strlen(resp);
}

void controller_dispatch(server_ctx_s *ctx, const http_request_s *req,
                         char *resp, size_t resp_cap, size_t *resp_len) {
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/list") == 0) {
        controller_build_list(ctx, resp, resp_cap, resp_len);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/task") == 0) {
        controller_handle_task(ctx, req->body, resp, resp_cap, resp_len);
        return;
    }
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/result") == 0) {
        char agent_id[AGENT_ID_MAX] = {0};
        const char *eq = strchr(req->query, '=');
        if (eq != NULL) {
            (void)snprintf(agent_id, sizeof(agent_id), "%s", eq + 1);
        }
        controller_build_result(ctx, agent_id, resp, resp_cap, resp_len);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/reconnect") == 0) {
        (void)server_request_agent_reconnect_all(ctx);
        (void)snprintf(resp, resp_cap, "%s", "OK");
        *resp_len = strlen(resp);
        return;
    }

    (void)snprintf(resp, resp_cap, "%s", "UNKNOWN");
    *resp_len = strlen(resp);
}
