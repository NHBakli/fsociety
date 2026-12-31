#include "session.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include "utils.h"

int handle_beacon(server_ctx_s *ctx, const char *agent_id,
                  char *resp, size_t resp_cap, size_t *resp_len) {
    if (ctx == NULL || agent_id == NULL || agent_id[0] == '\0' ||
        resp == NULL || resp_len == NULL) {
        return -1;
    }

    pthread_mutex_lock(&ctx->agents_mutex);
    const int idx = agent_register(ctx, agent_id);
    if (idx < 0) {
        pthread_mutex_unlock(&ctx->agents_mutex);
        (void)snprintf(resp, resp_cap, "%s", "NONE");
        *resp_len = strlen(resp);
        return -1;
    }

    agent_slot_s *slot = &ctx->agents[idx];
    if (slot->wants_reconnect) {
        slot->wants_reconnect = 0;
        (void)snprintf(resp, resp_cap, "%s", SERVER_RECONNECT);
    } else if (slot->has_task) {
        (void)snprintf(resp, resp_cap, "%s", slot->task);
        memset(slot->task, 0, sizeof(slot->task));
        slot->has_task = 0;
    } else {
        (void)snprintf(resp, resp_cap, "%s", "NONE");
    }
    *resp_len = strlen(resp);
    pthread_mutex_unlock(&ctx->agents_mutex);
    return 0;
}

int handle_result(server_ctx_s *ctx, const char *agent_id, const char *result,
                  char *resp, size_t resp_cap, size_t *resp_len) {
    if (ctx == NULL || agent_id == NULL || result == NULL ||
        resp == NULL || resp_len == NULL) {
        return -1;
    }

    pthread_mutex_lock(&ctx->agents_mutex);
    const int idx = agent_find(ctx, agent_id);
    if (idx < 0) {
        pthread_mutex_unlock(&ctx->agents_mutex);
        (void)snprintf(resp, resp_cap, "%s", "UNKNOWN");
        *resp_len = strlen(resp);
        return -1;
    }

    agent_slot_s *slot = &ctx->agents[idx];
    if (slot->result_count < RESULT_QUEUE_MAX) {
        const int write = (slot->result_head + slot->result_count) % RESULT_QUEUE_MAX;
        (void)snprintf(slot->results[write], RESULT_MAX, "%s", result);
        slot->result_count++;
    } else {
        /* Queue full: drop the oldest result so the most recent one survives. */
        (void)snprintf(slot->results[slot->result_head], RESULT_MAX, "%s", result);
        slot->result_head = (slot->result_head + 1) % RESULT_QUEUE_MAX;
    }
    (void)snprintf(resp, resp_cap, "%s", "OK");
    *resp_len = strlen(resp);
    pthread_mutex_unlock(&ctx->agents_mutex);
    return 0;
}
