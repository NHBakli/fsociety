#include "session.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#include "utils.h"

int handle_beacon(server_ctx_s *ctx, int client_socket, const char *agent_id) {
    if (ctx == NULL || agent_id == NULL || agent_id[0] == '\0') {
        (void)send_wire(client_socket, "NONE", 4U, ctx);
        return -1;
    }

    pthread_mutex_lock(&ctx->agents_mutex);
    const int idx = agent_register(ctx, agent_id, client_socket);
    if (idx < 0) {
        pthread_mutex_unlock(&ctx->agents_mutex);
        (void)send_wire(client_socket, "NONE", 4U, ctx);
        return -1;
    }

    agent_slot_s *slot = &ctx->agents[idx];
    if (slot->has_task) {
        (void)send_wire(client_socket, slot->task, strlen(slot->task), ctx);
        memset(slot->task, 0, sizeof(slot->task));
        slot->has_task = 0;
    } else {
        (void)send_wire(client_socket, "NONE", 4U, ctx);
    }
    pthread_mutex_unlock(&ctx->agents_mutex);
    return 0;
}

int handle_result(server_ctx_s *ctx, int client_socket, const char *agent_id, const char *result) {
    if (ctx == NULL || agent_id == NULL || result == NULL) {
        return -1;
    }

    pthread_mutex_lock(&ctx->agents_mutex);
    const int idx = agent_find(ctx, agent_id);
    if (idx < 0) {
        pthread_mutex_unlock(&ctx->agents_mutex);
        (void)send_wire(client_socket, "UNKNOWN", 7U, ctx);
        return -1;
    }

    agent_slot_s *slot = &ctx->agents[idx];
    (void)snprintf(slot->result, sizeof(slot->result), "%s", result);
    slot->has_result = 1;
    pthread_mutex_unlock(&ctx->agents_mutex);
    return 0;
}
