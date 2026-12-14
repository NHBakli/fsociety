#include "utils.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "server.h"
#include "xor.h"

static int send_flags(void) {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

int agent_find(struct server_ctx_s *ctx, const char *agent_id) {
    if (ctx == NULL || agent_id == NULL || agent_id[0] == '\0') {
        return -1;
    }

    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (ctx->agents[i].agent_id[0] != '\0' && strcmp(ctx->agents[i].agent_id, agent_id) == 0) {
            return i;
        }
    }

    return -1;
}

int agent_register(struct server_ctx_s *ctx, const char *agent_id, int socket_fd) {
    if (ctx == NULL || agent_id == NULL || agent_id[0] == '\0') {
        return -1;
    }

    int idx = agent_find(ctx, agent_id);
    if (idx < 0) {
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (ctx->agents[i].agent_id[0] == '\0') {
                idx = i;
                break;
            }
        }
    }
    /* No empty slot: reuse a disconnected one so stale agents cannot leak the
     * fixed MAX_CLIENTS pool forever. */
    if (idx < 0) {
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (!ctx->agents[i].is_connected) {
                idx = i;
                break;
            }
        }
    }
    if (idx < 0) {
        return -1;
    }

    agent_slot_s *slot = &ctx->agents[idx];
    if (slot->agent_id[0] == '\0' || strcmp(slot->agent_id, agent_id) != 0) {
        memset(slot, 0, sizeof(*slot));
        slot->socket_fd = -1;
    }

    const int written = snprintf(slot->agent_id, sizeof(slot->agent_id), "%s", agent_id);
    if (written < 0 || (size_t)written >= sizeof(slot->agent_id)) {
        return -1;
    }

    slot->socket_fd = socket_fd;
    slot->is_connected = true;
    slot->last_beacon = time(NULL);
    return idx;
}

void agent_disconnect(struct server_ctx_s *ctx, const char *agent_id) {
    if (ctx == NULL || agent_id == NULL || agent_id[0] == '\0') {
        return;
    }

    const int idx = agent_find(ctx, agent_id);
    if (idx < 0) {
        return;
    }

    ctx->agents[idx].is_connected = false;
    ctx->agents[idx].socket_fd = -1;
}

bool send_all(int socket_fd, const char *data, size_t length) {
    if (socket_fd < 0 || (length > 0U && data == NULL)) {
        return false;
    }

    size_t sent = 0U;
    while (sent < length) {
        const size_t remaining = length - sent;
        const int chunk = remaining > (size_t)INT_MAX ? INT_MAX : (int)remaining;
        const ssize_t result = send(socket_fd, data + sent, (size_t)chunk, send_flags());
        if (result <= 0) {
            return false;
        }
        sent += (size_t)result;
    }

    return true;
}

bool send_wire(int socket_fd, const char *data, size_t length,
               const struct server_ctx_s *ctx) {
    if (ctx == NULL || (length > 0U && data == NULL)) {
        return false;
    }

    if (ctx->traffic_key_len == 0U || length == 0U) {
        return send_all(socket_fd, data, length);
    }

    if (length > (size_t)RESULT_MAX) {
        return false;
    }

    unsigned char enc[RESULT_MAX];
    (void)xor_transform((const uint8_t *)data, enc, length, ctx->traffic_key,
                        ctx->traffic_key_len);
    return send_all(socket_fd, (const char *)enc, length);
}
