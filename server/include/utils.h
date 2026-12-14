#ifndef UTILS_H
#define UTILS_H

#include <stdbool.h>
#include <stddef.h>
#include <time.h>

struct server_ctx_s;

/** Default agent listen port. */
#define PORT_AGENTS 4444
/** Default operator listen port. */
#define PORT_CONTROLER 5555
/** Maximum simultaneous agent slots. */
#define MAX_CLIENTS 10
/** Disconnect an agent that has not beaconed for this many seconds. */
#define AGENT_STALE_TIMEOUT 30
/** Maximum agent identifier length including NUL. */
#define AGENT_ID_MAX 64
/** Maximum queued task length including NUL. */
#define TASK_MAX 1024
/** Maximum stored result length including NUL. */
#define RESULT_MAX 4096
/** Maximum receive buffer size. */
#define RECV_MAX 2048
/** Maximum outgoing LIST buffer size. */
#define LIST_MAX 2048
/** Receive timeout in seconds. */
#define RECV_TIMEOUT_SEC 5

/** Per-agent state protected by server_ctx_s.agents_mutex. */
typedef struct agent_slot_s {
    char agent_id[AGENT_ID_MAX]; /**< agent identifier, empty when unused */
    char task[TASK_MAX];         /**< pending task, not cleared on disconnect */
    int has_task;                /**< non-zero when task is pending */
    char result[RESULT_MAX];     /**< last unread result */
    int has_result;              /**< non-zero when result is unread */
    int socket_fd;               /**< connected socket or -1 */
    bool is_connected;           /**< non-zero while agent socket is live */
    time_t last_beacon;          /**< last beacon timestamp (0 when never) */
} agent_slot_s;

/**
 * @brief Find an agent slot by identifier.
 *
 * @param[in,out] ctx server context (non-NULL).
 * @param[in] agent_id agent identifier (non-NULL).
 * @return slot index, or -1 when absent.
 * @note caller must hold ctx->agents_mutex.
 */
int agent_find(struct server_ctx_s *ctx, const char *agent_id);

/**
 * @brief Register or reconnect an agent.
 *
 * Pending task/result state is preserved across reconnects. `agent_id` is not
 * copied with `strncpy`; truncation cannot produce a valid different agent.
 *
 * @param[in,out] ctx server context (non-NULL).
 * @param[in] agent_id agent identifier (non-NULL, non-empty).
 * @param[in] socket_fd live agent socket.
 * @return slot index, or -1 when full/invalid.
 * @note caller must hold ctx->agents_mutex.
 */
int agent_register(struct server_ctx_s *ctx, const char *agent_id, int socket_fd);

/**
 * @brief Mark an agent disconnected without dropping pending state.
 *
 * @param[in,out] ctx server context (non-NULL).
 * @param[in] agent_id agent identifier (non-NULL).
 * @note caller must hold ctx->agents_mutex.
 */
void agent_disconnect(struct server_ctx_s *ctx, const char *agent_id);

/**
 * @brief Send all bytes on a blocking socket.
 *
 * @param[in] socket_fd socket descriptor.
 * @param[in] data data buffer (non-NULL when length > 0).
 * @param[in] length number of bytes.
 * @return true on success, false on error.
 */
bool send_all(int socket_fd, const char *data, size_t length);

/**
 * @brief XOR-encrypt one message with the shared key, then send it.
 *
 * Sends the message in clear when the server has no traffic key configured.
 * The scratch buffer bounds the maximum supported message size.
 *
 * @param[in] socket_fd socket descriptor.
 * @param[in] data message bytes (non-NULL when length > 0).
 * @param[in] length number of bytes.
 * @param[in] ctx server context (non-NULL).
 * @return true on success, false on error or oversized message.
 */
bool send_wire(int socket_fd, const char *data, size_t length,
               const struct server_ctx_s *ctx);

#endif /* UTILS_H */
