#ifndef UTILS_H
#define UTILS_H

#include <stdbool.h>
#include <stddef.h>
#include <time.h>

struct server_ctx_s;

/** Default agent HTTP listen port. */
#define PORT_AGENTS 8080
/** Default operator HTTP listen port. */
#define PORT_CONTROLER 8081
/** Internal server->agent command causing a clean reconnect. */
#define SERVER_RECONNECT "RECONNECT"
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
/** Maximum queued results kept per agent (FIFO). */
#define RESULT_QUEUE_MAX 16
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
    char results[RESULT_QUEUE_MAX][RESULT_MAX]; /**< FIFO queue of unread results */
    int result_head;                            /**< index of the next result to read */
    int result_count;                           /**< number of queued results */
    int wants_reconnect;         /**< non-zero when the C2 asked to reconnect */
    bool is_connected;           /**< non-zero while the agent is beaconing */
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
 * @return slot index, or -1 when full/invalid.
 * @note caller must hold ctx->agents_mutex.
 */
int agent_register(struct server_ctx_s *ctx, const char *agent_id);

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

#endif /* UTILS_H */
