#ifndef SERVER_H
#define SERVER_H

#include <pthread.h>

#include "utils.h"

/** Listener thread argument. */
typedef struct server_listen_arg_s {
    struct server_ctx_s *ctx; /**< server context */
} server_listen_arg_s;

/** Maximum traffic XOR key length in bytes. */
#define FS_TRAFFIC_KEY_MAX 64

/** C2 shared state; one instance per process, passed explicitly. */
typedef struct server_ctx_s {
    agent_slot_s agents[MAX_CLIENTS]; /**< protected by agents_mutex */
    pthread_mutex_t agents_mutex;     /**< guards agents[] */
    unsigned char traffic_key[FS_TRAFFIC_KEY_MAX]; /**< C2 traffic XOR key */
    size_t traffic_key_len;                        /**< key length, 0 = plaintext */
} server_ctx_s;

/**
 * @brief Create a C2 context.
 *
 * @return allocated context, or NULL on allocation/mutex failure.
 */
server_ctx_s *server_ctx_create(void);

/**
 * @brief Destroy a C2 context.
 *
 * @param[in,out] ctx context to destroy; NULL is accepted.
 */
void server_ctx_destroy(server_ctx_s *ctx);

/**
 * @brief Run agent and operator listeners until process termination.
 *
 * @param[in,out] ctx server context (non-NULL).
 * @return 0 on normal return, -1 on setup failure.
 */
int server_run(server_ctx_s *ctx);

/**
 * @brief Ask every connected agent to reconnect.
 *
 * This cannot contact agents that are not currently connected; disconnected
 * agents re-register by retrying `BEACON`. Pending task/result state is kept.
 *
 * @param[in,out] ctx server context (non-NULL).
 * @return number of connected agents a message was sent to.
 */
int server_request_agent_reconnect_all(server_ctx_s *ctx);

#endif /* SERVER_H */
