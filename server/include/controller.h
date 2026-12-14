#ifndef CONTROLLER_H
#define CONTROLLER_H

#include "server.h"

/** Internal server->agent command causing a clean reconnect. */
#define SERVER_RECONNECT "RECONNECT"

/**
 * @brief Inject a task from an operator connection.
 *
 * @param[in,out] ctx server context (non-NULL).
 * @param[in] ctrl_sock operator socket.
 * @param[in] buf received operator message (non-NULL).
 */
void handle_task_injection(server_ctx_s *ctx, int ctrl_sock, const char *buf);

/**
 * @brief Operator listener thread.
 *
 * @param[in] arg `server_listen_arg` (non-NULL).
 * @return NULL.
 */
void *listen_controler(void *arg);

#endif /* CONTROLLER_H */
