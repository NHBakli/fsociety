#ifndef SESSION_H
#define SESSION_H

#include "server.h"

/**
 * @brief Register agent and return any pending task.
 *
 * @param[in,out] ctx server context (non-NULL).
 * @param[in] client_socket agent socket.
 * @param[in] agent_id agent identifier (non-NULL, non-empty).
 * @return 0 on success, -1 when no slot is available.
 */
int handle_beacon(server_ctx_s *ctx, int client_socket, const char *agent_id);

/**
 * @brief Store an agent result.
 *
 * @param[in,out] ctx server context (non-NULL).
 * @param[in] client_socket agent socket (unused; kept for API symmetry).
 * @param[in] agent_id agent identifier (non-NULL).
 * @param[in] result result text (non-NULL).
 * @return 0 on success, -1 for unknown agent.
 */
int handle_result(server_ctx_s *ctx, int client_socket, const char *agent_id, const char *result);

#endif /* SESSION_H */
