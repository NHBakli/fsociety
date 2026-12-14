#ifndef SESSION_H
#define SESSION_H

#include "server.h"

/**
 * @brief Register an agent beacon and fill the response (task/NONE/RECONNECT).
 *
 * @param[in,out] ctx server context (non-NULL).
 * @param[in] agent_id agent identifier (non-NULL, non-empty).
 * @param[out] resp response buffer (non-NULL).
 * @param[in] resp_cap response buffer size.
 * @param[out] resp_len response length (plaintext).
 * @return 0 on success, -1 when no slot is available.
 */
int handle_beacon(server_ctx_s *ctx, const char *agent_id,
                  char *resp, size_t resp_cap, size_t *resp_len);

/**
 * @brief Store an agent result and fill the ack (OK/UNKNOWN).
 *
 * @param[in,out] ctx server context (non-NULL).
 * @param[in] agent_id agent identifier (non-NULL).
 * @param[in] result result text (non-NULL).
 * @param[out] resp ack buffer (non-NULL).
 * @param[in] resp_cap ack buffer size.
 * @param[out] resp_len ack length (plaintext).
 * @return 0 on success, -1 for unknown agent.
 */
int handle_result(server_ctx_s *ctx, const char *agent_id, const char *result,
                  char *resp, size_t resp_cap, size_t *resp_len);

#endif /* SESSION_H */
