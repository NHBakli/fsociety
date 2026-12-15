#ifndef CONTROLLER_H
#define CONTROLLER_H

#include "http.h"
#include "server.h"

/**
 * @brief Dispatch an operator HTTP request and fill the response body.
 *
 * @param[in,out] ctx server context (non-NULL).
 * @param[in] req parsed HTTP request (non-NULL).
 * @param[out] resp response body buffer (non-NULL).
 * @param[in] resp_cap response body size.
 * @param[out] resp_len response body length (plaintext).
 */
void controller_dispatch(server_ctx_s *ctx, const http_request_s *req,
                         char *resp, size_t resp_cap, size_t *resp_len);

#endif /* CONTROLLER_H */
