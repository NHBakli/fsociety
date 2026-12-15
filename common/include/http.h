#ifndef FSOCIETY_HTTP_H
#define FSOCIETY_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

/** Maximum HTTP header block size in bytes. */
#define HTTP_HEADER_MAX 2048U
/** Maximum HTTP body size in bytes (matches the implant output limit). */
#define HTTP_BODY_MAX 65536U
/** Total HTTP message buffer (headers + body). */
#define HTTP_MSG_MAX (HTTP_HEADER_MAX + HTTP_BODY_MAX)
/** Length of the header/body separator "\r\n\r\n". */
#define HTTP_HEADER_END_LEN 4U

/** Parsed HTTP request. `body` points into the caller's mutable raw buffer. */
typedef struct http_request_s {
    char method[8];  /**< "GET" or "POST" */
    char path[64];   /**< "/beacon", "/list", ... */
    char query[128]; /**< query string after '?' (empty when none) */
    char *body;      /**< body bytes (points into the raw buffer, mutable) */
    size_t body_len; /**< body length in bytes */
} http_request_s;

/**
 * @brief Read one full HTTP message (headers + body) from a socket.
 *
 * The returned buffer is NUL-terminated and contains the whole message.
 *
 * @param[in]  sock connected socket.
 * @param[out] buf  destination buffer.
 * @param[in]  cap  buffer size.
 * @return total message length, or -1 on error/overflow.
 */
ssize_t http_read_message(int sock, char *buf, size_t cap);

/**
 * @brief Format an HTTP request. Returns the length written, 0 on overflow.
 */
size_t http_format_request(char *out, size_t cap, const char *method,
                           const char *path, const char *body, size_t body_len);

/**
 * @brief Format an HTTP 200 response. Returns the length written, 0 on overflow.
 */
size_t http_format_response(char *out, size_t cap, const char *body, size_t body_len);

/**
 * @brief Parse a raw, NUL-terminated HTTP request in place.
 *
 * @param[in]  raw request buffer (NUL-terminated, mutable).
 * @param[out] out parsed request; `body` points into `raw`.
 * @return true on success.
 */
bool http_parse_request(char *raw, http_request_s *out);

/**
 * @brief Parse a raw, NUL-terminated HTTP response and copy its body.
 *
 * @param[in]  raw       response buffer (NUL-terminated).
 * @param[out] body_out  body destination.
 * @param[in]  body_cap  body destination size.
 * @param[out] body_len  body length copied.
 * @return true on success.
 */
bool http_parse_response(const char *raw, char *body_out, size_t body_cap,
                         size_t *body_len);

#endif /* FSOCIETY_HTTP_H */
