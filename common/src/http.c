#include "../include/http.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/** Scratch size for the parsed request-target. */
#define HTTP_TARGET_MAX 256U
/** Scratch size for the parsed HTTP version. */
#define HTTP_VERSION_MAX 16U

ssize_t http_read_message(int sock, char *buf, size_t cap) {
    if (sock < 0 || buf == NULL || cap < 4U) {
        return -1;
    }

    size_t used = 0U;
    const char *header_end = NULL;

    /* Read the header block first. */
    while (used + 1U < cap && header_end == NULL) {
        const ssize_t n = recv(sock, buf + used, cap - used - 1U, 0);
        if (n <= 0) {
            return -1;
        }
        used += (size_t)n;
        buf[used] = '\0';
        header_end = strstr(buf, "\r\n\r\n");
    }
    if (header_end == NULL) {
        return -1;
    }

    /* Determine the body length from Content-Length. */
    size_t content_length = 0U;
    const char *cl = strstr(buf, "Content-Length:");
    if (cl != NULL && cl < header_end) {
        content_length = (size_t)strtoul(cl + strlen("Content-Length:"), NULL, 10);
    }

    /* Read the remaining body bytes. */
    const size_t body_start = (size_t)(header_end + HTTP_HEADER_END_LEN - buf);
    while (used - body_start < content_length && used + 1U < cap) {
        const ssize_t n = recv(sock, buf + used, cap - used - 1U, 0);
        if (n <= 0) {
            return -1;
        }
        used += (size_t)n;
    }
    buf[used] = '\0';

    if (used - body_start < content_length) {
        return -1;
    }
    return (ssize_t)used;
}

size_t http_format_request(char *out, size_t cap, const char *method,
                           const char *path, const char *body, size_t body_len) {
    const int n = snprintf(out, cap,
                           "%s %s HTTP/1.1\r\n"
                           "Content-Length: %zu\r\n"
                           "\r\n",
                           method, path, body_len);
    if (n < 0 || (size_t)n + body_len + 1U > cap) {
        return 0U;
    }

    if (body_len > 0U) {
        memcpy(out + n, body, body_len);
    }
    out[(size_t)n + body_len] = '\0';
    return (size_t)n + body_len;
}

size_t http_format_response(char *out, size_t cap, const char *body, size_t body_len) {
    const int n = snprintf(out, cap,
                           "HTTP/1.1 200 OK\r\n"
                           "Content-Length: %zu\r\n"
                           "\r\n",
                           body_len);
    if (n < 0 || (size_t)n + body_len + 1U > cap) {
        return 0U;
    }

    if (body_len > 0U) {
        memcpy(out + n, body, body_len);
    }
    out[(size_t)n + body_len] = '\0';
    return (size_t)n + body_len;
}

bool http_parse_request(char *raw, http_request_s *out) {
    if (raw == NULL || out == NULL) {
        return false;
    }

    char *header_end = strstr(raw, "\r\n\r\n");
    if (header_end == NULL) {
        return false;
    }

    /* Parse the request line: METHOD SP TARGET SP VERSION. */
    char target[HTTP_TARGET_MAX] = {0};
    char version[HTTP_VERSION_MAX] = {0};
    if (sscanf(raw, "%7s %255s %15s", out->method, target, version) != 3) {
        return false;
    }

    /* Split the target into path and query, rejecting oversized fields. */
    char *q = strchr(target, '?');
    if (q != NULL) {
        *q = '\0';
    }

    const size_t path_len = strlen(target);
    if (path_len + 1U > sizeof(out->path)) {
        return false;
    }
    memcpy(out->path, target, path_len + 1U);

    if (q != NULL) {
        const size_t query_len = strlen(q + 1U);
        if (query_len + 1U > sizeof(out->query)) {
            return false;
        }
        memcpy(out->query, q + 1U, query_len + 1U);
    } else {
        out->query[0] = '\0';
    }

    /* Extract the body using Content-Length. */
    size_t content_length = 0U;
    const char *cl = strstr(raw, "Content-Length:");
    if (cl != NULL && cl < header_end) {
        content_length = (size_t)strtoul(cl + strlen("Content-Length:"), NULL, 10);
    }

    out->body = header_end + HTTP_HEADER_END_LEN;
    out->body_len = content_length;
    return true;
}

bool http_parse_response(const char *raw, char *body_out, size_t body_cap,
                         size_t *body_len) {
    if (raw == NULL || body_out == NULL || body_len == NULL) {
        return false;
    }

    const char *header_end = strstr(raw, "\r\n\r\n");
    if (header_end == NULL) {
        return false;
    }

    size_t content_length = 0U;
    const char *cl = strstr(raw, "Content-Length:");
    if (cl != NULL && cl < header_end) {
        content_length = (size_t)strtoul(cl + strlen("Content-Length:"), NULL, 10);
    }

    if (content_length > body_cap) {
        return false;
    }

    memcpy(body_out, header_end + HTTP_HEADER_END_LEN, content_length);
    *body_len = content_length;
    return true;
}
