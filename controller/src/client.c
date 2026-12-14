#define _POSIX_C_SOURCE 200809L

#include "client.h"
#include "http.h"
#include "xor.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/** Environment override for operator host. */
#define CONTROLLER_HOST_ENV "CONTROLLER_HOST"
/** Alternate environment override for operator host. */
#define CONTROLLER_C2_HOST_ENV "C2_HOST"
/** Environment override for operator port. */
#define CONTROLLER_PORT_ENV "CONTROLLER_PORT"
/** Maximum host string length including NUL. */
#define CONTROLLER_HOST_MAX 255U
/** Maximum command/body length. */
#define CONTROLLER_CMD_MAX 2048U
/** Maximum request path (including query) length. */
#define CONTROLLER_PATH_MAX 256U
/** Socket receive timeout in seconds. */
#define CONTROLLER_RECV_TIMEOUT_SEC 2U

static int send_flags(void) {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

static void controller_sleep_ms(unsigned int ms) {
    struct timespec req = {0};
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)((ms % 1000U) * 1000000U);
    (void)nanosleep(&req, NULL);
}

static unsigned int controller_port(void) {
    const char *text = getenv(CONTROLLER_PORT_ENV);
    if (text == NULL || text[0] == '\0') {
        return CONTROLLER_PORT_DEFAULT;
    }

    errno = 0;
    char *end = NULL;
    const long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < 1L ||
        value > (long)CONTROLLER_PORT_MAX) {
        return CONTROLLER_PORT_DEFAULT;
    }

    return (unsigned int)value;
}

static void controller_host(char *out, size_t out_len) {
    const char *host = getenv(CONTROLLER_HOST_ENV);
    if (host == NULL || host[0] == '\0') {
        host = getenv(CONTROLLER_C2_HOST_ENV);
    }
    if (host == NULL || host[0] == '\0') {
        host = CONTROLLER_HOST_DEFAULT;
    }

    if (snprintf(out, out_len, "%s", host) >= (int)out_len) {
        (void)snprintf(out, out_len, "%s", CONTROLLER_HOST_DEFAULT);
    }
}

static bool send_all(int socket_fd, const char *data, size_t length) {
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

void controller_xor(char *data, size_t length) {
    const char *env = getenv("FS_TRAFFIC_KEY");
    if (env == NULL || env[0] == '\0' || length == 0U) {
        return;
    }

    const size_t key_len = strlen(env);
    const size_t copy = key_len > CONTROLLER_KEY_MAX ? CONTROLLER_KEY_MAX : key_len;

    unsigned char key[CONTROLLER_KEY_MAX];
    memcpy(key, env, copy);
    (void)xor_transform((const uint8_t *)data, (uint8_t *)data, length, key, copy);
}

int connect_to_server(void) {
    const int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return -1;
    }

    char host[CONTROLLER_HOST_MAX] = {0};
    controller_host(host, sizeof(host));

    struct sockaddr_in server = {0};
    server.sin_family = AF_INET;
    server.sin_port = htons((in_port_t)controller_port());

    if (inet_pton(AF_INET, host, &server.sin_addr) != 1) {
        close(sock);
        return -1;
    }

    if (connect(sock, (const struct sockaddr *)&server, sizeof(server)) < 0) {
        close(sock);
        return -1;
    }

    return sock;
}

int controller_connect_retry(void) {
    for (;;) {
        const int sock = connect_to_server();
        if (sock >= 0) {
            return sock;
        }
        controller_sleep_ms(CONTROLLER_CONNECT_RETRY_MS);
    }
}

/* Map a C2 command string onto an HTTP method/path/body. */
static bool command_to_http(const char *cmd, char *method, size_t method_cap,
                            char *path, size_t path_cap, char *body, size_t body_cap,
                            size_t *body_len) {
    if (strcmp(cmd, "LIST") == 0) {
        (void)snprintf(method, method_cap, "%s", "GET");
        (void)snprintf(path, path_cap, "%s", "/list");
        *body_len = 0U;
        return true;
    }
    if (strncmp(cmd, "TASK ", 5U) == 0) {
        (void)snprintf(method, method_cap, "%s", "POST");
        (void)snprintf(path, path_cap, "%s", "/task");
        (void)snprintf(body, body_cap, "%s", cmd + 5U);
        *body_len = strlen(body);
        return true;
    }
    if (strncmp(cmd, "RESULT ", 7U) == 0) {
        (void)snprintf(method, method_cap, "%s", "GET");
        (void)snprintf(path, path_cap, "/result?id=%s", cmd + 7U);
        *body_len = 0U;
        return true;
    }
    if (strcmp(cmd, "RECONNECT_ALL") == 0) {
        (void)snprintf(method, method_cap, "%s", "POST");
        (void)snprintf(path, path_cap, "%s", "/reconnect");
        *body_len = 0U;
        return true;
    }
    return false;
}

/* Perform one HTTP request/response exchange with the shared XOR key. */
static int http_round_trip(const char *method, const char *path,
                           const char *body, size_t body_len,
                           char *response_out, size_t response_len) {
    char req[HTTP_MSG_MAX] = {0};
    char enc[HTTP_BODY_MAX + 1U] = {0};
    char resp[HTTP_MSG_MAX] = {0};

    if (body_len > 0U) {
        if (body_len >= sizeof(enc)) {
            return -1;
        }
        memcpy(enc, body, body_len);
        controller_xor(enc, body_len);
    }

    const size_t req_len = http_format_request(req, sizeof(req), method, path, enc, body_len);
    if (req_len == 0U) {
        return -1;
    }

    const int sock = connect_to_server();
    if (sock < 0) {
        return -1;
    }
    const struct timeval timeout = {CONTROLLER_RECV_TIMEOUT_SEC, 0};
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    if (!send_all(sock, req, req_len)) {
        close(sock);
        return -1;
    }

    const ssize_t resp_len = http_read_message(sock, resp, sizeof(resp));
    close(sock);
    if (resp_len <= 0) {
        return -1;
    }

    size_t out_len = 0U;
    if (!http_parse_response(resp, enc, HTTP_BODY_MAX, &out_len)) {
        return -1;
    }
    controller_xor(enc, out_len);
    enc[out_len] = '\0';

    if (out_len + 1U > response_len) {
        return -1;
    }
    memcpy(response_out, enc, out_len + 1U);
    return 0;
}

int send_command(const char *cmd, char *response_out, size_t response_len) {
    if (cmd == NULL || response_out == NULL || response_len == 0U) {
        return -1;
    }

    response_out[0] = '\0';

    char method[8] = {0};
    char path[CONTROLLER_PATH_MAX] = {0};
    char body[CONTROLLER_CMD_MAX] = {0};
    size_t body_len = 0U;

    if (!command_to_http(cmd, method, sizeof(method), path, sizeof(path),
                         body, sizeof(body), &body_len)) {
        return -1;
    }

    return http_round_trip(method, path, body, body_len, response_out, response_len);
}

char *http_command(const char *cmd) {
    char *out = calloc(HTTP_BODY_MAX + 1U, 1U);
    if (out == NULL) {
        return NULL;
    }
    if (send_command(cmd, out, HTTP_BODY_MAX + 1U) != 0) {
        free(out);
        return NULL;
    }
    return out;
}
