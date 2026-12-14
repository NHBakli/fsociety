#ifndef CLIENT_H
#define CLIENT_H

#include <stddef.h>

/** Connect retry delay in milliseconds. */
#define CONTROLLER_CONNECT_RETRY_MS 500U
/** Default operator server port. */
#define CONTROLLER_PORT_DEFAULT 5555U
/** Highest TCP port. */
#define CONTROLLER_PORT_MAX 65535U
/** Local loopback used only when no host is configured. */
#define CONTROLLER_HOST_DEFAULT "127.0.0.1"
/** Maximum traffic XOR key length in bytes. */
#define CONTROLLER_KEY_MAX 64U

/**
 * @brief Connect to the C2 operator socket once.
 *
 * Host/port come from `CONTROLLER_HOST`, `C2_HOST`, `CONTROLLER_PORT`, with
 * loopback `127.0.0.1` and port 5555 defaults. No C2 address is hard-coded
 * for real targets; configure hosts explicitly in the lab.
 *
 * @return socket descriptor, or -1 on failure.
 */
int connect_to_server(void);

/**
 * @brief Retry `connect_to_server` until success.
 *
 * @return connected socket descriptor.
 */
int controller_connect_retry(void);

/**
 * @brief Connect, send one command, receive full response, close.
 *
 * Reconnects to the server automatically. Commands are not silently retried
 * after a send/receive failure to avoid duplicate `TASK` execution.
 *
 * @param[in] cmd command text (non-NULL).
 * @param[out] response_out output buffer (non-NULL).
 * @param[in] response_len output buffer size.
 * @return 0 on success, -1 on invalid parameter or I/O failure.
 */
int send_command(const char *cmd, char *response_out, size_t response_len);

/**
 * @brief XOR-encrypt/decrypt one buffer in place with the shared traffic key.
 *
 * No-op when FS_TRAFFIC_KEY is not set in the environment. The key is read
 * from the environment on each call so no mutable global is required.
 *
 * @param[in,out] data buffer to transform.
 * @param[in]     length number of bytes.
 */
void controller_xor(char *data, size_t length);

#endif /* CLIENT_H */
