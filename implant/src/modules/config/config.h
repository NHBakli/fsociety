#ifndef CONFIG_H
#define CONFIG_H

#include <stdbool.h>
#include <stddef.h>

/** Limits used by the configuration module. */
enum {
    CONFIG_IP_MAX = 64,
    CONFIG_PATH_MAX = 260,
    CONFIG_LINE_MAX = 512,
    CONFIG_PORT_DEFAULT = 4444,
    CONFIG_PORT_MAX = 65535,
    CONFIG_QUOTE_LEN = 2
};

/** Configuration module status codes. */
typedef enum config_status_e {
    CONFIG_OK = 0,
    CONFIG_ERR_PARAM = -1,
    CONFIG_ERR_IO = -2,
    CONFIG_ERR_FORMAT = -3
} config_status_e;

/**
 * @brief Build the %APPDATA%\Microsoft\config.dat path.
 *
 * @param[out] path    Output buffer (non-NULL).
 * @param[in]  max_len Buffer size.
 *
 * @return CONFIG_OK or CONFIG_ERR_PARAM.
 */
config_status_e config_get_path(char *path, size_t max_len);

/**
 * @brief Load a configuration in the legacy "<ip> <port>" format.
 *
 * @param[in]  path     File path.
 * @param[out] ip_out   Address buffer (non-NULL).
 * @param[in]  ip_len   Address buffer size.
 * @param[out] port_out Output port (non-NULL).
 *
 * @return CONFIG_OK or an error code.
 */
config_status_e config_load_at(const char *path, char *ip_out, size_t ip_len, int *port_out);

/**
 * @brief Load a .env file (C2_HOST / C2_PORT) from a directory.
 *
 * @param[in]  dir      Directory containing .env (non-NULL).
 * @param[out] ip_out   Address buffer.
 * @param[in]  ip_len   Address buffer size.
 * @param[out] port_out Output port.
 *
 * @return CONFIG_OK or an error code.
 */
config_status_e config_load_env(const char *dir, char *ip_out, size_t ip_len, int *port_out);

/**
 * @brief Load <dir>\config.dat.
 *
 * @param[in]  dir      Directory containing config.dat.
 * @param[out] ip_out   Address buffer.
 * @param[in]  ip_len   Address buffer size.
 * @param[out] port_out Output port.
 *
 * @return CONFIG_OK or an error code.
 */
config_status_e config_load_path(const char *dir, char *ip_out, size_t ip_len, int *port_out);

/**
 * @brief Load %APPDATA%\Microsoft\config.dat.
 *
 * @param[out] ip_out   Address buffer.
 * @param[in]  ip_len   Address buffer size.
 * @param[out] port_out Output port.
 *
 * @return CONFIG_OK or an error code.
 */
config_status_e config_load(char *ip_out, size_t ip_len, int *port_out);

/**
 * @brief Load the C2 configuration in the documented order.
 *
 * Order: <dir>\.env, <dir>\config.dat, %APPDATA%\Microsoft\.env, then
 * %APPDATA%\Microsoft\config.dat.
 *
 * @param[in]  dir      DLL directory (may be NULL).
 * @param[out] ip_out   Address buffer.
 * @param[in]  ip_len   Address buffer size.
 * @param[out] port_out Output port.
 *
 * @return CONFIG_OK if a configuration was found.
 */
config_status_e config_load_any(const char *dir, char *ip_out, size_t ip_len, int *port_out);

/**
 * @brief Write the configuration to %APPDATA%\Microsoft\config.dat.
 *
 * @param[in] ip   C2 address (non-NULL).
 * @param[in] port Valid C2 port.
 *
 * @return CONFIG_OK or an error code.
 */
config_status_e config_save(const char *ip, int port);

/**
 * @brief Write <dir>\config.dat.
 *
 * @param[in] dir  Destination directory.
 * @param[in] ip   C2 address (non-NULL).
 * @param[in] port Valid C2 port.
 *
 * @return CONFIG_OK or an error code.
 */
config_status_e config_save_path(const char *dir, const char *ip, int port);

/**
 * @brief Remove %APPDATA%\Microsoft\config.dat.
 *
 * @return CONFIG_OK if the file is absent or removed.
 */
config_status_e config_remove(void);

#endif /* CONFIG_H */
