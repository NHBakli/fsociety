#ifndef FSOCIETY_ENV_H
#define FSOCIETY_ENV_H

#include <stddef.h>

/**
 * @brief Load the traffic XOR key from `.env`, falling back to the environment.
 *
 * Looks for a `FS_TRAFFIC_KEY=<value>` line in `.env` (or `../.env`), then
 * falls back to the `FS_TRAFFIC_KEY` environment variable. An absent or empty
 * key disables traffic encryption.
 *
 * @param[out] out     destination for the key bytes (non-NULL).
 * @param[in]  out_cap destination size.
 * @return number of key bytes written (0 = encryption disabled).
 */
size_t env_load_traffic_key(unsigned char *out, size_t out_cap);

#endif /* FSOCIETY_ENV_H */
