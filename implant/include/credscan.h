#ifndef CREDSCAN_H
#define CREDSCAN_H

#include <stddef.h>

/**
 * @brief Scan common user directories for files containing credential-like
 *        patterns and append the matching lines to a caller buffer.
 *
 * @param[out] out     Destination buffer (non-NULL).
 * @param[in]  out_len Destination size.
 *
 * @return 0 on success, -1 on a parameter error.
 */
int scan_credentials(char *out, size_t out_len);

#endif /* CREDSCAN_H */
