#ifndef KEYLOG_H
#define KEYLOG_H

#include <stdint.h>

/**
 * @brief Capture keyboard input for a given duration.
 *
 * The function installs a low-level keyboard hook, runs the message loop for
 * @p duration_seconds, then removes the hook.
 *
 * @param[in] duration_seconds Capture duration in seconds (> 0).
 *
 * @return Internal NUL-terminated buffer, or a static error message. The
 *         pointer remains valid until the next call.
 */
const char *keylog_start(uint32_t duration_seconds);

#endif /* KEYLOG_H */
