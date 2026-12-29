#ifndef KEYLOG_H
#define KEYLOG_H

#include <stdbool.h>
#include <stddef.h>

/**
 * @brief Start keyboard capture in the background (non-blocking).
 *
 * Installs a low-level keyboard hook on a dedicated thread and returns
 * immediately. Calling again while capture is running has no effect.
 *
 * @return A NUL-terminated status message owned by the module: the operator
 *         confirmation on success, or a static message describing why capture
 *         could not start (no interactive session, hook or thread failure).
 */
const char *keylog_start(void);

/**
 * @brief Drain the keystrokes captured so far without stopping the hook.
 *
 * @param[out] out      Buffer receiving the captured text (non-NULL).
 * @param[in]  out_len  Size of @p out in bytes (> 0).
 *
 * @return Number of bytes written to @p out, excluding the NUL terminator.
 */
size_t keylog_get(char *out, size_t out_len);

/**
 * @brief Stop capture and drain the remaining keystrokes.
 *
 * Removes the hook, waits for the capture thread to exit, then copies the
 * accumulated text into @p out.
 *
 * @param[out] out      Buffer receiving the captured text (non-NULL).
 * @param[in]  out_len  Size of @p out in bytes (> 0).
 *
 * @return Number of bytes written to @p out, excluding the NUL terminator.
 */
size_t keylog_stop(char *out, size_t out_len);

/**
 * @brief Tell whether keyboard capture is currently running.
 *
 * @return true when the hook is installed and capturing, false otherwise.
 */
bool keylog_is_active(void);

/**
 * @brief Drain captured keystrokes without the empty-buffer status message.
 *
 * Unlike keylog_get(), returns 0 when nothing was captured. This lets a
 * polling consumer stay silent instead of sending a "[no keys]" marker.
 *
 * @param[out] out      Buffer receiving the captured text (non-NULL).
 * @param[in]  out_len  Size of @p out in bytes (> 0).
 *
 * @return Number of bytes written to @p out, excluding the NUL terminator.
 */
size_t keylog_drain(char *out, size_t out_len);

/**
 * @brief Report and clear the "Enter pressed" flush request.
 *
 * The capture thread raises this flag on VK_RETURN so a consumer can send the
 * buffer at a natural typing boundary instead of on a fixed timer.
 *
 * @return true when Enter was pressed since the previous call.
 */
bool keylog_flush_pending(void);

#endif /* KEYLOG_H */
