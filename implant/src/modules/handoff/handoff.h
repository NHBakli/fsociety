#ifndef HANDOFF_H
#define HANDOFF_H

#include <stdbool.h>
#include <stddef.h>

/**
 * File-based handoff between the persisted SYSTEM agent (session 0) and the
 * user-session keylog helper (session 1). The two processes live in different
 * sessions and cannot safely signal each other directly, so they exchange
 * marker files and a result file in the shared WebCache folder.
 */

/** Signal files that drive the helper. */
typedef enum handoff_signal_e {
    HANDOFF_SIG_START = 0,
    HANDOFF_SIG_STOP = 1,
    HANDOFF_SIG_DIE = 2
} handoff_signal_e;

/** Handoff status codes (0 = success, negative = error). */
typedef enum handoff_status_e {
    HANDOFF_OK = 0,
    HANDOFF_ERR_PARAM = -1,
    HANDOFF_ERR_IO = -2,
    HANDOFF_ERR_NOT_FOUND = -3
} handoff_status_e;

/**
 * @brief Create a signal file, waking the helper from its wait.
 *
 * @param[in] folder Shared WebCache folder (non-NULL).
 * @param[in] sig    Signal to raise.
 * @return HANDOFF_OK on success, HANDOFF_ERR_PARAM on a bad argument,
 *         HANDOFF_ERR_IO when the file cannot be written.
 */
handoff_status_e handoff_signal(const char *folder, handoff_signal_e sig);

/**
 * @brief Tell whether a signal file is currently present.
 *
 * @param[in] folder Shared WebCache folder (non-NULL).
 * @param[in] sig    Signal to test.
 * @return true when the signal file exists.
 */
bool handoff_signal_exists(const char *folder, handoff_signal_e sig);

/**
 * @brief Remove a signal file, if any.
 *
 * @param[in] folder Shared WebCache folder (non-NULL).
 * @param[in] sig    Signal to clear.
 */
void handoff_signal_clear(const char *folder, handoff_signal_e sig);

/**
 * @brief Write the captured text into the shared result file.
 *
 * @param[in] folder Shared WebCache folder (non-NULL).
 * @param[in] text   NUL-terminated text to write (non-NULL).
 * @return HANDOFF_OK on success, otherwise an error code.
 */
handoff_status_e handoff_result_write(const char *folder, const char *text);

/**
 * @brief Tell whether a result file is present.
 *
 * @param[in] folder Shared WebCache folder (non-NULL).
 * @return true when the result file exists and is not a directory.
 */
bool handoff_result_exists(const char *folder);

/**
 * @brief Read the captured text from the shared result file.
 *
 * @param[in]  folder   Shared WebCache folder (non-NULL).
 * @param[out] out      Destination buffer (non-NULL).
 * @param[in]  out_len  Size of @p out (> 0).
 * @return HANDOFF_OK on success, HANDOFF_ERR_NOT_FOUND when the file is missing.
 */
handoff_status_e handoff_result_read(const char *folder, char *out, size_t out_len);

/**
 * @brief Remove the result file, if any.
 *
 * @param[in] folder Shared WebCache folder (non-NULL).
 */
void handoff_result_clear(const char *folder);

#endif /* HANDOFF_H */
