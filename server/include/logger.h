#ifndef LOGGER_H
#define LOGGER_H

/**
 * @brief Log an informational message.
 *
 * @param[in] msg message (non-NULL).
 */
void log_info(const char *msg);

/**
 * @brief Log an error message.
 *
 * @param[in] msg message (non-NULL).
 */
void log_error(const char *msg);

#endif /* LOGGER_H */
