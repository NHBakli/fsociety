#ifndef FSOCIETY_XOR_H
#define FSOCIETY_XOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/**
 * @brief Apply a repeating XOR between input data and a key.
 *
 * @param[in]  input      Data to transform (may be NULL when length = 0).
 * @param[out] output     Output buffer (may be equal to input).
 * @param[in]  length     Number of bytes to transform.
 * @param[in]  key        XOR key (non-NULL, key_length > 0).
 * @param[in]  key_length Key size.
 *
 * @return true on success, false if a parameter is invalid.
 */
bool xor_transform(const uint8_t *input, uint8_t *output, size_t length, const uint8_t *key,
                   size_t key_length);

#endif /* FSOCIETY_XOR_H */
