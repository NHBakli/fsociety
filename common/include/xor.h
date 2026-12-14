#ifndef FSOCIETY_XOR_H
#define FSOCIETY_XOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/**
 * @brief Apply a byte-wise repeating-key XOR transform.
 *
 * XOR is symmetric, so the same call both encrypts and decrypts. The output
 * buffer may alias the input buffer for an in-place transform.
 *
 * @param[in]     input      source bytes (non-NULL when length > 0).
 * @param[out]    output     destination bytes (may alias input).
 * @param[in]     length     number of bytes to transform.
 * @param[in]     key        XOR key bytes (non-NULL).
 * @param[in]     key_length key size in bytes (> 0).
 * @return true on success, false on invalid parameters.
 */
bool xor_transform(const uint8_t *input,
                   uint8_t *output,
                   size_t length,
                   const uint8_t *key,
                   size_t key_length);

#endif /* FSOCIETY_XOR_H */
