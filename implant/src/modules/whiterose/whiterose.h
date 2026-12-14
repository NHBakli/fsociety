#ifndef WHITEROSE_H
#define WHITEROSE_H

#include <stdbool.h>
#include <stddef.h>

/*
 * whiterose — minimal hardening, not an AV bypass.
 * Provides XOR copy/match and dynamic resolution only.
 * No AMSI, unhooking, syscall, or Defender bypass is implemented.
 * Full plan and limitations: docs/how to escape EDR.md.
 */

/** XOR key used by implant commands. */
enum { WR_XOR_KEY = 0x42 };

/**
 * @brief Copy a string while applying a byte-wise XOR.
 *
 * @param[out] out Destination buffer (non-NULL, at least @p len bytes).
 * @param[in]  in  Source buffer (non-NULL, at least @p len bytes).
 * @param[in]  len Number of bytes to transform.
 * @param[in]  key XOR key.
 */
void wr_xor_copy(char *out, const char *in, size_t len, unsigned char key);

/**
 * @brief Compare a string with an XOR pattern without a clear pattern.
 *
 * @param[in] s   String to test (non-NULL).
 * @param[in] pat XOR-encoded pattern (non-NULL).
 * @param[in] len Pattern length in bytes.
 * @param[in] key XOR key.
 *
 * @return true if the first @p len bytes match, false otherwise.
 */
bool wr_xor_match(const char *s, const char *pat, size_t len, unsigned char key);

/**
 * @brief Decode an XOR-obfuscated string into a caller buffer.
 *
 * The clear text never appears in the binary: callers store only the encoded
 * bytes and decode them at runtime.
 *
 * @param[out] out         Destination buffer (non-NULL, at least encoded_len + 1).
 * @param[in]  out_len     Destination size.
 * @param[in]  encoded     XOR-obfuscated bytes (non-NULL).
 * @param[in]  encoded_len Encoded length, excluding the terminator.
 * @param[in]  key         XOR key bytes (non-NULL).
 * @param[in]  key_len     Key length (> 0).
 *
 * @return true when the decoded string fits in @p out, false otherwise.
 */
bool wr_decode_string(char *out, size_t out_len, const unsigned char *encoded, size_t encoded_len,
                      const unsigned char *key, size_t key_len);

/**
 * @brief Resolve an exported function from a Windows module.
 *
 * @param[in] module_name Module name (for example "kernel32.dll"), non-NULL.
 * @param[in] func_name   Function name, non-NULL.
 *
 * @return Function address, or NULL on failure.
 */
void *wr_resolve(const char *module_name, const char *func_name);

#endif /* WHITEROSE_H */
