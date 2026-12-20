/*
 * crypto_tests.h
 *
 *  Created on: 7 gru 2026
 *      Author: hugo2080
 */

#ifndef INC_CRYPTO_TESTS_H_
#define INC_CRYPTO_TESTS_H_

#include <stddef.h>
#include <stdint.h>

/**
 * @brief  Run official NIST SP 800-38D AES-GCM Known Answer Tests (SW + HW).
 * @return 0 if all KAT vectors pass, -1 on any failure.
 */
int crypto_tests_run_aes_gcm_kat(void);

/**
 * @brief  Run complementary AES-GCM edge, large-buffer (>=64KB), pattern (00/FF/A5/RNG),
 *         negative-auth, and SW-fallback tests not covered by the short NIST KAT vectors.
 * @param  ptBuf    4-byte aligned plaintext scratch buffer (>= 65537 bytes).
 * @param  workBuf  4-byte aligned ciphertext/output scratch buffer (>= 65537 bytes).
 * @param  bufCap   Capacity in bytes of each caller-provided buffer.
 * @return 0 if all tests pass, -1 on any failure.
 */
int crypto_tests_run_aes_gcm_edge(uint8_t *ptBuf, uint8_t *workBuf, size_t bufCap);

/**
 * @brief  Run IEEE 802.3 hardware CRC-32 self-tests across all modulo-4 byte lengths.
 * @return 0 if every vector matches zlib.crc32 reference values, -1 on any failure.
 */
int crypto_tests_run_crc32(void);

/**
 * @brief  Run RFC 8439 ChaCha20-Poly1305 Known Answer Tests (streaming + one-shot cross-check).
 * @return 0 if all KAT vectors pass, -1 on any failure.
 */
int crypto_tests_run_chacha20_kat(void);

/**
 * @brief  Run ChaCha20-Poly1305 edge, large-buffer (>=64KB), pattern (00/FF/A5/RNG),
 *         and negative-auth tests.
 * @param  ptBuf    4-byte aligned plaintext scratch buffer (>= 65537 bytes).
 * @param  workBuf  4-byte aligned ciphertext/output scratch buffer (>= 65537 bytes).
 * @param  bufCap   Capacity in bytes of each caller-provided buffer.
 * @return 0 if all tests pass, -1 on any failure.
 */
int crypto_tests_run_chacha20_edge(uint8_t *ptBuf, uint8_t *workBuf, size_t bufCap);

/**
 * @brief  Run full verification suite (AES-GCM + ChaCha20-Poly1305 + HW CRC-32).
 * @param  ptBuf    4-byte aligned plaintext scratch buffer (>= 65537 bytes).
 * @param  workBuf  4-byte aligned ciphertext/output scratch buffer (>= 65537 bytes).
 * @param  bufCap   Capacity in bytes of each caller-provided buffer.
 * @return 0 if every test passes, -1 on any failure.
 */
int crypto_tests_run_all(uint8_t *ptBuf, uint8_t *workBuf, size_t bufCap);

#endif /* INC_CRYPTO_TESTS_H_ */
