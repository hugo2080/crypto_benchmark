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
 * @brief  Run complementary AES-GCM edge, large-buffer (>=64KB), negative-auth,
 *         and SW-fallback tests not covered by the short NIST KAT vectors.
 * @param  ptBuf    4-byte aligned plaintext scratch buffer (>= 65537 bytes).
 * @param  workBuf  4-byte aligned ciphertext/output scratch buffer (>= 65537 bytes).
 * @param  bufCap   Capacity in bytes of each caller-provided buffer.
 * @return 0 if all tests pass, -1 on any failure.
 */
int crypto_tests_run_aes_gcm_edge(uint8_t *ptBuf, uint8_t *workBuf, size_t bufCap);

/**
 * @brief  Run full cryptographic verification suite (NIST KAT + edge/HW tests).
 * @param  ptBuf    4-byte aligned plaintext scratch buffer (>= 65537 bytes).
 * @param  workBuf  4-byte aligned ciphertext/output scratch buffer (>= 65537 bytes).
 * @param  bufCap   Capacity in bytes of each caller-provided buffer.
 * @return 0 if every test passes, -1 on any failure.
 */
int crypto_tests_run_all(uint8_t *ptBuf, uint8_t *workBuf, size_t bufCap);

#endif /* INC_CRYPTO_TESTS_H_ */
