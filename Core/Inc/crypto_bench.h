/*
 * crypto_bench.h
 *
 *  Created on: 7 gru 2026
 *      Author: hugo2080
 */

#ifndef INC_CRYPTO_BENCH_H_
#define INC_CRYPTO_BENCH_H_

#include <stddef.h>
#include <stdint.h>

/** @brief Maximum number of single-iteration samples buffered in RAM per benchmark run. */
#define BENCH_MAX_SAMPLES 512U

/** @brief Symmetric AEAD algorithm selected for benchmarking. */
typedef enum {
	BENCH_ALGO_AES128_GCM = 0,
	BENCH_ALGO_AES256_GCM,
	BENCH_ALGO_CHACHA20_POLY1305
} bench_algo_t;

/** @brief Execution backend: pure-C software or STM32 AES hardware via CryptoCB (AES-GCM only). */
typedef enum {
	BENCH_MODE_SW = 0,
	BENCH_MODE_HW
} bench_mode_t;

/** @brief Cipher operation direction measured by the benchmark loop. */
typedef enum {
	BENCH_DIR_ENC = 0,
	BENCH_DIR_DEC
} bench_dir_t;

/**
 * @brief Aggregated timing statistics in 96 MHz DWT cycles (overhead-compensated) and 1 MHz TIM2 us.
 * @note  Standard deviation fields are scaled by 100 (e.g. 173 == 1.73 units) to preserve fractional
 *        jitter precision without enabling floating-point printf support under newlib-nano.
 */
typedef struct {
	uint32_t min_cyc;
	uint32_t med_cyc;
	uint32_t avg_cyc;
	uint32_t max_cyc;
	uint32_t std_cyc_x100;
	uint32_t ovh_cyc;
	uint32_t min_us;
	uint32_t med_us;
	uint32_t avg_us;
	uint32_t max_us;
	uint32_t std_us_x100;
} bench_stats_t;

/**
 * @brief  Benchmark AEAD encryption or decryption across repeated isolated iterations.
 * @param  algo     Target AEAD algorithm (AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305).
 * @param  mode     SW (INVALID_DEVID) or HW (STM32_HW_DEVID, AES-GCM only).
 * @param  dir      Encryption or authenticated decryption.
 * @param  ptBuf    4-byte aligned buffer holding plaintext (or receiving decrypted output).
 * @param  workBuf  4-byte aligned scratch buffer holding ciphertext during ENC/DEC.
 * @param  bufCap   Capacity in bytes of each caller-provided buffer.
 * @param  sz       Payload size in bytes (0..65536).
 * @param  iters    Number of measured iterations (1..BENCH_MAX_SAMPLES).
 * @param  warmup   Unmeasured warmup iterations executed before timing stats start.
 * @param  stats    Output timing summary (min/med/avg/max/std_x100/ovh in cycles and microseconds).
 * @return 0 on success, negative error code on invalid args or wolfCrypt failure.
 */
int crypto_bench_run(bench_algo_t algo, bench_mode_t mode, bench_dir_t dir, uint8_t *ptBuf,
		uint8_t *workBuf, size_t bufCap, uint32_t sz, uint32_t iters, uint32_t warmup,
		bench_stats_t *stats);

/**
 * @brief  Access RAM buffers holding raw per-iteration samples from the latest completed run.
 * @param  cycOut  Optional pointer receiving base address of compensated cycle samples array.
 * @param  usOut   Optional pointer receiving base address of TIM2 microsecond samples array.
 * @return Number of valid samples stored in RAM (0 if none).
 */
uint32_t crypto_bench_get_last_samples(const uint32_t **cycOut, const uint32_t **usOut);

#endif /* INC_CRYPTO_BENCH_H_ */
