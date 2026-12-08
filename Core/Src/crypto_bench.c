/*
 * crypto_bench.c
 *
 *  Created on: 7 gru 2026
 *      Author: hugo2080
 */

#include "crypto_bench.h"

#include <math.h>
#include <string.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#include <wolfssl/wolfcrypt/memory.h>

#include "bench_timer.h"
#include "hw_crypto_cb.h"

/*
 * Buffer all N samples in SRAM first and compute stats afterward so no branching,
 * division, or UART I/O perturbs iterations inside the measurement loop.
 */
static uint32_t s_samples_cyc[BENCH_MAX_SAMPLES];
static uint32_t s_samples_us[BENCH_MAX_SAMPLES];
/* Scratch buffer for sorting keeps chronological sample order intact for crypto_bench_get_last_samples(). */
static uint32_t s_sort_buf[BENCH_MAX_SAMPLES];
static uint32_t s_last_sample_count = 0U;

typedef struct {
	uint32_t min;
	uint32_t med;
	uint32_t avg;
	uint32_t max;
	uint32_t std_x100;
} bench_series_stats_t;

/* Compute min, median, mean, max, and sample standard deviation (scaled x100) over one sample array. */
static void compute_series_stats(const uint32_t *samples, uint32_t count,
		bench_series_stats_t *out) {
	if(samples == NULL || out == NULL || count == 0U || count > BENCH_MAX_SAMPLES) {
		return;
	}

	uint64_t sum = 0U;
	uint32_t minVal = UINT32_MAX;
	uint32_t maxVal = 0U;

	for(uint32_t i = 0U; i < count; ++i) {
		uint32_t v = samples[i];
		s_sort_buf[i] = v;
		sum += v;
		if(v < minVal) {
			minVal = v;
		}
		if(v > maxVal) {
			maxVal = v;
		}
	}

	/* Insertion sort executes outside the timed window and avoids recursion/heap allocation. */
	for(uint32_t i = 1U; i < count; ++i) {
		uint32_t key = s_sort_buf[i];
		uint32_t j = i;
		while(j > 0U && s_sort_buf[j - 1U] > key) {
			s_sort_buf[j] = s_sort_buf[j - 1U];
			--j;
		}
		s_sort_buf[j] = key;
	}

	out->min = minVal;
	out->max = maxVal;
	out->avg = (uint32_t)(sum / count);

	if((count & 1U) != 0U) {
		out->med = s_sort_buf[count / 2U];
	} else {
		/* Sum in 64-bit before averaging so adjacent large cycle counts cannot overflow uint32_t. */
		uint64_t midSum = (uint64_t)s_sort_buf[(count / 2U) - 1U] + s_sort_buf[count / 2U];
		out->med = (uint32_t)(midSum / 2U);
	}

	if(count <= 1U) {
		out->std_x100 = 0U;
		return;
	}

	/* Two-pass centered variance in double avoids catastrophic cancellation when avg >> stddev. */
	double mean = (double)sum / (double)count;
	double sumSq = 0.0;
	for(uint32_t i = 0U; i < count; ++i) {
		double diff = (double)samples[i] - mean;
		sumSq += diff * diff;
	}

	double stdDev = sqrt(sumSq / (double)(count - 1U));
	double scaled = (stdDev * 100.0) + 0.5;
	out->std_x100 = (scaled >= (double)UINT32_MAX) ? UINT32_MAX : (uint32_t)scaled;
}

/* Volatile sink defeats dead-code elimination across -O0/-Os/-O2/-O3 optimization levels. */
static volatile uint8_t s_bench_sink = 0U;

typedef struct {
	bench_algo_t algo;
	union {
		Aes aes;
		ChaChaPoly_Aead aead;
	} state;
	const uint8_t *key;
	const uint8_t *iv;
	word32 ivSz;
	const uint8_t *aad;
	word32 aadSz;
} bench_ctx_t;

/* Execute one AEAD operation without heap allocations (WOLFSSL_SMALL_STACK-safe for ChaCha20). */
static BENCH_RAMFUNC int bench_aead_op(bench_ctx_t *ctx, bench_dir_t dir, const uint8_t *inPtr,
		uint8_t *outPtr, word32 sz, uint8_t *tag, word32 tagSz) {
	if(ctx->algo == BENCH_ALGO_CHACHA20_POLY1305) {
		int isEnc = (dir == BENCH_DIR_ENC)
				? CHACHA20_POLY1305_AEAD_ENCRYPT
				: CHACHA20_POLY1305_AEAD_DECRYPT;
		/* ChaCha20-Poly1305 derives Poly1305 OTK per (key, IV), so Init runs per message. */
		int ret = wc_ChaCha20Poly1305_Init(&ctx->state.aead, ctx->key, ctx->iv, isEnc);
		if(ret == 0) {
			ret = wc_ChaCha20Poly1305_UpdateAad(&ctx->state.aead, ctx->aad, ctx->aadSz);
		}
		if(ret == 0) {
			ret = wc_ChaCha20Poly1305_UpdateData(&ctx->state.aead, inPtr, outPtr, sz);
		}
		if(dir == BENCH_DIR_ENC) {
			if(ret == 0) {
				ret = wc_ChaCha20Poly1305_Final(&ctx->state.aead, tag);
			}
		} else {
			uint8_t calcTag[CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE];
			if(ret == 0) {
				ret = wc_ChaCha20Poly1305_Final(&ctx->state.aead, calcTag);
			}
			if(ret == 0) {
				ret = wc_ChaCha20Poly1305_CheckTag(tag, calcTag);
			}
		}
		return ret;
	}

	if(dir == BENCH_DIR_ENC) {
		return wc_AesGcmEncrypt(&ctx->state.aes, outPtr, inPtr, sz, ctx->iv, ctx->ivSz, tag, tagSz,
				ctx->aad, ctx->aadSz);
	}
	return wc_AesGcmDecrypt(&ctx->state.aes, outPtr, inPtr, sz, ctx->iv, ctx->ivSz, tag, tagSz,
			ctx->aad, ctx->aadSz);
}

/*
 * Run one AEAD operation inside an IRQ-disabled, barrier-bracketed window placed in SRAM.
 * Note: with PRIMASK=1, SysTick freezes so HAL CRYP timeout cannot expire; valid AES HW finishes normally.
 */
static BENCH_RAMFUNC int bench_exec_once(bench_ctx_t *ctx, bench_dir_t dir, const uint8_t *inPtr,
		uint8_t *outPtr, word32 sz, uint8_t *tag, word32 tagSz, uint32_t *rawCycOut,
		uint32_t *usOut) {
	uint32_t primask = __get_PRIMASK();
	__disable_irq();
	__DSB();
	__ISB();

	uint32_t t0_us = bench_timer_TIM2_read();
	uint32_t t0_cyc = bench_timer_DWT_read();
	__asm__ volatile("" ::: "memory");

	int ret = bench_aead_op(ctx, dir, inPtr, outPtr, sz, tag, tagSz);

	__asm__ volatile("" ::: "memory");
	uint32_t t1_cyc = bench_timer_DWT_read();
	uint32_t t1_us = bench_timer_TIM2_read();
	__DSB();
	__ISB();

	/* Always restore previous interrupt state before returning or handling errors. */
	__set_PRIMASK(primask);

	*rawCycOut = t1_cyc - t0_cyc;
	*usOut = t1_us - t0_us;

	/* Touch output bytes outside the timed window so the compiler cannot optimize the call away. */
	if(ret == 0 && tagSz > 0U) {
		uint8_t acc = tag[0] ^ tag[tagSz - 1U];
		if(sz > 0U && outPtr != NULL) {
			acc ^= outPtr[0] ^ outPtr[sz - 1U];
		}
		s_bench_sink ^= acc;
	}

	return ret;
}

int crypto_bench_run(bench_algo_t algo, bench_mode_t mode, bench_dir_t dir, uint8_t *ptBuf,
		uint8_t *workBuf, size_t bufCap, uint32_t sz, uint32_t iters, uint32_t warmup,
		bench_stats_t *stats) {
	/* Fixed aligned test vectors keep runs reproducible and keep RNG/UART overhead out of timing. */
	static const uint8_t kKey[32] __attribute__((aligned(4))) = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
			0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
			0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
	static const uint8_t kIv[12] __attribute__((aligned(4))) = {0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce,
			0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88};
	static const uint8_t kAad[16] __attribute__((aligned(4))) = {0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad,
			0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};

	/* Enforce valid sample count, max 64 KB payload, and 4-byte alignment for HAL CRYP transfers. */
	if(ptBuf == NULL || workBuf == NULL || stats == NULL || iters == 0U
			|| iters > BENCH_MAX_SAMPLES || sz > 65536U || sz > bufCap) {
		return -1;
	}
	if((((uintptr_t)ptBuf & 3U) != 0U) || (((uintptr_t)workBuf & 3U) != 0U)) {
		return -2;
	}
	if(algo == BENCH_ALGO_CHACHA20_POLY1305 && mode != BENCH_MODE_SW) {
		return -3;
	}

	for(uint32_t i = 0U; i < sz; ++i) {
		ptBuf[i] = (uint8_t)(i * 31U + 7U);
	}

	bench_ctx_t ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.algo = algo;
	ctx.key = kKey;
	ctx.iv = kIv;
	ctx.ivSz = (word32)sizeof(kIv);
	ctx.aad = kAad;
	ctx.aadSz = (word32)sizeof(kAad);

	int ret = 0;
	uint8_t aesInitialized = 0U;
	if(algo != BENCH_ALGO_CHACHA20_POLY1305) {
		word32 keyLen = (algo == BENCH_ALGO_AES128_GCM) ? 16U : 32U;
		int devId = (mode == BENCH_MODE_HW) ? STM32_HW_DEVID : INVALID_DEVID;

		/* wc_AesInit must precede wc_AesGcmSetKey so wolfCrypt stores raw key in devKey for HW. */
		ret = wc_AesInit(&ctx.state.aes, NULL, devId);
		if(ret != 0) {
			return ret;
		}
		aesInitialized = 1U;

		/* Perform key setup once outside the timed loop so measurements isolate per-message cost. */
		ret = wc_AesGcmSetKey(&ctx.state.aes, kKey, keyLen);
		if(ret != 0) {
			wc_AesFree(&ctx.state.aes);
			return ret;
		}
	}

	__attribute__((aligned(4))) uint8_t tag[16] = {0};
	const uint8_t *inPtr = NULL;
	uint8_t *outPtr = NULL;
	/* UpdateData rejects NULL even at sz == 0, whereas AES-GCM allows NULL to skip payload reads. */
	uint8_t passNonNull = (algo == BENCH_ALGO_CHACHA20_POLY1305) ? 1U : 0U;

	if(dir == BENCH_DIR_ENC) {
		inPtr = (sz > 0U || passNonNull) ? ptBuf : NULL;
		outPtr = (sz > 0U || passNonNull) ? workBuf : NULL;
	} else {
		/*
		 * Pre-generate a valid ciphertext and tag, then decrypt non-in-place (workBuf -> ptBuf)
		 * so repeated iterations do not overwrite ciphertext and trigger tag auth failure.
		 */
		const uint8_t *preIn = (sz > 0U || passNonNull) ? ptBuf : NULL;
		uint8_t *preOut = (sz > 0U || passNonNull) ? workBuf : NULL;
		ret = bench_aead_op(&ctx, BENCH_DIR_ENC, preIn, preOut, (word32)sz, tag, sizeof(tag));
		if(ret != 0) {
			if(aesInitialized != 0U) {
				wc_AesFree(&ctx.state.aes);
			}
			return ret;
		}
		inPtr = (sz > 0U || passNonNull) ? workBuf : NULL;
		outPtr = (sz > 0U || passNonNull) ? ptBuf : NULL;
	}

	uint32_t dwtOvh = bench_timer_get_dwt_overhead();
	s_last_sample_count = 0U;

	/* 1. Warmup + buffered raw sampling loop (no stats math or UART I/O inside). */
	uint32_t totalRuns = warmup + iters;
	for(uint32_t i = 0U; i < totalRuns; ++i) {
		uint32_t rawCyc = 0U;
		uint32_t dtUs = 0U;

		ret = bench_exec_once(&ctx, dir, inPtr, outPtr, (word32)sz, tag, sizeof(tag), &rawCyc,
				&dtUs);
		if(ret != 0) {
			if(aesInitialized != 0U) {
				wc_AesFree(&ctx.state.aes);
			} else {
				wc_ForceZero(&ctx.state.aead, sizeof(ctx.state.aead));
			}
			return ret;
		}

		/* Discard initial warmup iterations to let ICACHE and branch prediction settle. */
		if(i >= warmup) {
			/* Compensate empty DWT read overhead with saturation at 0 to prevent unsigned wrap. */
			uint32_t dtCyc = (rawCyc > dwtOvh) ? (rawCyc - dwtOvh) : 0U;
			uint32_t sampleIdx = i - warmup;
			s_samples_cyc[sampleIdx] = dtCyc;
			s_samples_us[sampleIdx] = dtUs;
		}
	}

	s_last_sample_count = iters;

	/* 2. Aggregate buffered SRAM samples into distribution stats after all critical windows finish. */
	bench_series_stats_t cycStats = {0};
	bench_series_stats_t usStats = {0};
	compute_series_stats(s_samples_cyc, iters, &cycStats);
	compute_series_stats(s_samples_us, iters, &usStats);

	stats->min_cyc = cycStats.min;
	stats->med_cyc = cycStats.med;
	stats->avg_cyc = cycStats.avg;
	stats->max_cyc = cycStats.max;
	stats->std_cyc_x100 = cycStats.std_x100;
	stats->ovh_cyc = dwtOvh;

	stats->min_us = usStats.min;
	stats->med_us = usStats.med;
	stats->avg_us = usStats.avg;
	stats->max_us = usStats.max;
	stats->std_us_x100 = usStats.std_x100;

	if(aesInitialized != 0U) {
		wc_AesFree(&ctx.state.aes);
	} else {
		wc_ForceZero(&ctx.state.aead, sizeof(ctx.state.aead));
	}
	return 0;
}

uint32_t crypto_bench_get_last_samples(const uint32_t **cycOut, const uint32_t **usOut) {
	if(cycOut != NULL) {
		*cycOut = s_samples_cyc;
	}
	if(usOut != NULL) {
		*usOut = s_samples_us;
	}
	return s_last_sample_count;
}
