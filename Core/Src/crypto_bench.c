/*
 * crypto_bench.c
 *
 *  Created on: 7 gru 2026
 *      Author: hugo2080
 */

#include "crypto_bench.h"

#include <string.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/aes.h>

#include "bench_timer.h"
#include "hw_crypto_cb.h"

/*
 * Buffer all N samples in SRAM first and compute stats afterward so no branching,
 * division, or UART I/O perturbs iterations inside the measurement loop.
 */
static uint32_t s_samples_cyc[BENCH_MAX_SAMPLES];
static uint32_t s_samples_us[BENCH_MAX_SAMPLES];
static uint32_t s_last_sample_count = 0U;

/* Volatile sink defeats dead-code elimination across -O0/-Os/-O2/-O3 optimization levels. */
static volatile uint8_t s_bench_sink = 0U;

/*
 * Run one AEAD operation inside an IRQ-disabled, barrier-bracketed window placed in SRAM.
 * Note: with PRIMASK=1, SysTick freezes so HAL CRYP timeout cannot expire; valid AES HW finishes normally.
 */
static BENCH_RAMFUNC int bench_exec_once(Aes *aes, bench_dir_t dir, const uint8_t *inPtr,
		uint8_t *outPtr, word32 sz, const uint8_t *iv, word32 ivSz, const uint8_t *aad,
		word32 aadSz, uint8_t *tag, word32 tagSz, uint32_t *rawCycOut, uint32_t *usOut) {
	uint32_t primask = __get_PRIMASK();
	__disable_irq();
	__DSB();
	__ISB();

	uint32_t t0_us = bench_timer_TIM2_read();
	uint32_t t0_cyc = bench_timer_DWT_read();
	__asm__ volatile("" ::: "memory");

	int ret;
	if(dir == BENCH_DIR_ENC) {
		ret = wc_AesGcmEncrypt(aes, outPtr, inPtr, sz, iv, ivSz, tag, tagSz, aad, aadSz);
	} else {
		ret = wc_AesGcmDecrypt(aes, outPtr, inPtr, sz, iv, ivSz, tag, tagSz, aad, aadSz);
	}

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

	for(uint32_t i = 0U; i < sz; ++i) {
		ptBuf[i] = (uint8_t)(i * 31U + 7U);
	}

	word32 keyLen = (algo == BENCH_ALGO_AES128_GCM) ? 16U : 32U;
	int devId = (mode == BENCH_MODE_HW) ? STM32_HW_DEVID : INVALID_DEVID;

	/* wc_AesInit must precede wc_AesGcmSetKey so wolfCrypt stores the raw key in devKey for HW mode. */
	Aes aes;
	int ret = wc_AesInit(&aes, NULL, devId);
	if(ret != 0) {
		return ret;
	}

	/* Perform key setup once outside the timed loop so measurements isolate per-message crypto cost. */
	ret = wc_AesGcmSetKey(&aes, kKey, keyLen);
	if(ret != 0) {
		wc_AesFree(&aes);
		return ret;
	}

	__attribute__((aligned(4))) uint8_t tag[16] = {0};
	const uint8_t *inPtr = NULL;
	uint8_t *outPtr = NULL;

	if(dir == BENCH_DIR_ENC) {
		/* NULL payload pointers exercise GMAC (sz == 0) cleanly without failing argument checks. */
		inPtr = (sz > 0U) ? ptBuf : NULL;
		outPtr = (sz > 0U) ? workBuf : NULL;
	} else {
		/*
		 * Pre-generate a valid ciphertext and tag, then decrypt non-in-place (workBuf -> ptBuf)
		 * so repeated iterations do not overwrite ciphertext and trigger AES_GCM_AUTH_E.
		 */
		const uint8_t *preIn = (sz > 0U) ? ptBuf : NULL;
		uint8_t *preOut = (sz > 0U) ? workBuf : NULL;
		ret = wc_AesGcmEncrypt(&aes, preOut, preIn, (word32)sz, kIv, sizeof(kIv), tag, sizeof(tag),
				kAad, sizeof(kAad));
		if(ret != 0) {
			wc_AesFree(&aes);
			return ret;
		}
		inPtr = (sz > 0U) ? workBuf : NULL;
		outPtr = (sz > 0U) ? ptBuf : NULL;
	}

	uint32_t dwtOvh = bench_timer_get_dwt_overhead();
	s_last_sample_count = 0U;

	/* 1. Warmup + buffered raw sampling loop (no stats math or UART I/O inside). */
	uint32_t totalRuns = warmup + iters;
	for(uint32_t i = 0U; i < totalRuns; ++i) {
		uint32_t rawCyc = 0U;
		uint32_t dtUs = 0U;

		ret = bench_exec_once(&aes, dir, inPtr, outPtr, (word32)sz, kIv, sizeof(kIv), kAad,
				sizeof(kAad), tag, sizeof(tag), &rawCyc, &dtUs);
		if(ret != 0) {
			wc_AesFree(&aes);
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

	/* 2. Aggregate buffered SRAM samples into min/avg/max after all critical windows finish. */
	uint64_t sumCyc = 0U, sumUs = 0U;
	stats->min_cyc = UINT32_MAX;
	stats->max_cyc = 0U;
	stats->ovh_cyc = dwtOvh;
	stats->min_us = UINT32_MAX;
	stats->max_us = 0U;

	for(uint32_t i = 0U; i < iters; ++i) {
		uint32_t dtCyc = s_samples_cyc[i];
		uint32_t dtUs = s_samples_us[i];

		sumCyc += dtCyc;
		sumUs += dtUs;
		if(dtCyc < stats->min_cyc)
			stats->min_cyc = dtCyc;
		if(dtCyc > stats->max_cyc)
			stats->max_cyc = dtCyc;
		if(dtUs < stats->min_us)
			stats->min_us = dtUs;
		if(dtUs > stats->max_us)
			stats->max_us = dtUs;
	}

	stats->avg_cyc = (uint32_t)(sumCyc / iters);
	stats->avg_us = (uint32_t)(sumUs / iters);

	wc_AesFree(&aes);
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
