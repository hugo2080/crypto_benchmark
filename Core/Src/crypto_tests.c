/*
 * crypto_tests.c
 *
 *  Created on: 7 gru 2026
 *      Author: hugo2080
 */

#include "crypto_tests.h"

#include <stdio.h>
#include <string.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/memory.h>

#include "bench_timer.h"
#include "crc.h"
#include "hw_crypto_cb.h"
#include "rng.h"

#define CRYPTO_TEST_LARGE_SZ   65537U
#define CRYPTO_TEST_PATTERN_SZ 256U

typedef struct {
	const char *name;
	const uint8_t *key;
	word32 keyLen;
	const uint8_t *iv;
	word32 ivSz;
	const uint8_t *aad;
	word32 aadSz;
	const uint8_t *pt;
	const uint8_t *ct;
	word32 sz;
	const uint8_t *tag;
} gcm_kat_vec_t;

static uint32_t fnv1a_32(const uint8_t *data, size_t len) {
	uint32_t h = 2166136261u;
	for(size_t i = 0; i < len; ++i) {
		h ^= data[i];
		h *= 16777619u;
	}
	return h;
}

typedef struct {
	const char *tag;
	uint8_t fillByte;
	uint8_t useRng;
} test_pattern_spec_t;

static const test_pattern_spec_t kPatternSpecs[] = {
	{ "00",  0x00U, 0U },
	{ "FF",  0xFFU, 0U },
	{ "A5",  0xA5U, 0U },
	{ "RNG", 0x00U, 1U },
};

/* Fill arbitrary byte buffer from STM32 hardware TRNG, recovering once from transient seed errors. */
static int rng_fill_bytes(uint8_t *dst, size_t len) {
	size_t offset = 0U;
	while(offset < len) {
		uint32_t rnd = 0U;
		HAL_StatusTypeDef st = HAL_RNG_GenerateRandomNumber(&hrng, &rnd);
		if(st != HAL_OK && (hrng.ErrorCode & HAL_RNG_ERROR_SEED) != 0U) {
			/* STM32U3 HAL_RNG_GenerateRandomNumber returns early on SECS while holding hrng->Lock. */
			__HAL_UNLOCK(&hrng);
			if(HAL_RNGEx_RecoverSeedError(&hrng) == HAL_OK) {
				st = HAL_RNG_GenerateRandomNumber(&hrng, &rnd);
			}
		}
		if(st != HAL_OK) {
			__HAL_UNLOCK(&hrng);
			return -1;
		}
		size_t chunk = len - offset;
		if(chunk > sizeof(rnd)) {
			chunk = sizeof(rnd);
		}
		memcpy(dst + offset, &rnd, chunk);
		offset += chunk;
	}
	return 0;
}

/* Populate key, IV, AAD, and plaintext uniformly with fixed byte patterns or hardware TRNG bytes. */
static int fill_pattern_inputs(const test_pattern_spec_t *spec, uint8_t *key, size_t keyLen,
		uint8_t *iv, size_t ivLen, uint8_t *aad, size_t aadLen, uint8_t *pt, size_t ptLen) {
	if(spec->useRng != 0U) {
		if(rng_fill_bytes(key, keyLen) != 0 || rng_fill_bytes(iv, ivLen) != 0
				|| rng_fill_bytes(aad, aadLen) != 0 || rng_fill_bytes(pt, ptLen) != 0) {
			return -1;
		}
		return 0;
	}
	memset(key, spec->fillByte, keyLen);
	memset(iv, spec->fillByte, ivLen);
	memset(aad, spec->fillByte, aadLen);
	memset(pt, spec->fillByte, ptLen);
	return 0;
}

static int run_pattern_suite(uint8_t *ptBuf, uint8_t *workBuf, int testAes, int testChaCha);

static int run_gcm_once(int devId, int enc, const uint8_t *key, word32 keyLen, const uint8_t *iv,
		word32 ivSz, const uint8_t *aad, word32 aadSz, const uint8_t *in, uint8_t *out, word32 sz,
		uint8_t *tag, word32 tagSz, uint32_t *cyclesOut) {
	Aes aes;
	int ret = wc_AesInit(&aes, NULL, devId);
	if(ret != 0) {
		return ret;
	}

	ret = wc_AesGcmSetKey(&aes, key, keyLen);
	if(ret == 0) {
		uint32_t t0 = bench_timer_DWT_read();
		if(enc != 0) {
			ret = wc_AesGcmEncrypt(&aes, out, in, sz, iv, ivSz, tag, tagSz, aad, aadSz);
		} else {
			ret = wc_AesGcmDecrypt(&aes, out, in, sz, iv, ivSz, tag, tagSz, aad, aadSz);
		}
		uint32_t t1 = bench_timer_DWT_read();
		if(cyclesOut != NULL) {
			*cyclesOut = t1 - t0;
		}
	}

	wc_AesFree(&aes);
	return ret;
}

static int test_kat_vector(const gcm_kat_vec_t *v, int devId, const char *modeName) {
	__attribute__((aligned(4))) uint8_t outBuf[64] = { 0 };
	__attribute__((aligned(4))) uint8_t decBuf[64] = { 0 };
	uint8_t tagOut[16] = { 0 };

	const uint8_t *inPtr = (v->sz > 0U) ? v->pt : NULL;
	uint8_t *outPtr = (v->sz > 0U) ? outBuf : NULL;
	const uint8_t *ctInPtr = (v->sz > 0U) ? v->ct : NULL;
	uint8_t *decOutPtr = (v->sz > 0U) ? decBuf : NULL;

	int ret = run_gcm_once(devId, 1, v->key, v->keyLen, v->iv, v->ivSz, v->aad, v->aadSz, inPtr,
			outPtr, v->sz, tagOut, 16U, NULL);
	if(ret != 0) {
		printf("[FAIL] KAT %s (%s): enc ret=%d\n", v->name, modeName, ret);
		return -1;
	}
	if(v->sz > 0U && memcmp(outPtr, v->ct, v->sz) != 0) {
		printf("[FAIL] KAT %s (%s): CT mismatch\n", v->name, modeName);
		return -1;
	}
	if(memcmp(tagOut, v->tag, 16U) != 0) {
		printf("[FAIL] KAT %s (%s): TAG mismatch\n", v->name, modeName);
		return -1;
	}

	ret = run_gcm_once(devId, 0, v->key, v->keyLen, v->iv, v->ivSz, v->aad, v->aadSz, ctInPtr,
			decOutPtr, v->sz, (uint8_t*)v->tag, 16U, NULL);
	if(ret != 0 || (v->sz > 0U && memcmp(decOutPtr, v->pt, v->sz) != 0)) {
		printf("[FAIL] KAT %s (%s): dec ret=%d\n", v->name, modeName, ret);
		return -1;
	}

	return 0;
}

static int test_gcm_crosscheck(const char *name, const uint8_t *ptBuf, uint8_t *workBuf,
		const uint8_t *key, word32 keyLen, const uint8_t *iv, word32 ivSz, const uint8_t *aad,
		word32 aadSz, word32 sz, word32 tagSz) {
	const uint8_t *ptPtr = (sz > 0U) ? ptBuf : NULL;
	uint8_t *workPtr = (sz > 0U) ? workBuf : NULL;
	uint8_t tagSw[16] = { 0 };
	uint8_t tagHw[16] = { 0 };
	uint32_t cycSwEnc = 0U, cycHwEnc = 0U, cycHwDec = 0U;

	/* 1. SW encrypt reference */
	int ret = run_gcm_once(INVALID_DEVID, 1, key, keyLen, iv, ivSz, aad, aadSz, ptPtr, workPtr, sz,
			tagSw, tagSz, &cycSwEnc);
	if(ret != 0) {
		printf("[FAIL] %s: SW enc ret=%d\n", name, ret);
		return -1;
	}
	uint32_t hashSw = fnv1a_32(workPtr, sz);

	/* 2. HW decrypts ciphertext generated by SW */
	ret = run_gcm_once(STM32_HW_DEVID, 0, key, keyLen, iv, ivSz, aad, aadSz, workPtr, workPtr, sz,
			tagSw, tagSz, &cycHwDec);
	if(ret != 0 || (sz > 0U && memcmp(workPtr, ptPtr, sz) != 0)) {
		printf("[FAIL] %s: HW dec (SW->HW) ret=%d\n", name, ret);
		return -1;
	}

	/* Scrub shared working buffer before HW encryption to avoid stale-data false positives. */
	if(sz > 0U) {
		memset(workPtr, 0xAA, sz);
	}

	/* 3. HW encrypts and compares ciphertext hash + tag with SW reference */
	ret = run_gcm_once(STM32_HW_DEVID, 1, key, keyLen, iv, ivSz, aad, aadSz, ptPtr, workPtr, sz,
			tagHw, tagSz, &cycHwEnc);
	if(ret != 0) {
		printf("[FAIL] %s: HW enc ret=%d\n", name, ret);
		return -1;
	}
	uint32_t hashHw = fnv1a_32(workPtr, sz);
	if(hashHw != hashSw || memcmp(tagHw, tagSw, tagSz) != 0) {
		printf("[FAIL] %s: SW vs HW mismatch (hash 0x%08lX vs 0x%08lX)\n", name,
				(unsigned long)hashSw, (unsigned long)hashHw);
		return -1;
	}

	/* 4. SW decrypts ciphertext generated by HW */
	ret = run_gcm_once(INVALID_DEVID, 0, key, keyLen, iv, ivSz, aad, aadSz, workPtr, workPtr, sz,
			tagHw, tagSz, NULL);
	if(ret != 0 || (sz > 0U && memcmp(workPtr, ptPtr, sz) != 0)) {
		printf("[FAIL] %s: SW dec (HW->SW) ret=%d\n", name, ret);
		return -1;
	}

	printf("[PASS] %-22s sz=%-5lu SW_enc=%lu HW_enc=%lu HW_dec=%lu cyc\n", name, (unsigned long)sz,
			(unsigned long)cycSwEnc, (unsigned long)cycHwEnc, (unsigned long)cycHwDec);
	return 0;
}

static int test_gcm_fallback_case(const char *label, const uint8_t *ptBuf, uint8_t *workBuf,
		const uint8_t *key, word32 keyLen, const uint8_t *iv, word32 ivSz, const uint8_t *aad,
		word32 aadSz, word32 sz) {
	uint8_t tag[16] = { 0 };
	int ret = run_gcm_once(STM32_HW_DEVID, 1, key, keyLen, iv, ivSz, aad, aadSz, ptBuf, workBuf, sz,
			tag, 16U, NULL);
	if(ret == 0) {
		ret = run_gcm_once(STM32_HW_DEVID, 0, key, keyLen, iv, ivSz, aad, aadSz, workBuf, workBuf,
				sz, tag, 16U, NULL);
	}
	if(ret != 0 || memcmp(workBuf, ptBuf, sz) != 0) {
		printf("[FAIL] fallback %s ret=%d\n", label, ret);
		return -1;
	}
	return 0;
}

static int test_gcm_neg_and_fallback(const uint8_t *ptBuf, uint8_t *workBuf, const uint8_t *aad,
		const uint8_t *key, const uint8_t *iv) {
	uint8_t tag[16] = { 0 };
	const word32 sz = 32U;

	int ret = run_gcm_once(STM32_HW_DEVID, 1, key, 16U, iv, 12U, aad, 16U, ptBuf, workBuf, sz, tag,
			16U, NULL);
	if(ret != 0) {
		printf("[FAIL] neg setup ret=%d\n", ret);
		return -1;
	}

	/* 1. Tampered tag -> HW callback must return AES_GCM_AUTH_E */
	tag[0] ^= 0x01U;
	ret = run_gcm_once(STM32_HW_DEVID, 0, key, 16U, iv, 12U, aad, 16U, workBuf, workBuf, sz, tag,
			16U, NULL);
	if(ret != AES_GCM_AUTH_E) {
		printf("[FAIL] bad tag: expected %d, got %d\n", AES_GCM_AUTH_E, ret);
		return -1;
	}
	tag[0] ^= 0x01U;

	/* 2. Tampered ciphertext -> HW callback must return AES_GCM_AUTH_E */
	workBuf[0] ^= 0x01U;
	ret = run_gcm_once(STM32_HW_DEVID, 0, key, 16U, iv, 12U, aad, 16U, workBuf, workBuf, sz, tag,
			16U, NULL);
	if(ret != AES_GCM_AUTH_E) {
		printf("[FAIL] bad ct: expected %d, got %d\n", AES_GCM_AUTH_E, ret);
		return -1;
	}
	printf("[PASS] negative auth checks (AES_GCM_AUTH_E=%d)\n", AES_GCM_AUTH_E);

	/* 3. Unsupported HW parameters must fall back cleanly to SW via CRYPTOCB_UNAVAILABLE */
	if(test_gcm_fallback_case("ivSz=8", ptBuf, workBuf, key, 16U, iv, 8U, aad, 16U, sz) != 0) {
		return -1;
	}
	if(test_gcm_fallback_case("AES-192", ptBuf, workBuf, key, 24U, iv, 12U, aad, 16U, sz) != 0) {
		return -1;
	}

	printf("[PASS] fallback to SW (ivSz=8 & AES-192)\n");
	return 0;
}

int crypto_tests_run_aes_gcm_kat(void) {
	static const uint8_t kZero32[32] __attribute__((aligned(4))) = { 0 };
	static const uint8_t kIvZero[12] __attribute__((aligned(4))) = { 0 };
	static const uint8_t kPtZero16[16] __attribute__((aligned(4))) = { 0 };

	static const uint8_t kKeyFef[32] __attribute__((aligned(4))) = {
		0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
		0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08
	};
	static const uint8_t kIvCafe[12] __attribute__((aligned(4))) = {
		0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88
	};
	static const uint8_t kAad20[20] __attribute__((aligned(4))) = {
		0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
		0xab, 0xad, 0xda, 0xd2
	};
	static const uint8_t kPt64[64] __attribute__((aligned(4))) = {
		0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
		0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda, 0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
		0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
		0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57, 0xba, 0x63, 0x7b, 0x39, 0x1a, 0xaf, 0xd2, 0x55
	};

	static const uint8_t kTagTc1[16]  = { 0x58, 0xe2, 0xfc, 0xce, 0xfa, 0x7e, 0x30, 0x61, 0x36, 0x7f, 0x1d, 0x57, 0xa4, 0xe7, 0x45, 0x5a };
	static const uint8_t kCtTc2[16]   = { 0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78 };
	static const uint8_t kTagTc2[16]  = { 0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf };
	static const uint8_t kCtTc3[64]   = {
		0x42, 0x83, 0x1e, 0xc2, 0x21, 0x77, 0x74, 0x24, 0x4b, 0x72, 0x21, 0xb7, 0x84, 0xd0, 0xd4, 0x9c,
		0xe3, 0xaa, 0x21, 0x2f, 0x2c, 0x02, 0xa4, 0xe0, 0x35, 0xc1, 0x7e, 0x23, 0x29, 0xac, 0xa1, 0x2e,
		0x21, 0xd5, 0x14, 0xb2, 0x54, 0x66, 0x93, 0x1c, 0x7d, 0x8f, 0x6a, 0x5a, 0xac, 0x84, 0xaa, 0x05,
		0x1b, 0xa3, 0x0b, 0x39, 0x6a, 0x0a, 0xac, 0x97, 0x3d, 0x58, 0xe0, 0x91, 0x47, 0x3f, 0x59, 0x85
	};
	static const uint8_t kTagTc3[16]  = { 0x4d, 0x5c, 0x2a, 0xf3, 0x27, 0xcd, 0x64, 0xa6, 0x2c, 0xf3, 0x5a, 0xbd, 0x2b, 0xa6, 0xfa, 0xb4 };
	static const uint8_t kTagTc4[16]  = { 0x5b, 0xc9, 0x4f, 0xbc, 0x32, 0x21, 0xa5, 0xdb, 0x94, 0xfa, 0xe9, 0x5a, 0xe7, 0x12, 0x1a, 0x47 };

	static const uint8_t kTagTc13[16] = { 0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b };
	static const uint8_t kCtTc14[16]  = { 0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18 };
	static const uint8_t kTagTc14[16] = { 0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19 };
	static const uint8_t kCtTc15[64]  = {
		0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07, 0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42, 0x7d,
		0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9, 0x75, 0x98, 0xa2, 0xbd, 0x25, 0x55, 0xd1, 0xaa,
		0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d, 0xa7, 0xb0, 0x8b, 0x10, 0x56, 0x82, 0x88, 0x38,
		0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a, 0xbc, 0xc9, 0xf6, 0x62, 0x89, 0x80, 0x15, 0xad
	};
	static const uint8_t kTagTc15[16] = { 0xb0, 0x94, 0xda, 0xc5, 0xd9, 0x34, 0x71, 0xbd, 0xec, 0x1a, 0x50, 0x22, 0x70, 0xe3, 0xcc, 0x6c };
	static const uint8_t kTagTc16[16] = { 0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68, 0xcd, 0xdf, 0x88, 0x53, 0xbb, 0x2d, 0x55, 0x1b };

	static const gcm_kat_vec_t kats[] = {
		{ "TC1  AES128 empty",     kZero32, 16U, kIvZero, 12U, NULL,   0U,  NULL,      NULL,     0U,  kTagTc1  },
		{ "TC2  AES128 zero16",    kZero32, 16U, kIvZero, 12U, NULL,   0U,  kPtZero16, kCtTc2,   16U, kTagTc2  },
		{ "TC3  AES128 64B",       kKeyFef, 16U, kIvCafe, 12U, NULL,   0U,  kPt64,     kCtTc3,   64U, kTagTc3  },
		{ "TC4  AES128 60B+AAD20", kKeyFef, 16U, kIvCafe, 12U, kAad20, 20U, kPt64,     kCtTc3,   60U, kTagTc4  },
		{ "TC13 AES256 empty",     kZero32, 32U, kIvZero, 12U, NULL,   0U,  NULL,      NULL,     0U,  kTagTc13 },
		{ "TC14 AES256 zero16",    kZero32, 32U, kIvZero, 12U, NULL,   0U,  kPtZero16, kCtTc14,  16U, kTagTc14 },
		{ "TC15 AES256 64B",       kKeyFef, 32U, kIvCafe, 12U, NULL,   0U,  kPt64,     kCtTc15,  64U, kTagTc15 },
		{ "TC16 AES256 60B+AAD20", kKeyFef, 32U, kIvCafe, 12U, kAad20, 20U, kPt64,     kCtTc15,  60U, kTagTc16 },
	};

	int fail = 0;
	printf("\n=== NIST SP 800-38D KAT tests ===\n");
	for(size_t i = 0; i < (sizeof(kats) / sizeof(kats[0])); ++i) {
		int rSw = test_kat_vector(&kats[i], INVALID_DEVID, "SW");
		int rHw = test_kat_vector(&kats[i], STM32_HW_DEVID, "HW");
		if(rSw != 0 || rHw != 0) {
			fail = -1;
		} else {
			printf("[PASS] %-22s (SW + HW)\n", kats[i].name);
		}
	}
	printf("=== KAT RESULT: %s ===\n", (fail == 0) ? "ALL PASSED" : "FAILED");
	return fail;
}

int crypto_tests_run_aes_gcm_edge(uint8_t *ptBuf, uint8_t *workBuf, size_t bufCap) {
	static const uint8_t key256[32] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
	};
	static const uint8_t iv[12] = {
		0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88
	};
	static __attribute__((aligned(4))) uint8_t test_aad[128];

	if(ptBuf == NULL || workBuf == NULL || bufCap < CRYPTO_TEST_LARGE_SZ) {
		printf("[FAIL] invalid test buffer (cap=%lu, need>=%u)\n",
				(unsigned long)bufCap, (unsigned)CRYPTO_TEST_LARGE_SZ);
		return -1;
	}
	if((((uintptr_t)ptBuf & 3U) != 0U) || (((uintptr_t)workBuf & 3U) != 0U)) {
		printf("[FAIL] test buffers must be 4-byte aligned\n");
		return -1;
	}

	for(size_t i = 0; i < CRYPTO_TEST_LARGE_SZ; ++i) {
		ptBuf[i] = (uint8_t)(i * 31u + 7u);
	}
	for(size_t i = 0; i < sizeof(test_aad); ++i) {
		test_aad[i] = (uint8_t)(i ^ 0x5Au);
	}

	int fail = 0;
	printf("\n=== HW CryptoCB edge & large-buffer tests ===\n");
	if(test_gcm_crosscheck("AES128 AAD=13",   ptBuf, workBuf, key256, 16U, iv, 12U, test_aad,     13U,    32U, 12U) != 0) fail = -1;
	if(test_gcm_crosscheck("AES128 AAD unal", ptBuf, workBuf, key256, 16U, iv, 12U, test_aad + 1, 16U,    32U, 16U) != 0) fail = -1;
	if(test_gcm_crosscheck("AES128 AAD=128",  ptBuf, workBuf, key256, 16U, iv, 12U, test_aad,    128U,    32U, 16U) != 0) fail = -1;
	if(test_gcm_crosscheck("AES128 65536B",   ptBuf, workBuf, key256, 16U, iv, 12U, test_aad,     16U, 65536U, 16U) != 0) fail = -1;
	if(test_gcm_crosscheck("AES256 65537B",   ptBuf, workBuf, key256, 32U, iv, 12U, test_aad,     16U, 65537U, 16U) != 0) fail = -1;
	if(test_gcm_neg_and_fallback(ptBuf, workBuf, test_aad, key256, iv) != 0) fail = -1;
	if(run_pattern_suite(ptBuf, workBuf, 1, 0) != 0) fail = -1;

	printf("=== EDGE RESULT: %s ===\n", (fail == 0) ? "ALL PASSED" : "FAILED");
	return fail;
}

int crypto_tests_run_crc32(void) {
	typedef struct {
		const char *name;
		const uint8_t *data;
		size_t len;
		uint32_t expected;
	} crc32_vec_t;

	static const uint8_t vEmpty[] = { 0 };
	static const uint8_t v1[] = { 'A' };
	static const uint8_t v2[] = { 'A', 'B' };
	static const uint8_t v3[] = { 'A', 'B', 'C' };
	/* Prefix byte ensures CRC computation is also verified on an odd-aligned pointer. */
	static const uint8_t vStd[] = { 0xFFU, '1', '2', '3', '4', '5', '6', '7', '8', '9' };

	const crc32_vec_t vecs[] = {
		{ "CRC32 empty (0B)",     vEmpty,   0U, 0x00000000U },
		{ "CRC32 tail-1 (1B)",    v1,       1U, 0xD3D99E8BU },
		{ "CRC32 tail-2 (2B)",    v2,       2U, 0x30694C07U },
		{ "CRC32 tail-3 (3B)",    v3,       3U, 0xA3830348U },
		{ "CRC32 123456789 (9B)", vStd + 1, 9U, 0xCBF43926U },
	};

	int fail = 0;
	printf("\n=== HW CRC-32 (IEEE 802.3) self-tests ===\n");
	for(size_t i = 0U; i < sizeof(vecs) / sizeof(vecs[0]); ++i) {
		uint32_t got = crc32_ieee_hw(vecs[i].data, vecs[i].len);
		if(got == vecs[i].expected) {
			printf("[PASS] %s -> 0x%08lX\n", vecs[i].name, (unsigned long)got);
		} else {
			printf("[FAIL] %s: got=0x%08lX exp=0x%08lX\n", vecs[i].name, (unsigned long)got,
					(unsigned long)vecs[i].expected);
			fail = -1;
		}
	}
	printf("=== CRC32 RESULT: %s ===\n", (fail == 0) ? "ALL PASSED" : "FAILED");
	return fail;
}

static int run_chacha20_once(int enc, const uint8_t *key, const uint8_t *iv, const uint8_t *aad,
		word32 aadSz, const uint8_t *in, uint8_t *out, word32 sz, uint8_t *tag,
		uint32_t *cyclesOut) {
	/* Pass valid dummy pointers when sz == 0 because wc_ChaCha20Poly1305_UpdateData rejects NULL. */
	uint8_t dummy = 0U;
	const uint8_t *inPtr = (sz > 0U) ? in : &dummy;
	uint8_t *outPtr = (sz > 0U) ? out : &dummy;

	ChaChaPoly_Aead aead;
	uint32_t t0 = bench_timer_DWT_read();
	int ret = wc_ChaCha20Poly1305_Init(&aead, key, iv,
			(enc != 0) ? CHACHA20_POLY1305_AEAD_ENCRYPT : CHACHA20_POLY1305_AEAD_DECRYPT);
	if(ret == 0) {
		ret = wc_ChaCha20Poly1305_UpdateAad(&aead, aad, aadSz);
	}
	if(ret == 0) {
		ret = wc_ChaCha20Poly1305_UpdateData(&aead, inPtr, outPtr, sz);
	}
	if(enc != 0) {
		if(ret == 0) {
			ret = wc_ChaCha20Poly1305_Final(&aead, tag);
		}
	} else {
		uint8_t calcTag[CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE] = { 0 };
		if(ret == 0) {
			ret = wc_ChaCha20Poly1305_Final(&aead, calcTag);
		}
		if(ret == 0) {
			ret = wc_ChaCha20Poly1305_CheckTag(tag, calcTag);
		}
		if(ret != 0 && sz > 0U && out != NULL) {
			/* Scrub output on auth failure, matching wc_ChaCha20Poly1305_Decrypt semantics. */
			wc_ForceZero(out, sz);
		}
	}
	uint32_t t1 = bench_timer_DWT_read();
	if(cyclesOut != NULL) {
		*cyclesOut = t1 - t0;
	}
	wc_ForceZero(&aead, sizeof(aead));
	return ret;
}

static int test_chacha_kat_vector(const gcm_kat_vec_t *v) {
	__attribute__((aligned(4))) uint8_t outBuf[128] = { 0 };
	__attribute__((aligned(4))) uint8_t decBuf[128] = { 0 };
	uint8_t tagOut[CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE] = { 0 };

	if(v->sz > sizeof(outBuf)) {
		printf("[FAIL] ChaCha KAT %s: size %lu > buffer\n", v->name, (unsigned long)v->sz);
		return -1;
	}

	int ret = run_chacha20_once(1, v->key, v->iv, v->aad, v->aadSz, v->pt, outBuf, v->sz, tagOut, NULL);
	if(ret != 0) {
		printf("[FAIL] ChaCha KAT %s: enc ret=%d\n", v->name, ret);
		return -1;
	}
	if(v->sz > 0U && memcmp(outBuf, v->ct, v->sz) != 0) {
		printf("[FAIL] ChaCha KAT %s: CT mismatch\n", v->name);
		return -1;
	}
	if(memcmp(tagOut, v->tag, CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE) != 0) {
		printf("[FAIL] ChaCha KAT %s: TAG mismatch\n", v->name);
		return -1;
	}

	ret = run_chacha20_once(0, v->key, v->iv, v->aad, v->aadSz, v->ct, decBuf, v->sz,
			(uint8_t *)v->tag, NULL);
	if(ret != 0 || (v->sz > 0U && memcmp(decBuf, v->pt, v->sz) != 0)) {
		printf("[FAIL] ChaCha KAT %s: dec ret=%d\n", v->name, ret);
		return -1;
	}
	return 0;
}

int crypto_tests_run_chacha20_kat(void) {
	static const uint8_t kZeroKey[32] __attribute__((aligned(4))) = { 0 };
	static const uint8_t kZeroIv[12] __attribute__((aligned(4))) = { 0 };
	static const uint8_t kPtZero16[16] __attribute__((aligned(4))) = { 0 };

	/* RFC 8439 Section 2.8.2 test vector. */
	static const uint8_t kRfcKey[32] __attribute__((aligned(4))) = {
		0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
		0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
		0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
		0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
	};
	static const uint8_t kRfcIv[12] __attribute__((aligned(4))) = {
		0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47
	};
	static const uint8_t kRfcAad[12] __attribute__((aligned(4))) = {
		0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7
	};
	static const char kRfcPtStr[] __attribute__((aligned(4))) =
		"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
	static const uint8_t kRfcCt[114] __attribute__((aligned(4))) = {
		0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
		0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
		0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
		0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
		0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
		0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
		0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
		0x61, 0x16
	};
	static const uint8_t kRfcTag[16]     = { 0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91 };
	static const uint8_t kRfcEmptyTag[16]= { 0xe6, 0x22, 0xe5, 0x64, 0x7a, 0x38, 0xd9, 0x67, 0xa7, 0xec, 0xbc, 0xb4, 0x6c, 0x7f, 0x67, 0x5c };
	static const uint8_t kZeroEmptyTag[16]={ 0x4e, 0xb9, 0x72, 0xc9, 0xa8, 0xfb, 0x3a, 0x1b, 0x38, 0x2b, 0xb4, 0xd3, 0x6f, 0x5f, 0xfa, 0xd1 };
	static const uint8_t kZero16Ct[16]   = { 0x9f, 0x07, 0xe7, 0xbe, 0x55, 0x51, 0x38, 0x7a, 0x98, 0xba, 0x97, 0x7c, 0x73, 0x2d, 0x08, 0x0d };
	static const uint8_t kZero16Tag[16]  = { 0xc3, 0x4a, 0x88, 0x04, 0x73, 0x20, 0xf5, 0x2a, 0xa2, 0xc6, 0x68, 0x3e, 0xf8, 0x08, 0x4d, 0x2f };

	static const gcm_kat_vec_t kats[] = {
		{ "RFC8439 Sec2.8.2 (114B)", kRfcKey,  32U, kRfcIv,  12U, kRfcAad, 12U, (const uint8_t *)kRfcPtStr, kRfcCt,    114U, kRfcTag      },
		{ "RFC8439 empty+AAD12",     kRfcKey,  32U, kRfcIv,  12U, kRfcAad, 12U, NULL,      NULL,        0U, kRfcEmptyTag },
		{ "ChaCha20 zero empty",     kZeroKey, 32U, kZeroIv, 12U, NULL,     0U, NULL,      NULL,        0U, kZeroEmptyTag},
		{ "ChaCha20 zero 16B",       kZeroKey, 32U, kZeroIv, 12U, NULL,     0U, kPtZero16, kZero16Ct,  16U, kZero16Tag   },
	};

	int fail = 0;
	printf("\n=== RFC 8439 ChaCha20-Poly1305 KAT tests ===\n");
	for(size_t i = 0U; i < (sizeof(kats) / sizeof(kats[0])); ++i) {
		if(test_chacha_kat_vector(&kats[i]) != 0) {
			fail = -1;
		} else {
			printf("[PASS] %-24s (SW)\n", kats[i].name);
		}
	}

	/* Cross-check streaming API against one-shot wolfCrypt wrapper on RFC 8439 Section 2.8.2. */
	__attribute__((aligned(4))) uint8_t oneShotCt[114] = { 0 };
	__attribute__((aligned(4))) uint8_t oneShotDec[114] = { 0 };
	uint8_t oneShotTag[16] = { 0 };
	int r = wc_ChaCha20Poly1305_Encrypt(kRfcKey, kRfcIv, kRfcAad, sizeof(kRfcAad),
			(const uint8_t *)kRfcPtStr, sizeof(kRfcCt), oneShotCt, oneShotTag);
	if(r != 0 || memcmp(oneShotCt, kRfcCt, sizeof(kRfcCt)) != 0
			|| memcmp(oneShotTag, kRfcTag, sizeof(kRfcTag)) != 0) {
		printf("[FAIL] ChaCha one-shot enc ret=%d\n", r);
		fail = -1;
	} else {
		r = wc_ChaCha20Poly1305_Decrypt(kRfcKey, kRfcIv, kRfcAad, sizeof(kRfcAad), oneShotCt,
				sizeof(oneShotCt), oneShotTag, oneShotDec);
		if(r != 0 || memcmp(oneShotDec, kRfcPtStr, sizeof(kRfcCt)) != 0) {
			printf("[FAIL] ChaCha one-shot dec ret=%d\n", r);
			fail = -1;
		} else {
			printf("[PASS] %-24s (one-shot cross-check)\n", "RFC8439 Sec2.8.2");
		}
	}

	printf("=== CHACHA20 KAT RESULT: %s ===\n", (fail == 0) ? "ALL PASSED" : "FAILED");
	return fail;
}

static int test_chacha_crosscheck(const char *name, const uint8_t *ptBuf, uint8_t *workBuf,
		const uint8_t *key, const uint8_t *iv, const uint8_t *aad, word32 aadSz, word32 sz) {
	uint8_t tagStream[CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE] = { 0 };
	uint8_t tagOneShot[CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE] = { 0 };
	uint32_t cycEnc = 0U, cycDec = 0U;

	int ret = run_chacha20_once(1, key, iv, aad, aadSz, ptBuf, workBuf, sz, tagStream, &cycEnc);
	if(ret != 0) {
		printf("[FAIL] %s: stream enc ret=%d\n", name, ret);
		return -1;
	}
	uint32_t hashStream = fnv1a_32(workBuf, sz);

	ret = run_chacha20_once(0, key, iv, aad, aadSz, workBuf, workBuf, sz, tagStream, &cycDec);
	if(ret != 0 || (sz > 0U && memcmp(workBuf, ptBuf, sz) != 0)) {
		printf("[FAIL] %s: stream dec ret=%d\n", name, ret);
		return -1;
	}

	/* Scrub scratch buffer, then verify one-shot API parity against streaming CT/tag and decrypt. */
	if(sz > 0U) {
		memset(workBuf, 0xAA, sz);
	}
	ret = wc_ChaCha20Poly1305_Encrypt(key, iv, aad, aadSz, ptBuf, sz, workBuf, tagOneShot);
	if(ret != 0) {
		printf("[FAIL] %s: one-shot enc ret=%d\n", name, ret);
		return -1;
	}
	uint32_t hashOneShot = fnv1a_32(workBuf, sz);
	if(hashOneShot != hashStream || memcmp(tagOneShot, tagStream, sizeof(tagStream)) != 0) {
		printf("[FAIL] %s: stream vs one-shot mismatch\n", name);
		return -1;
	}
	ret = wc_ChaCha20Poly1305_Decrypt(key, iv, aad, aadSz, workBuf, sz, tagOneShot, workBuf);
	if(ret != 0 || (sz > 0U && memcmp(workBuf, ptBuf, sz) != 0)) {
		printf("[FAIL] %s: one-shot dec ret=%d\n", name, ret);
		return -1;
	}

	printf("[PASS] %-22s sz=%-5lu SW_enc=%lu SW_dec=%lu cyc\n", name, (unsigned long)sz,
			(unsigned long)cycEnc, (unsigned long)cycDec);
	return 0;
}

/* Cross-check all-00, all-FF, 0xA5 alternating, and hardware-TRNG inputs across requested ciphers. */
static int run_pattern_suite(uint8_t *ptBuf, uint8_t *workBuf, int testAes, int testChaCha) {
	int fail = 0;
	for(size_t p = 0U; p < (sizeof(kPatternSpecs) / sizeof(kPatternSpecs[0])); ++p) {
		__attribute__((aligned(4))) uint8_t patKey[32] = { 0 };
		__attribute__((aligned(4))) uint8_t patIv[12] = { 0 };
		__attribute__((aligned(4))) uint8_t patAad[16] = { 0 };
		char label[24];

		if(fill_pattern_inputs(&kPatternSpecs[p], patKey, sizeof(patKey), patIv, sizeof(patIv),
				patAad, sizeof(patAad), ptBuf, CRYPTO_TEST_PATTERN_SZ) != 0) {
			printf("[FAIL] %s pat=%s input init\n", testAes ? "AES" : "ChaCha20",
					kPatternSpecs[p].tag);
			fail = -1;
			continue;
		}
		if(testAes != 0) {
			snprintf(label, sizeof(label), "AES128 pat=%s", kPatternSpecs[p].tag);
			if(test_gcm_crosscheck(label, ptBuf, workBuf, patKey, 16U, patIv, 12U, patAad,
					sizeof(patAad), CRYPTO_TEST_PATTERN_SZ, 16U) != 0) {
				fail = -1;
			}
			snprintf(label, sizeof(label), "AES256 pat=%s", kPatternSpecs[p].tag);
			if(test_gcm_crosscheck(label, ptBuf, workBuf, patKey, 32U, patIv, 12U, patAad,
					sizeof(patAad), CRYPTO_TEST_PATTERN_SZ, 16U) != 0) {
				fail = -1;
			}
		}
		if(testChaCha != 0) {
			snprintf(label, sizeof(label), "ChaCha20 pat=%s", kPatternSpecs[p].tag);
			if(test_chacha_crosscheck(label, ptBuf, workBuf, patKey, patIv, patAad,
					sizeof(patAad), CRYPTO_TEST_PATTERN_SZ) != 0) {
				fail = -1;
			}
		}
	}
	return fail;
}

int crypto_tests_run_chacha20_edge(uint8_t *ptBuf, uint8_t *workBuf, size_t bufCap) {
	static const uint8_t kKey[32] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
	};
	static const uint8_t kIv[12] = {
		0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88
	};
	static __attribute__((aligned(4))) uint8_t testAad[128];

	if(ptBuf == NULL || workBuf == NULL || bufCap < CRYPTO_TEST_LARGE_SZ) {
		printf("[FAIL] invalid ChaCha test buffer (cap=%lu, need>=%u)\n",
				(unsigned long)bufCap, (unsigned)CRYPTO_TEST_LARGE_SZ);
		return -1;
	}
	if((((uintptr_t)ptBuf & 3U) != 0U) || (((uintptr_t)workBuf & 3U) != 0U)) {
		printf("[FAIL] ChaCha test buffers must be 4-byte aligned\n");
		return -1;
	}

	for(size_t i = 0U; i < CRYPTO_TEST_LARGE_SZ; ++i) {
		ptBuf[i] = (uint8_t)(i * 31U + 7U);
	}
	for(size_t i = 0U; i < sizeof(testAad); ++i) {
		testAad[i] = (uint8_t)(i ^ 0x5AU);
	}

	const struct {
		const char *name;
		const uint8_t *aad;
		word32 aadSz;
		word32 sz;
	} cases[] = {
		{ "ChaCha20 AAD=13",   testAad,     13U,    32U },
		{ "ChaCha20 AAD unal", testAad + 1, 16U,    32U },
		{ "ChaCha20 AAD=128",  testAad,    128U,    32U },
		{ "ChaCha20 65536B",   testAad,     16U, 65536U },
		{ "ChaCha20 65537B",   testAad,     16U, 65537U },
	};

	int fail = 0;
	printf("\n=== ChaCha20-Poly1305 edge & large-buffer tests ===\n");
	for(size_t i = 0U; i < (sizeof(cases) / sizeof(cases[0])); ++i) {
		uint8_t tag[16] = { 0 };
		uint32_t cycEnc = 0U, cycDec = 0U;

		int ret = run_chacha20_once(1, kKey, kIv, cases[i].aad, cases[i].aadSz, ptBuf, workBuf,
				cases[i].sz, tag, &cycEnc);
		if(ret != 0) {
			printf("[FAIL] %s enc ret=%d\n", cases[i].name, ret);
			fail = -1;
			continue;
		}
		/* Decrypt in-place inside workBuf to verify both round-trip and in-place streaming. */
		ret = run_chacha20_once(0, kKey, kIv, cases[i].aad, cases[i].aadSz, workBuf, workBuf,
				cases[i].sz, tag, &cycDec);
		if(ret != 0 || memcmp(workBuf, ptBuf, cases[i].sz) != 0) {
			printf("[FAIL] %s dec ret=%d\n", cases[i].name, ret);
			fail = -1;
			continue;
		}
		printf("[PASS] %-22s sz=%-5lu SW_enc=%lu SW_dec=%lu cyc\n", cases[i].name,
				(unsigned long)cases[i].sz, (unsigned long)cycEnc, (unsigned long)cycDec);
	}

	/* Negative auth checks: decrypt into negOut so workBuf keeps valid ciphertext across checks. */
	__attribute__((aligned(4))) uint8_t negOut[32] = { 0 };
	uint8_t negTag[16] = { 0 };
	const word32 negSz = 32U;
	int ret = run_chacha20_once(1, kKey, kIv, testAad, 16U, ptBuf, workBuf, negSz, negTag, NULL);
	if(ret != 0) {
		printf("[FAIL] ChaCha neg setup ret=%d\n", ret);
		fail = -1;
	} else {
		negTag[0] ^= 0x01U;
		ret = run_chacha20_once(0, kKey, kIv, testAad, 16U, workBuf, negOut, negSz, negTag, NULL);
		if(ret != MAC_CMP_FAILED_E) {
			printf("[FAIL] ChaCha bad tag: exp %d, got %d\n", MAC_CMP_FAILED_E, ret);
			fail = -1;
		}
		negTag[0] ^= 0x01U;

		workBuf[0] ^= 0x01U;
		ret = run_chacha20_once(0, kKey, kIv, testAad, 16U, workBuf, negOut, negSz, negTag, NULL);
		if(ret != MAC_CMP_FAILED_E) {
			printf("[FAIL] ChaCha bad ct: exp %d, got %d\n", MAC_CMP_FAILED_E, ret);
			fail = -1;
		}
		workBuf[0] ^= 0x01U;

		testAad[0] ^= 0x01U;
		ret = run_chacha20_once(0, kKey, kIv, testAad, 16U, workBuf, negOut, negSz, negTag, NULL);
		testAad[0] ^= 0x01U;
		if(ret != MAC_CMP_FAILED_E) {
			printf("[FAIL] ChaCha bad aad: exp %d, got %d\n", MAC_CMP_FAILED_E, ret);
			fail = -1;
		}
	}
	if(fail == 0) {
		printf("[PASS] ChaCha20 negative auth checks (MAC_CMP_FAILED_E=%d)\n", MAC_CMP_FAILED_E);
	}
	if(run_pattern_suite(ptBuf, workBuf, 0, 1) != 0) {
		fail = -1;
	}

	printf("=== CHACHA20 EDGE RESULT: %s ===\n", (fail == 0) ? "ALL PASSED" : "FAILED");
	return fail;
}

int crypto_tests_run_all(uint8_t *ptBuf, uint8_t *workBuf, size_t bufCap) {
	int rKat = crypto_tests_run_aes_gcm_kat();
	int rEdge = crypto_tests_run_aes_gcm_edge(ptBuf, workBuf, bufCap);
	int rCrc = crypto_tests_run_crc32();
	int rChaKat = crypto_tests_run_chacha20_kat();
	int rChaEdge = crypto_tests_run_chacha20_edge(ptBuf, workBuf, bufCap);
	return (rKat == 0 && rEdge == 0 && rCrc == 0 && rChaKat == 0 && rChaEdge == 0) ? 0 : -1;
}
