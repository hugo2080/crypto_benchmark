/*
 * hw_crypto_cb.c
 *
 *  Created on: 2 gru 2026
 *      Author: hugo2080
 */

#include "hw_crypto_cb.h"
#include <wolfssl/wolfcrypt/aes.h>
#ifdef NO_INLINE
#include <wolfssl/wolfcrypt/misc.h>
#else
#define WOLFSSL_MISC_INCLUDED
#include <wolfcrypt/src/misc.c>
#endif
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <stdint.h>
#include "aes.h" /* CubeMX HAL AES handle (CRYP_HandleTypeDef) */
#include "bench_timer.h"

#define STM32_AES_TIMEOUT 1000U

/* Place callback dispatch and inlined misc.c helpers in SRAM when BENCH_USE_RAMFUNC=1. */
BENCH_RAMFUNC int stm32_hw_crypto_cb(int devId, wc_CryptoInfo *info, void *ctx) {
	(void)devId;

	/* Only handle AES-GCM; return CRYPTOCB_UNAVAILABLE so wolfSSL falls back to SW for anything else. */
	if(info == NULL || ctx == NULL || info->algo_type != WC_ALGO_TYPE_CIPHER
			|| info->cipher.type != WC_CIPHER_AES_GCM) {
		return CRYPTOCB_UNAVAILABLE;
	}

	Aes *aes = NULL;
	byte *out = NULL;
	const byte *in = NULL;
	word32 sz = 0;
	const byte *iv = NULL;
	word32 ivSz = 0;
	const byte *authIn = NULL;
	word32 authInSz = 0;
	word32 authTagSz = 0;

	byte *authTagOut = NULL; // for enc != 0
	const byte *authTagIn = NULL; // for enc == 0
	int enc = info->cipher.enc;

	/* Extract enc/dec union fields into common variables; only tag constness/direction differs. */
	if(enc != 0) {
		aes = info->cipher.aesgcm_enc.aes;
		out = info->cipher.aesgcm_enc.out;
		in = info->cipher.aesgcm_enc.in;
		sz = info->cipher.aesgcm_enc.sz;
		iv = info->cipher.aesgcm_enc.iv;
		ivSz = info->cipher.aesgcm_enc.ivSz;
		authIn = info->cipher.aesgcm_enc.authIn;
		authInSz = info->cipher.aesgcm_enc.authInSz;
		authTagOut = info->cipher.aesgcm_enc.authTag;
		authTagSz = info->cipher.aesgcm_enc.authTagSz;
	} else {
		aes = info->cipher.aesgcm_dec.aes;
		out = info->cipher.aesgcm_dec.out;
		in = info->cipher.aesgcm_dec.in;
		sz = info->cipher.aesgcm_dec.sz;
		iv = info->cipher.aesgcm_dec.iv;
		ivSz = info->cipher.aesgcm_dec.ivSz;
		authIn = info->cipher.aesgcm_dec.authIn;
		authInSz = info->cipher.aesgcm_dec.authInSz;
		authTagIn = info->cipher.aesgcm_dec.authTag;
		authTagSz = info->cipher.aesgcm_dec.authTagSz;

	}

	// switching to the software path in the case of AES-192
	if(aes == NULL || (aes->keylen != 16 && aes->keylen != 32)) {
		return CRYPTOCB_UNAVAILABLE;
	}

	// switching to the software path in the event of a non-standard IV size
	if(iv == NULL || ivSz != GCM_NONCE_MID_SZ) {
		return CRYPTOCB_UNAVAILABLE;
	}

	/* GMAC allows in/out == NULL when sz == 0, whereas non-zero payload/AAD/tag require valid pointers. */
	if(sz > 0U && (in == NULL || out == NULL))
		return BAD_FUNC_ARG;

	if(authInSz > 0U && authIn == NULL)
		return BAD_FUNC_ARG;

	if((enc ? (authTagOut == NULL) : (authTagIn == NULL))
			|| (authTagSz == 0U || authTagSz > WC_AES_BLOCK_SIZE))
		return BAD_FUNC_ARG;

	/* Configure AAD (Header): NULL when empty, direct pointer if 4B-aligned/multiple, else 64B zero-padded copy. */
	CRYP_HandleTypeDef *hcryp = (CRYP_HandleTypeDef*)ctx;
	uint32_t aadBuf[16] = {0};
	if(authInSz == 0U) {
		hcryp->Init.Header = NULL;
		hcryp->Init.HeaderSize = 0U;
	} else {
		if((((uintptr_t)authIn & 3U) == 0U) && ((authInSz % 4U) == 0U)) {
			hcryp->Init.Header = (uint32_t*)authIn;
			hcryp->Init.HeaderSize = authInSz;
		} else {
			if(authInSz > sizeof(aadBuf))
				return CRYPTOCB_UNAVAILABLE;

			XMEMCPY(aadBuf, authIn, authInSz);
			hcryp->Init.Header = aadBuf;
			hcryp->Init.HeaderSize = authInSz;
		}
	}

	/*
	 * STM32 AES KEYRx/IVRx registers ignore DATATYPE byte-swapping and expect big-endian words.
	 * Use aes->devKey (raw key saved when devId != INVALID_DEVID), not aes->key (SW round schedule).
	 */
	uint32_t keyWords[8] = {0};
	ByteReverseWords((word32*)keyWords, aes->devKey, (word32)aes->keylen);

	/* GCM hardware expects ICB = IV(12B) || 0x00000002 (counter=1 is reserved for tag encryption). */
	uint32_t ivWords[4] = {0};
	XMEMCPY(ivWords, iv, ivSz);
	((uint8_t*)ivWords)[15] = 2;
	ByteReverseWords((word32*)ivWords, (const word32*)ivWords, WC_AES_BLOCK_SIZE);

	/*
	 * Override CubeMX defaults: 8-bit swap lets byte buffers pass without word reversal,
	 * BYTE units allow non-word sizes, and KEYIVCONFIG_ONCE lets us feed >64KB chunks + tail.
	 */
	hcryp->Init.DataType = CRYP_DATATYPE_8B;
	hcryp->Init.Algorithm = CRYP_AES_GCM_GMAC;
	hcryp->Init.KeyMode = CRYP_KEYMODE_NORMAL;
	hcryp->Init.KeySize = (aes->keylen == 16) ? CRYP_KEYSIZE_128B : CRYP_KEYSIZE_256B;
	hcryp->Init.pKey = keyWords;
	hcryp->Init.pInitVect = ivWords;
	hcryp->Init.DataWidthUnit = CRYP_DATAWIDTHUNIT_BYTE;
	hcryp->Init.HeaderWidthUnit = CRYP_HEADERWIDTHUNIT_BYTE;
	hcryp->Init.KeyIVConfigSkip = CRYP_KEYIVCONFIG_ONCE;

	/* Call HAL_CRYP_Init (not SetConfig) so KeyIVConfig resets to 0 for each new message. */
	if(HAL_CRYP_Init(hcryp) != HAL_OK) {
		ForceZero(keyWords, sizeof(keyWords));
		return WC_HW_E;
	}

	int ret = 0;
	HAL_StatusTypeDef status = HAL_OK;
	uint32_t tag[4] = {0};
	uint8_t tagExpected[WC_AES_BLOCK_SIZE] = {0};

	/* Save expected tag before decrypting in case caller overlaps out and authTag buffers. */
	if(enc == 0)
		XMEMCPY(tagExpected, authTagIn, authTagSz);

	/* Split payload into full 16B AES blocks (chunked) + optional <16B partial tail. */
	word32 partial = sz % WC_AES_BLOCK_SIZE;
	word32 blocksLen = sz - partial;

	if(sz == 0U) {
		/* GMAC (0-byte payload): HAL still needs a 0-len call to run Init+Header and enter PROCESS phase. */
		if(enc != 0)
			status = HAL_CRYP_Encrypt(hcryp, NULL, 0U, NULL, STM32_AES_TIMEOUT);
		else
			status = HAL_CRYP_Decrypt(hcryp, NULL, 0U, NULL, STM32_AES_TIMEOUT);
	} else {
		/* 1. Full 16B blocks: max 65520B per HAL call (largest 16B multiple fitting in uint16_t Size). */
		word32 offset = 0U;
		while(status == HAL_OK && offset < blocksLen) {
			word32 chunk = blocksLen - offset;
			if(chunk > 65520U) {
				chunk = 65520U;
			}

			if(enc != 0) {
				status = HAL_CRYP_Encrypt(hcryp, (uint32_t*)(in + offset), (uint16_t)chunk,
						(uint32_t*)(out + offset),
						STM32_AES_TIMEOUT);
			} else {
				status = HAL_CRYP_Decrypt(hcryp, (uint32_t*)(in + offset), (uint16_t)chunk,
						(uint32_t*)(out + offset),
						STM32_AES_TIMEOUT);
			}

			offset += chunk;
		}

		/* 2. Partial tail (<16B): HAL reads/writes uint32_t* words, so zero-padded staging prevents OOB access. */
		if(status == HAL_OK && partial != 0U) {
			uint32_t partialBlock[4] = {0};
			XMEMCPY(partialBlock, in + blocksLen, partial);

			if(enc != 0) {
				status = HAL_CRYP_Encrypt(hcryp, partialBlock, (uint16_t)partial, partialBlock,
				STM32_AES_TIMEOUT);
			} else {
				status = HAL_CRYP_Decrypt(hcryp, partialBlock, (uint16_t)partial, partialBlock,
				STM32_AES_TIMEOUT);
			}

			if(status == HAL_OK) {
				XMEMCPY(out + blocksLen, partialBlock, partial);
				ForceZero(partialBlock, sizeof(partialBlock));
			}
		}
	}

	if(status == HAL_OK)
		status = HAL_CRYPEx_AESGCM_GenerateAuthTAG(hcryp, tag, STM32_AES_TIMEOUT);

	if(status != HAL_OK) {
		/* Reset AES peripheral state and flags on failure so subsequent calls do not hang in BUSY/error state. */
		HAL_CRYP_DeInit(hcryp);
		hcryp->Init.pKey = NULL;
		hcryp->Init.pInitVect = NULL;
		hcryp->Init.Header = NULL;
		hcryp->Init.HeaderSize = 0U;
		HAL_CRYP_Init(hcryp);
		ret = WC_HW_E;
	}

	if(status == HAL_OK) {
		/* STM32 AES only computes the GCM tag; decrypt must verify it explicitly in constant time. */
		if(enc != 0)
			XMEMCPY(authTagOut, tag, authTagSz);
		else {
			if(ConstantCompare(tagExpected, (const byte*)tag, (int)authTagSz) != 0)
				ret = AES_GCM_AUTH_E;
		}

	}

	/* Wipe temporary key/tag copies from the stack before returning. */
	hcryp->Init.pKey = NULL;
	hcryp->Init.pInitVect = NULL;
	hcryp->Init.Header = NULL;
	ForceZero(keyWords, sizeof(keyWords));
	ForceZero(tag, sizeof(tag));
	return ret;
}
