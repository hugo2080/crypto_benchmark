/*
 * hw_crypto_cb.h
 *
 *  Created on: 2 gru 2026
 *      Author: hugo2080
 */

#ifndef INC_HW_CRYPTO_CB_H_
#define INC_HW_CRYPTO_CB_H_

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/cryptocb.h>

/* Hardware device ID passed to wc_AesInit() to route AES-GCM to STM32 AES. */
#define STM32_HW_DEVID 1

/**
 * @brief  wolfCrypt CryptoCB callback offloading AES-128/256-GCM to STM32 AES.
 * @param  devId  Device ID registered via wc_CryptoCb_RegisterDevice().
 * @param  info   Operation descriptor populated by wolfCrypt.
 * @param  ctx    Pointer to initialized HAL CRYP_HandleTypeDef (&hcryp).
 * @return 0 on success, AES_GCM_AUTH_E on tag mismatch, CRYPTOCB_UNAVAILABLE
 *         when unsupported (triggers SW fallback), or wolfCrypt error code.
 */
int stm32_hw_crypto_cb(int devId, wc_CryptoInfo *info, void *ctx);

#endif /* INC_HW_CRYPTO_CB_H_ */
