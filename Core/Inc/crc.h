/* USER CODE BEGIN Header */
/**
  ******************************************************************************
  * @file    crc.h
  * @brief   This file contains all the function prototypes for
  *          the crc.c file
  ******************************************************************************
  * @attention
  *
  * Copyright (c) 2026 STMicroelectronics.
  * All rights reserved.
  *
  * This software is licensed under terms that can be found in the LICENSE file
  * in the root directory of this software component.
  * If no LICENSE file comes with this software, it is provided AS-IS.
  *
  ******************************************************************************
  */
/* USER CODE END Header */
/* Define to prevent recursive inclusion -------------------------------------*/
#ifndef __CRC_H__
#define __CRC_H__

#ifdef __cplusplus
extern "C" {
#endif

/* Includes ------------------------------------------------------------------*/
#include "main.h"

/* USER CODE BEGIN Includes */
#include <stddef.h>
#include <stdint.h>
/* USER CODE END Includes */

extern CRC_HandleTypeDef hcrc;

/* USER CODE BEGIN Private defines */

/* USER CODE END Private defines */

void MX_CRC_Init(void);

/* USER CODE BEGIN Prototypes */
/**
 * @brief  Compute IEEE 802.3 CRC-32 (matching zlib.crc32) using STM32 HW CRC unit.
 * @note   Requires MX_CRC_Init() configuration: byte input/output bit reversal and BYTES format.
 * @param  data  Pointer to input bytes (may be unaligned; NULL allowed only when len == 0).
 * @param  len   Number of input bytes.
 * @return 32-bit CRC checksum after final XOROUT (0x00000000 for empty input).
 */
uint32_t crc32_ieee_hw(const uint8_t *data, size_t len);
/* USER CODE END Prototypes */

#ifdef __cplusplus
}
#endif

#endif /* __CRC_H__ */

