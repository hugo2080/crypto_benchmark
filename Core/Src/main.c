/* USER CODE BEGIN Header */
/**
 ******************************************************************************
 * @file           : main.c
 * @brief          : Main program body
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
/* Includes ------------------------------------------------------------------*/
#include "main.h"
#include "aes.h"
#include "gpdma.h"
#include "icache.h"
#include "rng.h"
#include "tim.h"
#include "usart.h"
#include "gpio.h"

/* Private includes ----------------------------------------------------------*/
/* USER CODE BEGIN Includes */
#include <stdio.h>
#include "bench_timer.h"
#include "hw_crypto_cb.h"
#include <string.h>  // (memcmp, memset)
#include <wolfssl/wolfcrypt/wc_port.h> // (wolfCrypt_Init)
#include <wolfssl/wolfcrypt/aes.h> // (Aes, wc_AesInit, wc_AesGcm*, wc_AesFree)
#include <wolfssl/wolfcrypt/error-crypt.h> // (AES_GCM_AUTH_E)
/* USER CODE END Includes */

/* Private typedef -----------------------------------------------------------*/
/* USER CODE BEGIN PTD */

/* USER CODE END PTD */

/* Private define ------------------------------------------------------------*/
/* USER CODE BEGIN PD */

/* USER CODE END PD */

/* Private macro -------------------------------------------------------------*/
/* USER CODE BEGIN PM */

/* USER CODE END PM */

/* Private variables ---------------------------------------------------------*/

/* USER CODE BEGIN PV */
static __attribute__((aligned(4)))uint8_t test_pt[65540]; // explicit input
static __attribute__((aligned(4)))uint8_t test_work[65540]; // ciphertext/decryption result
static __attribute__((aligned(4)))uint8_t test_aad[128]; // additional authentication data (AAD)
/* USER CODE END PV */

/* Private function prototypes -----------------------------------------------*/
void SystemClock_Config(void);
/* USER CODE BEGIN PFP */
static void run_cb_tests(void);
/* USER CODE END PFP */

/* Private user code ---------------------------------------------------------*/
/* USER CODE BEGIN 0 */
int __io_putchar(int ch) {
	if(ch == '\n') {
		uint8_t ch2 = '\r';
		HAL_UART_Transmit(&huart1, &ch2, 1, HAL_MAX_DELAY);
	}
	HAL_UART_Transmit(&huart1, (uint8_t*)&ch, 1, HAL_MAX_DELAY);
	return ch;
}
/* USER CODE END 0 */

/**
 * @brief  The application entry point.
 * @retval int
 */
int main(void) {

	/* USER CODE BEGIN 1 */

	/* USER CODE END 1 */

	/* MCU Configuration--------------------------------------------------------*/

	/* Reset of all peripherals, Initializes the Flash interface and the Systick. */
	HAL_Init();

	/* USER CODE BEGIN Init */

	/* USER CODE END Init */

	/* Configure the system clock */
	SystemClock_Config();

	/* USER CODE BEGIN SysInit */

	/* USER CODE END SysInit */

	/* Initialize all configured peripherals */
	MX_GPIO_Init();
	MX_GPDMA1_Init();
	MX_USART1_UART_Init();
	MX_AES_Init();
	MX_ICACHE_Init();
	MX_RNG_Init();
	MX_TIM2_Init();
	/* USER CODE BEGIN 2 */
	setvbuf(stdout, NULL, _IONBF, 0);
	bench_timer_init();

	int wcRet = wolfCrypt_Init();
	if(wcRet != 0) {
		printf("wolfCrypt_Init error: %d\n", wcRet);
		Error_Handler();
	}

	wcRet = wc_CryptoCb_RegisterDevice(STM32_HW_DEVID, stm32_hw_crypto_cb, &hcryp);
	if(wcRet != 0) {
		printf("wc_CryptoCb_RegisterDevice error: %d\n", wcRet);
		Error_Handler();
	}

	run_cb_tests();
	/* USER CODE END 2 */

	/* Infinite loop */
	/* USER CODE BEGIN WHILE */
	while(1) {

	}
	/* USER CODE END WHILE */

	/* USER CODE BEGIN 3 */

	/* USER CODE END 3 */
}

/**
 * @brief System Clock Configuration
 * @retval None
 */
void SystemClock_Config(void) {
	RCC_OscInitTypeDef RCC_OscInitStruct = { 0 };
	RCC_ClkInitTypeDef RCC_ClkInitStruct = { 0 };

	/** Configure the System Power Supply
	 */
	if(HAL_PWREx_ConfigSupply(PWR_SMPS_SUPPLY) != HAL_OK) {
		Error_Handler();
	}

	/** Enable Epod Booster
	 */
	if(HAL_RCCEx_EpodBoosterClkConfig(RCC_EPODBOOSTER_SOURCE_MSIS, RCC_EPODBOOSTER_DIV1)
			!= HAL_OK) {
		Error_Handler();
	}
	if(HAL_PWREx_EnableEpodBooster() != HAL_OK) {
		Error_Handler();
	}

	/** Configure the main internal regulator output voltage
	 */
	if(HAL_PWREx_ControlVoltageScaling(PWR_REGULATOR_VOLTAGE_SCALE1) != HAL_OK) {
		Error_Handler();
	}

	/** Set Flash latency before increasing MSIS
	 */
	__HAL_FLASH_SET_LATENCY(FLASH_LATENCY_2);

	/** Initializes the CPU, AHB and APB buses clocks
	 */
	RCC_OscInitStruct.OscillatorType = RCC_OSCILLATORTYPE_HSI48 | RCC_OSCILLATORTYPE_MSIS;
	RCC_OscInitStruct.HSI48State = RCC_HSI48_ON;
	RCC_OscInitStruct.MSISState = RCC_MSI_ON;
	RCC_OscInitStruct.MSISSource = RCC_MSI_RC0;
	RCC_OscInitStruct.MSISDiv = RCC_MSI_DIV1;
	if(HAL_RCC_OscConfig(&RCC_OscInitStruct) != HAL_OK) {
		Error_Handler();
	}

	/** Initializes the CPU, AHB and APB buses clocks
	 */
	RCC_ClkInitStruct.ClockType = RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_SYSCLK | RCC_CLOCKTYPE_PCLK1
			| RCC_CLOCKTYPE_PCLK2 | RCC_CLOCKTYPE_PCLK3;
	RCC_ClkInitStruct.SYSCLKSource = RCC_SYSCLKSOURCE_MSIS;
	RCC_ClkInitStruct.AHBCLKDivider = RCC_SYSCLK_DIV1;
	RCC_ClkInitStruct.APB1CLKDivider = RCC_HCLK_DIV1;
	RCC_ClkInitStruct.APB2CLKDivider = RCC_HCLK_DIV1;
	RCC_ClkInitStruct.APB3CLKDivider = RCC_HCLK_DIV1;

	if(HAL_RCC_ClockConfig(&RCC_ClkInitStruct, FLASH_LATENCY_2) != HAL_OK) {
		Error_Handler();
	}
}

/* USER CODE BEGIN 4 */
static uint32_t fnv1a_32(const uint8_t *data, size_t len) {
	uint32_t h = 2166136261u;
	for(size_t i = 0; i < len; ++i) {
		h ^= data[i];
		h *= 16777619u;
	}
	return h;
}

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

static int test_gcm_crosscheck(const char *name, const uint8_t *key, word32 keyLen,
		const uint8_t *iv, word32 ivSz, const uint8_t *aad, word32 aadSz, word32 sz, word32 tagSz) {
	const uint8_t *ptPtr = (sz > 0U) ? test_pt : NULL;
	uint8_t *workPtr = (sz > 0U) ? test_work : NULL;
	uint8_t tagSw[16] = { 0 };
	uint8_t tagHw[16] = { 0 };
	uint32_t cycSwEnc = 0U, cycHwEnc = 0U, cycHwDec = 0U;

	/* 1. SW szyfruje */
	int ret = run_gcm_once(INVALID_DEVID, 1, key, keyLen, iv, ivSz, aad, aadSz, ptPtr, workPtr, sz,
			tagSw, tagSz, &cycSwEnc);
	if(ret != 0) {
		printf("[FAIL] %s: SW enc ret=%d\n", name, ret);
		return -1;
	}
	uint32_t hashSw = fnv1a_32(workPtr, sz);

	/* 2. HW odszyfrowuje to, co zaszyfrowal SW */
	ret = run_gcm_once(STM32_HW_DEVID, 0, key, keyLen, iv, ivSz, aad, aadSz, workPtr, workPtr, sz,
			tagSw, tagSz, &cycHwDec);
	if(ret != 0 || (sz > 0U && memcmp(workPtr, ptPtr, sz) != 0)) {
		printf("[FAIL] %s: HW dec (SW->HW) ret=%d\n", name, ret);
		return -1;
	}

	/* Zabrudz bufor przed szyfrowaniem HW, zeby miec pewnosc ze wynik jest swiezy */
	if(sz > 0U) {
		memset(workPtr, 0xAA, sz);
	}

	/* 3. HW szyfruje i porownuje szyfrogram (hash) + tag z SW */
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

	/* 4. SW odszyfrowuje to, co zaszyfrowal HW */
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

static int test_gcm_neg_and_fallback(const uint8_t *key, const uint8_t *iv) {
	uint8_t tag[16] = { 0 };
	const word32 sz = 32U;

	/* Przygotuj poprawny szyfrogram i tag przez HW */
	int ret = run_gcm_once(STM32_HW_DEVID, 1, key, 16U, iv, 12U, test_aad, 16U, test_pt, test_work,
			sz, tag, 16U, NULL);
	if(ret != 0) {
		printf("[FAIL] neg setup ret=%d\n", ret);
		return -1;
	}

	/* 1. Uszkodzony tag -> musi zwrocic AES_GCM_AUTH_E */
	tag[0] ^= 0x01U;
	ret = run_gcm_once(STM32_HW_DEVID, 0, key, 16U, iv, 12U, test_aad, 16U, test_work, test_work,
			sz, tag, 16U, NULL);
	if(ret != AES_GCM_AUTH_E) {
		printf("[FAIL] bad tag: expected %d, got %d\n", AES_GCM_AUTH_E, ret);
		return -1;
	}
	tag[0] ^= 0x01U; /* przywroc tag */

	/* 2. Uszkodzony szyfrogram -> tez musi zwrocic AES_GCM_AUTH_E */
	test_work[0] ^= 0x01U;
	ret = run_gcm_once(STM32_HW_DEVID, 0, key, 16U, iv, 12U, test_aad, 16U, test_work, test_work,
			sz, tag, 16U, NULL);
	if(ret != AES_GCM_AUTH_E) {
		printf("[FAIL] bad ct: expected %d, got %d\n", AES_GCM_AUTH_E, ret);
		return -1;
	}
	printf("[PASS] negative auth checks (AES_GCM_AUTH_E=%d)\n", AES_GCM_AUTH_E);

	/* 3. Fallback: niestandardowy IV (ivSz=8) przy STM32_HW_DEVID -> ma pojsc w SW */
	ret = run_gcm_once(STM32_HW_DEVID, 1, key, 16U, iv, 8U, test_aad, 16U, test_pt, test_work, sz,
			tag, 16U, NULL);
	if(ret == 0) {
		ret = run_gcm_once(STM32_HW_DEVID, 0, key, 16U, iv, 8U, test_aad, 16U, test_work, test_work,
				sz, tag, 16U, NULL);
	}
	if(ret != 0 || memcmp(test_work, test_pt, sz) != 0) {
		printf("[FAIL] fallback ivSz=8 ret=%d\n", ret);
		return -1;
	}

	/* 4. Fallback: AES-192 (keyLen=24) przy STM32_HW_DEVID -> ma pojsc w SW */
	ret = run_gcm_once(STM32_HW_DEVID, 1, key, 24U, iv, 12U, test_aad, 16U, test_pt, test_work, sz,
			tag, 16U, NULL);
	if(ret == 0) {
		ret = run_gcm_once(STM32_HW_DEVID, 0, key, 24U, iv, 12U, test_aad, 16U, test_work,
				test_work, sz, tag, 16U, NULL);
	}
	if(ret != 0 || memcmp(test_work, test_pt, sz) != 0) {
		printf("[FAIL] fallback AES-192 ret=%d\n", ret);
		return -1;
	}

	printf("[PASS] fallback to SW (ivSz=8 & AES-192)\n");
	return 0;
}

static void run_cb_tests(void) {
	static const uint8_t key256[32] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
			0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
			0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F };
	static const uint8_t iv[12] = { 0xCA, 0xFE, 0xBA, 0xBE, 0xFA, 0xCE, 0xDB, 0xAD, 0xDE, 0xCA,
			0xF8, 0x88 };

	for(size_t i = 0; i < sizeof(test_pt); ++i) {
		test_pt[i] = (uint8_t)(i * 31u + 7u);
	}
	for(size_t i = 0; i < sizeof(test_aad); ++i) {
		test_aad[i] = (uint8_t)(i ^ 0x5Au);
	}

	int fail = 0;
	printf("\n=== HW CryptoCB AES-GCM tests ===\n");

	fail |= test_gcm_crosscheck("AES128 partial", key256, 16U, iv, 12U, test_aad, 16U, 37U, 16U);
	fail |= test_gcm_crosscheck("AES256 partial", key256, 32U, iv, 12U, test_aad, 16U, 37U, 16U);
	fail |= test_gcm_crosscheck("AES128 GMAC sz=0", key256, 16U, iv, 12U, test_aad, 16U, 0U, 16U);
	fail |= test_gcm_crosscheck("AES128 AAD=13", key256, 16U, iv, 12U, test_aad, 13U, 32U, 12U);
	fail |= test_gcm_crosscheck("AES128 AAD unal", key256, 16U, iv, 12U, test_aad + 1, 16U, 32U,
			16U);
	fail |= test_gcm_crosscheck("AES128 AAD=128", key256, 16U, iv, 12U, test_aad, 128U, 32U, 16U);
	fail |= test_gcm_crosscheck("AES128 65536B", key256, 16U, iv, 12U, test_aad, 16U, 65536U, 16U);
	fail |= test_gcm_crosscheck("AES256 65537B", key256, 32U, iv, 12U, test_aad, 16U, 65537U, 16U);
	fail |= test_gcm_neg_and_fallback(key256, iv);

	printf("=== RESULT: %s ===\n", (fail == 0) ? "ALL PASSED" : "FAILED");
}
/* USER CODE END 4 */

/**
 * @brief  This function is executed in case of error occurrence.
 * @param None
 * @retval None
 */
void Error_Handler(void) {
	/* USER CODE BEGIN Error_Handler_Debug */
	/* User can add his own implementation to report the HAL error return state */
	__disable_irq();
	while(1) {
	}
	/* USER CODE END Error_Handler_Debug */
}
#ifdef USE_FULL_ASSERT
/**
  * @brief  Reports the name of the source file and the source line number
  *         where the assert_param error has occurred.
  * @param  file: pointer to the source file name
  * @param  line: assert_param error line source number
  * @retval None
  */
void assert_failed(uint8_t *file, uint32_t line)
{
  /* USER CODE BEGIN 6 */
  /* User can add his own implementation to report the file name and line number,
     ex: printf("Wrong parameters value: file %s on line %d\r\n", file, line) */
  /* USER CODE END 6 */
}
#endif /* USE_FULL_ASSERT */
