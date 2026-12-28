/* USER CODE BEGIN Header */
/**
  ******************************************************************************
  * @file    adc.h
  * @brief   This file contains all the function prototypes for
  *          the adc.c file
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
#ifndef __ADC_H__
#define __ADC_H__

#ifdef __cplusplus
extern "C" {
#endif

/* Includes ------------------------------------------------------------------*/
#include "main.h"

/* USER CODE BEGIN Includes */

/* USER CODE END Includes */

extern ADC_HandleTypeDef hadc1;

/* USER CODE BEGIN Private defines */

/* USER CODE END Private defines */

void MX_ADC1_Init(void);

/* USER CODE BEGIN Prototypes */
/**
 * @brief  Read internal temperature sensor (Vsense) compensated with VREFINT.
 * @param  tempC_x10  Output die temperature in tenths of degC (e.g. 274 => 27.4 C).
 * @param  vddaMv     Output measured VDDA supply voltage in millivolts.
 * @param  rawTemp    Output averaged 12-bit raw ADC reading of Vsense.
 * @param  rawVref    Output averaged 12-bit raw ADC reading of VREFINT.
 * @return 0 on success, -1 on ADC error or timeout.
 */
int adc_read_vsense(int32_t *tempC_x10, uint32_t *vddaMv, uint16_t *rawTemp, uint16_t *rawVref);
/* USER CODE END Prototypes */

#ifdef __cplusplus
}
#endif

#endif /* __ADC_H__ */

