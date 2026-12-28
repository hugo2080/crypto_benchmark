/* USER CODE BEGIN Header */
/**
  ******************************************************************************
  * @file    adc.c
  * @brief   This file provides code for the configuration
  *          of the ADC instances.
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
#include "adc.h"

/* USER CODE BEGIN 0 */

/* USER CODE END 0 */

ADC_HandleTypeDef hadc1;

/* ADC1 init function */
void MX_ADC1_Init(void)
{

  /* USER CODE BEGIN ADC1_Init 0 */

  /* USER CODE END ADC1_Init 0 */

  ADC_MultiModeTypeDef MultiMode = {0};
  ADC_ChannelConfTypeDef sConfig = {0};

  /* USER CODE BEGIN ADC1_Init 1 */

  /* USER CODE END ADC1_Init 1 */

  /** Common config
  */
  hadc1.Instance = ADC1;
  hadc1.Init.Resolution = ADC_RESOLUTION_12B;
  hadc1.Init.GainCompensation = 0;
  hadc1.Init.ScanConvMode = ADC_SCAN_ENABLE;
  hadc1.Init.EOCSelection = ADC_EOC_SINGLE_CONV;
  hadc1.Init.LowPowerAutoWait = DISABLE;
  hadc1.Init.ContinuousConvMode = DISABLE;
  hadc1.Init.NbrOfConversion = 2;
  hadc1.Init.DiscontinuousConvMode = DISABLE;
  hadc1.Init.ExternalTrigConv = ADC_SOFTWARE_START;
  hadc1.Init.ExternalTrigConvEdge = ADC_EXTERNALTRIGCONVEDGE_NONE;
  hadc1.Init.Overrun = ADC_OVR_DATA_PRESERVED;
  hadc1.Init.LeftBitShift = ADC_LEFTBITSHIFT_NONE;
  hadc1.Init.ConversionDataManagement = ADC_CONVERSIONDATA_DR;
  hadc1.Init.OversamplingMode = DISABLE;
  if (HAL_ADC_Init(&hadc1) != HAL_OK)
  {
    Error_Handler();
  }

  /** Configure the ADC multi-mode
  */
  MultiMode.Mode = ADC_MODE_INDEPENDENT;
  if (HAL_ADCEx_MultiModeConfigChannel(&hadc1, &MultiMode) != HAL_OK)
  {
    Error_Handler();
  }

  /** Configure Regular Channel
  */
  sConfig.Channel = ADC_CHANNEL_TEMPSENSOR;
  sConfig.Rank = ADC_REGULAR_RANK_1;
  sConfig.SamplingTime = ADC_SAMPLETIME_1499CYCLES_5;
  sConfig.OffsetNumber = ADC_OFFSET_NONE;
  sConfig.Offset = 0;
  if (HAL_ADC_ConfigChannel(&hadc1, &sConfig) != HAL_OK)
  {
    Error_Handler();
  }

  /** Configure Regular Channel
  */
  sConfig.Channel = ADC_CHANNEL_VREFINT;
  sConfig.Rank = ADC_REGULAR_RANK_2;
  if (HAL_ADC_ConfigChannel(&hadc1, &sConfig) != HAL_OK)
  {
    Error_Handler();
  }
  /* USER CODE BEGIN ADC1_Init 2 */
  /* Ensure both internal channels use >= 13 us sampling (1499.5 / 24 MHz = 62.5 us)
   * and guarantee Rank 2 samples VREFINT even if CubeMX left Rank 2 on TEMPSENSOR. */
  sConfig.Channel = ADC_CHANNEL_TEMPSENSOR;
  sConfig.Rank = ADC_REGULAR_RANK_1;
  sConfig.SamplingTime = ADC_SAMPLETIME_1499CYCLES_5;
  sConfig.OffsetNumber = ADC_OFFSET_NONE;
  sConfig.Offset = 0;
  if (HAL_ADC_ConfigChannel(&hadc1, &sConfig) != HAL_OK)
  {
    Error_Handler();
  }

  sConfig.Channel = ADC_CHANNEL_VREFINT;
  sConfig.Rank = ADC_REGULAR_RANK_2;
  sConfig.SamplingTime = ADC_SAMPLETIME_1499CYCLES_5;
  if (HAL_ADC_ConfigChannel(&hadc1, &sConfig) != HAL_OK)
  {
    Error_Handler();
  }

  if (HAL_ADCEx_Calibration_Start(&hadc1, ADC_SINGLE_ENDED) != HAL_OK)
  {
    Error_Handler();
  }
  /* USER CODE END ADC1_Init 2 */

}

void HAL_ADC_MspInit(ADC_HandleTypeDef* adcHandle)
{

  RCC_PeriphCLKInitTypeDef PeriphClkInit = {0};
  if(adcHandle->Instance==ADC1)
  {
  /* USER CODE BEGIN ADC1_MspInit 0 */

  /* USER CODE END ADC1_MspInit 0 */

  /** Initializes the peripherals clock
  */
    PeriphClkInit.PeriphClockSelection = RCC_PERIPHCLK_ADCDAC;
    PeriphClkInit.AdcDacClockSelection = RCC_ADCDACCLKSOURCE_HCLK;
    PeriphClkInit.AdcDacClockDivider = RCC_ADCDACCLK_DIV4;
    if (HAL_RCCEx_PeriphCLKConfig(&PeriphClkInit) != HAL_OK)
    {
      Error_Handler();
    }

    /* ADC1 clock enable */
    __HAL_RCC_ADC12_CLK_ENABLE();
  /* USER CODE BEGIN ADC1_MspInit 1 */

  /* USER CODE END ADC1_MspInit 1 */
  }
}

void HAL_ADC_MspDeInit(ADC_HandleTypeDef* adcHandle)
{

  if(adcHandle->Instance==ADC1)
  {
  /* USER CODE BEGIN ADC1_MspDeInit 0 */

  /* USER CODE END ADC1_MspDeInit 0 */
    /* Peripheral clock disable */
    __HAL_RCC_ADC12_CLK_DISABLE();
  /* USER CODE BEGIN ADC1_MspDeInit 1 */

  /* USER CODE END ADC1_MspDeInit 1 */
  }
}

/* USER CODE BEGIN 1 */
#define ADC_VSENSE_AVG_SAMPLES 4U

int adc_read_vsense(int32_t *tempC_x10, uint32_t *vddaMv, uint16_t *rawTemp, uint16_t *rawVref)
{
  if (tempC_x10 == NULL || vddaMv == NULL || rawTemp == NULL || rawVref == NULL)
  {
    return -1;
  }

  uint32_t sumTemp = 0U;
  uint32_t sumVref = 0U;

  for (uint32_t i = 0U; i < ADC_VSENSE_AVG_SAMPLES; ++i)
  {
    if (HAL_ADC_Start(&hadc1) != HAL_OK)
    {
      return -1;
    }

    if (HAL_ADC_PollForConversion(&hadc1, 50U) != HAL_OK)
    {
      (void)HAL_ADC_Stop(&hadc1);
      return -1;
    }
    sumTemp += HAL_ADC_GetValue(&hadc1);

    if (HAL_ADC_PollForConversion(&hadc1, 50U) != HAL_OK)
    {
      (void)HAL_ADC_Stop(&hadc1);
      return -1;
    }
    sumVref += HAL_ADC_GetValue(&hadc1);

    (void)HAL_ADC_Stop(&hadc1);
  }

  uint16_t avgTemp = (uint16_t)(sumTemp / ADC_VSENSE_AVG_SAMPLES);
  uint16_t avgVref = (uint16_t)(sumVref / ADC_VSENSE_AVG_SAMPLES);

  uint32_t vdda = (avgVref > 0U)
      ? __LL_ADC_CALC_VREFANALOG_VOLTAGE(avgVref, ADC_RESOLUTION_12B)
      : TEMPSENSOR_CAL_VREF;

  int32_t cal1 = (int32_t)(*TEMPSENSOR_CAL1_ADDR);
  int32_t cal2 = (int32_t)(*TEMPSENSOR_CAL2_ADDR);
  int32_t temp_x10 = 0;

  if (cal2 != cal1)
  {
    int32_t ts_norm = (int32_t)(((int64_t)avgTemp * (int64_t)vdda) / (int64_t)TEMPSENSOR_CAL_VREF);
    temp_x10 = (((ts_norm - cal1) * (int32_t)(TEMPSENSOR_CAL2_TEMP - TEMPSENSOR_CAL1_TEMP) * 10L)
        / (cal2 - cal1)) + (int32_t)(TEMPSENSOR_CAL1_TEMP * 10L);
  }
  else
  {
    temp_x10 = __LL_ADC_CALC_TEMPERATURE(vdda, avgTemp, ADC_RESOLUTION_12B) * 10L;
  }

  *tempC_x10 = temp_x10;
  *vddaMv = vdda;
  *rawTemp = avgTemp;
  *rawVref = avgVref;
  return 0;
}
/* USER CODE END 1 */

