/*
 * bench_timer.c
 *
 *  Created on: 2 gru 2026
 *      Author: hugo2080
 */

#include "bench_timer.h"
#include <stdio.h>

void bench_timer_init(void) {
	DCB->DEMCR |= DCB_DEMCR_TRCENA_Msk; // enable trace/debug module

	if((DWT->CTRL & DWT_CTRL_NOCYCCNT_Msk) != 0U) {
		printf("CYCCNT missing!");
		return;
	}

	DWT->CYCCNT = 0;
	DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk; // enable cycle counting
	HAL_TIM_Base_Start(&htim2); // enable TIM2
}

uint32_t bench_timer_DWT_read(void) {
	__DSB();
	__ISB();
	return (uint32_t)DWT->CYCCNT;
}

uint32_t bench_timer_TIM2_read(void) {
	return (uint32_t)__HAL_TIM_GET_COUNTER(&htim2);
}
