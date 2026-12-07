/*
 * bench_timer.c
 *
 *  Created on: 2 gru 2026
 *      Author: hugo2080
 */

#include "bench_timer.h"
#include <stdint.h>
#include <stdio.h>

/* Minimum cycle cost of an empty start/stop DWT read pair measured during calibration. */
static uint32_t s_dwt_overhead = 0U;

void bench_timer_init(void) {
	/* DCB->DEMCR replaces deprecated CoreDebug->DEMCR on Cortex-M33 (ARMv8-M). */
	DCB->DEMCR |= DCB_DEMCR_TRCENA_Msk; // enable trace/debug module

	if((DWT->CTRL & DWT_CTRL_NOCYCCNT_Msk) != 0U) {
		printf("CYCCNT missing!");
		return;
	}

	DWT->CYCCNT = 0U;
	DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk; // enable cycle counting
	HAL_TIM_Base_Start(&htim2); // enable TIM2 (1 MHz microsecond timebase)
	(void)bench_timer_calibrate_dwt(64U);
}

BENCH_RAMFUNC uint32_t bench_timer_DWT_read(void) {
	/* Flush memory ops and pipeline so CYCCNT reflects exact boundary instruction timing. */
	__DSB();
	__ISB();
	return (uint32_t)DWT->CYCCNT;
}

uint32_t bench_timer_TIM2_read(void) {
	return (uint32_t)__HAL_TIM_GET_COUNTER(&htim2);
}

BENCH_RAMFUNC uint32_t bench_timer_calibrate_dwt(uint32_t samples) {
	if(samples == 0) {
		samples = 1;
	}

	/* Save current interrupt mask (PRIMASK) and disable IRQs during calibration. */
	uint32_t primask = __get_PRIMASK();
	__disable_irq();

	/* Pipeline barriers ensure IRQ masking takes effect before cycle reads. */
	__DSB();
	__ISB();

	uint32_t min_cycles = UINT32_MAX;
	uint32_t t0, t1;

	/* 1. Warm-up pass to prime instruction cache and prefetcher. */
	for(uint32_t i = 0; i < 8; i++) {
		t0 = bench_timer_DWT_read();
		__asm__ volatile("" ::: "memory");
		t1 = bench_timer_DWT_read();
		(void)t0;
		(void)t1;
	}

	/* 2. Measurement loop for empty start/stop read-pair overhead. */
	for(uint32_t i = 0; i < samples; i++) {
		t0 = bench_timer_DWT_read();
		__asm__ volatile("" ::: "memory");
		t1 = bench_timer_DWT_read();

		/* Unsigned subtraction naturally handles 32-bit counter wrap-around. */
		/* Use the minimum (not average) so cache jitter does not inflate overhead and cause underflow. */
		uint32_t diff = t1 - t0;
		if(diff < min_cycles) {
			min_cycles = diff;
		}
	}

	/* Restore previous interrupt state instead of unconditionally enabling IRQs. */
	__DSB();
	__ISB();
	__set_PRIMASK(primask);

	s_dwt_overhead = min_cycles;
	return s_dwt_overhead;
}

uint32_t bench_timer_get_dwt_overhead(void) {
	return s_dwt_overhead;
}
