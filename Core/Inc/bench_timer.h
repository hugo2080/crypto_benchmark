/*
 * bench_timer.h
 *
 *  Created on: 2 gru 2026
 *      Author: hugo2080
 */

#ifndef INC_BENCH_TIMER_H_
#define INC_BENCH_TIMER_H_

#include <stdint.h>

/* Set to 1 to execute timing-critical measurement code from SRAM (.RamFunc) to avoid Flash wait-states. */
#ifndef BENCH_USE_RAMFUNC
#define BENCH_USE_RAMFUNC 1
#endif

#if BENCH_USE_RAMFUNC
#define BENCH_RAMFUNC __attribute__((section(".RamFunc"), noinline))
#else
#define BENCH_RAMFUNC __attribute__((noinline))
#endif

#include "main.h"
#include "tim.h"

/**
 * @brief  Enable Cortex-M33 DWT cycle counter (96 MHz), start TIM2 (1 MHz),
 *         and calibrate empty DWT start/stop measurement overhead.
 */
void bench_timer_init(void);

/**
 * @brief  Read current 32-bit CPU cycle counter with instruction/data pipeline barriers.
 * @return Current DWT->CYCCNT value.
 */
BENCH_RAMFUNC uint32_t bench_timer_DWT_read(void);

/**
 * @brief  Read current 32-bit TIM2 counter running at 1 MHz (1 us resolution).
 * @return Current TIM2->CNT value in microseconds.
 */
uint32_t bench_timer_TIM2_read(void);

/**
 * @brief  Measure and store minimum empty DWT read-pair overhead under disabled interrupts.
 * @param  samples  Number of calibration iterations (clamped to >= 1).
 * @return Calibrated empty measurement overhead in CPU cycles.
 */
BENCH_RAMFUNC uint32_t bench_timer_calibrate_dwt(uint32_t samples);

/**
 * @brief  Return the last calibrated empty DWT measurement overhead in CPU cycles.
 * @return Empty DWT measurement overhead in cycles.
 */
uint32_t bench_timer_get_dwt_overhead(void);

#endif /* INC_BENCH_TIMER_H_ */
