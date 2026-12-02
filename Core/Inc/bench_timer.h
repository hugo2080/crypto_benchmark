/*
 * bench_timer.h
 *
 *  Created on: 2 gru 2026
 *      Author: hugo2080
 */

#ifndef INC_BENCH_TIMER_H_
#define INC_BENCH_TIMER_H_

#include "main.h"
#include "tim.h"

void bench_timer_init(void);

uint32_t bench_timer_DWT_read(void);

uint32_t bench_timer_TIM2_read(void);

#endif /* INC_BENCH_TIMER_H_ */
