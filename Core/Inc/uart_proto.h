/*
 * uart_proto.h
 *
 *  Created on: 7 gru 2026
 *      Author: hugo2080
 */

#ifndef INC_UART_PROTO_H_
#define INC_UART_PROTO_H_

#include <stddef.h>
#include <stdint.h>

/**
 * @brief  Reset protocol buffers and arm USART1 Receive-to-Idle DMA reception.
 */
void uart_proto_init(void);

/**
 * @brief  Drain received UART bytes, verify CRC-32 command frames, and dispatch handlers.
 * @note   Must be called repeatedly from the main loop; crypto work executes in thread context.
 *         Protocol framing: host sends "<CMD>|<CRC32_HEX8>\n", MCU replies "@<JSON>|<CRC32_HEX8>\n".
 * @param  ptBuf    4-byte aligned shared input/output buffer passed to tests and benchmarks.
 * @param  workBuf  4-byte aligned shared scratch buffer passed to tests and benchmarks.
 * @param  bufCap   Capacity in bytes of each caller-provided buffer.
 */
void uart_proto_poll(uint8_t *ptBuf, uint8_t *workBuf, size_t bufCap);

#endif /* INC_UART_PROTO_H_ */
