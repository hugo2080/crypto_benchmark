/*
 * uart_proto.c
 *
 *  Created on: 7 gru 2026
 *      Author: hugo2080
 */

#include "uart_proto.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "adc.h"
#include "aes.h"
#include "bench_timer.h"
#include "crc.h"
#include "crypto_bench.h"
#include "crypto_tests.h"
#include "hw_crypto_cb.h"
#include "rng.h"
#include "usart.h"
#include "user_settings.h"

#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>

#define RX_DMA_SZ     128U
#define RX_RING_SZ    256U
#define CMD_LINE_SZ   256U
#define TX_JSON_SZ    1024U
#define CRC32_HEX_LEN 8U

#define DEMO_IV_SZ    12U
#define DEMO_TAG_SZ   16U
#define DEMO_MAX_PT   96U
#define DEMO_MAX_AAD  48U

static uint32_t s_demo_seq = 0U;

/* DMA fills dmaRxBuf until IDLE/TC; ISR pushes bytes into rxRing for main-loop line assembly. */
static uint8_t dmaRxBuf[RX_DMA_SZ];
static uint8_t rxRing[RX_RING_SZ];
static volatile uint16_t rxHead = 0U;
static volatile uint16_t rxTail = 0U;

static char cmdLine[CMD_LINE_SZ];
static uint16_t cmdIdx = 0U;
static uint8_t cmdOverflow = 0U;

static void start_uart_dma_rx(void) {
	if(HAL_UARTEx_ReceiveToIdle_DMA(&huart1, dmaRxBuf, sizeof(dmaRxBuf)) == HAL_OK) {
		/* Disable Half-Transfer IRQ because DMA_NORMAL remains active until IDLE or TC. */
		__HAL_DMA_DISABLE_IT(huart1.hdmarx, DMA_IT_HT);
	}
}

void HAL_UARTEx_RxEventCallback(UART_HandleTypeDef *huart, uint16_t Size) {
	if(huart->Instance != USART1 || huart->RxEventType == HAL_UART_RXEVENT_HT) {
		return;
	}

	/* Single-producer push; drop overflow bytes instead of overwriting unread commands. */
	for(uint16_t i = 0U; i < Size; ++i) {
		uint16_t next = (uint16_t)((rxHead + 1U) % RX_RING_SZ);
		if(next != rxTail) {
			rxRing[rxHead] = dmaRxBuf[i];
			rxHead = next;
		}
	}

	/* Re-arm immediately; HAL already aborted DMA and restored RxState=READY on IDLE/TC. */
	start_uart_dma_rx();
}

void HAL_UART_ErrorCallback(UART_HandleTypeDef *huart) {
	if(huart->Instance == USART1) {
		/* Clear framing/noise/overrun errors and restart DMA so line glitches do not stall RX. */
		__HAL_UART_CLEAR_OREFLAG(huart);
		__HAL_UART_CLEAR_FLAG(huart, UART_CLEAR_FEF | UART_CLEAR_NEF);
		(void)HAL_UART_AbortReceive(huart);
		start_uart_dma_rx();
	}
}

/* Single-consumer pop paired with ISR producer; rxTail is mutated only from the main loop. */
static int ring_pop(uint8_t *byteOut) {
	if(rxTail == rxHead) {
		return 0;
	}
	*byteOut = rxRing[rxTail];
	rxTail = (uint16_t)((rxTail + 1U) % RX_RING_SZ);
	return 1;
}

/* Format a JSON payload first so its exact bytes can be protected with an IEEE CRC-32 suffix.
 * Frames prefixed with '@' are machine-parsed ("@<JSON>|<CRC32_HEX8>\n"); other printf lines stay raw logs. */
static void send_json_frame(const char *fmt, ...) {
	char jsonBuf[TX_JSON_SZ];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(jsonBuf, sizeof(jsonBuf), fmt, ap);
	va_end(ap);

	if(n < 0 || (size_t)n >= sizeof(jsonBuf)) {
		static const char overflowJson[] = "{\"cmd\":\"proto\",\"status\":\"err\",\"code\":-98,\"msg\":\"tx_overflow\"}";
		uint32_t overflowCrc = crc32_ieee_hw((const uint8_t *)overflowJson, sizeof(overflowJson) - 1U);
		printf("@%s|%08lX\n", overflowJson, (unsigned long)overflowCrc);
		return;
	}

	uint32_t crc = crc32_ieee_hw((const uint8_t *)jsonBuf, (size_t)n);
	printf("@%s|%08lX\n", jsonBuf, (unsigned long)crc);
}

static void send_err(const char *cmd, int code, const char *msg) {
	send_json_frame("{\"cmd\":\"%s\",\"status\":\"err\",\"code\":%d,\"msg\":\"%s\"}", cmd, code, msg);
}

/* Parse a fixed-width hexadecimal field strictly (rejects signs, prefixes, and trailing chars). */
static int parse_hex_u32_exact(const char *s, size_t expectedLen, uint32_t *out) {
	if(s == NULL || out == NULL) {
		return -1;
	}
	for(size_t i = 0U; i < expectedLen; ++i) {
		if(s[i] == '\0' || !isxdigit((unsigned char)s[i])) {
			return -1;
		}
	}
	if(s[expectedLen] != '\0') {
		return -1;
	}
	char *end = NULL;
	unsigned long v = strtoul(s, &end, 16);
	if(end != (s + expectedLen)) {
		return -1;
	}
	*out = (uint32_t)v;
	return 0;
}

/* Verify trailing "|<CRC32_HEX8>" over the preceding command bytes and terminate payload at '|'. */
static int verify_and_strip_crc(char *line, int *errCode, const char **errMsg) {
	char *sep = strrchr(line, '|');
	if(sep == NULL) {
		*errCode = -11;
		*errMsg = "missing_crc";
		return -1;
	}
	if(sep == line) {
		*errCode = -14;
		*errMsg = "empty_cmd";
		return -1;
	}

	uint32_t rxCrc = 0U;
	if(parse_hex_u32_exact(sep + 1, CRC32_HEX_LEN, &rxCrc) != 0) {
		*errCode = -12;
		*errMsg = "bad_crc_fmt";
		return -1;
	}

	*sep = '\0';
	uint32_t calcCrc = crc32_ieee_hw((const uint8_t *)line, (size_t)(sep - line));
	if(calcCrc != rxCrc) {
		*errCode = -13;
		*errMsg = "bad_crc";
		return -1;
	}
	return 0;
}

/* Strict unsigned decimal parser (rejects empty strings, signs, and trailing characters). */
static int parse_u32(const char *s, uint32_t *out) {
	if(s == NULL || *s == '\0') {
		return -1;
	}
	for(const char *p = s; *p != '\0'; ++p) {
		if(!isdigit((unsigned char )*p)) {
			return -1;
		}
	}
	char *end = NULL;
	unsigned long v = strtoul(s, &end, 10);
	if(end == s || *end != '\0') {
		return -1;
	}
	*out = (uint32_t)v;
	return 0;
}

static void bytes_to_hex(const uint8_t *src, size_t len, char *dst) {
	static const char kHex[] = "0123456789abcdef";
	for(size_t i = 0U; i < len; ++i) {
		dst[i * 2U] = kHex[(src[i] >> 4) & 0x0FU];
		dst[i * 2U + 1U] = kHex[src[i] & 0x0FU];
	}
	dst[len * 2U] = '\0';
}

static int hex_nibble(char c) {
	if(c >= '0' && c <= '9') {
		return c - '0';
	}
	if(c >= 'a' && c <= 'f') {
		return 10 + (c - 'a');
	}
	if(c >= 'A' && c <= 'F') {
		return 10 + (c - 'A');
	}
	return -1;
}

static int parse_hex_bytes(const char *s, uint8_t *out, size_t expectedLen) {
	if(s == NULL || strlen(s) != (expectedLen * 2U)) {
		return -1;
	}
	for(size_t i = 0U; i < expectedLen; ++i) {
		int hi = hex_nibble(s[i * 2U]);
		int lo = hex_nibble(s[i * 2U + 1U]);
		if(hi < 0 || lo < 0) {
			return -1;
		}
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

/* Fill buffer from STM32 hardware TRNG, recovering once from transient seed errors. */
static int demo_rng_fill(uint8_t *dst, size_t len) {
	size_t offset = 0U;
	while(offset < len) {
		uint32_t rnd = 0U;
		HAL_StatusTypeDef st = HAL_RNG_GenerateRandomNumber(&hrng, &rnd);
		if(st != HAL_OK && (hrng.ErrorCode & HAL_RNG_ERROR_SEED) != 0U) {
			__HAL_UNLOCK(&hrng);
			if(HAL_RNGEx_RecoverSeedError(&hrng) == HAL_OK) {
				st = HAL_RNG_GenerateRandomNumber(&hrng, &rnd);
			}
		}
		if(st != HAL_OK) {
			__HAL_UNLOCK(&hrng);
			return -1;
		}
		size_t chunk = len - offset;
		if(chunk > sizeof(rnd)) {
			chunk = sizeof(rnd);
		}
		memcpy(dst + offset, &rnd, chunk);
		offset += chunk;
	}
	return 0;
}

static void handle_demo_command(const char *sType, const char *sAlgo, const char *sMode,
		const char *sFault, const char *sKeyHex) {
	if(sType == NULL || sAlgo == NULL || sMode == NULL || sFault == NULL) {
		send_err("demo", -1, "missing_args");
		return;
	}

	int wantEnc = 0;
	if(strcmp(sType, "PLAIN") == 0) {
		wantEnc = 0;
	} else if(strcmp(sType, "ENC") == 0) {
		wantEnc = 1;
	} else {
		send_err("demo", -2, "bad_type");
		return;
	}

	size_t keyLen = 16U;
	int isChaCha = 0;
	if(strcmp(sAlgo, "AES128_GCM") == 0) {
		keyLen = 16U;
	} else if(strcmp(sAlgo, "AES256_GCM") == 0) {
		keyLen = 32U;
	} else if(strcmp(sAlgo, "CHACHA20_POLY1305") == 0) {
		keyLen = 32U;
		isChaCha = 1;
	} else {
		send_err("demo", -3, "bad_algo");
		return;
	}

	int useHw = 0;
	if(strcmp(sMode, "SW") == 0) {
		useHw = 0;
	} else if(strcmp(sMode, "HW") == 0) {
		if(isChaCha != 0) {
			send_err("demo", -4, "hw_unsupported");
			return;
		}
		useHw = 1;
	} else {
		send_err("demo", -4, "bad_mode");
		return;
	}

	int faultFailOpen = 0;
	int faultZeroKey = 0;
	int faultReuseIv = 0;
	if(strcmp(sFault, "NONE") == 0) {
		/* Normal secure initialization */
	} else if(strcmp(sFault, "FAIL_OPEN") == 0) {
		faultFailOpen = 1;
	} else if(strcmp(sFault, "ZERO_KEY") == 0) {
		faultZeroKey = 1;
	} else if(strcmp(sFault, "REUSE_IV") == 0) {
		faultReuseIv = 1;
	} else {
		send_err("demo", -5, "bad_fault");
		return;
	}

	int32_t temp_x10 = 0;
	uint32_t vddaMv = 0U;
	uint16_t rawTemp = 0U;
	uint16_t rawVref = 0U;
	if(adc_read_vsense(&temp_x10, &vddaMv, &rawTemp, &rawVref) != 0) {
		send_err("demo", -20, "adc_failed");
		return;
	}

	s_demo_seq++;
	const char *sign = (temp_x10 < 0) ? "-" : "";
	int32_t absT = (temp_x10 < 0) ? -temp_x10 : temp_x10;

	__attribute__((aligned(4))) uint8_t ptBuf[DEMO_MAX_PT] = { 0 };
	__attribute__((aligned(4))) uint8_t ctBuf[DEMO_MAX_PT] = { 0 };
	__attribute__((aligned(4))) uint8_t aadBuf[DEMO_MAX_AAD] = { 0 };
	__attribute__((aligned(4))) uint8_t keyBuf[32] = { 0 };
	__attribute__((aligned(4))) uint8_t ivBuf[DEMO_IV_SZ] = { 0 };
	__attribute__((aligned(4))) uint8_t tagBuf[DEMO_TAG_SZ] = { 0 };

	int ptLen = snprintf((char *)ptBuf, sizeof(ptBuf),
			"{\"src\":\"STM32\",\"temp_c\":%s%ld.%ld,\"vdda_mv\":%lu,\"raw\":%u,\"seq\":%lu}",
			sign, (long)(absT / 10L), (long)(absT % 10L),
			(unsigned long)vddaMv, (unsigned)rawTemp, (unsigned long)s_demo_seq);
	int aadLen = snprintf((char *)aadBuf, sizeof(aadBuf),
			"DEV=STM32U385;SEQ=%lu", (unsigned long)s_demo_seq);
	if(ptLen <= 0 || (size_t)ptLen >= sizeof(ptBuf) || aadLen <= 0 || (size_t)aadLen >= sizeof(aadBuf)) {
		send_err("demo", -21, "fmt_overflow");
		return;
	}

	int actuallyEncrypted = 0;
	uint32_t cyc = 0U;
	uint32_t us = 0U;
	size_t ivLenOut = 0U;
	size_t tagLenOut = 0U;

	if(wantEnc == 0 || faultFailOpen != 0) {
		memcpy(ctBuf, ptBuf, (size_t)ptLen);
		actuallyEncrypted = 0;
	} else {
		if(faultZeroKey != 0) {
			memset(keyBuf, 0x00, keyLen);
		} else if(sKeyHex != NULL && sKeyHex[0] != '\0') {
			if(parse_hex_bytes(sKeyHex, keyBuf, keyLen) != 0) {
				send_err("demo", -6, "bad_key");
				return;
			}
		} else {
			send_err("demo", -6, "missing_key");
			return;
		}

		if(faultReuseIv != 0) {
			memset(ivBuf, 0x00, sizeof(ivBuf));
		} else if(demo_rng_fill(ivBuf, sizeof(ivBuf)) != 0) {
			send_err("demo", -22, "rng_failed");
			return;
		}

		uint32_t ovh = bench_timer_get_dwt_overhead();
		int ret = -1;
		uint32_t primask = __get_PRIMASK();
		__disable_irq();
		__DSB();
		__ISB();
		uint32_t u0 = bench_timer_TIM2_read();
		uint32_t t0 = bench_timer_DWT_read();

		if(isChaCha != 0) {
			ret = wc_ChaCha20Poly1305_Encrypt(keyBuf, ivBuf, aadBuf, (word32)aadLen,
					ptBuf, (word32)ptLen, ctBuf, tagBuf);
		} else {
			Aes aes;
			int devId = (useHw != 0) ? STM32_HW_DEVID : INVALID_DEVID;
			ret = wc_AesInit(&aes, NULL, devId);
			if(ret == 0) {
				ret = wc_AesGcmSetKey(&aes, keyBuf, (word32)keyLen);
				if(ret == 0) {
					ret = wc_AesGcmEncrypt(&aes, ctBuf, ptBuf, (word32)ptLen,
							ivBuf, DEMO_IV_SZ, tagBuf, DEMO_TAG_SZ, aadBuf, (word32)aadLen);
				}
				wc_AesFree(&aes);
			}
		}

		uint32_t t1 = bench_timer_DWT_read();
		uint32_t u1 = bench_timer_TIM2_read();
		__DSB();
		__ISB();
		__set_PRIMASK(primask);

		memset(keyBuf, 0, sizeof(keyBuf));
		if(ret != 0) {
			send_err("demo", ret, "encrypt_failed");
			return;
		}

		uint32_t rawCyc = t1 - t0;
		cyc = (rawCyc > ovh) ? (rawCyc - ovh) : 0U;
		us = u1 - u0;
		ivLenOut = DEMO_IV_SZ;
		tagLenOut = DEMO_TAG_SZ;
		actuallyEncrypted = 1;
	}

	char ctHex[DEMO_MAX_PT * 2U + 1U];
	char aadHex[DEMO_MAX_AAD * 2U + 1U];
	char ivHex[DEMO_IV_SZ * 2U + 1U];
	char tagHex[DEMO_TAG_SZ * 2U + 1U];
	bytes_to_hex(ctBuf, (size_t)ptLen, ctHex);
	bytes_to_hex(aadBuf, (size_t)aadLen, aadHex);
	bytes_to_hex(ivBuf, ivLenOut, ivHex);
	bytes_to_hex(tagBuf, tagLenOut, tagHex);

	send_json_frame(
			"{\"cmd\":\"demo\",\"status\":\"ok\",\"seq\":%lu,\"encrypted\":%d,"
			"\"algo\":\"%s\",\"mode\":\"%s\",\"fault\":\"%s\","
			"\"temp_x10\":%ld,\"vdda_mv\":%lu,\"raw_temp\":%u,\"raw_vref\":%u,"
			"\"cyc\":%lu,\"us\":%lu,\"iv\":\"%s\",\"aad\":\"%s\",\"ct\":\"%s\",\"tag\":\"%s\"}",
			(unsigned long)s_demo_seq, actuallyEncrypted, sAlgo, sMode, sFault,
			(long)temp_x10, (unsigned long)vddaMv, (unsigned)rawTemp, (unsigned)rawVref,
			(unsigned long)cyc, (unsigned long)us, ivHex, aadHex, ctHex, tagHex);
}

static void handle_command(char *line, uint8_t *ptBuf, uint8_t *workBuf, size_t bufCap) {
	char *tok = strtok(line, " \t");
	if(tok == NULL) {
		return;
	}

	if(strcmp(tok, "PING") == 0) {
#ifdef WOLFSSL_ARMASM
		const int armAsmEnabled = 1;
#else
		const int armAsmEnabled = 0;
#endif
		send_json_frame(
				"{\"cmd\":\"ping\",\"status\":\"ok\",\"mcu\":\"STM32U385\","
				"\"sysclk_hz\":%lu,\"tim2_hz\":1000000,\"buf_cap\":%lu,"
				"\"dwt_ovh\":%lu,\"max_iters\":%u,\"ramfunc\":%d,\"tables_in_ram\":%d,"
				"\"armasm\":%d,\"proto_crc\":1}",
				(unsigned long)HAL_RCC_GetSysClockFreq(), (unsigned long)bufCap,
				(unsigned long)bench_timer_get_dwt_overhead(), (unsigned)BENCH_MAX_SAMPLES,
				(int)BENCH_USE_RAMFUNC, (int)BENCH_AES_TABLES_IN_RAM, armAsmEnabled);
		return;
	}

	if(strcmp(tok, "TEST") == 0) {
		const char *scope = strtok(NULL, " \t");
		int r = -1;
		const char *scopeOut = "all";

		if(scope == NULL || strcmp(scope, "ALL") == 0) {
			r = crypto_tests_run_all(ptBuf, workBuf, bufCap);
		} else if(strcmp(scope, "AES") == 0) {
			scopeOut = "aes";
			int rKat = crypto_tests_run_aes_gcm_kat();
			int rEdge = crypto_tests_run_aes_gcm_edge(ptBuf, workBuf, bufCap);
			r = (rKat == 0 && rEdge == 0) ? 0 : -1;
		} else if(strcmp(scope, "EDGE") == 0) {
			scopeOut = "edge";
			int rAes = crypto_tests_run_aes_gcm_edge(ptBuf, workBuf, bufCap);
			int rCha = crypto_tests_run_chacha20_edge(ptBuf, workBuf, bufCap);
			r = (rAes == 0 && rCha == 0) ? 0 : -1;
		} else if(strcmp(scope, "CHACHA") == 0) {
			scopeOut = "chacha";
			int rKat = crypto_tests_run_chacha20_kat();
			int rEdge = crypto_tests_run_chacha20_edge(ptBuf, workBuf, bufCap);
			r = (rKat == 0 && rEdge == 0) ? 0 : -1;
		} else if(strcmp(scope, "CRC") == 0) {
			scopeOut = "crc";
			r = crypto_tests_run_crc32();
		} else {
			send_err("test", -1, "bad_scope");
			return;
		}
		send_json_frame("{\"cmd\":\"test\",\"scope\":\"%s\",\"status\":\"%s\"}", scopeOut,
				(r == 0) ? "pass" : "fail");
		return;
	}

	if(strcmp(tok, "BENCH") == 0) {
		/* Expected syntax: BENCH <ALGO> <MODE> <DIR> <SIZE> <ITERS> [WARMUP=2]. */
		const char *sAlgo = strtok(NULL, " \t");
		const char *sMode = strtok(NULL, " \t");
		const char *sDir = strtok(NULL, " \t");
		const char *sSize = strtok(NULL, " \t");
		const char *sIters = strtok(NULL, " \t");
		const char *sWarmup = strtok(NULL, " \t");

		if(sAlgo == NULL || sMode == NULL || sDir == NULL || sSize == NULL || sIters == NULL) {
			send_err("bench", -1, "missing_args");
			return;
		}

		bench_algo_t algo;
		if(strcmp(sAlgo, "AES128_GCM") == 0)
			algo = BENCH_ALGO_AES128_GCM;
		else if(strcmp(sAlgo, "AES256_GCM") == 0)
			algo = BENCH_ALGO_AES256_GCM;
		else if(strcmp(sAlgo, "CHACHA20_POLY1305") == 0)
			algo = BENCH_ALGO_CHACHA20_POLY1305;
		else {
			send_err("bench", -2, "bad_algo");
			return;
		}

		bench_mode_t mode;
		if(strcmp(sMode, "SW") == 0)
			mode = BENCH_MODE_SW;
		else if(strcmp(sMode, "HW") == 0)
			mode = BENCH_MODE_HW;
		else {
			send_err("bench", -3, "bad_mode");
			return;
		}
		if(algo == BENCH_ALGO_CHACHA20_POLY1305 && mode == BENCH_MODE_HW) {
			send_err("bench", -3, "hw_unsupported");
			return;
		}

		bench_dir_t dir;
		if(strcmp(sDir, "ENC") == 0)
			dir = BENCH_DIR_ENC;
		else if(strcmp(sDir, "DEC") == 0)
			dir = BENCH_DIR_DEC;
		else {
			send_err("bench", -4, "bad_dir");
			return;
		}

		uint32_t sz = 0U, iters = 0U, warmup = 2U;
		if(parse_u32(sSize, &sz) != 0 || parse_u32(sIters, &iters) != 0) {
			send_err("bench", -5, "bad_number");
			return;
		}
		if(sWarmup != NULL && parse_u32(sWarmup, &warmup) != 0) {
			send_err("bench", -5, "bad_warmup");
			return;
		}
		if(iters == 0U || iters > BENCH_MAX_SAMPLES) {
			send_err("bench", -5, "bad_iters");
			return;
		}

		bench_stats_t st;
		int r = crypto_bench_run(algo, mode, dir, ptBuf, workBuf, bufCap, sz, iters, warmup, &st);
		if(r != 0) {
			send_err("bench", r, "bench_failed");
			return;
		}

		send_json_frame(
				"{\"cmd\":\"bench\",\"status\":\"ok\",\"algo\":\"%s\",\"mode\":\"%s\","
				"\"dir\":\"%s\",\"size\":%lu,\"iters\":%lu,"
				"\"min_cyc\":%lu,\"med_cyc\":%lu,\"avg_cyc\":%lu,\"max_cyc\":%lu,\"std_cyc_x100\":%lu,\"ovh_cyc\":%lu,"
				"\"min_us\":%lu,\"med_us\":%lu,\"avg_us\":%lu,\"max_us\":%lu,\"std_us_x100\":%lu}",
				sAlgo, sMode, sDir,
				(unsigned long)sz, (unsigned long)iters,
				(unsigned long)st.min_cyc, (unsigned long)st.med_cyc, (unsigned long)st.avg_cyc,
				(unsigned long)st.max_cyc, (unsigned long)st.std_cyc_x100, (unsigned long)st.ovh_cyc,
				(unsigned long)st.min_us, (unsigned long)st.med_us, (unsigned long)st.avg_us,
				(unsigned long)st.max_us, (unsigned long)st.std_us_x100);
		return;
	}

	if(strcmp(tok, "DEMO") == 0) {
		/* Expected syntax: DEMO <PLAIN|ENC> <ALGO> <MODE> <FAULT> [KEY_HEX]. */
		const char *sType = strtok(NULL, " \t");
		const char *sAlgo = strtok(NULL, " \t");
		const char *sMode = strtok(NULL, " \t");
		const char *sFault = strtok(NULL, " \t");
		const char *sKeyHex = strtok(NULL, " \t");
		handle_demo_command(sType, sAlgo, sMode, sFault, sKeyHex);
		return;
	}

	send_err("unknown", -99, "unknown_cmd");
}

void uart_proto_init(void) {
	rxHead = 0U;
	rxTail = 0U;
	cmdIdx = 0U;
	cmdOverflow = 0U;
	start_uart_dma_rx();
}

void uart_proto_poll(uint8_t *ptBuf, uint8_t *workBuf, size_t bufCap) {
	uint8_t ch = 0U;
	while(ring_pop(&ch) != 0) {
		/* Ignore CR so both LF and CRLF terminals work identically. */
		if(ch == '\r') {
			continue;
		}
		if(ch == '\n') {
			/* On overflow, drain until EOL and report one framing error before accepting the next line. */
			if(cmdOverflow != 0U) {
				cmdOverflow = 0U;
				cmdIdx = 0U;
				send_err("unknown", -10, "line_too_long");
			} else if(cmdIdx > 0U) {
				cmdLine[cmdIdx] = '\0';
				cmdIdx = 0U;
				int errCode = 0;
				const char *errMsg = NULL;
				if(verify_and_strip_crc(cmdLine, &errCode, &errMsg) != 0) {
					send_err("proto", errCode, errMsg);
				} else {
					handle_command(cmdLine, ptBuf, workBuf, bufCap);
				}
			}
			continue;
		}

		if(cmdIdx < (CMD_LINE_SZ - 1U)) {
			cmdLine[cmdIdx++] = (char)ch;
		} else {
			cmdOverflow = 1U;
		}
	}
}
