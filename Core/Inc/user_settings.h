/*
 * user_settings.h
 *
 *  Created on: 2 gru 2026
 *      Author: hugo2080
 */

#ifndef INC_USER_SETTINGS_H_
#define INC_USER_SETTINGS_H_

/* ------------------------------------------------------------------------- */
/* Hardware platform */
/* ------------------------------------------------------------------------- */
/* Setup default (No crypto hardware acceleration or TLS UART test).
 * Use undef in platform section to enable it.
 */
#if defined(STM32U385xx)
#define WOLFSSL_STM32U3 // enable support U3 family
#define WOLFSSL_STM32_CUBEMX // enable support HAL
#define STM32_HAL_V2 // choose newer API HAL_CRYP
#define NO_STM32_HASH
#define NO_STM32_CRYPTO
#define WOLF_CRYPTO_CB
#ifndef HAL_CONSOLE_UART
#define HAL_CONSOLE_UART huart1
#endif
#endif

/* ------------------------------------------------------------------------- */
/* Platform */
/* ------------------------------------------------------------------------- */
#define SIZEOF_LONG_LONG 8
#define WOLFSSL_GENERAL_ALIGNMENT 4
#define WOLFSSL_SMALL_STACK
#define WOLFSSL_IGNORE_FILE_WARN

/* ------------------------------------------------------------------------- */
/* Operating System: 1=Bare-metal/Single threaded, 2=FREERTOS */
/* ------------------------------------------------------------------------- */
#define SINGLE_THREADED

/* ------------------------------------------------------------------------- */
/* Enable Features */
/* ------------------------------------------------------------------------- */
/* Required for TLS */
#define NO_PWDBASED
#define NO_PSK

/* TLS Session Cache */
#define NO_SESSION_CACHE

/* ------------------------------------------------------------------------- */
/* Disable Features */
/* ------------------------------------------------------------------------- */
#define WOLFCRYPT_ONLY

#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_MAIN_DRIVER
#define NO_DEV_RANDOM
#define NO_OLD_TLS
#define WOLFSSL_NO_CLIENT_AUTH /* disable client auth for Ed25519/Ed448 */

#define NO_ASN_TIME

#define NO_DSA
#define NO_RC4
#define NO_MD4
#define NO_MD5
#define NO_DES3

#define NO_ASN
#define NO_BIG_INT

/* ------------------------------------------------------------------------- */
/* Network stack: 1=User IO (custom), 2=LWIP (posix), 3=LWIP (native) */
/* ------------------------------------------------------------------------- */
#define WOLFSSL_USER_IO
#define WOLFSSL_NO_SOCK

/* ------------------------------------------------------------------------- */
/* RNG */
/* ------------------------------------------------------------------------- */
#define NO_OLD_RNGNAME
#define HAVE_HASHDRBG

/* ------------------------------------------------------------------------- */
/* Crypto */
/* ------------------------------------------------------------------------- */
/* RSA */
#define NO_RSA

/* DH */
#define NO_DH
/* AES */
#define HAVE_AESGCM
#define HAVE_AES_DECRYPT
#define GCM_TABLE_4BIT
#define AES_MAX_KEY_SIZE 256
#define NO_AES_CBC

/* ChaCha20 / Poly1305 */
#define HAVE_CHACHA
#define HAVE_POLY1305
#define HAVE_ONE_TIME_AUTH

/* ------------------------------------------------------------------------- */
/* Hashing */
/* ------------------------------------------------------------------------- */
/* Sha1 */
#define NO_SHA

/* ------------------------------------------------------------------------- */
/* Post-Quantum Crypto */
/* ------------------------------------------------------------------------- */
#define WOLFSSL_NO_SHAKE128
#define WOLFSSL_NO_SHAKE256

/* ------------------------------------------------------------------------- */
/* Crypto Acceleration */
/* ------------------------------------------------------------------------- */
#define WOLFSSL_ARMASM
#define WOLFSSL_ARMASM_INLINE
/* Cortex-M33 has no ARMv8-A AESE/PMULL or NEON instructions, so force Thumb-2 paths. */
#define WOLFSSL_ARMASM_NO_HW_CRYPTO
#define WOLFSSL_ARMASM_NO_NEON
#define WOLFSSL_ARMASM_THUMB2
#define WOLFSSL_ARM_ARCH 7

/* ------------------------------------------------------------------------- */
/* Benchmark requirements */
/* ------------------------------------------------------------------------- */
/* Set to 1 to copy C AES const tables (and Thumb-2 AES/GCM tables via .ld) into SRAM at boot. */
#define BENCH_AES_TABLES_IN_RAM 1

#if BENCH_AES_TABLES_IN_RAM
/* Use a dedicated .data.* section (not .RamFunc) so const lookup tables do not conflict with code flags. */
#define FLASH_QUALIFIER __attribute__((section(".data.wolf_tbl"), aligned(32)))
#endif

#endif /* INC_USER_SETTINGS_H_ */
