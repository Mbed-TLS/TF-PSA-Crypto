/*
 * Test hooks for p256-m. Not part of the driver API.
 *
 * Only the dedicated p256-m test target contains these hooks.
 * Library builds do not define MBEDTLS_P256M_TEST_HOOKS.
 *
 * Copyright The Mbed TLS Contributors
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */
#ifndef TF_PSA_CRYPTO_P256_M_P256_M_INVASIVE_H
#define TF_PSA_CRYPTO_P256_M_P256_M_INVASIVE_H

#include <stddef.h>
#include <stdint.h>

#if defined(MBEDTLS_P256M_TEST_HOOKS)

/* which is "s", "k" or "t4". buf is the wiped buffer and is still live.
 * Set only from tests. The pointer stays NULL in test runs that do not
 * install a hook. */
extern void (*p256m_test_hook_buffer_wiped)(const char *which,
                                            const unsigned char *buf,
                                            size_t len);

/* If set, p256_generate_random() returns this function's result instead
 * of drawing from the PSA RNG. Set only from tests. */
extern int (*p256m_test_hook_generate_random)(uint8_t *output,
                                              unsigned output_size);

#endif /* MBEDTLS_P256M_TEST_HOOKS */

#endif /* TF_PSA_CRYPTO_P256_M_P256_M_INVASIVE_H */
