/**
 * \file crypto_adjust_config_enable_pqcp.h
 *
 * \brief Enable configurations for ML-DSA support.
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_PRIVATE_CRYPTO_ADJUST_CONFIG_ENABLE_PQCP_H
#define TF_PSA_CRYPTO_PRIVATE_CRYPTO_ADJUST_CONFIG_ENABLE_PQCP_H

#if defined(PSA_WANT_KEY_TYPE_ML_DSA_PUBLIC_KEY) && \
    !defined(MBEDTLS_PSA_ACCEL_KEY_TYPE_ML_DSA_PUBLIC_KEY) //no-check-names
#define TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED
#endif

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED)
#if defined(PSA_WANT_ML_DSA_44)
#define TF_PSA_CRYPTO_PQCP_MLDSA_44_ENABLED
#endif
#if defined(PSA_WANT_ML_DSA_65)
#define TF_PSA_CRYPTO_PQCP_MLDSA_65_ENABLED
#endif

/* The ML-DSA-87 backend currently supplies shared code for all parameter sets.
 * Build it even when only ML-DSA-44 or ML-DSA-65 is requested.
 */
#if defined(PSA_WANT_ML_DSA_87) || defined(PSA_WANT_ML_DSA_44) || defined(PSA_WANT_ML_DSA_65)
#define TF_PSA_CRYPTO_PQCP_MLDSA_87_ENABLED
#endif
#endif
#endif /* TF_PSA_CRYPTO_PRIVATE_CRYPTO_ADJUST_CONFIG_ENABLE_PQCP_H */
