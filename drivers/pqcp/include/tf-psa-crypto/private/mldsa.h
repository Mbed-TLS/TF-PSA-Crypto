/**
 * \file tf-psa-crypto/private/mldsa.h
 *
 * \brief Macro definitions in the ML-DSA driver.
 *
 * This header is experimental.
 * Its content are likely to be moved to other headers
 * (mostly the public headers psa/crypto_values.h and psa/crypto_sizes.h)
 * once ML-DSA is visible through the API.
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_PRIVATE_MLDSA_H
#define TF_PSA_CRYPTO_PRIVATE_MLDSA_H

#include <psa/crypto_driver_common.h>

/* Define macros for key types and algorithms here in a private header,
 * rather than in a public header, because ML-DSA is not yet supported
 * through the API. Notably:
 *
 * - The size macros in <psa/crypto_sizes.h> do not take ML-DSA into account.
 * - generate_psa_tests.py must not generate ML-DSA test cases until
 *   ML-DSA is reachable through the API.
 */

/** The type of an ML-DSA key pair.
 *
 * By default, it is represented as just the 32-byte seed.
 *
 * The `bits` attribute of the key indicates the parameter set:
 * 44, 65 or 87.
 */
#define PSA_KEY_TYPE_ML_DSA_KEY_PAIR    \
    TF_PSA_CRYPTO_PSA_KEY_TYPE_ML_DSA_KEY_PAIR

/* Driver callers may pass PSA key bits or a parameter-set identifier. */
#define TF_PSA_CRYPTO_PQCP_MLDSA_PARAMETER_SET(bits)                 \
    ((bits) == 128 ? 44 : (bits) == 192 ? 65 : (bits) == 256 ? 87 : (bits))

/** The size of an ML-DSA key pair in the PSA representation,
 * which is just the seed.
 */
#define TF_PSA_CRYPTO_PQCP_MLDSA_SEED_SIZE 32u

/** The size of an ML-DSA key pair in the joined representation:
 * the concatenation of the 32-byte seed with the standard ML-DSA
 * expanded key format.
 *
 * \param bits  The ML-DSA parameter set or PSA key bits.
 * \return      The size of the join key representation in bytes.
 *              Unpecified if \p bits is not supported.
 */
#define TF_PSA_CRYPTO_PQCP_MLDSA_JOINED_PRIVATE_KEY_SIZE(bits)     \
    (32u +                                                         \
     (TF_PSA_CRYPTO_PQCP_MLDSA_PARAMETER_SET(bits) == 44 ? 2560u : \
      TF_PSA_CRYPTO_PQCP_MLDSA_PARAMETER_SET(bits) == 65 ? 4032u : \
      TF_PSA_CRYPTO_PQCP_MLDSA_PARAMETER_SET(bits) == 87 ? 4896u : \
      0u))

/** The maximum size of an ML-DSA key pair in the joined representation. */
#define TF_PSA_CRYPTO_PQCP_MLDSA_JOINED_PRIVATE_KEY_MAX_SIZE    \
    TF_PSA_CRYPTO_PQCP_MLDSA_JOINED_PRIVATE_KEY_SIZE(PSA_VENDOR_ML_DSA_MAX_KEY_BITS)

/** The size of an ML-DSA public key.
 *
 * \param bits  The ML-DSA parameter set or PSA key bits.
 * \return      The size of the public key in bytes.
 *              Unpecified if \p bits is not supported.
 */
#define TF_PSA_CRYPTO_PQCP_MLDSA_PUBLIC_KEY_SIZE(bits)            \
    (TF_PSA_CRYPTO_PQCP_MLDSA_PARAMETER_SET(bits) == 44 ? 1312u : \
     TF_PSA_CRYPTO_PQCP_MLDSA_PARAMETER_SET(bits) == 65 ? 1952u : \
     TF_PSA_CRYPTO_PQCP_MLDSA_PARAMETER_SET(bits) == 87 ? 2592u : \
     0u)

/** The maximum size of an ML-DSA public key. */
#define TF_PSA_CRYPTO_PQCP_MLDSA_PUBLIC_KEY_MAX_SIZE    \
    TF_PSA_CRYPTO_PQCP_MLDSA_PUBLIC_KEY_SIZE(PSA_VENDOR_ML_DSA_MAX_KEY_BITS)

/** Hedged pure ML-DSA (without pre-hashing). */
#define PSA_ALG_ML_DSA ((psa_algorithm_t) 0x06004400)

/** Deterministic pure ML-DSA (without pre-hashing). */
#define PSA_ALG_DETERMINISTIC_ML_DSA ((psa_algorithm_t) 0x06004500)

/** Whether the given algorithm is a pure ML-DSA algorithm
 * (without pre-hashing).
 */
#define PSA_ALG_IS_ML_DSA(alg)                \
    ((alg) == PSA_ALG_DETERMINISTIC_ML_DSA || \
     (alg) == PSA_ALG_ML_DSA)

#define PSA_MLDSA_SIGNATURE_SIZE(bits)                            \
    (TF_PSA_CRYPTO_PQCP_MLDSA_PARAMETER_SET(bits) == 44 ? 2420u : \
     TF_PSA_CRYPTO_PQCP_MLDSA_PARAMETER_SET(bits) == 65 ? 3309u : \
     TF_PSA_CRYPTO_PQCP_MLDSA_PARAMETER_SET(bits) == 87 ? 4627u : \
     0u)
#define PSA_MLDSA_SIGNATURE_MAX_SIZE (PSA_MLDSA_SIGNATURE_SIZE(PSA_VENDOR_ML_DSA_MAX_KEY_BITS))

#endif /* tf-psa-crypto/private/mldsa.h */
