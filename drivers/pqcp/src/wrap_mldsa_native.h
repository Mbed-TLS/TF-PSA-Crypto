/** \brief Simple integration of mldsa-native from PQCP
 *
 * Declare the functions defined in wrap_mldsa_native.c.
 */
/*  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_WRAP_MLDSA_NATIVE_H
#define TF_PSA_CRYPTO_WRAP_MLDSA_NATIVE_H

#include <tf-psa-crypto/build_info.h>

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED)

/* The mldsa-native config file defines options that apply to all
 * parameter sets. It is included both when building code that uses
 * mldsa-native (via wrap_mldsa_native.h) and when building mldsa-native
 * itself (via wrap_mldsa_native.c). */
#define MLD_CONFIG_FILE "pqcp-config.h"

/* Include the declarations of mldsa-native functions, one parameter set
 * (44, 65 or 87) at a time. The function names have the prefix
 * MLD_CONFIG_NAMESPACE_PREFIX defined in pqcp-config.h, followed by
 * the parameter set (except for functions shared between levels), e.g.
 * tf_psa_crypto_pqcp_mldsa87_keypair_internal().
 * */

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_44_ENABLED)
#  undef MLD_H
#  define MLD_CONFIG_PARAMETER_SET 44
#  include "mldsa_native.h"
#  undef MLD_CONFIG_PARAMETER_SET
#endif

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_65_ENABLED)
#  undef MLD_H
#  define MLD_CONFIG_PARAMETER_SET 65
#  include "mldsa_native.h"
#  undef MLD_CONFIG_PARAMETER_SET
#endif

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_87_ENABLED)
#  undef MLD_H
#  define MLD_CONFIG_PARAMETER_SET 87
#  include "mldsa_native.h"
#  undef MLD_CONFIG_PARAMETER_SET
#endif

#if defined(TF_PSA_CRYPTO_PQCP_OWN_SHAKE)
/* To implement multipart sign/verify (and later randomized signature),
 * our MLDSA driver needs SHAKE256. When mldsa-native uses its own SHAKE
 * (a.k.a. fips202) implementation, use the same implementation in our
 * driver. This way we don't need MLDSA to require a PSA SHAKE256 even
 * when it provides its own. */

#include <tf-psa-crypto/private/crypto_struct_pqcp.h>

void tf_psa_crypto_pqcp_shake256_init(tf_psa_crypto_mldsa_shake256_t *state);
void tf_psa_crypto_pqcp_shake256_absorb(tf_psa_crypto_mldsa_shake256_t *state,
                                        const uint8_t *in, size_t inlen);
void tf_psa_crypto_pqcp_shake256_finalize(tf_psa_crypto_mldsa_shake256_t *state);
void tf_psa_crypto_pqcp_shake256_squeeze(uint8_t *out, size_t outlen,
                                         tf_psa_crypto_mldsa_shake256_t *state);
void tf_psa_crypto_pqcp_shake256_release(tf_psa_crypto_mldsa_shake256_t *state);
#endif /* TF_PSA_CRYPTO_PQCP_OWN_SHAKE */

#endif  /* TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED */

#endif /* <wrap_mldsa_native.h> */
