/** \brief Simple integration of mldsa-native from PQCP
 *
 * Define the functions declared in wrap_mldsa_native.c.
 */
/*  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include <tf-psa-crypto/build_info.h>

#if defined(MBEDTLS_PSA_CRYPTO_C) && defined(TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED)

//#include "pqcp-config.h"
#include "wrap_mldsa_native.h"

#if defined(TF_PSA_CRYPTO_PQCP_BUFFER_ALLOC)
/* The default TF_PSA_CRYPTO_PQCP_ALLOC_BUFFER_SIZE expands to the
 * MLD_TOTAL_ALLOC_* macro for the largest enabled parameter set.
 * Including mldsa_native.c undefines those macros. Save the size before
 * the first inclusion so every parameter set can use it.
 */
enum { pqcp_alloc_buffer_size = TF_PSA_CRYPTO_PQCP_ALLOC_BUFFER_SIZE };
#endif

/* The mldsa-native code comes with SHAKE (FIPS 202) implementation,
 * which it uses by default. We turn the default around and have
 * mldsa-native use our own SHAKE (via the PSA driver wrapper layer)
 * unless told otherwise.
 *
 * Mldsa-native includes a "FIPS-202-X4" interface that performs
 * four SHAKE operations which are pipelined on CPUs with enough registers.
 * When pipelined, it has a significant performance advantage.
 * On the other hand, it's an additional cost in code size if
 * PSA SHA3 or SHAKE is enabled. (The FIPS 202 interface from
 * mldsa-native does not provide SHA3, and we have not (yet?)
 * implemented a way to use it as a PSA driver.)
 */
#if !defined(TF_PSA_CRYPTO_PQCP_OWN_SHAKE)
#  define MLD_CONFIG_FIPS202_CUSTOM_HEADER "fips202_psa.h"
/* We only provide a "normal" SHAKE interface, not x4. */
#  define MLD_CONFIG_SERIAL_FIPS202_ONLY
#endif /* !defined(TF_PSA_CRYPTO_PQCP_OWN_SHAKE) */

/* Get dependency analysis to rebuild this file if fips202_psa.h changes.
 * It's included by mldsa_native.c through MLD_CONFIG_FIPS202_CUSTOM_HEADER
 * when we configure mldsa-native to use our SHAKE. */
#if 0
#include "fips202_psa.h"
#endif

/* If we include multiple levels, tell the first level to include the
 * shared stuff.
 * After including the first level, we'll tell the other levels not to
 * include the shared stuff.
 */
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

/* Since 1bea5711254d78a26602a1c7051a2fc3faf92751, mldsa-native
 * always defines mld_polyw1_pack_88() and mld_polyw1_unpack_88()
 * when `MLD_CONFIG_MULTILEVEL_WITH_SHARED` is enabled, even though
 * these functions are only used for ML-DSA-44. Allow these functions
 * to be unused. They're static, so the compiler should optimize them
 * out.
 *
 * We could instead do a single-level build when only one parameter set
 * is enabled. But that would mean different linkable symbol names depending
 * on the set of parameter sets. And it wouldn't help for builds with
 * 56 and 87 but not 44.
 */
#if defined(__GNUC__)
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wunused-function"
#endif
#if defined(_MSC_VER)
#  pragma warning(push)
#  pragma warning(disable: 4505)
#endif

/* Include the definitions of mldsa-native functions, one parameter set
 * (44, 65 or 87) at a time. The function names have the prefix
 * MLD_CONFIG_NAMESPACE_PREFIX defined in pqcp-config.h, followed by
 * the parameter set (except for functions shared between levels), e.g.
 * tf_psa_crypto_pqcp_mldsa87_keypair_internal().
 * */

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_44_ENABLED)
#  define MLD_CONFIG_PARAMETER_SET 44
#  include "mldsa_native.c"
#  undef MLD_CONFIG_PARAMETER_SET
#  if defined(MLD_CONFIG_MULTILEVEL_WITH_SHARED)
#    undef MLD_CONFIG_MULTILEVEL_WITH_SHARED
#    define MLD_CONFIG_MULTILEVEL_NO_SHARED
#  endif
#endif

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_65_ENABLED)
#  define MLD_CONFIG_PARAMETER_SET 65
#  include "mldsa_native.c"
#  undef MLD_CONFIG_PARAMETER_SET
#  if defined(MLD_CONFIG_MULTILEVEL_WITH_SHARED)
#    undef MLD_CONFIG_MULTILEVEL_WITH_SHARED
#    define MLD_CONFIG_MULTILEVEL_NO_SHARED
#  endif
#endif

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_87_ENABLED)
#  define MLD_CONFIG_PARAMETER_SET 87
#  include "mldsa_native.c"
#  undef MLD_CONFIG_PARAMETER_SET
#  if defined(MLD_CONFIG_MULTILEVEL_WITH_SHARED)
#    undef MLD_CONFIG_MULTILEVEL_WITH_SHARED
#    define MLD_CONFIG_MULTILEVEL_NO_SHARED
#  endif
#endif

#if defined(__GNUC__)
#  pragma GCC diagnostic pop
#endif
#if defined(_MSC_VER)
#  pragma warning(pop)
#endif

#if defined(TF_PSA_CRYPTO_PQCP_OWN_SHAKE)
/* To implement multipart sign/verify (and later randomized signature),
 * our MLDSA driver needs SHAKE256. When mldsa-native uses its own SHAKE
 * (a.k.a. fips202) implementation, use the same implementation in our
 * driver. This way we don't need MLDSA to require a PSA SHAKE256 even
 * when it provides its own. */

/* The mldsa-native header defines the SHAKE context types, declares
 * the functions that work on that type, and declares macros mld_xxx.
 *
 * We need to expose the context type in our public headers since it
 * appears in multipart operation structure, but we don't want to
 * expose the function declarations. (Maybe we will in the future, but
 * at the time of writing, it would be a hassle because fips202.h
 * references many headers of mldsa-native that we don't want to
 * install.)
 *
 * Therefore we define a public type which has (at least) the same size
 * and alignment requirements as context type from mldsa-native, but
 * is a distinct type according to the C language. We call the
 * mldsa-native SHAKE functions through a wrapper that puns the
 * pointer type. We pun via a union to a byte array to make the compiler
 * understand that this must be aliasing of memory.
 *
 * Thus we export trivial wrappers around the static functions.
 * The wrappers just do type punning on the context pointer.
 */

void tf_psa_crypto_pqcp_shake256_init(tf_psa_crypto_mldsa_shake256_t *state)
{
    tf_psa_crypto_pqcp_mldsa_shake256_init((mld_shake256ctx *) &state->bytes);
}

void tf_psa_crypto_pqcp_shake256_absorb(tf_psa_crypto_mldsa_shake256_t *state,
                                        const uint8_t *in, size_t inlen)
{
    tf_psa_crypto_pqcp_mldsa_shake256_absorb((mld_shake256ctx *) &state->bytes,
                                             in, inlen);
}

void tf_psa_crypto_pqcp_shake256_finalize(tf_psa_crypto_mldsa_shake256_t *state)
{
    tf_psa_crypto_pqcp_mldsa_shake256_finalize((mld_shake256ctx *) &state->bytes);
}

void tf_psa_crypto_pqcp_shake256_squeeze(uint8_t *out, size_t outlen,
                                         tf_psa_crypto_mldsa_shake256_t *state)
{
    tf_psa_crypto_pqcp_mldsa_shake256_squeeze(out, outlen,
                                              (mld_shake256ctx *) &state->bytes);
}

void tf_psa_crypto_pqcp_shake256_release(tf_psa_crypto_mldsa_shake256_t *state)
{
    tf_psa_crypto_pqcp_mldsa_shake256_release((mld_shake256ctx *) &state->bytes);
}
#endif /*TF_PSA_CRYPTO_PQCP_OWN_SHAKE  */

/* In older GCC, unused-function warnings are emitted based on the setting
 * of -Wunused-function at the end of the translation unit. In newer
 * versions and in Clang, they are based on the setting at the function
 * definition. */
#if defined(__GNUC__) && !defined(__clang__) && __GNUC_MAJOR__ < 6
#  pragma GCC diagnostic ignored "-Wunused-function"
#endif

#endif /* TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED */
