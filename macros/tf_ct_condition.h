/**
 * \file tf_ct_condition.h
 *
 * \brief Macros and inline functions for constant-flow
 *        conditional execution.
 *
 * \note This module is influenced by several macros which are part of the
 *       TF-PSA-Crypto configuration, defined by tf-psa-crypto/build_info.h,
 *       or defined by mbedtls/private/bignum.h:
 *       - `MBEDTLS_HAVE_INT64` (from bignum.h): if this macro is defined,
 *          ::mbedtls_ct_condition_t is at least 64 bits wide.
 *       - `MBEDTLS_HAVE_ASM`: this macro must be defined in order to use
 *         assembly optimized implementations. Otherwise the plain C
 *         implementation is used.
 *       - `MBEDTLS_COMPILER_IS_GCC`: define this macro if using true
 *         GCC (as opposed to a GCC-like compiler such as Clang).
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_TF_CT_CONDITION_H
#define TF_PSA_CRYPTO_TF_CT_CONDITION_H

#include <stddef.h>
#include <stdint.h>

/** \typedef mbedtls_ct_condition_t
 *
 * A type for conditions. A condition can be either #MBEDTLS_CT_FALSE or
 * #MBEDTLS_CT_TRUE. Any other value has unspecified behavior.
 *
 * This is an unsigned integral type which is at least as large as \c size_t.
 * If \c MBEDTLS_HAVE_INT64 is defined, the type is at least 64 bits.
 * The exact size may be compiler-dependent.
 *
 * \note You must define the following variable, with external linkage,
 *       and with the value 0, in exactly one of the source files of your
 *       application:
 *       ```
 *       volatile mbedtls_ct_uint_t mbedtls_ct_zero;
 *       ```
 */

/** \typedef mbedtls_ct_uint_t
 *
 * An unsigned integral type over which this library provides
 * constant-flow operations.
 *
 * This is an unsigned integral type which is at least as large as \c size_t.
 * If \c MBEDTLS_HAVE_INT64 is defined, the type is at least 64 bits.
 * The exact size may be compiler-dependent.
 */

/** \typedef mbedtls_ct_int_t
 *
 * A signed integral type over which this library provides
 * constant-flow operations.
 *
 * This is the signed type corresponding to ::mbedtls_ct_uint_t.
 */

/** \def MBEDTLS_CT_TRUE
 *
 * The true condition in the type ::mbedtls_ct_condition_t.
 */

/** \def MBEDTLS_CT_FALSE
 *
 * The false condition in the type ::mbedtls_ct_condition_t.
 */

#if (SIZE_MAX > 0xffffffffffffffffULL)
/* Pointer size > 64-bit */
typedef size_t    mbedtls_ct_condition_t;
typedef size_t    mbedtls_ct_uint_t;
typedef ptrdiff_t mbedtls_ct_int_t;
#define MBEDTLS_CT_TRUE  ((mbedtls_ct_condition_t) mbedtls_ct_compiler_opaque(SIZE_MAX))
#elif (SIZE_MAX > 0xffffffff) || defined(MBEDTLS_HAVE_INT64)
/* 32-bit < pointer size <= 64-bit, or 64-bit MPI */
typedef uint64_t  mbedtls_ct_condition_t;
typedef uint64_t  mbedtls_ct_uint_t;
typedef int64_t   mbedtls_ct_int_t;
#define MBEDTLS_CT_SIZE_64
#define MBEDTLS_CT_TRUE  ((mbedtls_ct_condition_t) mbedtls_ct_compiler_opaque(UINT64_MAX))
#else
/* Pointer size <= 32-bit, and no 64-bit MPIs */
typedef uint32_t  mbedtls_ct_condition_t;
typedef uint32_t  mbedtls_ct_uint_t;
typedef int32_t   mbedtls_ct_int_t;
#define MBEDTLS_CT_SIZE_32
#define MBEDTLS_CT_TRUE  ((mbedtls_ct_condition_t) mbedtls_ct_compiler_opaque(UINT32_MAX))
#endif
#define MBEDTLS_CT_FALSE ((mbedtls_ct_condition_t) mbedtls_ct_compiler_opaque(0))

/**
 * \brief   Ensure that a value cannot be known at compile time.
 *
 * \param x        The value to hide from the compiler.
 * \return         The same value that was passed in, such that the compiler
 *                 cannot prove its value (even for calls of the form
 *                 x = mbedtls_ct_compiler_opaque(1), x will be unknown).
 *
 * \note           This is mainly used in constructing mbedtls_ct_condition_t
 *                 values and performing operations over them, to ensure that
 *                 there is no way for the compiler to ever know anything about
 *                 the value of an mbedtls_ct_condition_t.
 */
static inline mbedtls_ct_uint_t mbedtls_ct_compiler_opaque(mbedtls_ct_uint_t x);

/* Include the implementation of static inline functions above. */
#include "tf_ct_condition_impl.h"

#endif /* TF_PSA_CRYPTO_TF_CT_CONDITION_H */
