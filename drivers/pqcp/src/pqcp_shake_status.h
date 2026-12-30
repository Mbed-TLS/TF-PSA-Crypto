/** \brief Error reporting for the SHAKE callbacks of mldsa-native.
 *
 * The SHAKE callbacks of mldsa-native return void, so they can't report
 * that a PSA SHAKE driver has failed. Instead, the callbacks record the
 * failure here, and the ML-DSA entry points check if there was one.
 */
/*  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_PQCP_SHAKE_STATUS_H
#define TF_PSA_CRYPTO_PQCP_SHAKE_STATUS_H

#include "tf_psa_crypto_common.h"

#include <psa/crypto_types.h>
#include <psa/crypto_values.h>

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED) && \
    !defined(TF_PSA_CRYPTO_PQCP_OWN_SHAKE)

/** Record that a SHAKE operation failed.
 *
 * \param status    The error returned by the SHAKE driver.
 */
void tf_psa_crypto_pqcp_shake_failed(psa_status_t status);

/** Start watching for SHAKE failures.
 *
 * \param[out] mark     On success, the value to pass to
 *                      tf_psa_crypto_pqcp_shake_check().
 *
 * \retval #PSA_SUCCESS \emptydescription
 * \retval #PSA_ERROR_SERVICE_FAILURE
 *         A mutex operation failed.
 */
psa_status_t tf_psa_crypto_pqcp_shake_start(uint32_t *mark);

/** Check if a SHAKE operation has failed since \p mark was obtained.
 *
 * The record is shared between threads. If a SHAKE operation fails in one
 * thread, ML-DSA operations that are running in other threads at the same
 * time also report the failure. An operation never misses its own failures.
 *
 * \param mark      The value from tf_psa_crypto_pqcp_shake_start().
 * \param status    The status to return if there was no SHAKE failure.
 *
 * \return The error from the SHAKE driver if there was a failure,
 *         #PSA_ERROR_SERVICE_FAILURE if a mutex operation failed,
 *         otherwise \p status.
 */
psa_status_t tf_psa_crypto_pqcp_shake_check(uint32_t mark, psa_status_t status);

#else

/* The SHAKE implementation from mldsa-native cannot fail. */
static inline psa_status_t tf_psa_crypto_pqcp_shake_start(uint32_t *mark)
{
    *mark = 0;
    return PSA_SUCCESS;
}

static inline psa_status_t tf_psa_crypto_pqcp_shake_check(uint32_t mark,
                                                          psa_status_t status)
{
    (void) mark;
    return status;
}

#endif

#endif /* TF_PSA_CRYPTO_PQCP_SHAKE_STATUS_H */
