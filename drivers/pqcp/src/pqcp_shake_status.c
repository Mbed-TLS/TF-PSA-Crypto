/* Error reporting for the SHAKE callbacks of mldsa-native */
/*  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "pqcp_shake_status.h"

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED) && \
    !defined(TF_PSA_CRYPTO_PQCP_OWN_SHAKE)

#if defined(MBEDTLS_THREADING_C)
#include "threading_internal.h"
#endif

/* The number of failures so far. Failures are never cleared, so that
 * one thread can't hide a failure from another thread. */
static uint32_t shake_failure_count = 0;
static psa_status_t shake_last_error = PSA_SUCCESS;

static int lock(void)
{
#if defined(MBEDTLS_THREADING_C)
    return mbedtls_mutex_lock(&mbedtls_threading_psa_globaldata_mutex);
#else
    return 0;
#endif
}

static int unlock(void)
{
#if defined(MBEDTLS_THREADING_C)
    return mbedtls_mutex_unlock(&mbedtls_threading_psa_globaldata_mutex);
#else
    return 0;
#endif
}

void tf_psa_crypto_pqcp_shake_failed(psa_status_t status)
{
    /* There's no way to report a mutex error from here. Record the failure
     * anyway: the ML-DSA operation must not succeed. */
    int locked = (lock() == 0);
    ++shake_failure_count;
    /* After a failure, the following steps of the same SHAKE operation fail
     * with BAD_STATE. Keep the original error, which is more useful. */
    if (status != PSA_ERROR_BAD_STATE || shake_last_error == PSA_SUCCESS) {
        shake_last_error = status;
    }
    if (locked) {
        (void) unlock();
    }
}

psa_status_t tf_psa_crypto_pqcp_shake_start(uint32_t *mark)
{
    *mark = 0;
    if (lock() != 0) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
    *mark = shake_failure_count;
    return unlock() == 0 ? PSA_SUCCESS : PSA_ERROR_SERVICE_FAILURE;
}

psa_status_t tf_psa_crypto_pqcp_shake_check(uint32_t mark, psa_status_t status)
{
    if (lock() != 0) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if (shake_failure_count != mark) {
        status = shake_last_error;
    }
    return unlock() == 0 ? status : PSA_ERROR_SERVICE_FAILURE;
}

#endif
