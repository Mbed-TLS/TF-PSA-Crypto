/* This program includes the TF-PSA-Crypto configuration, which influences
 * the size of the types exposed by the constant-flow condition library
 * and what optimizations are used in the implementation.
 */
#include <psa/crypto.h>
#include "tf_ct_condition.h"

#include <stddef.h>
#include <stdio.h>

#define PRINT_SIZE(type) printf("sizeof(%s) = %zu\n", #type, sizeof(type))

#define CHECK_SIZE(type)                                                \
    do {                                                                \
        PRINT_SIZE(type);                                               \
        if (sizeof(type) > sizeof(mbedtls_ct_condition_t)) {            \
            ++failures;                                                 \
            printf("! Does not fit in mbedtls_ct_condition_t");         \
        }                                                               \
    } while (0)

int main(void)
{
    unsigned failures = 0;

    PRINT_SIZE(mbedtls_ct_condition_t);
    CHECK_SIZE(mbedtls_ct_uint_t);
    CHECK_SIZE(mbedtls_ct_int_t);
    CHECK_SIZE(size_t);
    CHECK_SIZE(ptrdiff_t);
    CHECK_SIZE(uintptr_t);

    return !!failures;
}
