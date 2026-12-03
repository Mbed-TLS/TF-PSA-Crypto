/* This program includes the TF-PSA-Crypto configuration, which influences
 * the size of the types exposed by the constant-flow condition library
 * and what optimizations are used in the implementation.
 */
#include <psa/crypto.h>
#include "tf_ct_condition.h"

volatile mbedtls_ct_uint_t mbedtls_ct_zero;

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

static void hexdump(const char *name, void *p, size_t len)
{
    unsigned char *buf = p;
    printf("%s = ", name);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", buf[i]);
    }
    printf("\n");
}

#define HEXDUMP(x) hexdump(#x, &(x), sizeof(x))

int main(void)
{
    unsigned failures = 0;

    PRINT_SIZE(mbedtls_ct_condition_t);
    CHECK_SIZE(mbedtls_ct_uint_t);
    CHECK_SIZE(mbedtls_ct_int_t);
    CHECK_SIZE(size_t);
    CHECK_SIZE(ptrdiff_t);
    CHECK_SIZE(uintptr_t);

#if defined(MBEDTLS_CT_ASM)
#if defined(MBEDTLS_CT_AARCH64_ASM)
    printf("Using Aarch64 assembly\n");
#elif defined(MBEDTLS_CT_X86_64_ASM)
    printf("Using x86_64 assembly\n");
#elif defined(MBEDTLS_CT_X86_ASM)
    printf("Using x86 assembly\n");
#elif defined(MBEDTLS_CT_XTENSA_ASM)
    printf("Using Xtensa assembly\n");
#else
    printf("Using unknown assembly\n");
#endif
#else
    printf("Using plain C\n");
#endif

    /* btcdnk = but the compiler does not know */
    mbedtls_ct_uint_t forty_two_btcdnk = mbedtls_ct_compiler_opaque(42);
    HEXDUMP(forty_two_btcdnk);
    if (forty_two_btcdnk != 42) {
        /* If the compiler warns that this branch is unreachable,
         * you have a problem. */
        printf("! mbedtls_ct_compiler_opaque(42) != 42\n");
        ++failures;
    }

    mbedtls_ct_condition_t false_btcdnk = MBEDTLS_CT_FALSE;
    mbedtls_ct_condition_t true_btcdnk = MBEDTLS_CT_TRUE;
    HEXDUMP(false_btcdnk);
    HEXDUMP(true_btcdnk);

    return !!failures;
}
