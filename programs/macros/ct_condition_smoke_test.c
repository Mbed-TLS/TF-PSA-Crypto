/* This program includes the TF-PSA-Crypto configuration, which influences
 * the size of the types exposed by the constant-flow condition library
 * and what optimizations are used in the implementation.
 */
#include <psa/crypto.h>
#include "tf_ct_condition.h"

volatile mbedtls_ct_uint_t mbedtls_ct_zero;

#include <limits.h>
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

#define CHECK(cond)                               \
    do {                                               \
        if (cond) {                                    \
            printf("  %s\n", #cond);                   \
        } else {                                       \
            ++failures;                                \
            printf("! %s\n", #cond);                   \
        }                                              \
    } while (0)

static void check_ct(const char *text,
                     mbedtls_ct_condition_t value,
                     int expected,
                     unsigned *failures)
{
    int ok = 0;
    const char *value_text = "???";
    if (value == MBEDTLS_CT_TRUE) {
        ok = expected;
        value_text = "TRUE";
    } else if (value == MBEDTLS_CT_FALSE) {
        ok = !expected;
        value_text = "FALSE";
    } else {
        HEXDUMP(value);
    }
    if (!ok) {
        ++*failures;
    }
    printf("%c %s => %s\n", (ok ? ' ' : '!'), text, value_text);
}

#define CHECK_CT(ct_cond, expected) check_ct(#ct_cond, ct_cond, expected, &failures)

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

    printf("Boolean conversion:\n");
    CHECK(mbedtls_ct_bool(0) == MBEDTLS_CT_FALSE);
    CHECK(mbedtls_ct_bool(1) == MBEDTLS_CT_TRUE);
    CHECK(mbedtls_ct_bool(INT_MAX) == MBEDTLS_CT_TRUE);
    CHECK(mbedtls_ct_bool(UINT_MAX) == MBEDTLS_CT_TRUE);
    CHECK(mbedtls_ct_bool(-1) == MBEDTLS_CT_TRUE);
    mbedtls_ct_uint_t high_bit = ((mbedtls_ct_uint_t) -1) / 2 + 1u;
    CHECK(mbedtls_ct_bool(high_bit) == MBEDTLS_CT_TRUE);

    printf("Conditions:\n");
    CHECK_CT(mbedtls_ct_uint_eq(41, 42), 0);
    CHECK_CT(mbedtls_ct_uint_eq(42, 42), 1);

    CHECK_CT(mbedtls_ct_uint_ne(41, 42), 1);
    CHECK_CT(mbedtls_ct_uint_ne(42, 42), 0);

    CHECK_CT(mbedtls_ct_uint_lt(41, 42), 1);
    CHECK_CT(mbedtls_ct_uint_lt(42, 42), 0);
    CHECK_CT(mbedtls_ct_uint_lt(43, 42), 0);

    CHECK_CT(mbedtls_ct_uint_gt(41, 42), 0);
    CHECK_CT(mbedtls_ct_uint_gt(42, 42), 0);
    CHECK_CT(mbedtls_ct_uint_gt(43, 42), 1);

    CHECK_CT(mbedtls_ct_uint_le(41, 42), 1);
    CHECK_CT(mbedtls_ct_uint_le(42, 42), 1);
    CHECK_CT(mbedtls_ct_uint_le(43, 42), 0);

    CHECK_CT(mbedtls_ct_uint_ge(41, 42), 0);
    CHECK_CT(mbedtls_ct_uint_ge(42, 42), 1);
    CHECK_CT(mbedtls_ct_uint_ge(43, 42), 1);

    printf("Boolean operations:\n");
    CHECK_CT(mbedtls_ct_bool_ne(MBEDTLS_CT_FALSE, MBEDTLS_CT_FALSE), 0);
    CHECK_CT(mbedtls_ct_bool_ne(MBEDTLS_CT_FALSE, MBEDTLS_CT_TRUE), 1);
    CHECK_CT(mbedtls_ct_bool_ne(MBEDTLS_CT_TRUE, MBEDTLS_CT_FALSE), 1);
    CHECK_CT(mbedtls_ct_bool_ne(MBEDTLS_CT_TRUE, MBEDTLS_CT_TRUE), 0);

    CHECK_CT(mbedtls_ct_bool_and(MBEDTLS_CT_FALSE, MBEDTLS_CT_FALSE), 0);
    CHECK_CT(mbedtls_ct_bool_and(MBEDTLS_CT_FALSE, MBEDTLS_CT_TRUE), 0);
    CHECK_CT(mbedtls_ct_bool_and(MBEDTLS_CT_TRUE, MBEDTLS_CT_FALSE), 0);
    CHECK_CT(mbedtls_ct_bool_and(MBEDTLS_CT_TRUE, MBEDTLS_CT_TRUE), 1);

    CHECK_CT(mbedtls_ct_bool_or(MBEDTLS_CT_FALSE, MBEDTLS_CT_FALSE), 0);
    CHECK_CT(mbedtls_ct_bool_or(MBEDTLS_CT_FALSE, MBEDTLS_CT_TRUE), 1);
    CHECK_CT(mbedtls_ct_bool_or(MBEDTLS_CT_TRUE, MBEDTLS_CT_FALSE), 1);
    CHECK_CT(mbedtls_ct_bool_or(MBEDTLS_CT_TRUE, MBEDTLS_CT_TRUE), 1);

    CHECK_CT(mbedtls_ct_bool_not(MBEDTLS_CT_FALSE), 1);
    CHECK_CT(mbedtls_ct_bool_not(MBEDTLS_CT_TRUE), 0);

    printf("Data selection:\n");
    CHECK(mbedtls_ct_size_if_else_0(MBEDTLS_CT_FALSE, 42) == 0);
    CHECK(mbedtls_ct_size_if_else_0(MBEDTLS_CT_TRUE, 42) == 42);
    CHECK(mbedtls_ct_size_if(MBEDTLS_CT_FALSE, 42, 0) == 0);
    CHECK(mbedtls_ct_size_if(MBEDTLS_CT_TRUE, 42, 0) == 42);
    CHECK(mbedtls_ct_size_if(MBEDTLS_CT_FALSE, SIZE_MAX, 0) == 0);
    CHECK(mbedtls_ct_size_if(MBEDTLS_CT_TRUE, SIZE_MAX, 0) == SIZE_MAX);
    CHECK(mbedtls_ct_size_if(MBEDTLS_CT_FALSE, SIZE_MAX, 42) == 42);
    CHECK(mbedtls_ct_size_if(MBEDTLS_CT_TRUE, SIZE_MAX, 42) == SIZE_MAX);

    CHECK(mbedtls_ct_uint_if_else_0(MBEDTLS_CT_FALSE, 42) == 0);
    CHECK(mbedtls_ct_uint_if_else_0(MBEDTLS_CT_TRUE, 42) == 42);
    CHECK(mbedtls_ct_uint_if(MBEDTLS_CT_FALSE, 42, 0) == 0);
    CHECK(mbedtls_ct_uint_if(MBEDTLS_CT_TRUE, 42, 0) == 42);
    CHECK(mbedtls_ct_uint_if(MBEDTLS_CT_FALSE, UINT_MAX, 0) == 0);
    CHECK(mbedtls_ct_uint_if(MBEDTLS_CT_TRUE, UINT_MAX, 0) == UINT_MAX);
    CHECK(mbedtls_ct_uint_if(MBEDTLS_CT_FALSE, UINT_MAX, 42) == 42);
    CHECK(mbedtls_ct_uint_if(MBEDTLS_CT_TRUE, UINT_MAX, 42) == UINT_MAX);

    CHECK_CT(mbedtls_ct_bool_if(MBEDTLS_CT_FALSE, MBEDTLS_CT_FALSE, MBEDTLS_CT_FALSE), 0);
    CHECK_CT(mbedtls_ct_bool_if(MBEDTLS_CT_FALSE, MBEDTLS_CT_FALSE, MBEDTLS_CT_TRUE), 1);
    CHECK_CT(mbedtls_ct_bool_if(MBEDTLS_CT_FALSE, MBEDTLS_CT_TRUE, MBEDTLS_CT_FALSE), 0);
    CHECK_CT(mbedtls_ct_bool_if(MBEDTLS_CT_FALSE, MBEDTLS_CT_TRUE, MBEDTLS_CT_TRUE), 1);
    CHECK_CT(mbedtls_ct_bool_if(MBEDTLS_CT_TRUE, MBEDTLS_CT_FALSE, MBEDTLS_CT_FALSE), 0);
    CHECK_CT(mbedtls_ct_bool_if(MBEDTLS_CT_TRUE, MBEDTLS_CT_FALSE, MBEDTLS_CT_TRUE), 0);
    CHECK_CT(mbedtls_ct_bool_if(MBEDTLS_CT_TRUE, MBEDTLS_CT_TRUE, MBEDTLS_CT_FALSE), 1);
    CHECK_CT(mbedtls_ct_bool_if(MBEDTLS_CT_TRUE, MBEDTLS_CT_TRUE, MBEDTLS_CT_TRUE), 1);
    CHECK_CT(mbedtls_ct_bool_if_else_0(MBEDTLS_CT_FALSE, MBEDTLS_CT_FALSE), 0);
    CHECK_CT(mbedtls_ct_bool_if_else_0(MBEDTLS_CT_FALSE, MBEDTLS_CT_TRUE), 0);
    CHECK_CT(mbedtls_ct_bool_if_else_0(MBEDTLS_CT_TRUE, MBEDTLS_CT_FALSE), 0);
    CHECK_CT(mbedtls_ct_bool_if_else_0(MBEDTLS_CT_TRUE, MBEDTLS_CT_TRUE), 1);

    return !!failures;
}
