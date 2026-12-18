#include "tf_array_length.h"

#include <stddef.h>
#include <stdio.h>

int main(void)
{
    unsigned failures = 0;
    size_t length;

    int int_array[3] = { 0, 1, 2 };
    length = ARRAY_LENGTH(int_array);
    printf("ARRAY_LENGTH(int_array) = %zu\n", length);
    if (length != 3) {
        ++failures;
    }

    short short_array[3] = { 0, 1, 2 };
    length = ARRAY_LENGTH(short_array);
    printf("ARRAY_LENGTH(short_array) = %zu\n", length);
    if (length != 3) {
        ++failures;
    }

    long long_array[3] = { 0, 1, 2 };
    length = ARRAY_LENGTH(long_array);
    printf("ARRAY_LENGTH(long_array) = %zu\n", length);
    if (length != 3) {
        ++failures;
    }

    char *charp_array[3] = { NULL, NULL, NULL };
    length = ARRAY_LENGTH(charp_array);
    printf("ARRAY_LENGTH(charp_array) = %zu\n", length);
    if (length != 3) {
        ++failures;
    }

    return !!failures;
}
