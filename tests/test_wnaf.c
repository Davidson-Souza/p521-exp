#include <stdio.h>
#include <stdlib.h>
#include <openssl/bn.h>
#include "../src/p521.c"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "wnaf check failed at %d: %s\n", __LINE__, #c); exit(EXIT_FAILURE); } } while (0)

static void p521_test_wnaf(const unsigned char bytes[66]) {
    p521_scalar a;
    int32_t digits[522];
    BIGNUM *expected, *actual, *term;
    unsigned int width;
    int len, bit, previous;
    CHECK(p521_scalar_set_b66(&a, bytes));
    expected = BN_bin2bn(bytes, 66, NULL);
    actual = BN_new();
    term = BN_new();
    CHECK(expected != NULL && actual != NULL && term != NULL);
    for (width = 2; width <= 16; ++width) {
        len = p521_wnaf(digits, &a, width);
        CHECK(len >= 0 && len <= 522);
        BN_zero(actual);
        previous = -16;
        for (bit = 0; bit < 522; ++bit) {
            int32_t digit;
            unsigned int magnitude;
            digit = digits[bit];
            if (digit == 0) {
                continue;
            }
            magnitude = (unsigned int)(digit < 0 ? -digit : digit);
            CHECK(bit < len && bit - previous >= (int)width);
            CHECK((magnitude & 1U) != 0 && magnitude < (1U << (width - 1)));
            previous = bit;
            CHECK(BN_set_word(term, magnitude));
            CHECK(BN_lshift(term, term, bit));
            if (digit < 0) {
                CHECK(BN_sub(actual, actual, term));
            } else {
                CHECK(BN_add(actual, actual, term));
            }
        }
        CHECK(BN_cmp(expected, actual) == 0);
    }
    BN_free(term);
    BN_free(actual);
    BN_free(expected);
}

int main(void) {
    unsigned char bytes[66];
    p521_scalar a, one;
    unsigned int bit, i, j;
    uint64_t rng;
    memset(bytes, 0, sizeof(bytes));
    p521_test_wnaf(bytes);
    p521_scalar_set_int(&one, 1);
    p521_scalar_negate(&a, &one);
    p521_scalar_get_b66(bytes, &a);
    p521_test_wnaf(bytes);
    /* Dense runs force negative digits and the carry into bit 521. */
    memset(bytes, 0, sizeof(bytes));
    for (bit = 0; bit < 520; ++bit) {
        bytes[65 - bit / 8] |= (unsigned char)(1U << (bit % 8));
        p521_test_wnaf(bytes);
    }
    rng = UINT64_C(0x85ebca77c2b2ae63);
    for (i = 0; i < 256; ++i) {
        for (j = 0; j < 66; ++j) {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            bytes[j] = (unsigned char)rng;
        }
        bytes[0] &= 1;
        p521_scalar_reduce_b66(&a, bytes);
        p521_scalar_get_b66(bytes, &a);
        p521_test_wnaf(bytes);
    }
    puts("wnaf widths 2..16: ok");
    return EXIT_SUCCESS;
}
