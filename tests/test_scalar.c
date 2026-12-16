#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

#include "../src/scalar_impl.h"

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #c); \
        abort(); \
    } \
} while (0)

/* Reproducible test inputs, not a source of cryptographic randomness. */
static uint64_t test_rng_state = UINT64_C(0x5ca1a521d1ffbeef);

static void test_random_bytes(unsigned char *out, size_t len) {
    size_t i;
    for (i = 0; i < len; ++i) {
        test_rng_state ^= test_rng_state >> 12;
        test_rng_state ^= test_rng_state << 25;
        test_rng_state ^= test_rng_state >> 27;
        out[i] = (unsigned char)((test_rng_state * UINT64_C(0x2545f4914f6cdd1d)) >> 56);
    }
}

static void test_bn_bytes(unsigned char out[66], const BIGNUM *a) {
    CHECK(!BN_is_negative(a));
    CHECK(BN_num_bytes(a) <= 66);
    CHECK(BN_bn2binpad(a, out, 66) == 66);
}

static void test_scalar_from_bn(p521_scalar *r, const BIGNUM *a) {
    unsigned char bytes[66];
    test_bn_bytes(bytes, a);
    CHECK(p521_scalar_set_b66(r, bytes));
}

static void test_scalar_matches(const p521_scalar *a, const BIGNUM *expected, const BIGNUM *order, BN_CTX *ctx) {
    unsigned char bytes[66];
    BIGNUM *actual;
    p521_scalar roundtrip;
    BN_CTX_start(ctx);
    actual = BN_CTX_get(ctx);
    CHECK(actual != NULL);
    p521_scalar_get_b66(bytes, a);
    CHECK(BN_bin2bn(bytes, 66, actual) != NULL);
    CHECK(BN_cmp(actual, expected) == 0);
    CHECK(BN_cmp(actual, order) < 0);
    CHECK(a->d[8] <= UINT64_C(0x1ff));
    CHECK(p521_scalar_set_b66(&roundtrip, bytes));
    CHECK(p521_scalar_equal(a, &roundtrip));
    BN_CTX_end(ctx);
}

static void test_pair(const BIGNUM *aa, const BIGNUM *bb, const BIGNUM *order, BN_CTX *ctx, int invert) {
    p521_scalar a, b, r, alias;
    BIGNUM *expected;
    unsigned int bit;
    BN_CTX_start(ctx);
    expected = BN_CTX_get(ctx);
    CHECK(expected != NULL);
    test_scalar_from_bn(&a, aa);
    test_scalar_from_bn(&b, bb);
    test_scalar_matches(&a, aa, order, ctx);
    test_scalar_matches(&b, bb, order, ctx);
    CHECK(p521_scalar_is_zero(&a) == BN_is_zero(aa));
    CHECK(p521_scalar_is_zero(&b) == BN_is_zero(bb));
    CHECK(p521_scalar_equal(&a, &b) == (BN_cmp(aa, bb) == 0));
    for (bit = 0; bit < 640; ++bit) {
        CHECK(p521_scalar_get_bit(&a, bit) == (unsigned int)BN_is_bit_set(aa, (int)bit));
        CHECK(p521_scalar_get_bit(&b, bit) == (unsigned int)BN_is_bit_set(bb, (int)bit));
    }
    CHECK(p521_scalar_get_bit(&a, UINT_MAX) == 0);

    CHECK(BN_mod_add(expected, aa, bb, order, ctx));
    p521_scalar_add(&r, &a, &b);
    test_scalar_matches(&r, expected, order, ctx);
    alias = a;
    p521_scalar_add(&alias, &alias, &b);
    CHECK(p521_scalar_equal(&alias, &r));
    alias = b;
    p521_scalar_add(&alias, &a, &alias);
    CHECK(p521_scalar_equal(&alias, &r));
    CHECK(BN_mod_add(expected, aa, aa, order, ctx));
    alias = a;
    p521_scalar_add(&alias, &alias, &alias);
    test_scalar_matches(&alias, expected, order, ctx);

    CHECK(BN_mod_mul(expected, aa, bb, order, ctx));
    p521_scalar_mul(&r, &a, &b);
    test_scalar_matches(&r, expected, order, ctx);
    alias = a;
    p521_scalar_mul(&alias, &alias, &b);
    CHECK(p521_scalar_equal(&alias, &r));
    alias = b;
    p521_scalar_mul(&alias, &a, &alias);
    CHECK(p521_scalar_equal(&alias, &r));
    CHECK(BN_mod_sqr(expected, aa, order, ctx));
    alias = a;
    p521_scalar_mul(&alias, &alias, &alias);
    test_scalar_matches(&alias, expected, order, ctx);

    CHECK(BN_mod_sub(expected, order, aa, order, ctx));
    p521_scalar_negate(&r, &a);
    test_scalar_matches(&r, expected, order, ctx);
    alias = a;
    p521_scalar_negate(&alias, &alias);
    CHECK(p521_scalar_equal(&alias, &r));
    p521_scalar_add(&alias, &a, &r);
    CHECK(p521_scalar_is_zero(&alias));

    if (invert) {
        if (BN_is_zero(aa)) {
            BN_zero(expected);
        } else {
            CHECK(BN_mod_inverse(expected, aa, order, ctx) != NULL);
        }
        p521_scalar_inverse_var(&r, &a);
        test_scalar_matches(&r, expected, order, ctx);
        alias = a;
        p521_scalar_inverse_var(&alias, &alias);
        CHECK(p521_scalar_equal(&alias, &r));
        p521_scalar_mul(&alias, &a, &r);
        p521_scalar_set_int(&r, BN_is_zero(aa) ? 0 : 1);
        CHECK(p521_scalar_equal(&alias, &r));
    }
    BN_CTX_end(ctx);
}

static void test_encoding(const BIGNUM *order, BN_CTX *ctx) {
    static const unsigned int small[] = {0, 1, 2, 255, 256, 65535, 65536, UINT_MAX};
    BIGNUM *a, *expected;
    p521_scalar r;
    unsigned char bytes[66], encoded[66];
    unsigned int i, bit;
    int accepted;
    BN_CTX_start(ctx);
    a = BN_CTX_get(ctx);
    expected = BN_CTX_get(ctx);
    CHECK(expected != NULL);
    for (i = 0; i < sizeof(small) / sizeof(small[0]); ++i) {
        CHECK(BN_set_word(a, small[i]));
        p521_scalar_set_int(&r, small[i]);
        test_scalar_matches(&r, a, order, ctx);
    }
    for (i = 0; i < 6; ++i) {
        CHECK(BN_copy(a, order) != NULL);
        if (i == 0) {
            CHECK(BN_sub_word(a, 1));
        } else if (i == 2) {
            CHECK(BN_add_word(a, 1));
        } else if (i >= 3) {
            CHECK(BN_one(a));
            CHECK(BN_lshift(a, a, i == 5 ? 528 : 521));
            if (i != 4) {
                CHECK(BN_sub_word(a, 1));
            }
        }
        test_bn_bytes(bytes, a);
        accepted = p521_scalar_set_b66(&r, bytes);
        CHECK(accepted == (BN_cmp(a, order) < 0));
        if (accepted) {
            p521_scalar_get_b66(encoded, &r);
            CHECK(memcmp(bytes, encoded, 66) == 0);
        } else {
            CHECK(p521_scalar_is_zero(&r));
        }
        if (BN_num_bits(a) <= 521) {
            CHECK(BN_nnmod(expected, a, order, ctx));
            p521_scalar_reduce_b66(&r, bytes);
            test_scalar_matches(&r, expected, order, ctx);
        }
    }
    for (bit = 521; bit < 528; ++bit) {
        memset(bytes, 0, sizeof(bytes));
        bytes[65 - bit / 8] = (unsigned char)(1U << (bit & 7));
        CHECK(!p521_scalar_set_b66(&r, bytes));
        CHECK(p521_scalar_is_zero(&r));
    }
    for (i = 0; i < 256; ++i) {
        test_random_bytes(bytes, sizeof(bytes));
        bytes[0] &= 1;
        CHECK(BN_bin2bn(bytes, 66, a) != NULL);
        CHECK(BN_nnmod(expected, a, order, ctx));
        p521_scalar_reduce_b66(&r, bytes);
        test_scalar_matches(&r, expected, order, ctx);
        CHECK(p521_scalar_set_b66(&r, bytes) == (BN_cmp(a, order) < 0));
    }
    BN_CTX_end(ctx);
}

static void test_hash(const BIGNUM *order, BN_CTX *ctx) {
    unsigned char bytes[257], changed[257];
    BIGNUM *expected;
    p521_scalar a, b;
    size_t len;
    int mode, count;
    BN_CTX_start(ctx);
    expected = BN_CTX_get(ctx);
    CHECK(expected != NULL);
    p521_scalar_set_hash(&a, NULL, 0);
    CHECK(p521_scalar_is_zero(&a));
    for (mode = 0; mode < 3; ++mode) {
        for (len = 0; len <= sizeof(bytes); ++len) {
            if (mode == 0) {
                memset(bytes, 0, sizeof(bytes));
            } else if (mode == 1) {
                memset(bytes, 255, sizeof(bytes));
            } else {
                test_random_bytes(bytes, sizeof(bytes));
            }
            count = (int)(len < 66 ? len : 66);
            CHECK(BN_bin2bn(bytes, count, expected) != NULL);
            if (len >= 66) {
                CHECK(BN_rshift(expected, expected, 7));
            }
            CHECK(BN_nnmod(expected, expected, order, ctx));
            p521_scalar_set_hash(&a, bytes, len);
            test_scalar_matches(&a, expected, order, ctx);
            if (len >= 66) {
                memcpy(changed, bytes, sizeof(bytes));
                changed[65] ^= 127;
                memset(changed + 66, 0xa5, sizeof(changed) - 66);
                p521_scalar_set_hash(&b, changed, len);
                CHECK(p521_scalar_equal(&a, &b));
                /* Huge lengths must not overflow bit counts or read the tail. */
                p521_scalar_set_hash(&b, bytes, (size_t)-1);
                CHECK(p521_scalar_equal(&a, &b));
            }
        }
    }
    /* Exercise reduction exactly around n after the seven-bit truncation. */
    for (mode = -1; mode <= 1; ++mode) {
        CHECK(BN_copy(expected, order) != NULL);
        if (mode < 0) {
            CHECK(BN_sub_word(expected, 1));
        } else if (mode > 0) {
            CHECK(BN_add_word(expected, 1));
        }
        CHECK(BN_lshift(expected, expected, 7));
        test_bn_bytes(bytes, expected);
        p521_scalar_set_hash(&a, bytes, 66);
        CHECK(BN_rshift(expected, expected, 7));
        CHECK(BN_nnmod(expected, expected, order, ctx));
        test_scalar_matches(&a, expected, order, ctx);
    }
    BN_CTX_end(ctx);
}

int main(void) {
    BN_CTX *ctx;
    EC_GROUP *group;
    BIGNUM *order, *a, *b, *boundary[6];
    unsigned char bytes[66];
    unsigned int i, j, bit;
    ctx = BN_CTX_new();
    group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    order = BN_new();
    a = BN_new();
    b = BN_new();
    CHECK(ctx != NULL && group != NULL && order != NULL && a != NULL && b != NULL);
    CHECK(EC_GROUP_get_order(group, order, ctx));
    for (i = 0; i < 6; ++i) {
        boundary[i] = BN_new();
        CHECK(boundary[i] != NULL);
        if (i < 3) {
            CHECK(BN_set_word(boundary[i], i));
        } else {
            CHECK(BN_copy(boundary[i], order) != NULL);
            CHECK(BN_sub_word(boundary[i], i - 2));
        }
    }
    test_encoding(order, ctx);
    test_hash(order, ctx);
    for (i = 0; i < 6; ++i) {
        for (j = 0; j < 6; ++j) {
            test_pair(boundary[i], boundary[j], order, ctx, 1);
        }
    }
    /* Every bit position, especially each 64-bit limb boundary, gets both
     * long carry/borrow chains and a dense complementary multiplication. */
    for (bit = 0; bit < 521; ++bit) {
        CHECK(BN_one(a));
        CHECK(BN_lshift(a, a, (int)bit));
        CHECK(BN_sub(b, order, a));
        test_pair(a, b, order, ctx, bit % 64 == 0 || bit >= 518);
        CHECK(BN_sub_word(a, 1));
        test_pair(a, boundary[3], order, ctx, bit % 64 == 0);
        CHECK(BN_add_word(a, 2));
        test_pair(a, a, order, ctx, bit % 64 == 0);
    }
    for (i = 0; i < 256; ++i) {
        test_random_bytes(bytes, sizeof(bytes));
        bytes[0] &= 1;
        CHECK(BN_bin2bn(bytes, 66, a) != NULL);
        CHECK(BN_nnmod(a, a, order, ctx));
        test_random_bytes(bytes, sizeof(bytes));
        bytes[0] &= 1;
        CHECK(BN_bin2bn(bytes, 66, b) != NULL);
        CHECK(BN_nnmod(b, b, order, ctx));
        test_pair(a, b, order, ctx, 1);
    }
    for (i = 0; i < 6; ++i) {
        BN_free(boundary[i]);
    }
    BN_free(a);
    BN_free(b);
    BN_free(order);
    EC_GROUP_free(group);
    BN_CTX_free(ctx);
    puts("scalar differential tests: ok");
    return 0;
}
