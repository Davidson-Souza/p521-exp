#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bn.h>

#include "../src/field_impl.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "field check failed at %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static BN_CTX *test_ctx;
static BIGNUM *test_p;
static BIGNUM *test_sqrt_exp;
static uint64_t test_rng = UINT64_C(0xc4b71e539ad8206f);

static uint64_t next_random(void) {
    test_rng ^= test_rng << 13;
    test_rng ^= test_rng >> 7;
    test_rng ^= test_rng << 17;
    return test_rng;
}

static void check_value(const p521_fe *a, const BIGNUM *expected) {
    unsigned char actual[66], reference[66];
    unsigned int i;
    for (i = 0; i < P521_FE_LIMBS - 1; ++i) {
        CHECK(a->n[i] <= P521_FE_MASK);
    }
    CHECK(a->n[P521_FE_LIMBS - 1] <= P521_FE_TOP_MASK);
    CHECK(!p521_fe_is_modulus(a));
    CHECK(!BN_is_negative(expected));
    CHECK(BN_cmp(expected, test_p) < 0);
    CHECK(BN_bn2binpad(expected, reference, 66) == 66);
    p521_fe_get_b66(actual, a);
    CHECK(memcmp(actual, reference, 66) == 0);
    CHECK(p521_fe_is_zero(a) == BN_is_zero(expected));
    CHECK(p521_fe_is_odd(a) == BN_is_odd(expected));
}

static void check_pair(const BIGNUM *a_bn, const BIGNUM *b_bn, int deep) {
    unsigned char a_bytes[66], b_bytes[66];
    p521_fe a, b, r, alias;
    BIGNUM *reference, *zero, *square;
    int valid;
    BN_CTX_start(test_ctx);
    reference = BN_CTX_get(test_ctx);
    zero = BN_CTX_get(test_ctx);
    square = BN_CTX_get(test_ctx);
    CHECK(square != NULL);
    BN_zero(zero);
    CHECK(BN_bn2binpad(a_bn, a_bytes, 66) == 66);
    CHECK(BN_bn2binpad(b_bn, b_bytes, 66) == 66);
    CHECK(p521_fe_set_b66(&a, a_bytes));
    CHECK(p521_fe_set_b66(&b, b_bytes));
    check_value(&a, a_bn);
    check_value(&b, b_bn);
    CHECK(p521_fe_equal(&a, &b) == (BN_cmp(a_bn, b_bn) == 0));

    CHECK(BN_mod_add(reference, a_bn, b_bn, test_p, test_ctx));
    p521_fe_add(&r, &a, &b);
    check_value(&r, reference);
    alias = a;
    p521_fe_add(&alias, &alias, &b);
    check_value(&alias, reference);
    alias = b;
    p521_fe_add(&alias, &a, &alias);
    check_value(&alias, reference);

    CHECK(BN_mod_sub(reference, a_bn, b_bn, test_p, test_ctx));
    p521_fe_sub(&r, &a, &b);
    check_value(&r, reference);
    alias = a;
    p521_fe_sub(&alias, &alias, &b);
    check_value(&alias, reference);
    alias = b;
    p521_fe_sub(&alias, &a, &alias);
    check_value(&alias, reference);
    alias = a;
    p521_fe_sub(&alias, &alias, &alias);
    check_value(&alias, zero);

    CHECK(BN_mod_sub(reference, zero, a_bn, test_p, test_ctx));
    p521_fe_negate(&r, &a);
    check_value(&r, reference);
    alias = a;
    p521_fe_negate(&alias, &alias);
    check_value(&alias, reference);

    CHECK(BN_mod_mul(reference, a_bn, b_bn, test_p, test_ctx));
    p521_fe_mul(&r, &a, &b);
    check_value(&r, reference);
    alias = a;
    p521_fe_mul(&alias, &alias, &b);
    check_value(&alias, reference);
    alias = b;
    p521_fe_mul(&alias, &a, &alias);
    check_value(&alias, reference);

    CHECK(BN_mod_sqr(reference, a_bn, test_p, test_ctx));
    p521_fe_sqr(&r, &a);
    check_value(&r, reference);
    alias = a;
    p521_fe_sqr(&alias, &alias);
    check_value(&alias, reference);
    alias = a;
    p521_fe_mul(&alias, &alias, &alias);
    check_value(&alias, reference);

    /* Repeated carries must leave canonical inputs for the next operation. */
    p521_fe_add(&r, &r, &a);
    CHECK(BN_mod_add(reference, reference, a_bn, test_p, test_ctx));
    p521_fe_mul(&r, &r, &b);
    CHECK(BN_mod_mul(reference, reference, b_bn, test_p, test_ctx));
    check_value(&r, reference);

    if (deep) {
        if (BN_is_zero(a_bn)) {
            BN_zero(reference);
        } else {
            CHECK(BN_mod_inverse(reference, a_bn, test_p, test_ctx) != NULL);
        }
        p521_fe_inv(&r, &a);
        check_value(&r, reference);
        alias = a;
        p521_fe_inv(&alias, &alias);
        check_value(&alias, reference);

        CHECK(BN_mod_exp(reference, a_bn, test_sqrt_exp, test_p, test_ctx));
        CHECK(BN_mod_sqr(square, reference, test_p, test_ctx));
        valid = BN_cmp(square, a_bn) == 0;
        CHECK(p521_fe_sqrt(&r, &a) == valid);
        check_value(&r, reference);
        alias = a;
        CHECK(p521_fe_sqrt(&alias, &alias) == valid);
        check_value(&alias, reference);
        p521_fe_sqr(&r, &a);
        CHECK(p521_fe_sqrt(&r, &r));
        p521_fe_sqr(&r, &r);
        CHECK(BN_mod_sqr(reference, a_bn, test_p, test_ctx));
        check_value(&r, reference);
    }
    BN_CTX_end(test_ctx);
}

static void check_decoding(void) {
    unsigned char bytes[66];
    p521_fe a;
    BIGNUM *reference;
    unsigned int bit;
    reference = BN_new();
    CHECK(reference != NULL);
    memset(bytes, 0xff, sizeof(bytes));
    bytes[0] = 1;
    CHECK(!p521_fe_set_b66(&a, bytes));
    CHECK(p521_fe_is_zero(&a));
    memset(bytes, 0, sizeof(bytes));
    for (bit = 1; bit < 8; ++bit) {
        bytes[0] = (unsigned char)(1U << bit);
        p521_fe_set_int(&a, 123);
        CHECK(!p521_fe_set_b66(&a, bytes));
        CHECK(p521_fe_is_zero(&a));
    }
    memset(bytes, 0xff, sizeof(bytes));
    CHECK(!p521_fe_set_b66(&a, bytes));
    p521_fe_set_int(&a, UINT_MAX);
    CHECK(BN_set_word(reference, UINT_MAX));
    check_value(&a, reference);
    p521_fe_clear(&a);
    BN_zero(reference);
    check_value(&a, reference);
    BN_free(reference);
}

/* Exercise the reducer's full coefficient contract, not only coefficients
 * obtainable from a particular multiplier. This catches narrowing mistakes
 * in the folded carry and both branches of the increment/correction step. */
static void check_reduction_bounds(void) {
    p521_fe_wide c[P521_FE_LIMBS], limit, value;
    p521_fe r;
    BIGNUM *expected, *term;
    unsigned char bytes[sizeof(p521_fe_wide)];
    unsigned int round, i, j;
    expected = BN_new();
    term = BN_new();
    CHECK(expected != NULL && term != NULL);
    limit = ((p521_fe_wide)(2 * P521_FE_LIMBS - 1)) << (2 * P521_FE_BITS);
    for (round = 0; round < 260; ++round) {
        BN_zero(expected);
        for (i = 0; i < P521_FE_LIMBS; ++i) {
            value = 0;
            if (round == 1 || (round == 2 && (i & 1))) {
                value = limit - 1;
            } else if (round == 3) {
                value = i == P521_FE_LIMBS - 1 ? P521_FE_TOP_MASK : P521_FE_MASK;
            } else if (round >= 4) {
                for (j = 0; j < sizeof(value); ++j) {
                    value = (value << 8) | (unsigned char)next_random();
                }
                value %= limit;
            }
            c[i] = value;
            for (j = 0; j < sizeof(bytes); ++j) {
                bytes[sizeof(bytes) - 1 - j] = (unsigned char)(value >> (8 * j));
            }
            CHECK(BN_bin2bn(bytes, sizeof(bytes), term) != NULL);
            CHECK(BN_lshift(term, term, (int)(i * P521_FE_BITS)));
            CHECK(BN_add(expected, expected, term));
        }
        CHECK(BN_nnmod(expected, expected, test_p, test_ctx));
        p521_fe_reduce(&r, c);
        check_value(&r, expected);
    }
    BN_free(term);
    BN_free(expected);
}

int main(void) {
    BIGNUM *a, *b, *one, *edge;
    unsigned char bytes[66];
    unsigned int i, j, bit, width;
    test_ctx = BN_CTX_new();
    test_p = BN_new();
    test_sqrt_exp = BN_new();
    a = BN_new();
    b = BN_new();
    one = BN_new();
    edge = BN_new();
    CHECK(test_ctx != NULL && test_p != NULL && test_sqrt_exp != NULL);
    CHECK(a != NULL && b != NULL && one != NULL && edge != NULL);
    CHECK(BN_set_bit(test_p, 521));
    CHECK(BN_sub_word(test_p, 1));
    CHECK(BN_set_bit(test_sqrt_exp, 519));
    CHECK(BN_one(one));
    check_decoding();
    check_reduction_bounds();

    BN_zero(a);
    BN_zero(b);
    check_pair(a, b, 1);
    CHECK(BN_copy(b, test_p) != NULL);
    CHECK(BN_sub_word(b, 1));
    check_pair(a, b, 1);
    check_pair(one, b, 1);
    check_pair(b, b, 1);
    CHECK(BN_copy(a, b) != NULL);
    CHECK(BN_sub_word(a, 1));
    check_pair(a, b, 1);

    /* Exercise every individual bit, including every cross-byte/limb
     * serialization boundary, both with zero-heavy and carry-heavy inputs. */
    for (bit = 0; bit < 521; ++bit) {
        BN_zero(a);
        CHECK(BN_set_bit(a, (int)bit));
        check_pair(a, b, bit % P521_FE_BITS == 0);
        CHECK(BN_sub(a, test_p, a));
        check_pair(a, b, 0);
    }

    /* All limbs at their own maximum, maximum-1, and powers immediately
     * around each limb boundary; complements force long carry chains. */
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        width = i == P521_FE_LIMBS - 1 ? P521_FE_BITS - 1 : P521_FE_BITS;
        BN_zero(edge);
        CHECK(BN_set_bit(edge, (int)width));
        CHECK(BN_sub_word(edge, 1));
        CHECK(BN_lshift(a, edge, (int)(i * P521_FE_BITS)));
        CHECK(BN_sub(b, test_p, a));
        check_pair(a, b, 1);
        check_pair(a, a, 1);
        CHECK(BN_sub_word(edge, 1));
        CHECK(BN_lshift(a, edge, (int)(i * P521_FE_BITS)));
        check_pair(a, b, 0);
        if (i != 0) {
            BN_zero(a);
            CHECK(BN_set_bit(a, (int)(i * P521_FE_BITS)));
            CHECK(BN_sub_word(a, 1));
            check_pair(a, one, 1);
        }
    }

    for (i = 0; i < 256; ++i) {
        for (j = 0; j < sizeof(bytes); ++j) {
            bytes[j] = (unsigned char)next_random();
        }
        bytes[0] &= 1;
        CHECK(BN_bin2bn(bytes, 66, a) != NULL);
        CHECK(BN_nnmod(a, a, test_p, test_ctx));
        for (j = 0; j < sizeof(bytes); ++j) {
            bytes[j] = (unsigned char)next_random();
        }
        bytes[0] &= 1;
        CHECK(BN_bin2bn(bytes, 66, b) != NULL);
        CHECK(BN_nnmod(b, b, test_p, test_ctx));
        check_pair(a, b, i < 32);
    }

    BN_free(edge);
    BN_free(one);
    BN_free(b);
    BN_free(a);
    BN_free(test_sqrt_exp);
    BN_free(test_p);
    BN_CTX_free(test_ctx);
#ifdef P521_USE_AVX2
    puts("field 18x29 AVX2: ok");
#elif defined(P521_FIELD_29)
    puts("field 18x29 scalar: ok");
#else
    puts("field 9x58 scalar: ok");
#endif
    return 0;
}
