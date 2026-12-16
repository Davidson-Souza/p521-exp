#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

#include "../src/p521.c"

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: secret check failed: %s\n", __FILE__, __LINE__, #c); \
        abort(); \
    } \
} while (0)

/* Deterministic differential test inputs, never cryptographic randomness. */
static uint64_t secret_rng = UINT64_C(0x7c00521deca1beef);

static void random_bytes(unsigned char *out, size_t len) {
    size_t i;
    for (i = 0; i < len; ++i) {
        secret_rng ^= secret_rng >> 12;
        secret_rng ^= secret_rng << 25;
        secret_rng ^= secret_rng >> 27;
        out[i] = (unsigned char)((secret_rng * UINT64_C(0x2545f4914f6cdd1d)) >> 56);
    }
}

static void random_bn(BIGNUM *r, const BIGNUM *modulus, BN_CTX *ctx) {
    unsigned char bytes[66];
    random_bytes(bytes, sizeof(bytes));
    CHECK(BN_bin2bn(bytes, sizeof(bytes), r) != NULL);
    CHECK(BN_nnmod(r, r, modulus, ctx));
}

static void scalar_from_bn(p521_scalar *r, const BIGNUM *a) {
    unsigned char bytes[66];
    CHECK(BN_bn2binpad(a, bytes, sizeof(bytes)) == (int)sizeof(bytes));
    CHECK(p521_scalar_set_b66_ct(r, bytes));
}

static void scalar_matches(const p521_scalar *a, const BIGNUM *expected, const BIGNUM *n) {
    unsigned char actual[66], wanted[66];
    p521_scalar roundtrip;
    CHECK(!BN_is_negative(expected));
    CHECK(BN_cmp(expected, n) < 0);
    CHECK(a->d[8] <= UINT64_C(0x1ff));
    CHECK(BN_bn2binpad(expected, wanted, sizeof(wanted)) == (int)sizeof(wanted));
    p521_scalar_get_b66(actual, a);
    CHECK(memcmp(actual, wanted, sizeof(actual)) == 0);
    CHECK(p521_scalar_set_b66_ct(&roundtrip, actual));
    CHECK(p521_scalar_equal(a, &roundtrip));
}

static void scalar_pair(const BIGNUM *aa, const BIGNUM *bb, const BIGNUM *n,
                        BN_CTX *ctx, int invert) {
    p521_scalar a, b, r, alias;
    BIGNUM *expected, *half;
    BN_CTX_start(ctx);
    expected = BN_CTX_get(ctx);
    half = BN_CTX_get(ctx);
    CHECK(half != NULL);
    scalar_from_bn(&a, aa);
    scalar_from_bn(&b, bb);
    CHECK(BN_rshift1(half, n));
    CHECK(p521_scalar_is_high_ct(&a) == (BN_cmp(aa, half) > 0));
    CHECK(p521_scalar_is_high_ct(&b) == (BN_cmp(bb, half) > 0));
    alias = a;
    p521_scalar_cmov_ct(&alias, &b, 0);
    CHECK(p521_scalar_equal(&alias, &a));
    p521_scalar_cmov_ct(&alias, &b, 1);
    CHECK(p521_scalar_equal(&alias, &b));
    p521_scalar_cmov_ct(&alias, &alias, 1);
    CHECK(p521_scalar_equal(&alias, &b));

    CHECK(BN_mod_add(expected, aa, bb, n, ctx));
    p521_scalar_add_ct(&r, &a, &b);
    scalar_matches(&r, expected, n);
    alias = a;
    p521_scalar_add_ct(&alias, &alias, &b);
    CHECK(p521_scalar_equal(&alias, &r));
    alias = b;
    p521_scalar_add_ct(&alias, &a, &alias);
    CHECK(p521_scalar_equal(&alias, &r));
    CHECK(BN_mod_add(expected, aa, aa, n, ctx));
    alias = a;
    p521_scalar_add_ct(&alias, &alias, &alias);
    scalar_matches(&alias, expected, n);

    CHECK(BN_mod_mul(expected, aa, bb, n, ctx));
    p521_scalar_mul_ct(&r, &a, &b);
    scalar_matches(&r, expected, n);
    alias = a;
    p521_scalar_mul_ct(&alias, &alias, &b);
    CHECK(p521_scalar_equal(&alias, &r));
    alias = b;
    p521_scalar_mul_ct(&alias, &a, &alias);
    CHECK(p521_scalar_equal(&alias, &r));
    CHECK(BN_mod_sqr(expected, aa, n, ctx));
    alias = a;
    p521_scalar_mul_ct(&alias, &alias, &alias);
    scalar_matches(&alias, expected, n);

    CHECK(BN_mod_sub(expected, n, aa, n, ctx));
    p521_scalar_negate_ct(&r, &a);
    scalar_matches(&r, expected, n);
    alias = a;
    p521_scalar_negate_ct(&alias, &alias);
    CHECK(p521_scalar_equal(&alias, &r));
    p521_scalar_add_ct(&alias, &a, &r);
    CHECK(p521_scalar_is_zero(&alias));

    if (invert) {
        if (BN_is_zero(aa)) {
            BN_zero(expected);
        } else {
            CHECK(BN_mod_inverse(expected, aa, n, ctx) != NULL);
        }
        p521_scalar_inverse_ct(&r, &a);
        scalar_matches(&r, expected, n);
        alias = a;
        p521_scalar_inverse_ct(&alias, &alias);
        CHECK(p521_scalar_equal(&alias, &r));
        p521_scalar_mul_ct(&alias, &a, &r);
        p521_scalar_set_int(&r, BN_is_zero(aa) ? 0 : 1);
        CHECK(p521_scalar_equal(&alias, &r));
    }
    BN_CTX_end(ctx);
}

static void scalar_decode_case(const unsigned char bytes[66], const BIGNUM *n, BN_CTX *ctx) {
    BIGNUM *a, *expected;
    p521_scalar r;
    int valid;
    BN_CTX_start(ctx);
    a = BN_CTX_get(ctx);
    expected = BN_CTX_get(ctx);
    CHECK(expected != NULL);
    CHECK(BN_bin2bn(bytes, 66, a) != NULL);
    valid = p521_scalar_set_b66_ct(&r, bytes);
    CHECK(valid == (BN_cmp(a, n) < 0));
    if (valid) {
        scalar_matches(&r, a, n);
    } else {
        CHECK(p521_scalar_is_zero(&r));
    }
    CHECK(BN_nnmod(expected, a, n, ctx));
    p521_scalar_reduce_wide_ct(&r, bytes);
    scalar_matches(&r, expected, n);
    BN_CTX_end(ctx);
}

static void scalar_decoding(const BIGNUM *n, BN_CTX *ctx) {
    unsigned char bytes[257], changed[257];
    BIGNUM *a, *expected;
    p521_scalar r, other;
    unsigned int i, mode;
    size_t len;
    BN_CTX_start(ctx);
    a = BN_CTX_get(ctx);
    expected = BN_CTX_get(ctx);
    CHECK(expected != NULL);
    /* Every high-byte value, both empty and maximal low 520 bits. */
    for (i = 0; i < 256; ++i) {
        memset(bytes, 0, 66);
        bytes[0] = (unsigned char)i;
        scalar_decode_case(bytes, n, ctx);
        memset(bytes + 1, 255, 65);
        scalar_decode_case(bytes, n, ctx);
    }
    for (i = 0; i < 3; ++i) {
        CHECK(BN_copy(a, n) != NULL);
        if (i == 0) {
            CHECK(BN_sub_word(a, 1));
        } else if (i == 2) {
            CHECK(BN_add_word(a, 1));
        }
        CHECK(BN_bn2binpad(a, bytes, 66) == 66);
        scalar_decode_case(bytes, n, ctx);
    }
    for (i = 0; i < 256; ++i) {
        random_bytes(bytes, 66);
        scalar_decode_case(bytes, n, ctx);
    }
    p521_scalar_set_hash_ct(&r, NULL, 0);
    CHECK(p521_scalar_is_zero(&r));
    for (mode = 0; mode < 3; ++mode) {
        for (len = 0; len <= sizeof(bytes); ++len) {
            if (mode == 0) {
                memset(bytes, 0, sizeof(bytes));
            } else if (mode == 1) {
                memset(bytes, 255, sizeof(bytes));
            } else {
                random_bytes(bytes, sizeof(bytes));
            }
            CHECK(BN_bin2bn(bytes, (int)(len < 66 ? len : 66), expected) != NULL);
            if (len >= 66) {
                CHECK(BN_rshift(expected, expected, 7));
            }
            CHECK(BN_nnmod(expected, expected, n, ctx));
            p521_scalar_set_hash_ct(&r, bytes, len);
            scalar_matches(&r, expected, n);
            if (len >= 66) {
                memcpy(changed, bytes, sizeof(bytes));
                changed[65] ^= 127;
                memset(changed + 66, 0xa5, sizeof(changed) - 66);
                p521_scalar_set_hash_ct(&other, changed, len);
                CHECK(p521_scalar_equal(&r, &other));
                p521_scalar_set_hash_ct(&other, bytes, (size_t)-1);
                CHECK(p521_scalar_equal(&r, &other));
            }
        }
    }
    BN_CTX_end(ctx);
}

static void field_from_bn(p521_fe *r, const BIGNUM *a) {
    unsigned char bytes[66];
    CHECK(BN_bn2binpad(a, bytes, sizeof(bytes)) == (int)sizeof(bytes));
    CHECK(p521_fe_set_b66(r, bytes));
}

static void field_matches(const p521_fe *a, const BIGNUM *expected, const BIGNUM *p) {
    unsigned char actual[66], wanted[66];
    unsigned int i;
    CHECK(!BN_is_negative(expected));
    CHECK(BN_cmp(expected, p) < 0);
    for (i = 0; i < P521_FE_LIMBS - 1; ++i) {
        CHECK(a->n[i] <= P521_FE_MASK);
    }
    CHECK(a->n[P521_FE_LIMBS - 1] <= P521_FE_TOP_MASK);
    CHECK(!p521_fe_is_modulus(a));
    CHECK(BN_bn2binpad(expected, wanted, sizeof(wanted)) == (int)sizeof(wanted));
    p521_fe_get_b66(actual, a);
    CHECK(memcmp(actual, wanted, sizeof(actual)) == 0);
}

static void field_pair(const BIGNUM *aa, const BIGNUM *bb, const BIGNUM *p,
                       BN_CTX *ctx, int invert) {
    p521_fe a, b, r, alias;
    BIGNUM *expected;
    BN_CTX_start(ctx);
    expected = BN_CTX_get(ctx);
    CHECK(expected != NULL);
    field_from_bn(&a, aa);
    field_from_bn(&b, bb);
    CHECK(BN_mod_add(expected, aa, bb, p, ctx));
    p521_fe_add_ct(&r, &a, &b);
    field_matches(&r, expected, p);
    alias = a;
    p521_fe_add_ct(&alias, &alias, &b);
    CHECK(p521_fe_equal(&alias, &r));
    alias = b;
    p521_fe_add_ct(&alias, &a, &alias);
    CHECK(p521_fe_equal(&alias, &r));
    CHECK(BN_mod_add(expected, aa, aa, p, ctx));
    alias = a;
    p521_fe_add_ct(&alias, &alias, &alias);
    field_matches(&alias, expected, p);

    CHECK(BN_mod_sub(expected, aa, bb, p, ctx));
    p521_fe_sub_ct(&r, &a, &b);
    field_matches(&r, expected, p);
    alias = a;
    p521_fe_sub_ct(&alias, &alias, &b);
    CHECK(p521_fe_equal(&alias, &r));
    alias = b;
    p521_fe_sub_ct(&alias, &a, &alias);
    CHECK(p521_fe_equal(&alias, &r));
    alias = a;
    p521_fe_sub_ct(&alias, &alias, &alias);
    CHECK(p521_fe_is_zero(&alias));

    CHECK(BN_mod_mul(expected, aa, bb, p, ctx));
    p521_fe_mul_ct(&r, &a, &b);
    field_matches(&r, expected, p);
    alias = a;
    p521_fe_mul_ct(&alias, &alias, &b);
    CHECK(p521_fe_equal(&alias, &r));
    alias = b;
    p521_fe_mul_ct(&alias, &a, &alias);
    CHECK(p521_fe_equal(&alias, &r));
    CHECK(BN_mod_sqr(expected, aa, p, ctx));
    p521_fe_sqr_ct(&r, &a);
    field_matches(&r, expected, p);
    alias = a;
    p521_fe_sqr_ct(&alias, &alias);
    CHECK(p521_fe_equal(&alias, &r));
    alias = a;
    p521_fe_mul_ct(&alias, &alias, &alias);
    CHECK(p521_fe_equal(&alias, &r));

    if (invert) {
        if (BN_is_zero(aa)) {
            BN_zero(expected);
        } else {
            CHECK(BN_mod_inverse(expected, aa, p, ctx) != NULL);
        }
        p521_fe_inv_ct(&r, &a);
        field_matches(&r, expected, p);
        alias = a;
        p521_fe_inv_ct(&alias, &alias);
        CHECK(p521_fe_equal(&alias, &r));
    }
    BN_CTX_end(ctx);
}

static void arithmetic_tests(const BIGNUM *n, const BIGNUM *p, BN_CTX *ctx) {
    BIGNUM *edges[10], *a, *b;
    unsigned int i, j, bit;
    BN_CTX_start(ctx);
    for (i = 0; i < 10; ++i) {
        edges[i] = BN_CTX_get(ctx);
        CHECK(edges[i] != NULL);
    }
    a = BN_CTX_get(ctx);
    b = BN_CTX_get(ctx);
    CHECK(b != NULL);
    BN_zero(edges[0]);
    CHECK(BN_one(edges[1]));
    CHECK(BN_set_word(edges[2], 2));
    CHECK(BN_copy(edges[3], n) != NULL && BN_sub_word(edges[3], 1));
    CHECK(BN_copy(edges[4], n) != NULL && BN_sub_word(edges[4], 2));
    CHECK(BN_rshift1(edges[5], n));
    CHECK(BN_copy(edges[6], edges[5]) != NULL && BN_add_word(edges[6], 1));
    CHECK(BN_one(edges[7]) && BN_lshift(edges[7], edges[7], 520));
    CHECK(BN_copy(edges[8], edges[7]) != NULL && BN_sub_word(edges[8], 1));
    CHECK(BN_one(edges[9]) && BN_lshift(edges[9], edges[9], 256));
    for (i = 0; i < 10; ++i) {
        for (j = 0; j < 10; ++j) {
            scalar_pair(edges[i], edges[j], n, ctx, j == 0);
        }
    }
    /* Limb boundaries and long borrow/carry chains for the 64-bit scalar. */
    for (bit = 64; bit < 521; bit += 64) {
        CHECK(BN_one(a) && BN_lshift(a, a, (int)bit));
        CHECK(BN_copy(b, a) != NULL && BN_sub_word(b, 1));
        scalar_pair(a, b, n, ctx, 0);
        CHECK(BN_sub(b, n, a));
        scalar_pair(a, b, n, ctx, 0);
    }
    for (i = 0; i < 128; ++i) {
        random_bn(a, n, ctx);
        random_bn(b, n, ctx);
        scalar_pair(a, b, n, ctx, i % 16 == 0);
    }
    scalar_decoding(n, ctx);

    CHECK(BN_copy(edges[3], p) != NULL && BN_sub_word(edges[3], 1));
    CHECK(BN_copy(edges[4], p) != NULL && BN_sub_word(edges[4], 2));
    CHECK(BN_rshift1(edges[5], p));
    CHECK(BN_copy(edges[6], edges[5]) != NULL && BN_add_word(edges[6], 1));
    for (i = 0; i < 10; ++i) {
        for (j = 0; j < 10; ++j) {
            field_pair(edges[i], edges[j], p, ctx, j == 0);
        }
    }
    /* Exact field radix boundaries exercise the complete fixed borrow
     * sweep on both 9x58 and 18x29, including the short top limb. */
    for (bit = P521_FE_BITS; bit < 521; bit += P521_FE_BITS) {
        CHECK(BN_one(a) && BN_lshift(a, a, (int)bit));
        CHECK(BN_copy(b, a) != NULL && BN_sub_word(b, 1));
        field_pair(a, b, p, ctx, 0);
        CHECK(BN_sub(b, p, a));
        field_pair(a, b, p, ctx, 0);
    }
    for (i = 0; i < 128; ++i) {
        random_bn(a, p, ctx);
        random_bn(b, p, ctx);
        field_pair(a, b, p, ctx, i % 16 == 0);
    }
    BN_CTX_end(ctx);
}

static void ge_from_ec(p521_ge *r, const EC_GROUP *group, const EC_POINT *point, BN_CTX *ctx) {
    BIGNUM *x, *y;
    BN_CTX_start(ctx);
    x = BN_CTX_get(ctx);
    y = BN_CTX_get(ctx);
    CHECK(y != NULL);
    CHECK(EC_POINT_get_affine_coordinates(group, point, x, y, ctx));
    field_from_bn(&r->x, x);
    field_from_bn(&r->y, y);
    BN_CTX_end(ctx);
}

static void point_matches(const p521_gej *actual, const EC_GROUP *group,
                          const EC_POINT *expected, BN_CTX *ctx) {
    p521_ge affine;
    unsigned char encoded[133], wanted[133];
    int finite = p521_ge_from_gej_secret(&affine, actual);
    CHECK(finite == !EC_POINT_is_at_infinity(group, expected));
    if (!finite) {
        CHECK(p521_fe_is_zero(&affine.x));
        CHECK(p521_fe_is_zero(&affine.y));
        return;
    }
    p521_ge_serialize(encoded, &affine);
    CHECK(EC_POINT_point2oct(group, expected, POINT_CONVERSION_UNCOMPRESSED,
                            wanted, sizeof(wanted), ctx) == sizeof(wanted));
    CHECK(memcmp(encoded, wanted, sizeof(encoded)) == 0);
}

static void rescale(p521_gej *r, const p521_ge *a, const BIGNUM *scale) {
    p521_fe z2, z3;
    field_from_bn(&r->z, scale);
    p521_fe_sqr_ct(&z2, &r->z);
    p521_fe_mul_ct(&z3, &z2, &r->z);
    p521_fe_mul_ct(&r->x, &a->x, &z2);
    p521_fe_mul_ct(&r->y, &a->y, &z3);
}

static void addition_case(const p521_gej *a, const p521_gej *b, const EC_GROUP *group,
                          const EC_POINT *expected, BN_CTX *ctx) {
    p521_gej doubled, sum, alias;
    p521_gej_double_ct(&doubled, a);
    p521_gej_add_with_double_ct(&sum, a, b, &doubled);
    point_matches(&sum, group, expected, ctx);
    alias = *a;
    p521_gej_add_with_double_ct(&alias, &alias, b, &doubled);
    point_matches(&alias, group, expected, ctx);
    alias = *b;
    p521_gej_add_with_double_ct(&alias, a, &alias, &doubled);
    point_matches(&alias, group, expected, ctx);
    p521_gej_add_with_double_ct(&doubled, a, b, &doubled);
    point_matches(&doubled, group, expected, ctx);
}

static void point_tests(const EC_GROUP *group, const BIGNUM *n, const BIGNUM *p, BN_CTX *ctx) {
    BIGNUM *scalar, *base_scalar, *scale;
    EC_POINT *base, *other, *expected, *infinity;
    p521_ge affine, other_affine;
    p521_gej a, b, zero, result, alias, twice;
    p521_scalar k;
    unsigned int i;
    static const unsigned int single_bits[] = {0, 1, 63, 64, 127, 255, 256, 511, 512, 520};
    BN_CTX_start(ctx);
    scalar = BN_CTX_get(ctx);
    base_scalar = BN_CTX_get(ctx);
    scale = BN_CTX_get(ctx);
    CHECK(scale != NULL);
    base = EC_POINT_new(group);
    other = EC_POINT_new(group);
    expected = EC_POINT_new(group);
    infinity = EC_POINT_new(group);
    CHECK(base != NULL && other != NULL && expected != NULL && infinity != NULL);
    CHECK(EC_POINT_set_to_infinity(group, infinity));
    p521_gej_clear(&zero);
    point_matches(&zero, group, infinity, ctx);
    /* Infinity's X and Y are immaterial, even for affine conversion. */
    p521_fe_set_int(&zero.x, 17);
    p521_fe_set_int(&zero.y, 23);
    point_matches(&zero, group, infinity, ctx);
    p521_gej_double_ct(&result, &zero);
    point_matches(&result, group, infinity, ctx);
    addition_case(&zero, &zero, group, infinity, ctx);

    CHECK(EC_POINT_copy(base, EC_GROUP_get0_generator(group)));
    ge_from_ec(&affine, group, base, ctx);
    for (i = 0; i < 6; ++i) {
        if (i < 3) {
            CHECK(BN_set_word(scalar, i));
        } else if (i < 5) {
            CHECK(BN_copy(scalar, n) != NULL && BN_sub_word(scalar, i - 2));
        } else {
            CHECK(BN_rshift1(scalar, n));
        }
        scalar_from_bn(&k, scalar);
        p521_gej_mul_secret(&result, &affine, &k);
        CHECK(EC_POINT_mul(group, expected, NULL, base, scalar, ctx));
        point_matches(&result, group, expected, ctx);
    }
    for (i = 0; i < sizeof(single_bits) / sizeof(single_bits[0]); ++i) {
        CHECK(BN_one(scalar) && BN_lshift(scalar, scalar, (int)single_bits[i]));
        scalar_from_bn(&k, scalar);
        p521_gej_mul_secret(&result, &affine, &k);
        CHECK(EC_POINT_mul(group, expected, NULL, base, scalar, ctx));
        point_matches(&result, group, expected, ctx);
    }
    for (i = 0; i < 16; ++i) {
        random_bn(base_scalar, n, ctx);
        CHECK(BN_add_word(base_scalar, 1));
        /* The reproducible sample need not depend on avoiding n by chance. */
        if (BN_cmp(base_scalar, n) == 0) {
            CHECK(BN_one(base_scalar));
        }
        CHECK(EC_POINT_mul(group, base, base_scalar, NULL, NULL, ctx));
        ge_from_ec(&affine, group, base, ctx);
        random_bn(scalar, n, ctx);
        scalar_from_bn(&k, scalar);
        p521_gej_mul_secret(&result, &affine, &k);
        CHECK(EC_POINT_mul(group, expected, NULL, base, scalar, ctx));
        point_matches(&result, group, expected, ctx);

        random_bn(scale, p, ctx);
        if (BN_is_zero(scale)) {
            CHECK(BN_one(scale));
        }
        rescale(&a, &affine, scale);
        point_matches(&a, group, base, ctx);
        p521_gej_double_ct(&result, &a);
        CHECK(EC_POINT_dbl(group, expected, base, ctx));
        point_matches(&result, group, expected, ctx);
        alias = a;
        p521_gej_double_ct(&alias, &alias);
        point_matches(&alias, group, expected, ctx);
        p521_gej_double_ct(&twice, &a);
        alias = a;
        p521_gej_add_with_double_ct(&alias, &alias, &alias, &twice);
        point_matches(&alias, group, expected, ctx);

        /* Equal points with different Z: h=rr=0 must select doubling. */
        CHECK(BN_set_word(scale, 2));
        rescale(&b, &affine, scale);
        addition_case(&a, &b, group, expected, ctx);
        addition_case(&zero, &a, group, base, ctx);
        addition_case(&a, &zero, group, base, ctx);

        /* Opposite points with different Z: h=0, rr!=0 selects infinity. */
        CHECK(EC_POINT_copy(other, base) && EC_POINT_invert(group, other, ctx));
        ge_from_ec(&other_affine, group, other, ctx);
        rescale(&b, &other_affine, scale);
        addition_case(&a, &b, group, infinity, ctx);

        CHECK(EC_POINT_dbl(group, other, base, ctx));
        ge_from_ec(&other_affine, group, other, ctx);
        rescale(&b, &other_affine, scale);
        CHECK(EC_POINT_add(group, expected, base, other, ctx));
        addition_case(&a, &b, group, expected, ctx);
    }
    /* Exercise y=0 doubling even though a finite order-2 point is not on
     * this prime-order curve: the formula's exceptional mask is explicit. */
    p521_gej_set_ge(&a, &affine);
    p521_fe_clear(&a.y);
    p521_gej_double_ct(&result, &a);
    CHECK(p521_fe_is_zero(&result.x));
    CHECK(p521_fe_is_zero(&result.y));
    CHECK(p521_fe_is_zero(&result.z));
    EC_POINT_free(base);
    EC_POINT_free(other);
    EC_POINT_free(expected);
    EC_POINT_free(infinity);
    BN_CTX_end(ctx);
}

int main(void) {
    BN_CTX *ctx = BN_CTX_new();
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BIGNUM *n = BN_new(), *p = BN_new();
    CHECK(ctx != NULL && group != NULL && n != NULL && p != NULL);
    CHECK(EC_GROUP_get_order(group, n, ctx));
    CHECK(EC_GROUP_get_curve(group, p, NULL, NULL, ctx));
    arithmetic_tests(n, p, ctx);
    point_tests(group, n, p, ctx);
    BN_free(n);
    BN_free(p);
    EC_GROUP_free(group);
    BN_CTX_free(ctx);
    puts("secret arithmetic differential tests passed");
    return 0;
}
