#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include "../src/p521.c"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "elligatorsquared check failed at %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static BN_CTX *bnctx;
static BIGNUM *prime, *curve_a, *curve_b;
static EC_GROUP *group;
static uint64_t rng = UINT64_C(0x3e1bb32e18084f65);

static void random_bytes(unsigned char *out, size_t len) {
    size_t i;
    for (i = 0; i < len; ++i) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        out[i] = (unsigned char)rng;
    }
}

static void fe_matches_bn(const p521_fe *fe, const BIGNUM *bn) {
    unsigned char actual[66], expected[66];
    p521_fe_get_b66(actual, fe);
    CHECK(BN_bn2binpad(bn, expected, 66) == 66);
    CHECK(memcmp(actual, expected, 66) == 0);
}

/* Independent OpenSSL-BN implementation of RFC9380 6.6.2. Curve
 * coefficients come from OpenSSL's named P-521 group, not library limbs. */
static void oracle_map(BIGNUM *x, BIGNUM *y, const BIGNUM *u) {
    BIGNUM *t, *d, *inverse, *c, *rhs, *tmp;
    BN_CTX_start(bnctx);
    t = BN_CTX_get(bnctx); d = BN_CTX_get(bnctx);
    inverse = BN_CTX_get(bnctx); c = BN_CTX_get(bnctx);
    rhs = BN_CTX_get(bnctx); tmp = BN_CTX_get(bnctx);
    CHECK(tmp != NULL);
    CHECK(BN_mod_inverse(inverse, curve_a, prime, bnctx) != NULL);
    CHECK(BN_mod_mul(c, curve_b, inverse, prime, bnctx));
    CHECK(BN_sub(c, prime, c)); /* -B/A */
    CHECK(BN_mod_sqr(t, u, prime, bnctx));
    CHECK(BN_set_word(tmp, 4));
    CHECK(BN_mod_mul(t, t, tmp, prime, bnctx));
    CHECK(BN_mod_sub(t, prime, t, prime, bnctx));
    CHECK(BN_copy(d, t) != NULL && BN_add_word(d, 1));
    CHECK(BN_mod_mul(d, d, t, prime, bnctx));
    if (BN_is_zero(d)) {
        CHECK(BN_set_word(tmp, 12));
        CHECK(BN_mod_inverse(inverse, tmp, prime, bnctx) != NULL);
        CHECK(BN_mod_mul(x, curve_b, inverse, prime, bnctx));
    } else {
        CHECK(BN_mod_inverse(inverse, d, prime, bnctx) != NULL);
        CHECK(BN_add_word(inverse, 1));
        CHECK(BN_mod_mul(x, c, inverse, prime, bnctx));
    }
    CHECK(BN_mod_sqr(rhs, x, prime, bnctx));
    CHECK(BN_mod_mul(rhs, rhs, x, prime, bnctx));
    CHECK(BN_mod_mul(tmp, curve_a, x, prime, bnctx));
    CHECK(BN_mod_add(rhs, rhs, tmp, prime, bnctx));
    CHECK(BN_mod_add(rhs, rhs, curve_b, prime, bnctx));
    if (BN_mod_sqrt(y, rhs, prime, bnctx) == NULL) {
        ERR_clear_error();
        CHECK(BN_mod_mul(x, x, t, prime, bnctx));
        CHECK(BN_mod_sqr(rhs, x, prime, bnctx));
        CHECK(BN_mod_mul(rhs, rhs, x, prime, bnctx));
        CHECK(BN_mod_mul(tmp, curve_a, x, prime, bnctx));
        CHECK(BN_mod_add(rhs, rhs, tmp, prime, bnctx));
        CHECK(BN_mod_add(rhs, rhs, curve_b, prime, bnctx));
        CHECK(BN_mod_sqrt(y, rhs, prime, bnctx) != NULL);
    }
    if (BN_is_odd(y) != BN_is_odd(u)) CHECK(BN_sub(y, prime, y));
    BN_CTX_end(bnctx);
}

/* Independently enumerate roots in u^2 directly, rather than the
 * implementation's t=-4*u^2 coordinates. The equations are
 * 16(x-c)s^2 - 4(x-c)s - c = 0,
 * 16c*s^2 - 4(c-x)s + c-x = 0. */
static unsigned int oracle_inverse(BIGNUM *out[8], const BIGNUM *x, const BIGNUM *y) {
    BIGNUM *c, *a, *b, *d, *disc, *root, *den, *s, *u, *mx, *my, *tmp;
    unsigned int branch, sign, j, count = 0;
    BN_CTX_start(bnctx);
    c = BN_CTX_get(bnctx); a = BN_CTX_get(bnctx); b = BN_CTX_get(bnctx);
    d = BN_CTX_get(bnctx); disc = BN_CTX_get(bnctx); root = BN_CTX_get(bnctx);
    den = BN_CTX_get(bnctx); s = BN_CTX_get(bnctx); u = BN_CTX_get(bnctx);
    mx = BN_CTX_get(bnctx); my = BN_CTX_get(bnctx); tmp = BN_CTX_get(bnctx);
    CHECK(tmp != NULL);
    CHECK(BN_set_word(tmp, 3));
    CHECK(BN_mod_inverse(c, tmp, prime, bnctx) != NULL);
    CHECK(BN_mod_mul(c, c, curve_b, prime, bnctx));
    for (branch = 0; branch < 5; ++branch) {
        if (branch < 2) {
            if (branch == 0) {
                CHECK(BN_mod_sub(a, x, c, prime, bnctx));
                CHECK(BN_copy(b, a) != NULL);
                CHECK(BN_mod_sub(d, prime, c, prime, bnctx));
            } else {
                CHECK(BN_copy(a, c) != NULL);
                CHECK(BN_mod_sub(b, c, x, prime, bnctx));
                CHECK(BN_copy(d, b) != NULL);
            }
            CHECK(BN_lshift(a, a, 4) && BN_nnmod(a, a, prime, bnctx));
            CHECK(BN_lshift(b, b, 2) && BN_mod_sub(b, prime, b, prime, bnctx));
            if (BN_is_zero(a)) { CHECK(BN_is_zero(b)); continue; }
            CHECK(BN_mod_sqr(disc, b, prime, bnctx));
            CHECK(BN_mod_mul(tmp, a, d, prime, bnctx));
            CHECK(BN_lshift(tmp, tmp, 2));
            CHECK(BN_mod_sub(disc, disc, tmp, prime, bnctx));
            if (BN_mod_sqrt(root, disc, prime, bnctx) == NULL) { ERR_clear_error(); continue; }
            CHECK(BN_lshift1(den, a));
            CHECK(BN_mod_inverse(den, den, prime, bnctx) != NULL);
        }
        for (sign = 0; sign < (branch < 2 ? 2U : 1U); ++sign) {
            if (branch < 2) {
                CHECK(BN_mod_sub(s, prime, b, prime, bnctx));
                if (sign == 0) CHECK(BN_mod_add(s, s, root, prime, bnctx));
                else CHECK(BN_mod_sub(s, s, root, prime, bnctx));
                CHECK(BN_mod_mul(s, s, den, prime, bnctx));
                if (BN_mod_sqrt(u, s, prime, bnctx) == NULL) { ERR_clear_error(); continue; }
                if (BN_is_odd(u) != BN_is_odd(y)) CHECK(BN_mod_sub(u, prime, u, prime, bnctx));
            } else if (branch == 2) {
                BN_zero(u);
            } else {
                CHECK(BN_set_word(tmp, 2));
                CHECK(BN_mod_inverse(u, tmp, prime, bnctx) != NULL);
                if (branch == 4) CHECK(BN_sub(u, prime, u));
            }
            oracle_map(mx, my, u);
            if (BN_cmp(mx, x) != 0 || BN_cmp(my, y) != 0) continue;
            for (j = 0; j < count; ++j) if (BN_cmp(out[j], u) == 0) break;
            if (j == count) { CHECK(count < 7); CHECK(BN_copy(out[count++], u) != NULL); }
        }
    }
    BN_CTX_end(bnctx);
    return count;
}

static void check_map_inverse(const p521_context *ctx, const p521_elligator_constants *k,
                              const p521_fe *u) {
    unsigned char bytes[66];
    p521_ge point, mapped;
    p521_fe candidates[8];
    BIGNUM *bu, *x, *y, *inverse[8];
    unsigned int count, expected_count, i, j, found = 0;
    BN_CTX_start(bnctx);
    bu = BN_CTX_get(bnctx); x = BN_CTX_get(bnctx); y = BN_CTX_get(bnctx);
    for (i = 0; i < 8; ++i) inverse[i] = BN_CTX_get(bnctx);
    CHECK(inverse[7] != NULL);
    p521_fe_get_b66(bytes, u);
    CHECK(BN_bin2bn(bytes, 66, bu) != NULL);
    oracle_map(x, y, bu);
    p521_elligator_map(&point, u, &ctx->b, k);
    fe_matches_bn(&point.x, x); fe_matches_bn(&point.y, y);
    count = p521_elligator_inverse(candidates, &point, &ctx->b, k);
    expected_count = oracle_inverse(inverse, x, y);
    CHECK(count == expected_count && count > 0 && count <= 7);
    for (i = 0; i < count; ++i) {
        found += (unsigned int)p521_fe_equal(u, &candidates[i]);
        p521_elligator_map(&mapped, &candidates[i], &ctx->b, k);
        CHECK(p521_fe_equal(&point.x, &mapped.x) && p521_fe_equal(&point.y, &mapped.y));
        for (j = 0; j < i; ++j) CHECK(!p521_fe_equal(&candidates[i], &candidates[j]));
        p521_fe_get_b66(bytes, &candidates[i]);
        CHECK(BN_bin2bn(bytes, 66, bu) != NULL);
        for (j = 0; j < expected_count; ++j) if (BN_cmp(bu, inverse[j]) == 0) break;
        CHECK(j < expected_count);
    }
    CHECK(found == 1);
    BN_CTX_end(bnctx);
}

static void test_rfc_vectors(const p521_context *ctx, const p521_elligator_constants *k) {
    /* RFC9380 J.3.1, empty message: hash_to_field u[0]/u[1] and Q0/Q1.
     * These check the map itself, not our unrelated SHAKE transcript. */
    static const char *vectors[2][3] = {
        {
            "01e5f09974e5724f25286763f00ce76238c7a6e03dc396600350ee"
            "2c4135fb17dc555be99a4a4bae0fd303d4f66d984ed7b6a3ba3860"
            "93752a855d26d559d69e7e9e",
            "00b70ae99b6339fffac19cb9bfde2098b84f75e50ac1e80d6acb95"
            "4e4534af5f0e9c4a5b8a9c10317b8e6421574bae2b133b4f2b8c6c"
            "e4b3063da1d91d34fa2b3a3c",
            "007f368d98a4ddbf381fb354de40e44b19e43bb11a1278759f4ea7"
            "b485e1b6db33e750507c071250e3e443c1aaed61f2c28541bb54b1"
            "b456843eda1eb15ec2a9b36e"
        }, {
            "00ae593b42ca2ef93ac488e9e09a5fe5a2f6fb330d18913734ff60"
            "2f2a761fcaaf5f596e790bcc572c9140ec03f6cccc38f767f1c197"
            "5a0b4d70b392d95a0c7278aa",
            "01143d0e9cddcdacd6a9aafe1bcf8d218c0afc45d4451239e821f5"
            "d2a56df92be942660b532b2aa59a9c635ae6b30e803c45a6ac8714"
            "32452e685d661cd41cf67214",
            "00ff75515df265e996d702a5380defffab1a6d2bc232234c7bcffa"
            "433cd8aa791fbc8dcf667f08818bffa739ae25773b32073213cae9"
            "a0f2a917a0b1301a242dda0c"
        }
    };
    p521_fe u, expected;
    p521_ge point;
    unsigned char repr[132], actual[66], want[66];
    unsigned int i;
    for (i = 0; i < 2; ++i) {
        CHECK(strlen(vectors[i][0]) == 132 && strlen(vectors[i][1]) == 132 && strlen(vectors[i][2]) == 132);
        p521_fe_set_hex(&u, vectors[i][0]);
        p521_fe_get_b66(repr + 66*i, &u);
        p521_elligator_map(&point, &u, &ctx->b, k);
        p521_fe_set_hex(&expected, vectors[i][1]); CHECK(p521_fe_equal(&point.x, &expected));
        p521_fe_set_hex(&expected, vectors[i][2]); CHECK(p521_fe_equal(&point.y, &expected));
        check_map_inverse(ctx, k, &u);
    }
    p521_fe_set_hex(&point.x,
        "00fd767cebb2452030358d0e9cf907f525f50920c8f607889a6a35"
        "680727f64f4d66b161fafeb2654bea0d35086bec0a10b30b14adef"
        "3556ed9f7f1bc23cecc9c088");
    p521_fe_set_hex(&point.y,
        "0169ba78d8d851e930680322596e39c78f4fe31b97e57629ef6460"
        "ddd68f8763fd7bd767a4e94a80d3d21a3c2ee98347e024fc73ee1c"
        "27166dc3fe5eeef782be411d");
    p521_ge_packed_serialize(want, &point);
    CHECK(p521_elligatorsquared_decode(ctx, actual, repr));
    CHECK(memcmp(want, actual, 66) == 0);
}

static void test_exceptions(const p521_context *ctx, const p521_elligator_constants *k) {
    p521_fe u, v, zero, one, two, roots[2], square, candidates[8];
    p521_ge point;
    unsigned char repr[132], actual[66], expected[66], allzero[66] = {0};
    unsigned int slot, successes = 0;
    p521_fe_clear(&zero); p521_fe_set_int(&one, 1);
    p521_fe_set_int(&two, 2);
    check_map_inverse(ctx, k, &zero);
    check_map_inverse(ctx, k, &k->half);
    p521_fe_negate(&u, &k->half); check_map_inverse(ctx, k, &u);
    p521_elligator_map(&point, &zero, &ctx->b, k);
    CHECK(p521_elligator_inverse(candidates, &point, &ctx->b, k) >= 2);
    /* x=-B creates the repeated-root discriminants for both inverse
     * branches: t=-1/2 and t=-2, i.e. u^2=1/8 and u^2=1/2. */
    p521_fe_sqr(&square, &k->half);
    p521_fe_mul(&square, &square, &k->half);
    CHECK(p521_fe_sqrt(&u, &square)); check_map_inverse(ctx, k, &u);
    CHECK(p521_fe_sqrt(&u, &k->half)); check_map_inverse(ctx, k, &u);
    CHECK(p521_elligator_roots(roots, &one, &two, &one) == 1);
    p521_fe_negate(&u, &one); CHECK(p521_fe_equal(&roots[0], &u));
    CHECK(p521_elligator_roots(roots, &zero, &zero, &one) == 0);
    CHECK(p521_elligator_roots(roots, &zero, &one, &one) == 1);
    CHECK(p521_fe_equal(&roots[0], &u));
    /* x=c is the zero leading coefficient in the first inverse quadratic. */
    point.x = k->c;
    p521_ge_rhs(&square, &point.x, &ctx->b);
    if (p521_fe_sqrt(&point.y, &square)) {
        unsigned int count = p521_elligator_inverse(candidates, &point, &ctx->b, k);
        CHECK(count <= 7);
        for (slot = 0; slot < count; ++slot) check_map_inverse(ctx, k, &candidates[slot]);
    }
    /* Non-square discriminant: t^2+1=0, since p == 3 mod 4. */
    CHECK(p521_elligator_roots(roots, &one, &zero, &one) == 0);
    /* Every successful inverse slot must honor the decoder's infinity
     * fallback, not simply reject Q=P-f(u)=infinity. */
    u = one;
    p521_elligator_map(&point, &u, &ctx->b, k);
    p521_ge_packed_serialize(expected, &point);
    for (slot = 0; slot < 8; ++slot) {
        if (!p521_elligator_pair(&v, &point, &u, slot, &ctx->b, k)) continue;
        ++successes;
        p521_fe_get_b66(repr, &u); p521_fe_get_b66(repr + 66, &v);
        CHECK(p521_elligatorsquared_decode(ctx, actual, repr));
        CHECK(memcmp(actual, expected, 66) == 0);
    }
    CHECK(successes > 0 && successes < 8);
    CHECK(!p521_elligator_pair(&v, &point, &u, 7, &ctx->b, k));
    memset(repr, 0, sizeof(repr));
    CHECK(p521_elligatorsquared_decode(ctx, expected, repr));
    memset(repr, 255, sizeof(repr));
    CHECK(p521_elligatorsquared_decode(ctx, actual, repr));
    CHECK(memcmp(expected, actual, 66) == 0);
    CHECK(memcmp(actual, allzero, 66) != 0);
    CHECK(!p521_elligatorsquared_decode(NULL, actual, repr));
    CHECK(memcmp(actual, allzero, 66) == 0);
}

static void test_encoding(const p521_context *ctx, const p521_elligator_constants *k) {
    unsigned char seed[32], secret[66] = {0}, pub[66], decoded[66];
    unsigned char repr[132], again[132], mutated[132], draw[69], counter[8];
    unsigned char field[66], zero132[132] = {0};
    p521_fe u, v;
    p521_ge target;
    p521_hash_part parts[3];
    unsigned int i, j, padding0 = 0, padding1 = 0;
    uint64_t attempt;
    CHECK(P521_ELLIGATOR_ATTEMPTS == 4096);
    for (i = 0; i < 24; ++i) {
        random_bytes(seed, sizeof(seed));
        random_bytes(field, sizeof(field)); field[0] &= 1;
        CHECK(p521_fe_set_b66(&u, field)); check_map_inverse(ctx, k, &u);
        secret[65] = (unsigned char)(i + 1);
        CHECK(p521_pubkey_create(ctx, pub, secret));
        CHECK(p521_elligatorsquared_encode(ctx, repr, pub, seed));
        CHECK(p521_elligatorsquared_create(ctx, again, secret, seed));
        CHECK(memcmp(repr, again, 132) == 0);
        CHECK(p521_elligatorsquared_decode(ctx, decoded, repr));
        CHECK(memcmp(pub, decoded, 66) == 0);
        padding0 |= repr[0] & 254; padding1 |= repr[66] & 254;
        memcpy(mutated, repr, 132); mutated[0] ^= 254; mutated[66] ^= 254;
        CHECK(p521_elligatorsquared_decode(ctx, decoded, mutated));
        CHECK(memcmp(pub, decoded, 66) == 0);
        seed[0] ^= 1;
        CHECK(p521_elligatorsquared_encode(ctx, again, pub, seed));
        CHECK(memcmp(repr, again, 132) != 0);
    }
    CHECK(padding0 == 254 && padding1 == 254);
    /* Reproduce the exact framed stream and fixed-slot choice, including
     * separate padding bytes, with an all-zero seed (valid deterministic
     * test input, never an excuse to reject an RNG value or to hang). */
    memset(seed, 0, 32);
    CHECK(p521_elligatorsquared_encode(ctx, repr, pub, seed));
    CHECK(p521_ge_packed_parse(&target, pub, &ctx->b));
    parts[0].data = seed; parts[0].len = 32;
    parts[1].data = pub; parts[1].len = 66;
    parts[2].data = counter; parts[2].len = 8;
    for (attempt = 0; attempt < P521_ELLIGATOR_ATTEMPTS; ++attempt) {
        for (j = 0; j < 8; ++j) counter[7-j] = (unsigned char)(attempt >> (8*j));
        CHECK(p521_hash_expand(draw, 69, "elligatorsquared/encode", parts, 3));
        draw[0] &= 1;
        if (!p521_fe_set_b66(&u, draw)) continue;
        if (!p521_elligator_pair(&v, &target, &u, draw[66] & 7, &ctx->b, k)) continue;
        p521_fe_get_b66(again, &u); p521_fe_get_b66(again + 66, &v);
        again[0] |= draw[67] & 254; again[66] |= draw[68] & 254;
        break;
    }
    CHECK(attempt < P521_ELLIGATOR_ATTEMPTS && memcmp(repr, again, 132) == 0);
    pub[0] |= 2;
    CHECK(!p521_elligatorsquared_encode(ctx, repr, pub, seed));
    CHECK(memcmp(repr, zero132, 132) == 0);
    memset(secret, 0, 66);
    CHECK(!p521_elligatorsquared_create(ctx, repr, secret, seed));
    CHECK(memcmp(repr, zero132, 132) == 0);
    CHECK(!p521_elligatorsquared_encode(ctx, repr, pub, NULL));
    CHECK(!p521_elligatorsquared_encode(ctx, NULL, pub, seed));
}

static void test_arbitrary_decode(const p521_context *ctx) {
    unsigned char repr[132], bytes[66], actual[66], expected[66];
    BIGNUM *u = BN_new(), *x = BN_new(), *y = BN_new();
    EC_POINT *first = EC_POINT_new(group), *second = EC_POINT_new(group);
    EC_POINT *sum = EC_POINT_new(group);
    unsigned int i, j;
    CHECK(u != NULL && x != NULL && y != NULL && first != NULL && second != NULL && sum != NULL);
    for (i = 0; i < 12; ++i) {
        random_bytes(repr, sizeof(repr));
        for (j = 0; j < 2; ++j) {
            memcpy(bytes, repr + 66*j, 66); bytes[0] &= 1;
            CHECK(BN_bin2bn(bytes, 66, u) != NULL);
            CHECK(BN_nnmod(u, u, prime, bnctx));
            oracle_map(x, y, u);
            CHECK(EC_POINT_set_affine_coordinates(group, j == 0 ? first : second, x, y, bnctx));
        }
        CHECK(EC_POINT_add(group, sum, first, second, bnctx));
        if (EC_POINT_is_at_infinity(group, sum)) CHECK(EC_POINT_copy(sum, first));
        CHECK(EC_POINT_get_affine_coordinates(group, sum, x, y, bnctx));
        CHECK(BN_bn2binpad(x, expected, 66) == 66);
        expected[0] |= (unsigned char)(BN_is_odd(y) << 7);
        CHECK(p521_elligatorsquared_decode(ctx, actual, repr));
        CHECK(memcmp(actual, expected, 66) == 0);
    }
    EC_POINT_free(first); EC_POINT_free(second); EC_POINT_free(sum);
    BN_free(u); BN_free(x); BN_free(y);
}

static void test_ecdh(const p521_context *ctx) {
    unsigned char a[66] = {0}, b[66] = {0}, seed[32] = {0};
    unsigned char ours[132], theirs[132], changed[132], ab[64], ba[64], other[64];
    unsigned char zero[64] = {0}, shared[66], xbytes[66], ybytes[66];
    p521_hash_part parts[3];
    EC_POINT *point = EC_POINT_new(group);
    BIGNUM *scalar = BN_new(), *x = BN_new(), *y = BN_new();
    CHECK(point != NULL && scalar != NULL && x != NULL && y != NULL);
    a[65] = 3; b[65] = 7;
    CHECK(p521_elligatorsquared_create(ctx, ours, a, seed));
    seed[0] = 1;
    CHECK(p521_elligatorsquared_create(ctx, theirs, b, seed));
    CHECK(p521_elligatorsquared_ecdh(ctx, ab, a, ours, theirs));
    CHECK(p521_elligatorsquared_ecdh(ctx, ba, b, theirs, ours));
    CHECK(memcmp(ab, ba, 64) == 0);
    /* Independent shared EC point = 21*G, then the documented transcript. */
    CHECK(BN_set_word(scalar, 21));
    CHECK(EC_POINT_mul(group, point, scalar, NULL, NULL, bnctx));
    CHECK(EC_POINT_get_affine_coordinates(group, point, x, y, bnctx));
    CHECK(BN_bn2binpad(x, xbytes, 66) == 66 && BN_bn2binpad(y, ybytes, 66) == 66);
    memcpy(shared, xbytes, 66); shared[0] |= (unsigned char)((ybytes[65] & 1) << 7);
    parts[0].data = memcmp(ours, theirs, 132) < 0 ? ours : theirs; parts[0].len = 132;
    parts[1].data = parts[0].data == ours ? theirs : ours; parts[1].len = 132;
    parts[2].data = shared; parts[2].len = 66;
    CHECK(p521_hash_expand(other, 64, "elligatorsquared/ecdh", parts, 3));
    CHECK(memcmp(ab, other, 64) == 0);
    CHECK(!p521_elligatorsquared_ecdh(ctx, other, a, theirs, ours));
    CHECK(memcmp(other, zero, 64) == 0);
    memcpy(changed, ours, 132); changed[0] ^= 2; /* Same key, different binding. */
    CHECK(p521_elligatorsquared_ecdh(ctx, other, a, changed, theirs));
    CHECK(memcmp(other, ab, 64) != 0);
    CHECK(p521_elligatorsquared_ecdh(ctx, ba, b, theirs, changed));
    CHECK(memcmp(other, ba, 64) == 0);
    /* The total decoder also makes these valid peers. They decode to the
     * same key but must give different transcript-bound shared outputs. */
    memset(changed, 0, 132);
    CHECK(p521_elligatorsquared_ecdh(ctx, other, a, ours, changed));
    memset(changed, 255, 132);
    CHECK(p521_elligatorsquared_ecdh(ctx, ba, a, ours, changed));
    CHECK(memcmp(other, ba, 64) != 0);
    memcpy(changed, ours, 132); changed[131] ^= 1;
    CHECK(!p521_elligatorsquared_ecdh(ctx, other, a, changed, theirs));
    CHECK(memcmp(other, zero, 64) == 0);
    memset(a, 0, 66);
    CHECK(!p521_elligatorsquared_ecdh(ctx, other, a, ours, theirs));
    CHECK(memcmp(other, zero, 64) == 0);
    CHECK(!p521_elligatorsquared_ecdh(ctx, other, b, NULL, theirs));
    CHECK(!p521_elligatorsquared_ecdh(ctx, NULL, b, theirs, ours));
    EC_POINT_free(point); BN_free(scalar); BN_free(x); BN_free(y);
}

int main(void) {
    p521_context *ctx = p521_context_create();
    p521_elligator_constants constants;
    CHECK(ctx != NULL);
    bnctx = BN_CTX_new(); prime = BN_new(); curve_a = BN_new(); curve_b = BN_new();
    group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    CHECK(bnctx != NULL && prime != NULL && curve_a != NULL && curve_b != NULL && group != NULL);
    CHECK(EC_GROUP_get_curve(group, prime, curve_a, curve_b, bnctx));
    p521_elligator_init(&constants, &ctx->b);
    test_rfc_vectors(ctx, &constants);
    test_exceptions(ctx, &constants);
    test_encoding(ctx, &constants);
    test_arbitrary_decode(ctx);
    test_ecdh(ctx);
    EC_GROUP_free(group); BN_free(prime); BN_free(curve_a); BN_free(curve_b); BN_CTX_free(bnctx);
    p521_context_destroy(ctx);
    puts("elligatorsquared: RFC vectors, independent BN maps/inverses, exceptions, sampling and ECDH passed");
    return 0;
}
