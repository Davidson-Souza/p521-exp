/* Independent OpenSSL oracle for low-level public verification. */
#include "p521.h"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

static uint64_t rng_state = UINT64_C(0x521ea17d9c3b640f);

static void random_bytes(unsigned char *out, size_t len) {
    size_t i;
    for (i = 0; i < len; ++i) {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        out[i] = (unsigned char)rng_state;
    }
}

static void scalar_bytes(unsigned char out[66], const BIGNUM *v) {
    CHECK(BN_bn2binpad(v, out, 66) == 66);
}

static void random_scalar(BIGNUM *v, const BIGNUM *n, BN_CTX *bn) {
    unsigned char bytes[66];
    random_bytes(bytes, sizeof(bytes));
    CHECK(BN_bin2bn(bytes, sizeof(bytes), v) != NULL);
    CHECK(BN_nnmod(v, v, n, bn));
}

static void point_bytes(unsigned char out[133], const EC_GROUP *group,
                        const EC_POINT *p, BN_CTX *bn) {
    memset(out, 0, 133);
    if (!EC_POINT_is_at_infinity(group, p)) {
        CHECK(EC_POINT_point2oct(group, p, POINT_CONVERSION_UNCOMPRESSED,
                                out, 133, bn) == 133);
    }
}

static void equation(const p521_context *ctx, p521_scratch *scratch,
                     const EC_GROUP *group, BN_CTX *bn, const BIGNUM *a,
                     const EC_POINT *p, const BIGNUM *b) {
    unsigned char aa[66], bb[66], pub[133], compressed[67], got[133], want[133];
    EC_POINT *expected;
    expected = EC_POINT_new(group);
    CHECK(expected != NULL);
    scalar_bytes(aa, a);
    scalar_bytes(bb, b);
    point_bytes(pub, group, p, bn);
    CHECK(EC_POINT_mul(group, expected, a, p, b, bn));
    point_bytes(want, group, expected, bn);
    CHECK(p521_ecmult(ctx, scratch, got, aa, pub, sizeof(pub), bb));
    CHECK(memcmp(got, want, sizeof(got)) == 0);
    CHECK(EC_POINT_point2oct(group, p, POINT_CONVERSION_COMPRESSED,
                            compressed, sizeof(compressed), bn) == sizeof(compressed));
    CHECK(p521_ecmult(ctx, scratch, got, aa, compressed, sizeof(compressed), bb));
    CHECK(memcmp(got, want, sizeof(got)) == 0);
    EC_POINT_free(expected);
}

/* Deterministic TEST-ONLY ECDSA: public test secrets and nonces, OpenSSL BN/EC.
 * Hash conversion independently implements SEC1's leftmost 521 bits. */
static void sign_test(unsigned char sig[132], const unsigned char *hash, size_t len,
                      const BIGNUM *d, const BIGNUM *k, const EC_GROUP *group,
                      const BIGNUM *n, BN_CTX *bn) {
    BIGNUM *e, *r, *s, *inv;
    EC_POINT *rp;
    size_t take;
    e = BN_new(); r = BN_new(); s = BN_new(); inv = BN_new();
    rp = EC_POINT_new(group);
    CHECK(e && r && s && inv && rp);
    take = len > 66 ? 66 : len;
    BN_zero(e);
    if (take) CHECK(BN_bin2bn(hash, (int)take, e) != NULL);
    if (take == 66) CHECK(BN_rshift(e, e, 7));
    CHECK(EC_POINT_mul(group, rp, k, NULL, NULL, bn));
    CHECK(EC_POINT_get_affine_coordinates(group, rp, r, NULL, bn));
    CHECK(BN_nnmod(r, r, n, bn));
    CHECK(BN_mod_mul(s, r, d, n, bn));
    CHECK(BN_mod_add(s, s, e, n, bn));
    CHECK(BN_mod_inverse(inv, k, n, bn) != NULL);
    CHECK(BN_mod_mul(s, s, inv, n, bn));
    CHECK(!BN_is_zero(r) && !BN_is_zero(s));
    scalar_bytes(sig, r); scalar_bytes(sig + 66, s);
    BN_free(e); BN_free(r); BN_free(s); BN_free(inv); EC_POINT_free(rp);
}

static void test_signatures(const p521_context *ctx, p521_scratch *scratch,
                            const EC_GROUP *group, const BIGNUM *n, BN_CTX *bn,
                            unsigned int rounds) {
    static const size_t lengths[] = {0, 1, 32, 64, 65, 66, 80};
    unsigned char hash[80], changed[80], sig[132], bad[132], pub[133], other[133], compressed[67];
    BIGNUM *d, *k, *s;
    EC_POINT *p, *q;
    size_t i, len;
    unsigned int round;
    CHECK(rounds > 0);
    d = BN_new(); k = BN_new(); s = BN_new();
    p = EC_POINT_new(group); q = EC_POINT_new(group);
    CHECK(d && k && s && p && q);
    for (round = 0; round < rounds; ++round) {
        random_scalar(d, n, bn); random_scalar(k, n, bn);
        CHECK(!BN_is_zero(d) && !BN_is_zero(k));
        CHECK(EC_POINT_mul(group, p, d, NULL, NULL, bn));
        point_bytes(pub, group, p, bn);
        CHECK(EC_POINT_point2oct(group, p, POINT_CONVERSION_COMPRESSED,
                                compressed, sizeof(compressed), bn) == sizeof(compressed));
        CHECK(EC_POINT_add(group, q, p, EC_GROUP_get0_generator(group), bn));
        point_bytes(other, group, q, bn);
        for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
            len = lengths[i];
            random_bytes(hash, sizeof(hash));
            sign_test(sig, hash, len, d, k, group, n, bn);
            CHECK(p521_ecdsa_verify(ctx, scratch, sig, len ? hash : NULL, len, pub, sizeof(pub)));
            CHECK(p521_ecdsa_verify(ctx, scratch, sig, hash, len, compressed, sizeof(compressed)));
            CHECK(!p521_ecdsa_verify(ctx, scratch, sig, hash, len, other, sizeof(other)));
            memcpy(bad, sig, sizeof(bad)); bad[65] ^= 1;
            CHECK(!p521_ecdsa_verify(ctx, scratch, bad, hash, len, pub, sizeof(pub)));
            memcpy(bad, sig, sizeof(bad)); bad[131] ^= 1;
            CHECK(!p521_ecdsa_verify(ctx, scratch, bad, hash, len, pub, sizeof(pub)));
            CHECK(BN_bin2bn(sig + 66, 66, s) != NULL);
            CHECK(BN_sub(s, n, s)); scalar_bytes(bad + 66, s);
            memcpy(bad, sig, 66);
            CHECK(p521_ecdsa_verify(ctx, scratch, bad, hash, len, pub, sizeof(pub)));
            if (len) {
                memcpy(changed, hash, sizeof(hash)); changed[0] ^= 0x80;
                CHECK(!p521_ecdsa_verify(ctx, scratch, sig, changed, len, pub, sizeof(pub)));
            }
            if (len >= 66) {
                memcpy(changed, hash, sizeof(hash)); changed[65] ^= 0x7f;
                if (len > 66) changed[len - 1] ^= 0xff;
                CHECK(p521_ecdsa_verify(ctx, scratch, sig, changed, len, pub, sizeof(pub)));
            }
        }
    }
    memcpy(bad, sig, sizeof(bad)); memset(bad, 0, 66);
    CHECK(!p521_ecdsa_verify(ctx, scratch, bad, hash, len, pub, sizeof(pub)));
    memcpy(bad, sig, sizeof(bad)); memset(bad + 66, 0, 66);
    CHECK(!p521_ecdsa_verify(ctx, scratch, bad, hash, len, pub, sizeof(pub)));
    memcpy(bad, sig, sizeof(bad)); scalar_bytes(bad, n);
    CHECK(!p521_ecdsa_verify(ctx, scratch, bad, hash, len, pub, sizeof(pub)));
    memcpy(bad, sig, sizeof(bad)); scalar_bytes(bad + 66, n);
    CHECK(!p521_ecdsa_verify(ctx, scratch, bad, hash, len, pub, sizeof(pub)));
    CHECK(!p521_ecdsa_verify(ctx, scratch, sig, NULL, 1, pub, sizeof(pub)));
    CHECK(!p521_ecdsa_verify(ctx, scratch, NULL, hash, len, pub, sizeof(pub)));
    CHECK(!p521_ecdsa_verify(NULL, scratch, sig, hash, len, pub, sizeof(pub)));
    CHECK(!p521_ecdsa_verify(ctx, NULL, sig, hash, len, pub, sizeof(pub)));
    pub[0] = 0;
    CHECK(!p521_ecdsa_verify(ctx, scratch, sig, hash, len, pub, sizeof(pub)));
    BN_free(d); BN_free(k); BN_free(s); EC_POINT_free(p); EC_POINT_free(q);
}

static void test_invalid(const p521_context *ctx, p521_scratch *scratch,
                         const EC_GROUP *group, const BIGNUM *n, BN_CTX *bn) {
    unsigned char a[66], b[66], pub[133], bad[133], out[133], compressed[67];
    EC_POINT *trial;
    BIGNUM *x;
    unsigned int candidate;
    trial = EC_POINT_new(group); x = BN_new(); CHECK(trial && x);
    memset(a, 0, sizeof(a)); memset(b, 0, sizeof(b));
    a[65] = 1;
    point_bytes(pub, group, EC_GROUP_get0_generator(group), bn);
    scalar_bytes(b, n);
    CHECK(!p521_ecmult(ctx, scratch, out, a, pub, sizeof(pub), b));
    CHECK(!p521_ecmult(ctx, scratch, out, b, pub, sizeof(pub), a));
    memset(b, 0xff, sizeof(b));
    CHECK(!p521_ecmult(ctx, scratch, out, a, pub, sizeof(pub), b));
    memset(b, 0, sizeof(b));
    CHECK(!p521_ecmult(ctx, scratch, out, a, pub, 132, b));
    CHECK(!p521_ecmult(ctx, scratch, out, a, pub, 0, b));
    memcpy(bad, pub, sizeof(bad)); bad[0] = 6;
    CHECK(!p521_ecmult(ctx, scratch, out, a, bad, sizeof(bad), b));
    memcpy(bad, pub, sizeof(bad)); bad[132] ^= 1;
    CHECK(!p521_ecmult(ctx, scratch, out, a, bad, sizeof(bad), b));
    memcpy(bad, pub, sizeof(bad)); memset(bad + 1, 0xff, 66); bad[1] = 1;
    CHECK(!p521_ecmult(ctx, scratch, out, a, bad, sizeof(bad), b));
    memcpy(bad, pub, sizeof(bad)); memset(bad + 67, 0xff, 66); bad[67] = 1;
    CHECK(!p521_ecmult(ctx, scratch, out, a, bad, sizeof(bad), b));
    memcpy(bad, pub, sizeof(bad)); bad[1] |= 2;
    CHECK(!p521_ecmult(ctx, scratch, out, a, bad, sizeof(bad), b));
    memset(bad, 0, sizeof(bad));
    CHECK(!p521_ecmult(ctx, scratch, out, a, bad, sizeof(bad), b));
    CHECK(EC_POINT_point2oct(group, EC_GROUP_get0_generator(group), POINT_CONVERSION_COMPRESSED,
                            compressed, sizeof(compressed), bn) == sizeof(compressed));
    compressed[0] = 4;
    CHECK(!p521_ecmult(ctx, scratch, out, a, compressed, sizeof(compressed), b));
    compressed[0] = 2;
    memset(compressed + 1, 0xff, 66); compressed[1] = 1;
    CHECK(!p521_ecmult(ctx, scratch, out, a, compressed, sizeof(compressed), b));
    memset(compressed, 0, sizeof(compressed)); compressed[0] = 2;
    for (candidate = 0; candidate < 1000; ++candidate) {
        CHECK(BN_set_word(x, candidate));
        if (!EC_POINT_set_compressed_coordinates(group, trial, x, 0, bn)) break;
    }
    CHECK(candidate < 1000); scalar_bytes(compressed + 1, x);
    CHECK(!p521_ecmult(ctx, scratch, out, a, compressed, sizeof(compressed), b));
    CHECK(!p521_ecmult(NULL, scratch, out, a, pub, sizeof(pub), b));
    CHECK(!p521_ecmult(ctx, NULL, out, a, pub, sizeof(pub), b));
    CHECK(!p521_ecmult(ctx, scratch, NULL, a, pub, sizeof(pub), b));
    CHECK(!p521_ecmult(ctx, scratch, out, NULL, pub, sizeof(pub), b));
    CHECK(!p521_ecmult(ctx, scratch, out, a, NULL, sizeof(pub), b));
    CHECK(!p521_ecmult(ctx, scratch, out, a, pub, sizeof(pub), NULL));
    EC_POINT_free(trial); BN_free(x);
}

/* Exercise the astronomically rare x(R) >= n branch without guessing secrets:
 * e=0 and s=r give u1=0, u2=1, so choose Q with x(Q)=n+r. */
static void test_x_reduction(const p521_context *ctx, p521_scratch *scratch,
                             const EC_GROUP *group, const BIGNUM *n, BN_CTX *bn) {
    BIGNUM *x, *r;
    EC_POINT *q;
    unsigned char sig[132], pub[133], compressed[67];
    unsigned int attempt;
    int found;
    x = BN_dup(n); r = BN_new(); q = EC_POINT_new(group);
    CHECK(x && r && q);
    found = 0;
    for (attempt = 1; attempt <= 1000; ++attempt) {
        CHECK(BN_add_word(x, 1));
        if (EC_POINT_set_compressed_coordinates(group, q, x, 0, bn)) {
            found = 1;
            break;
        }
    }
    CHECK(found);
    CHECK(BN_set_word(r, attempt));
    scalar_bytes(sig, r); scalar_bytes(sig + 66, r);
    point_bytes(pub, group, q, bn);
    CHECK(p521_ecdsa_verify(ctx, scratch, sig, NULL, 0, pub, sizeof(pub)));
    CHECK(EC_POINT_point2oct(group, q, POINT_CONVERSION_COMPRESSED,
                            compressed, sizeof(compressed), bn) == sizeof(compressed));
    CHECK(p521_ecdsa_verify(ctx, scratch, sig, NULL, 0, compressed, sizeof(compressed)));
    /* A well-encoded signature whose verification equation is infinity. */
    CHECK(EC_POINT_copy(q, EC_GROUP_get0_generator(group)));
    CHECK(EC_POINT_invert(group, q, bn));
    point_bytes(pub, group, q, bn);
    memset(sig, 0, sizeof(sig)); sig[65] = 1; sig[131] = 1;
    compressed[0] = 1;
    CHECK(!p521_ecdsa_verify(ctx, scratch, sig, compressed, 1, pub, sizeof(pub)));
    BN_free(x); BN_free(r); EC_POINT_free(q);
}

int main(void) {
    p521_context *ctx, *prectx;
    p521_scratch *scratch, *prescratch;
    void *cmem, *smem;
    EC_GROUP *group;
    EC_POINT *p;
    BN_CTX *bn;
    BIGNUM *n, *a, *b, *d, *edge[3];
    unsigned int i, j, bit;
    const char *iteration_env;
    unsigned int random_iterations, bit_step;
    random_iterations = 64; bit_step = 13;
    iteration_env = getenv("P521_TEST_ITERS");
    if (iteration_env) {
        random_iterations = (unsigned int)strtoul(iteration_env, NULL, 10);
        CHECK(random_iterations > 0 && random_iterations <= 100000);
        if (random_iterations < 40) bit_step = 520;
    }
    group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    bn = BN_CTX_new(); n = BN_new(); a = BN_new(); b = BN_new(); d = BN_new();
    CHECK(group && bn && n && a && b && d);
    p = EC_POINT_new(group); CHECK(p);
    CHECK(EC_GROUP_get_order(group, n, bn));
    ctx = p521_context_create(); scratch = p521_scratch_create();
    CHECK(ctx && scratch);
    for (i = 0; i < 3; ++i) { edge[i] = BN_new(); CHECK(edge[i]); }
    BN_zero(edge[0]); CHECK(BN_one(edge[1])); CHECK(BN_copy(edge[2], n)); CHECK(BN_sub_word(edge[2], 1));
    CHECK(EC_POINT_copy(p, EC_GROUP_get0_generator(group)));
    for (i = 0; i < 3; ++i) {
        for (j = 0; j < 3; ++j) equation(ctx, scratch, group, bn, edge[i], p, edge[j]);
    }
    CHECK(EC_POINT_invert(group, p, bn));
    equation(ctx, scratch, group, bn, edge[1], p, edge[1]);
    /* Nontrivial odd multiples exercise equal/inverse projective additions,
     * including negative wNAF digits, not just the affine P table entry. */
    CHECK(BN_set_word(a, 3)); CHECK(BN_set_word(b, 3));
    equation(ctx, scratch, group, bn, a, p, b); /* 3G + 3(-G) = infinity */
    CHECK(EC_POINT_invert(group, p, bn));
    equation(ctx, scratch, group, bn, a, p, b); /* 3G + 3G = 6G */
    CHECK(BN_sub(b, n, b));
    equation(ctx, scratch, group, bn, a, p, b); /* 3G - 3G = infinity */
    CHECK(EC_POINT_invert(group, p, bn));
    for (bit = 0; bit <= 520; bit += bit_step) {
        BN_zero(a); CHECK(BN_set_bit(a, (int)bit));
        CHECK(BN_sub(b, n, a));
        equation(ctx, scratch, group, bn, a, p, b);
    }
    for (i = 0; i < random_iterations; ++i) {
        random_scalar(a, n, bn); random_scalar(b, n, bn); random_scalar(d, n, bn);
        CHECK(!BN_is_zero(d)); CHECK(EC_POINT_mul(group, p, d, NULL, NULL, bn));
        equation(ctx, scratch, group, bn, a, p, b);
    }
    test_invalid(ctx, scratch, group, n, bn);
    test_signatures(ctx, scratch, group, n, bn, (random_iterations + 15) / 16);
    test_x_reduction(ctx, scratch, group, n, bn);
    cmem = malloc(p521_context_preallocated_size());
    smem = malloc(p521_scratch_preallocated_size()); CHECK(cmem && smem);
    CHECK(!p521_context_preallocated_create(NULL, p521_context_preallocated_size()));
    CHECK(!p521_scratch_preallocated_create(NULL, p521_scratch_preallocated_size()));
    CHECK(!p521_context_preallocated_create(cmem, p521_context_preallocated_size() - 1));
    CHECK(!p521_scratch_preallocated_create(smem, p521_scratch_preallocated_size() - 1));
    prectx = p521_context_preallocated_create(cmem, p521_context_preallocated_size());
    prescratch = p521_scratch_preallocated_create(smem, p521_scratch_preallocated_size());
    CHECK(prectx && prescratch);
    equation(prectx, prescratch, group, bn, a, p, b);
    p521_context_destroy(prectx); p521_scratch_destroy(prescratch);
    free(cmem); free(smem);
    p521_context_destroy(ctx); p521_scratch_destroy(scratch);
    p521_context_destroy(NULL); p521_scratch_destroy(NULL);
    for (i = 0; i < 3; ++i) BN_free(edge[i]);
    EC_POINT_free(p); EC_GROUP_free(group); BN_CTX_free(bn);
    BN_free(n); BN_free(a); BN_free(b); BN_free(d);
    printf("API/OpenSSL differential tests passed (%s)\n", p521_backend_name());
    return 0;
}
