/* Exact upstream fixtures: roasbeef/libp521 revision
 * 848ce8e45789d1e3e310203b5d0944752354abce, testdata/packed66/{shake256,adaptor}.txt.
 * OpenSSL SHAKE/BN/EC independently checks the local ECDSA nonce profile and
 * signature equation; OpenSSL is a test dependency, never a library dependency. */
#include "../src/p521.c"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <stdio.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

static const unsigned char message[] = "libp521";
static const char upstream_public[] =
    "81a73d352443de29195dd91d6a64b5959479b52a6e5b123d9ab9e5ad7a112d7a8dd1ad3f"
    "164a3a4832051da6bd16b59fe21baeb490862c32ea05a5919d2ede37ad7d";
static const char upstream_signature[] =
    "80171d8a76808f07ca12a70df738d1fedacc28658e4b7589802de0a81dec770536571851"
    "2ca9a473735a7fb4f7859e7efa4230f880545104632f09996cf82b12746200ca5c2ad3cb"
    "d08d25d2b4e09307c697533a57358e3030b6ebc908cf0e02de3a56dc83de9202b24b31"
    "75a900ed76a8607acf5361c25f79f21e69e5e4b6ce31fa0112";
/* Completed adaptor signatures are ordinary Schnorr verification fixtures.
 * No adaptor signing API is implemented or exercised here. */
static const char *const upstream_completed[] = {
    "017783a3a453ba2c949508c1c47d9452d0471c4124e334ce6a8fc077f7519f320f80969"
    "ebdf45b0be188418c5b05092a3925dddec79414853f893f7ad09478684fe80101d9d8d2"
    "a0db0dd7749f7601832128196eebfc3309c6416bbf91106f3e217e1b6f4df149367cb5"
    "cd8c7b26afd1cdf17df3a1d91d398522b00230a02a28a5836592",
    "809bf4ef7700ca194ce11c0a85e4d0a5c52397d20346205cba3bb9b0b9dfbf3b5a24ce"
    "b009457f43ca82eb41f41aea048bfb740d7063da90f3cf027efbe53273d8c6010571fbe"
    "f3c7fe42f880c3e6d6dcadcb0455b3487c3f0a9cc7df1b8a42129313c4cd2be38ef8"
    "34fff4b62296a3ff119589e32be40f0ee2aec9d49ac9eade44f0738"
};

static void unhex(unsigned char *out, size_t len, const char *hex) {
    size_t i;
    CHECK(strlen(hex) == 2 * len);
    for (i = 0; i < len; ++i) {
        unsigned int a = (unsigned int)(hex[2*i] <= '9' ? hex[2*i] - '0' : hex[2*i] - 'a' + 10);
        unsigned int b = (unsigned int)(hex[2*i+1] <= '9' ? hex[2*i+1] - '0' : hex[2*i+1] - 'a' + 10);
        CHECK(a < 16 && b < 16);
        out[i] = (unsigned char)((a << 4) | b);
    }
}

static int all_zero(const unsigned char *bytes, size_t len) {
    unsigned char any = 0;
    size_t i;
    for (i = 0; i < len; ++i) any |= bytes[i];
    return any == 0;
}

static void test_schnorr(p521_context *ctx, p521_scratch *scratch) {
    unsigned char secret[66] = {0}, aux[32] = {0}, zero_aux[32] = {0};
    unsigned char pub[66], expected_pub[66], sig[132], expected[132], again[132], bad[132], other[66];
    size_t i;
    secret[65] = 3;
    aux[31] = 4;
    unhex(expected_pub, sizeof(expected_pub), upstream_public);
    unhex(expected, sizeof(expected), upstream_signature);
    CHECK(p521_pubkey_create(ctx, pub, secret));
    CHECK(memcmp(pub, expected_pub, sizeof(pub)) == 0);
    CHECK(p521_schnorr_sign(ctx, scratch, sig, secret, message, sizeof(message) - 1, aux));
    CHECK(memcmp(sig, expected, sizeof(sig)) == 0);
    CHECK((pub[0] & 0x80) != 0 && (sig[0] & 0x80) != 0);
    CHECK(p521_schnorr_verify(ctx, scratch, sig, message, sizeof(message) - 1, pub));
    CHECK(p521_schnorr_sign(ctx, scratch, again, secret, message, sizeof(message) - 1, aux));
    CHECK(memcmp(sig, again, sizeof(sig)) == 0);
    CHECK(p521_schnorr_sign(ctx, scratch, again, secret, message, sizeof(message) - 1, NULL));
    CHECK(memcmp(sig, again, sizeof(sig)) != 0);
    CHECK(p521_schnorr_sign(ctx, scratch, bad, secret, message, sizeof(message) - 1, zero_aux));
    CHECK(memcmp(again, bad, sizeof(bad)) == 0);
    for (i = 0; i < sizeof(upstream_completed) / sizeof(upstream_completed[0]); ++i) {
        unhex(bad, sizeof(bad), upstream_completed[i]);
        CHECK((bad[0] >> 7) == i);
        CHECK(p521_schnorr_verify(ctx, scratch, bad, message, sizeof(message) - 1, pub));
    }
    CHECK(!p521_schnorr_verify(ctx, scratch, sig, (const unsigned char *)"Libp521", 7, pub));
    memcpy(other, pub, sizeof(other)); other[0] ^= 0x80;
    CHECK(!p521_schnorr_verify(ctx, scratch, sig, message, 7, other));
    memcpy(bad, sig, sizeof(bad)); bad[0] ^= 0x80;
    CHECK(!p521_schnorr_verify(ctx, scratch, bad, message, 7, pub));
    memcpy(bad, sig, sizeof(bad)); bad[131] ^= 1;
    CHECK(!p521_schnorr_verify(ctx, scratch, bad, message, 7, pub));
    memcpy(bad, sig, sizeof(bad)); memcpy(bad + 66, p521_order_b66, 66);
    CHECK(!p521_schnorr_verify(ctx, scratch, bad, message, 7, pub));
    memset(bad + 66, 0, 66);
    CHECK(!p521_schnorr_verify(ctx, scratch, bad, message, 7, pub));
    memcpy(bad, sig, sizeof(bad)); memset(bad, 0xff, 66); bad[0] = 1;
    CHECK(!p521_schnorr_verify(ctx, scratch, bad, message, 7, pub));
    /* Every reserved packed bit is forbidden in both key and R. */
    for (i = 1; i <= 6; ++i) {
        memcpy(other, pub, sizeof(other)); other[0] |= (unsigned char)(1U << i);
        CHECK(!p521_schnorr_verify(ctx, scratch, sig, message, 7, other));
        memcpy(bad, sig, sizeof(bad)); bad[0] |= (unsigned char)(1U << i);
        CHECK(!p521_schnorr_verify(ctx, scratch, bad, message, 7, pub));
    }
    CHECK(p521_schnorr_sign(ctx, scratch, sig, secret, NULL, 0, NULL));
    CHECK(p521_schnorr_verify(ctx, scratch, sig, NULL, 0, pub));
    CHECK(!p521_schnorr_verify(ctx, scratch, sig, NULL, 1, pub));
    CHECK(!p521_schnorr_verify(NULL, scratch, sig, NULL, 0, pub));
    CHECK(!p521_schnorr_verify(ctx, NULL, sig, NULL, 0, pub));
    CHECK(!p521_schnorr_verify(ctx, scratch, NULL, NULL, 0, pub));
    CHECK(!p521_schnorr_verify(ctx, scratch, sig, NULL, 0, NULL));
}

static void oracle_u64(EVP_MD_CTX *md, uint64_t value) {
    unsigned char bytes[8];
    unsigned int i;
    for (i = 0; i < 8; ++i) bytes[7-i] = (unsigned char)(value >> (8*i));
    CHECK(EVP_DigestUpdate(md, bytes, sizeof(bytes)) == 1);
}

static void oracle_frame(EVP_MD_CTX *md, const unsigned char *data, size_t len) {
    oracle_u64(md, (uint64_t)len);
    if (len != 0) CHECK(EVP_DigestUpdate(md, data, len) == 1);
}

static void oracle_expand(unsigned char out[66], const char *tag,
                           const p521_hash_part *parts, size_t count) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    size_t i;
    CHECK(md != NULL);
    CHECK(EVP_DigestInit_ex(md, EVP_shake256(), NULL) == 1);
    oracle_frame(md, (const unsigned char *)"libp521/v4", 10);
    oracle_frame(md, (const unsigned char *)"SHAKE256", 8);
    oracle_frame(md, (const unsigned char *)tag, strlen(tag));
    oracle_u64(md, 66);
    for (i = 0; i < count; ++i) oracle_frame(md, parts[i].data, parts[i].len);
    CHECK(EVP_DigestFinalXOF(md, out, 66) == 1);
    EVP_MD_CTX_free(md);
}

static void oracle_hash_scalar(BIGNUM *e, const unsigned char *hash, size_t len) {
    size_t take = len > 66 ? 66 : len;
    BN_zero(e);
    if (take != 0) CHECK(BN_bin2bn(hash, (int)take, e) != NULL);
    if (take == 66) CHECK(BN_rshift(e, e, 7));
}

/* Independently verify with OpenSSL EC_POINT_mul, not libp521's verifier. */
static int oracle_verify(const EC_GROUP *group, BN_CTX *bn, const unsigned char sig[132],
                          const unsigned char *hash, size_t len, const unsigned char sec1[133]) {
    BIGNUM *r = BN_bin2bn(sig, 66, NULL), *s = BN_bin2bn(sig + 66, 66, NULL);
    BIGNUM *e = BN_new(), *inverse = BN_new(), *u = BN_new(), *v = BN_new(), *x = BN_new();
    const BIGNUM *n = EC_GROUP_get0_order(group);
    EC_POINT *p = EC_POINT_new(group), *q = EC_POINT_new(group);
    int ok = 0;
    CHECK(r && s && e && inverse && u && v && x && p && q);
    CHECK(EC_POINT_oct2point(group, p, sec1, 133, bn));
    if (BN_is_zero(r) || BN_is_zero(s) || BN_cmp(r, n) >= 0 || BN_cmp(s, n) >= 0) goto cleanup;
    oracle_hash_scalar(e, hash, len);
    CHECK(BN_mod_inverse(inverse, s, n, bn) != NULL);
    CHECK(BN_mod_mul(u, e, inverse, n, bn));
    CHECK(BN_mod_mul(v, r, inverse, n, bn));
    CHECK(EC_POINT_mul(group, q, u, p, v, bn));
    if (EC_POINT_is_at_infinity(group, q)) goto cleanup;
    CHECK(EC_POINT_get_affine_coordinates(group, q, x, NULL, bn));
    CHECK(BN_nnmod(x, x, n, bn));
    ok = BN_cmp(x, r) == 0;
cleanup:
    BN_free(r); BN_free(s); BN_free(e); BN_free(inverse); BN_free(u); BN_free(v); BN_free(x);
    EC_POINT_free(p); EC_POINT_free(q);
    return ok;
}

/* Exact signature oracle binds raw, untruncated hash bytes into the nonce;
 * SEC1 truncation belongs only to the ECDSA equation. */
static void oracle_sign(unsigned char sig[132], const EC_GROUP *group, BN_CTX *bn,
                         const unsigned char secret[66], const unsigned char *hash,
                         size_t len, const unsigned char aux[32]) {
    BIGNUM *d = BN_bin2bn(secret, 66, NULL), *k = BN_new(), *e = BN_new();
    BIGNUM *r = BN_new(), *s = BN_new(), *inverse = BN_new(), *half = BN_new();
    const BIGNUM *n = EC_GROUP_get0_order(group);
    EC_POINT *point = EC_POINT_new(group);
    unsigned char pub[66], sec1[67], masked[66], draw[66];
    p521_hash_part parts[3];
    size_t i;
    CHECK(d && k && e && r && s && inverse && half && point);
    CHECK(EC_POINT_mul(group, point, d, NULL, NULL, bn));
    CHECK(EC_POINT_point2oct(group, point, POINT_CONVERSION_COMPRESSED, sec1, sizeof(sec1), bn) == sizeof(sec1));
    memcpy(pub, sec1 + 1, 66); pub[0] |= (unsigned char)((sec1[0] & 1U) << 7);
    parts[0].data = aux; parts[0].len = 32;
    oracle_expand(masked, "ecdsa/aux", parts, 1);
    for (i = 0; i < sizeof(masked); ++i) masked[i] ^= secret[i];
    parts[0].data = masked; parts[0].len = sizeof(masked);
    parts[1].data = pub; parts[1].len = sizeof(pub);
    parts[2].data = hash; parts[2].len = len;
    oracle_expand(draw, "ecdsa/nonce", parts, 3);
    CHECK(BN_bin2bn(draw, sizeof(draw), k) != NULL);
    CHECK(BN_nnmod(k, k, n, bn));
    CHECK(!BN_is_zero(k));
    CHECK(EC_POINT_mul(group, point, k, NULL, NULL, bn));
    CHECK(EC_POINT_get_affine_coordinates(group, point, r, NULL, bn));
    CHECK(BN_nnmod(r, r, n, bn));
    oracle_hash_scalar(e, hash, len);
    CHECK(BN_mod_mul(s, r, d, n, bn));
    CHECK(BN_mod_add(s, s, e, n, bn));
    CHECK(BN_mod_inverse(inverse, k, n, bn) != NULL);
    CHECK(BN_mod_mul(s, s, inverse, n, bn));
    CHECK(!BN_is_zero(r) && !BN_is_zero(s));
    CHECK(BN_rshift1(half, n));
    if (BN_cmp(s, half) > 0) CHECK(BN_sub(s, n, s));
    CHECK(BN_bn2binpad(r, sig, 66) == 66);
    CHECK(BN_bn2binpad(s, sig + 66, 66) == 66);
    BN_free(d); BN_free(k); BN_free(e); BN_free(r); BN_free(s); BN_free(inverse); BN_free(half);
    EC_POINT_free(point);
}

static void test_ecdsa(p521_context *ctx, p521_scratch *scratch) {
    static const size_t lengths[] = {0, 1, 32, 64, 65, 66, 80};
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *bn = BN_CTX_new();
    BIGNUM *s = BN_new(), *half = BN_new();
    unsigned char secret[66] = {0}, aux[32] = {0}, zero_aux[32] = {0};
    unsigned char hash[80], changed[80], pub[66], sec1[133], sig[132], expected[132], again[132], bad[132];
    unsigned char message_hash[66];
    p521_hash_part part;
    size_t i, len;
    CHECK(group && bn && s && half);
    CHECK(BN_rshift1(half, EC_GROUP_get0_order(group)));
    secret[65] = 3; aux[31] = 4;
    for (i = 0; i < sizeof(hash); ++i) hash[i] = (unsigned char)(3 + 17 * i);
    CHECK(p521_pubkey_create(ctx, pub, secret));
    CHECK(p521_pubkey_to_sec1(ctx, sec1, sizeof(sec1), pub));
    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        len = lengths[i];
        CHECK(p521_ecdsa_sign(ctx, scratch, sig, len ? hash : NULL, len, secret, aux));
        oracle_sign(expected, group, bn, secret, len ? hash : NULL, len, aux);
        CHECK(memcmp(sig, expected, sizeof(sig)) == 0);
        CHECK(oracle_verify(group, bn, sig, hash, len, sec1));
        CHECK(p521_ecdsa_verify(ctx, scratch, sig, hash, len, sec1, sizeof(sec1)));
        CHECK(BN_bin2bn(sig + 66, 66, s) != NULL);
        CHECK(!BN_is_zero(s) && BN_cmp(s, half) <= 0);
        memcpy(bad, sig, sizeof(bad));
        CHECK(BN_sub(s, EC_GROUP_get0_order(group), s));
        CHECK(BN_bn2binpad(s, bad + 66, 66) == 66);
        CHECK(oracle_verify(group, bn, bad, hash, len, sec1));
        CHECK(p521_ecdsa_verify(ctx, scratch, bad, hash, len, sec1, sizeof(sec1)));
        memcpy(bad, sig, sizeof(bad)); bad[131] ^= 1;
        CHECK(!oracle_verify(group, bn, bad, hash, len, sec1));
        if (len != 0) {
            memcpy(changed, hash, sizeof(changed)); changed[0] ^= 0x80;
            CHECK(!oracle_verify(group, bn, sig, changed, len, sec1));
        }
    }
    CHECK(p521_ecdsa_sign(ctx, scratch, again, hash, sizeof(hash), secret, aux));
    CHECK(memcmp(sig, again, sizeof(sig)) == 0);
    CHECK(p521_ecdsa_sign(ctx, scratch, again, hash, sizeof(hash), secret, NULL));
    CHECK(memcmp(sig, again, sizeof(sig)) != 0);
    CHECK(p521_ecdsa_sign(ctx, scratch, bad, hash, sizeof(hash), secret, zero_aux));
    CHECK(memcmp(again, bad, sizeof(bad)) == 0);
    memcpy(changed, hash, sizeof(changed)); changed[65] ^= 0x7f; changed[79] ^= 1;
    CHECK(p521_ecdsa_sign(ctx, scratch, again, changed, sizeof(changed), secret, aux));
    CHECK(memcmp(sig, again, sizeof(sig)) != 0);
    CHECK(oracle_verify(group, bn, sig, changed, sizeof(changed), sec1));
    CHECK(oracle_verify(group, bn, again, hash, sizeof(hash), sec1));
    part.data = message; part.len = sizeof(message) - 1;
    oracle_expand(message_hash, "ecdsa/message", &part, 1);
    CHECK(p521_ecdsa_sign_message(ctx, scratch, sig, secret, message, part.len, aux));
    oracle_sign(expected, group, bn, secret, message_hash, sizeof(message_hash), aux);
    CHECK(memcmp(sig, expected, sizeof(sig)) == 0);
    CHECK(oracle_verify(group, bn, sig, message_hash, sizeof(message_hash), sec1));
    CHECK(p521_ecdsa_verify_message(ctx, scratch, sig, message, part.len, pub));
    CHECK(!p521_ecdsa_verify_message(ctx, scratch, sig, (const unsigned char *)"Libp521", 7, pub));
    CHECK(!p521_schnorr_verify(ctx, scratch, sig, message, part.len, pub));
    CHECK(p521_schnorr_sign(ctx, scratch, again, secret, message, part.len, aux));
    CHECK(memcmp(sig, again, sizeof(sig)) != 0);
    CHECK(!p521_ecdsa_verify_message(ctx, scratch, again, message, part.len, pub));
    CHECK(p521_ecdsa_sign_message(ctx, scratch, sig, secret, NULL, 0, NULL));
    CHECK(p521_ecdsa_verify_message(ctx, scratch, sig, NULL, 0, pub));
    CHECK(!p521_ecdsa_verify_message(ctx, scratch, sig, NULL, 1, pub));
    CHECK(!p521_ecdsa_verify_message(ctx, scratch, NULL, NULL, 0, pub));
    CHECK(!p521_ecdsa_verify_message(ctx, scratch, sig, NULL, 0, NULL));
    CHECK(!p521_ecdsa_verify_message(NULL, scratch, sig, NULL, 0, pub));
    CHECK(!p521_ecdsa_verify_message(ctx, NULL, sig, NULL, 0, pub));
    pub[0] |= 2;
    CHECK(!p521_ecdsa_verify_message(ctx, scratch, sig, NULL, 0, pub));
    BN_free(s); BN_free(half); BN_CTX_free(bn); EC_GROUP_free(group);
}

static void test_failures(p521_context *ctx, p521_scratch *scratch) {
    unsigned char secret[66] = {0}, sig[132];
    size_t i;
    for (i = 0; i < 3; ++i) {
        if (i == 1) memcpy(secret, p521_order_b66, sizeof(secret));
        if (i == 2) memset(secret, 0xff, sizeof(secret));
        memset(sig, 0xa5, sizeof(sig));
        CHECK(!p521_schnorr_sign(ctx, scratch, sig, secret, NULL, 0, NULL));
        CHECK(all_zero(sig, sizeof(sig)));
        memset(sig, 0xa5, sizeof(sig));
        CHECK(!p521_ecdsa_sign(ctx, scratch, sig, NULL, 0, secret, NULL));
        CHECK(all_zero(sig, sizeof(sig)));
        memset(sig, 0xa5, sizeof(sig));
        CHECK(!p521_ecdsa_sign_message(ctx, scratch, sig, secret, NULL, 0, NULL));
        CHECK(all_zero(sig, sizeof(sig)));
    }
    memset(secret, 0, sizeof(secret)); secret[65] = 1;
#define FAIL_CLEARS(call) do { memset(sig, 0xa5, sizeof(sig)); CHECK(!(call)); CHECK(all_zero(sig, sizeof(sig))); } while (0)
    FAIL_CLEARS(p521_schnorr_sign(ctx, scratch, sig, secret, NULL, 1, NULL));
    FAIL_CLEARS(p521_schnorr_sign(ctx, scratch, sig, NULL, NULL, 0, NULL));
    FAIL_CLEARS(p521_schnorr_sign(NULL, scratch, sig, secret, NULL, 0, NULL));
    FAIL_CLEARS(p521_schnorr_sign(ctx, NULL, sig, secret, NULL, 0, NULL));
    FAIL_CLEARS(p521_ecdsa_sign(ctx, scratch, sig, NULL, 1, secret, NULL));
    FAIL_CLEARS(p521_ecdsa_sign(ctx, scratch, sig, NULL, 0, NULL, NULL));
    FAIL_CLEARS(p521_ecdsa_sign(NULL, scratch, sig, NULL, 0, secret, NULL));
    FAIL_CLEARS(p521_ecdsa_sign(ctx, NULL, sig, NULL, 0, secret, NULL));
    FAIL_CLEARS(p521_ecdsa_sign_message(ctx, scratch, sig, secret, NULL, 1, NULL));
    FAIL_CLEARS(p521_ecdsa_sign_message(ctx, scratch, sig, NULL, NULL, 0, NULL));
    FAIL_CLEARS(p521_ecdsa_sign_message(NULL, scratch, sig, secret, NULL, 0, NULL));
    FAIL_CLEARS(p521_ecdsa_sign_message(ctx, NULL, sig, secret, NULL, 0, NULL));
#undef FAIL_CLEARS
    CHECK(!p521_schnorr_sign(ctx, scratch, NULL, secret, NULL, 0, NULL));
    CHECK(!p521_ecdsa_sign(ctx, scratch, NULL, NULL, 0, secret, NULL));
    CHECK(!p521_ecdsa_sign_message(ctx, scratch, NULL, secret, NULL, 0, NULL));
}

int main(void) {
    p521_context *ctx = p521_context_create();
    p521_scratch *scratch = p521_scratch_create();
    CHECK(ctx && scratch);
    test_schnorr(ctx, scratch);
    test_ecdsa(ctx, scratch);
    test_failures(ctx, scratch);
    p521_scratch_destroy(scratch);
    p521_context_destroy(ctx);
    puts("signature tests: ok");
    return 0;
}
