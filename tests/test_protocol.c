/* Independent EC and SHAKE oracle for packed keys and ECDH. */
#include "../src/p521.c"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <stdio.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

static void from_hex(unsigned char *out, const char *hex, size_t n) {
    size_t i;
    unsigned int b;
    CHECK(strlen(hex) == 2 * n);
    for (i = 0; i < n; ++i) {
        CHECK(sscanf(hex + 2 * i, "%2x", &b) == 1);
        out[i] = (unsigned char)b;
    }
}

static void oracle_length(EVP_MD_CTX *md, size_t n) {
    unsigned char bytes[8];
    unsigned int i;
    for (i = 0; i < 8; ++i) bytes[7-i] = (unsigned char)((uint64_t)n >> (8*i));
    CHECK(EVP_DigestUpdate(md, bytes, sizeof(bytes)));
}

static void oracle_frame(EVP_MD_CTX *md, const void *data, size_t n) {
    oracle_length(md, n);
    CHECK(EVP_DigestUpdate(md, data, n));
}

static void oracle_kdf(unsigned char out[64], const unsigned char packed[66]) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    CHECK(md != NULL && EVP_DigestInit_ex(md, EVP_shake256(), NULL));
    oracle_frame(md, "libp521/v4", 10);
    oracle_frame(md, "SHAKE256", 8);
    oracle_frame(md, "ecdh/shared", 11);
    oracle_length(md, 64);
    oracle_frame(md, packed, 66);
    CHECK(EVP_DigestFinalXOF(md, out, 64));
    EVP_MD_CTX_free(md);
}

static void oracle_pack(unsigned char packed[66], const EC_GROUP *group,
                        const EC_POINT *point, BN_CTX *bn) {
    unsigned char sec[67];
    CHECK(EC_POINT_point2oct(group, point, POINT_CONVERSION_COMPRESSED, sec, sizeof(sec), bn) == sizeof(sec));
    memcpy(packed, sec + 1, 66);
    packed[0] |= (unsigned char)((sec[0] & 1) << 7);
}

static void check_boundaries(const p521_context *ctx) {
    unsigned char one[66] = {0}, two[66] = {0}, zero[66] = {0}, invalid[66];
    unsigned char pub[66], pub2[66], expected[66], sec[133], roundtrip[66];
    unsigned char shared[64], want[64], blank[64] = {0};
    unsigned int bit;
    one[65] = 1; two[65] = 2;
    CHECK(p521_seckey_verify(one));
    CHECK(!p521_seckey_verify(zero));
    CHECK(!p521_seckey_verify(NULL));
    CHECK(!p521_seckey_verify(p521_order_b66));
    memcpy(invalid, one, 66); invalid[0] = 2;
    CHECK(!p521_seckey_verify(invalid));
    CHECK(p521_pubkey_create(ctx, pub, one));
    CHECK(p521_pubkey_create(ctx, pub2, two));
    from_hex(expected, "00433c219024277e7e682fcb288148c282747403279b1ccc06352c6e5505d769be97b3b204da6ef55507aa104a3a35c5af41cf2fa364d60fd967f43e3933ba6d783d", 66);
    CHECK(memcmp(pub2, expected, 66) == 0);
    CHECK(p521_pubkey_to_sec1(ctx, sec, 133, pub));
    CHECK(sec[0] == 4 && memcmp(sec + 1, pub, 66) == 0);
    CHECK(p521_pubkey_from_sec1(ctx, roundtrip, sec, 133));
    CHECK(memcmp(roundtrip, pub, 66) == 0);
    sec[132] ^= 1;
    CHECK(!p521_pubkey_from_sec1(ctx, roundtrip, sec, 133));
    CHECK(p521_pubkey_to_sec1(ctx, sec, 67, pub));
    CHECK(sec[0] == 2 && memcmp(sec + 1, pub, 66) == 0);
    CHECK(p521_pubkey_from_sec1(ctx, roundtrip, sec, 67));
    CHECK(memcmp(roundtrip, pub, 66) == 0);
    CHECK(!p521_pubkey_to_sec1(ctx, sec, 66, pub));
    CHECK(!p521_pubkey_from_sec1(ctx, roundtrip, sec, 66));
    memcpy(invalid, p521_order_b66, 66); --invalid[65];
    CHECK(p521_pubkey_create(ctx, roundtrip, invalid));
    pub[0] ^= 0x80;
    CHECK(memcmp(roundtrip, pub, 66) == 0);
    CHECK(p521_pubkey_to_sec1(ctx, sec, 67, pub));
    CHECK(sec[0] == 3);
    pub[0] ^= 0x80;
    for (bit = 1; bit <= 6; ++bit) {
        memcpy(invalid, pub, 66); invalid[0] |= (unsigned char)(1U << bit);
        CHECK(!p521_pubkey_to_sec1(ctx, sec, 67, invalid));
        memset(shared, 0xa5, 64);
        CHECK(!p521_ecdh(ctx, shared, one, invalid));
        CHECK(memcmp(shared, blank, 64) == 0);
    }
    memset(invalid, 0xff, 66); invalid[0] = 1;
    CHECK(!p521_pubkey_to_sec1(ctx, sec, 67, invalid));
    /* x=0 is a finite point; its packed zero bytes must not be rejected. */
    CHECK(p521_pubkey_to_sec1(ctx, sec, 67, zero));
    CHECK(sec[0] == 2 && memcmp(sec + 1, zero, 66) == 0);
    CHECK(p521_ecdh(ctx, shared, one, zero));
    oracle_kdf(want, zero);
    CHECK(memcmp(shared, want, 64) == 0);
    CHECK(p521_ecdh(ctx, shared, one, pub2));
    from_hex(want, "ff3f506cc9778137da71c9aa3f05165838049e91d5f7c026828d0c6c06b3dd1ed0007ab37146df20d150440cb1661cfc6992f04e6a84f5fa344244dcf53a42cb", 64);
    CHECK(memcmp(shared, want, 64) == 0);
    CHECK(p521_ecdh(ctx, shared, two, pub));
    CHECK(memcmp(shared, want, 64) == 0);
    memset(shared, 0xa5, 64);
    CHECK(!p521_ecdh(ctx, shared, zero, pub));
    CHECK(memcmp(shared, blank, 64) == 0);
    CHECK(!p521_ecdh(ctx, shared, p521_order_b66, pub));
    CHECK(!p521_ecdh(NULL, shared, one, pub));
    CHECK(!p521_pubkey_create(ctx, roundtrip, zero));
    CHECK(!p521_pubkey_create(ctx, roundtrip, p521_order_b66));
}

static void check_oracle(const p521_context *ctx) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    EC_POINT *point, *peer, *product;
    BN_CTX *bn = BN_CTX_new();
    BIGNUM *a = BN_new(), *b = BN_new(), *order = BN_new();
    unsigned char aa[66], bb[66], pa[66], pb[66], packed[66], left[64], right[64], want[64];
    uint64_t state = UINT64_C(0x5895e6a7f9182234);
    unsigned int round, i;
    CHECK(group && bn && a && b && order);
    point = EC_POINT_new(group); peer = EC_POINT_new(group); product = EC_POINT_new(group);
    CHECK(point && peer && product && EC_GROUP_get_order(group, order, bn));
    for (round = 0; round < 12; ++round) {
        for (i = 0; i < 66; ++i) {
            state ^= state << 13; state ^= state >> 7; state ^= state << 17;
            aa[i] = (unsigned char)state;
            bb[i] = (unsigned char)(state >> 8);
        }
        CHECK(BN_bin2bn(aa, 66, a) && BN_nnmod(a, a, order, bn));
        CHECK(BN_bin2bn(bb, 66, b) && BN_nnmod(b, b, order, bn));
        if (BN_is_zero(a)) CHECK(BN_one(a));
        if (BN_is_zero(b)) CHECK(BN_one(b));
        CHECK(BN_bn2binpad(a, aa, 66) == 66 && BN_bn2binpad(b, bb, 66) == 66);
        CHECK(p521_pubkey_create(ctx, pa, aa));
        CHECK(p521_pubkey_create(ctx, pb, bb));
        CHECK(EC_POINT_mul(group, point, a, NULL, NULL, bn));
        oracle_pack(packed, group, point, bn);
        CHECK(memcmp(pa, packed, 66) == 0);
        CHECK(EC_POINT_mul(group, peer, b, NULL, NULL, bn));
        oracle_pack(packed, group, peer, bn);
        CHECK(memcmp(pb, packed, 66) == 0);
        CHECK(EC_POINT_mul(group, product, NULL, peer, a, bn));
        oracle_pack(packed, group, product, bn);
        oracle_kdf(want, packed);
        CHECK(p521_ecdh(ctx, left, aa, pb));
        CHECK(p521_ecdh(ctx, right, bb, pa));
        CHECK(memcmp(left, want, 64) == 0 && memcmp(right, want, 64) == 0);
        pb[0] ^= 0x80;
        CHECK(EC_POINT_invert(group, product, bn));
        oracle_pack(packed, group, product, bn); oracle_kdf(want, packed);
        CHECK(p521_ecdh(ctx, left, aa, pb));
        CHECK(memcmp(left, want, 64) == 0 && memcmp(left, right, 64) != 0);
    }
    EC_POINT_free(point); EC_POINT_free(peer); EC_POINT_free(product);
    EC_GROUP_free(group); BN_CTX_free(bn); BN_free(a); BN_free(b); BN_free(order);
}

int main(void) {
    p521_context *ctx = p521_context_create();
    CHECK(ctx != NULL);
    check_boundaries(ctx);
    check_oracle(ctx);
    p521_context_destroy(ctx);
    puts("packed keys / ECDH: ok");
    return 0;
}
