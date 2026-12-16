/* Independent BN/EC/EVP oracle; no production implementation is included.
 * Single-threaded fuzz entrypoints share immutable curve data and BN scratch. */
#include "openssl.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecerr.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !OPENSSL_VERSION_PREREQ(3, 2)
#error "P521 fuzz native RFC6979 oracle requires OpenSSL >= 3.2"
#endif
#ifndef OSSL_SIGNATURE_PARAM_NONCE_TYPE
#error "P521 fuzz oracle requires provider nonce-type support"
#endif

static EC_GROUP *curve;
static BN_CTX *scratch;
static BIGNUM *prime, *coefficient_b, *sqrt_exponent;
static const BIGNUM *order;
static EVP_MD *shake256, *sha512;

static void fatal(const char *what, int line) {
    fprintf(stderr, "OpenSSL oracle infrastructure failure at openssl.c:%d: %s\n", line, what);
    ERR_print_errors_fp(stderr);
    abort();
}
#define REQUIRE(c) do { if (!(c)) fatal(#c, __LINE__); } while (0)

static BIGNUM *temporary(void) {
    BIGNUM *v = BN_CTX_get(scratch);
    REQUIRE(v != NULL);
    return v;
}

static void decode(BIGNUM *v, const unsigned char bytes[66]) {
    REQUIRE(BN_bin2bn(bytes, 66, v) != NULL);
}

static void encode(unsigned char bytes[66], const BIGNUM *v) {
    REQUIRE(BN_bn2binpad(v, bytes, 66) == 66);
}

static int scalar_valid(const BIGNUM *v, int nonzero) {
    return BN_cmp(v, order) < 0 && (!nonzero || !BN_is_zero(v));
}

static EC_POINT *new_point(void) {
    EC_POINT *p = EC_POINT_new(curve);
    REQUIRE(p != NULL);
    return p;
}

/* Validate coordinates ourselves before asking EC to import them. In particular,
 * arbitrary decoder/provider failures are never mistaken for invalid points.
 * For p=2^521-1, y=rhs^((p+1)/4) is a square root iff y^2=rhs. */
static int parse_sec1(EC_POINT *p, const unsigned char *bytes, size_t len) {
    BIGNUM *x, *y, *rhs, *t;
    int ok = 0, compressed;
    if (bytes == NULL) return 0;
    compressed = len == 67 && (bytes[0] == 2 || bytes[0] == 3);
    if (!compressed && !(len == 133 && bytes[0] == 4)) return 0;
    BN_CTX_start(scratch);
    x = temporary(); y = temporary(); rhs = temporary(); t = temporary();
    decode(x, bytes + 1);
    if (BN_cmp(x, prime) >= 0) goto done;
    REQUIRE(BN_mod_sqr(rhs, x, prime, scratch));
    REQUIRE(BN_mod_mul(rhs, rhs, x, prime, scratch));
    REQUIRE(BN_mod_add(t, x, x, prime, scratch));
    REQUIRE(BN_mod_add(t, t, x, prime, scratch));
    REQUIRE(BN_mod_sub(rhs, rhs, t, prime, scratch));
    REQUIRE(BN_mod_add(rhs, rhs, coefficient_b, prime, scratch));
    if (compressed) {
        REQUIRE(BN_mod_exp(y, rhs, sqrt_exponent, prime, scratch));
        REQUIRE(BN_mod_sqr(t, y, prime, scratch));
        if (BN_cmp(t, rhs) != 0) goto done;
        if (BN_is_odd(y) != (bytes[0] & 1)) {
            if (BN_is_zero(y)) goto done;
            REQUIRE(BN_sub(y, prime, y));
        }
    } else {
        decode(y, bytes + 67);
        if (BN_cmp(y, prime) >= 0) goto done;
        REQUIRE(BN_mod_sqr(t, y, prime, scratch));
        if (BN_cmp(t, rhs) != 0) goto done;
    }
    REQUIRE(EC_POINT_set_affine_coordinates(curve, p, x, y, scratch));
    ok = 1;
done:
    BN_CTX_end(scratch);
    return ok;
}

static int parse_packed(EC_POINT *p, const unsigned char packed[66]) {
    unsigned char bytes[67];
    if (packed == NULL || (packed[0] & 0x7e) != 0) return 0;
    bytes[0] = (unsigned char)(2 | (packed[0] >> 7));
    memcpy(bytes + 1, packed, 66);
    bytes[1] &= 1;
    return parse_sec1(p, bytes, sizeof(bytes));
}

static void pack(unsigned char out[66], const EC_POINT *p) {
    unsigned char bytes[67];
    REQUIRE(EC_POINT_is_at_infinity(curve, p) == 0);
    REQUIRE(EC_POINT_point2oct(curve, p, POINT_CONVERSION_COMPRESSED,
                             bytes, sizeof(bytes), scratch) == sizeof(bytes));
    memcpy(out, bytes + 1, 66);
    out[0] |= (unsigned char)((bytes[0] & 1) << 7);
}

/* Provider-native keys, built from validated EC points and optional scalars.
 * No EC_KEY compatibility or legacy signature/derive implementation is used. */
static EVP_PKEY *provider_key(const EC_POINT *public_point, const BIGNUM *private_scalar) {
    unsigned char public_bytes[133];
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params;
    REQUIRE(ctx != NULL && builder != NULL);
    REQUIRE(EC_POINT_point2oct(curve, public_point, POINT_CONVERSION_UNCOMPRESSED,
                             public_bytes, sizeof(public_bytes), scratch) == sizeof(public_bytes));
    REQUIRE(OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME, "secp521r1", 0));
    REQUIRE(OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY,
                                           public_bytes, sizeof(public_bytes)));
    if (private_scalar != NULL)
        REQUIRE(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PRIV_KEY, private_scalar));
    params = OSSL_PARAM_BLD_to_param(builder);
    REQUIRE(params != NULL);
    REQUIRE(EVP_PKEY_fromdata_init(ctx) == 1);
    REQUIRE(EVP_PKEY_fromdata(ctx, &key, private_scalar != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
                              params) == 1);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

void fz_ossl_reduce(unsigned char out[66], const unsigned char in[66], int field) {
    BIGNUM *a;
    BN_CTX_start(scratch);
    a = temporary();
    decode(a, in);
    REQUIRE(BN_nnmod(a, a, field ? prime : order, scratch));
    encode(out, a);
    BN_CTX_end(scratch);
}

int fz_ossl_field(unsigned op, unsigned char out[66], const unsigned char a_bytes[66],
                  const unsigned char b_bytes[66]) {
    BIGNUM *a, *b, *r;
    int ok = 0;
    if (op > 5) return 0;
    BN_CTX_start(scratch);
    a = temporary(); b = temporary(); r = temporary();
    decode(a, a_bytes);
    if (BN_cmp(a, prime) >= 0) goto done;
    if (op < 3) {
        decode(b, b_bytes);
        if (BN_cmp(b, prime) >= 0) goto done;
    }
    switch (op) {
    case 0: REQUIRE(BN_mod_add(r, a, b, prime, scratch)); break;
    case 1: REQUIRE(BN_mod_sub(r, a, b, prime, scratch)); break;
    case 2: REQUIRE(BN_mod_mul(r, a, b, prime, scratch)); break;
    case 3: REQUIRE(BN_mod_sqr(r, a, prime, scratch)); break;
    case 4:
        if (BN_is_zero(a)) BN_zero(r);
        else REQUIRE(BN_mod_inverse(r, a, prime, scratch) != NULL);
        break;
    case 5:
        BN_zero(r);
        REQUIRE(BN_mod_sub(r, r, a, prime, scratch));
        break;
    }
    encode(out, r);
    ok = 1;
done:
    BN_CTX_end(scratch);
    return ok;
}

int fz_ossl_scalar(unsigned op, unsigned char out[66], const unsigned char a_bytes[66],
                   const unsigned char b_bytes[66]) {
    BIGNUM *a, *b, *r;
    int ok = 0;
    if (op > 5) return 0;
    BN_CTX_start(scratch);
    a = temporary(); b = temporary(); r = temporary();
    decode(a, a_bytes);
    if (op < 4 && !scalar_valid(a, 0)) goto done;
    if (op < 2) {
        decode(b, b_bytes);
        if (!scalar_valid(b, 0)) goto done;
    }
    switch (op) {
    case 0: REQUIRE(BN_mod_add(r, a, b, order, scratch)); break;
    case 1: REQUIRE(BN_mod_mul(r, a, b, order, scratch)); break;
    case 2:
        BN_zero(r);
        REQUIRE(BN_mod_sub(r, r, a, order, scratch));
        break;
    case 3:
        if (BN_is_zero(a)) BN_zero(r);
        else REQUIRE(BN_mod_inverse(r, a, order, scratch) != NULL);
        break;
    case 4: REQUIRE(BN_nnmod(r, a, order, scratch)); break;
    case 5:
        /* SEC1 keeps the leftmost 521 bits, unlike full 528-bit reduction. */
        REQUIRE(BN_rshift(a, a, 7));
        REQUIRE(BN_nnmod(r, a, order, scratch));
        break;
    }
    encode(out, r);
    ok = 1;
done:
    BN_CTX_end(scratch);
    return ok;
}

int fz_ossl_pubkey(unsigned char out[66], const unsigned char secret[66]) {
    BIGNUM *d;
    EC_POINT *p;
    int ok = 0;
    BN_CTX_start(scratch);
    d = temporary(); decode(d, secret);
    if (!scalar_valid(d, 1)) goto done;
    p = new_point();
    REQUIRE(EC_POINT_mul(curve, p, d, NULL, NULL, scratch));
    pack(out, p);
    EC_POINT_free(p);
    ok = 1;
done:
    BN_CTX_end(scratch);
    return ok;
}

int fz_ossl_from_sec1(unsigned char out[66], const unsigned char *bytes, size_t len) {
    EC_POINT *p = new_point();
    int ok = parse_sec1(p, bytes, len);
    if (ok) pack(out, p);
    EC_POINT_free(p);
    return ok;
}

int fz_ossl_to_sec1(unsigned char *out, size_t outlen, const unsigned char packed[66]) {
    EC_POINT *p;
    int ok;
    if (out == NULL || (outlen != 67 && outlen != 133)) return 0;
    p = new_point();
    ok = parse_packed(p, packed);
    if (ok) REQUIRE(EC_POINT_point2oct(curve, p, outlen == 67 ? POINT_CONVERSION_COMPRESSED :
                                      POINT_CONVERSION_UNCOMPRESSED, out, outlen, scratch) == outlen);
    EC_POINT_free(p);
    return ok;
}

int fz_ossl_ecmult(unsigned char out[133], const unsigned char a_bytes[66],
                   const unsigned char *bytes, size_t len, const unsigned char b_bytes[66]) {
    BIGNUM *a, *b;
    EC_POINT *p = new_point(), *q = new_point();
    int ok = 0;
    BN_CTX_start(scratch);
    a = temporary(); b = temporary();
    decode(a, a_bytes); decode(b, b_bytes);
    if (!scalar_valid(a, 0) || !scalar_valid(b, 0) || !parse_sec1(p, bytes, len)) goto done;
    REQUIRE(EC_POINT_mul(curve, q, a, p, b, scratch));
    if (EC_POINT_is_at_infinity(curve, q)) memset(out, 0, 133);
    else REQUIRE(EC_POINT_point2oct(curve, q, POINT_CONVERSION_UNCOMPRESSED, out, 133, scratch) == 133);
    ok = 1;
done:
    BN_CTX_end(scratch);
    EC_POINT_free(p); EC_POINT_free(q);
    return ok;
}

static void absorb_u64(EVP_MD_CTX *md, size_t len) {
    unsigned char bytes[8];
    unsigned i;
    for (i = 0; i < 8; ++i) bytes[7 - i] = (unsigned char)((uint64_t)len >> (8 * i));
    REQUIRE(EVP_DigestUpdate(md, bytes, sizeof(bytes)) == 1);
}

static void absorb_frame(EVP_MD_CTX *md, const void *bytes, size_t len) {
    absorb_u64(md, len);
    if (len != 0) REQUIRE(EVP_DigestUpdate(md, bytes, len) == 1);
}

int fz_ossl_expand(unsigned char *out, size_t outlen, const char *tag,
                   const p521_hash_part *parts, size_t count) {
    EVP_MD_CTX *md;
    size_t i, taglen;
    unsigned char empty;
    if ((out == NULL && outlen != 0) || tag == NULL || (parts == NULL && count != 0)) return 0;
    for (i = 0; i < count; ++i) {
        if (parts[i].data == NULL && parts[i].len != 0) return 0;
#if SIZE_MAX > UINT64_MAX
        if (parts[i].len > UINT64_MAX) return 0;
#endif
    }
    taglen = strlen(tag);
#if SIZE_MAX > UINT64_MAX
    if (taglen > UINT64_MAX || outlen > UINT64_MAX) return 0;
#endif
    md = EVP_MD_CTX_new();
    REQUIRE(md != NULL);
    REQUIRE(EVP_DigestInit_ex(md, shake256, NULL) == 1);
    absorb_frame(md, "libp521/v4", 10);
    absorb_frame(md, "SHAKE256", 8);
    absorb_frame(md, tag, taglen);
    absorb_u64(md, outlen);
    for (i = 0; i < count; ++i) absorb_frame(md, parts[i].data, parts[i].len);
    REQUIRE(EVP_DigestFinalXOF(md, outlen == 0 ? &empty : out, outlen) == 1);
    EVP_MD_CTX_free(md);
    return 1;
}

int fz_ossl_ecdsa_verify(const unsigned char sig[132], const unsigned char *hash,
                         size_t hashlen, const unsigned char *sec1, size_t sec1len) {
    EC_POINT *p = new_point();
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    ECDSA_SIG *signature = NULL;
    BIGNUM *r = NULL, *s = NULL;
    unsigned char der[160], *cursor = der;
    const unsigned char empty = 0;
    int derlen, ok = 0;
    unsigned long error;
    if (hash == NULL && hashlen != 0) goto done;
    if (!parse_sec1(p, sec1, sec1len)) goto done;
    r = BN_bin2bn(sig, 66, NULL); s = BN_bin2bn(sig + 66, 66, NULL);
    REQUIRE(r != NULL && s != NULL);
    if (!scalar_valid(r, 1) || !scalar_valid(s, 1)) goto done;
    signature = ECDSA_SIG_new();
    REQUIRE(signature != NULL);
    REQUIRE(ECDSA_SIG_set0(signature, r, s));
    r = NULL; s = NULL;
    derlen = i2d_ECDSA_SIG(signature, NULL);
    REQUIRE(derlen > 0 && (size_t)derlen <= sizeof(der));
    REQUIRE(i2d_ECDSA_SIG(signature, &cursor) == derlen);
    key = provider_key(p, NULL);
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    REQUIRE(ctx != NULL && EVP_PKEY_verify_init(ctx) == 1);
    /* Raw ECDSA accepts arbitrary digest sizes. SEC1 ignores all bytes after
     * the first 66; the provider performs the remaining seven-bit truncation. */
    if (hashlen > 66) hashlen = 66;
    ERR_clear_error();
    ok = EVP_PKEY_verify(ctx, der, (size_t)derlen, hashlen == 0 ? &empty : hash, hashlen);
    if (ok == 0) {
        /* Providers commonly report an ordinary invalid signature as a
         * zero result plus EVP_R_PROVIDER_SIGNATURE_FAILURE.  That is a
         * cryptographic rejection, not an oracle infrastructure failure. */
        ERR_clear_error();
        ok = 0;
    } else if (ok < 0) {
        int infinity = 0;
        /* OpenSSL's native verifier reports affine conversion of an infinity
         * equation result as -1 plus POINT_AT_INFINITY/EC_LIB, even though
         * this is a well-defined invalid signature, not a provider failure. */
        while ((error = ERR_peek_error()) != 0) {
            int reason = ERR_GET_REASON(error);
            REQUIRE(ERR_GET_LIB(error) == ERR_LIB_EC);
            if (reason == EC_R_POINT_AT_INFINITY) infinity = 1;
            else REQUIRE(reason == ERR_R_EC_LIB || (infinity && reason == EC_R_BAD_SIGNATURE));
            (void)ERR_get_error();
        }
        REQUIRE(infinity);
        ok = 0;
        ERR_clear_error();
    }
done:
    BN_free(r); BN_free(s);
    ECDSA_SIG_free(signature);
    EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(key); EC_POINT_free(p);
    return ok;
}

/* Composed v4 profile: native SHAKE, BN arithmetic and EC multiplication,
 * not an OpenSSL-native signing profile (that separate oracle is below). */
int fz_ossl_ecdsa_sign(unsigned char sig[132], const unsigned char secret[66],
                       const unsigned char *hash, size_t hashlen, const unsigned char aux[32]) {
    BIGNUM *d, *k, *e, *r, *s, *inverse, *half;
    EC_POINT *p = NULL;
    unsigned char public_bytes[66], masked[66], draw[66];
    const unsigned char zero_aux[32] = {0};
    p521_hash_part parts[3];
    size_t i, take = hashlen > 66 ? 66 : hashlen;
    int ok = 0;
    if (hash == NULL && hashlen != 0) return 0;
    BN_CTX_start(scratch);
    d = temporary(); k = temporary(); e = temporary(); r = temporary();
    s = temporary(); inverse = temporary(); half = temporary();
    decode(d, secret);
    if (!scalar_valid(d, 1)) goto done;
    p = new_point();
    REQUIRE(EC_POINT_mul(curve, p, d, NULL, NULL, scratch));
    pack(public_bytes, p);
    parts[0].data = aux == NULL ? zero_aux : aux; parts[0].len = 32;
    REQUIRE(fz_ossl_expand(masked, sizeof(masked), "ecdsa/aux", parts, 1));
    for (i = 0; i < sizeof(masked); ++i) masked[i] ^= secret[i];
    parts[0].data = masked; parts[0].len = sizeof(masked);
    parts[1].data = public_bytes; parts[1].len = sizeof(public_bytes);
    parts[2].data = hash; parts[2].len = hashlen;
    REQUIRE(fz_ossl_expand(draw, sizeof(draw), "ecdsa/nonce", parts, 3));
    decode(k, draw);
    REQUIRE(BN_nnmod(k, k, order, scratch));
    if (BN_is_zero(k)) goto done;
    REQUIRE(EC_POINT_mul(curve, p, k, NULL, NULL, scratch));
    REQUIRE(EC_POINT_get_affine_coordinates(curve, p, r, NULL, scratch));
    REQUIRE(BN_nnmod(r, r, order, scratch));
    if (BN_is_zero(r)) goto done;
    BN_zero(e);
    if (take != 0) REQUIRE(BN_bin2bn(hash, (int)take, e) != NULL);
    if (take == 66) REQUIRE(BN_rshift(e, e, 7));
    REQUIRE(BN_mod_mul(s, r, d, order, scratch));
    REQUIRE(BN_mod_add(s, s, e, order, scratch));
    REQUIRE(BN_mod_inverse(inverse, k, order, scratch) != NULL);
    REQUIRE(BN_mod_mul(s, s, inverse, order, scratch));
    if (BN_is_zero(s)) goto done;
    REQUIRE(BN_rshift1(half, order));
    if (BN_cmp(s, half) > 0) REQUIRE(BN_sub(s, order, s));
    encode(sig, r); encode(sig + 66, s);
    ok = 1;
done:
    EC_POINT_free(p);
    BN_CTX_end(scratch);
    return ok;
}

int fz_ossl_ecdsa_native_sign(unsigned char sig[132], unsigned char digest[64],
                              const unsigned char secret[66], const unsigned char *message, size_t len) {
    BIGNUM *d;
    const BIGNUM *r, *s;
    EC_POINT *p = NULL;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    ECDSA_SIG *signature = NULL;
    const OSSL_PARAM *available;
    unsigned nonce_type = 1, actual_nonce_type = 0, digestlen = 0;
    OSSL_PARAM set_nonce[] = {
        OSSL_PARAM_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, &nonce_type),
        OSSL_PARAM_END
    };
    OSSL_PARAM get_nonce[] = {
        OSSL_PARAM_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, &actual_nonce_type),
        OSSL_PARAM_END
    };
    unsigned char der[160];
    const unsigned char *cursor = der;
    size_t derlen = sizeof(der);
    int ok = 0;
    if (message == NULL && len != 0) return 0;
    BN_CTX_start(scratch);
    d = temporary(); decode(d, secret);
    if (!scalar_valid(d, 1)) goto done;
    REQUIRE(EVP_Digest(len == 0 ? "" : (const void *)message, len, digest, &digestlen, sha512, NULL) == 1);
    REQUIRE(digestlen == 64);
    p = new_point();
    REQUIRE(EC_POINT_mul(curve, p, d, NULL, NULL, scratch));
    key = provider_key(p, d);
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    REQUIRE(ctx != NULL && EVP_PKEY_sign_init(ctx) == 1);
    /* provider-signature(7): nonce-type=1 is RFC6979 and REQUIRES an explicit
     * digest parameter. Unknown provider parameters may otherwise be ignored,
     * so require advertisement and a readback, never a random-nonce fallback. */
    available = EVP_PKEY_CTX_settable_params(ctx);
    REQUIRE(available != NULL);
    available = OSSL_PARAM_locate_const(available, OSSL_SIGNATURE_PARAM_NONCE_TYPE);
    REQUIRE(available != NULL && available->data_type == OSSL_PARAM_UNSIGNED_INTEGER);
    REQUIRE(EVP_PKEY_CTX_set_signature_md(ctx, sha512) == 1);
    REQUIRE(EVP_PKEY_CTX_set_params(ctx, set_nonce) == 1);
    REQUIRE(EVP_PKEY_CTX_get_params(ctx, get_nonce) == 1 && actual_nonce_type == 1);
    REQUIRE(EVP_PKEY_sign(ctx, der, &derlen, digest, 64) == 1);
    REQUIRE(derlen <= sizeof(der));
    signature = d2i_ECDSA_SIG(NULL, &cursor, (long)derlen);
    REQUIRE(signature != NULL && cursor == der + derlen);
    ECDSA_SIG_get0(signature, &r, &s);
    REQUIRE(scalar_valid(r, 1) && scalar_valid(s, 1));
    encode(sig, r); encode(sig + 66, s);
    ok = 1;
done:
    ECDSA_SIG_free(signature); EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(key); EC_POINT_free(p);
    BN_CTX_end(scratch);
    return ok;
}

int fz_ossl_shared(unsigned char out[66], const unsigned char secret[66], const unsigned char peer[66]) {
    BIGNUM *d;
    EC_POINT *p = new_point(), *shared = new_point();
    int ok = 0;
    BN_CTX_start(scratch);
    d = temporary(); decode(d, secret);
    if (!scalar_valid(d, 1) || !parse_packed(p, peer)) goto done;
    REQUIRE(EC_POINT_mul(curve, shared, NULL, p, d, scratch));
    pack(out, shared);
    ok = 1;
done:
    BN_CTX_end(scratch);
    EC_POINT_free(p); EC_POINT_free(shared);
    return ok;
}

int fz_ossl_ecdh(unsigned char out[64], const unsigned char secret[66], const unsigned char peer[66]) {
    BIGNUM *d;
    EC_POINT *p = new_point(), *own = new_point(), *shared = new_point();
    EVP_PKEY *own_key = NULL, *peer_key = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char raw_x[66], packed[66], expected_x[66];
    size_t raw_len = sizeof(raw_x);
    p521_hash_part part;
    int ok = 0;
    BN_CTX_start(scratch);
    d = temporary(); decode(d, secret);
    if (!scalar_valid(d, 1) || !parse_packed(p, peer)) goto done;
    REQUIRE(EC_POINT_mul(curve, own, d, NULL, NULL, scratch));
    own_key = provider_key(own, d);
    peer_key = provider_key(p, NULL);
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, own_key, NULL);
    REQUIRE(ctx != NULL && EVP_PKEY_derive_init(ctx) == 1);
    REQUIRE(EVP_PKEY_derive_set_peer(ctx, peer_key) == 1);
    REQUIRE(EVP_PKEY_derive(ctx, raw_x, &raw_len) == 1 && raw_len == sizeof(raw_x));
    REQUIRE(EC_POINT_mul(curve, shared, NULL, p, d, scratch));
    pack(packed, shared);
    memcpy(expected_x, packed, sizeof(expected_x)); expected_x[0] &= 1;
    REQUIRE(memcmp(raw_x, expected_x, sizeof(raw_x)) == 0);
    /* OpenSSL has native raw ECDH, NOT this library's parity-binding KDF.
     * Compose the documented profile independently after checking raw x. */
    part.data = packed; part.len = sizeof(packed);
    REQUIRE(fz_ossl_expand(out, 64, "ecdh/shared", &part, 1));
    ok = 1;
done:
    EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(own_key); EVP_PKEY_free(peer_key);
    EC_POINT_free(p); EC_POINT_free(own); EC_POINT_free(shared);
    BN_CTX_end(scratch);
    return ok;
}

void fz_ossl_init(void) {
    unsigned char secret[66] = {0}, sig1[132], sig2[132], digest1[64], digest2[64];
    unsigned char public_bytes[133], packed[66];
    REQUIRE(curve == NULL);
    REQUIRE(OpenSSL_version_num() >= 0x30200000L);
    curve = EC_GROUP_new_by_curve_name(NID_secp521r1);
    scratch = BN_CTX_new();
    prime = BN_new(); coefficient_b = BN_new(); sqrt_exponent = BN_new();
    shake256 = EVP_MD_fetch(NULL, "SHAKE256", NULL);
    sha512 = EVP_MD_fetch(NULL, "SHA512", NULL);
    REQUIRE(curve && scratch && prime && coefficient_b && sqrt_exponent && shake256 && sha512);
    REQUIRE(EC_GROUP_get_curve(curve, prime, NULL, coefficient_b, scratch));
    order = EC_GROUP_get0_order(curve);
    REQUIRE(order != NULL);
    REQUIRE(BN_copy(sqrt_exponent, prime) != NULL);
    REQUIRE(BN_add_word(sqrt_exponent, 1));
    REQUIRE(BN_rshift(sqrt_exponent, sqrt_exponent, 2));
    /* Fail at startup when the provider lacks real deterministic support. */
    secret[65] = 1;
    REQUIRE(fz_ossl_ecdsa_native_sign(sig1, digest1, secret, (const unsigned char *)"provider capability", 19));
    REQUIRE(fz_ossl_ecdsa_native_sign(sig2, digest2, secret, (const unsigned char *)"provider capability", 19));
    REQUIRE(memcmp(sig1, sig2, sizeof(sig1)) == 0 && memcmp(digest1, digest2, sizeof(digest1)) == 0);
    REQUIRE(fz_ossl_pubkey(packed, secret));
    REQUIRE(fz_ossl_to_sec1(public_bytes, sizeof(public_bytes), packed));
    REQUIRE(fz_ossl_ecdsa_verify(sig1, digest1, sizeof(digest1), public_bytes, sizeof(public_bytes)));
}

void fz_ossl_cleanup(void) {
    EVP_MD_free(shake256); EVP_MD_free(sha512);
    BN_free(prime); BN_free(coefficient_b); BN_free(sqrt_exponent);
    BN_CTX_free(scratch); EC_GROUP_free(curve);
    shake256 = NULL; sha512 = NULL;
    prime = NULL; coefficient_b = NULL; sqrt_exponent = NULL;
    scratch = NULL; curve = NULL; order = NULL;
}
