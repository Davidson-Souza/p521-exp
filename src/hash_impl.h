#ifndef P521_HASH_IMPL_H
#define P521_HASH_IMPL_H

#include <stdint.h>
#include <string.h>

/* FIPS 202 SHAKE256: 1088-bit rate, 512-bit capacity. Bytes are explicitly
 * mapped to little-endian lanes, independently of host byte order. */
#define P521_SHAKE256_RATE 136

typedef struct {
    uint64_t lanes[25];
    size_t pos;
} p521_shake256;

static uint64_t p521_keccak_rotl(uint64_t x, unsigned int n) {
    return n == 0 ? x : (x << n) | (x >> (64 - n));
}

static void p521_keccak_f1600(uint64_t a[25]) {
    static const uint64_t rc[24] = {
        UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
        UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
        UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
        UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
        UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
        UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
        UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
        UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
        UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
        UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)
    };
    static const unsigned int rho[25] = {
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
        25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14
    };
    uint64_t b[25], c[5], d[5];
    unsigned int round, x, y;
    for (round = 0; round < 24; ++round) {
        for (x = 0; x < 5; ++x)
            c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
        for (x = 0; x < 5; ++x)
            d[x] = c[(x+4)%5] ^ p521_keccak_rotl(c[(x+1)%5], 1);
        for (y = 0; y < 5; ++y)
            for (x = 0; x < 5; ++x)
                b[y + 5*((2*x + 3*y)%5)] =
                    p521_keccak_rotl(a[x+5*y] ^ d[x], rho[x+5*y]);
        for (y = 0; y < 5; ++y)
            for (x = 0; x < 5; ++x)
                a[x+5*y] = b[x+5*y] ^ ((~b[(x+1)%5+5*y]) & b[(x+2)%5+5*y]);
        a[0] ^= rc[round];
    }
    p521_memclear(b, sizeof(b));
    p521_memclear(c, sizeof(c));
    p521_memclear(d, sizeof(d));
}

/* Private lifecycle: init, zero or more absorbs, finalize exactly once,
 * zero or more squeezes, then clear the complete state. */
static void p521_shake256_init(p521_shake256 *s) {
    memset(s, 0, sizeof(*s));
}

static void p521_shake256_absorb(p521_shake256 *s, const unsigned char *data, size_t len) {
    size_t i;
    for (i = 0; i < len; ++i) {
        s->lanes[s->pos / 8] ^= (uint64_t)data[i] << (8 * (s->pos % 8));
        if (++s->pos == P521_SHAKE256_RATE) {
            p521_keccak_f1600(s->lanes);
            s->pos = 0;
        }
    }
}

static void p521_shake256_finalize(p521_shake256 *s) {
    s->lanes[s->pos / 8] ^= UINT64_C(0x1f) << (8 * (s->pos % 8));
    s->lanes[(P521_SHAKE256_RATE - 1) / 8] ^= UINT64_C(0x80) << 56;
    p521_keccak_f1600(s->lanes);
    s->pos = 0;
}

static void p521_shake256_squeeze(p521_shake256 *s, unsigned char *out, size_t len) {
    size_t i;
    for (i = 0; i < len; ++i) {
        if (s->pos == P521_SHAKE256_RATE) {
            p521_keccak_f1600(s->lanes);
            s->pos = 0;
        }
        out[i] = (unsigned char)(s->lanes[s->pos / 8] >> (8 * (s->pos % 8)));
        ++s->pos;
    }
}

static void p521_hash_u64(p521_shake256 *s, size_t value) {
    unsigned char bytes[8];
    uint64_t v = (uint64_t)value;
    unsigned int i;
    for (i = 0; i < 8; ++i) bytes[7-i] = (unsigned char)(v >> (8*i));
    p521_shake256_absorb(s, bytes, sizeof(bytes));
}

static void p521_hash_frame(p521_shake256 *s, const unsigned char *data, size_t len) {
    p521_hash_u64(s, len);
    p521_shake256_absorb(s, data, len);
}

/* Byte-compatible with internal/curve/expand.go at upstream revision
 * 848ce8e45789d1e3e310203b5d0944752354abce. No output is touched on error.
 * All inputs are absorbed before output, so output may alias input bytes. */
int p521_hash_expand(unsigned char *output, size_t outputlen, const char *tag,
                     const p521_hash_part *parts, size_t count) {
    p521_shake256 s;
    size_t i, taglen;
    if ((output == NULL && outputlen != 0) || tag == NULL ||
        (parts == NULL && count != 0)) return 0;
#if SIZE_MAX > UINT64_MAX
    if (outputlen > UINT64_MAX) return 0;
#endif
    for (i = 0; i < count; ++i) {
        if (parts[i].data == NULL && parts[i].len != 0) return 0;
#if SIZE_MAX > UINT64_MAX
        if (parts[i].len > UINT64_MAX) return 0;
#endif
    }
    taglen = strlen(tag);
#if SIZE_MAX > UINT64_MAX
    if (taglen > UINT64_MAX) return 0;
#endif
    p521_shake256_init(&s);
    p521_hash_frame(&s, (const unsigned char *)"libp521/v4", 10);
    p521_hash_frame(&s, (const unsigned char *)"SHAKE256", 8);
    p521_hash_frame(&s, (const unsigned char *)tag, taglen);
    p521_hash_u64(&s, outputlen);
    for (i = 0; i < count; ++i) p521_hash_frame(&s, parts[i].data, parts[i].len);
    p521_shake256_finalize(&s);
    p521_shake256_squeeze(&s, output, outputlen);
    p521_memclear(&s, sizeof(s));
    return 1;
}

#endif
