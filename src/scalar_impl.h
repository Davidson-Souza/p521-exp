#ifndef P521_SCALAR_IMPL_H
#define P521_SCALAR_IMPL_H

#include "scalar.h"

static const p521_scalar p521_scalar_order = {{
    UINT64_C(0xbb6fb71e91386409), UINT64_C(0x3bb5c9b8899c47ae),
    UINT64_C(0x7fcc0148f709a5d0), UINT64_C(0x51868783bf2f966b),
    UINT64_C(0xfffffffffffffffa), UINT64_C(0xffffffffffffffff),
    UINT64_C(0xffffffffffffffff), UINT64_C(0xffffffffffffffff),
    UINT64_C(0x00000000000001ff)
}};

/* R^2 mod n, where R = 2^576. Scalars themselves are NOT Montgomery encoded. */
static const p521_scalar p521_scalar_r2 = {{
    UINT64_C(0x137cd04dcf15dd04), UINT64_C(0xf707badce5547ea3),
    UINT64_C(0x12a78d38794573ff), UINT64_C(0xd3721ef557f75e06),
    UINT64_C(0xdd6e23d82e49c7db), UINT64_C(0xcff3d142b7756e3e),
    UINT64_C(0x5bcc6d61a8e567bc), UINT64_C(0x2d8e03d1492d0d45),
    UINT64_C(0x000000000000003d)
}};

static void p521_scalar_set_int(p521_scalar *r, unsigned int v) {
    unsigned int i;
    r->d[0] = v;
    for (i = 1; i < 9; ++i) {
        r->d[i] = 0;
    }
}

static int p521_scalar_cmp(const p521_scalar *a, const p521_scalar *b) {
    int i;
    for (i = 8; i >= 0; --i) {
        if (a->d[i] != b->d[i]) {
            return a->d[i] > b->d[i] ? 1 : -1;
        }
    }
    return 0;
}

#if !defined(__SIZEOF_INT128__)
/* Add two limbs and an input carry (0 or 1), returning the low limb and
 * replacing the carry with the high bit. All arithmetic is unsigned. */
static uint64_t p521_scalar_add_carry(uint64_t a, uint64_t b, uint64_t *carry) {
    uint64_t sum = a + b;
    uint64_t result = sum + *carry;
    *carry = (uint64_t)((sum < a) | (result < sum));
    return result;
}

/* Return the low limb of a*b + add + carry, writing its high limb to carry.
 * The four products are 32x32 -> 64. Each partial sum fits in 64 bits;
 * the complete expression is at most (2^64-1)^2 + 2*(2^64-1)
 * = 2^128-1, so adding the two low-limb carries to hi cannot overflow. */
static uint64_t p521_scalar_mul_add(uint64_t a, uint64_t b, uint64_t add,
                                    uint64_t *carry) {
    uint64_t a0 = (uint32_t)a, a1 = a >> 32;
    uint64_t b0 = (uint32_t)b, b1 = b >> 32;
    uint64_t p = a0 * b0;
    uint64_t cross = a1 * b0 + (p >> 32);
    uint64_t hi = cross >> 32;
    uint64_t lo, c = 0;
    cross = a0 * b1 + (uint32_t)cross;
    hi += a1 * b1 + (cross >> 32);
    lo = (cross << 32) | (uint32_t)p;
    lo = p521_scalar_add_carry(lo, add, &c);
    hi += c;
    c = 0;
    lo = p521_scalar_add_carry(lo, *carry, &c);
    *carry = hi + c;
    return lo;
}
#endif

/* Unreduced addition/subtraction, also used on the nonnegative GCD operands.
 * All callers ensure addition fits in 576 bits and subtraction has a >= b. */
static void p521_scalar_add_raw(p521_scalar *r, const p521_scalar *a, const p521_scalar *b) {
#if defined(__SIZEOF_INT128__)
    unsigned __int128 t;
#endif
    uint64_t carry;
    unsigned int i;
    carry = 0;
    for (i = 0; i < 9; ++i) {
#if defined(__SIZEOF_INT128__)
        t = (unsigned __int128)a->d[i] + b->d[i] + carry;
        r->d[i] = (uint64_t)t;
        carry = (uint64_t)(t >> 64);
#else
        r->d[i] = p521_scalar_add_carry(a->d[i], b->d[i], &carry);
#endif
    }
}

static void p521_scalar_sub_raw(p521_scalar *r, const p521_scalar *a, const p521_scalar *b) {
    uint64_t ai, bi, diff, borrow;
    unsigned int i;
    borrow = 0;
    for (i = 0; i < 9; ++i) {
        ai = a->d[i];
        bi = b->d[i];
        diff = ai - bi;
        r->d[i] = diff - borrow;
        borrow = (ai < bi) | (diff < borrow);
    }
}

static void p521_scalar_read_b66(p521_scalar *r, const unsigned char b[66]) {
    unsigned int i;
    p521_scalar_set_int(r, 0);
    for (i = 0; i < 66; ++i) {
        r->d[i >> 3] |= (uint64_t)b[65 - i] << ((i & 7) * 8);
    }
}

static int p521_scalar_set_b66(p521_scalar *r, const unsigned char b[66]) {
    p521_scalar_read_b66(r, b);
    if (p521_scalar_cmp(r, &p521_scalar_order) >= 0) {
        p521_scalar_set_int(r, 0);
        return 0;
    }
    return 1;
}

static inline void p521_scalar_get_b66(unsigned char b[66], const p521_scalar *a) {
    unsigned int i;
    for (i = 0; i < 66; ++i) {
        b[65 - i] = (unsigned char)(a->d[i >> 3] >> ((i & 7) * 8));
    }
}

static void p521_scalar_reduce_b66(p521_scalar *r, const unsigned char b[66]) {
    p521_scalar_read_b66(r, b);
    if (p521_scalar_cmp(r, &p521_scalar_order) >= 0) {
        p521_scalar_sub_raw(r, r, &p521_scalar_order);
    }
}

static void p521_scalar_set_hash(p521_scalar *r, const unsigned char *hash, size_t len) {
    unsigned char b[66];
    size_t i;
    if (len >= 66) {
        /* The first 66 bytes contain 528 bits: discard the last seven. */
        b[0] = hash[0] >> 7;
        for (i = 1; i < 66; ++i) {
            b[i] = (unsigned char)((hash[i - 1] << 1) | (hash[i] >> 7));
        }
    } else {
        for (i = 0; i < 66 - len; ++i) {
            b[i] = 0;
        }
        for (i = 0; i < len; ++i) {
            b[66 - len + i] = hash[i];
        }
    }
    p521_scalar_reduce_b66(r, b);
}

static int p521_scalar_is_zero(const p521_scalar *a) {
    uint64_t bits;
    unsigned int i;
    bits = 0;
    for (i = 0; i < 9; ++i) {
        bits |= a->d[i];
    }
    return bits == 0;
}

static inline int p521_scalar_equal(const p521_scalar *a, const p521_scalar *b) {
    uint64_t bits;
    unsigned int i;
    bits = 0;
    for (i = 0; i < 9; ++i) {
        bits |= a->d[i] ^ b->d[i];
    }
    return bits == 0;
}

static unsigned int p521_scalar_get_bit(const p521_scalar *a, unsigned int bit) {
    if (bit >= 521) {
        return 0;
    }
    return (unsigned int)((a->d[bit >> 6] >> (bit & 63)) & 1);
}

static inline void p521_scalar_add(p521_scalar *r, const p521_scalar *a, const p521_scalar *b) {
    p521_scalar_add_raw(r, a, b);
    if (p521_scalar_cmp(r, &p521_scalar_order) >= 0) {
        p521_scalar_sub_raw(r, r, &p521_scalar_order);
    }
}

static inline void p521_scalar_negate(p521_scalar *r, const p521_scalar *a) {
    if (p521_scalar_is_zero(a)) {
        p521_scalar_set_int(r, 0);
    } else {
        p521_scalar_sub_raw(r, &p521_scalar_order, a);
    }
}

/* Return a*b/R mod n. Each inner product plus limb and carry fits exactly in
 * 128 bits. Since a,b < n < R, REDC produces a value < 2*n; its extra limb is
 * zero because 2*n < R. The 19th scratch limb accommodates carry propagation. */
static void p521_scalar_montgomery_mul(p521_scalar *r, const p521_scalar *a, const p521_scalar *b) {
    uint64_t t[19];
    uint64_t carry, m;
#if defined(__SIZEOF_INT128__)
    unsigned __int128 z;
#endif
    unsigned int i, j, k;
    for (i = 0; i < 19; ++i) {
        t[i] = 0;
    }
    for (i = 0; i < 9; ++i) {
        carry = 0;
        for (j = 0; j < 9; ++j) {
#if defined(__SIZEOF_INT128__)
            z = (unsigned __int128)a->d[j] * b->d[i] + t[i + j] + carry;
            t[i + j] = (uint64_t)z;
            carry = (uint64_t)(z >> 64);
#else
            t[i + j] = p521_scalar_mul_add(a->d[j], b->d[i], t[i + j], &carry);
#endif
        }
        t[i + 9] = carry;
    }
    for (i = 0; i < 9; ++i) {
        /* -n^(-1) mod 2^64 makes the low limb of t + m*n zero. */
        m = t[i] * UINT64_C(0x1d2f5ccd79a995c7);
        carry = 0;
        for (j = 0; j < 9; ++j) {
#if defined(__SIZEOF_INT128__)
            z = (unsigned __int128)m * p521_scalar_order.d[j] + t[i + j] + carry;
            t[i + j] = (uint64_t)z;
            carry = (uint64_t)(z >> 64);
#else
            t[i + j] = p521_scalar_mul_add(m, p521_scalar_order.d[j], t[i + j], &carry);
#endif
        }
        k = i + 9;
        while (carry != 0) {
#if defined(__SIZEOF_INT128__)
            z = (unsigned __int128)t[k] + carry;
            t[k] = (uint64_t)z;
            carry = (uint64_t)(z >> 64);
#else
            uint64_t next = 0;
            t[k] = p521_scalar_add_carry(t[k], carry, &next);
            carry = next;
#endif
            ++k;
        }
    }
    for (i = 0; i < 9; ++i) {
        r->d[i] = t[i + 9];
    }
    if (p521_scalar_cmp(r, &p521_scalar_order) >= 0) {
        p521_scalar_sub_raw(r, r, &p521_scalar_order);
    }
}

static void p521_scalar_mul(p521_scalar *r, const p521_scalar *a, const p521_scalar *b) {
    p521_scalar ar;
    p521_scalar_montgomery_mul(&ar, a, &p521_scalar_r2);
    p521_scalar_montgomery_mul(r, &ar, b);
}

static void p521_scalar_shift_right(p521_scalar *r) {
    unsigned int i;
    for (i = 0; i < 8; ++i) {
        r->d[i] = (r->d[i] >> 1) | (r->d[i + 1] << 63);
    }
    r->d[8] >>= 1;
}

static void p521_scalar_half(p521_scalar *r) {
    if ((r->d[0] & 1) != 0) {
        p521_scalar_add_raw(r, r, &p521_scalar_order);
    }
    p521_scalar_shift_right(r);
}

static void p521_scalar_sub(p521_scalar *r, const p521_scalar *a, const p521_scalar *b) {
    if (p521_scalar_cmp(a, b) >= 0) {
        p521_scalar_sub_raw(r, a, b);
    } else {
        /* This order preserves aliases with either input. */
        p521_scalar_sub_raw(r, b, a);
        p521_scalar_sub_raw(r, &p521_scalar_order, r);
    }
}

static void p521_scalar_inverse_var(p521_scalar *r, const p521_scalar *a) {
    p521_scalar u, v, x, y;
    if (p521_scalar_is_zero(a)) {
        p521_scalar_set_int(r, 0);
        return;
    }
    u = *a;
    v = p521_scalar_order;
    p521_scalar_set_int(&x, 1);
    p521_scalar_set_int(&y, 0);
    /* Invariants: u = a*x (mod n), v = a*y (mod n), and x,y are canonical.
     * n is prime, so a != 0 guarantees gcd(a,n)=1 and termination at v=1. */
    while (!p521_scalar_is_zero(&u)) {
        while ((u.d[0] & 1) == 0) {
            p521_scalar_shift_right(&u);
            p521_scalar_half(&x);
        }
        while ((v.d[0] & 1) == 0) {
            p521_scalar_shift_right(&v);
            p521_scalar_half(&y);
        }
        if (p521_scalar_cmp(&u, &v) >= 0) {
            p521_scalar_sub_raw(&u, &u, &v);
            p521_scalar_sub(&x, &x, &y);
        } else {
            p521_scalar_sub_raw(&v, &v, &u);
            p521_scalar_sub(&y, &y, &x);
        }
    }
    *r = y;
}

#endif
