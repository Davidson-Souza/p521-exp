#ifndef P521_FIELD_IMPL_H
#define P521_FIELD_IMPL_H

#include "field.h"

static void p521_fe_clear(p521_fe *r) {
    unsigned int i;
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        r->n[i] = 0;
    }
}

static inline void p521_fe_set_int(p521_fe *r, unsigned int a) {
    p521_fe_clear(r);
    r->n[0] = (p521_fe_limb)((uint64_t)a & P521_FE_MASK);
    r->n[1] = (p521_fe_limb)((uint64_t)a >> P521_FE_BITS);
}

static int p521_fe_is_modulus(const p521_fe *a) {
    uint64_t diff;
    unsigned int i;
    diff = a->n[P521_FE_LIMBS - 1] ^ P521_FE_TOP_MASK;
    for (i = 0; i < P521_FE_LIMBS - 1; ++i) {
        diff |= a->n[i] ^ P521_FE_MASK;
    }
    return diff == 0;
}

static int p521_fe_set_b66(p521_fe *r, const unsigned char a[66]) {
    unsigned int i, limb, shift;
    uint64_t v;
    p521_fe t;
    p521_fe_clear(&t);
    if (a[0] > 1) {
        p521_fe_clear(r);
        return 0;
    }
    for (i = 0; i < 66; ++i) {
        limb = (8 * i) / P521_FE_BITS;
        shift = (8 * i) % P521_FE_BITS;
        v = a[65 - i];
        t.n[limb] |= (p521_fe_limb)((v << shift) & P521_FE_MASK);
        if (shift > P521_FE_BITS - 8 && limb + 1 < P521_FE_LIMBS) {
            t.n[limb + 1] |= (p521_fe_limb)(v >> (P521_FE_BITS - shift));
        }
    }
    if (p521_fe_is_modulus(&t)) {
        p521_fe_clear(r);
        return 0;
    }
    *r = t;
    return 1;
}

static void p521_fe_get_b66(unsigned char r[66], const p521_fe *a) {
    unsigned int i, limb, shift;
    uint64_t v;
    for (i = 0; i < 66; ++i) {
        limb = (8 * i) / P521_FE_BITS;
        shift = (8 * i) % P521_FE_BITS;
        v = (uint64_t)a->n[limb] >> shift;
        if (shift > P521_FE_BITS - 8 && limb + 1 < P521_FE_LIMBS) {
            v |= (uint64_t)a->n[limb + 1] << (P521_FE_BITS - shift);
        }
        r[65 - i] = (unsigned char)v;
    }
}

static int p521_fe_is_zero(const p521_fe *a) {
    uint64_t v;
    unsigned int i;
    v = 0;
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        v |= a->n[i];
    }
    return v == 0;
}

static int p521_fe_equal(const p521_fe *a, const p521_fe *b) {
    uint64_t v;
    unsigned int i;
    v = 0;
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        v |= a->n[i] ^ b->n[i];
    }
    return v == 0;
}

static inline int p521_fe_is_odd(const p521_fe *a) {
    return (int)(a->n[0] & 1);
}

/* Finish a sum evaluated with an initial +1. The unreduced value S is in
 * [0,2p), r = (S+1) mod 2^521 and carry = (S+1) >> 521 is 0 or 1.
 * A carry cancels that +1 modulo p; otherwise decrement r. When carry=0,
 * r is nonzero, so the borrow cannot escape the top limb. This also maps
 * S=p to zero without a separate all-ones comparison. Public-data only. */
static inline void p521_fe_finish_sum(p521_fe *r, uint64_t carry) {
    uint64_t borrow, word;
    unsigned int i;
    borrow = 1 - carry;
    for (i = 0; i < P521_FE_LIMBS && borrow != 0; ++i) {
        word = (uint64_t)r->n[i] - borrow;
        r->n[i] = (p521_fe_limb)(word & (i == P521_FE_LIMBS - 1 ? P521_FE_TOP_MASK : P521_FE_MASK));
        borrow = word >> 63;
    }
}

#ifndef P521_FIELD_29
/* Split each coefficient at radix B=2^58 independently, then fold the
 * part above bit 521 into limb zero.  With c[i] < 17 B^2, the folded
 * first limb is < 35 B and every other temporary is < 18 B; both fit
 * in uint64_t (35 B < 2^64).  The subsequent carry sweep is therefore
 * only 64 bits wide, and its top carry is < 36.  Folding that carry into
 * the normalized 521-bit value gives a sum < 2p.  The final +1 sweep
 * and finish_sum canonicalize it, including the representation of p.
 * Read every coefficient before writing r, including for aliased inputs. */
static void p521_fe_reduce(p521_fe *r, p521_fe_wide c[P521_FE_LIMBS]) {
    uint64_t t[P521_FE_LIMBS], carry, word;
    unsigned int i;

    t[0] = ((uint64_t)c[0] & P521_FE_MASK) +
           (uint64_t)(c[8] >> (P521_FE_BITS - 1));
    for (i = 1; i < P521_FE_LIMBS - 1; ++i) {
        t[i] = ((uint64_t)c[i] & P521_FE_MASK) +
               (uint64_t)(c[i - 1] >> P521_FE_BITS);
    }
    t[8] = ((uint64_t)c[8] & P521_FE_TOP_MASK) +
           (uint64_t)(c[7] >> P521_FE_BITS);

    carry = 0;
    for (i = 0; i < P521_FE_LIMBS - 1; ++i) {
        word = t[i] + carry;
        t[i] = word & P521_FE_MASK;
        carry = word >> P521_FE_BITS;
    }
    word = t[8] + carry;
    t[8] = word & P521_FE_TOP_MASK;
    carry = (word >> (P521_FE_BITS - 1)) + 1;
    for (i = 0; i < P521_FE_LIMBS - 1; ++i) {
        word = t[i] + carry;
        r->n[i] = (p521_fe_limb)(word & P521_FE_MASK);
        carry = word >> P521_FE_BITS;
    }
    word = t[8] + carry;
    r->n[8] = (p521_fe_limb)(word & P521_FE_TOP_MASK);
    p521_fe_finish_sum(r, word >> (P521_FE_BITS - 1));
}
#else
/* Weighted convolution uses B^N = 2 (mod p). Each input coefficient is
 * < (2N-1)B^2. One wide carry sweep leaves low limbs <B and a top carry
 * F<4NB. Folding F adds it to a 521-bit L, with L+F<2p. The remaining
 * sweep can use uint64_t even for 9x58: its largest sum is <(4N+1)B,
 * at most 37*2^58 < 2^64. Include +1 and use finish_sum for canonical
 * reduction, instead of two more wide sweeps and an all-ones check.
 * All input coefficients are consumed before writing r (alias-safe). */
static void p521_fe_reduce(p521_fe *r, p521_fe_wide c[P521_FE_LIMBS]) {
    uint64_t carry, word;
    unsigned int i;
    for (i = 0; i < P521_FE_LIMBS - 1; ++i) {
        c[i + 1] += c[i] >> P521_FE_BITS;
        c[i] &= P521_FE_MASK;
    }
    carry = (uint64_t)(c[P521_FE_LIMBS - 1] >> (P521_FE_BITS - 1)) + 1;
    c[P521_FE_LIMBS - 1] &= P521_FE_TOP_MASK;
    for (i = 0; i < P521_FE_LIMBS - 1; ++i) {
        word = (uint64_t)c[i] + carry;
        r->n[i] = (p521_fe_limb)(word & P521_FE_MASK);
        carry = word >> P521_FE_BITS;
    }
    word = (uint64_t)c[P521_FE_LIMBS - 1] + carry;
    r->n[P521_FE_LIMBS - 1] = (p521_fe_limb)(word & P521_FE_TOP_MASK);
    p521_fe_finish_sum(r, word >> (P521_FE_BITS - 1));
}
#endif

static inline void p521_fe_add(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    uint64_t carry, word;
    unsigned int i;
    carry = 1;
    for (i = 0; i < P521_FE_LIMBS - 1; ++i) {
        word = (uint64_t)a->n[i] + b->n[i] + carry;
        r->n[i] = (p521_fe_limb)(word & P521_FE_MASK);
        carry = word >> P521_FE_BITS;
    }
    word = (uint64_t)a->n[P521_FE_LIMBS - 1] + b->n[P521_FE_LIMBS - 1] + carry;
    r->n[P521_FE_LIMBS - 1] = (p521_fe_limb)(word & P521_FE_TOP_MASK);
    p521_fe_finish_sum(r, word >> (P521_FE_BITS - 1));
}

static inline void p521_fe_sub(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    uint64_t carry, word;
    unsigned int i;
    /* The 521-bit complement is p-b, including when b=0. Adding the
     * complement with the initial +1 uses exactly the addition bounds. */
    carry = 1;
    for (i = 0; i < P521_FE_LIMBS - 1; ++i) {
        word = (uint64_t)a->n[i] + (b->n[i] ^ P521_FE_MASK) + carry;
        r->n[i] = (p521_fe_limb)(word & P521_FE_MASK);
        carry = word >> P521_FE_BITS;
    }
    word = (uint64_t)a->n[P521_FE_LIMBS - 1] + (b->n[P521_FE_LIMBS - 1] ^ P521_FE_TOP_MASK) + carry;
    r->n[P521_FE_LIMBS - 1] = (p521_fe_limb)(word & P521_FE_TOP_MASK);
    p521_fe_finish_sum(r, word >> (P521_FE_BITS - 1));
}

static inline void p521_fe_negate(p521_fe *r, const p521_fe *a) {
    unsigned int i;
    if (p521_fe_is_zero(a)) {
        p521_fe_clear(r);
        return;
    }
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        r->n[i] = (p521_fe_limb)((i == P521_FE_LIMBS - 1 ? P521_FE_TOP_MASK : P521_FE_MASK) - a->n[i]);
    }
}

/* Raw kernels share coefficient production between public and secret reducers. */
typedef struct {
    p521_fe_wide c[P521_FE_LIMBS];
} p521_fe_product;

#include "field_serial_impl.h"

static void p521_fe_mul(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    p521_fe_product product;
    p521_fe_mul_raw(&product, a, b);
    p521_fe_reduce(r, product.c);
}

static void p521_fe_sqr(p521_fe *r, const p521_fe *a) {
    p521_fe_product product;
    p521_fe_sqr_raw(&product, a);
    p521_fe_reduce(r, product.c);
}

static void p521_fe_sqrn(p521_fe *r, const p521_fe *a, unsigned int count) {
    unsigned int i;
    /* All callers have a positive, public count. */
    p521_fe_sqr(r, a);
    for (i = 1; i < count; ++i) {
        p521_fe_sqr(r, r);
    }
}

static inline void p521_fe_inv(p521_fe *r, const p521_fe *a) {
    p521_fe x2, x4, t, u;
    unsigned int n;
    /* xk = a^(2^k-1). Double k through 512, then concatenate 4,2,1
     * one-bits to reach 519; append 01 to obtain p-2 = 2^521-3.
     * This fixed chain uses 520 squarings and 13 multiplications.
     * The final write is delayed, including when r == a; inv(0) = 0. */
    p521_fe_sqr(&x2, a);
    p521_fe_mul(&x2, &x2, a);
    p521_fe_sqrn(&x4, &x2, 2);
    p521_fe_mul(&x4, &x4, &x2);
    t = x4;
    for (n = 4; n <= 256; n *= 2) {
        p521_fe_sqrn(&u, &t, n);
        p521_fe_mul(&t, &u, &t);
    }
    p521_fe_sqrn(&u, &t, 4);
    p521_fe_mul(&t, &u, &x4);
    p521_fe_sqrn(&u, &t, 2);
    p521_fe_mul(&t, &u, &x2);
    p521_fe_sqr(&u, &t);
    p521_fe_mul(&t, &u, a);
    p521_fe_sqrn(&u, &t, 2);
    p521_fe_mul(r, &u, a);
}

static inline int p521_fe_sqrt(p521_fe *r, const p521_fe *a) {
    p521_fe t, check;
    int valid;
    /* (p+1)/4 = 2^519: a fixed, multiplication-free addition chain. */
    p521_fe_sqrn(&t, a, 519);
    p521_fe_sqr(&check, &t);
    valid = p521_fe_equal(&check, a);
    *r = t;
    return valid;
}

#endif
