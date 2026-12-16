#ifndef P521_SECRET_IMPL_H
#define P521_SECRET_IMPL_H

/* Private-input arithmetic. All values crossing these internal interfaces are
 * canonical, except the explicitly wide byte decoder. Branches and indexes
 * depend only on public sizes, loop counters, and fixed exponents. The public
 * verifier retains its separate variable-time arithmetic. Fixed-schedule C is
 * not a claim about compiler output, operand timing, or physical side channels.
 * p521_memclear is supplied by util_impl.h before this header is included. */

static void p521_scalar_cmov_ct(p521_scalar *r, const p521_scalar *a, unsigned int flag) {
    uint64_t mask = UINT64_C(0) - (uint64_t)flag;
    unsigned int i;
    for (i = 0; i < 9; ++i) {
        r->d[i] ^= mask & (r->d[i] ^ a->d[i]);
    }
}

static unsigned int p521_scalar_sub_borrow_ct(p521_scalar *r, const p521_scalar *a,
                                               const p521_scalar *b) {
    uint64_t ai, bi, diff, borrow = 0;
    unsigned int i;
    for (i = 0; i < 9; ++i) {
        ai = a->d[i];
        bi = b->d[i];
        diff = ai - bi;
        r->d[i] = diff - borrow;
        borrow = (ai < bi) | (diff < borrow);
    }
    return (unsigned int)borrow;
}

/* Input < 2*n, output canonical. 2*n < 2^522 < 2^576, so neither
 * this subtraction nor canonical scalar addition loses a high carry. */
static void p521_scalar_reduce_once_ct(p521_scalar *r) {
    p521_scalar reduced;
    unsigned int borrow = p521_scalar_sub_borrow_ct(&reduced, r, &p521_scalar_order);
    p521_scalar_cmov_ct(r, &reduced, borrow ^ 1U);
    p521_memclear(&reduced, sizeof(reduced));
}

static int p521_scalar_set_b66_ct(p521_scalar *r, const unsigned char b[66]) {
    p521_scalar difference;
    uint64_t mask;
    unsigned int i, valid;
    p521_scalar_read_b66(r, b);
    valid = p521_scalar_sub_borrow_ct(&difference, r, &p521_scalar_order);
    mask = UINT64_C(0) - (uint64_t)valid;
    for (i = 0; i < 9; ++i) {
        r->d[i] &= mask;
    }
    p521_memclear(&difference, sizeof(difference));
    return (int)valid;
}

static void p521_scalar_reduce_wide_ct(p521_scalar *r, const unsigned char b[66]) {
    p521_scalar modulus, difference;
    unsigned int i, round, borrow;
    /* x < 2^528 < 256*n. Subtract n*2^k conditionally, k=7..0:
     * before each round x < 2*(n*2^k), afterwards x < n*2^k.
     * The shifted modulus fits in 528 bits; no input bit is discarded. */
    modulus.d[0] = p521_scalar_order.d[0] << 7;
    for (i = 1; i < 9; ++i) {
        modulus.d[i] = (p521_scalar_order.d[i] << 7) | (p521_scalar_order.d[i - 1] >> 57);
    }
    p521_scalar_read_b66(r, b);
    for (round = 0; round < 8; ++round) {
        borrow = p521_scalar_sub_borrow_ct(&difference, r, &modulus);
        p521_scalar_cmov_ct(r, &difference, borrow ^ 1U);
        p521_scalar_shift_right(&modulus);
    }
    p521_memclear(&difference, sizeof(difference));
    p521_memclear(&modulus, sizeof(modulus));
}

static void p521_scalar_set_hash_ct(p521_scalar *r, const unsigned char *hash, size_t len) {
    unsigned char b[66];
    size_t i;
    /* The length, including which SEC1 truncation rule applies, is public. */
    if (len >= 66) {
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
    p521_scalar_read_b66(r, b);
    p521_scalar_reduce_once_ct(r);
    p521_memclear(b, sizeof(b));
}

static void p521_scalar_add_ct(p521_scalar *r, const p521_scalar *a, const p521_scalar *b) {
    p521_scalar_add_raw(r, a, b);
    p521_scalar_reduce_once_ct(r);
}

static void p521_scalar_negate_ct(p521_scalar *r, const p521_scalar *a) {
    p521_scalar_sub_raw(r, &p521_scalar_order, a);
    /* n-0=n must be mapped back to zero. */
    p521_scalar_reduce_once_ct(r);
}

/* Fixed-loop product + Montgomery REDC, B=2^64, R=B^9.
 * Each multiply-add is <= (B-1)^2 + (B-1) + (B-1) = B^2-1;
 * every carry is therefore a single limb. Product row i writes its final
 * carry to untouched t[i+9]. REDC propagates over the entire remaining
 * scratch, including zero carries, never a data-dependent carry loop.
 * With canonical a,b<n, the complete accumulated integer is
 * a*b + m*n < n^2 + R*n < 2*R*n < R^2 (since 2*n<R).
 * Thus 19 limbs suffice for every nonnegative intermediate; the result is
 * <2*n<R and its extra limb is zero. One masked subtraction is sufficient.
 * All input reads finish before the first output write, including aliases. */
static void p521_scalar_montgomery_mul_ct(p521_scalar *r, const p521_scalar *a,
                                         const p521_scalar *b) {
    struct {
        uint64_t t[19];
        uint64_t carry, m;
#if defined(__SIZEOF_INT128__)
        unsigned __int128 z;
#endif
    } w;
    unsigned int i, j, k;
    for (i = 0; i < 19; ++i) {
        w.t[i] = 0;
    }
    for (i = 0; i < 9; ++i) {
        w.carry = 0;
        for (j = 0; j < 9; ++j) {
#if defined(__SIZEOF_INT128__)
            w.z = (unsigned __int128)a->d[j] * b->d[i] + w.t[i + j] + w.carry;
            w.t[i + j] = (uint64_t)w.z;
            w.carry = (uint64_t)(w.z >> 64);
#else
            w.t[i + j] = p521_scalar_mul_add(a->d[j], b->d[i], w.t[i + j], &w.carry);
#endif
        }
        w.t[i + 9] = w.carry;
    }
    for (i = 0; i < 9; ++i) {
        w.m = w.t[i] * UINT64_C(0x1d2f5ccd79a995c7);
        w.carry = 0;
        for (j = 0; j < 9; ++j) {
#if defined(__SIZEOF_INT128__)
            w.z = (unsigned __int128)w.m * p521_scalar_order.d[j] + w.t[i + j] + w.carry;
            w.t[i + j] = (uint64_t)w.z;
            w.carry = (uint64_t)(w.z >> 64);
#else
            w.t[i + j] = p521_scalar_mul_add(w.m, p521_scalar_order.d[j], w.t[i + j], &w.carry);
#endif
        }
        for (k = i + 9; k < 19; ++k) {
#if defined(__SIZEOF_INT128__)
            w.z = (unsigned __int128)w.t[k] + w.carry;
            w.t[k] = (uint64_t)w.z;
            w.carry = (uint64_t)(w.z >> 64);
#else
            uint64_t next = 0;
            w.t[k] = p521_scalar_add_carry(w.t[k], w.carry, &next);
            w.carry = next;
#endif
        }
    }
    for (i = 0; i < 9; ++i) {
        r->d[i] = w.t[i + 9];
    }
    p521_scalar_reduce_once_ct(r);
    p521_memclear(&w, sizeof(w));
}

static void p521_scalar_mul_ct(p521_scalar *r, const p521_scalar *a, const p521_scalar *b) {
    p521_scalar ar;
    p521_scalar_montgomery_mul_ct(&ar, a, &p521_scalar_r2);
    p521_scalar_montgomery_mul_ct(r, &ar, b);
    p521_memclear(&ar, sizeof(ar));
}

static void p521_scalar_inverse_ct(p521_scalar *r, const p521_scalar *a) {
    struct { p521_scalar base, acc, one; } w;
    p521_scalar exponent = p521_scalar_order;
    unsigned int bit;
    exponent.d[0] -= 2;
    p521_scalar_set_int(&w.one, 1);
    p521_scalar_montgomery_mul_ct(&w.base, a, &p521_scalar_r2);
    p521_scalar_montgomery_mul_ct(&w.acc, &w.one, &p521_scalar_r2);
    for (bit = 521; bit-- > 0;) {
        p521_scalar_montgomery_mul_ct(&w.acc, &w.acc, &w.acc);
        /* This branch is on the fixed public exponent n-2, never a. */
        if (((exponent.d[bit >> 6] >> (bit & 63)) & 1U) != 0) {
            p521_scalar_montgomery_mul_ct(&w.acc, &w.acc, &w.base);
        }
    }
    p521_scalar_montgomery_mul_ct(r, &w.acc, &w.one);
    p521_memclear(&w, sizeof(w));
}

static int p521_scalar_is_high_ct(const p521_scalar *a) {
    p521_scalar half = p521_scalar_order, difference;
    unsigned int high;
    p521_scalar_shift_right(&half);
    high = p521_scalar_sub_borrow_ct(&difference, &half, a);
    p521_memclear(&difference, sizeof(difference));
    return (int)high;
}

static void p521_fe_cmov_ct(p521_fe *r, const p521_fe *a, unsigned int flag) {
    p521_fe_limb mask = (p521_fe_limb)(UINT64_C(0) - (uint64_t)flag);
    unsigned int i;
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        r->n[i] ^= mask & (r->n[i] ^ a->n[i]);
    }
}

/* Same bounded +1 reduction as the public path, but always visit every
 * limb. carry is 0/1. When carry=0 the value is nonzero before decrement;
 * otherwise subtract zero. No borrow-dependent termination is permitted. */
static void p521_fe_finish_sum_ct(p521_fe *r, uint64_t carry) {
    uint64_t borrow = 1 - carry, word;
    unsigned int i;
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        word = (uint64_t)r->n[i] - borrow;
        r->n[i] = (p521_fe_limb)(word & (i == P521_FE_LIMBS - 1 ? P521_FE_TOP_MASK : P521_FE_MASK));
        borrow = word >> 63;
    }
}

static void p521_fe_reduce_ct(p521_fe *r, p521_fe_wide c[P521_FE_LIMBS]) {
    uint64_t carry, word;
    unsigned int i;
    /* Raw coefficients satisfy the public reducer's same <(2N-1)B^2
     * bound. After the wide sweep, the fold F<4NB and L+F<2p;
     * (4N+1)B fits uint64_t even at N=9,B=2^58. */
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
    p521_fe_finish_sum_ct(r, word >> (P521_FE_BITS - 1));
}

static void p521_fe_add_ct(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    uint64_t carry = 1, word;
    unsigned int i;
    for (i = 0; i < P521_FE_LIMBS - 1; ++i) {
        word = (uint64_t)a->n[i] + b->n[i] + carry;
        r->n[i] = (p521_fe_limb)(word & P521_FE_MASK);
        carry = word >> P521_FE_BITS;
    }
    word = (uint64_t)a->n[P521_FE_LIMBS - 1] + b->n[P521_FE_LIMBS - 1] + carry;
    r->n[P521_FE_LIMBS - 1] = (p521_fe_limb)(word & P521_FE_TOP_MASK);
    p521_fe_finish_sum_ct(r, word >> (P521_FE_BITS - 1));
}

static void p521_fe_sub_ct(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    uint64_t carry = 1, word;
    unsigned int i;
    for (i = 0; i < P521_FE_LIMBS - 1; ++i) {
        word = (uint64_t)a->n[i] + (b->n[i] ^ P521_FE_MASK) + carry;
        r->n[i] = (p521_fe_limb)(word & P521_FE_MASK);
        carry = word >> P521_FE_BITS;
    }
    word = (uint64_t)a->n[P521_FE_LIMBS - 1] + (b->n[P521_FE_LIMBS - 1] ^ P521_FE_TOP_MASK) + carry;
    r->n[P521_FE_LIMBS - 1] = (p521_fe_limb)(word & P521_FE_TOP_MASK);
    p521_fe_finish_sum_ct(r, word >> (P521_FE_BITS - 1));
}

static void p521_fe_mul_ct(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    p521_fe_product product;
    p521_fe_mul_raw(&product, a, b);
    p521_fe_reduce_ct(r, product.c);
    p521_memclear(&product, sizeof(product));
}

static void p521_fe_sqr_ct(p521_fe *r, const p521_fe *a) {
    p521_fe_product product;
    p521_fe_sqr_raw(&product, a);
    p521_fe_reduce_ct(r, product.c);
    p521_memclear(&product, sizeof(product));
}

static void p521_fe_sqrn_ct(p521_fe *r, const p521_fe *a, unsigned int count) {
    unsigned int i;
    p521_fe_sqr_ct(r, a);
    for (i = 1; i < count; ++i) {
        p521_fe_sqr_ct(r, r);
    }
}

static void p521_fe_inv_ct(p521_fe *r, const p521_fe *a) {
    struct { p521_fe x2, x4, t, u; } w;
    unsigned int n;
    /* p-2=2^521-3: 520 squarings, 13 multiplies, including at zero. */
    p521_fe_sqr_ct(&w.x2, a);
    p521_fe_mul_ct(&w.x2, &w.x2, a);
    p521_fe_sqrn_ct(&w.x4, &w.x2, 2);
    p521_fe_mul_ct(&w.x4, &w.x4, &w.x2);
    w.t = w.x4;
    for (n = 4; n <= 256; n *= 2) {
        p521_fe_sqrn_ct(&w.u, &w.t, n);
        p521_fe_mul_ct(&w.t, &w.u, &w.t);
    }
    p521_fe_sqrn_ct(&w.u, &w.t, 4);
    p521_fe_mul_ct(&w.t, &w.u, &w.x4);
    p521_fe_sqrn_ct(&w.u, &w.t, 2);
    p521_fe_mul_ct(&w.t, &w.u, &w.x2);
    p521_fe_sqr_ct(&w.u, &w.t);
    p521_fe_mul_ct(&w.t, &w.u, a);
    p521_fe_sqrn_ct(&w.u, &w.t, 2);
    p521_fe_mul_ct(r, &w.u, a);
    p521_memclear(&w, sizeof(w));
}

static void p521_gej_cmov_ct(p521_gej *r, const p521_gej *a, unsigned int flag) {
    p521_fe_cmov_ct(&r->x, &a->x, flag);
    p521_fe_cmov_ct(&r->y, &a->y, flag);
    p521_fe_cmov_ct(&r->z, &a->z, flag);
}

static void p521_gej_cswap_ct(p521_gej *a, p521_gej *b, unsigned int flag) {
    p521_fe_limb mask = (p521_fe_limb)(UINT64_C(0) - (uint64_t)flag), t;
    unsigned int i;
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        t = mask & (a->x.n[i] ^ b->x.n[i]);
        a->x.n[i] ^= t;
        b->x.n[i] ^= t;
        t = mask & (a->y.n[i] ^ b->y.n[i]);
        a->y.n[i] ^= t;
        b->y.n[i] ^= t;
        t = mask & (a->z.n[i] ^ b->z.n[i]);
        a->z.n[i] ^= t;
        b->z.n[i] ^= t;
    }
}

static void p521_gej_double_ct(p521_gej *r, const p521_gej *a) {
    struct {
        p521_fe delta, gamma, beta, alpha, t, u;
        p521_gej q, infinity;
    } w;
    unsigned int exceptional = (unsigned int)p521_fe_is_zero(&a->z) | (unsigned int)p521_fe_is_zero(&a->y);
    /* EFD dbl-2001-b, a=-3. Evaluate before selecting infinity; all
     * source reads precede output writes, so r may alias a. */
    p521_fe_sqr_ct(&w.delta, &a->z);
    p521_fe_sqr_ct(&w.gamma, &a->y);
    p521_fe_mul_ct(&w.beta, &a->x, &w.gamma);
    p521_fe_sub_ct(&w.t, &a->x, &w.delta);
    p521_fe_add_ct(&w.u, &a->x, &w.delta);
    p521_fe_mul_ct(&w.alpha, &w.t, &w.u);
    p521_fe_add_ct(&w.t, &w.alpha, &w.alpha);
    p521_fe_add_ct(&w.alpha, &w.t, &w.alpha);
    p521_fe_add_ct(&w.beta, &w.beta, &w.beta);
    p521_fe_add_ct(&w.beta, &w.beta, &w.beta);
    p521_fe_add_ct(&w.t, &w.beta, &w.beta);
    p521_fe_sqr_ct(&w.q.x, &w.alpha);
    p521_fe_sub_ct(&w.q.x, &w.q.x, &w.t);
    p521_fe_add_ct(&w.t, &a->y, &a->z);
    p521_fe_sqr_ct(&w.q.z, &w.t);
    p521_fe_sub_ct(&w.q.z, &w.q.z, &w.gamma);
    p521_fe_sub_ct(&w.q.z, &w.q.z, &w.delta);
    p521_fe_sub_ct(&w.t, &w.beta, &w.q.x);
    p521_fe_mul_ct(&w.q.y, &w.alpha, &w.t);
    p521_fe_sqr_ct(&w.gamma, &w.gamma);
    p521_fe_add_ct(&w.gamma, &w.gamma, &w.gamma);
    p521_fe_add_ct(&w.gamma, &w.gamma, &w.gamma);
    p521_fe_add_ct(&w.gamma, &w.gamma, &w.gamma);
    p521_fe_sub_ct(&w.q.y, &w.q.y, &w.gamma);
    p521_gej_clear(&w.infinity);
    p521_gej_cmov_ct(&w.q, &w.infinity, exceptional);
    *r = w.q;
    p521_memclear(&w, sizeof(w));
}

/* Full Jacobian addition, with an already computed 2*a supplied by the
 * ladder. Equal, inverse, and either/both infinity cases are masked; no
 * exceptional-case branch or extra conditional doubling is required.
 * Output may alias a, b, or twice_a. */
static void p521_gej_add_with_double_ct(p521_gej *r, const p521_gej *a,
                                       const p521_gej *b, const p521_gej *twice_a) {
    struct {
        p521_fe z1z1, z2z2, u1, u2, s1, s2, h, rr, hh, hhh, v, t;
        p521_gej q, infinity;
    } w;
    unsigned int a_infinity = (unsigned int)p521_fe_is_zero(&a->z);
    unsigned int b_infinity = (unsigned int)p521_fe_is_zero(&b->z);
    unsigned int h_zero, r_zero;
    p521_fe_sqr_ct(&w.z1z1, &a->z);
    p521_fe_sqr_ct(&w.z2z2, &b->z);
    p521_fe_mul_ct(&w.u1, &a->x, &w.z2z2);
    p521_fe_mul_ct(&w.u2, &b->x, &w.z1z1);
    p521_fe_mul_ct(&w.t, &b->z, &w.z2z2);
    p521_fe_mul_ct(&w.s1, &a->y, &w.t);
    p521_fe_mul_ct(&w.t, &a->z, &w.z1z1);
    p521_fe_mul_ct(&w.s2, &b->y, &w.t);
    p521_fe_sub_ct(&w.h, &w.u2, &w.u1);
    p521_fe_sub_ct(&w.rr, &w.s2, &w.s1);
    h_zero = (unsigned int)p521_fe_is_zero(&w.h);
    r_zero = (unsigned int)p521_fe_is_zero(&w.rr);
    p521_fe_sqr_ct(&w.hh, &w.h);
    p521_fe_mul_ct(&w.hhh, &w.h, &w.hh);
    p521_fe_mul_ct(&w.v, &w.u1, &w.hh);
    p521_fe_sqr_ct(&w.q.x, &w.rr);
    p521_fe_sub_ct(&w.q.x, &w.q.x, &w.hhh);
    p521_fe_add_ct(&w.t, &w.v, &w.v);
    p521_fe_sub_ct(&w.q.x, &w.q.x, &w.t);
    p521_fe_sub_ct(&w.t, &w.v, &w.q.x);
    p521_fe_mul_ct(&w.q.y, &w.rr, &w.t);
    p521_fe_mul_ct(&w.t, &w.s1, &w.hhh);
    p521_fe_sub_ct(&w.q.y, &w.q.y, &w.t);
    p521_fe_mul_ct(&w.t, &a->z, &b->z);
    p521_fe_mul_ct(&w.q.z, &w.t, &w.h);
    p521_gej_clear(&w.infinity);
    p521_gej_cmov_ct(&w.q, &w.infinity, h_zero & (r_zero ^ 1U));
    p521_gej_cmov_ct(&w.q, twice_a, h_zero & r_zero);
    p521_gej_cmov_ct(&w.q, a, b_infinity);
    p521_gej_cmov_ct(&w.q, b, a_infinity);
    p521_gej_cmov_ct(&w.q, &w.infinity, a_infinity & b_infinity);
    *r = w.q;
    p521_memclear(&w, sizeof(w));
}

static void p521_gej_mul_secret(p521_gej *r, const p521_ge *p, const p521_scalar *a) {
    struct { p521_gej r0, r1, doubled, sum; } w;
    unsigned int bit, value;
    p521_gej_clear(&w.r0);
    p521_gej_set_ge(&w.r1, p);
    /* Montgomery ladder invariant: r0=k*p, r1=(k+1)*p. Every one of
     * 521 rounds does two masked swaps, one doubling, and one complete
     * addition, also for leading zeros and scalar zero. No secret table. */
    for (bit = 521; bit-- > 0;) {
        value = (unsigned int)((a->d[bit >> 6] >> (bit & 63)) & 1U);
        p521_gej_cswap_ct(&w.r0, &w.r1, value);
        p521_gej_double_ct(&w.doubled, &w.r0);
        p521_gej_add_with_double_ct(&w.sum, &w.r0, &w.r1, &w.doubled);
        w.r0 = w.doubled;
        w.r1 = w.sum;
        p521_gej_cswap_ct(&w.r0, &w.r1, value);
    }
    *r = w.r0;
    p521_memclear(&w, sizeof(w));
}

static int p521_ge_from_gej_secret(p521_ge *r, const p521_gej *p) {
    struct { p521_fe zi, zz; p521_ge affine; } w;
    unsigned int finite = (unsigned int)p521_fe_is_zero(&p->z) ^ 1U;
    /* Inverting zero still executes the full chain and returns zero,
     * giving a deterministic all-zero affine output for infinity. */
    p521_fe_inv_ct(&w.zi, &p->z);
    p521_fe_sqr_ct(&w.zz, &w.zi);
    p521_fe_mul_ct(&w.affine.x, &p->x, &w.zz);
    p521_fe_mul_ct(&w.zz, &w.zz, &w.zi);
    p521_fe_mul_ct(&w.affine.y, &p->y, &w.zz);
    *r = w.affine;
    p521_memclear(&w, sizeof(w));
    return (int)finite;
}

#endif
