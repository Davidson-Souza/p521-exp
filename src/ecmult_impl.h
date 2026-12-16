#ifndef P521_ECMULT_IMPL_H
#define P521_ECMULT_IMPL_H

#ifndef P521_WINDOW_G
#define P521_WINDOW_G 6
#endif
#ifndef P521_WINDOW_P
#define P521_WINDOW_P 5
#endif
#if P521_WINDOW_G < 2 || P521_WINDOW_G > 16
#error "P521_WINDOW_G must be between 2 and 16"
#endif
#if P521_WINDOW_P < 2 || P521_WINDOW_P > 16
#error "P521_WINDOW_P must be between 2 and 16"
#endif
#define P521_TABLE_G ((size_t)1 << (P521_WINDOW_G - 2))
#define P521_TABLE_P ((size_t)1 << (P521_WINDOW_P - 2))

struct p521_context_struct {
    int allocated;
    p521_fe b;
    p521_ge pre_g[P521_TABLE_G];
};

struct p521_scratch_struct {
    int allocated;
    p521_gej_cached pre_p[P521_TABLE_P];
};

/* A 521-bit scalar can carry into bit 521. Width 16 digits fit int32_t,
 * including -32767; signed 16-bit arithmetic must not be used for recoding. */
static int p521_wnaf(int32_t out[522], const p521_scalar *a, unsigned int width) {
    unsigned int bit, j, word, carry;
    int last;
    memset(out, 0, 522 * sizeof(*out));
    bit = 0;
    carry = 0;
    last = -1;
    while (bit < 522) {
        if ((unsigned int)p521_scalar_get_bit(a, bit) == carry) {
            ++bit;
            continue;
        }
        word = carry;
        for (j = 0; j < width; ++j) {
            word += (unsigned int)p521_scalar_get_bit(a, bit + j) << j;
        }
        carry = (word >> (width - 1)) & 1U;
        out[bit] = (int32_t)word - (int32_t)(carry << width);
        last = (int)bit;
        bit += width;
    }
    return last + 1;
}

static void p521_ecmult_add_digit(p521_gej *r, const p521_ge *table, int32_t digit) {
    p521_ge q;
    unsigned int index;
    index = (unsigned int)(digit < 0 ? -digit : digit) >> 1;
    if (digit < 0) {
        q = table[index];
        p521_fe_negate(&q.y, &q.y);
        p521_gej_add_ge_var(r, r, &q);
    } else {
        p521_gej_add_ge_var(r, r, &table[index]);
    }
}

static void p521_ecmult_precompute_p(p521_scratch *scratch, const p521_ge *p) {
    p521_gej_cached twice;
    size_t i;
    p521_gej_set_ge(&scratch->pre_p[0].p, p);
    p521_fe_set_int(&scratch->pre_p[0].zz, 1);
    p521_fe_set_int(&scratch->pre_p[0].zzz, 1);
    if (P521_TABLE_P > 1) {
        p521_gej_double_var(&twice.p, &scratch->pre_p[0].p);
        p521_gej_cached_update(&twice);
        for (i = 1; i < P521_TABLE_P; ++i) {
            p521_gej_add_cached_var(&scratch->pre_p[i].p,
                                    &scratch->pre_p[i - 1].p, &twice, 0);
            p521_gej_cached_update(&scratch->pre_p[i]);
        }
    }
}

static void p521_ecmult_add_digit_p(p521_gej *r, const p521_gej_cached *table,
                                   int32_t digit) {
    unsigned int index = (unsigned int)(digit < 0 ? -digit : digit) >> 1;
    /* The first odd multiple is the original affine input, Z=1. */
    if (index == 0) {
        p521_ge q;
        q.x = table[0].p.x;
        q.y = table[0].p.y;
        if (digit < 0) p521_fe_negate(&q.y, &q.y);
        p521_gej_add_ge_var(r, r, &q);
        return;
    }
    p521_gej_add_cached_var(r, r, &table[index], digit < 0);
}

static void p521_ecmult_var(const p521_context *ctx, p521_scratch *scratch,
                            p521_gej *r, const p521_scalar *a,
                            const p521_ge *p, const p521_scalar *b) {
    int32_t wa[522], wb[522];
    int na, nb, bit;
    /* The table remains projective, with Z^2/Z^3 cached for repeated additions.
     * For n>1 entries, cache setup is n(M+S), including the reused 2P step;
     * the n-1 table additions each save 2S. No inversions or loop allocations.
     * Scratch grows from 3n to 5n field elements; stack usage is width-independent. */
    na = p521_wnaf(wa, a, P521_WINDOW_G);
    nb = p521_wnaf(wb, b, P521_WINDOW_P);
    if (nb != 0) {
        p521_ecmult_precompute_p(scratch, p);
    }
    p521_gej_clear(r);
    bit = na > nb ? na : nb;
    while (bit-- > 0) {
        p521_gej_double_var(r, r);
        if (wa[bit] != 0) {
            p521_ecmult_add_digit(r, ctx->pre_g, wa[bit]);
        }
        if (wb[bit] != 0) {
            p521_ecmult_add_digit_p(r, scratch->pre_p, wb[bit]);
        }
    }
}
#endif
