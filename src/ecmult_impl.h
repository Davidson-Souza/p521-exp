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
    p521_ge pre_p[P521_TABLE_P];
    p521_fe z[P521_TABLE_P];
    p521_fe prefix[P521_TABLE_P];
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

static void p521_ecmult_var(const p521_context *ctx, p521_scratch *scratch,
                            p521_gej *r, const p521_scalar *a,
                            const p521_ge *p, const p521_scalar *b) {
    int32_t wa[522], wb[522];
    int na, nb, bit;
    p521_gej next, twice;
    p521_ge step;
    na = p521_wnaf(wa, a, P521_WINDOW_G);
    nb = p521_wnaf(wb, b, P521_WINDOW_P);
    if (nb != 0) {
        p521_gej_set_ge(&next, p);
        p521_gej_double_var(&twice, &next);
        p521_ge_set_gej_var(&step, &twice);
        p521_ge_table_batch(scratch->pre_p, scratch->z, scratch->prefix,
                           P521_TABLE_P, &next, &step);
    }
    p521_gej_clear(r);
    bit = na > nb ? na : nb;
    while (bit-- > 0) {
        p521_gej_double_var(r, r);
        if (wa[bit] != 0) {
            p521_ecmult_add_digit(r, ctx->pre_g, wa[bit]);
        }
        if (wb[bit] != 0) {
            p521_ecmult_add_digit(r, scratch->pre_p, wb[bit]);
        }
    }
}
#endif
