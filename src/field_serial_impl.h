#ifndef P521_FIELD_SERIAL_IMPL_H
#define P521_FIELD_SERIAL_IMPL_H

/* Both serial radices use the same weighted convolution. 9x58 uses
 * uint128 products/accumulators; 18x29 uses uint64 throughout. */
static void p521_fe_mul(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    p521_fe_wide c[P521_FE_LIMBS];
    unsigned int i, j, k;
    for (k = 0; k < P521_FE_LIMBS; ++k) {
        c[k] = 0;
    }
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        for (j = 0; j < P521_FE_LIMBS - i; ++j) {
            c[i + j] += (p521_fe_wide)a->n[i] * b->n[j];
        }
        for (; j < P521_FE_LIMBS; ++j) {
            c[i + j - P521_FE_LIMBS] += ((p521_fe_wide)a->n[i] * b->n[j]) << 1;
        }
    }
    p521_fe_reduce(r, c);
}

static void p521_fe_sqr(p521_fe *r, const p521_fe *a) {
    p521_fe_wide c[P521_FE_LIMBS];
    p521_fe_wide v;
    unsigned int i, j, k;
    for (k = 0; k < P521_FE_LIMBS; ++k) {
        c[k] = 0;
    }
    /* Compute each diagonal once and each cross-product once: 45
     * products for 9 limbs, 171 for 18, instead of N^2 products. */
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        k = 2 * i;
        v = (p521_fe_wide)a->n[i] * a->n[i];
        if (k >= P521_FE_LIMBS) {
            k -= P521_FE_LIMBS;
            v <<= 1;
        }
        c[k] += v;
        for (j = i + 1; j < P521_FE_LIMBS - i; ++j) {
            c[i + j] += ((p521_fe_wide)a->n[i] * a->n[j]) << 1;
        }
        for (; j < P521_FE_LIMBS; ++j) {
            c[i + j - P521_FE_LIMBS] += ((p521_fe_wide)a->n[i] * a->n[j]) << 2;
        }
    }
    p521_fe_reduce(r, c);
}

#endif
