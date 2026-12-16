#ifndef P521_FIELD_SERIAL_IMPL_H
#define P521_FIELD_SERIAL_IMPL_H

#ifndef P521_FIELD_29
/* Granger--Scott's cyclic difference identity, adapted to B^9 = 2
 * modulo p, B=2^58: https://eprint.iacr.org/2014/852 .
 * See also https://miracl.com/assets/pdf-downloads/curve.pdf, section 3.
 *
 * Put d[i]=a[i]b[i] and D(i,j)=(a[i]-a[j])(b[i]-b[j]). Then
 * a[i]b[j]+a[j]b[i] = d[i]+d[j]-D(i,j).
 * For coefficient k, the four unordered pairs i<j, i+j=k (weight 1)
 * or i+j=k+9 (weight 2), together with the one diagonal, partition
 * all nine indices. Thus its diagonal sum is
 * S[k] = sum(i<=k,d[i]) + 2*sum(i>k,d[i]).
 * Start at S[8]=sum(d[i]); S[k-1]=S[k]+d[k]. Subtract the four
 * weighted differences to obtain EXACTLY the schoolbook coefficient.
 * This needs 9 diagonal and 36 difference products rather than 81.
 *
 * Canonical limbs are <B, so conversion to int64_t and subtraction
 * are exact, and each signed 128-bit product has magnitude <B^2.
 * Convert to unsigned BEFORE any shift or accumulation: negative
 * differences then use defined arithmetic modulo 2^128, not signed
 * left shifts. The final coefficient is nonnegative and
 * <(17-k)B^2 <=17*2^116 <2^121, so its unsigned residue is the exact
 * coefficient expected by BOTH reducers. No signed coefficient
 * escapes this kernel, and the secret path retains a fixed schedule. */
static inline p521_fe_wide p521_fe_mul_difference(const p521_fe *a, const p521_fe *b,
                                                 unsigned int i, unsigned int j) {
    int64_t da = (int64_t)a->n[i] - (int64_t)a->n[j];
    int64_t db = (int64_t)b->n[i] - (int64_t)b->n[j];
    return (p521_fe_wide)((__int128)da * db);
}

static inline void p521_fe_mul_raw(p521_fe_product *product, const p521_fe *a, const p521_fe *b) {
    p521_fe_wide *c = product->c;
    p521_fe_wide d[P521_FE_LIMBS], s;
    unsigned int i;

    s = 0;
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        d[i] = (p521_fe_wide)a->n[i] * b->n[i];
        s += d[i];
    }

    c[8] = s - p521_fe_mul_difference(a, b, 0, 8)
             - p521_fe_mul_difference(a, b, 1, 7)
             - p521_fe_mul_difference(a, b, 2, 6)
             - p521_fe_mul_difference(a, b, 3, 5);
    s += d[8];
    c[7] = s - p521_fe_mul_difference(a, b, 0, 7)
             - p521_fe_mul_difference(a, b, 1, 6)
             - p521_fe_mul_difference(a, b, 2, 5)
             - p521_fe_mul_difference(a, b, 3, 4);
    s += d[7];
    c[6] = s - p521_fe_mul_difference(a, b, 0, 6)
             - p521_fe_mul_difference(a, b, 1, 5)
             - p521_fe_mul_difference(a, b, 2, 4)
             - (p521_fe_mul_difference(a, b, 7, 8) << 1);
    s += d[6];
    c[5] = s - p521_fe_mul_difference(a, b, 0, 5)
             - p521_fe_mul_difference(a, b, 1, 4)
             - p521_fe_mul_difference(a, b, 2, 3)
             - (p521_fe_mul_difference(a, b, 6, 8) << 1);
    s += d[5];
    c[4] = s - p521_fe_mul_difference(a, b, 0, 4)
             - p521_fe_mul_difference(a, b, 1, 3)
             - ((p521_fe_mul_difference(a, b, 5, 8)
               + p521_fe_mul_difference(a, b, 6, 7)) << 1);
    s += d[4];
    c[3] = s - p521_fe_mul_difference(a, b, 0, 3)
             - p521_fe_mul_difference(a, b, 1, 2)
             - ((p521_fe_mul_difference(a, b, 4, 8)
               + p521_fe_mul_difference(a, b, 5, 7)) << 1);
    s += d[3];
    c[2] = s - p521_fe_mul_difference(a, b, 0, 2)
             - ((p521_fe_mul_difference(a, b, 3, 8)
               + p521_fe_mul_difference(a, b, 4, 7)
               + p521_fe_mul_difference(a, b, 5, 6)) << 1);
    s += d[2];
    c[1] = s - p521_fe_mul_difference(a, b, 0, 1)
             - ((p521_fe_mul_difference(a, b, 2, 8)
               + p521_fe_mul_difference(a, b, 3, 7)
               + p521_fe_mul_difference(a, b, 4, 6)) << 1);
    s += d[1];
    c[0] = s - ((p521_fe_mul_difference(a, b, 1, 8)
               + p521_fe_mul_difference(a, b, 2, 7)
               + p521_fe_mul_difference(a, b, 3, 6)
               + p521_fe_mul_difference(a, b, 4, 5)) << 1);
}

/* Column-wise squaring keeps only two partial sums live. Weights are applied
 * to 64-bit operands before multiplication, avoiding wide product shifts.
 * Each column is the same nonnegative weighted convolution as multiplication:
 * c[k] < (17-k)B^2. The largest scaled operand is <4B=2^60.
 * Raw output is disjoint from the input; wrappers reduce only after this
 * function returns, so their final output may alias an input.
 * Input weighting is also used in OpenSSL's P-521 reference kernels:
 * https://github.com/openssl/openssl/blob/openssl-4.1.0/crypto/ec/ecp_nistp521.c */
static inline void p521_fe_sqr_raw(p521_fe_product *product, const p521_fe *a) {
    const uint64_t a1 = a->n[1] << 1;
    const uint64_t a2 = a->n[2] << 1;
    const uint64_t a3 = a->n[3] << 1;
    const uint64_t a4 = a->n[4] << 1;
    const uint64_t a5 = a->n[5] << 1;
    const uint64_t a6 = a->n[6] << 1;
    const uint64_t a7 = a->n[7] << 1;
    const uint64_t a8 = a->n[8] << 1;
    const uint64_t q5 = a->n[5] << 2;
    const uint64_t q6 = a->n[6] << 2;
    const uint64_t q7 = a->n[7] << 2;
    const uint64_t q8 = a->n[8] << 2;
    p521_fe_wide x, y;

    /* Each column has one diagonal and four unordered cross-products.
     * Cross-products weigh 2, or 4 when folded; diagonals weigh 1 or 2.
     * This is the same raw convolution with just 45 multiplications. */
    x = (p521_fe_wide)a->n[0] * a->n[0] +
        (p521_fe_wide)a->n[1] * q8;
    y = (p521_fe_wide)a->n[2] * q7 +
        (p521_fe_wide)a->n[3] * q6 +
        (p521_fe_wide)a->n[4] * q5;
    product->c[0] = x + y;

    x = (p521_fe_wide)a->n[0] * a1 +
        (p521_fe_wide)a->n[2] * q8;
    y = (p521_fe_wide)a->n[3] * q7 +
        (p521_fe_wide)a->n[4] * q6 +
        (p521_fe_wide)a->n[5] * a5;
    product->c[1] = x + y;

    x = (p521_fe_wide)a->n[0] * a2 +
        (p521_fe_wide)a->n[1] * a->n[1];
    y = (p521_fe_wide)a->n[3] * q8 +
        (p521_fe_wide)a->n[4] * q7 +
        (p521_fe_wide)a->n[5] * q6;
    product->c[2] = x + y;

    x = (p521_fe_wide)a->n[0] * a3 +
        (p521_fe_wide)a->n[1] * a2;
    y = (p521_fe_wide)a->n[4] * q8 +
        (p521_fe_wide)a->n[5] * q7 +
        (p521_fe_wide)a->n[6] * a6;
    product->c[3] = x + y;

    x = (p521_fe_wide)a->n[0] * a4 +
        (p521_fe_wide)a->n[1] * a3;
    y = (p521_fe_wide)a->n[2] * a->n[2] +
        (p521_fe_wide)a->n[5] * q8 +
        (p521_fe_wide)a->n[6] * q7;
    product->c[4] = x + y;

    x = (p521_fe_wide)a->n[0] * a5 +
        (p521_fe_wide)a->n[1] * a4;
    y = (p521_fe_wide)a->n[2] * a3 +
        (p521_fe_wide)a->n[6] * q8 +
        (p521_fe_wide)a->n[7] * a7;
    product->c[5] = x + y;

    x = (p521_fe_wide)a->n[0] * a6 +
        (p521_fe_wide)a->n[1] * a5;
    y = (p521_fe_wide)a->n[2] * a4 +
        (p521_fe_wide)a->n[3] * a->n[3] +
        (p521_fe_wide)a->n[7] * q8;
    product->c[6] = x + y;

    x = (p521_fe_wide)a->n[0] * a7 +
        (p521_fe_wide)a->n[1] * a6;
    y = (p521_fe_wide)a->n[2] * a5 +
        (p521_fe_wide)a->n[3] * a4 +
        (p521_fe_wide)a->n[8] * a8;
    product->c[7] = x + y;

    x = (p521_fe_wide)a->n[0] * a8 +
        (p521_fe_wide)a->n[1] * a7;
    y = (p521_fe_wide)a->n[2] * a6 +
        (p521_fe_wide)a->n[3] * a5 +
        (p521_fe_wide)a->n[4] * a->n[4];
    product->c[8] = x + y;
}
#else
/* The 18x29 backend keeps its uint64 weighted schoolbook convolution. */
static inline void p521_fe_mul_raw(p521_fe_product *product, const p521_fe *a, const p521_fe *b) {
    p521_fe_wide *c = product->c;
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
}

static inline void p521_fe_sqr_raw(p521_fe_product *product, const p521_fe *a) {
    p521_fe_wide *c = product->c;
    p521_fe_wide v;
    unsigned int i, j, k;
    for (k = 0; k < P521_FE_LIMBS; ++k) {
        c[k] = 0;
    }
    /* Compute each diagonal and cross-product once: 171 products instead
     * of 324 for the 18-limb portable backend. */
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
}
#endif

#endif
