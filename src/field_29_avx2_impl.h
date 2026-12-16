#ifndef P521_FIELD_29_AVX2_IMPL_H
#define P521_FIELD_29_AVX2_IMPL_H

#include <immintrin.h>

/* The 18 radix-2^29 limbs span 522 bits, so wrapping a convolution
 * coefficient by 18 limbs multiplies it by two modulo 2^521 - 1.
 * w[0..17] = 2*b[0..17], w[18..35] = b[0..17] makes
 * w[18 + k - i] the correctly weighted partner for output k.
 * Weighted limbs are < 2^30, still valid low-32-bit vpmuludq operands.
 * Every final coefficient is < 35 * 2^58 < 2^64: at most 18 products,
 * at most 17 of them wrapped. Square symmetry gives the same bound.
 * All partial sums are nonnegative subsets of those coefficients. */
static inline void p521_fe_avx2_weighted(uint32_t w[36], const p521_fe *b) {
    unsigned int i;
    for (i = 0; i < 18; ++i) {
        w[i] = b->n[i] << 1;
        w[18 + i] = b->n[i];
    }
}

static inline __m256i p521_fe_avx2_load4(const uint32_t *a) {
    return _mm256_cvtepu32_epi64(_mm_loadu_si128((const __m128i *)(const void *)a));
}

static inline __m128i p521_fe_avx2_load2(const uint32_t *a) {
    return _mm_cvtepu32_epi64(_mm_loadl_epi64((const __m128i *)(const void *)a));
}

static void p521_fe_mul(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    uint32_t w[36];
    uint64_t c[18];
    __m256i c0 = _mm256_setzero_si256(), c4 = _mm256_setzero_si256();
    __m256i c8 = _mm256_setzero_si256(), c12 = _mm256_setzero_si256();
    __m128i c16 = _mm_setzero_si128();
    unsigned int i;
    p521_fe_avx2_weighted(w, b);
    /* Five independent accumulators stay live for all 18 input limbs.
     * The two-lane tail avoids computing unused outputs 18 and 19.
     * Loads cover only w[1..35]; no input padding is required. */
    for (i = 0; i < 18; ++i) {
        const uint32_t *row = w + 18 - i;
        __m256i ai = _mm256_set1_epi64x((long long)a->n[i]);
        c0 = _mm256_add_epi64(c0, _mm256_mul_epu32(ai, p521_fe_avx2_load4(row)));
        c4 = _mm256_add_epi64(c4, _mm256_mul_epu32(ai, p521_fe_avx2_load4(row + 4)));
        c8 = _mm256_add_epi64(c8, _mm256_mul_epu32(ai, p521_fe_avx2_load4(row + 8)));
        c12 = _mm256_add_epi64(c12, _mm256_mul_epu32(ai, p521_fe_avx2_load4(row + 12)));
        c16 = _mm_add_epi64(c16, _mm_mul_epu32(_mm256_castsi256_si128(ai), p521_fe_avx2_load2(row + 16)));
    }
    _mm256_storeu_si256((__m256i *)(void *)(c + 0), c0);
    _mm256_storeu_si256((__m256i *)(void *)(c + 4), c4);
    _mm256_storeu_si256((__m256i *)(void *)(c + 8), c8);
    _mm256_storeu_si256((__m256i *)(void *)(c + 12), c12);
    _mm_storeu_si128((__m128i *)(void *)(c + 16), c16);
    /* Every source read precedes reduction's first destination write. */
    p521_fe_reduce(r, c);
}

/* For consecutive outputs k = 2*t + {0,1,2,3}, the square terms at
 * step s use a[t+s + {0,0,1,1}] and weighted a[t-s + {0,1,1,2}].
 * Exactly two source limbs and four weighted limbs are readable here;
 * the fourth weighted limb is discarded by the shuffle. */
static inline __m256i p521_fe_avx2_sqr4(const uint32_t *a, const uint32_t *w) {
    __m128i left = _mm_loadl_epi64((const __m128i *)(const void *)a);
    __m128i right = _mm_loadu_si128((const __m128i *)(const void *)w);
    left = _mm_shuffle_epi32(left, _MM_SHUFFLE(1, 1, 0, 0));
    right = _mm_shuffle_epi32(right, _MM_SHUFFLE(2, 1, 1, 0));
    return _mm256_mul_epu32(_mm256_cvtepu32_epi64(left), _mm256_cvtepu32_epi64(right));
}

static void p521_fe_sqr(p521_fe *r, const p521_fe *a) {
    uint32_t w[36];
    uint64_t c[18];
    __m256i c0 = _mm256_setzero_si256(), c4 = _mm256_setzero_si256();
    __m256i c8 = _mm256_setzero_si256(), c12 = _mm256_setzero_si256();
    const __m256i odd_shift = _mm256_setr_epi64x(0, 1, 0, 1);
    __m128i c16 = _mm_setzero_si128();
    unsigned int s, i;
    p521_fe_avx2_weighted(w, a);
    /* For output k = 2*t + parity, enumerate i = t+s,
     * j = (t+parity-s) mod 18. Steps 1..8 are distinct off-diagonal
     * pairs; their symmetry factor of two is applied after summing.
     * Step 9 is diagonal for even k, off-diagonal for odd k. The
     * remaining diagonal a[t]^2 is added only to even outputs below.
     * This evaluates exactly 153 off-diagonal and 18 diagonal products,
     * rather than the 324 products of a general multiplication.
     * All original-input loads stay within a[1..17] in this schedule. */
    for (s = 1; s <= 8; ++s) {
        const uint32_t *row = w + 18 - s;
        c0 = _mm256_add_epi64(c0, p521_fe_avx2_sqr4(a->n + s, row));
        c4 = _mm256_add_epi64(c4, p521_fe_avx2_sqr4(a->n + s + 2, row + 2));
        c8 = _mm256_add_epi64(c8, p521_fe_avx2_sqr4(a->n + s + 4, row + 4));
        c12 = _mm256_add_epi64(c12, p521_fe_avx2_sqr4(a->n + s + 6, row + 6));
        c16 = _mm_add_epi64(c16, _mm_mul_epu32(_mm_set1_epi64x((long long)a->n[s + 8]),
                                             p521_fe_avx2_load2(row + 8)));
    }
    c0 = _mm256_add_epi64(_mm256_slli_epi64(c0, 1),
                         _mm256_sllv_epi64(p521_fe_avx2_sqr4(a->n + 9, w + 9), odd_shift));
    c4 = _mm256_add_epi64(_mm256_slli_epi64(c4, 1),
                         _mm256_sllv_epi64(p521_fe_avx2_sqr4(a->n + 11, w + 11), odd_shift));
    c8 = _mm256_add_epi64(_mm256_slli_epi64(c8, 1),
                         _mm256_sllv_epi64(p521_fe_avx2_sqr4(a->n + 13, w + 13), odd_shift));
    c12 = _mm256_add_epi64(_mm256_slli_epi64(c12, 1),
                          _mm256_sllv_epi64(p521_fe_avx2_sqr4(a->n + 15, w + 15), odd_shift));
    c16 = _mm_add_epi64(_mm_slli_epi64(c16, 1),
                       _mm_sllv_epi64(_mm_mul_epu32(_mm_set1_epi64x((long long)a->n[17]),
                                                   p521_fe_avx2_load2(w + 17)),
                                     _mm_set_epi64x(1, 0)));
    _mm256_storeu_si256((__m256i *)(void *)(c + 0), c0);
    _mm256_storeu_si256((__m256i *)(void *)(c + 4), c4);
    _mm256_storeu_si256((__m256i *)(void *)(c + 8), c8);
    _mm256_storeu_si256((__m256i *)(void *)(c + 12), c12);
    _mm_storeu_si128((__m128i *)(void *)(c + 16), c16);
    for (i = 0; i < 9; ++i) {
        c[2 * i] += (uint64_t)a->n[i] * a->n[i];
    }
    p521_fe_reduce(r, c);
}

#endif
