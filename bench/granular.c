#define _POSIX_C_SOURCE 200809L
/* Compile this translation unit alone: it deliberately includes the internals.
 * No libp521.a, instrumentation changes, or timers inside production routines.
 * GCC/Clang compiler barriers expose complete results, prevent invariant-call
 * hoisting, and cost no hardware fence. Timings include corpus selection and a
 * one-word checksum, not serialization. The harness baselines are diagnostic,
 * not quantities to subtract or add to other phases. */
#include "../src/p521.c"
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <time.h>

#if !defined(__GNUC__) && !defined(__clang__)
#error "granular benchmark requires GCC/Clang compiler barriers"
#endif
#define CORPUS 16U
#define OBSERVE(x) __asm__ __volatile__("" : "+m" (x) : : "memory")
#define BARRIER() __asm__ __volatile__("" : : : "memory")

static volatile uint64_t benchmark_sink;

typedef struct {
    p521_fe a, b;
    p521_fe_wide coefficients[P521_FE_LIMBS];
    p521_scalar sa, sb;
    p521_ge point;
    p521_gej jacobian;
    unsigned char a66[66], b66[66], sec1[133], compressed[67];
    unsigned char signature[132], hash[32];
    int32_t wa[522], wb[522];
    int na, nb;
    p521_scratch *table;
} fixture;

static void require(int condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "granular: %s\n", message);
        exit(1);
    }
}

static double seconds(void) {
    struct timespec ts;
    require(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock_gettime failed");
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static unsigned long parse_iterations(const char *arg) {
    char *end;
    unsigned long n;
    errno = 0;
    n = strtoul(arg, &end, 10);
    require(!errno && *arg && *arg != '-' && !*end && n && n <= ULONG_MAX / 1000,
            "iterations must be positive and fit after multiplying by 1000");
    return n;
}

/* Faithful copies of the two contiguous phases in p521_ecmult_var. Keeping
 * these here permits measuring the loop without modifying production code. */
static void precompute(p521_scratch *scratch, const p521_ge *point) {
    p521_ecmult_precompute_p(scratch, point);
}

static void joint_loop(p521_gej *r, const p521_context *ctx,
                       const p521_scratch *table, const int32_t wa[522],
                       const int32_t wb[522], int na, int nb) {
    int bit = na > nb ? na : nb;
    p521_gej_clear(r);
    while (bit-- > 0) {
        p521_gej_double_var(r, r);
        if (wa[bit]) p521_ecmult_add_digit(r, ctx->pre_g, wa[bit]);
        if (wb[bit]) p521_ecmult_add_digit_p(r, table->pre_p, wb[bit]);
    }
}

static int same_affine(const p521_ge *a, const p521_ge *b) {
    return p521_fe_equal(&a->x, &b->x) && p521_fe_equal(&a->y, &b->y);
}

/* Projective equality avoids an inversion for every precomputation entry. */
static int same_projective(const p521_gej *a, const p521_gej *b) {
    p521_fe az2, bz2, x, y, az3, bz3;
    if (p521_fe_is_zero(&a->z) || p521_fe_is_zero(&b->z))
        return p521_fe_is_zero(&a->z) && p521_fe_is_zero(&b->z);
    p521_fe_sqr(&az2, &a->z); p521_fe_sqr(&bz2, &b->z);
    p521_fe_mul(&x, &a->x, &bz2); p521_fe_mul(&y, &b->x, &az2);
    if (!p521_fe_equal(&x, &y)) return 0;
    p521_fe_mul(&az3, &az2, &a->z); p521_fe_mul(&bz3, &bz2, &b->z);
    p521_fe_mul(&x, &a->y, &bz3); p521_fe_mul(&y, &b->y, &az3);
    return p521_fe_equal(&x, &y);
}

/* Exercise the public exceptional branches and aliases before timing. */
static void validate_point_formulas(const p521_ge *point, const p521_gej *twice) {
    p521_ge negative = *point;
    p521_gej a, r, expected, infinity;
    p521_gej_cached cached;
    p521_fe scale, zz, zzz;
    p521_fe_negate(&negative.y, &negative.y);
    p521_gej_clear(&infinity);
    p521_gej_set_ge(&a, point);
    p521_gej_add_ge_var(&r, &a, point);
    require(same_projective(&r, twice), "mixed equal points");
    p521_gej_add_ge_var(&a, &a, &negative);
    require(same_projective(&a, &infinity), "mixed opposite points in place");
    p521_gej_add_ge_var(&a, &a, point);
    p521_gej_double_var(&a, &a);
    require(same_projective(&a, twice), "mixed infinity and doubling alias");
    p521_gej_double_var(&r, &infinity);
    require(same_projective(&r, &infinity), "doubling infinity");
    a = *twice;
    p521_fe_clear(&a.y);
    p521_gej_double_var(&a, &a);
    require(same_projective(&a, &infinity), "doubling zero Y in place");

    cached.p = *twice;
    p521_gej_cached_update(&cached);
    p521_gej_set_ge(&a, point);
    p521_gej_add_ge_var(&expected, twice, point);
    p521_gej_add_cached_var(&r, &a, &cached, 0);
    require(same_projective(&r, &expected), "cached addition");
    p521_gej_add_cached_var(&a, &a, &cached, 1);
    p521_gej_set_ge(&r, &negative);
    require(same_projective(&a, &r), "cached negative digit in place");
    p521_gej_set_ge(&a, point);
    p521_gej_add_cached_var(&cached.p, &a, &cached, 0);
    require(same_projective(&cached.p, &expected), "cached second-input alias");

    /* Distinct Jacobian representatives must still trigger equality/opposition. */
    cached.p = *twice;
    p521_fe_set_int(&scale, 7);
    p521_fe_sqr(&zz, &scale);
    p521_fe_mul(&zzz, &zz, &scale);
    p521_fe_mul(&cached.p.x, &cached.p.x, &zz);
    p521_fe_mul(&cached.p.y, &cached.p.y, &zzz);
    p521_fe_mul(&cached.p.z, &cached.p.z, &scale);
    p521_gej_cached_update(&cached);
    p521_gej_double_var(&expected, twice);
    p521_gej_add_cached_var(&r, twice, &cached, 0);
    require(same_projective(&r, &expected), "cached projective equality");
    p521_gej_add_cached_var(&r, twice, &cached, 1);
    require(same_projective(&r, &infinity), "cached projective opposition");
    p521_gej_add_cached_var(&r, &infinity, &cached, 0);
    require(same_projective(&r, twice), "cached first-input infinity");
    p521_gej_add_cached_var(&r, &infinity, &cached, 1);
    p521_fe_negate(&r.y, &r.y);
    require(same_projective(&r, twice), "cached signed first-input infinity");
    p521_gej_add_cached_var(&cached.p, &cached.p, &cached, 0);
    require(same_projective(&cached.p, &expected), "cached both-input alias");
    p521_gej_cached_update(&cached);
    p521_gej_add_cached_var(&cached.p, &cached.p, &cached, 1);
    require(same_projective(&cached.p, &infinity), "cached both-input cancellation");
    p521_gej_cached_update(&cached);
    p521_gej_add_cached_var(&r, twice, &cached, 1);
    require(same_projective(&r, twice), "cached second-input infinity");
    p521_gej_add_cached_var(&r, &infinity, &cached, 1);
    require(same_projective(&r, &infinity), "cached both inputs infinity");
}

/* Independent binary recoding reference: no wNAF and no point tables. */
static void reference_ecmult(p521_gej *r, const p521_ge *g, const p521_ge *p,
                             const p521_scalar *a, const p521_scalar *b) {
    int bit;
    p521_gej_clear(r);
    for (bit = 520; bit >= 0; --bit) {
        p521_gej_double_var(r, r);
        if (p521_scalar_get_bit(a, (unsigned int)bit)) p521_gej_add_ge_var(r, r, g);
        if (p521_scalar_get_bit(b, (unsigned int)bit)) p521_gej_add_ge_var(r, r, p);
    }
}

static void validate_wnaf(const int32_t w[522], int len,
                          const p521_scalar *s, unsigned int width) {
    p521_scalar reconstructed, digit;
    int bit, last = -100;
    require(len > 0 && len <= 522 && w[len - 1] != 0, "wNAF length");
    p521_scalar_set_int(&reconstructed, 0);
    for (bit = 0; bit < 522; ++bit) {
        if (w[bit]) {
            int32_t magnitude = w[bit] < 0 ? -w[bit] : w[bit];
            require(bit < len && (magnitude & 1) && magnitude < (1 << (width - 1)) &&
                    bit - last >= (int)width, "wNAF digit bounds/spacing");
            last = bit;
        }
    }
    for (bit = len; bit-- > 0;) {
        p521_scalar_add(&reconstructed, &reconstructed, &reconstructed);
        p521_scalar_set_int(&digit, (unsigned int)(w[bit] < 0 ? -w[bit] : w[bit]));
        if (w[bit] < 0) p521_scalar_sub(&reconstructed, &reconstructed, &digit);
        else p521_scalar_add(&reconstructed, &reconstructed, &digit);
    }
    require(p521_scalar_equal(&reconstructed, s), "wNAF reconstruction");
}

static void validate_fixture(const p521_context *ctx, p521_scratch *work,
                             const fixture *f, unsigned int index,
                             const unsigned char generator[133]) {
    p521_fe x, y, one, expected;
    p521_fe_wide c[P521_FE_LIMBS];
    p521_scalar sx, sy, sone;
    p521_ge point, step;
    p521_gej j, k, reference, next;
    unsigned char output[133], bad[132];
    unsigned int bit;
    size_t t;
    p521_fe_set_int(&one, 1);
    p521_fe_add(&x, &f->a, &f->b); p521_fe_sub(&y, &x, &f->b);
    require(p521_fe_equal(&y, &f->a), "field add/sub inverse identity");
    p521_fe_sub(&x, &f->a, &f->b); p521_fe_add(&y, &x, &f->b);
    require(p521_fe_equal(&y, &f->a), "field sub/add inverse identity");
    p521_fe_sqr(&x, &f->a); p521_fe_mul(&y, &f->a, &f->a);
    require(p521_fe_equal(&x, &y), "field square/multiply agreement");
    p521_fe_inv(&x, &f->b); p521_fe_mul(&y, &x, &f->b);
    require(p521_fe_equal(&y, &one), "field inverse identity");
    p521_fe_mul(&y, &f->a, &f->b); p521_fe_mul(&y, &y, &x);
    require(p521_fe_equal(&y, &f->a), "field multiply/inverse identity");
    memcpy(c, f->coefficients, sizeof(c)); p521_fe_reduce(&x, c);
    p521_fe_set_int(&expected, (index + 1) * (index + 17));
    require(p521_fe_equal(&x, &expected), "near-maximal raw convolution reduction");
    p521_scalar_set_int(&sone, 1);
    p521_scalar_inverse_var(&sx, &f->sa); p521_scalar_mul(&sy, &sx, &f->sa);
    require(p521_scalar_equal(&sy, &sone), "scalar inverse identity");
    p521_scalar_set_int(&sx, 0);
    for (bit = 521; bit-- > 0;) {
        p521_scalar_add(&sx, &sx, &sx);
        if (p521_scalar_get_bit(&f->sb, bit)) p521_scalar_add(&sx, &sx, &f->sa);
    }
    p521_scalar_mul(&sy, &f->sa, &f->sb);
    require(p521_scalar_equal(&sx, &sy), "scalar multiplication binary reference");
    require(p521_ge_parse(&point, f->sec1, 133, &ctx->b) && same_affine(&point, &f->point),
            "uncompressed SEC1 round trip");
    require(p521_ge_parse(&point, f->compressed, 67, &ctx->b) && same_affine(&point, &f->point),
            "compressed SEC1 round trip");
    p521_gej_set_ge(&j, &f->point); p521_gej_double_var(&k, &j);
    require(same_projective(&k, &f->jacobian), "Jacobian doubling");
    validate_point_formulas(&f->point, &f->jacobian);
    require(p521_ge_set_gej_var(&point, &f->jacobian), "affine conversion finite");
    p521_gej_set_ge(&j, &point);
    require(same_projective(&j, &f->jacobian), "affine conversion equality");
    p521_scalar_set_int(&sx, 0); p521_scalar_set_int(&sy, 3);
    reference_ecmult(&reference, &ctx->pre_g[0], &f->point, &sx, &sy);
    p521_gej_add_ge_var(&j, &f->jacobian, &f->point);
    require(same_projective(&j, &reference), "mixed addition reference");
    precompute(work, &f->point);
    p521_gej_set_ge(&next, &f->point);
    p521_scalar_set_int(&sy, 4);
    reference_ecmult(&reference, &ctx->pre_g[0], &f->point, &sx, &sy);
    p521_gej_double_var(&j, &f->jacobian);
    require(same_projective(&j, &reference), "timed Jacobian doubling reference");
    require(p521_ge_set_gej_var(&step, &f->jacobian), "table step finite");
    for (t = 0; t < P521_TABLE_P; ++t) {
        require(same_projective(&work->pre_p[t].p, &next) &&
                same_projective(&work->pre_p[t].p, &f->table->pre_p[t].p),
                "precomputation odd multiple");
        p521_fe_sqr(&x, &work->pre_p[t].p.z);
        p521_fe_mul(&y, &x, &work->pre_p[t].p.z);
        require(p521_fe_equal(&x, &work->pre_p[t].zz) &&
                p521_fe_equal(&y, &work->pre_p[t].zzz),
                "precomputation cached powers");
        p521_fe_sqr(&x, &f->table->pre_p[t].p.z);
        p521_fe_mul(&y, &x, &f->table->pre_p[t].p.z);
        require(p521_fe_equal(&x, &f->table->pre_p[t].zz) &&
                p521_fe_equal(&y, &f->table->pre_p[t].zzz),
                "fixture cached powers");
        p521_gej_add_ge_var(&next, &next, &step);
    }
    validate_wnaf(f->wa, f->na, &f->sa, P521_WINDOW_G);
    validate_wnaf(f->wb, f->nb, &f->sb, P521_WINDOW_P);
    reference_ecmult(&reference, &ctx->pre_g[0], &f->point, &f->sa, &f->sb);
    joint_loop(&j, ctx, f->table, f->wa, f->wb, f->na, f->nb);
    require(same_projective(&j, &reference), "joint loop binary reference");
    p521_ecmult_var(ctx, work, &k, &f->sa, &f->point, &f->sb);
    require(same_projective(&k, &reference), "complete internal ecmult reference");
    require(p521_ecmult(ctx, work, output, f->a66, f->sec1, 133, f->b66) &&
            p521_ge_parse(&point, output, 133, &ctx->b), "public ecmult output");
    p521_gej_set_ge(&k, &point);
    require(same_projective(&k, &reference), "public ecmult binary reference");
    require(p521_ecdsa_verify(ctx, work, f->signature, f->hash, 32, generator, 133),
            "valid ECDSA fixture");
    memcpy(bad, f->signature, sizeof(bad)); bad[131] ^= 1;
    require(!p521_ecdsa_verify(ctx, work, bad, f->hash, 32, generator, 133),
            "invalid ECDSA fixture rejected");
}

static void initialize_fixture(fixture *f, unsigned int index,
                               const p521_context *ctx, const p521_ge *point,
                               const unsigned char generator[133]) {
    p521_fe near_a, near_b;
    p521_scalar r, e, s;
    unsigned int i, j, degree;
    memset(f, 0, sizeof(*f));
    f->point = *point;
    p521_gej_set_ge(&f->jacobian, point);
    p521_gej_double_var(&f->jacobian, &f->jacobian);
    for (i = 0; i < 66; ++i) {
        f->a66[i] = (unsigned char)(37 * i + 11 + 13 * index);
        f->b66[i] = (unsigned char)(19 * i + 23 + 29 * index);
    }
    f->a66[0] = 1; f->b66[0] = 1;
    require(p521_fe_set_b66(&f->a, f->a66) && p521_fe_set_b66(&f->b, f->b66) &&
            p521_scalar_set_b66(&f->sa, f->a66) && p521_scalar_set_b66(&f->sb, f->b66),
            "canonical nonzero full-width fixtures");
    /* Exact weighted convolution of (p-1-index)*(p-17-index). These
     * canonical operands exercise near-maximal *valid multiplication*
     * coefficients, not invented all-wide-max values. B^N = 2 mod p;
     * each coefficient < (2N-1)B^2, hence <2^121 (9x58) or <2^64
     * (18x29). Their known reduced product is (1+index)*(17+index). */
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        near_a.n[i] = near_b.n[i] = (p521_fe_limb)(i == P521_FE_LIMBS - 1 ?
                                                    P521_FE_TOP_MASK : P521_FE_MASK);
    }
    near_a.n[0] -= 1 + index; near_b.n[0] -= 17 + index;
    for (i = 0; i < P521_FE_LIMBS; ++i) {
        for (j = 0; j < P521_FE_LIMBS; ++j) {
            p521_fe_wide product = (p521_fe_wide)near_a.n[i] * near_b.n[j];
            degree = i + j;
            if (degree >= P521_FE_LIMBS) { degree -= P521_FE_LIMBS; product *= 2; }
            f->coefficients[degree] += product;
        }
    }
    p521_ge_serialize(f->sec1, point);
    f->compressed[0] = (unsigned char)(2 + p521_fe_is_odd(&point->y));
    memcpy(f->compressed + 1, f->sec1 + 1, 66);
    /* Public fixture d=k=1, Q=G: r=x(G), s=r+e mod n. Never signing material. */
    for (i = 0; i < 32; ++i) f->hash[i] = (unsigned char)(0x42 + i + index);
    require(p521_scalar_set_b66(&r, generator + 1), "ECDSA r fixture");
    p521_scalar_set_hash(&e, f->hash, 32); p521_scalar_add(&s, &r, &e);
    p521_scalar_get_b66(f->signature, &r); p521_scalar_get_b66(f->signature + 66, &s);
    f->na = p521_wnaf(f->wa, &f->sa, P521_WINDOW_G);
    f->nb = p521_wnaf(f->wb, &f->sb, P521_WINDOW_P);
    f->table = p521_scratch_create();
    require(f->table != NULL, "fixture table allocation");
    precompute(f->table, point);
    (void)ctx;
}

static void report(const char *operation, unsigned long count, double elapsed, uint64_t sum) {
    benchmark_sink ^= sum;
    printf("{\"operation\":\"%s\",\"iterations\":%lu,\"elapsed_ns\":%.0f,"
           "\"ns_per_op\":%.6f,\"checksum\":\"%016" PRIx64 "\"}\n",
           operation, count, elapsed * 1e9, elapsed * 1e9 / (double)count, sum);
}

/* Establish per-corpus expected checksum outside timing; then verify the
 * complete timed aggregate. Algebraic/reference checks precede all timings.
 * BODY includes a complete-result compiler barrier, so consuming one limb
 * cannot eliminate the rest of an operation. No runtime dispatch per op. */
#define BENCH(NAME, SCALE, BODY, VALUE) do { \
    uint64_t expected_values[CORPUS], cycle = 0, expected = 0, sum = 0; \
    unsigned long count = iterations * (SCALE), iteration; \
    double start, elapsed; \
    for (j = 0; j < CORPUS; ++j) { BARRIER(); BODY; expected_values[j] = (uint64_t)(VALUE); cycle += expected_values[j]; } \
    expected = cycle * (uint64_t)(count / CORPUS); \
    for (j = 0; j < count % CORPUS; ++j) expected += expected_values[j]; \
    start = seconds(); \
    for (iteration = 0; iteration < count; ++iteration) { \
        j = (unsigned int)(iteration & (CORPUS - 1)); BARRIER(); BODY; sum += (uint64_t)(VALUE); \
    } \
    elapsed = seconds() - start; \
    require(sum == expected, NAME " timed corpus checksum"); \
    report(NAME, count, elapsed, sum); \
} while (0)

int main(int argc, char **argv) {
    p521_context *ctx;
    p521_scratch *work;
    fixture *fixtures;
    p521_ge point, gout;
    p521_gej next, jout;
    p521_fe fout;
    p521_scalar sout;
    p521_fe_wide coefficients[P521_FE_LIMBS];
    int32_t wa[522], wb[522];
    unsigned char generator[133], output[133];
    unsigned long iterations = 100;
    unsigned int j;
    int valid, na, nb;
    double setup_start, setup;
    if (argc == 3 && strcmp(argv[1], "--iterations") == 0) iterations = parse_iterations(argv[2]);
    else require(argc == 1, "usage: granular [--iterations N]");
    setup_start = seconds();
    ctx = p521_context_create(); work = p521_scratch_create();
    fixtures = (fixture *)calloc(CORPUS, sizeof(*fixtures));
    require(ctx && work && fixtures, "benchmark allocation");
    p521_ge_serialize(generator, &ctx->pre_g[0]);
    p521_gej_set_ge(&next, &ctx->pre_g[0]);
    for (j = 0; j < CORPUS; ++j) {
        require(p521_ge_set_gej_var(&point, &next), "fixture point finite");
        initialize_fixture(&fixtures[j], j, ctx, &point, generator);
        validate_fixture(ctx, work, &fixtures[j], j, generator);
        p521_gej_add_ge_var(&next, &next, &ctx->pre_g[0]);
    }
    setup = seconds() - setup_start;
    printf("{\"schema\":1,\"benchmark\":\"p521-granular\",\"backend\":\"%s\","
           "\"window_g\":%u,\"window_p\":%u,\"base_iterations\":%lu,\"corpus_size\":%u,"
           "\"fixture_setup_and_validation_ns\":%.0f,\"clock\":\"CLOCK_MONOTONIC\","
           "\"validation\":\"algebraic, binary reference, timed corpus checksums\","
           "\"timing_contract\":\"independent phases; include selection/checksum/barriers; not additive\"}\n",
           p521_backend_name(), p521_window_g(), p521_window_p(), iterations, CORPUS, setup * 1e9);
    BENCH("harness_select_checksum", 1000, BARRIER(), fixtures[j].a.n[0]);
    BENCH("field_add", 1000, p521_fe_add(&fout, &fixtures[j].a, &fixtures[j].b); OBSERVE(fout), fout.n[0]);
    BENCH("field_sub", 1000, p521_fe_sub(&fout, &fixtures[j].a, &fixtures[j].b); OBSERVE(fout), fout.n[0]);
    BENCH("field_mul", 1000, p521_fe_mul(&fout, &fixtures[j].a, &fixtures[j].b); OBSERVE(fout), fout.n[0]);
    BENCH("field_sqr", 1000, p521_fe_sqr(&fout, &fixtures[j].a); OBSERVE(fout), fout.n[0]);
    BENCH("field_inverse", 10, p521_fe_inv(&fout, &fixtures[j].b); OBSERVE(fout), fout.n[0]);
    BENCH("harness_coefficient_copy", 1000,
          memcpy(coefficients, fixtures[j].coefficients, sizeof(coefficients)); OBSERVE(coefficients), coefficients[0]);
    BENCH("field_mul_carry_normalize_including_copy", 1000,
          memcpy(coefficients, fixtures[j].coefficients, sizeof(coefficients));
          p521_fe_reduce(&fout, coefficients); OBSERVE(fout), fout.n[0]);
    BENCH("scalar_mul", 100, p521_scalar_mul(&sout, &fixtures[j].sa, &fixtures[j].sb); OBSERVE(sout), sout.d[0]);
    BENCH("scalar_inverse", 10, p521_scalar_inverse_var(&sout, &fixtures[j].sa); OBSERVE(sout), sout.d[0]);
    BENCH("jacobian_double", 100, p521_gej_double_var(&jout, &fixtures[j].jacobian); OBSERVE(jout), jout.x.n[0]);
    BENCH("jacobian_mixed_add", 100,
          p521_gej_add_ge_var(&jout, &fixtures[j].jacobian, &fixtures[j].point); OBSERVE(jout), jout.x.n[0]);
    BENCH("jacobian_to_affine", 10,
          valid = p521_ge_set_gej_var(&gout, &fixtures[j].jacobian); OBSERVE(gout), gout.x.n[0] + (uint64_t)valid);
    BENCH("sec1_parse_uncompressed", 100,
          valid = p521_ge_parse(&gout, fixtures[j].sec1, 133, &ctx->b); OBSERVE(gout), gout.y.n[0] + (uint64_t)valid);
    BENCH("sec1_parse_compressed", 10,
          valid = p521_ge_parse(&gout, fixtures[j].compressed, 67, &ctx->b); OBSERVE(gout), gout.y.n[0] + (uint64_t)valid);
    BENCH("variable_point_precompute", 10,
          precompute(work, &fixtures[j].point); OBSERVE(*work), work->pre_p[P521_TABLE_P - 1].p.x.n[0]);
    BENCH("wnaf_pair", 100,
          na = p521_wnaf(wa, &fixtures[j].sa, P521_WINDOW_G);
          nb = p521_wnaf(wb, &fixtures[j].sb, P521_WINDOW_P); OBSERVE(wa); OBSERVE(wb),
          (uint64_t)(na + nb) + (uint64_t)(int64_t)wa[j] + (uint64_t)(int64_t)wb[j]);
    BENCH("joint_double_scalar_loop_only", 1,
          joint_loop(&jout, ctx, fixtures[j].table, fixtures[j].wa, fixtures[j].wb, fixtures[j].na, fixtures[j].nb);
          OBSERVE(jout), jout.x.n[0]);
    BENCH("ecmult_internal_complete", 1,
          p521_ecmult_var(ctx, work, &jout, &fixtures[j].sa, &fixtures[j].point, &fixtures[j].sb);
          OBSERVE(jout), jout.x.n[0]);
    BENCH("ecmult_public_complete", 1,
          valid = p521_ecmult(ctx, work, output, fixtures[j].a66, fixtures[j].sec1, 133, fixtures[j].b66);
          OBSERVE(output), output[65] + (uint64_t)valid);
    BENCH("ecdsa_verify_valid_uncompressed", 1,
          valid = p521_ecdsa_verify(ctx, work, fixtures[j].signature, fixtures[j].hash, 32, generator, 133);
          OBSERVE(valid), valid);
    for (j = 0; j < CORPUS; ++j) p521_scratch_destroy(fixtures[j].table);
    free(fixtures); p521_scratch_destroy(work); p521_context_destroy(ctx);
    return 0;
}
