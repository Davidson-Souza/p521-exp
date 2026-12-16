#define _POSIX_C_SOURCE 200809L
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    unsigned char a[66], point[133], b[66];
} vector;

typedef struct {
    EC_GROUP *group;
    BN_CTX *bn_ctx;
    BIGNUM *order, *a, *b;
    EC_POINT *point, *result;
} equation_context;

static void die(const char *message) {
    fprintf(stderr, "%s\n", message);
    exit(1);
}

static double now_seconds(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) die("clock_gettime failed");
    return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}

static int unhex(unsigned char *out, const char *in, size_t size) {
    size_t i;
    unsigned int a, b;
    if (strlen(in) != 2 * size) return 0;
    for (i = 0; i < size; ++i) {
        a = (unsigned char)in[2 * i]; b = (unsigned char)in[2 * i + 1];
        a = a >= '0' && a <= '9' ? a - '0' : a >= 'a' && a <= 'f' ? a - 'a' + 10 : a >= 'A' && a <= 'F' ? a - 'A' + 10 : 255;
        b = b >= '0' && b <= '9' ? b - '0' : b >= 'a' && b <= 'f' ? b - 'a' + 10 : b >= 'A' && b <= 'F' ? b - 'A' + 10 : 255;
        if (a > 15 || b > 15) return 0;
        out[i] = (unsigned char)(a * 16 + b);
    }
    return 1;
}

static int read_vector(vector *v) {
    char line[1024], a[133], p[267], b[133], extra;
    if (!fgets(line, sizeof(line), stdin)) {
        if (ferror(stdin)) die("reading vectors failed");
        return 0;
    }
    if (sscanf(line, "%132s %266s %132s %c", a, p, b, &extra) != 3 ||
        !unhex(v->a, a, sizeof(v->a)) ||
        !unhex(v->point, p, sizeof(v->point)) ||
        !unhex(v->b, b, sizeof(v->b)))
        die("expected: a66hex point133hex b66hex");
    return 1;
}

static unsigned long iterations(const char *arg) {
    char *end;
    unsigned long n;
    errno = 0;
    n = strtoul(arg, &end, 10);
    if (errno || *end || !*arg || *arg == '-' || n == 0)
        die("iterations must be positive");
    return n;
}

static void context_init(equation_context *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    ctx->bn_ctx = BN_CTX_new();
    ctx->order = BN_new();
    ctx->a = BN_new();
    ctx->b = BN_new();
    if (!ctx->group || !ctx->bn_ctx || !ctx->order || !ctx->a || !ctx->b)
        die("context allocation failed");
    ctx->point = EC_POINT_new(ctx->group);
    ctx->result = EC_POINT_new(ctx->group);
    if (!ctx->point || !ctx->result ||
        !EC_GROUP_get_order(ctx->group, ctx->order, ctx->bn_ctx))
        die("context initialization failed");
}

static void context_free(equation_context *ctx) {
    EC_POINT_free(ctx->result);
    EC_POINT_free(ctx->point);
    BN_free(ctx->b);
    BN_free(ctx->a);
    BN_free(ctx->order);
    BN_CTX_free(ctx->bn_ctx);
    EC_GROUP_free(ctx->group);
}

/* Match p521_ecmult: canonical scalars, an uncompressed finite point,
 * and a fixed-width all-zero output for infinity. All decoding and output
 * serialization remain in the measured operation. */
static int equation(equation_context *ctx, unsigned char out[133], const vector *v) {
    int infinity;
    if (!BN_bin2bn(v->a, sizeof(v->a), ctx->a) ||
        !BN_bin2bn(v->b, sizeof(v->b), ctx->b) ||
        BN_cmp(ctx->a, ctx->order) >= 0 || BN_cmp(ctx->b, ctx->order) >= 0 ||
        v->point[0] != 4 ||
        !EC_POINT_oct2point(ctx->group, ctx->point, v->point, sizeof(v->point), ctx->bn_ctx) ||
        EC_POINT_is_on_curve(ctx->group, ctx->point, ctx->bn_ctx) != 1 ||
        !EC_POINT_mul(ctx->group, ctx->result, ctx->a, ctx->point, ctx->b, ctx->bn_ctx))
        return 0;
    infinity = EC_POINT_is_at_infinity(ctx->group, ctx->result);
    if (infinity < 0) return 0;
    if (infinity) {
        memset(out, 0, 133);
        return 1;
    }
    return EC_POINT_point2oct(ctx->group, ctx->result, POINT_CONVERSION_UNCOMPRESSED,
                              out, 133, ctx->bn_ctx) == 133;
}

int main(int argc, char **argv) {
    equation_context ctx;
    vector fixture, *vectors = NULL, *grown;
    unsigned char out[133];
    size_t count = 0, capacity = 0, j;
    unsigned long n = 0, i;
    unsigned int checksum = 0;
    double start, context_time, elapsed;
    int bench;

    if (argc == 2 && strcmp(argv[1], "--vectors") == 0) bench = 0;
    else if (argc == 3 && strcmp(argv[1], "--bench-vectors") == 0) {
        bench = 1;
        n = iterations(argv[2]);
    } else die("usage: openssl_equation --vectors | --bench-vectors N");

    start = now_seconds();
    context_init(&ctx);
    context_time = now_seconds() - start;
    if (!bench) {
        while (read_vector(&fixture)) {
            if (!equation(&ctx, out, &fixture)) die("invalid equation input");
            for (j = 0; j < sizeof(out); ++j) printf("%02x", out[j]);
            putchar('\n');
        }
        if (fflush(stdout) == EOF) die("writing results failed");
        context_free(&ctx);
        return 0;
    }
    while (read_vector(&fixture)) {
        if (count == capacity) {
            if (capacity > SIZE_MAX / 2 / sizeof(*vectors)) die("vector corpus too large");
            capacity = capacity ? capacity * 2 : 32;
            grown = realloc(vectors, capacity * sizeof(*vectors));
            if (!grown) die("vector allocation failed");
            vectors = grown;
        }
        vectors[count++] = fixture;
    }
    if (!count) die("empty benchmark corpus");
    for (j = 0; j < count; ++j)
        if (!equation(&ctx, out, &vectors[j])) die("invalid benchmark vector");
    start = now_seconds();
    for (i = 0; i < n; ++i) {
        if (!equation(&ctx, out, &vectors[i % count])) die("ecmult failed");
        checksum += out[i % 133];
    }
    elapsed = now_seconds() - start;
    printf("{\"implementation\":\"openssl\",\"context_init_ns\":%.0f}\n", context_time * 1e9);
    printf("{\"operation\":\"aG+bP\",\"iterations\":%lu,\"corpus_size\":%zu,\"ns_per_op\":%.2f,\"checksum\":%u}\n",
           n, count, elapsed * 1e9 / (double)n, checksum);
    if (fflush(stdout) == EOF) die("writing results failed");
    free(vectors);
    context_free(&ctx);
    return 0;
}
