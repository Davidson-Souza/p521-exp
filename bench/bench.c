#define _POSIX_C_SOURCE 200809L
#include "p521.h"
#include "../src/field_impl.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Public, deterministic inputs, never secret signing material. */
static const char generator_hex[] =
    "04"
    "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3d"
    "baa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"
    "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e66"
    "2c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650";

typedef struct {
    unsigned char a[66], point[133], b[66];
} p521_bench_vector;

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

static int read_vector(p521_bench_vector *v) {
    char line[1024], a[133], p[267], b[133], extra;
    if (!fgets(line, sizeof(line), stdin)) {
        if (ferror(stdin)) die("reading vectors failed");
        return 0;
    }
    if (sscanf(line, "%132s %266s %132s %c", a, p, b, &extra) != 3 ||
        !unhex(v->a, a, 66) || !unhex(v->point, p, 133) || !unhex(v->b, b, 66)) {
        die("expected: a66hex point133hex b66hex");
    }
    return 1;
}

static void print_point(const unsigned char out[133]) {
    size_t i;
    for (i = 0; i < 133; ++i) printf("%02x", out[i]);
    putchar('\n');
}

static unsigned long iterations(const char *arg) {
    char *end;
    unsigned long n;
    errno = 0;
    n = strtoul(arg, &end, 10);
    if (errno || *end || !*arg || *arg == '-' || n == 0) die("iterations must be positive");
    return n;
}

static void benchmark_field(const p521_bench_vector *fixture, unsigned long count) {
    p521_fe initial, factor, value;
    unsigned char bytes[66];
    unsigned int checksum;
    unsigned long i, n;
    size_t j;
    double start, elapsed;
    if (count > ULONG_MAX / 1000) die("field benchmark iteration count overflows");
    n = count * 1000;
    if (!p521_fe_set_b66(&initial, fixture->a) || !p521_fe_set_b66(&factor, fixture->b)) die("invalid field fixture");
    value = initial;
    start = now_seconds();
    for (i = 0; i < n; ++i) p521_fe_mul(&value, &value, &factor);
    elapsed = now_seconds() - start;
    p521_fe_get_b66(bytes, &value);
    checksum = 0;
    for (j = 0; j < sizeof(bytes); ++j) checksum = checksum * 33U + bytes[j];
    printf("{\"operation\":\"field_mul_chain\",\"iterations\":%lu,\"ns_per_op\":%.2f,\"checksum\":%u}\n",
           n, elapsed * 1e9 / (double)n, checksum);
    value = initial;
    start = now_seconds();
    for (i = 0; i < n; ++i) p521_fe_sqr(&value, &value);
    elapsed = now_seconds() - start;
    p521_fe_get_b66(bytes, &value);
    checksum = 0;
    for (j = 0; j < sizeof(bytes); ++j) checksum = checksum * 33U + bytes[j];
    printf("{\"operation\":\"field_sqr_chain\",\"iterations\":%lu,\"ns_per_op\":%.2f,\"checksum\":%u}\n",
           n, elapsed * 1e9 / (double)n, checksum);
}

int main(int argc, char **argv) {
    p521_context *ctx;
    p521_scratch *scratch;
    p521_bench_vector fixture, *vectors, *grown;
    unsigned char out[133], sig[132], hash[32];
    size_t count, capacity, j;
    unsigned long n, i;
    unsigned int carry, sum, checksum;
    int mode, k;
    double start, context_time, scratch_time, elapsed;
    mode = 0; n = 1000;
    if (argc == 2 && strcmp(argv[1], "--vectors") == 0) mode = 1;
    else if (argc == 3 && strcmp(argv[1], "--bench-vectors") == 0) { mode = 2; n = iterations(argv[2]); }
    else if (argc == 3 && strcmp(argv[1], "--iterations") == 0) n = iterations(argv[2]);
    else if (argc != 1) die("usage: bench [--iterations N | --vectors | --bench-vectors N]");
    start = now_seconds(); ctx = p521_context_create(); context_time = now_seconds() - start;
    start = now_seconds(); scratch = p521_scratch_create(); scratch_time = now_seconds() - start;
    if (!ctx || !scratch) die("context/scratch allocation failed");
    if (mode == 1) {
        while (read_vector(&fixture)) {
            if (!p521_ecmult(ctx, scratch, out, fixture.a, fixture.point, 133, fixture.b)) die("invalid equation input");
            print_point(out);
        }
        p521_context_destroy(ctx); p521_scratch_destroy(scratch);
        return 0;
    }
    vectors = &fixture; count = 1; capacity = 0;
    if (mode == 2) {
        vectors = NULL; count = 0;
        while (read_vector(&fixture)) {
            if (count == capacity) {
                capacity = capacity ? capacity * 2 : 32;
                grown = (p521_bench_vector *)realloc(vectors, capacity * sizeof(*vectors));
                if (!grown) die("vector allocation failed");
                vectors = grown;
            }
            vectors[count++] = fixture;
        }
        if (!count) die("empty benchmark corpus");
    } else {
        if (!unhex(fixture.point, generator_hex, 133)) die("bad generator fixture");
        for (j = 0; j < 66; ++j) {
            fixture.a[j] = (unsigned char)(37 * j + 11);
            fixture.b[j] = (unsigned char)(19 * j + 23);
        }
        fixture.a[0] &= 1; fixture.b[0] &= 1;
    }
    checksum = 0;
    /* Warm arithmetic and instruction caches, outside the timed region. */
    for (j = 0; j < count; ++j) {
        if (!p521_ecmult(ctx, scratch, out, vectors[j].a, vectors[j].point, 133, vectors[j].b)) die("invalid benchmark vector");
    }
    start = now_seconds();
    for (i = 0; i < n; ++i) {
        j = i % count;
        if (!p521_ecmult(ctx, scratch, out, vectors[j].a, vectors[j].point, 133, vectors[j].b)) die("ecmult failed");
        checksum += out[i % 133];
    }
    elapsed = now_seconds() - start;
    printf("{\"implementation\":\"c\",\"backend\":\"%s\",\"window_g\":%u,\"window_p\":%u,\"context_init_ns\":%.0f,\"scratch_init_ns\":%.0f}\n",
           p521_backend_name(), p521_window_g(), p521_window_p(), context_time * 1e9, scratch_time * 1e9);
    printf("{\"operation\":\"aG+bP\",\"iterations\":%lu,\"corpus_size\":%lu,\"ns_per_op\":%.2f,\"checksum\":%u}\n",
           n, (unsigned long)count, elapsed * 1e9 / (double)n, checksum);
    if (mode == 0) {
        /* Valid ECDSA fixture: d=k=1, Q=G, r=x(G), s=r+hash (both < n).
         * This is ONLY a public benchmark fixture, not a signing API. */
        memset(hash, 0x42, sizeof(hash));
        memcpy(sig, fixture.point + 1, 66); memcpy(sig + 66, sig, 66);
        carry = 0;
        for (k = 65; k >= 0; --k) {
            sum = sig[66 + k] + carry + (k >= 34 ? hash[k - 34] : 0);
            sig[66 + k] = (unsigned char)sum; carry = sum >> 8;
        }
        if (!p521_ecdsa_verify(ctx, scratch, sig, hash, sizeof(hash), fixture.point, 133)) die("invalid ECDSA benchmark fixture");
        start = now_seconds();
        for (i = 0; i < n; ++i) {
            if (!p521_ecdsa_verify(ctx, scratch, sig, hash, sizeof(hash), fixture.point, 133)) die("ECDSA verify failed");
        }
        elapsed = now_seconds() - start;
        printf("{\"operation\":\"ECDSA_verify\",\"baseline\":\"unmatched: upstream Schnorr is a different protocol\",\"iterations\":%lu,\"ns_per_op\":%.2f}\n",
               n, elapsed * 1e9 / (double)n);
        benchmark_field(&fixture, n);
    }
    if (mode == 2) free(vectors);
    p521_context_destroy(ctx); p521_scratch_destroy(scratch);
    return 0;
}
