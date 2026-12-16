#define _POSIX_C_SOURCE 200809L
#include "p521.h"
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    unsigned char secret[66], aux[32], message[47], public_key[66], signature[132];
    size_t message_len;
} vector;

static void fail(const char *message) {
    fprintf(stderr, "schnorr benchmark: %s\n", message);
    exit(1);
}

static uint64_t parse_iterations(const char *s) {
    char *end;
    unsigned long long n;
    const char *p;
    if (!*s) fail("iterations must be a positive decimal integer");
    for (p = s; *p; ++p) if (*p < '0' || *p > '9') fail("iterations must be a positive decimal integer");
    errno = 0;
    n = strtoull(s, &end, 10);
    if (errno || *end || n == 0 || n > UINT64_MAX) fail("iterations out of range");
    return (uint64_t)n;
}

static struct timespec now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) fail("clock_gettime failed");
    return t;
}

static double elapsed_ns(struct timespec start, struct timespec end) {
    return (double)(end.tv_sec - start.tv_sec) * 1e9 + (double)(end.tv_nsec - start.tv_nsec);
}

int main(int argc, char **argv) {
    uint64_t count = 100, i;
    uint32_t checksum;
    size_t j;
    vector v[16] = {{0}};
    unsigned char signature[132];
    p521_context *ctx;
    p521_scratch *scratch;
    struct timespec start, end;
    if (argc == 3 && strcmp(argv[1], "--iterations") == 0) count = parse_iterations(argv[2]);
    else if (argc != 1) fail("usage: schnorr [--iterations N]");
    ctx = p521_context_create();
    scratch = p521_scratch_create();
    if (!ctx || !scratch) fail("context or scratch allocation failed");
    for (i = 0; i < 16; ++i) {
        v[i].secret[65] = (unsigned char)(i + 1);
        v[i].message_len = 32 + (size_t)i;
        for (j = 0; j < 32; ++j) v[i].aux[j] = (unsigned char)(j + i);
        for (j = 0; j < v[i].message_len; ++j) v[i].message[j] = (unsigned char)(j * 17 + i);
        if (!p521_pubkey_create(ctx, v[i].public_key, v[i].secret)) fail("public key generation failed");
        if (!p521_schnorr_sign(ctx, scratch, v[i].signature, v[i].secret, v[i].message, v[i].message_len, v[i].aux)) fail("fixture signing failed");
        if (!p521_schnorr_verify(ctx, scratch, v[i].signature, v[i].message, v[i].message_len, v[i].public_key)) fail("fixture signature verification failed");
    }
    printf("{\"type\":\"metadata\",\"implementation\":\"c\",\"protocol\":\"libp521/v4 Schnorr SHAKE256\",\"corpus\":\"secrets 1..16; aux[j]=j+i; message[j]=17*j+i, length 32+i; i=0..15\",\"timing_scope\":\"raw API; sign includes transcript hashing and self-verification; verify includes decoding, hashing and packed encoding; setup excluded\"}\n");
    checksum = 0;
    start = now();
    for (i = 0; i < count; ++i) {
        const vector *x = &v[i % 16];
        if (!p521_schnorr_sign(ctx, scratch, signature, x->secret, x->message, x->message_len, x->aux)) fail("timed signing failed");
        checksum = checksum * UINT32_C(33) + signature[i % 132];
    }
    end = now();
    printf("{\"operation\":\"schnorr_sign\",\"iterations\":%" PRIu64 ",\"ns_per_op\":%.2f,\"checksum\":%" PRIu32 "}\n", count, elapsed_ns(start, end) / (double)count, checksum);
    checksum = 0;
    start = now();
    for (i = 0; i < count; ++i) {
        const vector *x = &v[i % 16];
        int valid = p521_schnorr_verify(ctx, scratch, x->signature, x->message, x->message_len, x->public_key);
        if (valid != 1) fail("timed verification failed");
        checksum = checksum * UINT32_C(33) + (uint32_t)valid;
    }
    end = now();
    printf("{\"operation\":\"schnorr_verify\",\"iterations\":%" PRIu64 ",\"ns_per_op\":%.2f,\"checksum\":%" PRIu32 "}\n", count, elapsed_ns(start, end) / (double)count, checksum);
    p521_scratch_destroy(scratch);
    p521_context_destroy(ctx);
    return 0;
}
