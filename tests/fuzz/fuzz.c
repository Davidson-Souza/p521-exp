/* Coverage-guided differential target. Only synthetic keys belong in a corpus:
 * libFuzzer preserves failing input bytes verbatim. File arguments replay cases
 * through this same instrumented binary without running a mutation campaign. */
#include "common.h"
#include "openssl.h"
#include "go.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static fz_instance instances[FZ_MAX_BACKENDS];
static size_t instance_count;
static int initialized;
static const unsigned char *current_data;
static size_t current_size;
static unsigned int current_operation;
static uint64_t counts[FZ_CASES];
static const unsigned char zero66[66] = {0};
static const char *const names[FZ_CASES] = {
    "field", "scalar", "shake", "point-codec", "equation", "ecdsa-sign",
    "ecdsa-verify", "ecdh", "schnorr-sign", "schnorr-verify", "hd-derive",
    "hd-envelope", "elligator-decode", "elligator-exchange"
};

static void fail_input(void) {
    size_t i;
    fprintf(stderr, "case=%s input[%zu]=", names[current_operation], current_size);
    for (i = 0; i < current_size; ++i) fprintf(stderr, "%02x", current_data[i]);
    fputc('\n', stderr);
    abort();
}

void fz_check(int condition, const char *file, int line, const char *expression) {
    if (!condition) {
        fprintf(stderr, "differential failure: %s:%d: %s\n", file, line, expression);
        fail_input();
    }
}

void fz_equal(const char *label, const void *a, const void *b, size_t len) {
    if (len != 0 && memcmp(a, b, len) != 0) {
        fprintf(stderr, "differential byte mismatch: %s (%zu bytes)\n", label, len);
        fail_input();
    }
}

void fz_take(fz_input *input, unsigned char *output, size_t len) {
    size_t available = input->size - input->pos;
    size_t take = available < len ? available : len;
    if (take != 0) memcpy(output, input->data + input->pos, take);
    if (take < len) memset(output + take, 0, len - take);
    input->pos += take;
}

unsigned int fz_u8(fz_input *input) {
    unsigned char value;
    fz_take(input, &value, 1);
    return value;
}

unsigned int fz_u16(fz_input *input) {
    unsigned int high = fz_u8(input);
    return (high << 8) | fz_u8(input);
}

uint32_t fz_u32(fz_input *input) {
    uint32_t high = fz_u16(input);
    return (high << 16) | fz_u16(input);
}

const unsigned char *fz_rest(fz_input *input, size_t *len) {
    const unsigned char *data = input->data + input->pos;
    *len = input->size - input->pos;
    input->pos = input->size;
    return data;
}

void fz_key(unsigned char key[66], int normalize) {
    if (normalize) {
        fz_ossl_reduce(key, key, 0);
        if (memcmp(key, zero66, 66) == 0) key[65] = 1;
    }
}

static void cleanup(void) {
    size_t i;
    for (i = 0; i < instance_count; ++i) {
        instances[i].api->scratch_destroy(instances[i].scratch);
        instances[i].api->context_destroy(instances[i].ctx);
    }
    fz_go_cleanup();
    fz_ossl_cleanup();
    fprintf(stderr, "differential case counts:");
    for (i = 0; i < FZ_CASES; ++i) fprintf(stderr, " %s=%" PRIu64, names[i], counts[i]);
    fputc('\n', stderr);
}

static void add_backend(const fz_backend *api) {
    fz_instance *instance;
    FZ_CHECK(instance_count < FZ_MAX_BACKENDS);
    instance = &instances[instance_count++];
    instance->api = api;
    instance->ctx = api->context_create();
    instance->scratch = api->scratch_create();
    FZ_CHECK(instance->ctx != NULL && instance->scratch != NULL);
    fprintf(stderr, "differential backend: %s (G=%u P=%u)\n", api->name,
            api->window_g(), api->window_p());
}

static void initialize(void) {
    if (initialized) return;
    initialized = 1;
    FZ_CHECK(atexit(cleanup) == 0);
    fz_ossl_init();
    fz_go_init();
    add_backend(fuzz58_get_backend());
    add_backend(fuzz29_get_backend());
}

static void arithmetic(unsigned int operation, unsigned int flags, fz_input *input) {
    unsigned char a[66], b[66], expected[66], actual[66];
    unsigned int subop = fz_u8(input) % 6;
    size_t i;
    int expected_status, status, secret;
    fz_take(input, a, sizeof(a)); fz_take(input, b, sizeof(b));
    if ((flags & 1) != 0 && (operation == 0 || subop < 4)) {
        fz_ossl_reduce(a, a, operation == 0);
        fz_ossl_reduce(b, b, operation == 0);
    }
    expected_status = operation == 0 ? fz_ossl_field(subop, expected, a, b) :
                                      fz_ossl_scalar(subop, expected, a, b);
    for (i = 0; i < instance_count; ++i) {
        for (secret = 0; secret < 2; ++secret) {
            status = operation == 0 ? instances[i].api->field(subop, secret, actual, a, b) :
                                      instances[i].api->scalar(subop, secret, actual, a, b);
            FZ_CHECK(status == expected_status);
            if (status) fz_equal(instances[i].api->name, actual, expected, 66);
        }
    }
}

static void hash_case(fz_input *input) {
    static const char *const tags[] = {"", "fuzz", "schnorr/challenge", "hd/master", "ecdh/shared"};
    unsigned char expected[512], actual[512], go[512];
    size_t outputlen = fz_u16(input) % 513;
    const char *tag = tags[fz_u8(input) % 5];
    size_t split = fz_u16(input), len, i;
    const unsigned char *data = fz_rest(input, &len);
    p521_hash_part parts[2];
    int status;
    split %= len + 1;
    parts[0].data = data; parts[0].len = split;
    parts[1].data = data + split; parts[1].len = len - split;
    FZ_CHECK(fz_ossl_expand(expected, outputlen, tag, parts, 2));
    for (i = 0; i < instance_count; ++i) {
        FZ_CHECK(instances[i].api->hash_expand(actual, outputlen, tag, parts, 2));
        fz_equal(instances[i].api->name, actual, expected, outputlen);
    }
    status = fz_go_expand(go, outputlen, tag, parts, 2);
    if (status >= 0) {
        FZ_CHECK(status == 1);
        fz_equal("Go SHAKE profile", go, expected, outputlen);
    }
}

static void codec_case(unsigned int flags, fz_input *input) {
    unsigned char packed[66], expected[133], actual[133], canonical[66];
    unsigned char secret[66], generated[133];
    const unsigned char *data;
    size_t len, i, outlen = (flags & 4) ? 67 : 133;
    int expected_status, status;
    if (flags & 1) {
        fz_take(input, secret, sizeof(secret)); fz_key(secret, 1);
        FZ_CHECK(fz_ossl_pubkey(packed, secret));
        if (flags & 2) {
            memcpy(generated, packed, 66); len = 66;
        } else {
            len = outlen;
            FZ_CHECK(fz_ossl_to_sec1(generated, len, packed));
        }
        if (flags & 8) {
            size_t index = fz_u16(input) % len;
            unsigned int mask = fz_u8(input);
            generated[index] ^= (unsigned char)mask;
        }
        data = generated;
    } else if (flags & 2) {
        fz_take(input, generated, 66); data = generated; len = 66;
    } else {
        data = fz_rest(input, &len);
    }
    if (flags & 2) {
        expected_status = fz_ossl_to_sec1(expected, outlen, data);
        for (i = 0; i < instance_count; ++i) {
            status = instances[i].api->pubkey_to_sec1(instances[i].ctx, actual, outlen, data);
            FZ_CHECK(status == expected_status);
            if (status) {
                fz_equal("packed -> SEC1", actual, expected, outlen);
                FZ_CHECK(instances[i].api->pubkey_from_sec1(instances[i].ctx, canonical, actual, outlen));
                fz_equal("packed canonicalization", canonical, data, 66);
            }
        }
    } else {
        expected_status = fz_ossl_from_sec1(packed, data, len);
        for (i = 0; i < instance_count; ++i) {
            status = instances[i].api->pubkey_from_sec1(instances[i].ctx, canonical, data, len);
            FZ_CHECK(status == expected_status);
            if (status) {
                fz_equal("SEC1 -> packed", canonical, packed, 66);
                FZ_CHECK(fz_ossl_to_sec1(expected, outlen, packed));
                FZ_CHECK(instances[i].api->pubkey_to_sec1(instances[i].ctx, actual, outlen, canonical));
                fz_equal("SEC1 canonicalization", actual, expected, outlen);
            }
        }
    }
}

static void equation_case(unsigned int flags, fz_input *input) {
    unsigned char secret[66], a[66], b[66], packed[66], sec1[133], expected[133], actual[133];
    size_t len = flags & 2 ? 67 : 133, i;
    int expected_status, status;
    fz_take(input, secret, 66); fz_take(input, a, 66); fz_take(input, b, 66);
    fz_key(secret, 1);
    if (flags & 1) { fz_ossl_reduce(a, a, 0); fz_ossl_reduce(b, b, 0); }
    FZ_CHECK(fz_ossl_pubkey(packed, secret));
    FZ_CHECK(fz_ossl_to_sec1(sec1, len, packed));
    expected_status = fz_ossl_ecmult(expected, a, sec1, len, b);
    for (i = 0; i < instance_count; ++i) {
        status = instances[i].api->ecmult(instances[i].ctx, instances[i].scratch, actual, a, sec1, len, b);
        FZ_CHECK(status == expected_status);
        if (status) fz_equal("aG+bP", actual, expected, 133);
    }
}

static void ecdsa_sign_case(unsigned int flags, fz_input *input) {
    unsigned char secret[66], aux[32], expected[132], actual[132], native[132];
    unsigned char pub[66], actual_pub[66], sec1[133], digest[64], blank[132] = {0};
    const unsigned char *hash;
    size_t len, i;
    int expected_status, status, valid_key, native_status;
    fz_take(input, secret, 66); fz_take(input, aux, 32); hash = fz_rest(input, &len);
    fz_key(secret, flags & 1);
    valid_key = fz_ossl_pubkey(pub, secret);
    if (valid_key) FZ_CHECK(fz_ossl_to_sec1(sec1, sizeof(sec1), pub));
    expected_status = fz_ossl_ecdsa_sign(expected, secret, hash, len, aux);
    native_status = fz_ossl_ecdsa_native_sign(native, digest, secret, hash, len);
    FZ_CHECK(native_status == valid_key);
    for (i = 0; i < instance_count; ++i) {
        const fz_instance *b = &instances[i];
        FZ_CHECK(b->api->seckey_verify(secret) == valid_key);
        status = b->api->pubkey_create(b->ctx, actual_pub, secret);
        FZ_CHECK(status == valid_key);
        if (status) fz_equal("private -> public", actual_pub, pub, 66);
        memset(actual, 0xa5, sizeof(actual));
        status = b->api->ecdsa_sign(b->ctx, b->scratch, actual, hash, len, secret, aux);
        FZ_CHECK(status == expected_status);
        if (status) {
            fz_equal("SHAKE ECDSA composed OpenSSL oracle", actual, expected, 132);
            FZ_CHECK(fz_ossl_ecdsa_verify(actual, hash, len, sec1, sizeof(sec1)));
            FZ_CHECK(b->api->ecdsa_verify(b->ctx, b->scratch, actual, hash, len, sec1, sizeof(sec1)));
        } else {
            fz_equal("failed ECDSA clears signature", actual, blank, sizeof(actual));
        }
        if (native_status) {
            FZ_CHECK(b->api->ecdsa_verify(b->ctx, b->scratch, native, digest, sizeof(digest), sec1, sizeof(sec1)));
        }
    }
}

static void ecdsa_verify_case(unsigned int flags, fz_input *input) {
    unsigned char pub[66], signature[132], controls[132], secret[66], sec1[67], negative_s[66];
    unsigned char changed[FZ_MAX_INPUT];
    const unsigned char *hash;
    size_t len, i;
    int expected_status, status;
    fz_take(input, pub, 66); fz_take(input, signature, 132); hash = fz_rest(input, &len);
    if (flags & 1) {
        memcpy(secret, pub, 66); fz_key(secret, 1);
        memcpy(controls, signature, 132);
        FZ_CHECK(fz_ossl_pubkey(pub, secret));
        status = fz_ossl_ecdsa_sign(signature, secret, hash, len, controls);
        if (!status) memset(signature, 0, 132);
        if ((flags & 4) && status) {
            FZ_CHECK(fz_ossl_scalar(2, negative_s, signature + 66, zero66));
            memcpy(signature + 66, negative_s, 66);
        }
        if (flags & 8) signature[controls[32] % 132] ^= controls[33];
        if (flags & 16) {
            memcpy(changed, hash, len);
            if (len == 0) { changed[0] = controls[34]; len = 1; }
            else changed[((size_t)controls[34] * 256 + controls[35]) % len] ^= controls[36];
            hash = changed;
        }
    }
    /* Remove only the parity bit. Reserved packed bits remain in the SEC1
     * coordinate and are rejected, rather than silently canonicalized. */
    sec1[0] = (unsigned char)(2 + (pub[0] >> 7));
    memcpy(sec1 + 1, pub, 66); sec1[1] &= 0x7f;
    expected_status = fz_ossl_ecdsa_verify(signature, hash, len, sec1, sizeof(sec1));
    for (i = 0; i < instance_count; ++i) {
        status = instances[i].api->ecdsa_verify(instances[i].ctx, instances[i].scratch,
                                               signature, hash, len, sec1, sizeof(sec1));
        FZ_CHECK(status == expected_status);
    }
}

static void ecdh_case(unsigned int flags, fz_input *input) {
    unsigned char secret[66], peer[66], public66[66], expected[64], actual[64], blank[64] = {0};
    size_t i;
    int expected_status, status;
    fz_take(input, secret, 66); fz_take(input, peer, 66);
    fz_key(secret, flags & 1);
    if (flags & 2) {
        fz_key(peer, 1); FZ_CHECK(fz_ossl_pubkey(public66, peer)); memcpy(peer, public66, 66);
    }
    expected_status = fz_ossl_ecdh(expected, secret, peer);
    for (i = 0; i < instance_count; ++i) {
        memset(actual, 0xa5, sizeof(actual));
        status = instances[i].api->ecdh(instances[i].ctx, actual, secret, peer);
        FZ_CHECK(status == expected_status);
        fz_equal(status ? "ECDH native derive + framed KDF" : "failed ECDH clears output",
                 actual, status ? expected : blank, sizeof(actual));
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    initialize();
    return 0;
}

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    static const unsigned char empty;
    fz_input input;
    unsigned int flags;
    if (size > FZ_MAX_INPUT) return 0;
    current_data = size != 0 ? data : &empty;
    current_size = size;
    initialize();
    input.data = current_data; input.size = size; input.pos = 0;
    current_operation = fz_u8(&input) % FZ_CASES;
    flags = fz_u8(&input);
    ++counts[current_operation];
    switch (current_operation) {
    case 0: case 1: arithmetic(current_operation, flags, &input); break;
    case 2: hash_case(&input); break;
    case 3: codec_case(flags, &input); break;
    case 4: equation_case(flags, &input); break;
    case 5: ecdsa_sign_case(flags, &input); break;
    case 6: ecdsa_verify_case(flags, &input); break;
    case 7: ecdh_case(flags, &input); break;
    default: fz_profiles(current_operation, flags, &input, instances, instance_count); break;
    }
    return 0;
}
