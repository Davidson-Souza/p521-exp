#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../include/p521.h"
#include "field_impl.h"
#include "scalar_impl.h"
#include "group_impl.h"
#include "ecmult_impl.h"

static const unsigned char p521_order_b66[66] = {
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xfa, 0x51, 0x86, 0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b, 0x7f, 0xcc,
    0x01, 0x48, 0xf7, 0x09, 0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89,
    0x9c, 0x47, 0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38, 0x64, 0x09
};

/* Only trusted, fixed-length lowercase constants enter this helper. */
static void p521_fe_set_hex(p521_fe *r, const char *hex) {
    unsigned char bytes[66];
    unsigned int i, hi, lo;
    for (i = 0; i < 66; ++i) {
        hi = (unsigned int)(hex[2*i] <= '9' ? hex[2*i] - '0' : hex[2*i] - 'a' + 10);
        lo = (unsigned int)(hex[2*i+1] <= '9' ? hex[2*i+1] - '0' : hex[2*i+1] - 'a' + 10);
        bytes[i] = (unsigned char)((hi << 4) | lo);
    }
    (void)p521_fe_set_b66(r, bytes);
}

size_t p521_context_preallocated_size(void) {
    return sizeof(p521_context);
}

p521_context *p521_context_preallocated_create(void *memory, size_t size) {
    p521_context *ctx;
    p521_ge g, step;
    p521_gej next, twice;
    p521_fe z[64], prefix[64];
    size_t pos, count;
    if (memory == NULL || size < sizeof(p521_context) || (uintptr_t)memory % sizeof(uint64_t) != 0) {
        return NULL;
    }
    ctx = (p521_context *)memory;
    ctx->allocated = 0;
    p521_fe_set_hex(&ctx->b,
        "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156"
        "193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00");
    p521_fe_set_hex(&g.x,
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14"
        "b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66");
    p521_fe_set_hex(&g.y,
        "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97"
        "ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650");
    p521_gej_set_ge(&next, &g);
    p521_gej_double_var(&twice, &next);
    p521_ge_set_gej_var(&step, &twice);
    /* Bounded construction workspace, including at window 16. Generator
     * initialization trades one inversion per 64 points for a small stack.
     * Variable-point precomputation instead uses one batch in caller scratch. */
    for (pos = 0; pos < P521_TABLE_G; pos += count) {
        count = P521_TABLE_G - pos;
        if (count > 64) {
            count = 64;
        }
        p521_ge_table_batch(ctx->pre_g + pos, z, prefix, count, &next, &step);
    }
    return ctx;
}

p521_context *p521_context_create(void) {
    p521_context *ctx;
    void *memory;
    memory = malloc(p521_context_preallocated_size());
    ctx = p521_context_preallocated_create(memory, p521_context_preallocated_size());
    if (ctx != NULL) {
        ctx->allocated = 1;
    } else {
        free(memory);
    }
    return ctx;
}

void p521_context_destroy(p521_context *ctx) {
    if (ctx != NULL && ctx->allocated) {
        free(ctx);
    }
}

size_t p521_scratch_preallocated_size(void) {
    return sizeof(p521_scratch);
}

p521_scratch *p521_scratch_preallocated_create(void *memory, size_t size) {
    p521_scratch *scratch;
    if (memory == NULL || size < sizeof(p521_scratch) || (uintptr_t)memory % sizeof(uint64_t) != 0) {
        return NULL;
    }
    scratch = (p521_scratch *)memory;
    scratch->allocated = 0;
    return scratch;
}

p521_scratch *p521_scratch_create(void) {
    p521_scratch *scratch;
    void *memory;
    memory = malloc(p521_scratch_preallocated_size());
    scratch = p521_scratch_preallocated_create(memory, p521_scratch_preallocated_size());
    if (scratch != NULL) {
        scratch->allocated = 1;
    } else {
        free(memory);
    }
    return scratch;
}

void p521_scratch_destroy(p521_scratch *scratch) {
    if (scratch != NULL && scratch->allocated) {
        free(scratch);
    }
}

int p521_ecmult(const p521_context *ctx, p521_scratch *scratch,
               unsigned char output133[133], const unsigned char a66[66],
               const unsigned char *point, size_t pointlen,
               const unsigned char b66[66]) {
    p521_scalar a, b;
    p521_ge p, result;
    p521_gej r;
    if (ctx == NULL || scratch == NULL || output133 == NULL || a66 == NULL || b66 == NULL) {
        return 0;
    }
    if (!p521_scalar_set_b66(&a, a66) || !p521_scalar_set_b66(&b, b66) ||
        !p521_ge_parse(&p, point, pointlen, &ctx->b)) {
        return 0;
    }
    p521_ecmult_var(ctx, scratch, &r, &a, &p, &b);
    if (!p521_ge_set_gej_var(&result, &r)) {
        memset(output133, 0, 133);
    } else {
        p521_ge_serialize(output133, &result);
    }
    return 1;
}

/* Compare X/Z^2 mod n against r without a field inversion. Since p<2n,
 * only r and r+n can be valid affine x coordinates. Reject r+n >= p. */
static int p521_ecdsa_eq_x_var(const p521_gej *q, const unsigned char r66[66]) {
    p521_fe x, zz;
    unsigned char sum[66];
    unsigned int carry;
    int i;
    if (p521_fe_is_zero(&q->z)) {
        return 0;
    }
    p521_fe_sqr(&zz, &q->z);
    (void)p521_fe_set_b66(&x, r66);
    p521_fe_mul(&x, &x, &zz);
    if (p521_fe_equal(&x, &q->x)) {
        return 1;
    }
    carry = 0;
    for (i = 65; i >= 0; --i) {
        carry += (unsigned int)r66[i] + p521_order_b66[i];
        sum[i] = (unsigned char)carry;
        carry >>= 8;
    }
    if (!p521_fe_set_b66(&x, sum)) {
        return 0;
    }
    p521_fe_mul(&x, &x, &zz);
    return p521_fe_equal(&x, &q->x);
}

int p521_ecdsa_verify(const p521_context *ctx, p521_scratch *scratch,
                      const unsigned char signature132[132],
                      const unsigned char *hash, size_t hashlen,
                      const unsigned char *point, size_t pointlen) {
    p521_scalar r, s, e, si, a, b;
    p521_ge p;
    p521_gej q;
    if (ctx == NULL || scratch == NULL || signature132 == NULL || (hash == NULL && hashlen != 0)) {
        return 0;
    }
    if (!p521_scalar_set_b66(&r, signature132) || p521_scalar_is_zero(&r) ||
        !p521_scalar_set_b66(&s, signature132 + 66) || p521_scalar_is_zero(&s) ||
        !p521_ge_parse(&p, point, pointlen, &ctx->b)) {
        return 0;
    }
    p521_scalar_set_hash(&e, hash, hashlen);
    p521_scalar_inverse_var(&si, &s);
    p521_scalar_mul(&a, &e, &si);
    p521_scalar_mul(&b, &r, &si);
    p521_ecmult_var(ctx, scratch, &q, &a, &p, &b);
    return p521_ecdsa_eq_x_var(&q, signature132);
}

const char *p521_backend_name(void) {
#if defined(P521_FIELD_29)
    return "18x29-serial";
#else
    return "9x58-serial";
#endif
}

unsigned int p521_window_g(void) { return P521_WINDOW_G; }
unsigned int p521_window_p(void) { return P521_WINDOW_P; }

/* Scheme modules share the field/group types without exposing their layout.
 * Only the secret module may process private scalars in curve arithmetic. */
#include "util_impl.h"
#include "hash_impl.h"
#include "secret_impl.h"
#include "protocol_impl.h"
#include "signature_impl.h"
#include "bip32_impl.h"
#include "elligatorsquared_impl.h"
