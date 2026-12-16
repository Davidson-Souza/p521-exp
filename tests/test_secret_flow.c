/* Optional MemorySanitizer branch/address regression check. Intentional
 * poison represents secrets, not uninitialized application memory. Disable
 * parameter/return checks so taint can cross helpers; only expected public
 * status and completed outputs are declassified. The checksum keeps outputs
 * observable, not a mathematical oracle: test_secret supplies that oracle. */
#include "../src/p521.c"
#include <sanitizer/msan_interface.h>
#include <stdio.h>

static unsigned int checksum;
static void observe_scalar(p521_scalar *a) {
    unsigned char bytes[66];
    unsigned int i;
    __msan_unpoison(a, sizeof(*a));
    p521_scalar_get_b66(bytes, a);
    for (i = 0; i < 66; ++i) checksum = (checksum * 33U) ^ bytes[i];
}
int main(void) {
    p521_context *ctx = p521_context_create();
    p521_scalar a, b, c;
    p521_gej q;
    p521_ge affine;
    unsigned char bytes[66], packed[66], expected[66];
    p521_hash_part part;
    unsigned int i, round;
    int flag;
    if (!ctx) return 1;
    for (round = 0; round < 4; ++round) {
        memset(bytes, 0, sizeof(bytes));
        bytes[65] = (unsigned char)round;
        if (round == 3) { memcpy(bytes, p521_order_b66, 66); --bytes[65]; }
        p521_scalar_set_b66_ct(&a, bytes);
        p521_scalar_set_int(&b, 7);
        if (round != 0 && !p521_pubkey_create(ctx, expected, bytes)) return 2;
        __msan_poison(&a, sizeof(a));
        __msan_poison(&b, sizeof(b));
        p521_scalar_add_ct(&c, &a, &b); observe_scalar(&c);
        p521_scalar_mul_ct(&c, &a, &b); observe_scalar(&c);
        p521_scalar_negate_ct(&c, &a); observe_scalar(&c);
        p521_scalar_inverse_ct(&c, &a); observe_scalar(&c);
        flag = p521_scalar_is_high_ct(&a);
        p521_scalar_cmov_ct(&c, &b, (unsigned int)flag); observe_scalar(&c);
        __msan_unpoison(&flag, sizeof(flag)); checksum ^= (unsigned int)flag;
        p521_gej_mul_secret(&q, &ctx->pre_g[0], &a);
        flag = p521_ge_from_gej_secret(&affine, &q);
        __msan_unpoison(&flag, sizeof(flag));
        if (flag != (round != 0)) return 3;
        p521_ge_packed_serialize(packed, &affine);
        __msan_unpoison(packed, sizeof(packed));
        if (round != 0 && memcmp(packed, expected, 66)) return 4;
        for (i = 0; i < 66; ++i) checksum = (checksum * 33U) ^ packed[i];
        __msan_unpoison(&a, sizeof(a)); __msan_unpoison(&b, sizeof(b));
        __msan_unpoison(&q, sizeof(q)); __msan_unpoison(&affine, sizeof(affine));
        memset(bytes, 0xff, sizeof(bytes));
        __msan_poison(bytes, sizeof(bytes));
        p521_scalar_reduce_wide_ct(&c, bytes); observe_scalar(&c);
        p521_scalar_set_hash_ct(&c, bytes, sizeof(bytes)); observe_scalar(&c);
        part.data = bytes; part.len = sizeof(bytes);
        if (!p521_hash_expand(packed, 64, "secret-flow", &part, 1)) return 6;
        __msan_unpoison(packed, 64);
        for (i = 0; i < 64; ++i) checksum = (checksum * 33U) ^ packed[i];
        flag = p521_scalar_set_b66_ct(&c, bytes);
        __msan_unpoison(&flag, sizeof(flag));
        if (flag) return 5;
        observe_scalar(&c); __msan_unpoison(bytes, sizeof(bytes));
    }
    p521_context_destroy(ctx);
    printf("secret-flow probe: %s checksum=%u\n", p521_backend_name(), checksum);
    return 0;
}
