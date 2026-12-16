#ifndef P521_ELLIGATORSQUARED_IMPL_H
#define P521_ELLIGATORSQUARED_IMPL_H

/* RFC 9380 sections 6.6.2 and 8.4, NOT the A=0 BN/secp256k1 map.
 * Write c=-B/A=B/3 and t=Z*u^2=-4*u^2. Outside t(t+1)=0,
 * x1=c*(t^2+t+1)/(t^2+t), x2=c*(t^2+t+1)/(t+1).
 * Thus the inverse solves
 *   (x-c)*t^2 + (x-c)*t - c = 0, or
 *   c*t^2 + (c-x)*t + (c-x) = 0.
 * Each quadratic gives at most two t's; y parity selects at most one
 * square root of u^2=t/Z. The exceptional u's are 0,+1/2,-1/2.
 * Forward validation and deduplication therefore leave at most SEVEN
 * candidates. Sampling one of EIGHT slots, including empty slots, is
 * essential: choosing uniformly among only the valid candidates is biased.
 * Generic construction: https://wuille.net/posts/elligator-square-for-bn/
 * Map specification: https://www.rfc-editor.org/rfc/rfc9380#section-6.6.2
 * This entire module's variable-time field/group work is on public points
 * and representation randomness. Private multiplication stays in the
 * separate secret arithmetic path via pubkey_create/ecdh_shared.
 */
#define P521_ELLIGATOR_SLOTS 8
#define P521_ELLIGATOR_ATTEMPTS 4096

typedef struct {
    p521_fe c, exceptional_x, half, inv_z;
} p521_elligator_constants;

static void p521_elligator_init(p521_elligator_constants *k, const p521_fe *b) {
    unsigned char bytes[66] = {0};
    p521_fe inv_three;
    bytes[0] = 1; /* 2^520 = 1/2 mod (2^521-1). */
    (void)p521_fe_set_b66(&k->half, bytes);
    bytes[0] = 0;
    bytes[1] = 0x80; /* 2^519 = 1/4. */
    (void)p521_fe_set_b66(&k->inv_z, bytes);
    /* 3^-1 = (2^522-1)/3: alternating one-bits through bit 520.
     * Decode the fixed constant instead of performing an inversion per call. */
    memset(bytes, 0x55, sizeof(bytes));
    bytes[0] = 1;
    (void)p521_fe_set_b66(&inv_three, bytes);
    p521_fe_mul(&k->c, b, &inv_three);
    p521_fe_mul(&k->exceptional_x, &k->c, &k->inv_z);
    p521_fe_negate(&k->inv_z, &k->inv_z);
}

static void p521_elligator_map(p521_ge *r, const p521_fe *u,
                               const p521_fe *b, const p521_elligator_constants *k) {
    p521_fe t, denominator, inverse, one, rhs;
    p521_fe_set_int(&one, 1);
    p521_fe_sqr(&t, u);
    p521_fe_add(&t, &t, &t);
    p521_fe_add(&t, &t, &t);
    p521_fe_negate(&t, &t);
    p521_fe_add(&denominator, &t, &one);
    p521_fe_mul(&denominator, &denominator, &t);
    if (p521_fe_is_zero(&denominator)) {
        r->x = k->exceptional_x;
    } else {
        p521_fe_inv(&inverse, &denominator);
        p521_fe_add(&inverse, &inverse, &one);
        p521_fe_mul(&r->x, &k->c, &inverse);
    }
    p521_ge_rhs(&rhs, &r->x, b);
    if (!p521_fe_sqrt(&r->y, &rhs)) {
        p521_fe_mul(&r->x, &r->x, &t);
        p521_ge_rhs(&rhs, &r->x, b);
        /* RFC's Z=-4 guarantees this square root exists. */
        (void)p521_fe_sqrt(&r->y, &rhs);
    }
    if (p521_fe_is_odd(&r->y) != p521_fe_is_odd(u)) {
        p521_fe_negate(&r->y, &r->y);
    }
}

/* Roots of a NONZERO polynomial a*t^2+b*t+c. The linear/constant
 * cases avoid division by zero, and a repeated root is returned once. */
static unsigned int p521_elligator_roots(p521_fe roots[2], const p521_fe *a,
                                        const p521_fe *b, const p521_fe *c) {
    p521_fe d, ac4, inverse, negative_b, root;
    if (p521_fe_is_zero(a)) {
        if (p521_fe_is_zero(b)) return 0;
        p521_fe_inv(&inverse, b);
        p521_fe_mul(&roots[0], c, &inverse);
        p521_fe_negate(&roots[0], &roots[0]);
        return 1;
    }
    p521_fe_sqr(&d, b);
    p521_fe_mul(&ac4, a, c);
    p521_fe_add(&ac4, &ac4, &ac4);
    p521_fe_add(&ac4, &ac4, &ac4);
    p521_fe_sub(&d, &d, &ac4);
    if (!p521_fe_sqrt(&root, &d)) return 0;
    p521_fe_add(&inverse, a, a);
    p521_fe_inv(&inverse, &inverse);
    p521_fe_negate(&negative_b, b);
    p521_fe_add(&roots[0], &negative_b, &root);
    p521_fe_mul(&roots[0], &roots[0], &inverse);
    if (p521_fe_is_zero(&root)) return 1;
    p521_fe_sub(&roots[1], &negative_b, &root);
    p521_fe_mul(&roots[1], &roots[1], &inverse);
    return 2;
}

static void p521_elligator_insert(p521_fe candidates[P521_ELLIGATOR_SLOTS],
                                  unsigned int *count, const p521_fe *u,
                                  const p521_ge *point, const p521_fe *b,
                                  const p521_elligator_constants *k) {
    p521_ge check;
    unsigned int i;
    p521_elligator_map(&check, u, b, k);
    if (!p521_fe_equal(&check.x, &point->x) || !p521_fe_equal(&check.y, &point->y)) return;
    for (i = 0; i < *count; ++i) {
        if (p521_fe_equal(&candidates[i], u)) return;
    }
    /* At most four ordinary roots and three exceptional inputs. */
    candidates[(*count)++] = *u;
}

static unsigned int p521_elligator_inverse(p521_fe candidates[P521_ELLIGATOR_SLOTS],
                                          const p521_ge *point, const p521_fe *b,
                                          const p521_elligator_constants *k) {
    p521_fe a, linear, constant, roots[2], square, u;
    unsigned int branch, i, n, count = 0;
    for (branch = 0; branch < 2; ++branch) {
        if (branch == 0) {
            p521_fe_sub(&a, &point->x, &k->c);
            linear = a;
            p521_fe_negate(&constant, &k->c);
        } else {
            a = k->c;
            p521_fe_sub(&linear, &k->c, &point->x);
            constant = linear;
        }
        n = p521_elligator_roots(roots, &a, &linear, &constant);
        for (i = 0; i < n; ++i) {
            p521_fe_mul(&square, &roots[i], &k->inv_z);
            if (!p521_fe_sqrt(&u, &square)) continue;
            if (p521_fe_is_odd(&u) != p521_fe_is_odd(&point->y)) p521_fe_negate(&u, &u);
            p521_elligator_insert(candidates, &count, &u, point, b, k);
        }
    }
    if (p521_fe_equal(&point->x, &k->exceptional_x)) {
        p521_fe_clear(&u);
        p521_elligator_insert(candidates, &count, &u, point, b, k);
        p521_elligator_insert(candidates, &count, &k->half, point, b, k);
        p521_fe_negate(&u, &k->half);
        p521_elligator_insert(candidates, &count, &u, point, b, k);
    }
    return count;
}

/* Total field decoding: the seven high bits are padding; the sole
 * noncanonical 521-bit integer p aliases zero. Encoding never samples p. */
static void p521_elligator_field_decode(p521_fe *u, const unsigned char input[66]) {
    unsigned char bytes[66];
    memcpy(bytes, input, sizeof(bytes));
    bytes[0] &= 1;
    if (!p521_fe_set_b66(u, bytes)) p521_fe_clear(u);
}

static void p521_elligator_decode_point(p521_ge *point, const unsigned char input[132],
                                       const p521_fe *b, const p521_elligator_constants *k) {
    p521_fe u, v;
    p521_ge first, second;
    p521_gej sum;
    p521_elligator_field_decode(&u, input);
    p521_elligator_field_decode(&v, input + 66);
    p521_elligator_map(&first, &u, b, k);
    p521_elligator_map(&second, &v, b, k);
    p521_gej_set_ge(&sum, &first);
    p521_gej_add_ge_var(&sum, &sum, &second);
    if (!p521_ge_set_gej_var(point, &sum)) *point = first;
}

/* One rejection attempt, separated for testing the infinity fallback and
 * the fixed-slot rejection rule without relying on astronomically rare RNG
 * events. slot MUST be in [0,8). */
static int p521_elligator_pair(p521_fe *v, const p521_ge *target, const p521_fe *u,
                               unsigned int slot, const p521_fe *b,
                               const p521_elligator_constants *k) {
    p521_ge first, negative, residual;
    p521_gej difference;
    p521_fe candidates[P521_ELLIGATOR_SLOTS];
    unsigned int count;
    p521_elligator_map(&first, u, b, k);
    negative = first;
    p521_fe_negate(&negative.y, &negative.y);
    p521_gej_set_ge(&difference, target);
    p521_gej_add_ge_var(&difference, &difference, &negative);
    if (!p521_ge_set_gej_var(&residual, &difference)) residual = negative;
    count = p521_elligator_inverse(candidates, &residual, b, k);
    if (slot >= count) return 0;
    *v = candidates[slot];
    return 1;
}

int p521_elligatorsquared_encode(const p521_context *ctx, unsigned char output132[132],
                                const unsigned char public66[66], const unsigned char rand32[32]) {
    p521_elligator_constants k;
    p521_ge target;
    p521_fe u, v;
    unsigned char draw[69], counter[8];
    p521_hash_part parts[3];
    uint64_t attempt;
    unsigned int i;
    int ok = 0;
    if (output132 == NULL) return 0;
    memset(output132, 0, 132);
    if (ctx == NULL || public66 == NULL || rand32 == NULL ||
        !p521_ge_packed_parse(&target, public66, &ctx->b)) return 0;
    p521_elligator_init(&k, &ctx->b);
    parts[0].data = rand32; parts[0].len = 32;
    parts[1].data = public66; parts[1].len = 66;
    parts[2].data = counter; parts[2].len = 8;
    /* D(69,"elligatorsquared/encode",rand32,packedTarget,U64(attempt)).
     * attempt is big-endian, starts at zero, and advances on EVERY rejection.
     * draw[0..65] gives a masked 521-bit candidate, rejected if >=p;
     * draw[66]&7 selects a fixed slot, independently of both padding bytes.
     * draw[67]&254 and draw[68]&254 are independent uniform padding.
     * SHAKE with a fixed seed/counter is the deterministic random stream,
     * not repeated calls to an external RNG. A malicious seed cannot hang
     * this API: after 4096 unsuccessful attempts it fails with zero output.
     */
    for (attempt = 0; attempt < P521_ELLIGATOR_ATTEMPTS; ++attempt) {
        for (i = 0; i < 8; ++i) counter[7-i] = (unsigned char)(attempt >> (8*i));
        if (!p521_hash_expand(draw, sizeof(draw), "elligatorsquared/encode", parts, 3)) break;
        draw[0] &= 1;
        if (!p521_fe_set_b66(&u, draw)) continue;
        if (!p521_elligator_pair(&v, &target, &u, draw[66] & 7, &ctx->b, &k)) continue;
        p521_fe_get_b66(output132, &u);
        p521_fe_get_b66(output132 + 66, &v);
        output132[0] |= draw[67] & 254;
        output132[66] |= draw[68] & 254;
        ok = 1;
        break;
    }
    p521_memclear(draw, sizeof(draw));
    return ok;
}

int p521_elligatorsquared_decode(const p521_context *ctx, unsigned char public66[66],
                                const unsigned char input132[132]) {
    p521_elligator_constants k;
    p521_ge point;
    if (public66 == NULL) return 0;
    memset(public66, 0, 66);
    if (ctx == NULL || input132 == NULL) return 0;
    p521_elligator_init(&k, &ctx->b);
    p521_elligator_decode_point(&point, input132, &ctx->b, &k);
    p521_ge_packed_serialize(public66, &point);
    return 1;
}

int p521_elligatorsquared_create(const p521_context *ctx, unsigned char output132[132],
                                const unsigned char secret66[66], const unsigned char rand32[32]) {
    unsigned char public66[66];
    if (output132 == NULL) return 0;
    memset(output132, 0, 132);
    if (!p521_pubkey_create(ctx, public66, secret66)) return 0;
    return p521_elligatorsquared_encode(ctx, output132, public66, rand32);
}

int p521_elligatorsquared_ecdh(const p521_context *ctx, unsigned char output64[64],
                              const unsigned char secret66[66], const unsigned char our132[132],
                              const unsigned char peer132[132]) {
    p521_elligator_constants k;
    p521_ge peer;
    unsigned char expected[66], actual[66], shared[66];
    p521_hash_part parts[3];
    const unsigned char *first, *second;
    unsigned int mismatch = 0, i;
    int ok = 0;
    if (output64 == NULL) return 0;
    memset(output64, 0, 64);
    if (ctx == NULL || secret66 == NULL || our132 == NULL || peer132 == NULL) return 0;
    if (!p521_pubkey_create(ctx, expected, secret66) ||
        !p521_elligatorsquared_decode(ctx, actual, our132)) return 0;
    for (i = 0; i < 66; ++i) mismatch |= expected[i] ^ actual[i];
    if (mismatch != 0) return 0;
    p521_elligator_init(&k, &ctx->b);
    p521_elligator_decode_point(&peer, peer132, &ctx->b, &k);
    if (!p521_ecdh_shared(ctx, shared, secret66, &peer)) goto cleanup;
    first = our132; second = peer132;
    if (memcmp(first, second, 132) > 0) { first = peer132; second = our132; }
    parts[0].data = first; parts[0].len = 132;
    parts[1].data = second; parts[1].len = 132;
    parts[2].data = shared; parts[2].len = 66;
    ok = p521_hash_expand(output64, 64, "elligatorsquared/ecdh", parts, 3);
cleanup:
    p521_memclear(shared, sizeof(shared));
    if (!ok) memset(output64, 0, 64);
    return ok;
}

#endif
