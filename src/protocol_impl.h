#ifndef P521_PROTOCOL_IMPL_H
#define P521_PROTOCOL_IMPL_H

static int p521_ge_packed_parse(p521_ge *r, const unsigned char input[66], const p521_fe *b) {
    unsigned char sec1[67];
    if (input == NULL || (input[0] & 0x7e) != 0) {
        return 0;
    }
    sec1[0] = (unsigned char)(2 + (input[0] >> 7));
    memcpy(sec1 + 1, input, 66);
    sec1[1] &= 1;
    return p521_ge_parse(r, sec1, sizeof(sec1), b);
}

static void p521_ge_packed_serialize(unsigned char output[66], const p521_ge *p) {
    p521_fe_get_b66(output, &p->x);
    output[0] |= (unsigned char)(p521_fe_is_odd(&p->y) << 7);
}

static int p521_hash_scalar(p521_scalar *r, const char *tag,
                            const p521_hash_part *parts, size_t count) {
    unsigned char draw[66];
    int valid;
    valid = p521_hash_expand(draw, sizeof(draw), tag, parts, count);
    if (valid) {
        p521_scalar_reduce_wide_ct(r, draw);
    } else {
        p521_scalar_set_int(r, 0);
    }
    p521_memclear(draw, sizeof(draw));
    return valid;
}

int p521_seckey_verify(const unsigned char secret66[66]) {
    p521_scalar secret;
    int valid;
    if (secret66 == NULL) {
        return 0;
    }
    valid = p521_scalar_set_b66_ct(&secret, secret66);
    valid &= 1 ^ p521_scalar_is_zero(&secret);
    p521_memclear(&secret, sizeof(secret));
    return valid;
}

int p521_pubkey_create(const p521_context *ctx, unsigned char public66[66],
                      const unsigned char secret66[66]) {
    p521_scalar secret;
    p521_gej point;
    p521_ge affine;
    int valid;
    if (public66 == NULL) {
        return 0;
    }
    memset(public66, 0, 66);
    if (ctx == NULL || secret66 == NULL) {
        return 0;
    }
    valid = p521_scalar_set_b66_ct(&secret, secret66);
    valid &= 1 ^ p521_scalar_is_zero(&secret);
    /* The status of an invalid secret is an explicit API result. No valid
     * secret influences the multiplication schedule or memory addresses. */
    if (valid) {
        p521_gej_mul_secret(&point, &ctx->pre_g[0], &secret);
        valid = p521_ge_from_gej_secret(&affine, &point);
        p521_ge_packed_serialize(public66, &affine);
        p521_memclear(&affine, sizeof(affine));
        p521_memclear(&point, sizeof(point));
    }
    p521_memclear(&secret, sizeof(secret));
    return valid;
}

int p521_pubkey_from_sec1(const p521_context *ctx, unsigned char public66[66],
                         const unsigned char *sec1, size_t sec1len) {
    p521_ge p;
    if (ctx == NULL || public66 == NULL || !p521_ge_parse(&p, sec1, sec1len, &ctx->b)) {
        return 0;
    }
    p521_ge_packed_serialize(public66, &p);
    return 1;
}

int p521_pubkey_to_sec1(const p521_context *ctx, unsigned char *output,
                       size_t outputlen, const unsigned char public66[66]) {
    p521_ge p;
    if (ctx == NULL || output == NULL || (outputlen != 67 && outputlen != 133) ||
        !p521_ge_packed_parse(&p, public66, &ctx->b)) {
        return 0;
    }
    if (outputlen == 133) {
        p521_ge_serialize(output, &p);
    } else {
        output[0] = (unsigned char)(2 + p521_fe_is_odd(&p.y));
        p521_fe_get_b66(output + 1, &p.x);
    }
    return 1;
}

/* peer must already have passed public point validation. A nonzero scalar
 * times a finite point cannot be infinity in this prime-order group. */
static int p521_ecdh_shared(const p521_context *ctx, unsigned char shared66[66],
                            const unsigned char secret66[66], const p521_ge *peer) {
    p521_scalar secret;
    p521_gej product;
    p521_ge affine;
    int valid;
    if (ctx == NULL || shared66 == NULL || secret66 == NULL || peer == NULL) {
        return 0;
    }
    valid = p521_scalar_set_b66_ct(&secret, secret66);
    valid &= 1 ^ p521_scalar_is_zero(&secret);
    if (valid) {
        p521_gej_mul_secret(&product, peer, &secret);
        valid = p521_ge_from_gej_secret(&affine, &product);
        p521_ge_packed_serialize(shared66, &affine);
        p521_memclear(&product, sizeof(product));
        p521_memclear(&affine, sizeof(affine));
    }
    p521_memclear(&secret, sizeof(secret));
    return valid;
}

int p521_ecdh(const p521_context *ctx, unsigned char output64[64],
              const unsigned char secret66[66], const unsigned char peer66[66]) {
    p521_ge peer;
    unsigned char shared[66];
    p521_hash_part part;
    int valid;
    if (output64 == NULL) {
        return 0;
    }
    memset(output64, 0, 64);
    if (ctx == NULL || secret66 == NULL || !p521_ge_packed_parse(&peer, peer66, &ctx->b)) {
        return 0;
    }
    valid = p521_ecdh_shared(ctx, shared, secret66, &peer);
    if (valid) {
        part.data = shared;
        part.len = sizeof(shared);
        valid = p521_hash_expand(output64, 64, "ecdh/shared", &part, 1);
    }
    p521_memclear(shared, sizeof(shared));
    if (!valid) {
        memset(output64, 0, 64);
    }
    return valid;
}

#endif
