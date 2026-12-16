#ifndef P521_SIGNATURE_IMPL_H
#define P521_SIGNATURE_IMPL_H

/* Both schemes bind the complete canonical public key and original message
 * bytes. The secret is canonical before this helper is entered. */
static int p521_signature_nonce(p521_scalar *nonce, const char *aux_tag,
                                 const char *nonce_tag,
                                 const unsigned char secret66[66],
                                 const unsigned char public66[66],
                                 const unsigned char *message, size_t messagelen,
                                 const unsigned char *aux32) {
    static const unsigned char zero_aux[32] = {0};
    unsigned char masked[66];
    p521_hash_part parts[3];
    size_t i;
    int ok;
    parts[0].data = aux32 != NULL ? aux32 : zero_aux;
    parts[0].len = 32;
    ok = p521_hash_expand(masked, sizeof(masked), aux_tag, parts, 1);
    if (ok) {
        for (i = 0; i < sizeof(masked); ++i) {
            masked[i] ^= secret66[i];
        }
        parts[0].data = masked;
        parts[0].len = sizeof(masked);
        parts[1].data = public66;
        parts[1].len = 66;
        parts[2].data = message;
        parts[2].len = messagelen;
        ok = p521_hash_scalar(nonce, nonce_tag, parts, 3);
    }
    p521_memclear(masked, sizeof(masked));
    return ok;
}

int p521_schnorr_verify(const p521_context *ctx, p521_scratch *scratch,
                       const unsigned char signature132[132],
                       const unsigned char *message, size_t messagelen,
                       const unsigned char public66[66]) {
    p521_scalar s, e, negative_e;
    p521_hash_part parts[3];
    p521_ge p, result;
    p521_gej q;
    unsigned char packed[66];
    if (ctx == NULL || scratch == NULL || signature132 == NULL || public66 == NULL ||
        (message == NULL && messagelen != 0)) {
        return 0;
    }
    if (!p521_ge_packed_parse(&p, public66, &ctx->b) ||
        !p521_scalar_set_b66(&s, signature132 + 66)) {
        return 0;
    }
    parts[0].data = signature132;
    parts[0].len = 66;
    parts[1].data = public66;
    parts[1].len = 66;
    parts[2].data = message;
    parts[2].len = messagelen;
    if (!p521_hash_scalar(&e, "schnorr/challenge", parts, 3)) {
        return 0;
    }
    p521_scalar_negate(&negative_e, &e);
    p521_ecmult_var(ctx, scratch, &q, &s, &p, &negative_e);
    if (!p521_ge_set_gej_var(&result, &q)) {
        return 0;
    }
    /* Canonical byte equality rejects malformed/off-curve R without another
     * square root. It also retains y parity rather than normalizing to x-only. */
    p521_ge_packed_serialize(packed, &result);
    return memcmp(packed, signature132, sizeof(packed)) == 0;
}

int p521_schnorr_sign(const p521_context *ctx, p521_scratch *scratch,
                     unsigned char signature132[132], const unsigned char secret66[66],
                     const unsigned char *message, size_t messagelen,
                     const unsigned char *aux32) {
    struct {
        p521_scalar d, k, e, s;
        p521_ge p;
        p521_gej q;
        unsigned char public66[66], candidate[132];
    } work;
    p521_hash_part parts[3];
    int ok = 0;
    if (signature132 == NULL) {
        return 0;
    }
    memset(signature132, 0, 132);
    if (ctx == NULL || scratch == NULL || secret66 == NULL ||
        (message == NULL && messagelen != 0)) {
        return 0;
    }
    if (!p521_scalar_set_b66_ct(&work.d, secret66) || p521_scalar_is_zero(&work.d)) {
        goto cleanup;
    }
    p521_gej_mul_secret(&work.q, &ctx->pre_g[0], &work.d);
    if (!p521_ge_from_gej_secret(&work.p, &work.q)) {
        goto cleanup;
    }
    p521_ge_packed_serialize(work.public66, &work.p);
    if (!p521_signature_nonce(&work.k, "schnorr/aux", "schnorr/nonce", secret66,
                              work.public66, message, messagelen, aux32) ||
        p521_scalar_is_zero(&work.k)) {
        goto cleanup;
    }
    p521_gej_mul_secret(&work.q, &ctx->pre_g[0], &work.k);
    if (!p521_ge_from_gej_secret(&work.p, &work.q)) {
        goto cleanup;
    }
    p521_ge_packed_serialize(work.candidate, &work.p);
    parts[0].data = work.candidate;
    parts[0].len = 66;
    parts[1].data = work.public66;
    parts[1].len = 66;
    parts[2].data = message;
    parts[2].len = messagelen;
    if (!p521_hash_scalar(&work.e, "schnorr/challenge", parts, 3)) {
        goto cleanup;
    }
    p521_scalar_mul_ct(&work.s, &work.e, &work.d);
    p521_scalar_add_ct(&work.s, &work.s, &work.k);
    p521_scalar_get_b66(work.candidate + 66, &work.s);
    /* The complete candidate signature and key are now public data. No
     * secret scalar or nonce is passed to the variable-time verifier. */
    ok = p521_schnorr_verify(ctx, scratch, work.candidate, message, messagelen,
                             work.public66);
    if (ok) {
        memcpy(signature132, work.candidate, 132);
    }
cleanup:
    p521_memclear(&work, sizeof(work));
    return ok;
}

int p521_ecdsa_sign(const p521_context *ctx, p521_scratch *scratch,
                   unsigned char signature132[132], const unsigned char *hash,
                   size_t hashlen, const unsigned char secret66[66],
                   const unsigned char *aux32) {
    struct {
        p521_scalar d, k, r, s, e, inverse, negative_s;
        p521_ge p;
        p521_gej q;
        unsigned char public66[66], sec1[133], x[66], candidate[132];
    } work;
    int ok = 0;
    if (signature132 == NULL) {
        return 0;
    }
    memset(signature132, 0, 132);
    if (ctx == NULL || scratch == NULL || secret66 == NULL ||
        (hash == NULL && hashlen != 0)) {
        return 0;
    }
    if (!p521_scalar_set_b66_ct(&work.d, secret66) || p521_scalar_is_zero(&work.d)) {
        goto cleanup;
    }
    p521_gej_mul_secret(&work.q, &ctx->pre_g[0], &work.d);
    if (!p521_ge_from_gej_secret(&work.p, &work.q)) {
        goto cleanup;
    }
    p521_ge_packed_serialize(work.public66, &work.p);
    p521_ge_serialize(work.sec1, &work.p);
    if (!p521_signature_nonce(&work.k, "ecdsa/aux", "ecdsa/nonce", secret66,
                              work.public66, hash, hashlen, aux32) ||
        p521_scalar_is_zero(&work.k)) {
        goto cleanup;
    }
    p521_gej_mul_secret(&work.q, &ctx->pre_g[0], &work.k);
    if (!p521_ge_from_gej_secret(&work.p, &work.q)) {
        goto cleanup;
    }
    p521_fe_get_b66(work.x, &work.p.x);
    p521_scalar_reduce_wide_ct(&work.r, work.x);
    if (p521_scalar_is_zero(&work.r)) {
        goto cleanup;
    }
    p521_scalar_set_hash_ct(&work.e, hash, hashlen);
    p521_scalar_mul_ct(&work.s, &work.r, &work.d);
    p521_scalar_add_ct(&work.s, &work.s, &work.e);
    p521_scalar_inverse_ct(&work.inverse, &work.k);
    p521_scalar_mul_ct(&work.s, &work.s, &work.inverse);
    if (p521_scalar_is_zero(&work.s)) {
        goto cleanup;
    }
    p521_scalar_negate_ct(&work.negative_s, &work.s);
    p521_scalar_cmov_ct(&work.s, &work.negative_s,
                        (unsigned int)p521_scalar_is_high_ct(&work.s));
    p521_scalar_get_b66(work.candidate, &work.r);
    p521_scalar_get_b66(work.candidate + 66, &work.s);
    /* Only the finished public candidate crosses into variable-time code. */
    ok = p521_ecdsa_verify(ctx, scratch, work.candidate, hash, hashlen,
                           work.sec1, sizeof(work.sec1));
    if (ok) {
        memcpy(signature132, work.candidate, 132);
    }
cleanup:
    p521_memclear(&work, sizeof(work));
    return ok;
}

int p521_ecdsa_sign_message(const p521_context *ctx, p521_scratch *scratch,
                           unsigned char signature132[132],
                           const unsigned char secret66[66],
                           const unsigned char *message, size_t messagelen,
                           const unsigned char *aux32) {
    unsigned char hash[66];
    p521_hash_part part;
    int ok;
    if (signature132 == NULL) {
        return 0;
    }
    memset(signature132, 0, 132);
    if (ctx == NULL || scratch == NULL || secret66 == NULL ||
        (message == NULL && messagelen != 0)) {
        return 0;
    }
    part.data = message;
    part.len = messagelen;
    ok = p521_hash_expand(hash, sizeof(hash), "ecdsa/message", &part, 1);
    if (ok) {
        ok = p521_ecdsa_sign(ctx, scratch, signature132, hash, sizeof(hash), secret66, aux32);
    }
    p521_memclear(hash, sizeof(hash));
    return ok;
}

int p521_ecdsa_verify_message(const p521_context *ctx, p521_scratch *scratch,
                             const unsigned char signature132[132],
                             const unsigned char *message, size_t messagelen,
                             const unsigned char public66[66]) {
    unsigned char hash[66], sec1[67];
    p521_hash_part part;
    int ok;
    if (ctx == NULL || scratch == NULL || signature132 == NULL || public66 == NULL ||
        (message == NULL && messagelen != 0) ||
        !p521_pubkey_to_sec1(ctx, sec1, sizeof(sec1), public66)) {
        return 0;
    }
    part.data = message;
    part.len = messagelen;
    ok = p521_hash_expand(hash, sizeof(hash), "ecdsa/message", &part, 1);
    if (ok) {
        ok = p521_ecdsa_verify(ctx, scratch, signature132, hash, sizeof(hash), sec1, sizeof(sec1));
    }
    p521_memclear(hash, sizeof(hash));
    return ok;
}

#endif
