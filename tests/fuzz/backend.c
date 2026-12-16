/* Compile this translation unit separately for each backend. All external
 * production definitions are renamed; internal helpers remain file-local.
 * A new public definition not listed here deliberately causes duplicate-symbol
 * errors when the backend objects are linked, rather than sharing an engine. */
#ifndef FZ_PREFIX
#error "Define FZ_PREFIX as fuzz58_ or fuzz29_"
#endif
#define FZ_JOIN_INNER(a, b) a##b
#define FZ_JOIN(a, b) FZ_JOIN_INNER(a, b)
#define FZ_NS(name) FZ_JOIN(FZ_PREFIX, name)

#define p521_context_preallocated_size FZ_NS(p521_context_preallocated_size)
#define p521_context_preallocated_create FZ_NS(p521_context_preallocated_create)
#define p521_context_create FZ_NS(p521_context_create)
#define p521_context_destroy FZ_NS(p521_context_destroy)
#define p521_scratch_preallocated_size FZ_NS(p521_scratch_preallocated_size)
#define p521_scratch_preallocated_create FZ_NS(p521_scratch_preallocated_create)
#define p521_scratch_create FZ_NS(p521_scratch_create)
#define p521_scratch_destroy FZ_NS(p521_scratch_destroy)
#define p521_ecmult FZ_NS(p521_ecmult)
#define p521_ecdsa_verify FZ_NS(p521_ecdsa_verify)
#define p521_seckey_verify FZ_NS(p521_seckey_verify)
#define p521_pubkey_create FZ_NS(p521_pubkey_create)
#define p521_pubkey_from_sec1 FZ_NS(p521_pubkey_from_sec1)
#define p521_pubkey_to_sec1 FZ_NS(p521_pubkey_to_sec1)
#define p521_hash_expand FZ_NS(p521_hash_expand)
#define p521_schnorr_sign FZ_NS(p521_schnorr_sign)
#define p521_schnorr_verify FZ_NS(p521_schnorr_verify)
#define p521_ecdsa_sign FZ_NS(p521_ecdsa_sign)
#define p521_ecdsa_sign_message FZ_NS(p521_ecdsa_sign_message)
#define p521_ecdsa_verify_message FZ_NS(p521_ecdsa_verify_message)
#define p521_bip32_master FZ_NS(p521_bip32_master)
#define p521_bip32_neuter FZ_NS(p521_bip32_neuter)
#define p521_bip32_derive_private FZ_NS(p521_bip32_derive_private)
#define p521_bip32_derive_public FZ_NS(p521_bip32_derive_public)
#define p521_bip32_private_serialize FZ_NS(p521_bip32_private_serialize)
#define p521_bip32_public_serialize FZ_NS(p521_bip32_public_serialize)
#define p521_bip32_private_parse FZ_NS(p521_bip32_private_parse)
#define p521_bip32_public_parse FZ_NS(p521_bip32_public_parse)
#define p521_ecdh FZ_NS(p521_ecdh)
#define p521_elligatorsquared_encode FZ_NS(p521_elligatorsquared_encode)
#define p521_elligatorsquared_decode FZ_NS(p521_elligatorsquared_decode)
#define p521_elligatorsquared_create FZ_NS(p521_elligatorsquared_create)
#define p521_elligatorsquared_ecdh FZ_NS(p521_elligatorsquared_ecdh)
#define p521_backend_name FZ_NS(p521_backend_name)
#define p521_window_g FZ_NS(p521_window_g)
#define p521_window_p FZ_NS(p521_window_p)

#include "backend.h"
#include "../../src/p521.c"

static int fz_field(unsigned op, int secret_path, unsigned char out[66],
                    const unsigned char a[66], const unsigned char b[66]) {
    p521_fe x, y, r;
    if (op > 5 || !p521_fe_set_b66(&x, a)) {
        return 0;
    }
    if (op <= 2 && !p521_fe_set_b66(&y, b)) {
        return 0;
    }
    if (secret_path) {
        switch (op) {
        case 0: p521_fe_add_ct(&r, &x, &y); break;
        case 1: p521_fe_sub_ct(&r, &x, &y); break;
        case 2: p521_fe_mul_ct(&r, &x, &y); break;
        case 3: p521_fe_sqr_ct(&r, &x); break;
        case 4: p521_fe_inv_ct(&r, &x); break;
        case 5:
            p521_fe_clear(&y);
            p521_fe_sub_ct(&r, &y, &x);
            break;
        default: return 0;
        }
    } else {
        switch (op) {
        case 0: p521_fe_add(&r, &x, &y); break;
        case 1: p521_fe_sub(&r, &x, &y); break;
        case 2: p521_fe_mul(&r, &x, &y); break;
        case 3: p521_fe_sqr(&r, &x); break;
        case 4: p521_fe_inv(&r, &x); break;
        case 5: p521_fe_negate(&r, &x); break;
        default: return 0;
        }
    }
    p521_fe_get_b66(out, &r);
    return 1;
}

static int fz_scalar(unsigned op, int secret_path, unsigned char out[66],
                     const unsigned char a[66], const unsigned char b[66]) {
    p521_scalar x, y, r;
    if (op > 5) {
        return 0;
    }
    /* There is no variable-time full-528-bit reducer. Both paths exercise the
     * real CT wide/hash helpers, never the restricted 521-bit reducer. */
    if (op == 4) {
        p521_scalar_reduce_wide_ct(&r, a);
    } else if (op == 5) {
        p521_scalar_set_hash_ct(&r, a, 66);
    } else if (secret_path) {
        if (!p521_scalar_set_b66_ct(&x, a) ||
            (op <= 1 && !p521_scalar_set_b66_ct(&y, b))) {
            return 0;
        }
        switch (op) {
        case 0: p521_scalar_add_ct(&r, &x, &y); break;
        case 1: p521_scalar_mul_ct(&r, &x, &y); break;
        case 2: p521_scalar_negate_ct(&r, &x); break;
        case 3: p521_scalar_inverse_ct(&r, &x); break;
        default: return 0;
        }
    } else {
        if (!p521_scalar_set_b66(&x, a) ||
            (op <= 1 && !p521_scalar_set_b66(&y, b))) {
            return 0;
        }
        switch (op) {
        case 0: p521_scalar_add(&r, &x, &y); break;
        case 1: p521_scalar_mul(&r, &x, &y); break;
        case 2: p521_scalar_negate(&r, &x); break;
        case 3: p521_scalar_inverse_var(&r, &x); break;
        default: return 0;
        }
    }
    p521_scalar_get_b66(out, &r);
    return 1;
}

static const fz_backend fz_api = {
#if defined(P521_FIELD_29)
    .name = "29",
#else
    .name = "58",
#endif
    .context_preallocated_size = p521_context_preallocated_size,
    .context_preallocated_create = p521_context_preallocated_create,
    .context_create = p521_context_create,
    .context_destroy = p521_context_destroy,
    .scratch_preallocated_size = p521_scratch_preallocated_size,
    .scratch_preallocated_create = p521_scratch_preallocated_create,
    .scratch_create = p521_scratch_create,
    .scratch_destroy = p521_scratch_destroy,
    .ecmult = p521_ecmult,
    .ecdsa_verify = p521_ecdsa_verify,
    .seckey_verify = p521_seckey_verify,
    .pubkey_create = p521_pubkey_create,
    .pubkey_from_sec1 = p521_pubkey_from_sec1,
    .pubkey_to_sec1 = p521_pubkey_to_sec1,
    .hash_expand = p521_hash_expand,
    .schnorr_sign = p521_schnorr_sign,
    .schnorr_verify = p521_schnorr_verify,
    .ecdsa_sign = p521_ecdsa_sign,
    .ecdsa_sign_message = p521_ecdsa_sign_message,
    .ecdsa_verify_message = p521_ecdsa_verify_message,
    .bip32_master = p521_bip32_master,
    .bip32_neuter = p521_bip32_neuter,
    .bip32_derive_private = p521_bip32_derive_private,
    .bip32_derive_public = p521_bip32_derive_public,
    .bip32_private_serialize = p521_bip32_private_serialize,
    .bip32_public_serialize = p521_bip32_public_serialize,
    .bip32_private_parse = p521_bip32_private_parse,
    .bip32_public_parse = p521_bip32_public_parse,
    .ecdh = p521_ecdh,
    .elligatorsquared_encode = p521_elligatorsquared_encode,
    .elligatorsquared_decode = p521_elligatorsquared_decode,
    .elligatorsquared_create = p521_elligatorsquared_create,
    .elligatorsquared_ecdh = p521_elligatorsquared_ecdh,
    .backend_name = p521_backend_name,
    .window_g = p521_window_g,
    .window_p = p521_window_p,
    .field = fz_field,
    .scalar = fz_scalar
};

const fz_backend *FZ_NS(get_backend)(void) {
    return &fz_api;
}
