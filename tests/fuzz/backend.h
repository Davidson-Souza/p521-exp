#ifndef P521_FUZZ_BACKEND_H
#define P521_FUZZ_BACKEND_H

#include "../../include/p521.h"

/* Function types stay identical to the public API in every compiled backend. */
typedef struct fz_backend {
    const char *name;
    __typeof__(p521_context_preallocated_size) *context_preallocated_size;
    __typeof__(p521_context_preallocated_create) *context_preallocated_create;
    __typeof__(p521_context_create) *context_create;
    __typeof__(p521_context_destroy) *context_destroy;
    __typeof__(p521_scratch_preallocated_size) *scratch_preallocated_size;
    __typeof__(p521_scratch_preallocated_create) *scratch_preallocated_create;
    __typeof__(p521_scratch_create) *scratch_create;
    __typeof__(p521_scratch_destroy) *scratch_destroy;
    __typeof__(p521_ecmult) *ecmult;
    __typeof__(p521_ecdsa_verify) *ecdsa_verify;
    __typeof__(p521_seckey_verify) *seckey_verify;
    __typeof__(p521_pubkey_create) *pubkey_create;
    __typeof__(p521_pubkey_from_sec1) *pubkey_from_sec1;
    __typeof__(p521_pubkey_to_sec1) *pubkey_to_sec1;
    __typeof__(p521_hash_expand) *hash_expand;
    __typeof__(p521_schnorr_sign) *schnorr_sign;
    __typeof__(p521_schnorr_verify) *schnorr_verify;
    __typeof__(p521_ecdsa_sign) *ecdsa_sign;
    __typeof__(p521_ecdsa_sign_message) *ecdsa_sign_message;
    __typeof__(p521_ecdsa_verify_message) *ecdsa_verify_message;
    __typeof__(p521_bip32_master) *bip32_master;
    __typeof__(p521_bip32_neuter) *bip32_neuter;
    __typeof__(p521_bip32_derive_private) *bip32_derive_private;
    __typeof__(p521_bip32_derive_public) *bip32_derive_public;
    __typeof__(p521_bip32_private_serialize) *bip32_private_serialize;
    __typeof__(p521_bip32_public_serialize) *bip32_public_serialize;
    __typeof__(p521_bip32_private_parse) *bip32_private_parse;
    __typeof__(p521_bip32_public_parse) *bip32_public_parse;
    __typeof__(p521_ecdh) *ecdh;
    __typeof__(p521_elligatorsquared_encode) *elligatorsquared_encode;
    __typeof__(p521_elligatorsquared_decode) *elligatorsquared_decode;
    __typeof__(p521_elligatorsquared_create) *elligatorsquared_create;
    __typeof__(p521_elligatorsquared_ecdh) *elligatorsquared_ecdh;
    __typeof__(p521_backend_name) *backend_name;
    __typeof__(p521_window_g) *window_g;
    __typeof__(p521_window_p) *window_p;

    /* Field: add, sub, mul, square, inverse, negate. Inputs must be < p.
     * Scalar: add, mul, negate, inverse, full-width reduction, SEC1 hash.
     * Normal scalar inputs must be < n; wide/hash accept all 528 bits.
     * Unary operations ignore b. Inverse(0) = 0. Return 0 on invalid input,
     * otherwise 1 with a canonical 66-byte result. */
    int (*field)(unsigned op, int secret_path, unsigned char out[66],
                 const unsigned char a[66], const unsigned char b[66]);
    int (*scalar)(unsigned op, int secret_path, unsigned char out[66],
                  const unsigned char a[66], const unsigned char b[66]);
} fz_backend;

const fz_backend *fuzz58_get_backend(void);
const fz_backend *fuzz29_get_backend(void);

#endif
