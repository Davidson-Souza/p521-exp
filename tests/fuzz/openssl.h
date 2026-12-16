#ifndef P521_FUZZ_OPENSSL_H
#define P521_FUZZ_OPENSSL_H

#include "../../include/p521.h"

/* Requires OpenSSL >= 3.2 and an EC provider exposing RFC6979 nonce-type=1.
 * Returns 0 only for invalid cryptographic input; infrastructure errors abort.
 * The oracle never calls production p521 functions. */
void fz_ossl_init(void);
void fz_ossl_cleanup(void);
void fz_ossl_reduce(unsigned char out66[66], const unsigned char in66[66], int field);
int fz_ossl_field(unsigned op, unsigned char out66[66], const unsigned char a66[66], const unsigned char b66[66]);
int fz_ossl_scalar(unsigned op, unsigned char out66[66], const unsigned char a66[66], const unsigned char b66[66]);
int fz_ossl_pubkey(unsigned char packed66[66], const unsigned char secret66[66]);
int fz_ossl_from_sec1(unsigned char packed66[66], const unsigned char *point, size_t len);
int fz_ossl_to_sec1(unsigned char *out, size_t outlen, const unsigned char packed66[66]);
int fz_ossl_ecmult(unsigned char out133[133], const unsigned char a66[66], const unsigned char *point, size_t pointlen, const unsigned char b66[66]);
int fz_ossl_expand(unsigned char *out, size_t outlen, const char *tag, const p521_hash_part *parts, size_t count);
int fz_ossl_ecdsa_verify(const unsigned char sig132[132], const unsigned char *hash, size_t hashlen, const unsigned char *sec1, size_t sec1len);
/* Composed v4 SHAKE nonce-profile oracle, not native OpenSSL signing. */
int fz_ossl_ecdsa_sign(unsigned char sig132[132], const unsigned char d66[66], const unsigned char *hash, size_t hashlen, const unsigned char aux32[32]);
int fz_ossl_ecdsa_native_sign(unsigned char sig132[132], unsigned char digest64[64], const unsigned char d66[66], const unsigned char *message, size_t len);
/* EVP ECDH yields raw x. The library-specific KDF is independently composed
 * from that primitive, a checked EC full shared point, and framed SHAKE256. */
int fz_ossl_ecdh(unsigned char out64[64], const unsigned char secret66[66], const unsigned char peer66[66]);
int fz_ossl_shared(unsigned char packed66[66], const unsigned char secret66[66], const unsigned char peer66[66]);

#endif
