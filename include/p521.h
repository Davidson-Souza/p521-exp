#ifndef P521_H
#define P521_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Experimental P-521. Verification/ecmult are variable-time PUBLIC-DATA
 * operations. Secret-key APIs use a separate fixed-schedule arithmetic path;
 * this implementation has not received an independent side-channel audit.
 * Scalars are canonical 66-byte big-endian integers modulo the group order.
 * No heap allocation occurs outside the explicitly named create functions.
 * Unless stated otherwise, input/output buffers must not overlap. */
typedef struct p521_context_struct p521_context;
typedef struct p521_scratch_struct p521_scratch;

/* Preallocated storage must be aligned for uint64_t and remain live until the
 * last use. Contexts are immutable after creation and shareable across threads;
 * each concurrent operation requires its own scratch space. */
size_t p521_context_preallocated_size(void);
p521_context *p521_context_preallocated_create(void *memory, size_t size);
p521_context *p521_context_create(void);
void p521_context_destroy(p521_context *ctx);
size_t p521_scratch_preallocated_size(void);
p521_scratch *p521_scratch_preallocated_create(void *memory, size_t size);
p521_scratch *p521_scratch_create(void);
void p521_scratch_destroy(p521_scratch *scratch);

/* Compute a*G + b*P. Returns 0 on invalid arguments/encoding, 1 on success.
 * This function must never receive secret scalars.
 * Output is 133-byte uncompressed SEC1, or 133 zero bytes for infinity.
 * Zero scalars are allowed. Input P must be a finite on-curve point.
 * Output is unspecified on failure. Inputs and output must not overlap. */
int p521_ecmult(const p521_context *ctx, p521_scratch *scratch,
               unsigned char output133[133], const unsigned char a66[66],
               const unsigned char *point, size_t pointlen,
               const unsigned char b66[66]);

/* Verify raw ECDSA r||s (132 bytes). Hash bytes are truncated to their leftmost
 * 521 bits per SEC1. Both low and high s are accepted; r,s must be in [1,n).
 * Returns 1 only for a valid signature. A NULL hash is permitted only at len 0.
 * No hashing or DER parsing is performed by this function. */
int p521_ecdsa_verify(const p521_context *ctx, p521_scratch *scratch,
                      const unsigned char signature132[132],
                      const unsigned char *hash, size_t hashlen,
                      const unsigned char *point, size_t pointlen);

/* libp521/v4 packed points: x in 66 big-endian bytes, y parity in bit 7
 * of byte 0. Bits 1..6 of byte 0 must be zero. Infinity is not encodable.
 * All-zero packed bytes are a VALID finite point, not a failure sentinel. */
int p521_seckey_verify(const unsigned char secret66[66]);
int p521_pubkey_create(const p521_context *ctx, unsigned char public66[66],
                      const unsigned char secret66[66]);
int p521_pubkey_from_sec1(const p521_context *ctx, unsigned char public66[66],
                         const unsigned char *sec1, size_t sec1len);
/* outputlen must be exactly 67 (compressed) or 133 (uncompressed). */
int p521_pubkey_to_sec1(const p521_context *ctx, unsigned char *output,
                       size_t outputlen, const unsigned char public66[66]);

typedef struct {
    const unsigned char *data;
    size_t len;
} p521_hash_part;
/* SHAKE256(F("libp521/v4") || F("SHAKE256") || F(tag) || U64(outlen)
 *          || F(parts[0]) || ...). F prefixes U64 big-endian byte lengths.
 * A NULL data/output pointer is allowed only for zero length. Output may
 * overlap input bytes: all fields are absorbed before any output is written. */
int p521_hash_expand(unsigned char *output, size_t outputlen, const char *tag,
                     const p521_hash_part *parts, size_t count);

/* Schnorr is byte-compatible with libp521/v4: packed R || scalar s.
 * Message bytes are not prehashed. NULL aux32 means 32 zero bytes.
 * Signing self-verifies before returning; failure clears signature132. */
int p521_schnorr_sign(const p521_context *ctx, p521_scratch *scratch,
                     unsigned char signature132[132], const unsigned char secret66[66],
                     const unsigned char *message, size_t messagelen,
                     const unsigned char *aux32);
int p521_schnorr_verify(const p521_context *ctx, p521_scratch *scratch,
                       const unsigned char signature132[132],
                       const unsigned char *message, size_t messagelen,
                       const unsigned char public66[66]);

/* ECDSA signs the same SEC1 hash convention as p521_ecdsa_verify.
 * Nonces use libp521/v4 framing with ecdsa/aux and ecdsa/nonce tags,
 * not RFC6979. Signatures use low s; the verifier accepts both forms.
 * NULL aux32 means zero; signing self-verifies and clears output on failure.
 * The message APIs hash with D(66,"ecdsa/message",message). */
int p521_ecdsa_sign(const p521_context *ctx, p521_scratch *scratch,
                   unsigned char signature132[132], const unsigned char *hash,
                   size_t hashlen, const unsigned char secret66[66],
                   const unsigned char *aux32);
int p521_ecdsa_sign_message(const p521_context *ctx, p521_scratch *scratch,
                           unsigned char signature132[132],
                           const unsigned char secret66[66],
                           const unsigned char *message, size_t messagelen,
                           const unsigned char *aux32);
int p521_ecdsa_verify_message(const p521_context *ctx, p521_scratch *scratch,
                             const unsigned char signature132[132],
                             const unsigned char *message, size_t messagelen,
                             const unsigned char public66[66]);

/* P521-HD v4, not Bitcoin BIP32's secp256k1/HMAC/Base58 wire format.
 * Distinct node types prevent hardened derivation from a public node.
 * Root metadata is zero. Derivation fails at exactly the requested index;
 * zero/infinity children and depth overflow are errors, never skipped. */
#define P521_BIP32_HARDENED UINT32_C(0x80000000)
#define P521_BIP32_SERIALIZED_SIZE 146
typedef struct {
    unsigned char depth;
    unsigned char parent_fingerprint[4];
    uint32_t child_index;
} p521_bip32_metadata;
typedef struct {
    p521_bip32_metadata metadata;
    unsigned char chain64[64];
    unsigned char secret66[66];
} p521_bip32_private;
typedef struct {
    p521_bip32_metadata metadata;
    unsigned char chain64[64];
    unsigned char public66[66];
} p521_bip32_public;
int p521_bip32_master(p521_bip32_private *output, const unsigned char *seed, size_t seedlen);
int p521_bip32_neuter(const p521_context *ctx, p521_bip32_public *output,
                     const p521_bip32_private *parent);
/* Derivation permits output == parent; failure leaves output unchanged. */
int p521_bip32_derive_private(const p521_context *ctx, p521_bip32_private *output,
                             const p521_bip32_private *parent, uint32_t index);
int p521_bip32_derive_public(const p521_context *ctx, p521_scratch *scratch,
                            p521_bip32_public *output,
                            const p521_bip32_public *parent, uint32_t index);
int p521_bip32_private_serialize(unsigned char output146[146],
                                const p521_bip32_private *node);
int p521_bip32_public_serialize(const p521_context *ctx, unsigned char output146[146],
                               const p521_bip32_public *node);
int p521_bip32_private_parse(p521_bip32_private *output,
                            const unsigned char *input, size_t inputlen);
int p521_bip32_public_parse(const p521_context *ctx, p521_bip32_public *output,
                           const unsigned char *input, size_t inputlen);

/* D(64,"ecdh/shared",C(secret*peer)). Validates the packed peer before
 * secret multiplication; failure clears output64. */
int p521_ecdh(const p521_context *ctx, unsigned char output64[64],
              const unsigned char secret66[66], const unsigned char peer66[66]);

/* ElligatorSquared uses two SSWU (Z=-4) field representatives, 132 bytes,
 * not secp256k1's ElligatorSwift wire format. rand32 must be fresh CSPRNG
 * entropy; it seeds the framed SHAKE rejection sampler. Encoding is
 * variable-time on public points and randomness, never on secret scalars.
 * Encode/create allow at most 4096 rejection attempts and clear output on
 * failure. Decode is total for every 132-byte string: spare bits are padding,
 * p maps to 0, and an infinity sum maps to the first SSWU point. */
int p521_elligatorsquared_encode(const p521_context *ctx, unsigned char output132[132],
                                const unsigned char public66[66],
                                const unsigned char rand32[32]);
int p521_elligatorsquared_decode(const p521_context *ctx, unsigned char public66[66],
                                const unsigned char input132[132]);
int p521_elligatorsquared_create(const p521_context *ctx, unsigned char output132[132],
                                const unsigned char secret66[66],
                                const unsigned char rand32[32]);
/* Validates that our132 encodes secret*G. Hashes both representatives in
 * lexicographic order and C(shared), using tag "elligatorsquared/ecdh",
 * into 64 bytes. Both parties obtain the same output; failures clear it. */
int p521_elligatorsquared_ecdh(const p521_context *ctx, unsigned char output64[64],
                              const unsigned char secret66[66],
                              const unsigned char our132[132],
                              const unsigned char peer132[132]);

const char *p521_backend_name(void);
unsigned int p521_window_g(void);
unsigned int p521_window_p(void);

#ifdef __cplusplus
}
#endif
#endif
