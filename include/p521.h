#ifndef P521_H
#define P521_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Experimental, variable-time PUBLIC-DATA arithmetic. Never pass secrets.
 * Scalars are canonical 66-byte big-endian integers modulo the group order.
 * Points use SEC1 compressed (67 bytes) or uncompressed (133 bytes) encoding.
 * No heap allocation occurs outside the explicitly named create functions.
 */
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

const char *p521_backend_name(void);
unsigned int p521_window_g(void);
unsigned int p521_window_p(void);

#ifdef __cplusplus
}
#endif
#endif
