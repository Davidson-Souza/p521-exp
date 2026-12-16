#ifndef P521_SCALAR_H
#define P521_SCALAR_H

#include <stddef.h>
#include <stdint.h>

/* Canonical integers in [0,n), stored in little-endian radix 2^64 limbs.
 * These routines are variable-time and accept PUBLIC inputs only. All output
 * scalar arguments may alias either input scalar. No routine allocates. */
typedef struct {
    uint64_t d[9];
} p521_scalar;

static void p521_scalar_set_int(p521_scalar *r, unsigned int v);
/* Reject noncanonical encodings, setting r to zero on failure. */
static int p521_scalar_set_b66(p521_scalar *r, const unsigned char b[66]);
static void p521_scalar_get_b66(unsigned char b[66], const p521_scalar *a);
/* The input must be a 521-bit integer (in particular, an x coordinate < p).
 * Since 2^521 < 2*n, reduction needs at most one subtraction. */
static void p521_scalar_reduce_b66(p521_scalar *r, const unsigned char b[66]);
/* SEC1 bits2int, followed by reduction modulo n. A NULL hash is valid only
 * when len is zero. Bytes after the first 66 are never read. */
static void p521_scalar_set_hash(p521_scalar *r, const unsigned char *hash, size_t len);
static int p521_scalar_is_zero(const p521_scalar *a);
static int p521_scalar_equal(const p521_scalar *a, const p521_scalar *b);
static unsigned int p521_scalar_get_bit(const p521_scalar *a, unsigned int bit);
static void p521_scalar_add(p521_scalar *r, const p521_scalar *a, const p521_scalar *b);
static void p521_scalar_negate(p521_scalar *r, const p521_scalar *a);
static void p521_scalar_mul(p521_scalar *r, const p521_scalar *a, const p521_scalar *b);
/* Binary extended GCD for public inputs; inverse(0) is defined as zero. */
static void p521_scalar_inverse_var(p521_scalar *r, const p521_scalar *a);

#endif
