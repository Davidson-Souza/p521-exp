#ifndef P521_FIELD_H
#define P521_FIELD_H

#include <stdint.h>

/* Internal field values are canonical in [0, 2^521-2]. Only the field
 * implementation writes limbs: the last limb has one fewer bit. */
#ifdef P521_FIELD_29
#define P521_FE_LIMBS 18
#define P521_FE_BITS 29
#define P521_FE_MASK UINT64_C(0x1fffffff)
#define P521_FE_TOP_MASK UINT64_C(0x0fffffff)
typedef uint32_t p521_fe_limb;
typedef uint64_t p521_fe_wide;
#else
#if !defined(__SIZEOF_INT128__)
#error "The 9x58 field backend requires 128-bit integers; select BACKEND=29"
#endif
#define P521_FE_LIMBS 9
#define P521_FE_BITS 58
#define P521_FE_MASK UINT64_C(0x03ffffffffffffff)
#define P521_FE_TOP_MASK UINT64_C(0x01ffffffffffffff)
typedef uint64_t p521_fe_limb;
typedef __uint128_t p521_fe_wide;
#endif

typedef struct {
    p521_fe_limb n[P521_FE_LIMBS];
} p521_fe;

static void p521_fe_clear(p521_fe *r);
static void p521_fe_set_int(p521_fe *r, unsigned int a);
static int p521_fe_set_b66(p521_fe *r, const unsigned char a[66]);
static void p521_fe_get_b66(unsigned char r[66], const p521_fe *a);
static int p521_fe_is_zero(const p521_fe *a);
static int p521_fe_equal(const p521_fe *a, const p521_fe *b);
static int p521_fe_is_odd(const p521_fe *a);
static void p521_fe_add(p521_fe *r, const p521_fe *a, const p521_fe *b);
static void p521_fe_sub(p521_fe *r, const p521_fe *a, const p521_fe *b);
static void p521_fe_negate(p521_fe *r, const p521_fe *a);
static void p521_fe_mul(p521_fe *r, const p521_fe *a, const p521_fe *b);
static void p521_fe_sqr(p521_fe *r, const p521_fe *a);
static void p521_fe_inv(p521_fe *r, const p521_fe *a);
static int p521_fe_sqrt(p521_fe *r, const p521_fe *a);

#endif
