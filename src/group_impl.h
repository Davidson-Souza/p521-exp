#ifndef P521_GROUP_IMPL_H
#define P521_GROUP_IMPL_H

/* Jacobian infinity has Z=0; finite affine points have no infinity encoding.
 * Public formulas favor fewer additions when multiplication and squaring cost
 * nearly the same. See EFD shortw/jacobian-3, dbl-2001-b, madd-2004-hmv, and
 * add-1998-cmo-2: https://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html
 * All functions permit output to alias an input. Exceptional cases are public.
 */
typedef struct { p521_fe x, y; } p521_ge;
typedef struct { p521_fe x, y, z; } p521_gej;
/* Chudnovsky-Jacobian table entries retain Z^2 and Z^3; the accumulator remains
 * ordinary Jacobian. Every writer must refresh the cache before using an entry.
 * Cohen-Miyaji-Ono, sections 2.3 and 3.2.2:
 * https://dspace02.jaist.ac.jp/dspace/bitstream/10119/4458/1/73-53.pdf */
typedef struct { p521_gej p; p521_fe zz, zzz; } p521_gej_cached;

static void p521_gej_cached_update(p521_gej_cached *r) {
    p521_fe_sqr(&r->zz, &r->p.z);
    p521_fe_mul(&r->zzz, &r->zz, &r->p.z);
}

static void p521_gej_clear(p521_gej *r) {
    p521_fe_clear(&r->x);
    p521_fe_clear(&r->y);
    p521_fe_clear(&r->z);
}

static void p521_gej_set_ge(p521_gej *r, const p521_ge *a) {
    r->x = a->x;
    r->y = a->y;
    p521_fe_set_int(&r->z, 1);
}

static void p521_gej_double_var(p521_gej *r, const p521_gej *a) {
    p521_fe delta, gamma, beta, alpha, t, u;
    p521_gej q;
    if (p521_fe_is_zero(&a->z) || p521_fe_is_zero(&a->y)) {
        p521_gej_clear(r);
        return;
    }
    p521_fe_sqr(&delta, &a->z);
    p521_fe_sqr(&gamma, &a->y);
    /* gamma=2Y^2, beta=4XY^2: scaling before multiplication/squaring saves
     * two doublings of field elements. Z'=2YZ replaces the square identity.
     * Total: 4M+4S+12 add/sub, versus dbl-2001-b's 3M+5S+16 add/sub. */
    p521_fe_add(&gamma, &gamma, &gamma);
    p521_fe_mul(&beta, &a->x, &gamma);
    p521_fe_sub(&t, &a->x, &delta);
    p521_fe_add(&u, &a->x, &delta);
    p521_fe_mul(&alpha, &t, &u);
    p521_fe_add(&t, &alpha, &alpha);
    p521_fe_add(&alpha, &t, &alpha);
    p521_fe_add(&beta, &beta, &beta);
    p521_fe_add(&t, &beta, &beta);
    p521_fe_sqr(&q.x, &alpha);
    p521_fe_sub(&q.x, &q.x, &t);
    p521_fe_mul(&q.z, &a->y, &a->z);
    p521_fe_add(&q.z, &q.z, &q.z);
    p521_fe_sub(&t, &beta, &q.x);
    p521_fe_mul(&q.y, &alpha, &t);
    p521_fe_sqr(&gamma, &gamma);
    p521_fe_add(&gamma, &gamma, &gamma);
    p521_fe_sub(&q.y, &q.y, &gamma);
    *r = q;
}

/* madd-2004-hmv: 8M+3S+7 add/sub, instead of 7M+4S+14 add/sub. */
static void p521_gej_add_ge_var(p521_gej *r, const p521_gej *a, const p521_ge *b) {
    p521_fe zz, u, s, h, hh, j, rr, v, t;
    p521_gej q;
    if (p521_fe_is_zero(&a->z)) {
        p521_gej_set_ge(r, b);
        return;
    }
    p521_fe_sqr(&zz, &a->z);
    p521_fe_mul(&u, &b->x, &zz);
    p521_fe_mul(&s, &b->y, &a->z);
    p521_fe_mul(&s, &s, &zz);
    p521_fe_sub(&h, &u, &a->x);
    p521_fe_sub(&rr, &s, &a->y);
    if (p521_fe_is_zero(&h)) {
        if (p521_fe_is_zero(&rr)) {
            p521_gej_double_var(r, a);
        } else {
            p521_gej_clear(r);
        }
        return;
    }
    p521_fe_sqr(&hh, &h);
    p521_fe_mul(&j, &h, &hh);
    p521_fe_mul(&v, &a->x, &hh);
    p521_fe_sqr(&q.x, &rr);
    p521_fe_sub(&q.x, &q.x, &j);
    p521_fe_add(&t, &v, &v);
    p521_fe_sub(&q.x, &q.x, &t);
    p521_fe_sub(&t, &v, &q.x);
    p521_fe_mul(&q.y, &rr, &t);
    p521_fe_mul(&t, &a->y, &j);
    p521_fe_sub(&q.y, &q.y, &t);
    p521_fe_mul(&q.z, &a->z, &h);
    *r = q;
}

/* add-1998-cmo-2 with cached Z2^2,Z2^3: 11M+3S+7 add/sub, rather than
 * add-2007-bl's 11M+5S+13 add/sub. The public sign avoids copying five field
 * elements merely to negate a table entry. It never modifies the cache.
 * r may alias a or b->p; an aliased cached output must then be refreshed. */
static void p521_gej_add_cached_var(p521_gej *r, const p521_gej *a,
                                   const p521_gej_cached *b, int negate) {
    p521_fe z1z1, u1, u2, s1, s2, h, hh, j, rr, v, t;
    p521_gej q;
    if (p521_fe_is_zero(&a->z)) {
        q = b->p;
        if (negate) p521_fe_negate(&q.y, &q.y);
        *r = q;
        return;
    }
    if (p521_fe_is_zero(&b->p.z)) {
        *r = *a;
        return;
    }
    p521_fe_sqr(&z1z1, &a->z);
    p521_fe_mul(&u1, &a->x, &b->zz);
    p521_fe_mul(&u2, &b->p.x, &z1z1);
    p521_fe_mul(&s1, &a->y, &b->zzz);
    p521_fe_mul(&s2, &b->p.y, &a->z);
    p521_fe_mul(&s2, &s2, &z1z1);
    if (negate) p521_fe_negate(&s2, &s2);
    p521_fe_sub(&h, &u2, &u1);
    p521_fe_sub(&rr, &s2, &s1);
    if (p521_fe_is_zero(&h)) {
        if (p521_fe_is_zero(&rr)) {
            p521_gej_double_var(r, a);
        } else {
            p521_gej_clear(r);
        }
        return;
    }
    p521_fe_sqr(&hh, &h);
    p521_fe_mul(&j, &h, &hh);
    p521_fe_mul(&v, &u1, &hh);
    p521_fe_sqr(&q.x, &rr);
    p521_fe_sub(&q.x, &q.x, &j);
    p521_fe_add(&t, &v, &v);
    p521_fe_sub(&q.x, &q.x, &t);
    p521_fe_sub(&t, &v, &q.x);
    p521_fe_mul(&q.y, &rr, &t);
    p521_fe_mul(&t, &s1, &j);
    p521_fe_sub(&q.y, &q.y, &t);
    p521_fe_mul(&t, &a->z, &b->p.z);
    p521_fe_mul(&q.z, &t, &h);
    *r = q;
}

static int p521_ge_set_gej_var(p521_ge *r, const p521_gej *a) {
    p521_fe zi, zz;
    if (p521_fe_is_zero(&a->z)) {
        return 0;
    }
    p521_fe_inv(&zi, &a->z);
    p521_fe_sqr(&zz, &zi);
    p521_fe_mul(&r->x, &a->x, &zz);
    p521_fe_mul(&zz, &zz, &zi);
    p521_fe_mul(&r->y, &a->y, &zz);
    return 1;
}

static void p521_ge_rhs(p521_fe *r, const p521_fe *x, const p521_fe *b) {
    p521_fe t;
    p521_fe_sqr(r, x);
    p521_fe_mul(r, r, x);
    p521_fe_add(&t, x, x);
    p521_fe_add(&t, &t, x);
    p521_fe_sub(r, r, &t);
    p521_fe_add(r, r, b);
}

static int p521_ge_parse(p521_ge *r, const unsigned char *input, size_t len, const p521_fe *b) {
    p521_fe rhs, yy;
    if (input == NULL || !((len == 67 && (input[0] == 2 || input[0] == 3)) || (len == 133 && input[0] == 4))) {
        return 0;
    }
    if (!p521_fe_set_b66(&r->x, input + 1)) {
        return 0;
    }
    p521_ge_rhs(&rhs, &r->x, b);
    if (len == 67) {
        if (!p521_fe_sqrt(&r->y, &rhs)) {
            return 0;
        }
        if (p521_fe_is_odd(&r->y) != (input[0] & 1)) {
            p521_fe_negate(&r->y, &r->y);
        }
        return p521_fe_is_odd(&r->y) == (input[0] & 1);
    }
    if (!p521_fe_set_b66(&r->y, input + 67)) {
        return 0;
    }
    p521_fe_sqr(&yy, &r->y);
    return p521_fe_equal(&yy, &rhs);
}

static void p521_ge_serialize(unsigned char output[133], const p521_ge *a) {
    output[0] = 4;
    p521_fe_get_b66(output + 1, &a->x);
    p521_fe_get_b66(output + 67, &a->y);
}

/* out temporarily contains Jacobian X,Y. All z are nonzero: these are odd
 * multiples <=32767 of a nonzero prime-order point. One inversion per batch.
 */
static void p521_ge_table_batch(p521_ge *out, p521_fe *z, p521_fe *prefix,
                                 size_t count, p521_gej *next, const p521_ge *step) {
    p521_fe inv, zi, zz;
    size_t k;
    for (k = 0; k < count; ++k) {
        out[k].x = next->x;
        out[k].y = next->y;
        z[k] = next->z;
        if (k == 0) {
            prefix[k] = z[k];
        } else {
            p521_fe_mul(&prefix[k], &prefix[k - 1], &z[k]);
        }
        p521_gej_add_ge_var(next, next, step);
    }
    p521_fe_inv(&inv, &prefix[count - 1]);
    for (k = count; k-- > 0;) {
        if (k == 0) {
            zi = inv;
        } else {
            p521_fe_mul(&zi, &inv, &prefix[k - 1]);
            p521_fe_mul(&inv, &inv, &z[k]);
        }
        p521_fe_sqr(&zz, &zi);
        p521_fe_mul(&out[k].x, &out[k].x, &zz);
        p521_fe_mul(&zz, &zz, &zi);
        p521_fe_mul(&out[k].y, &out[k].y, &zz);
    }
}
#endif
