#include "common.h"
#include "go.h"
#include "openssl.h"

#include <string.h>

/* These are profile oracles, not native OpenSSL implementations of Schnorr,
 * P521-HD, or ElligatorSquared. OpenSSL supplies independent EC/key validation
 * and framed SHAKE primitives; the optional Go oracle implements Schnorr/HD. */
static void cleared(const char *label, const unsigned char *out, size_t len) {
    static const unsigned char zero[197] = {0};
    FZ_CHECK(len <= sizeof(zero));
    fz_equal(label, out, zero, len);
}

static int schnorr_verify_all(fz_instance *bs, size_t count,
                              const unsigned char public66[66],
                              const unsigned char sig[132],
                              const unsigned char *msg, size_t len) {
    int first = -1, go;
    size_t i;
    for (i = 0; i < count; ++i) {
        int ok = bs[i].api->schnorr_verify(bs[i].ctx, bs[i].scratch,
                                         sig, msg, len, public66);
        if (i == 0) first = ok;
        FZ_CHECK(ok == first);
    }
    go = fz_go_schnorr_verify(public66, msg, len, sig);
    if (go != -1) FZ_CHECK(go == first);
    return first;
}

static int schnorr_sign_all(fz_instance *bs, size_t count,
                            unsigned char sig[132], unsigned char public66[66],
                            const unsigned char secret[66],
                            const unsigned char aux[32],
                            const unsigned char *msg, size_t len) {
    unsigned char actual[132], pub[66], go_sig[132];
    int first = -1, go, valid = fz_ossl_pubkey(public66, secret);
    size_t i;
    for (i = 0; i < count; ++i) {
        int ok, pub_ok;
        memset(actual, 0xa5, sizeof(actual));
        ok = bs[i].api->schnorr_sign(bs[i].ctx, bs[i].scratch, actual,
                                    secret, msg, len, aux);
        if (i == 0) {
            first = ok;
            if (ok) memcpy(sig, actual, 132);
        }
        FZ_CHECK(ok == first);
        if (ok) {
            FZ_CHECK(valid);
            fz_equal("Schnorr signature", actual, sig, 132);
        } else {
            cleared("Schnorr failure clears signature", actual, 132);
        }
        pub_ok = bs[i].api->pubkey_create(bs[i].ctx, pub, secret);
        FZ_CHECK(pub_ok == valid);
        if (pub_ok) fz_equal("Schnorr public key", pub, public66, 66);
    }
    if (!valid) FZ_CHECK(!first);
    go = fz_go_schnorr_sign(go_sig, secret, msg, len, aux);
    if (go != -1) {
        FZ_CHECK(go == first);
        if (go) fz_equal("Go Schnorr signature", sig, go_sig, 132);
    }
    if (first) FZ_CHECK(schnorr_verify_all(bs, count, public66, sig, msg, len));
    return first;
}

static size_t mutate_message(unsigned char out[FZ_MAX_INPUT],
                             const unsigned char *msg, size_t len,
                             unsigned offset, unsigned char mask) {
    FZ_CHECK(len < FZ_MAX_INPUT);
    if (len) {
        memcpy(out, msg, len);
        out[offset % len] ^= mask;
        return len;
    }
    out[0] = mask;
    return 1;
}

static void schnorr_sign_case(unsigned flags, fz_input *in,
                               fz_instance *bs, size_t count) {
    unsigned char secret[66], aux[32], sig[132], changed[132], pub[66];
    unsigned char changed_msg[FZ_MAX_INPUT];
    const unsigned char *msg;
    size_t len, changed_len;
    fz_take(in, secret, sizeof(secret));
    fz_take(in, aux, sizeof(aux));
    msg = fz_rest(in, &len);
    fz_key(secret, flags & 1);
    if (!schnorr_sign_all(bs, count, sig, pub, secret, aux, msg, len)) return;
    memcpy(changed, sig, sizeof(changed));
    changed[aux[0] % sizeof(changed)] ^= aux[1];
    /* A zero mask is a deliberate unchanged-input test, not a rejection. */
    {
        int ok = schnorr_verify_all(bs, count, pub, changed, msg, len);
        if (aux[1] == 0) FZ_CHECK(ok);
    }
    changed_len = mutate_message(changed_msg, msg, len,
                                ((unsigned)aux[2] << 8) | aux[3], aux[4]);
    {
        int ok = schnorr_verify_all(bs, count, pub, sig, changed_msg, changed_len);
        if (len && aux[4] == 0) FZ_CHECK(ok);
    }
}

static void schnorr_verify_case(unsigned flags, fz_input *in,
                                 fz_instance *bs, size_t count) {
    unsigned char pub[66], sig[132], controls[132], secret[66];
    unsigned char changed_msg[FZ_MAX_INPUT];
    const unsigned char *msg;
    size_t len;
    fz_take(in, pub, sizeof(pub));
    fz_take(in, sig, sizeof(sig));
    msg = fz_rest(in, &len);
    if (flags & 1) {
        memcpy(secret, pub, 66);
        memcpy(controls, sig, 132);
        fz_key(secret, 1);
        if (!schnorr_sign_all(bs, count, sig, pub, secret, controls, msg, len)) return;
        if (flags & 2) sig[controls[32] % 132] ^= controls[33];
        if (flags & 4) {
            len = mutate_message(changed_msg, msg, len,
                                 ((unsigned)controls[34] << 8) | controls[35],
                                 controls[36]);
            msg = changed_msg;
        }
        if (flags & 8) pub[controls[37] % 66] ^= controls[38];
    }
    (void)schnorr_verify_all(bs, count, pub, sig, msg, len);
}

static void write_u32(unsigned char out[4], uint32_t n) {
    out[0] = (unsigned char)(n >> 24);
    out[1] = (unsigned char)(n >> 16);
    out[2] = (unsigned char)(n >> 8);
    out[3] = (unsigned char)n;
}

static uint32_t read_u32(const unsigned char in[4]) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | in[3];
}

static void metadata_equal(const p521_bip32_metadata *a,
                           const p521_bip32_metadata *b) {
    FZ_CHECK(a->depth == b->depth);
    FZ_CHECK(a->child_index == b->child_index);
    fz_equal("HD parent fingerprint", a->parent_fingerprint,
             b->parent_fingerprint, 4);
}

static void hd_wire(unsigned char out[146], unsigned kind,
                    const p521_bip32_metadata *meta,
                    const unsigned char chain[64], const unsigned char key[66]) {
    memcpy(out, "P521", 4);
    out[4] = 4;
    out[5] = 1;
    out[6] = (unsigned char)kind;
    out[7] = meta->depth;
    memcpy(out + 8, meta->parent_fingerprint, 4);
    write_u32(out + 12, meta->child_index);
    memcpy(out + 16, chain, 64);
    memcpy(out + 80, key, 66);
    if (meta->depth == 0) {
        FZ_CHECK(meta->child_index == 0);
        cleared("HD root fingerprint", meta->parent_fingerprint, 4);
    }
}

/* Compare semantic members and exact envelopes, never successful struct padding. */
static void hd_snapshot(fz_instance *b, unsigned kind,
                        const p521_bip32_private *priv,
                        const p521_bip32_public *pub,
                        unsigned char out[197], unsigned char wire[146]) {
    unsigned char expected[146], point[66], sec1[67], roundtrip[146];
    p521_bip32_private parsed_private;
    p521_bip32_public parsed_public, neutered;
    memset(out, 0, 197);
    out[0] = (unsigned char)kind;
    if (!kind) {
        FZ_CHECK(fz_ossl_pubkey(point, priv->secret66));
        FZ_CHECK(b->api->bip32_neuter(b->ctx, &neutered, priv));
        metadata_equal(&priv->metadata, &neutered.metadata);
        fz_equal("HD neuter chain", priv->chain64, neutered.chain64, 64);
        fz_equal("HD OpenSSL public key", point, neutered.public66, 66);
        memcpy(out + 1, priv->secret66, 66);
        memcpy(out + 67, point, 66);
        memcpy(out + 133, priv->chain64, 64);
        hd_wire(expected, 0, &priv->metadata, priv->chain64, priv->secret66);
        FZ_CHECK(b->api->bip32_private_serialize(wire, priv));
        FZ_CHECK(b->api->bip32_private_parse(&parsed_private, wire, 146));
        FZ_CHECK(b->api->bip32_private_serialize(roundtrip, &parsed_private));
    } else {
        FZ_CHECK(fz_ossl_to_sec1(sec1, sizeof(sec1), pub->public66));
        memcpy(out + 67, pub->public66, 66);
        memcpy(out + 133, pub->chain64, 64);
        hd_wire(expected, 1, &pub->metadata, pub->chain64, pub->public66);
        FZ_CHECK(b->api->bip32_public_serialize(b->ctx, wire, pub));
        FZ_CHECK(b->api->bip32_public_parse(b->ctx, &parsed_public, wire, 146));
        FZ_CHECK(b->api->bip32_public_serialize(b->ctx, roundtrip, &parsed_public));
    }
    fz_equal("HD independent envelope", wire, expected, 146);
    fz_equal("HD envelope roundtrip", wire, roundtrip, 146);
}

static void hd_walk_case(unsigned flags, fz_input *in,
                         fz_instance *bs, size_t count) {
    unsigned char seed[65], output[FZ_MAX_BACKENDS][197], wire[FZ_MAX_BACKENDS][146];
    unsigned char go_output[197], digest[32], master_draw[130], master_key[66];
    p521_bip32_private priv[FZ_MAX_BACKENDS];
    p521_bip32_public pub[FZ_MAX_BACKENDS];
    uint32_t path[4];
    size_t seedlen = fz_u8(in), steps, depth, i;
    unsigned neuter, kind = 0;
    int first = -1, go;
    p521_hash_part part;
    seedlen = (flags & 1) ? 32 + seedlen % 33 : seedlen % 66;
    fz_take(in, seed, seedlen);
    steps = fz_u8(in) % 5;
    for (i = 0; i < steps; ++i) path[i] = fz_u32(in);
    neuter = fz_u8(in);
    neuter = (flags & 2) ? neuter % (steps + 1) : 255;
    for (i = 0; i < count; ++i) {
        p521_bip32_private saved;
        int ok;
        memset(&priv[i], 0xa5, sizeof(priv[i]));
        memcpy(&saved, &priv[i], sizeof(saved));
        ok = bs[i].api->bip32_master(&priv[i], seed, seedlen);
        if (i == 0) first = ok;
        FZ_CHECK(ok == first);
        if (!ok) fz_equal("HD master failure unchanged", &priv[i], &saved, sizeof(saved));
    }
    if (seedlen < 32 || seedlen > 64) FZ_CHECK(!first);
    if (first) {
        part.data = seed;
        part.len = seedlen;
        FZ_CHECK(fz_ossl_expand(master_draw, 130, "hd/master", &part, 1));
        fz_ossl_reduce(master_key, master_draw, 0);
        for (i = 0; i < count; ++i) {
            FZ_CHECK(priv[i].metadata.depth == 0);
            fz_equal("HD independently expanded master key", priv[i].secret66, master_key, 66);
            fz_equal("HD independently expanded master chain", priv[i].chain64, master_draw + 66, 64);
        }
    }
    for (depth = 0; first && depth <= steps; ++depth) {
        if (depth == neuter) {
            for (i = 0; i < count; ++i) {
                FZ_CHECK(bs[i].api->bip32_neuter(bs[i].ctx, &pub[i], &priv[i]));
                metadata_equal(&priv[i].metadata, &pub[i].metadata);
                fz_equal("HD neuter preserves chain", priv[i].chain64, pub[i].chain64, 64);
            }
            kind = 1;
        }
        for (i = 0; i < count; ++i) {
            hd_snapshot(&bs[i], kind, &priv[i], &pub[i], output[i], wire[i]);
            if (i) {
                fz_equal("HD node backends", output[0], output[i], 197);
                fz_equal("HD wire backends", wire[0], wire[i], 146);
            }
        }
        if (depth == steps) break;
        part.data = output[0] + 67;
        part.len = 66;
        FZ_CHECK(fz_ossl_expand(digest, 32, "hd/id", &part, 1));
        for (i = 0; i < count; ++i) {
            unsigned char alias_output[197], alias_wire[146];
            int ok, alias_ok;
            const p521_bip32_metadata *meta;
            if (kind) {
                p521_bip32_public saved, alias, next;
                memcpy(&saved, &pub[i], sizeof(saved));
                memcpy(&alias, &pub[i], sizeof(alias));
                memset(&next, 0xa5, sizeof(next));
                ok = bs[i].api->bip32_derive_public(bs[i].ctx, bs[i].scratch,
                                                   &next, &pub[i], path[depth]);
                alias_ok = bs[i].api->bip32_derive_public(bs[i].ctx, bs[i].scratch,
                                                         &alias, &alias, path[depth]);
                FZ_CHECK(alias_ok == ok);
                if (!ok) {
                    unsigned char untouched[sizeof(next)];
                    memset(untouched, 0xa5, sizeof(untouched));
                    fz_equal("HD public failure unchanged", &next, untouched, sizeof(next));
                    fz_equal("HD public alias failure unchanged", &alias, &saved, sizeof(alias));
                } else {
                    pub[i] = next;
                    hd_snapshot(&bs[i], 1, &priv[i], &alias, alias_output, alias_wire);
                }
                meta = &pub[i].metadata;
            } else {
                p521_bip32_private saved, alias, next;
                memcpy(&saved, &priv[i], sizeof(saved));
                memcpy(&alias, &priv[i], sizeof(alias));
                memset(&next, 0xa5, sizeof(next));
                ok = bs[i].api->bip32_derive_private(bs[i].ctx, &next, &priv[i], path[depth]);
                alias_ok = bs[i].api->bip32_derive_private(bs[i].ctx, &alias, &alias, path[depth]);
                FZ_CHECK(alias_ok == ok);
                if (!ok) {
                    unsigned char untouched[sizeof(next)];
                    memset(untouched, 0xa5, sizeof(untouched));
                    fz_equal("HD private failure unchanged", &next, untouched, sizeof(next));
                    fz_equal("HD private alias failure unchanged", &alias, &saved, sizeof(alias));
                } else {
                    priv[i] = next;
                    hd_snapshot(&bs[i], 0, &alias, &pub[i], alias_output, alias_wire);
                }
                meta = &priv[i].metadata;
            }
            if (i == 0) first = ok;
            FZ_CHECK(ok == first);
            if (kind && (path[depth] & P521_BIP32_HARDENED)) FZ_CHECK(!ok);
            if (ok) {
                FZ_CHECK(meta->depth == depth + 1);
                FZ_CHECK(meta->child_index == path[depth]);
                fz_equal("HD independent parent fingerprint", meta->parent_fingerprint, digest, 4);
                hd_snapshot(&bs[i], kind, &priv[i], &pub[i], output[i], wire[i]);
                fz_equal("HD alias node", alias_output, output[i], 197);
                fz_equal("HD alias envelope", alias_wire, wire[i], 146);
            }
        }
    }
    go = fz_go_hd(go_output, seed, seedlen, path, steps, (unsigned char)neuter);
    if (go != -1) {
        FZ_CHECK(go == first);
        if (go) fz_equal("Go HD node", output[0], go_output, 197);
    }
}

static void hd_envelope_case(unsigned flags, fz_input *in,
                             fz_instance *bs, size_t count) {
    unsigned char raw[147], wire[146], baseline[146], snapshot[197], key[66], sec1[67];
    p521_bip32_metadata expected;
    size_t len, i;
    const unsigned char *input = fz_rest(in, &len);
    unsigned kind = !!(flags & 1);
    int admission, first = -1;
    if (len > sizeof(raw)) len = sizeof(raw);
    memset(raw, 0, sizeof(raw));
    if (len) memcpy(raw, input, len);
    admission = len == 146 && memcmp(raw, "P521", 4) == 0 &&
                raw[4] == 4 && raw[5] == 1 && raw[6] == kind;
    if (admission && raw[7] == 0) {
        for (i = 8; i < 16; ++i) if (raw[i] != 0) admission = 0;
    }
    if (admission) {
        admission = kind ? fz_ossl_to_sec1(sec1, sizeof(sec1), raw + 80)
                         : fz_ossl_pubkey(key, raw + 80);
    }
    expected.depth = raw[7];
    memcpy(expected.parent_fingerprint, raw + 8, 4);
    expected.child_index = read_u32(raw + 12);
    for (i = 0; i < count; ++i) {
        p521_bip32_private priv, saved_priv;
        p521_bip32_public pub, saved_pub;
        int ok;
        memset(&priv, 0xa5, sizeof(priv));
        memset(&pub, 0x5a, sizeof(pub));
        memcpy(&saved_priv, &priv, sizeof(priv));
        memcpy(&saved_pub, &pub, sizeof(pub));
        ok = kind ? bs[i].api->bip32_public_parse(bs[i].ctx, &pub, raw, len)
                  : bs[i].api->bip32_private_parse(&priv, raw, len);
        if (i == 0) first = ok;
        FZ_CHECK(ok == first);
        FZ_CHECK(ok == admission);
        if (!ok) {
            if (kind) fz_equal("HD parse public unchanged", &pub, &saved_pub, sizeof(pub));
            else fz_equal("HD parse private unchanged", &priv, &saved_priv, sizeof(priv));
            continue;
        }
        metadata_equal(kind ? &pub.metadata : &priv.metadata, &expected);
        hd_snapshot(&bs[i], kind, &priv, &pub, snapshot, wire);
        fz_equal("HD canonical parsed envelope", wire, raw, 146);
        if (i == 0) memcpy(baseline, wire, 146);
        else fz_equal("HD parsed backends", wire, baseline, 146);
    }
}

static void elligator_decode_case(fz_input *in, fz_instance *bs, size_t count) {
    unsigned char repr[132], changed[132], point[66], baseline[66], padded[66], sec1[67];
    size_t i;
    fz_take(in, repr, sizeof(repr));
    memcpy(changed, repr, sizeof(changed));
    changed[0] ^= 254;
    changed[66] ^= 254;
    /* The mapping itself is C-backend differential coverage, not an OpenSSL
     * Elligator oracle. Independent EC validation checks every decoded key. */
    for (i = 0; i < count; ++i) {
        FZ_CHECK(bs[i].api->elligatorsquared_decode(bs[i].ctx, point, repr));
        FZ_CHECK(fz_ossl_to_sec1(sec1, sizeof(sec1), point));
        if (i == 0) memcpy(baseline, point, 66);
        else fz_equal("Elligator decoded backends", point, baseline, 66);
        FZ_CHECK(bs[i].api->elligatorsquared_decode(bs[i].ctx, padded, changed));
        fz_equal("Elligator padding leaves point unchanged", point, padded, 66);
    }
}

static int elligator_kdf(unsigned char out[64], const unsigned char secret[66],
                         const unsigned char peer_public[66],
                         const unsigned char ours[132], const unsigned char theirs[132]) {
    unsigned char shared[66];
    p521_hash_part parts[3];
    int order;
    if (!fz_ossl_shared(shared, secret, peer_public)) return 0;
    order = memcmp(ours, theirs, 132);
    parts[0].data = order <= 0 ? ours : theirs;
    parts[1].data = order <= 0 ? theirs : ours;
    parts[0].len = parts[1].len = 132;
    parts[2].data = shared;
    parts[2].len = 66;
    FZ_CHECK(fz_ossl_expand(out, 64, "elligatorsquared/ecdh", parts, 3));
    return 1;
}

static void elligator_exchange(fz_instance *bs, size_t count,
                               const unsigned char secret[66], const unsigned char peer_secret[66],
                               const unsigned char public66[66], const unsigned char peer_public[66],
                               const unsigned char ours[132], const unsigned char theirs[132]) {
    unsigned char expected[64], actual[64], reciprocal[64], padded[132], changed[64];
    unsigned char wrong[132], wrong_public[66];
    size_t i;
    int wrong_matches;
    FZ_CHECK(elligator_kdf(expected, secret, peer_public, ours, theirs));
    memcpy(padded, ours, 132);
    padded[0] ^= 2;
    FZ_CHECK(elligator_kdf(changed, secret, peer_public, padded, theirs));
    /* Unlike spare bits, a low field bit changes the representative's value.
     * Decode it before deciding whether it is actually a wrong own key. */
    memcpy(wrong, ours, 132);
    wrong[131] ^= 1;
    FZ_CHECK(bs[0].api->elligatorsquared_decode(bs[0].ctx, wrong_public, wrong));
    wrong_matches = memcmp(wrong_public, public66, 66) == 0;
    for (i = 0; i < count; ++i) {
        int ok;
        unsigned char decoded[66], wrong_expected[64];
        memset(actual, 0xa5, sizeof(actual));
        FZ_CHECK(bs[i].api->elligatorsquared_ecdh(bs[i].ctx, actual, secret, ours, theirs));
        fz_equal("Elligator composed EC/SHAKE KDF oracle", actual, expected, 64);
        FZ_CHECK(bs[i].api->elligatorsquared_ecdh(bs[i].ctx, reciprocal, peer_secret, theirs, ours));
        fz_equal("Elligator reciprocal exchange", actual, reciprocal, 64);
        FZ_CHECK(bs[i].api->elligatorsquared_decode(bs[i].ctx, decoded, padded));
        fz_equal("Elligator own padded point", decoded, public66, 66);
        FZ_CHECK(bs[i].api->elligatorsquared_ecdh(bs[i].ctx, actual, secret, padded, theirs));
        fz_equal("Elligator padding-bound transcript oracle", actual, changed, 64);
        FZ_CHECK(bs[i].api->elligatorsquared_ecdh(bs[i].ctx, reciprocal, peer_secret, theirs, padded));
        fz_equal("Elligator padded reciprocal exchange", actual, reciprocal, 64);
        FZ_CHECK(bs[i].api->elligatorsquared_decode(bs[i].ctx, decoded, wrong));
        fz_equal("Elligator mutated own point backends", decoded, wrong_public, 66);
        memset(actual, 0xa5, sizeof(actual));
        ok = bs[i].api->elligatorsquared_ecdh(bs[i].ctx, actual, secret, wrong, theirs);
        FZ_CHECK(ok == wrong_matches);
        if (!ok) cleared("Elligator wrong-own failure clears", actual, 64);
        else {
            FZ_CHECK(elligator_kdf(wrong_expected, secret, peer_public, wrong, theirs));
            fz_equal("Elligator alternate own transcript", actual, wrong_expected, 64);
        }
    }
}

static void elligator_encode_case(unsigned flags, fz_input *in,
                                  fz_instance *bs, size_t count) {
    unsigned char secret[66], random[32], peer_secret[66], peer_random[32];
    unsigned char public66[66], peer_public[66], encode_public[66];
    unsigned char ours[132] = {0}, theirs[132] = {0}, encoded[132] = {0};
    unsigned char actual[132], decoded[66], shared[64], sec1[67];
    int valid, encode_valid, first = -1, peer_first = -1, encode_first = -1;
    size_t i;
    fz_take(in, secret, sizeof(secret));
    fz_take(in, random, sizeof(random));
    fz_take(in, peer_secret, sizeof(peer_secret));
    fz_take(in, peer_random, sizeof(peer_random));
    fz_key(secret, flags & 1);
    fz_key(peer_secret, 1);
    valid = fz_ossl_pubkey(public66, secret);
    FZ_CHECK(fz_ossl_pubkey(peer_public, peer_secret));
    /* Invalid secrets still exercise encode's independent packed-key admission. */
    memcpy(encode_public, valid ? public66 : secret, 66);
    encode_valid = fz_ossl_to_sec1(sec1, sizeof(sec1), encode_public);
    for (i = 0; i < count; ++i) {
        int ok;
        memset(actual, 0xa5, sizeof(actual));
        ok = bs[i].api->elligatorsquared_create(bs[i].ctx, actual, secret, random);
        if (i == 0) {
            first = ok;
            if (ok) memcpy(ours, actual, 132);
        }
        FZ_CHECK(ok == first);
        if (!valid) FZ_CHECK(!ok);
        if (ok) {
            fz_equal("Elligator create backends", actual, ours, 132);
            FZ_CHECK(bs[i].api->elligatorsquared_decode(bs[i].ctx, decoded, actual));
            fz_equal("Elligator create roundtrip", decoded, public66, 66);
        } else cleared("Elligator create failure clears", actual, 132);
        memset(actual, 0xa5, sizeof(actual));
        ok = bs[i].api->elligatorsquared_encode(bs[i].ctx, actual, encode_public, random);
        if (i == 0) {
            encode_first = ok;
            if (ok) memcpy(encoded, actual, 132);
        }
        FZ_CHECK(ok == encode_first);
        if (!encode_valid) FZ_CHECK(!ok);
        if (valid) FZ_CHECK(ok == first);
        if (ok) {
            fz_equal("Elligator encode backends", actual, encoded, 132);
            if (valid) fz_equal("Elligator create versus encode", actual, ours, 132);
            FZ_CHECK(bs[i].api->elligatorsquared_decode(bs[i].ctx, decoded, actual));
            fz_equal("Elligator encode roundtrip", decoded, encode_public, 66);
        } else cleared("Elligator encode failure clears", actual, 132);
        memset(actual, 0xa5, sizeof(actual));
        ok = bs[i].api->elligatorsquared_create(bs[i].ctx, actual, peer_secret, peer_random);
        if (i == 0) {
            peer_first = ok;
            if (ok) memcpy(theirs, actual, 132);
        }
        FZ_CHECK(ok == peer_first);
        if (ok) {
            fz_equal("Elligator peer create backends", actual, theirs, 132);
            FZ_CHECK(bs[i].api->elligatorsquared_decode(bs[i].ctx, decoded, actual));
            fz_equal("Elligator peer roundtrip", decoded, peer_public, 66);
        } else cleared("Elligator peer failure clears", actual, 132);
    }
    if (!(flags & 2)) return;
    if (first && peer_first) {
        elligator_exchange(bs, count, secret, peer_secret, public66, peer_public, ours, theirs);
    } else if (!valid) {
        for (i = 0; i < count; ++i) {
            memset(shared, 0xa5, sizeof(shared));
            FZ_CHECK(!bs[i].api->elligatorsquared_ecdh(bs[i].ctx, shared, secret, ours, theirs));
            cleared("Elligator invalid secret exchange clears", shared, 64);
        }
    }
}

void fz_profiles(unsigned operation, unsigned flags, fz_input *in,
                 fz_instance *backends, size_t count) {
    FZ_CHECK(count != 0 && count <= FZ_MAX_BACKENDS);
    switch (operation) {
        case 8: schnorr_sign_case(flags, in, backends, count); break;
        case 9: schnorr_verify_case(flags, in, backends, count); break;
        case 10: hd_walk_case(flags, in, backends, count); break;
        case 11: hd_envelope_case(flags, in, backends, count); break;
        case 12: elligator_decode_case(in, backends, count); break;
        case 13: elligator_encode_case(flags, in, backends, count); break;
        default: FZ_CHECK(0); break;
    }
}
