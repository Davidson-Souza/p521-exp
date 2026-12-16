#ifndef P521_BIP32_IMPL_H
#define P521_BIP32_IMPL_H

/* P521-HD v4 (packed.md), not Bitcoin BIP32. The draft-1 envelope in
 * hd.md is updated to version 04 and a 66-byte, explicitly typed key. */
static void p521_hd_write_u32(unsigned char out[4], uint32_t value) {
    out[0] = (unsigned char)(value >> 24);
    out[1] = (unsigned char)(value >> 16);
    out[2] = (unsigned char)(value >> 8);
    out[3] = (unsigned char)value;
}

static uint32_t p521_hd_read_u32(const unsigned char in[4]) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static int p521_hd_metadata_valid(const p521_bip32_metadata *metadata) {
    return metadata->depth != 0 ||
           (metadata->child_index == 0 &&
            (metadata->parent_fingerprint[0] | metadata->parent_fingerprint[1] |
             metadata->parent_fingerprint[2] | metadata->parent_fingerprint[3]) == 0);
}

static int p521_hd_fingerprint(unsigned char out[4], const unsigned char public66[66]) {
    unsigned char id[32];
    p521_hash_part part = {public66, 66};
    if (!p521_hash_expand(id, sizeof(id), "hd/id", &part, 1)) return 0;
    memcpy(out, id, 4);
    return 1;
}

int p521_bip32_master(p521_bip32_private *output, const unsigned char *seed, size_t seedlen) {
    p521_bip32_private child = {0};
    p521_scalar secret;
    unsigned char draw[130];
    p521_hash_part part;
    int ok = 0;
    if (output == NULL || seed == NULL || seedlen < 32 || seedlen > 64) return 0;
    part.data = seed;
    part.len = seedlen;
    if (!p521_hash_expand(draw, sizeof(draw), "hd/master", &part, 1)) goto cleanup;
    p521_scalar_reduce_wide_ct(&secret, draw);
    if (p521_scalar_is_zero(&secret)) goto cleanup;
    p521_scalar_get_b66(child.secret66, &secret);
    memcpy(child.chain64, draw + 66, 64);
    *output = child;
    ok = 1;
cleanup:
    p521_memclear(&secret, sizeof(secret));
    p521_memclear(draw, sizeof(draw));
    p521_memclear(&child, sizeof(child));
    return ok;
}

int p521_bip32_neuter(const p521_context *ctx, p521_bip32_public *output,
                     const p521_bip32_private *parent) {
    p521_bip32_public child = {0};
    if (ctx == NULL || output == NULL || parent == NULL ||
        !p521_hd_metadata_valid(&parent->metadata)) return 0;
    if (!p521_pubkey_create(ctx, child.public66, parent->secret66)) return 0;
    child.metadata = parent->metadata;
    memcpy(child.chain64, parent->chain64, 64);
    *output = child;
    return 1;
}

int p521_bip32_derive_private(const p521_context *ctx, p521_bip32_private *output,
                             const p521_bip32_private *parent, uint32_t index) {
    p521_bip32_private child = {0};
    p521_scalar secret, tweak;
    unsigned char draw[130], public66[66], index4[4];
    p521_hash_part parts[3];
    int ok = 0;
    if (ctx == NULL || output == NULL || parent == NULL ||
        !p521_hd_metadata_valid(&parent->metadata) || parent->metadata.depth == 255) return 0;
    if (!p521_scalar_set_b66_ct(&secret, parent->secret66) ||
        p521_scalar_is_zero(&secret)) goto cleanup;
    /* Even hardened children need the actual, non-normalized parent point
     * for their fingerprint. No private scalar enters public wNAF. */
    if (!p521_pubkey_create(ctx, public66, parent->secret66)) goto cleanup;
    p521_hd_write_u32(index4, index);
    parts[0].data = parent->chain64;
    parts[0].len = 64;
    parts[1].data = (index & P521_BIP32_HARDENED) ? parent->secret66 : public66;
    parts[1].len = 66;
    parts[2].data = index4;
    parts[2].len = 4;
    if (!p521_hash_expand(draw, sizeof(draw),
                          (index & P521_BIP32_HARDENED) ? "hd/hardened" : "hd/normal",
                          parts, 3)) goto cleanup;
    p521_scalar_reduce_wide_ct(&tweak, draw);
    p521_scalar_add_ct(&secret, &secret, &tweak);
    /* A zero tweak is valid; a zero child fails at this exact index. */
    if (p521_scalar_is_zero(&secret)) goto cleanup;
    child.metadata.depth = (unsigned char)(parent->metadata.depth + 1);
    child.metadata.child_index = index;
    if (!p521_hd_fingerprint(child.metadata.parent_fingerprint, public66)) goto cleanup;
    memcpy(child.chain64, draw + 66, 64);
    p521_scalar_get_b66(child.secret66, &secret);
    *output = child;
    ok = 1;
cleanup:
    p521_memclear(&secret, sizeof(secret));
    p521_memclear(&tweak, sizeof(tweak));
    p521_memclear(draw, sizeof(draw));
    p521_memclear(&child, sizeof(child));
    return ok;
}

int p521_bip32_derive_public(const p521_context *ctx, p521_scratch *scratch,
                            p521_bip32_public *output,
                            const p521_bip32_public *parent, uint32_t index) {
    p521_bip32_public child = {0};
    p521_scalar tweak, one;
    p521_ge point, result;
    p521_gej sum;
    unsigned char draw[130], index4[4];
    p521_hash_part parts[3];
    if (ctx == NULL || scratch == NULL || output == NULL || parent == NULL ||
        (index & P521_BIP32_HARDENED) != 0 ||
        !p521_hd_metadata_valid(&parent->metadata) || parent->metadata.depth == 255) return 0;
    if (!p521_ge_packed_parse(&point, parent->public66, &ctx->b)) return 0;
    p521_hd_write_u32(index4, index);
    parts[0].data = parent->chain64;
    parts[0].len = 64;
    parts[1].data = parent->public66;
    parts[1].len = 66;
    parts[2].data = index4;
    parts[2].len = 4;
    if (!p521_hash_expand(draw, sizeof(draw), "hd/normal", parts, 3)) return 0;
    p521_scalar_reduce_wide_ct(&tweak, draw);
    p521_scalar_set_int(&one, 1);
    /* Everything here is public: the xpub determines the tweak and point. */
    p521_ecmult_var(ctx, scratch, &sum, &tweak, &point, &one);
    if (!p521_ge_set_gej_var(&result, &sum)) return 0;
    child.metadata.depth = (unsigned char)(parent->metadata.depth + 1);
    child.metadata.child_index = index;
    if (!p521_hd_fingerprint(child.metadata.parent_fingerprint, parent->public66)) return 0;
    memcpy(child.chain64, draw + 66, 64);
    p521_ge_packed_serialize(child.public66, &result);
    *output = child;
    return 1;
}

static void p521_hd_write_header(unsigned char out[80], unsigned char kind,
                                  const p521_bip32_metadata *metadata,
                                  const unsigned char chain64[64]) {
    memcpy(out, "P521", 4);
    out[4] = 4;
    out[5] = 1;
    out[6] = kind;
    out[7] = metadata->depth;
    memcpy(out + 8, metadata->parent_fingerprint, 4);
    p521_hd_write_u32(out + 12, metadata->child_index);
    memcpy(out + 16, chain64, 64);
}

static int p521_hd_read_header(p521_bip32_metadata *metadata,
                                const unsigned char *input, size_t inputlen,
                                unsigned char kind) {
    if (input == NULL || inputlen != P521_BIP32_SERIALIZED_SIZE ||
        memcmp(input, "P521", 4) != 0 || input[4] != 4 || input[5] != 1 ||
        input[6] != kind) return 0;
    metadata->depth = input[7];
    memcpy(metadata->parent_fingerprint, input + 8, 4);
    metadata->child_index = p521_hd_read_u32(input + 12);
    return p521_hd_metadata_valid(metadata);
}

int p521_bip32_private_serialize(unsigned char output146[146],
                                const p521_bip32_private *node) {
    if (output146 == NULL || node == NULL || !p521_hd_metadata_valid(&node->metadata) ||
        !p521_seckey_verify(node->secret66)) return 0;
    p521_hd_write_header(output146, 0, &node->metadata, node->chain64);
    memcpy(output146 + 80, node->secret66, 66);
    return 1;
}

int p521_bip32_public_serialize(const p521_context *ctx, unsigned char output146[146],
                               const p521_bip32_public *node) {
    p521_ge point;
    if (ctx == NULL || output146 == NULL || node == NULL ||
        !p521_hd_metadata_valid(&node->metadata) ||
        !p521_ge_packed_parse(&point, node->public66, &ctx->b)) return 0;
    p521_hd_write_header(output146, 1, &node->metadata, node->chain64);
    memcpy(output146 + 80, node->public66, 66);
    return 1;
}

int p521_bip32_private_parse(p521_bip32_private *output,
                            const unsigned char *input, size_t inputlen) {
    p521_bip32_private node = {0};
    int ok = 0;
    if (output == NULL || !p521_hd_read_header(&node.metadata, input, inputlen, 0)) return 0;
    if (!p521_seckey_verify(input + 80)) goto cleanup;
    memcpy(node.chain64, input + 16, 64);
    memcpy(node.secret66, input + 80, 66);
    *output = node;
    ok = 1;
cleanup:
    p521_memclear(&node, sizeof(node));
    return ok;
}

int p521_bip32_public_parse(const p521_context *ctx, p521_bip32_public *output,
                           const unsigned char *input, size_t inputlen) {
    p521_bip32_public node = {0};
    p521_ge point;
    if (ctx == NULL || output == NULL ||
        !p521_hd_read_header(&node.metadata, input, inputlen, 1) ||
        !p521_ge_packed_parse(&point, input + 80, &ctx->b)) return 0;
    memcpy(node.chain64, input + 16, 64);
    memcpy(node.public66, input + 80, 66);
    *output = node;
    return 1;
}

#endif
