#include "../src/p521.c"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <stdio.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

/* Exact libp521 848ce8e45789d1e3e310203b5d0944752354abce
 * testdata/packed66/hd.txt: seed 00..3f, m, m/7', m/7'/42. */
static const char *const private_vectors[3] = {
    "50353231040100000000000000000000"
    "f0b42fa7a437084c90d76ca955551dcf3fb5fb0119f08dda0762c4b3aff626524b8d2f3bd26e3b243ad29f3a2110eb620e3f73cab13ef68ff50649bacd57d273"
    "00d9bb1e643c48d6073ffa519bca6437526a53a69eac64fa5ad7555ab4d33c6589c4ebd2e06c84a9b975761dde8503cd86c79aeceff1529e98697348f6e795dcf0c4",
    "50353231040100011db56bb080000007"
    "63a6b6f4d21802615bbec0a7365fd06412168381f324589414560df46f847926e9b8c1351200b14192c8974be71ec2bc978ea57fd0beb4076e054a99e5924b9a"
    "00044537eeacd252a9e654d4f7ffc405847eeb64e9db975ac093a74ca054571945b93670000eb76d7c9389a6aad5a5043aa4965fd01b69d26c72a1a1b5c900df77ad",
    "50353231040100021f9973a40000002a"
    "4fa2b5bcb440e52d9db0f1d8dc11e0e072ce678c5d67f592ac6d9519082cef2bbca2831899ab0bd6bd94f7e8fc270853a463afeba37e296a29d883e85c1bea26"
    "00131795a26ff66417761558fd24d63cb9a0159b4f014b9ce18501e9a04ac3ad9f5f6f218cbfd88258e97e7f310628a7fc3189b71b36243dafbb2bc0d180d5d771f1"
};
static const char *const public_vectors[3] = {
    "50353231040101000000000000000000"
    "f0b42fa7a437084c90d76ca955551dcf3fb5fb0119f08dda0762c4b3aff626524b8d2f3bd26e3b243ad29f3a2110eb620e3f73cab13ef68ff50649bacd57d273"
    "81bb0774adb684c41c88cfef41eb944e7235df79a9b41d1945d8b687d17a39fbb727d7f9e7edd18b82e0d6833199f7c70f8d02c20c069daebcefbf6335a72d705fb6",
    "50353231040101011db56bb080000007"
    "63a6b6f4d21802615bbec0a7365fd06412168381f324589414560df46f847926e9b8c1351200b14192c8974be71ec2bc978ea57fd0beb4076e054a99e5924b9a"
    "003422c0389394466c4d30272cf9e13397d96046095622c8365e3211098b94398f1b3c9aeb4e881bc77c3bacffeace79a2c3919765367427bf8e70a679f5106c6d95",
    "50353231040101021f9973a40000002a"
    "4fa2b5bcb440e52d9db0f1d8dc11e0e072ce678c5d67f592ac6d9519082cef2bbca2831899ab0bd6bd94f7e8fc270853a463afeba37e296a29d883e85c1bea26"
    "8164326f176e28df74217bbecf7314b0c722b06f7ec4f93ca78a3a2eaaeacb4e0f7628c64f7cbfe6a13f47cb834f7d85338fc05c346b9249c1315d7ef728f1d1fb7b"
};
static const char *const id_vectors[3] = {
    "1db56bb033ae612614cb8b0158b1a3686c7930d6b3b3875d7852cd781a9d6f8b",
    "1f9973a486e37acb015fbbe6130e336355f178ff3fccc6cf213f0e9367823404",
    "a5256fb27e11fd04364fe4a10c659f1b6e4daba8decf47d008874678344a2bba"
};

static unsigned int hex_digit(char c) {
    CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    return c <= '9' ? (unsigned int)(c - '0') : (unsigned int)(c - 'a' + 10);
}

static void unhex(unsigned char *out, size_t size, const char *hex) {
    size_t i;
    CHECK(strlen(hex) == size * 2);
    for (i = 0; i < size; ++i) out[i] = (unsigned char)((hex_digit(hex[2*i]) << 4) | hex_digit(hex[2*i+1]));
}

static void equal_public(const p521_context *ctx, const p521_bip32_public *a,
                          const p521_bip32_public *b) {
    unsigned char aa[146], bb[146];
    CHECK(p521_bip32_public_serialize(ctx, aa, a));
    CHECK(p521_bip32_public_serialize(ctx, bb, b));
    CHECK(memcmp(aa, bb, sizeof(aa)) == 0);
}

static void test_vectors(const p521_context *ctx, p521_scratch *scratch) {
    unsigned char seed[64], got[146], expected[146], id[32], want_id[32];
    p521_bip32_private nodes[3], parsed_private, alias_private;
    p521_bip32_public pubs[3], parsed_public, derived_public, alias_public;
    p521_hash_part part;
    size_t i;
    for (i = 0; i < sizeof(seed); ++i) seed[i] = (unsigned char)i;
    CHECK(p521_bip32_master(&nodes[0], seed, sizeof(seed)));
    CHECK(p521_bip32_derive_private(ctx, &nodes[1], &nodes[0], P521_BIP32_HARDENED | 7));
    CHECK(p521_bip32_derive_private(ctx, &nodes[2], &nodes[1], 42));
    for (i = 0; i < 3; ++i) {
        CHECK(p521_bip32_private_serialize(got, &nodes[i]));
        unhex(expected, sizeof(expected), private_vectors[i]);
        CHECK(memcmp(got, expected, sizeof(got)) == 0);
        CHECK(p521_bip32_private_parse(&parsed_private, expected, sizeof(expected)));
        CHECK(p521_bip32_private_serialize(got, &parsed_private));
        CHECK(memcmp(got, expected, sizeof(got)) == 0);
        CHECK(p521_bip32_neuter(ctx, &pubs[i], &nodes[i]));
        CHECK(p521_bip32_public_serialize(ctx, got, &pubs[i]));
        unhex(expected, sizeof(expected), public_vectors[i]);
        CHECK(memcmp(got, expected, sizeof(got)) == 0);
        CHECK(p521_bip32_public_parse(ctx, &parsed_public, expected, sizeof(expected)));
        CHECK(p521_bip32_public_serialize(ctx, got, &parsed_public));
        CHECK(memcmp(got, expected, sizeof(got)) == 0);
        part.data = pubs[i].public66;
        part.len = 66;
        CHECK(p521_hash_expand(id, sizeof(id), "hd/id", &part, 1));
        unhex(want_id, sizeof(want_id), id_vectors[i]);
        CHECK(memcmp(id, want_id, sizeof(id)) == 0);
    }
    /* A public envelope can carry a hardened index after neutering. */
    CHECK(pubs[1].metadata.child_index == (P521_BIP32_HARDENED | 7));
    CHECK(p521_bip32_derive_public(ctx, scratch, &derived_public, &pubs[1], 42));
    equal_public(ctx, &derived_public, &pubs[2]);
    alias_private = nodes[0];
    CHECK(p521_bip32_derive_private(ctx, &alias_private, &alias_private, P521_BIP32_HARDENED | 7));
    CHECK(p521_bip32_private_serialize(got, &alias_private));
    unhex(expected, sizeof(expected), private_vectors[1]);
    CHECK(memcmp(got, expected, sizeof(got)) == 0);
    CHECK(p521_bip32_derive_private(ctx, &alias_private, &alias_private, 42));
    CHECK(p521_bip32_private_serialize(got, &alias_private));
    unhex(expected, sizeof(expected), private_vectors[2]);
    CHECK(memcmp(got, expected, sizeof(got)) == 0);
    alias_public = pubs[1];
    CHECK(p521_bip32_derive_public(ctx, scratch, &alias_public, &alias_public, 42));
    equal_public(ctx, &alias_public, &pubs[2]);
    /* The master is odd. Normal derivation must keep its actual sign. */
    CHECK((pubs[0].public66[0] & 0x80) != 0);
    CHECK(p521_bip32_derive_private(ctx, &alias_private, &nodes[0], UINT32_C(0x7fffffff)));
    CHECK(p521_bip32_neuter(ctx, &parsed_public, &alias_private));
    CHECK(p521_bip32_derive_public(ctx, scratch, &derived_public, &pubs[0], UINT32_C(0x7fffffff)));
    equal_public(ctx, &derived_public, &parsed_public);
    CHECK(derived_public.metadata.depth == 1);
    CHECK(derived_public.metadata.child_index == UINT32_C(0x7fffffff));
    unhex(want_id, sizeof(want_id), id_vectors[0]);
    CHECK(memcmp(derived_public.metadata.parent_fingerprint, want_id, 4) == 0);
    /* Index zero and successive normal levels also commute. */
    CHECK(p521_bip32_derive_private(ctx, &alias_private, &alias_private, 0));
    CHECK(p521_bip32_neuter(ctx, &parsed_public, &alias_private));
    CHECK(p521_bip32_derive_public(ctx, scratch, &derived_public, &derived_public, 0));
    equal_public(ctx, &derived_public, &parsed_public);
}

static void reject_private(const unsigned char *input, size_t len) {
    p521_bip32_private node, saved;
    memset(&node, 0xa5, sizeof(node));
    memcpy(&saved, &node, sizeof(saved));
    CHECK(!p521_bip32_private_parse(&node, input, len));
    CHECK(memcmp(&node, &saved, sizeof(node)) == 0);
}

static void reject_public(const p521_context *ctx, const unsigned char *input, size_t len) {
    p521_bip32_public node, saved;
    memset(&node, 0x5a, sizeof(node));
    memcpy(&saved, &node, sizeof(saved));
    CHECK(!p521_bip32_public_parse(ctx, &node, input, len));
    CHECK(memcmp(&node, &saved, sizeof(node)) == 0);
}

static void test_envelope_rejections(const p521_context *ctx) {
    unsigned char priv[146], pub[146], bad[147], encoded[146];
    p521_bip32_private private_node;
    p521_bip32_public public_node;
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *bn = BN_CTX_new();
    BIGNUM *x = BN_new();
    EC_POINT *point;
    size_t i;
    CHECK(group && bn && x);
    point = EC_POINT_new(group);
    CHECK(point);
    unhex(priv, sizeof(priv), private_vectors[0]);
    unhex(pub, sizeof(pub), public_vectors[0]);
    for (i = 0; i < 146; ++i) {
        reject_private(priv, i);
        reject_public(ctx, pub, i);
    }
    memcpy(bad, priv, 146); bad[146] = 0;
    reject_private(bad, sizeof(bad));
    memcpy(bad, pub, 146);
    reject_public(ctx, bad, sizeof(bad));
    reject_private(NULL, 146);
    reject_public(ctx, NULL, 146);
    for (i = 0; i < 7; ++i) {
        memcpy(bad, priv, 146); bad[i] ^= 0x80;
        reject_private(bad, 146);
        memcpy(bad, pub, 146); bad[i] ^= 0x80;
        reject_public(ctx, bad, 146);
    }
    for (i = 0; i < 4; ++i) {
        memcpy(bad, priv, 146); bad[4] = (unsigned char)i;
        reject_private(bad, 146);
        memcpy(bad, pub, 146); bad[4] = (unsigned char)i;
        reject_public(ctx, bad, 146);
    }
    reject_private(pub, sizeof(pub));
    reject_public(ctx, priv, sizeof(priv));
    /* Typed parsers reject the other kind even when its key bytes would
     * also be a valid value of their own kind (the even hardened public). */
    unhex(bad, 146, public_vectors[1]);
    reject_private(bad, 146);
    for (i = 8; i < 16; ++i) {
        memcpy(bad, priv, 146); bad[i] = 1;
        reject_private(bad, 146);
        memcpy(bad, pub, 146); bad[i] = 1;
        reject_public(ctx, bad, 146);
    }
    memcpy(bad, priv, 146); memset(bad + 80, 0, 66);
    reject_private(bad, 146);
    memcpy(bad + 80, p521_order_b66, 66);
    reject_private(bad, 146);
    memcpy(bad, priv, 146); bad[80] |= 0x80;
    reject_private(bad, 146);
    memcpy(bad, pub, 146); bad[80] |= 2;
    reject_public(ctx, bad, 146);
    memcpy(bad, pub, 146); memset(bad + 80, 0xff, 66); bad[80] = 1;
    reject_public(ctx, bad, 146); /* x == p */
    bad[80] = 0x81;
    reject_public(ctx, bad, 146); /* x == p, odd parity */
    /* Independently find a canonical x whose curve RHS is a nonsquare. */
    CHECK(BN_one(x));
    while (EC_POINT_set_compressed_coordinates(group, point, x, 0, bn)) CHECK(BN_add_word(x, 1));
    memcpy(bad, pub, 146);
    CHECK(BN_bn2binpad(x, bad + 80, 66) == 66);
    reject_public(ctx, bad, 146);
    /* All-zero packed public keys ARE valid; zero private keys are not. */
    memcpy(bad, pub, 146); memset(bad + 80, 0, 66);
    CHECK(p521_bip32_public_parse(ctx, &public_node, bad, 146));
    CHECK(p521_bip32_public_serialize(ctx, encoded, &public_node));
    CHECK(memcmp(encoded, bad, 146) == 0);
    /* At positive depth, an index/fingerprint of zero is legitimate. */
    memcpy(bad, priv, 146); bad[7] = 255;
    CHECK(p521_bip32_private_parse(&private_node, bad, 146));
    CHECK(p521_bip32_private_serialize(encoded, &private_node));
    CHECK(memcmp(encoded, bad, 146) == 0);
    memcpy(bad, pub, 146); bad[7] = 255;
    CHECK(p521_bip32_public_parse(ctx, &public_node, bad, 146));
    CHECK(p521_bip32_public_serialize(ctx, encoded, &public_node));
    CHECK(memcmp(encoded, bad, 146) == 0);
    EC_POINT_free(point);
    BN_free(x);
    BN_CTX_free(bn);
    EC_GROUP_free(group);
}

static void test_entry_validation(const p521_context *ctx, p521_scratch *scratch) {
    p521_bip32_private root, priv, saved_priv, output_priv;
    p521_bip32_public pubroot, pub, saved_pub, output_pub;
    unsigned char seed[65], envelope[146], saved_envelope[146];
    size_t len;
    memset(seed, 0x42, sizeof(seed));
    /* Exercise every accepted seed width, without normalizing seed bytes. */
    for (len = 32; len <= 64; ++len) CHECK(p521_bip32_master(&root, seed, len));
    memcpy(&saved_priv, &root, sizeof(root));
    CHECK(!p521_bip32_master(&root, seed, 31));
    CHECK(!p521_bip32_master(&root, seed, 65));
    CHECK(!p521_bip32_master(&root, NULL, 32));
    CHECK(!p521_bip32_master(NULL, seed, 32));
    CHECK(memcmp(&root, &saved_priv, sizeof(root)) == 0);
    CHECK(p521_bip32_neuter(ctx, &pubroot, &root));
    pub = pubroot;
    memcpy(&saved_pub, &pub, sizeof(pub));
    CHECK(!p521_bip32_derive_public(ctx, scratch, &pub, &pub, P521_BIP32_HARDENED));
    CHECK(!p521_bip32_derive_public(ctx, scratch, &pub, &pub, UINT32_MAX));
    CHECK(memcmp(&pub, &saved_pub, sizeof(pub)) == 0);
    /* Check every entry point rejects noncanonical in-memory nodes too. */
    for (len = 0; len < 5; ++len) {
        priv = root;
        pub = pubroot;
        if (len == 0) {
            priv.metadata.parent_fingerprint[0] = 1;
            pub.metadata.parent_fingerprint[0] = 1;
        } else if (len == 1) {
            priv.metadata.child_index = 1;
            pub.metadata.child_index = 1;
        } else if (len == 2) {
            memset(priv.secret66, 0, 66);
            pub.public66[0] |= 2;
        } else if (len == 3) {
            memcpy(priv.secret66, p521_order_b66, 66);
            memset(pub.public66, 0xff, 66); pub.public66[0] = 1;
        } else {
            priv.secret66[0] |= 0x80;
            pub.public66[0] |= 0x40;
        }
        memcpy(&saved_priv, &priv, sizeof(priv));
        memcpy(&saved_pub, &pub, sizeof(pub));
        memset(&output_priv, 0xa5, sizeof(output_priv));
        memset(&output_pub, 0x5a, sizeof(output_pub));
        memset(envelope, 0x3c, sizeof(envelope));
        memcpy(saved_envelope, envelope, sizeof(envelope));
        CHECK(!p521_bip32_private_serialize(envelope, &priv));
        CHECK(memcmp(envelope, saved_envelope, sizeof(envelope)) == 0);
        CHECK(!p521_bip32_public_serialize(ctx, envelope, &pub));
        CHECK(memcmp(envelope, saved_envelope, sizeof(envelope)) == 0);
        CHECK(!p521_bip32_neuter(ctx, &output_pub, &priv));
        CHECK(!p521_bip32_derive_private(ctx, &output_priv, &priv, 0));
        CHECK(!p521_bip32_derive_public(ctx, scratch, &output_pub, &pub, 0));
        CHECK(!p521_bip32_derive_private(ctx, &priv, &priv, P521_BIP32_HARDENED | 3));
        CHECK(!p521_bip32_derive_public(ctx, scratch, &pub, &pub, 0));
        CHECK(memcmp(&priv, &saved_priv, sizeof(priv)) == 0);
        CHECK(memcmp(&pub, &saved_pub, sizeof(pub)) == 0);
        /* Distinct outputs are unchanged as well as aliased parents. */
        memset(&saved_priv, 0xa5, sizeof(saved_priv));
        memset(&saved_pub, 0x5a, sizeof(saved_pub));
        CHECK(memcmp(&output_priv, &saved_priv, sizeof(output_priv)) == 0);
        CHECK(memcmp(&output_pub, &saved_pub, sizeof(output_pub)) == 0);
    }
    priv = root; priv.metadata.depth = 254;
    CHECK(p521_bip32_neuter(ctx, &pub, &priv));
    CHECK(p521_bip32_derive_private(ctx, &priv, &priv, 17));
    CHECK(p521_bip32_derive_public(ctx, scratch, &pub, &pub, 17));
    CHECK(priv.metadata.depth == 255 && pub.metadata.depth == 255);
    CHECK(p521_bip32_neuter(ctx, &output_pub, &priv));
    equal_public(ctx, &pub, &output_pub);
    memcpy(&saved_priv, &priv, sizeof(priv));
    memcpy(&saved_pub, &pub, sizeof(pub));
    CHECK(!p521_bip32_derive_private(ctx, &priv, &priv, 0));
    CHECK(!p521_bip32_derive_private(ctx, &priv, &priv, UINT32_MAX));
    CHECK(!p521_bip32_derive_public(ctx, scratch, &pub, &pub, 0));
    CHECK(memcmp(&priv, &saved_priv, sizeof(priv)) == 0);
    CHECK(memcmp(&pub, &saved_pub, sizeof(pub)) == 0);
    CHECK(!p521_bip32_derive_private(NULL, &priv, &root, 0));
    CHECK(!p521_bip32_derive_private(ctx, NULL, &root, 0));
    CHECK(!p521_bip32_derive_private(ctx, &priv, NULL, 0));
    CHECK(!p521_bip32_derive_public(NULL, scratch, &pub, &pubroot, 0));
    CHECK(!p521_bip32_derive_public(ctx, NULL, &pub, &pubroot, 0));
    CHECK(!p521_bip32_derive_public(ctx, scratch, NULL, &pubroot, 0));
    CHECK(!p521_bip32_derive_public(ctx, scratch, &pub, NULL, 0));
    CHECK(!p521_bip32_neuter(NULL, &pub, &root));
    CHECK(!p521_bip32_neuter(ctx, NULL, &root));
    CHECK(!p521_bip32_neuter(ctx, &pub, NULL));
    CHECK(!p521_bip32_private_serialize(NULL, &root));
    CHECK(!p521_bip32_private_serialize(envelope, NULL));
    CHECK(!p521_bip32_public_serialize(NULL, envelope, &pubroot));
    CHECK(!p521_bip32_public_serialize(ctx, NULL, &pubroot));
    CHECK(!p521_bip32_public_serialize(ctx, envelope, NULL));
    CHECK(!p521_bip32_private_parse(NULL, envelope, 146));
    CHECK(!p521_bip32_public_parse(ctx, NULL, envelope, 146));
    CHECK(!p521_bip32_public_parse(NULL, &pub, envelope, 146));
}

int main(void) {
    p521_context *ctx = p521_context_create();
    p521_scratch *scratch = p521_scratch_create();
    CHECK(ctx && scratch);
    test_vectors(ctx, scratch);
    test_envelope_rejections(ctx);
    test_entry_validation(ctx, scratch);
    p521_scratch_destroy(scratch);
    p521_context_destroy(ctx);
    puts("P521-HD v4 tests passed");
    return 0;
}
