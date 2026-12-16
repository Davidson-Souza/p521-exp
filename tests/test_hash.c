#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

#include "../src/p521.c"

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #c); \
    abort(); \
} } while (0)

static size_t unhex(unsigned char *out, const char *hex) {
    size_t i, len = strlen(hex);
    CHECK(len % 2 == 0);
    for (i = 0; i < len / 2; ++i) {
        unsigned int b;
        CHECK(sscanf(hex + 2*i, "%2x", &b) == 1);
        out[i] = (unsigned char)b;
    }
    return len / 2;
}

static void oracle(unsigned char *out, size_t outlen, const unsigned char *in, size_t len) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx != NULL);
    CHECK(EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) == 1);
    if (len != 0) CHECK(EVP_DigestUpdate(ctx, in, len) == 1);
    CHECK(EVP_DigestFinalXOF(ctx, out, outlen) == 1);
    EVP_MD_CTX_free(ctx);
}

/* Separate, buffered transcript encoder: never uses the implementation's
 * integer encoding, framing or SHAKE helpers. */
static void append_u64(unsigned char *buf, size_t *used, size_t n) {
    size_t end = *used + 8, i;
    CHECK(end <= 2048);
    for (i = end; i > *used; --i) {
        buf[i-1] = (unsigned char)(n % 256);
        n /= 256;
    }
    CHECK(n == 0);
    *used = end;
}

static void append_field(unsigned char *buf, size_t *used, const unsigned char *data, size_t len) {
    append_u64(buf, used, len);
    CHECK(*used + len <= 2048);
    if (len != 0) memcpy(buf + *used, data, len);
    *used += len;
}

static void framed_oracle(unsigned char *out, size_t outlen, const char *tag,
                          const p521_hash_part *parts, size_t count) {
    unsigned char transcript[2048];
    size_t used = 0, i;
    append_field(transcript, &used, (const unsigned char *)"libp521/v4", 10);
    append_field(transcript, &used, (const unsigned char *)"SHAKE256", 8);
    append_field(transcript, &used, (const unsigned char *)tag, strlen(tag));
    append_u64(transcript, &used, outlen);
    for (i = 0; i < count; ++i)
        append_field(transcript, &used, parts[i].data, parts[i].len);
    oracle(out, outlen, transcript, used);
}

static void test_nist(void) {
    /* FIPS 202 example-values, SHAKE256_Msg0 and SHAKE256_Msg1600:
     * https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
     * The 1600-bit message is 200 repetitions of byte A3. */
    static const char *expected[] = {
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
        "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d"
        "2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b"
    };
    unsigned char msg[200], want[64], got[64];
    size_t i;
    memset(msg, 0xa3, sizeof(msg));
    for (i = 0; i < 2; ++i) {
        p521_shake256 s;
        CHECK(unhex(want, expected[i]) == sizeof(want));
        p521_shake256_init(&s);
        p521_shake256_absorb(&s, i == 0 ? NULL : msg, i == 0 ? 0 : sizeof(msg));
        p521_shake256_finalize(&s);
        p521_shake256_squeeze(&s, got, sizeof(got));
        CHECK(memcmp(got, want, sizeof(got)) == 0);
        p521_memclear(&s, sizeof(s));
    }
}

static void test_streaming(void) {
    static const size_t lengths[] = {0, 1, 7, 8, 135, 136, 137, 271, 272, 273, 511};
    unsigned char msg[511], expected[411], got[411];
    size_t i, j, split;
    for (i = 0; i < sizeof(msg); ++i) msg[i] = (unsigned char)(i*71 + 19);
    for (i = 0; i < sizeof(lengths)/sizeof(lengths[0]); ++i) {
        size_t len = lengths[i];
        oracle(expected, sizeof(expected), msg, len);
        /* Exercise every absorption split across rate and lane boundaries. */
        for (split = 0; split <= len; ++split) {
            p521_shake256 s;
            p521_shake256_init(&s);
            p521_shake256_absorb(&s, msg, split);
            p521_shake256_absorb(&s, NULL, 0);
            p521_shake256_absorb(&s, msg + split, len - split);
            p521_shake256_finalize(&s);
            p521_shake256_squeeze(&s, NULL, 0);
            p521_shake256_squeeze(&s, got, 136);
            p521_shake256_squeeze(&s, got + 136, 1);
            for (j = 137; j < sizeof(got); ++j)
                p521_shake256_squeeze(&s, got + j, 1);
            CHECK(memcmp(got, expected, sizeof(got)) == 0);
            p521_memclear(&s, sizeof(s));
        }
    }
}

static void test_pinned(void) {
    /* Exact unreduced .stream vectors, not scalar outputs, from
     * libp521 848ce8e45789d1e3e310203b5d0944752354abce:
     * testdata/packed66/hd.txt, hd/master and hd/hardened. */
    static const char master[] =
        "d0d9bb1e643c48d6073ffa519bca6437526a53a69eac64fa5ad7555ab4d33c6587760"
        "a79edf22ffed52160fe64295fb8e35fdcc6e2e93a1bb76598ab5b5294c5946c"
        "f0b42fa7a437084c90d76ca955551dcf3fb5fb0119f08dda0762c4b3aff626524"
        "b8d2f3bd26e3b243ad29f3a2110eb620e3f73cab13ef68ff50649bacd57d273";
    static const char hardened[] =
        "5b2a8a198a70897ca2a65a835c355fce321497be4b2f326065bc51f1eb811ab3baee"
        "f0c9794e8d50ca6f0a31076d04f27f47b61d1f52d148b56edc6ba65f83248087"
        "63a6b6f4d21802615bbec0a7365fd06412168381f324589414560df46f847926e9b8"
        "c1351200b14192c8974be71ec2bc978ea57fd0beb4076e054a99e5924b9a";
    unsigned char seed[64], secret[66], chain[64], index[4] = {0x80, 0, 0, 7};
    unsigned char want[130], got[130], independent[130];
    p521_hash_part parts[3];
    size_t i;
    for (i = 0; i < sizeof(seed); ++i) seed[i] = (unsigned char)i;
    parts[0].data = seed; parts[0].len = sizeof(seed);
    CHECK(unhex(want, master) == sizeof(want));
    CHECK(p521_hash_expand(got, sizeof(got), "hd/master", parts, 1));
    CHECK(memcmp(got, want, sizeof(got)) == 0);
    framed_oracle(independent, sizeof(independent), "hd/master", parts, 1);
    CHECK(memcmp(got, independent, sizeof(got)) == 0);
    memcpy(chain, want + 66, sizeof(chain));
    CHECK(unhex(secret,
        "00d9bb1e643c48d6073ffa519bca6437526a53a69eac64fa5ad7555ab4d33c6589c4e"
        "bd2e06c84a9b975761dde8503cd86c79aeceff1529e98697348f6e795dcf0c4") == 66);
    parts[0].data = chain; parts[0].len = sizeof(chain);
    parts[1].data = secret; parts[1].len = sizeof(secret);
    parts[2].data = index; parts[2].len = sizeof(index);
    CHECK(unhex(want, hardened) == sizeof(want));
    CHECK(p521_hash_expand(got, sizeof(got), "hd/hardened", parts, 3));
    CHECK(memcmp(got, want, sizeof(got)) == 0);
    framed_oracle(independent, sizeof(independent), "hd/hardened", parts, 3);
    CHECK(memcmp(got, independent, sizeof(got)) == 0);
}

static void test_framing(void) {
    static const size_t lengths[] = {0, 1, 32, 66, 135, 136, 137, 272, 413};
    unsigned char msg[513], got[415], expected[413], other[413];
    p521_hash_part parts[3] = {{NULL, 0}, {msg, 0}, {NULL, 0}};
    size_t i, j, k;
    for (i = 0; i < sizeof(msg); ++i) msg[i] = (unsigned char)i;
    /* With empty tag and three fields, total transcript length is 74+len;
     * walking len through 0..513 crosses several exact rate boundaries. */
    for (i = 0; i <= sizeof(msg); ++i) {
        parts[1].len = i;
        for (j = 0; j < sizeof(lengths)/sizeof(lengths[0]); ++j) {
            size_t n = lengths[j];
            memset(got, 0xa5, sizeof(got));
            CHECK(p521_hash_expand(got + 1, n, "", parts, 3));
            framed_oracle(expected, n, "", parts, 3);
            CHECK(memcmp(got + 1, expected, n) == 0);
            CHECK(got[0] == 0xa5);
            for (k = n + 1; k < sizeof(got); ++k) CHECK(got[k] == 0xa5);
        }
    }
    CHECK(p521_hash_expand(got, 32, "", NULL, 0));
    framed_oracle(expected, 32, "", NULL, 0);
    CHECK(memcmp(got, expected, 32) == 0);
    CHECK(p521_hash_expand(other, 32, "", parts, 1));
    CHECK(memcmp(got, other, 32) != 0); /* Missing versus empty field. */
    CHECK(p521_hash_expand(other, 33, "", NULL, 0));
    CHECK(memcmp(got, other, 32) != 0); /* Output length is in transcript. */
    CHECK(p521_hash_expand(other, 32, "x", NULL, 0));
    CHECK(memcmp(got, other, 32) != 0);
    parts[0].data = msg; parts[0].len = 1;
    parts[1].data = msg + 1; parts[1].len = 2;
    CHECK(p521_hash_expand(got, 32, "fields", parts, 2));
    parts[0].len = 2; parts[1].data = msg + 2; parts[1].len = 1;
    CHECK(p521_hash_expand(other, 32, "fields", parts, 2));
    CHECK(memcmp(got, other, 32) != 0);
    parts[0].data = msg; parts[0].len = sizeof(msg);
    framed_oracle(expected, sizeof(expected), "alias", parts, 1);
    CHECK(p521_hash_expand(msg, sizeof(expected), "alias", parts, 1));
    CHECK(memcmp(msg, expected, sizeof(expected)) == 0);
}

static void test_invalid(void) {
    unsigned char output[32], sentinel[32];
    p521_hash_part parts[2] = {{(const unsigned char *)"ok", 2}, {NULL, 1}};
    memset(output, 0x5a, sizeof(output));
    memcpy(sentinel, output, sizeof(output));
    CHECK(!p521_hash_expand(output, sizeof(output), NULL, NULL, 0));
    CHECK(memcmp(output, sentinel, sizeof(output)) == 0);
    CHECK(!p521_hash_expand(output, sizeof(output), "", NULL, 1));
    CHECK(memcmp(output, sentinel, sizeof(output)) == 0);
    CHECK(!p521_hash_expand(output, sizeof(output), "", parts, 2));
    CHECK(memcmp(output, sentinel, sizeof(output)) == 0);
    CHECK(!p521_hash_expand(NULL, 1, "", NULL, 0));
    CHECK(!p521_hash_expand(NULL, 0, "", parts, 2));
    CHECK(p521_hash_expand(NULL, 0, "", NULL, 0));
    parts[1].len = 0;
    CHECK(p521_hash_expand(NULL, 0, "", parts, 2));
}

int main(void) {
    test_nist();
    test_streaming();
    test_pinned();
    test_framing();
    test_invalid();
    puts("hash tests passed");
    return 0;
}
