# Implementation and API guide

This is an experimental P-521 implementation, not an audited or production-readiness claim. The authoritative API contracts are in [`include/p521.h`](../include/p521.h); implementation details are in `src/`. See [building and testing](BUILDING.md), the [README](../README.md), and [CURVE.md](../CURVE.md) for more arithmetic background, references and explicitly historical measurements.

## Memory and public group arithmetic

The field is modulo `p = 2^521 - 1`; scalars are modulo the P-521 group order `n`. The default field representation is nine radix-2^58 limbs with a 57-bit top limb and 128-bit accumulators. The alternate backend uses eighteen radix-2^29 limbs with a 28-bit top limb and 64-bit accumulators. Both use weighted convolution and Mersenne reduction, and every field result remains canonical.

The 9×58 multiplier uses the [Granger–Scott difference-product identity](https://eprint.iacr.org/2014/852): nine diagonal products and 36 difference products replace 81 schoolbook products. With `d[i]=a[i]*b[i]`, each symmetric pair is `d[i]+d[j]-(a[i]-a[j])*(b[i]-b[j])`; wrapped coefficients have weight two because `2^522 = 2 (mod p)`. Signed differences are bounded below 2^58 in magnitude. Products are converted to unsigned 128-bit values before shifts or accumulation; the final coefficients are the exact nonnegative schoolbook coefficients, each below `17*2^116`. Both the public and fixed-schedule secret reducers therefore retain their original bounds.

The 9×58 squarer computes its 45 products column by column and applies factors of two/four to 64-bit operands before widening. This avoids wide-product shifts and row-wise scatter accumulation. It requires no assembly, SIMD, or CPU-specific build flags. The 18×29 kernels remain the portable schoolbook implementation. Field inversion uses a fixed addition chain; square roots use exponentiation. Scalar multiplication uses Montgomery arithmetic, with a portable scalar fallback when 128-bit integers are unavailable.

The public `p521_ecmult` computes `a*G + b*P` with interleaved signed-window recoding and odd-multiple tables. Jacobian doubling and mixed/Jacobian addition have explicit exceptional-case handling; they are not complete constant-time formulas. Public ECDSA verification uses variable-time scalar inversion and compares projective X against both `r*Z²` and, when applicable, `(r+n)*Z²`. **Never use `p521_ecmult` with a secret scalar or nonce.** Verification and public group operations are variable-time.

The public point formulas follow the [Explicit-Formulas Database](https://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html). Doubling uses the `a=-3` factorization with `Z'=2YZ` and early scaling of `Y²`: 4 multiplications, 4 squares and 12 additions/subtractions. Mixed addition uses `madd-2004-hmv` (8M+3S+7A). Reused projective table entries cache `Z²` and `Z³`, giving `add-1998-cmo-2` addition at 11M+3S+7A. The accumulator remains ordinary Jacobian. These choices account for the cost of additions and canonicalization, not just multiplication counts. See the [Cohen–Miyaji–Ono paper](https://dspace02.jaist.ac.jp/dspace/bitstream/10119/4458/1/73-53.pdf) for cached Chudnovsky-Jacobian coordinates.

The generator and variable-point window widths are independent compile-time settings, each 2–16 (defaults 6 and 5). Width `w` stores `2^(w-2)` positive odd multiples. The context's generator table is built at initialization; scratch holds the per-equation variable-point table. A large window consumes more memory and setup time, and can slow verification. Ask `p521_context_preallocated_size()` and `p521_scratch_preallocated_size()` for the configured sizes.

The variable-point table is constructed without inversion. Cached powers increase its payload from three to five field elements per entry: 2,880 bytes at the default width 5, versus 1,728 previously. At width 16 the payload is 5,898,240 bytes. These sizes exclude the scratch object's bookkeeping. There is no per-equation allocation or window-sized stack array; cache construction is included in equation benchmarks. The separate secret-key ladder does not use this variable-time table.

Explicit `*_create` functions allocate; no heap allocation occurs outside them. Alternatively, supply storage aligned for `uint64_t` and at least the queried size to `*_preallocated_create`. Keep it live until the last use; destroying a preallocated object does not free caller storage. An initialized context is immutable and shareable across threads; each concurrent operation needs its own mutable scratch. Check creation and operation return values. Unless the header says otherwise, buffers must not overlap.

## Encodings and framed SHAKE

Scalars are 66-byte big-endian canonical integers below `n`; private keys must be nonzero. The v4 packed finite point `C(P)` is the 66-byte big-endian x coordinate with y parity in bit 7 of byte 0; bits 1–6 must be zero. Parsing checks canonical x and the curve equation. **All-zero packed bytes are a valid finite point**, not a failure sentinel. SEC1 conversion supports compressed 67-byte and uncompressed 133-byte finite points. `p521_ecmult` returns uncompressed SEC1 or 133 zero bytes for infinity; that zero output is a special equation-output sentinel, not a normal SEC1 point.

The SHAKE256 profile uses length-prefixed fields. For `F(x) = U64BE(len(x)) || x`:

```text
D(L, tag, inputs...) = SHAKE256(
  F("libp521/v4") || F("SHAKE256") || F(tag) || U64BE(L) ||
  F(input1) || ... || F(inputN), L bytes)
H(tag, inputs...) = integer_big_endian(D(66, tag, inputs...)) mod n
```

All 528 bits of a 66-byte draw contribute to reduction; imported canonical scalars are instead rejected when out of range. Output length and every field boundary are bound into the transcript, so a short output is not generally a prefix of a longer one. `p521_hash_expand` takes a NUL-terminated tag (without its terminator in the transcript) and allows output to overlap input bytes because it absorbs all fields first. A NULL data/output pointer is allowed only with zero length.

## Signing and verification

Generate or obtain a valid secret scalar securely, validate it with `p521_seckey_verify`, create its packed public key with `p521_pubkey_create`, and check every return value. These functions do not provide a random number generator. Both signers accept an optional 32-byte auxiliary input; NULL means 32 zero bytes. They self-verify and clear the signature output on failure. Callers must protect and eventually clear their own secrets.

Schnorr uses the `libp521/v4` profile, **not BIP340**. Messages are supplied as bytes and are not prehashed by the API. With `S` denoting a 66-byte scalar encoding, the transcript is:

```text
P = dG
w = S(d) XOR D(66, "schnorr/aux", aux32)
k = H("schnorr/nonce", w, C(P), message)
R = kG
e = H("schnorr/challenge", C(R), C(P), message)
s = k + e*d mod n
signature = C(R) || S(s)
```

A zero secret or nonce fails; zero `s` is allowed. Verification checks the encoded `sG-eP` against R. There is no BIP340 even-y normalization or wire-format compatibility implied.

ECDSA uses raw 132-byte `r || s`, not DER. `p521_ecdsa_sign` and `p521_ecdsa_verify` operate on supplied digest bytes, interpreting their leftmost 521 bits per SEC1; the verifier accepts both low and high `s` while the signer produces low `s`. The signer's framed nonce uses `ecdsa/aux` and `ecdsa/nonce`, including the **original full supplied hash bytes** in the nonce transcript, even if SEC1 truncation discards some bits. This is not RFC6979; zero nonce, r or s causes failure rather than an automatic retry. The `_message` wrappers hash message bytes with `D(66, "ecdsa/message", message)` first. Do not assume those wrappers use a conventional external digest or exchange DER signatures without an appropriate codec.

## P521-HD v4

The `p521_bip32_*` names implement P521-HD v4, not Bitcoin BIP32's secp256k1/HMAC-SHA512/Base58 format. Master generation takes 32–64 seed bytes and splits `D(130, "hd/master", seed)` into a 66-byte scalar draw and 64-byte chain code. Normal child derivation uses `D(130, "hd/normal", chain, C(parent), U32BE(index))`; hardened derivation uses `"hd/hardened"` and the parent secret encoding in place of the packed public key. The first 66 bytes produce the scalar tweak and the remaining 64 the child chain code. Private derivation adds the tweak to the secret; normal public derivation adds tweak times G. A zero tweak is allowed, but a zero/infinity child or depth overflow fails at the requested index without skipping. Public nodes cannot derive hardened children. Output may equal parent and is unchanged on derivation failure.

The four-byte parent fingerprint is the prefix of `D(32, "hd/id", C(parent))`. A serialized node is exactly 146 bytes:

```text
0..3    ASCII P521
4..7    version 04, profile 01, kind 00 private / 01 public, depth
8..11   parent fingerprint
12..15  child index, big-endian
16..79  chain code
80..145 secret scalar or packed public point
```

Root metadata must have zero fingerprint and index. The typed parse/serialize APIs validate metadata and key material. The envelope has no encryption or checksum; private serialization contains the secret in plaintext.

## ECDH and ElligatorSquared

`p521_ecdh` validates the packed peer point and returns `D(64, "ecdh/shared", C(secret*peer))`, not a raw coordinate; it clears output on failure. This key derivation does not authenticate the peer. Protocols must provide authentication and appropriate context binding separately.

ElligatorSquared uses two P-521 SSWU representatives with `Z=-4`, totaling 132 bytes; it is **not ElligatorSwift**. Encoding requires fresh 32-byte CSPRNG entropy and makes at most 4096 rejection attempts; failure clears the output. Encoding is variable-time on public points and randomness. Decode accepts every 132-byte string: spare bits are padding, field encoding p maps to zero, and an infinity sum maps to the first SSWU point. These exceptional mappings mean the interface does not claim exact uniformity over all byte strings; encoding randomness does not make a fixed public key a uniformly random group element.

Elligator ECDH verifies that the caller's own representative encodes its public key and derives `D(64, "elligatorsquared/ecdh", first, second, C(shared))`, where the complete representatives (including padding) are lexicographically ordered. Both representations are bound to the transcript; this is not an authenticated transport. Output is cleared on failure.

## Secret-path boundary and limitations

Secret-key operations use separate fixed-schedule arithmetic, including fixed-loop reduction, fixed-exponent inversion, and a 521-round ladder with masked selection rather than secret-indexed precomputation. Some checks and finished public results enter variable-time paths, including signature self-verification. Intermediate secret workspaces are explicitly cleared, but this does not guarantee erasure of compiler-generated register or spill copies.

The implementation has not received an independent side-channel audit. Fixed-schedule source, tests, and optional taint probes do not prove constant-time behavior for a compiler or machine, cover all high-level paths, or establish resistance to physical side channels and faults. See [test instructions](BUILDING.md#tests) for what can be exercised; benchmark numbers and old AVX2 results in CURVE.md are historical rather than evidence about current configurations.
