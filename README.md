# libp521

libp521 is an independent C library for elliptic-curve operations on NIST
P-521 (`secp521r1`), not the Go implementation of the same name. It provides
public-key operations and experimental protocols built around the
**libp521/v4 SHAKE profile**.

**This software is experimental and has not had an independent security or
side-channel audit.** Evaluate it carefully before using it to protect secrets.
The API and protocol choices require care and are not interchangeable with
similarly named Bitcoin or secp256k1 protocols.

## Features

- P-521 key validation and public-key creation, with SEC1 point conversion.
- ECDSA signing and verification with raw `r || s` signatures; signing uses
  low-s normalization, while verification accepts both low and high s.
- libp521/v4 Schnorr signatures and SHAKE256-based framed hashing.
- ECDH with a library-specific SHAKE-derived shared key.
- P521-HD v4 private and public key derivation and serialization.
- ElligatorSquared point encoding and key exchange.
- Public-data double-scalar multiplication, and selectable 9×58-bit and
  18×29-bit field backends.

## Protocol and API notes

These protocols have their own encodings and domain separation. libp521/v4
Schnorr is **not BIP340**; P521-HD v4 is **not Bitcoin BIP32**; and
ElligatorSquared is **not ElligatorSwift**. ECDSA uses libp521/v4 nonce
framing, not RFC6979. The message-signing ECDSA APIs also use the library's
framed SHAKE hash; the hash-based APIs instead accept a caller-provided hash.
Raw ECDSA signatures are not DER, and the library does not hash or parse DER
in the hash-based verification API.

The public interface and detailed buffer, lifetime, and failure contracts are
in [`include/p521.h`](include/p521.h). Scalars use canonical 66-byte
big-endian encodings; the library's packed points are distinct from SEC1, and
an all-zero packed point is valid, not a failure sentinel. Check every return
value and do not assume output is usable on failure unless the API says so.
Contexts are immutable and shareable after creation; concurrent operations
need separate scratch spaces. Unless an API explicitly permits overlap, input
and output buffers must not overlap.

Verification and `p521_ecmult` use variable-time public-data operations;
**never pass secret scalars to `p521_ecmult`**. Secret-key APIs use a separate
fixed-schedule arithmetic path, but this is not a guarantee of side-channel
resistance on a particular compiler or machine. Supply fresh CSPRNG entropy
where required, including ElligatorSquared's `rand32`; protect and manage
secret keys and any auxiliary randomness in the application.

## Build and test

A C99 compiler, `make`, and an archiver are needed for the default build. The
default 9×58 backend also requires compiler support for 128-bit integers. The
library has no external runtime dependencies by default. The test suite uses
OpenSSL's libcrypto and `pkg-config`.

```sh
make                 # static library and benchmark binaries
make check           # build and run tests
make BACKEND=29 check # test the alternative field backend
make check-portable  # exercise the 29-bit backend without __int128
```

The default archive is `build/58-g6-p5/libp521.a`; include
`include/p521.h` and link the archive into your application. The portable
check exercises a compatible path on the host; 32-bit cross-execution of the
29-bit backend has not been verified. Other targets and build options are
covered in [Building and testing](docs/BUILDING.md).

## Documentation

- [Building and testing](docs/BUILDING.md)
- [Implementation and protocol details](docs/IMPLEMENTATION.md)
- [P-521 curve and optimization discussion](CURVE.md) (discussion of potential
  optimizations, not a list of implemented features)
- [Public C API](include/p521.h)

## License

This project is available under either the [MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option; see [LICENSE](LICENSE).
External test and benchmark dependencies are distributed separately under
their own terms.
