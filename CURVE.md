NIST P-521 (`secp521r1`) has some particularly interesting properties for optimization, especially if you're considering SIMD, FPGA or ASIC implementations.

Unlike secp256k1, it doesn't have a known efficient GLV-style endomorphism. However, it compensates for that with an exceptionally convenient field characteristic and a curve coefficient that simplifies point doubling.

Its defining parameters are:

\[
\begin{aligned}
p &= 2^{521}-1\\
E &: y^2=x^3-3x+b\\
h &= 1
\end{aligned}
\]

There are several layers at which you can exploit parallelism.

| Optimization | Parallelism | Applicability |
|---|---|---|
| Mersenne prime reduction | High | Field arithmetic |
| Weighted cyclic convolution | High | Field multiplication |
| Granger–Scott multiplication | High | Field multiplication |
| Specialized \(a=-3\) formulas | Moderate | Point doubling |
| Fixed-base comb | High with precomputation | Signing, key generation |
| Scalar splitting | High with precomputation | Fixed-base multiplication |
| Simultaneous scalar multiplication | Moderate | Signature verification |
| Montgomery's batch inversion | High | Batch operations |
| Pippenger's algorithm | Very high | Large multiscalar multiplications |

## 1. Mersenne prime reduction

This is probably the biggest advantage of P-521.

Because its field characteristic is a Mersenne prime:

\[
2^{521}\equiv 1\pmod p
\]

Given the product of two field elements, a potentially 1042-bit integer, we can decompose it into:

\[
x=x_L+2^{521}x_H
\]

Therefore:

\[
x\bmod p=(x_L+x_H)\bmod p
\]

Reduction is essentially an addition.

```rust
// Conceptual pseudocode
fn reduce(x: U1042) -> U521 {
    let lo = x & MASK_521;
    let hi = x >> 521;

    let r = lo + hi;

    conditional_subtract(r, P)
}
```

Compare that with secp256k1:

\[
2^{256}\equiv 2^{32}+977\pmod p
\]

Or Curve25519:

\[
2^{255}\equiv19\pmod p
\]

| Curve | Reduction relation |
|---|---|
| P-521 | \(2^{521}\equiv1\) |
| Curve25519 | \(2^{255}\equiv19\) |
| secp256k1 | \(2^{256}\equiv2^{32}+977\) |
| Ed448 | \(2^{448}\equiv2^{224}+1\) |

P-521 has arguably the simplest possible reduction for a large prime field.

An important caveat is that this only applies to the **base field** \(\mathbb F_p\). Scalar arithmetic modulo the group order \(n\) doesn't enjoy the same property.

## 2. Parallel field multiplication

This is where things get particularly interesting.

Instead of representing a field element using nine 64-bit limbs, with only nine useful bits in the last limb, we can use nine approximately 58-bit limbs.

Let:

\[
B=2^{58}
\]

Then:

\[
x=\sum_{i=0}^{8}x_iB^i
\]

And, crucially:

\[
B^9=2^{522}\equiv2\pmod p
\]

This means that multiplication can be performed as a **weighted cyclic convolution**.

For two field elements \(x,y\), we compute:

\[
z_k=
\sum_{i+j=k}x_iy_j+
2\sum_{i+j=k+9}x_iy_j
\]

For example:

\[
z_0=x_0y_0+2(x_1y_8+x_2y_7+\cdots+x_8y_1)
\]

\[
z_1=x_0y_1+x_1y_0+
2(x_2y_8+\cdots+x_8y_2)
\]

All nine output coefficients can be calculated independently before carry propagation.

```mermaid
flowchart TD
    A["Nine limbs of x and y"]
    A --> B["Compute z₀"]
    A --> C["Compute z₁"]
    A --> D["Compute z₂ … z₇"]
    A --> E["Compute z₈"]
    B --> F["Carry propagation"]
    C --> F
    D --> F
    E --> F
    F --> G["Reduced field element"]
```

A straightforward implementation would look something like:

```rust
fn mul_raw(x: [u64; 9], y: [u64; 9]) -> [u128; 9] {
    let mut z = [0u128; 9];

    for k in 0..9 {
        for i in 0..9 {
            let j = (k + 9 - i) % 9;

            let product = x[i] as u128 * y[j] as u128;
            let shift = (i + j >= 9) as u32;

            z[k] += product << shift;
        }
    }

    z
}
```

Assuming normalized input limbs bounded by 58 bits, the intermediate coefficients fit comfortably inside `u128`. Carry propagation and normalization are omitted here.

The outer loop has no dependencies between iterations.

That makes this attractive for:

- Superscalar CPUs.
- SIMD implementations with suitable limb widths.
- GPU workgroups.
- FPGA multiplier arrays.
- Dedicated ASIC implementations.

### Alternative limb representations

The same trick generalizes to several word sizes.

| Limbs | Bits per limb | Total bits | Wraparound factor |
|---:|---:|---:|---:|
| 9 | 58 | 522 | 2 |
| 18 | 29 | 522 | 2 |
| 29 | 18 | 522 | 2 |
| 11 | 48 | 528 | 128 |
| 16 | 33 | 528 | 128 |
| 33 | 16 | 528 | 128 |

The 18 × 29-bit representation is particularly interesting for SIMD implementations with widening 32-bit multiplication. You can accumulate the products in 64-bit lanes under appropriately bounded inputs.

## 3. Granger–Scott multiplication

There is actually a paper specifically addressing this problem:

[**Faster ECC over \(\mathbb F_{2^{521}-1}\)** — Robert Granger and Michael Scott, PKC 2015](https://eprint.iacr.org/2014/852).

Their algorithm exploits the structure of the modulus to achieve multiplication using approximately as many underlying coefficient multiplications as ordinary squaring. [eprint.iacr.org](https://eprint.iacr.org/2014/852.pdf?utm_source=chatgpt.com#page=1)

The underlying idea is related to the identity:

\[
x_iy_j+x_jy_i=
x_iy_i+x_jy_j-(x_i-x_j)(y_i-y_j)
\]

You can reuse the diagonal products \(x_iy_i\) to reduce the number of multiplications required for cross terms.

For nine limbs:

| Algorithm | Underlying multiplications |
|---|---:|
| Schoolbook multiplication | 81 |
| Schoolbook squaring | 45 |
| Granger–Scott multiplication | 45 |

The trade-off is additional additions, subtractions and intermediate dependencies.

There is also subsequent research using Toeplitz matrix-vector multiplication to further optimize this particular modulus. [open.metu.edu.tr](https://open.metu.edu.tr/handle/11511/32521?utm_source=chatgpt.com)

For hardware, I would benchmark both approaches. An FPGA with abundant DSP blocks might achieve lower latency using the straightforward 81-product convolution, while a resource-constrained implementation could benefit considerably from Granger–Scott.

## 4. Parallel point doubling using \(a=-3\)

P-521 has another convenient property:

\[
a=-3
\]

In Jacobian coordinates,

\[
x=\frac{X}{Z^2},\qquad y=\frac{Y}{Z^3}
\]

the usual slope numerator for doubling simplifies considerably:

\[
3X^2+aZ^4
\]

becomes:

\[
3(X-Z^2)(X+Z^2)
\]

This leads to efficient doubling formulas requiring only **3 field multiplications and 5 field squarings**, excluding additions and small constant multiplications. [hyperelliptic.org](https://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html?utm_source=chatgpt.com)

The formulas are:

\[
\begin{aligned}
\delta &= Z^2\\
\gamma &= Y^2\\
\beta &= X\gamma\\
\alpha &= 3(X-\delta)(X+\delta)\\
X' &= \alpha^2-8\beta\\
Z' &= (Y+Z)^2-\gamma-\delta\\
Y' &= \alpha(4\beta-X')-8\gamma^2
\end{aligned}
\]

Look at the dependency graph:

```mermaid
flowchart TD
    A["Input X, Y, Z"]
    A --> B["δ = Z²"]
    A --> C["γ = Y²"]
    A --> D["S = (Y+Z)²"]
    B --> E["α = 3(X−δ)(X+δ)"]
    C --> F["β = Xγ"]
    C --> G["γ²"]
    E --> H["X′ = α²−8β"]
    F --> H
    D --> I["Z′ = S−γ−δ"]
    B --> I
    C --> I
    H --> J["Y′ = α(4β−X′)−8γ²"]
    G --> J
    E --> J
    F --> J
```

Suppose we have two independent field multiplication units, each capable of squaring.

We can schedule operations as follows:

| Round | Multiplier 1 | Multiplier 2 |
|---|---|---|
| 1 | \(Z^2\) | \(Y^2\) |
| 2 | \((X-\delta)(X+\delta)\) | \(X\gamma\) |
| 3 | \(\alpha^2\) | \(\gamma^2\) |
| 4 | \(\alpha(4\beta-X')\) | \((Y+Z)^2\) |

Assuming addition latency is negligible and multiplication and squaring have equal latency, you can execute eight expensive operations in four rounds.

This also illustrates diminishing returns. Even with eight multipliers, the dependency chain

\[
Z^2\rightarrow\alpha\rightarrow\alpha^2
\rightarrow X'\rightarrow Y'
\]

still imposes four sequential multiplication stages.

For a dedicated hardware accelerator, two field multipliers might therefore be a particularly good starting point for point doubling.

## 5. Can we do something similar to secp256k1's GLV?

Unfortunately, P-521 lacks a known efficiently computable nontrivial endomorphism comparable to secp256k1's.

However, **if the base point is fixed, you can achieve a similar result through precomputation.**

Suppose we want:

\[
Q=[k]G
\]

Decompose \(k\) into four approximately 131-bit integers:

\[
k=k_0+2^{131}k_1+2^{262}k_2+2^{393}k_3
\]

Precompute:

\[
\begin{aligned}
G_0&=G\\
G_1&=[2^{131}]G\\
G_2&=[2^{262}]G\\
G_3&=[2^{393}]G
\end{aligned}
\]

Then:

\[
Q=[k_0]G_0+[k_1]G_1+[k_2]G_2+[k_3]G_3
\]

All four scalar multiplications are independent.

```mermaid
flowchart TD
    K["521-bit scalar"]
    K --> A["k₀ · G₀"]
    K --> B["k₁ · G₁"]
    K --> C["k₂ · G₂"]
    K --> D["k₃ · G₃"]
    A --> E["Point addition"]
    B --> E
    C --> F["Point addition"]
    D --> F
    E --> G["Final addition"]
    F --> G
```

The theoretical critical path for the main scalar multiplication loops becomes:

| Processing units | Sequential scalar bits | Additional point addition depth |
|---:|---:|---:|
| 1 | 521 | 0 |
| 2 | 261 | 1 |
| 4 | 131 | 2 |
| 8 | 66 | 3 |
| 16 | 33 | 4 |
| 32 | 17 | 5 |

These are theoretical dependency lengths, not measured speedups. Memory bandwidth, table accesses, synchronization and point addition costs all matter.

This works particularly well for:

- Public key generation.
- ECDSA signing.
- Schnorr signing.
- Commitments using predefined generators.

For arbitrary variable-base multiplication, generating those shifted points at runtime requires the sequential doublings we were trying to avoid.

That is where GLV retains a significant advantage.

## 6. Fixed-base comb multiplication

You can also exploit the previous decomposition without having four independent scalar multiplication units.

Precompute every combination of the four shifted generators:

\[
T[i]=\sum_{j=0}^{3}i_jG_j
\]

This requires only 16 table entries, including the identity.

Then process one bit from each scalar chunk simultaneously:

```rust
let mut q = Point::IDENTITY;

for i in (0..131).rev() {
    q = q.double();

    let index = bit(k, i)
        | (bit(k, i + 131) << 1)
        | (bit(k, i + 262) << 2)
        | (bit(k, i + 393) << 3);

    q += constant_time_lookup(&table, index);
}
```

Here, `bit()` returns zero beyond the scalar's most significant bit.

You have reduced the number of sequential doublings from 521 to 131.

Increasing the comb width trades memory for speed:

| Comb width | Table entries | Doublings | Additions | Affine table storage* |
|---:|---:|---:|---:|---:|
| 2 | 4 | 261 | 261 | 528 B |
| 4 | 16 | 131 | 131 | 2.06 KiB |
| 6 | 64 | 87 | 87 | 8.25 KiB |
| 8 | 256 | 66 | 66 | 33 KiB |
| 10 | 1,024 | 53 | 53 | 132 KiB |
| 12 | 4,096 | 44 | 44 | 528 KiB |

\*Assuming 66-byte coordinates, excluding alignment, identity handling and implementation-specific overhead.

OpenSSL's specialized P-521 implementation has used exactly this kind of trick, with precomputed multiples involving \(2^{130}G\), \(2^{260}G\) and \(2^{390}G\). [Git at Google](https://chromium.googlesource.com/chromiumos/third_party/openssl/%2B/refs/heads/firmware-link-2695.B/crypto/ec/ecp_nistp521.c?utm_source=chatgpt.com)

For an embedded signing device, I'd seriously consider a width of 4–6, depending on available ROM and constant-time table selection costs.

## 7. Extremely parallel fixed-base multiplication

If storage is plentiful, you can take precomputation even further.

Precompute:

\[
T_{i,j}=[j2^{wi}]G
\]

where \(w\) is the window width.

For \(w=8\), split the scalar into 66 bytes:

\[
k=\sum_{i=0}^{65}k_i2^{8i}
\]

Then:

\[
[k]G=\sum_{i=0}^{65}T_{i,k_i}
\]

This requires **zero runtime point doublings**.

All table selections are independent, and the resulting points can be added using a binary reduction tree.

| Addition round | Remaining points |
|---:|---:|
| Initial | 66 |
| 1 | 33 |
| 2 | 17 |
| 3 | 9 |
| 4 | 5 |
| 5 | 3 |
| 6 | 2 |
| 7 | 1 |

The critical path is just seven sequential point additions, assuming sufficient hardware resources.

The memory cost is approximately:

\[
66\cdot256\cdot132
\approx 2.13\text{ MiB}
\]

With smaller windows:

| Window | Table storage | Runtime additions | Parallel addition depth |
|---:|---:|---:|---:|
| 1 | 134 KiB | 520 | 10 |
| 2 | 135 KiB | 260 | 9 |
| 4 | 270 KiB | 130 | 8 |
| 6 | 718 KiB | 86 | 7 |
| 8 | 2.13 MiB | 65 | 7 |

These estimates use full rectangular tables, including zero entries.

The main concern here is side-channel security. Secret-indexed memory accesses can disclose the scalar. A software implementation generally needs constant-time selection, while hardware can use dedicated multiplexers, with additional measures against power and electromagnetic leakage.

## 8. Batch inversion

If you're processing several points simultaneously, field inversion is another operation worth optimizing.

Given \(n\) nonzero field elements:

\[
x_1,x_2,\ldots,x_n
\]

you can compute all their inverses using Montgomery's trick for a total cost of:

\[
1I+3(n-1)M
\]

instead of:

\[
nI
\]

Where \(I\) denotes an inversion and \(M\) a multiplication.

This can also be organized into a parallel product tree.

```mermaid
flowchart TD
    A["a · b"] --> C["abcd"]
    B["c · d"] --> C
    C --> D["Invert abcd"]
    D --> E["Inverse of ab"]
    D --> F["Inverse of cd"]
    E --> G["a⁻¹ and b⁻¹"]
    F --> H["c⁻¹ and d⁻¹"]
```

This is particularly useful when normalizing many Jacobian points into affine coordinates or performing batch signature verification workloads with independent point computations.

## 9. What I would implement

Given your interest in embedded devices and hardware acceleration, I'd consider an architecture like this:

```mermaid
flowchart TD
    A["Scalar controller"] --> B["Constant-time precomputed table"]
    A --> C["Point arithmetic controller"]
    B --> C
    C --> D["Field multiplier A"]
    C --> E["Field multiplier B"]
    C --> F["Field add / subtract"]
    D --> G["Mersenne reduction"]
    E --> H["Mersenne reduction"]
    G --> I["Field register file"]
    H --> I
    F --> I
    I --> C
```

| Component | My starting choice |
|---|---|
| Field representation | 9 × 58-bit or 18 × 29-bit |
| Multiplication | Weighted convolution, benchmark against Granger–Scott |
| Reduction | Mersenne folding |
| Coordinates | Jacobian or complete projective formulas |
| Field multipliers | Two independent units |
| Fixed-base multiplication | Width-5 or width-6 comb |
| Variable-base multiplication | Constant-time fixed window |
| Inversion | Fixed addition chain for \(p-2\) |
| Signature verification | Interleaved double scalar multiplication |
| Batch processing | Product-tree batch inversion |

For a security-sensitive implementation, I would also investigate complete Renes–Costello–Batina addition formulas, especially when processing secret scalars. The specialized Jacobian doubling schedule above remains useful, but any combination of formulas needs consistent coordinate representations and correct identity handling.

**My main takeaway is that P-521 has excellent field-level parallelism and fixed-base parallelism, but relatively limited algebraic acceleration for arbitrary variable-base scalar multiplication.**

If your intended application is a hardware wallet that primarily signs and derives public keys, that limitation is considerably less important. You can precompute the generator multiples once, and exploit both point-level and field-level parallelism simultaneously.

## 10. Implemented verification library

The C implementation in `src/` exposes `include/p521.h`. Its low-level
verification layer implements P-521 ECDSA verification and the public-data
equation `a*G + b*P`. These APIs remain experimental, unaudited, and
**variable-time**: never pass private scalars or secret nonces to
`p521_ecmult`. High-level schemes and their separate secret arithmetic
path are described in section 12. The OpenSSL signer in
`tests/test_api.c` remains an independent test oracle.

### Arithmetic and coding conventions

- `BACKEND=58` (default): nine radix-\(2^{58}\) limbs with a 57-bit top
  limb, unsigned 128-bit accumulators, serial weighted convolution.
- `BACKEND=29`: eighteen radix-\(2^{29}\) limbs with a 28-bit top limb,
  unsigned 64-bit accumulators, and serial weighted convolution. This
  representation is intended for 32-bit targets; scalar arithmetic uses
  a portable fallback where 128-bit integers are unavailable.
- Both backends keep canonical field elements after each operation. The
  public 9×58 reducer splits coefficients independently before 64-bit carry
  propagation and folds at bit 521; the 18×29 and secret reducers remain
  separate. Squaring uses 45 coefficient products versus multiplication's 81.
  Granger–Scott multiplication is not implemented.
- Field inversion uses a fixed chain of 520 squares and 13 multiplies;
  square roots use the exponent \(2^{519}\). Scalars use a separate
  nine-word Montgomery multiplier modulo the group order, with
  variable-time binary-GCD inversion.
- Jacobian doubling uses EFD `dbl-2001-b` (3M+5S); the interleaved
  multiplier uses an affine generator table with `madd-2007-bl` (7M+4S)
  and a Jacobian variable-point table with `add-2007-bl` (11M+5S).
  Infinity, equality, and inverse-point cases are handled explicitly.
  These are not complete or constant-time formulas.
- ECDSA compares projective X against both `r*Z²` and `(r+n)*Z²`
  when `r+n<p`, avoiding a final field inversion.
- The layout follows libsecp256k1 conventions: prefixed symbols,
  internal static functions and `_impl.h` files, declarations before
  statements, explicit context/scratch allocation, no allocation inside
  verification. The compiler baseline is C99; the 9×58 backend requires
  GCC/Clang-style 128-bit integer support.

### Compile-time windows and memory

`WINDOW_G` and `WINDOW_P` set `P521_WINDOW_G` and `P521_WINDOW_P`,
respectively. Both independently accept **2 through 16**, and reject other
values at compile time. Defaults are 6 and 5. A width `w` stores
`2^(w-2)` positive odd multiples, with signs handled at lookup.
The signed recoding has 522 positions to accommodate its final carry.

Each affine table entry occupies 144 bytes in either representation.
The generator context stores its table plus the curve coefficient and
ownership metadata. Variable-point scratch stores Jacobian points, 216
bytes per entry plus ownership metadata. Use the public size functions
rather than hardcoding structure sizes. At width 16, the generator table
is 2.25 MiB and variable-point scratch is approximately 3.375 MiB.

The generator table is built once when the context is initialized, in
64-point batches to bound stack workspace. The variable-point table is
built per equation entirely in Jacobian coordinates; it needs no inversions.
The first multiple is affine and uses mixed addition. Larger variable
windows can be substantially slower because precomputation is included
in verification.

Contexts are immutable after initialization and can be shared.
Scratch is mutable and must not be shared by simultaneous calls.
The `_preallocated_create` APIs accept suitably aligned caller storage;
their destroy calls do not free that storage. The ordinary `_create`
APIs allocate explicitly and their destroy calls free those allocations.
No global mutable initialization is used.

### Encodings

- Scalars: canonical 66-byte big-endian values below `n`.
- Public points: finite on-curve SEC1 compressed (67-byte) or
  uncompressed (133-byte) encoding. Infinity, hybrid encodings, and
  noncanonical field coordinates are rejected as inputs.
- Equation output: 133-byte uncompressed SEC1, or 133 zero bytes for
  infinity. The latter is an API sentinel, not ordinary SEC1 encoding.
- Low-level ECDSA verification: raw 132-byte `r || s`, with
  `1 <= r,s < n`. `p521_ecdsa_verify` accepts both high and low `s`.
  Hashes are supplied by the caller and truncated to their leftmost
  521 bits; this entry point performs no DER parsing or hashing.

### Build and check

The library and C benchmark have no external library dependency. Tests
require OpenSSL development headers, `libcrypto`, and `pkg-config`.

```sh
make -j4 all check
make -j4 BACKEND=29 all check
make check-portable  # force no-128-bit scalar arithmetic on a 64-bit host
make -j4 BACKEND=58 WINDOW_G=16 WINDOW_P=5 all check

# All widths 2..16, both backends, and asymmetric boundary windows.
python3 tests/check_windows.py

# Hot equation, ECDSA, multiplication and squaring measurements.
build/58-g6-p5/bench --iterations 1000
build/29-g6-p5/bench --iterations 1000
```

Build directories include the backend and both window sizes. When changing
compiler flags, choose a fresh `BUILD=...` directory to avoid reusing old
objects. `P521_TEST_ITERS=4` reduces randomized API-test rounds for large
window matrices while retaining mandatory edge cases.
Select `BACKEND=29` explicitly for 32-bit targets; the default 9×58 backend
requires 128-bit integers. The complete 18×29 suite also passed on x86-64
with the portable scalar fallback forced. The library compiled to an i386
object with Clang and a stubbed missing libc header, but native 32-bit linking
and execution were not checked: this host lacks 32-bit libc and OpenSSL.


The tests independently check field/scalar arithmetic against OpenSSL,
exercise aliases and limb boundaries, reconstruct signed-window scalars
for every width, and compare public equations against OpenSSL EC.
Signature tests cover hash truncation, mutated messages/keys/signatures,
zero and out-of-range scalars, high `s`, infinity, and the rare valid
`x(R)=r+n` case. Successful tests are not a cryptographic security audit.

Historical checks before removal of the AVX2 backend: all three default-backend suites; all 51 window/backend
combinations from `check_windows.py`; invalid widths 1 and 17 for both
knobs; and AddressSanitizer/UndefinedBehaviorSanitizer suites plus
benchmark smoke runs for 9×58 and AVX2. The sanitizer executables needed
non-PIE linking on the test host to avoid an ASan shadow-address conflict.
For example, use `BACKEND=58` and a separate build directory:

```sh
make -j4 BACKEND=58 BUILD=build/sanitize-nopie-58 \
  CFLAGS='-O1 -g -std=c99 -Wall -Wextra -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie' \
  LDFLAGS='-fsanitize=address,undefined -no-pie' all check
build/sanitize-nopie-58/bench --iterations 2
```

### Comparison against Roasbeef/libp521

`bench/compare.py` pins
[`848ce8e45789d1e3e310203b5d0944752354abce`](https://github.com/Roasbeef/libp521/tree/848ce8e45789d1e3e310203b5d0944752354abce).
It builds a harness inside a temporary checkout, without changing the
upstream arithmetic or the supplied source checkout. Python 3.8+, Git,
and Go 1.24+ are required. If `--reference` does not name an existing
checkout, it fetches the pinned repository.

```sh
python3 bench/compare.py \
  --c-bin build/58-g6-p5/bench \
  --c-bin build/29-g6-p5/bench \
  --reference /tmp/libp521-reference \
  --cases 32 --iterations 1000 --samples 5 \
  --output build/comparison.json
```

Both implementations receive identical deterministic full-width
`a*G + b*P` inputs. Before timing, all outputs must agree with an
independent Python affine oracle, including boundary and cancellation
vectors. Timings include canonical parsing, curve validation,
variable-point precomputation, and output serialization. Fixed generator
setup is reported separately; process startup is excluded. Samples are
interleaved with rotating implementation order; the report records
medians, ranges, workload hashes, and matching checksums.

The upstream baseline uses its native `mulBase(a).add(P.mul(b))`
composition, whereas this library uses joint wNAF. This is a
verification-equation comparison, **not** an ECDSA-versus-Schnorr
signature benchmark. The upstream draft Schnorr protocol is not
implemented here; standalone C ECDSA timings have no upstream protocol
baseline.

### Initial measurements (before carry and SIMD scheduling changes)

These historical results include the AVX2 backend, which has been removed;
they do not describe current benchmark binaries.

Host: AMD Ryzen 5 2500U exposed through KVM, x86-64 Linux; GCC 16.2.1
with `-O3` (AVX2 adds `-mavx2`), Go 1.27.4. C windows: G=6, P=5.
No CPU affinity or frequency locking was applied. These are measurements
on this host, not portable performance guarantees.

All **53 differential vectors** matched the Python oracle in all three C
backends and the pinned Go baseline. Five interleaved samples of 1,000
equations each used the same 32-point random corpus. All timed checksums
matched. Full samples and hashes are in [`bench/results.json`](bench/results.json).

| Implementation | Median equation latency | Sample range |
|---|---:|---:|
| Roasbeef/libp521, separate multiplications | 1.573 ms | 1.496–1.629 ms |
| C 9×58 serial | 2.007 ms | 1.955–2.036 ms |
| C 18×29 scalar C | 2.474 ms | 2.456–2.528 ms |
| C 18×29 AVX2 | 2.391 ms | 2.309–2.504 ms |

The nine-limb backend is the fastest C variant here, but it does **not**
beat upstream. AVX2 gives only a small median improvement over the
18-limb scalar control on this CPU; their sample ranges overlap.
Using smaller limbs and SIMD is not by itself a speedup over 9×58.

Standalone measurements use a different, fixed public fixture:
three interleaved samples, 1,000 ECDSA verifications and 1,000,000 field
operations per sample. Field operations form dependency chains, not
independent-lane throughput tests. Raw samples and compiler flags are
in [`bench/micro-results.json`](bench/micro-results.json).

| C backend | Field multiplication | Field squaring | ECDSA verification |
|---|---:|---:|---:|
| 9×58 serial | 151.74 ns | 142.89 ns | 1.942 ms |
| 18×29 scalar C | 230.09 ns | 183.12 ns | 2.431 ms |
| 18×29 AVX2 | 225.32 ns | 177.72 ns | 2.270 ms |

## 11. Carry profiling and SIMD scheduling

### What the Montgomery paper changes

[Botrel and El Housni, TCHES 2023(3)](https://ojs.ub.rub.de/index.php/TCHES/article/view/10972)
optimize **CIOS Montgomery multiplication** in Algorithm 2. The
[full preprint, section 2](https://opencryptology.org/2022/1400/versions/20240114T061334Z.pdf)
proves that the extra high-word carries are unnecessary when the modulus's
top word is at most `0x7ffffffffffffffe` and inputs are reduced.
The algorithm saves `5*N+2` word additions, not multiplications:
`4*N*N+4*N+2` becomes `4*N*N-N` additions, while both use `2*N*N+N`
word multiplications. For nine words that is 47 fewer additions.
The reported 5–10% Montgomery improvement is distinct from the paper's
40–47% improvement to a large twisted-Edwards MSM implementation.

The pinned libp521 explicitly cites this algorithm in
[`internal/curve/mont.go`, lines 23–49](https://github.com/Roasbeef/libp521/blob/848ce8e45789d1e3e310203b5d0944752354abce/internal/curve/mont.go#L23-L49).
That function operates on **scalars modulo the group order `n`**,
with radix `2^64`, nine words, and Montgomery radix `R=2^576`.
The top word of `n` is only 511, comfortably satisfying the paper's
condition. Its two high carries are bounded by 512, so their sum fits
in one word.

Its **coordinate field modulo `p=2^521-1` uses a different algorithm**:
[`gen.go`](https://github.com/Roasbeef/libp521/blob/848ce8e45789d1e3e310203b5d0944752354abce/internal/curve/gen.go)
emits a straight-line 9×64-bit full product and folds it at bit 521.
This library retains Mersenne field arithmetic and its existing separate
product/REDC scalar implementation. No Montgomery field replacement or
twisted-Edwards coordinate change follows from that paper.

### Historical carry and SIMD changes

The initial `perf` run sampled the existing benchmark's combined equation,
ECDSA, field-multiply and field-square workload. Of sampled cycles,
68.62% were attributed to `p521_fe_reduce`; 20.28 and 15.06 percentage
points reached it through field addition and subtraction, respectively.
These are sampled workload shares, not an exact per-signature breakdown.
User-space stacks resolved; kernel symbols were restricted, with no lost
samples reported.

Addition/subtraction now use a single narrow carry sweep with an initial
increment. If that increment carries past bit 520 it cancels modulo `p`;
otherwise a short borrow propagation removes it. Subtraction adds the
521-bit complement `p-b`. This gives canonical output without using the
wide multiplication reducer or checking separately for all-ones `p`.

Product normalization now uses one wide carry sweep, followed by a
64-bit folding sweep and the same increment/correction rule. With radix
`B` and `N` limbs, the first folded carry is below `4*N*B`; the largest
narrow addition is below `(4*N+1)*B`. For 9×58 that is
`37*2^58 < 2^64`. This replaces three wide sweeps while retaining
canonical, alias-safe field operations. Direct OpenSSL tests additionally
exercise the reducer's entire documented coefficient bound, including
maximal coefficients, zero, `p`, and random carry patterns.

The former AVX2 convolution kept four four-lane accumulators plus a
two-lane tail in registers throughout the accumulation loop. A local
weighted limb layout handles wraparound without repeated accumulator
loads/stores. Squaring retains 171 coefficient products, rather than
using the 324-product general multiplier. Inspection of the GCC `-O3`
machine code confirms register-resident accumulators in both hot loops.
Input-layout preparation, shuffles, carry propagation, and final stores
still have costs; the ablation measurements separate them from the
common carry improvement.

### Granular benchmark methodology

`bench/granular.c` compiles against the implementation directly, without
instrumenting production code. It measures field add/sub/mul/square,
inversion and raw coefficient normalization; scalar multiplication and
inversion; Jacobian doubling/mixed addition/affine conversion; SEC1
parsing; variable-point precomputation; wNAF recoding; the joint loop
alone; and complete equation/ECDSA operations.

Each operation rotates through 16 validated fixtures. Compiler barriers
prevent hoisting and elimination of unconsumed result limbs. Timed loops
include corpus selection and a one-word checksum, not serialization
unless serialization belongs to the measured API. Diagnostic
selection/checksum and coefficient-copy baselines are reported without
automatically subtracting them. Phase fixtures are independent:
**do not sum these timings into an alleged exact verification cost**.
Checksums must agree across samples of each binary. Internal Jacobian
coordinates may differ across implementations for the same point.

```sh
make -j4 BACKEND=58 all
make -j4 BACKEND=29 all
python3 bench/granular.py \
  --binary scalar58=build/58-g6-p5/granular \
  --binary scalar29=build/29-g6-p5/granular \
  --samples 5 --iterations 300 --cpu auto \
  --output build/granular.json
```

`--iterations` is a base count; each JSON operation reports its actual
scaled count. `--cpu auto` pins the runner and child binaries to the
lowest allowed CPU. To compare revisions, build the same `granular.c`
against separate source snapshots and pass labeled binaries. The runner
records binary hashes, raw samples, ranges, medians, and rotated sample
order. Different register layouts and inlining can affect microbenchmarks;
the separate-library equation benchmark remains the end-to-end check.

### Historical measured optimization results

The before/after runs use the same Ryzen/KVM host and compiler flags as
above, G=6/P=5, now pinned to CPU 0. Five rotated rounds use a base count
of 300 for the granular harness. The original source was snapshotted
before changing arithmetic. An additional AVX2 build combines the new
carry code with the **old** convolution kernel, isolating the scheduling
change. No legacy kernel remains in the production library.

[`bench/granular-results.json`](bench/granular-results.json) contains all
21 operations, seven variants, samples, hashes, and ranges. Selected
medians follow. Normalization includes its input-coefficient copy; the
separately measured copy baseline was approximately 3 ns.

| Operation (ns) | 9×58 before | 9×58 after | AVX2 before | AVX2 carry only | AVX2 after |
|---|---:|---:|---:|---:|---:|
| Field addition | 74.49 | 6.33 | 73.03 | 12.95 | 12.80 |
| Field subtraction | 77.44 | 7.52 | 72.49 | 14.36 | 14.44 |
| Field multiplication | 152.11 | 114.56 | 215.38 | 178.27 | 103.11 |
| Field squaring | 139.53 | 104.22 | 185.01 | 152.51 | 120.81 |
| Carry normalization, including copy | 71.55 | 53.18 | 65.20 | 25.42 | 27.78 |

| Operation (µs) | 9×58 before | 9×58 after | AVX2 before | AVX2 carry only | AVX2 after |
|---|---:|---:|---:|---:|---:|
| Field inversion | 78.635 | 57.493 | 99.876 | 81.241 | 63.349 |
| Jacobian doubling | 2.463 | 1.007 | 2.761 | 1.619 | 1.167 |
| Jacobian mixed addition | 2.729 | 1.346 | 3.331 | 2.221 | 1.432 |
| SEC1 compressed parsing | 73.798 | 55.374 | 99.036 | 83.964 | 58.896 |
| Variable-point precomputation | 184.435 | 128.700 | 245.310 | 188.612 | 138.299 |
| wNAF pair recoding | 1.008 | 1.001 | 1.017 | 1.006 | 0.988 |
| Joint loop, excluding recoding/precomputation | 1697.325 | 742.276 | 1990.344 | 1207.668 | 857.828 |
| ECDSA verification | 1959.374 | 899.088 | 2318.160 | 1448.246 | 1071.892 |

The accumulator rewrite alone reduces AVX2 field multiplication's median
by about 42% and squaring by about 21%, relative to the carry-only build.
AVX2 then had the lowest multiplication median, although its sample range
overlaps 9×58's. It still loses on squaring and small field operations.
That matters to doubling (3M+5S) and inversion (520 squares): the 9×58
backend remains the default.

Scalar arithmetic was not changed. The 9×58 build measured about 0.339 µs
per scalar product and 30.852 µs per scalar inverse. Two scalar products
are a small part of an ECDSA verification; replacing them with the paper's
CIOS implementation would not address the measured field bottleneck.

The separate-library comparison was rerun against the same pinned Go
source, with five rotated samples of 1,000 equations and the same
32-point corpus. All 53 oracle vectors and all timed checksums matched
for the baseline and seven C variants. Full results:
[`bench/optimized-results.json`](bench/optimized-results.json).

| Equation implementation | Before (ms) | After (ms) |
|---|---:|---:|
| 9×58 serial | 1.968 | 0.938 |
| 18×29 scalar C | 2.512 | 1.589 |
| 18×29 AVX2 | 2.362 | 1.095 |

The contemporaneous upstream equation baseline was **1.562 ms**.
The AVX2 carry-only build measured **1.507 ms**, so register scheduling
alone lowers complete-equation latency by approximately 27%. The revised
9×58 and AVX2 implementations have approximately 1.67× and 1.43× the
upstream equation throughput on this host. These comparisons retain the
separate-multiply-versus-joint-wNAF distinction; they are not comparisons
between ECDSA and the upstream Schnorr protocol.

After these changes, all three full default-backend suites and all 51
window/backend configurations passed again. The new reducer-bound tests,
9×58/AVX2 ASan+UBSan suites, and granular benchmark validation/smoke paths
also passed. These measurements describe the public-input-only,
variable-time verification layer; section 12 adds a separate private path.

## 12. High-level schemes and secret arithmetic

The arithmetic/benchmark checkpoint is commit `5f9e124`. The scheme layer
adds the following APIs without introducing an external library
dependency or allocation inside an operation:

| Scheme | Entry points | Wire representation |
|---|---|---|
| Keys | `p521_seckey_verify`, `p521_pubkey_create`, `p521_pubkey_from_sec1`, `p521_pubkey_to_sec1` | 66-byte scalar; 66-byte packed point; SEC1 conversion |
| Framed SHAKE | `p521_hash_expand` | Caller-selected output length |
| Schnorr | `p521_schnorr_sign`, `p521_schnorr_verify` | Packed R followed by scalar s, 132 bytes |
| ECDSA | `p521_ecdsa_sign`, `p521_ecdsa_verify`, `p521_ecdsa_sign_message`, `p521_ecdsa_verify_message` | Raw r followed by s, 132 bytes |
| P521-HD | `p521_bip32_*` | Distinct private/public node types; 146-byte binary envelopes |
| ECDH | `p521_ecdh` | 64-byte derived key |
| ElligatorSquared | `p521_elligatorsquared_encode`, `_decode`, `_create`, `_ecdh` | 132-byte representative; 64-byte derived ECDH key |

### Compatibility and framing

Schnorr, packed points, SHAKE framing, and hierarchical derivation follow
the pinned upstream
[`libp521/v4` profile](https://github.com/Roasbeef/libp521/blob/848ce8e45789d1e3e310203b5d0944752354abce/docs/wiki/specs/packed.md).
This is **P521-HD**, not Bitcoin BIP32's secp256k1/HMAC-SHA512/Base58
format. No profile autodetection or fallback to earlier drafts occurs.
ECDSA, ECDH, and ElligatorSquared use the same framing with the local
extension tags specified below; upstream does not define those schemes.

For a byte string x, let `F(x) = U64BE(len(x)) || x`. Define:

```text
D(L, tag, inputs...) =
  SHAKE256(F("libp521/v4") || F("SHAKE256") || F(tag) || U64BE(L)
           || F(input1) || ... || F(inputN), L bytes)
H(tag, inputs...) = integer_big_endian(D(66, tag, inputs...)) mod n
```

The 66-byte scalar draw contributes **all 528 bits**. Canonical imported
scalars are not reduced: values at least n are rejected. Output length
is bound into the transcript, so a shorter expansion is not a prefix of
a longer one. Empty fields remain separately framed. The C tag argument
is a NUL-terminated string; its terminator is not hashed. Hash expansion
absorbs all input before writing output, so input-byte/output aliasing is
supported for that function.

`C(P)` is the v4 packed point: the 66-byte big-endian x coordinate with
y parity in bit 7 of its first byte. Bits 1 through 6 must be zero.
Canonical x must be below p, and the point must be finite and on-curve.
**All-zero packed bytes are a valid finite point.** Check return codes;
zero-filled failure outputs are not invalid-point sentinels.

### Signatures

Schnorr retains the actual signs of the secret and nonce:

```text
P = dG
w = S(d) XOR D(66, "schnorr/aux", aux32)
k = H("schnorr/nonce", w, C(P), message)
R = kG
e = H("schnorr/challenge", C(R), C(P), message)
s = k + e*d mod n
signature = C(R) || S(s)
```

Zero d or k is an error; s=0 is allowed. Verification checks the
canonical encoding of `sG-eP` against the supplied R. Signing checks
the finished public signature before returning it. A NULL auxiliary
pointer means 32 zero bytes; otherwise supply exactly 32 bytes.

ECDSA uses the same masking construction with `ecdsa/aux` and
`ecdsa/nonce`. Its nonce inputs are the masked secret, packed public
key, and **original supplied hash bytes**, including bytes discarded by
SEC1's leftmost-521-bit message conversion. Zero nonce/r/s is an error,
not an implicit retry. Signing normalizes s to the low half of n using
masked selection and self-verifies; the existing verifier accepts both
low and high s. The message wrappers first compute
`D(66, "ecdsa/message", message)`. This nonce construction is not RFC6979.
Raw signatures remain ordinary P-521 ECDSA for the supplied digest;
no DER codec is provided.

Signature failures clear the 132-byte output. Secret temporaries are
explicitly wiped; callers remain responsible for their input buffers.

### Hierarchical derivation

Master generation accepts 32 through 64 seed bytes and splits
`D(130, "hd/master", seed)` into a 66-byte scalar draw and 64-byte chain
code. Reject a zero secret. Normal children split
`D(130, "hd/normal", chain, C(parent), U32BE(index))`; hardened children
use `"hd/hardened"` and `S(parent_secret)` instead of the public point.
Private derivation adds the tweak modulo n; public derivation adds
`tweak*G`. A zero tweak is valid, but a zero/infinity child fails at the
requested index. There is no automatic index increment.

Neutering preserves the chain and metadata. The parent fingerprint is
the first four bytes of `D(32, "hd/id", C(parent))`. Public derivation
rejects hardened indexes, and all derivation rejects depth overflow.
Derivation supports output equal to parent and leaves it unchanged on
failure.

The binary envelope is:

```text
offset 0:   "P521"                  (4 bytes)
offset 4:   version=04, profile=01, kind=00(private)/01(public), depth
offset 8:   parent fingerprint     (4 bytes)
offset 12:  child index, big-endian (4 bytes)
offset 16:  chain code             (64 bytes)
offset 80:  S(secret) or C(public)  (66 bytes)
```

Root depth requires zero fingerprint and index. Typed import/export
validates metadata and canonical key material. A neutered hardened node
may retain its hardened child index. Envelopes are neither encrypted nor
checksummed; a private envelope contains the private key in plaintext.

### ECDH and ElligatorSquared

`p521_ecdh` validates the peer's packed point, computes the shared point
on the secret path, and returns `D(64, "ecdh/shared", C(shared))`.
It does not expose raw coordinates and clears its output on failure.
ECDH itself does not authenticate the peer.

ElligatorSquared implements the
[generic sum-of-two-maps construction](https://wuille.net/posts/elligator-square-for-bn/)
using P-521's
[RFC 9380 SSWU map with Z=-4](https://www.rfc-editor.org/rfc/rfc9380#section-8.4).
It does **not** use the A=0 map from that construction's secp256k1 example,
and is not wire-compatible with ElligatorSwift.

For `c=B/3` and `t=-4*u²`, the ordinary inverse candidates solve:

```text
(x-c)*t² + (x-c)*t - c = 0
c*t² + (c-x)*t + (c-x) = 0
```

Recover square roots of `u²=t/(-4)` with the required y parity, then
check the forward map. Explicitly include u=0,+1/2,-1/2 for the
zero-denominator cases and remove duplicate preimages. Four ordinary
roots plus three exceptional inputs give a conservative seven-candidate
bound. The encoder selects uniformly from **eight slots**, rejecting
empty slots rather than choosing uniformly among only valid candidates.
The latter would bias the encoding.

For attempts 0 through 4095, the sampler computes:

```text
D(69, "elligatorsquared/encode", rand32, C(target), U64BE(attempt))
```

The first 66 bytes, with seven high bits cleared, supply u; reject p.
Byte 66 selects the inverse slot modulo 8. Bytes 67 and 68 supply
independent seven-bit padding for the two serialized field elements.
The caller must supply fresh CSPRNG entropy in rand32. Exhausting the
attempt bound returns failure and a cleared output.

Decoding masks the padding, maps the exceptional field encoding p to
zero, and returns `f(u)+f(v)`. If the sum is infinity it returns `f(u)`.
The encoder handles the corresponding `target-f(u)=infinity` case too.
Thus every 132-byte string decodes to a finite point. The rare field
alias and infinity remapping are negligible-distribution adjustments,
not a claim of exact uniformity over every possible byte string.
The random-looking encoding property assumes appropriately random curve
keys; fresh encoding randomness does not make a fixed public key an
independent uniformly random group element.

The Elligator ECDH API checks that the caller's representative decodes
to its own secret's public key, then returns:

```text
D(64, "elligatorsquared/ecdh",
  lexicographically_first_representative,
  lexicographically_second_representative,
  C(shared))
```

Both complete representatives, including padding, are bound. Both peers
obtain the same key; changing a representation changes the transcript.
This is a key-encoding/KDF primitive, not an authenticated transport.

### Secret-path boundary and verification evidence

`src/secret_impl.h` uses fixed-loop canonical reductions and Montgomery
products, fixed-exponent inversion, and a 521-round ladder. Every round
performs two masked swaps, one doubling, and one full Jacobian addition.
Infinity/equal/inverse cases use masked selection; the addition reuses
the round's doubling. There are no secret-indexed precomputation lookups.
Affine conversion executes its entire inversion even for infinity.
The field backends share raw convolution kernels, but only the public
verifier uses short carry loops and variable-time exceptional branches.

Private entry points validate secrets before use. Finished public keys
and signatures may enter variable-time parsing/self-verification.
Intermediate secret workspaces use volatile clearing; this does not
guarantee erasure of compiler-generated register or spill copies.
**Experimental and unaudited:** fixed-schedule source and passing probes
are not a compiler/hardware constant-time proof, physical side-channel
protection, or fault resistance.

Historical checks executed after integration, before removal of AVX2:

- Full suites on 9×58, 18×29 scalar, and AVX2; all three also passed
  ASan/UBSan builds. The new tests cover NIST SHAKE vectors, independent
  OpenSSL arithmetic/digest/ECDSA/ECDH checks, exact upstream Schnorr/HD
  vectors, and RFC SSWU vectors with inverse/encoding exceptional cases.
- Signature and HD suites at asymmetric G/P windows (2,16) and (16,2).
- Clang MemorySanitizer poisoned-secret branch/address probes on all
  three backends for scalars 0,1,2,n-1, arithmetic/inversion, ladder and
  affine conversion, plus full-width scalar decoding. Parameter/return
  checking was disabled to allow intentional taint across helper
  boundaries; expected public outputs/status were explicitly declassified.
  These probes do not establish constant-time behavior of every compiler
  or every high-level protocol path.
- Live comparison against the pinned Go library: **40 cases per backend**
  matched master, normal/hardened/descendant keys, chains, packed public
  points, and Schnorr signatures byte-for-byte. The same application
  smoke exercised ECDSA signing/verification, ordinary ECDH, and complete
  Elligator key exchanges. All three produced the same scenario digest:
  `fbe315ac11f1c5a0167757751fb5332db22982030f5762d967b9b5e253019fb6`.

`make check` includes the six new suites: `test_hash`, `test_secret`,
`test_protocol`, `test_signatures`, `test_bip32`, and
`test_elligatorsquared`. The library still needs no OpenSSL linkage;
OpenSSL remains a test oracle only.

The optional `test_secret_flow` regression additionally poisons SHAKE
input bytes. It is separate from ordinary `make check`, requires Clang
with a working MemorySanitizer runtime, and is reproducible with:

```sh
make BACKEND=58 check-secret-flow
make BACKEND=29 check-secret-flow
```

Both current targets run the probe. `MSAN_CC` selects the instrumenting compiler;
this is a branch/address-flow check, not a statistical timing benchmark.

## 13. Differential fuzzing

The optional differential target compiles the 9×58 and 18×29 serial
implementations into one instrumented process. OpenSSL independently
checks arithmetic, point encodings, equations, ECDSA, ECDH and SHAKE; the
custom Schnorr, HD and Elligator paths use cross-backend checks and composed
OpenSSL primitives. The optional Go oracle additionally checks Schnorr and HD.
OpenSSL is a test dependency, not a library dependency.

Build and replay the deterministic structured corpus:

```sh
make fuzz
make fuzz-corpus
build/fuzz-g6-p5/differential \
  build/fuzz-g6-p5/corpus -seed=521 -timeout=20
```

`FUZZ_BUILD` defaults to `build/fuzz-g$(WINDOW_G)-p$(WINDOW_P)`.
`tests/fuzz/corpus.py` emits malformed
and canonical encodings, boundary scalars, empty and multi-rate hashes,
mutated signatures, HD transitions, and Elligator exchange cases. A corpus
directory may also be replaced with individual files for standalone replay.

The Go comparison process is optional and is never started implicitly. Build
it from the pinned checkout, then set the executable path for the same replay:

```sh
make fuzz-go FUZZ_REFERENCE=/tmp/libp521-reference
P521_FUZZ_GO=$PWD/build/fuzz-g6-p5/go-oracle \
  build/fuzz-g6-p5/differential build/fuzz-g6-p5/corpus
```

The Go process is persistent for one harness lifetime. Its framed IPC has
bounded fields and deadlines; configured startup, protocol, and child failures
are fatal rather than silently disabling the oracle. With `P521_FUZZ_GO`
unset, the C/OpenSSL differential target remains usable without the Go tree.

## 14. Historical throughput comparison

These measurements predate removal of the AVX2 backend. Its results are
retained for historical comparison and cannot be reproduced with current code.

Measured on an AMD Ryzen 5 2500U under KVM, Linux x86-64, pinned to CPU 0.
The C library was compiled with GCC 16.2.1 `-O3`, windows G=6/P=5;
OpenSSL was 4.1.0 and Go was 1.27.4. The Go upstream is pinned to
`848ce8e45789d1e3e310203b5d0944752354abce`. Numbers are single-threaded
operations per second, calculated from the median elapsed time of five
rotated samples. They are specific to this host and workload.

| Implementation | Public equation | Schnorr sign | Schnorr verify |
|---|---:|---:|---:|
| C 9×58 serial | 1,025 | 147 | 1,006 |
| C 18×29 serial | 599 | 97 | 598 |
| C 18×29 AVX2 | 930 | 119 | 880 |
| Go libp521 | 654 | 447 | 624 |
| OpenSSL | 1,865 | — | — |

The equation is `aG+bP` with canonical 66-byte scalars, a validated
uncompressed SEC1 input point and uncompressed output; infinity is encoded
as 133 zero bytes. The timed loops include point/scalar decoding, validation,
and output serialization but exclude context initialization. Each sample
ran 1,000 equations over the same 32 deterministic full-width random
vectors. All implementations first matched an independent Python oracle
on 53 edge and random vectors, and all timed checksums matched. OpenSSL uses
`EC_POINT_mul`; Go composes separate fixed- and variable-base multiplies;
the C backend uses joint wNAF. Thus this is an API/workload comparison,
not an isolated field-multiplication comparison.

The Schnorr columns use the identical libp521/v4 SHAKE profile and
16 synthetic keys (small scalars 1–16), messages of 32–47 bytes and
deterministic auxiliary data; each sample ran 100 operations. Signing
includes transcript hashing and self-verification; verification includes
parsing and hashing. Go's internal profile API excludes public-wrapper
overhead. Timed checksums matched across implementations. The small-key
fixture can influence data-dependent implementations; it is not a
representative random-key signing benchmark or a constant-time comparison.
OpenSSL does not implement this Schnorr profile, so no ECDSA number is
substituted. Secret-path security properties and table strategies also
differ; throughput alone does not establish equivalent side-channel safety.

On this workload OpenSSL's equation throughput was 1.82× the C 9×58
backend's; C 9×58 was 1.57× the Go separate-multiply equation and 1.61×
its Schnorr verification throughput. AVX2 improved the 18×29 equation
throughput by 1.55× but remained 9% below 9×58. The C 9×58 Schnorr signer
was 3.03× slower than Go on the stated synthetic signing fixture.

Raw samples and metadata are in
[`bench/throughput-equation-results.json`](bench/throughput-equation-results.json)
and [`bench/throughput-schnorr-results.json`](bench/throughput-schnorr-results.json).
To run a current comparison of the remaining implementations, first run
`make BACKEND=58 all` and `make BACKEND=29 all`:

```sh
cc -O3 -std=c11 -Wall -Wextra bench/openssl_equation.c -lcrypto -o build/openssl-equation
taskset -c 0 python3 bench/compare.py \
  --c-bin build/58-g6-p5/bench --c-bin build/29-g6-p5/bench \
  --c-bin build/openssl-equation \
  --reference /tmp/libp521-reference --cases 32 --iterations 1000 \
  --samples 5 --output build/throughput-equation.json
taskset -c 0 python3 bench/schnorr_compare.py \
  --reference /tmp/libp521-reference --iterations 100 --samples 5 \
  --output build/throughput-schnorr.json
```

Select an allowed CPU when CPU 0 is unavailable. The benchmark scripts build
the pinned Go code in a temporary checkout and do not modify the supplied
reference tree. These measurements are not a security audit.

## 15. Public equation optimization experiments

Starting from commit `ab63af2`, we tested separate and combined changes against
the same 32-vector `aG+bP` workload as section 14. The retained implementation
keeps every field result canonical: its 9×58 public reduction splits wide
coefficients independently before carry propagation. Its variable-point odd
multiples remain Jacobian, avoiding two per-equation affine inversions. The
first multiple, which is already affine, uses mixed addition. Secret field
reduction is unchanged.

On the same Ryzen 5 2500U/KVM host, GCC 16.2.1 `-O3`, windows G=6/P=5,
five rotated samples of 1,500 equations gave:

| Implementation | Median µs/equation | Median equations/s |
|---|---:|---:|
| Previous 9×58 | 978.6 | 1,022 |
| Optimized 9×58 | 758.9 | 1,318 |
| Previous 18×29 | 1,661.9 | 602 |
| Optimized 18×29 | 1,616.9 | 618 |
| OpenSSL 4.1.0 | 559.3 | 1,788 |

The 9×58 changes improved throughput 28.9% but did not reach OpenSSL:
the optimized median is 35.7% slower in latency, or 73.7% of OpenSSL's
throughput. The 18×29 result is measured on x86-64, not a 32-bit device.
All five implementations matched 53 independent Python-oracle vectors and
the timed checksums. The benchmark includes parsing, validation, per-point
table creation and output serialization, excluding context creation.

One separate five-sample run compared the isolated hypotheses: baseline
964 µs, coefficient-split reduction only 777 µs, reduction plus projective
table 764 µs, and those changes with mixed addition for the first table
entry 723 µs. Different windows and runs have overlapping sample ranges;
defaults remain G=6/P=5. Granular measurements of the reduction-only
candidate gave 109.4 → 86.8 ns for field multiplication and 100.2 → 78.8 ns
for squaring. These independent phases are not additive. A separate run
measured the final code's variable-point precomputation at 11.5 µs versus
138.9 µs for the previous affine table, with more expensive projective
additions during the joint loop.

Raw samples, workload hashes, ranges and timing scope are retained in
[`bench/optimization-final.json`](bench/optimization-final.json),
[`bench/optimization-experiments.json`](bench/optimization-experiments.json),
[`bench/optimization-granular.json`](bench/optimization-granular.json) and
[`bench/optimization-granular-combined.json`](bench/optimization-granular-combined.json).
The isolated experiment binaries were temporary; the committed baseline and
the retained source can be rebuilt to reproduce their comparison. These
measurements are not a constant-time or security audit.
