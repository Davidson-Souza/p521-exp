# Building, testing, and benchmarking

From the repository root, see also the [README](../README.md), the [implementation guide](IMPLEMENTATION.md), and [CURVE.md](../CURVE.md). The library is experimental; successful checks are not a security audit.

## Requirements and build

The baseline is C99, a C compiler, `make`, and an archiver (`ar`). The default 9×58 field backend requires compiler support for unsigned 128-bit integers, as provided by GCC and Clang. The library has no default external runtime library dependencies. `make all` builds a static archive and two C benchmark executables; it does not install anything:

```sh
make -j4 all
# build/58-g6-p5/libp521.a, build/58-g6-p5/bench, build/58-g6-p5/granular
```

Include `p521.h` from `include/` and link the archive, for example `cc -std=c99 -Iinclude application.c build/58-g6-p5/libp521.a -o application`. Supply your own application and any dependencies it needs. `CC`, `AR`, `CFLAGS`, `CPPFLAGS`, `LDFLAGS`, and `BUILD` may be set on the make command line. Default `CFLAGS` include optimization, debug information and warnings. Paths default to `build/<backend>-g<WINDOW_G>-p<WINDOW_P>`; changes to compiler or flags do not themselves invalidate objects, so choose a fresh `BUILD=build/my-config` for each such configuration. `make clean` removes the whole `build` directory.

## Backends, windows, and cross-compilation

```sh
make -j4 BACKEND=29 all
make -j4 BACKEND=58 WINDOW_G=16 WINDOW_P=5 all
```

`BACKEND=58` uses nine field limbs and 128-bit accumulators; `BACKEND=29` uses eighteen limbs and 64-bit accumulators. Choose 29 explicitly for a 32-bit target. Scalar arithmetic has a portable fallback when 128-bit integers are unavailable. `WINDOW_G` and `WINDOW_P` independently range from 2 through 16, defaulting to 6 and 5; invalid widths fail compilation. Larger windows increase context or scratch size and precomputation cost, not necessarily throughput. Query the public size APIs rather than assuming sizes. See [memory and algorithms](IMPLEMENTATION.md#memory-and-public-group-arithmetic).

Cross-build by supplying a target compiler/archiver and appropriate target flags, sysroot and libraries, e.g. `make BACKEND=29 CC=<target-cc> AR=<target-ar> BUILD=build/target-29 build/target-29/libp521.a`. Replace the placeholders with your toolchain commands. Cross-running tests additionally requires target OpenSSL headers and libraries, a compatible target runtime, and a way to execute the binaries; the Makefile runs them directly, so use a suitable execution environment or run the built binaries on the target. Native 32-bit linking and execution have not been verified; forcing the fallback on a 64-bit host is not a substitute for 32-bit cross-execution.

## Tests

`make check` needs OpenSSL development headers, `libcrypto`, and `pkg-config` (`pkg-config --libs libcrypto` supplies the link flags). Tests include independent OpenSSL arithmetic and EC comparisons, API, hash, secret arithmetic, protocol, signature, HD and Elligator suites. For nonstandard OpenSSL locations, pass appropriate include and link flags via `CPPFLAGS` and `LDFLAGS` and configure `PKG_CONFIG_PATH` as needed.

```sh
make -j4 check
make -j4 BACKEND=29 check
# Force the 29-bit backend and the no-128-bit scalar fallback on this host:
make check-portable
# API window matrix and invalid-width compile checks (can be expensive):
python3 tests/check_windows.py
# Optional restricted matrix; asymmetric boundary cases are still included:
python3 tests/check_windows.py --backends 29 --windows 2 5 16
```

The window script runs `test_api`, not the entire suite, at each configuration. The optional secret-flow probe requires Clang and a working MemorySanitizer runtime:

```sh
make BACKEND=58 check-secret-flow
make BACKEND=29 check-secret-flow
```

`MSAN_CC` selects its compiler. This probes some tainted-secret branch/address flows with parameter/return checking disabled for intentional taint; it is not a proof of constant-time execution or complete protocol coverage. A separate sanitizer build can be made, for example:

```sh
make -j4 BACKEND=58 BUILD=build/sanitize-58 \
  CFLAGS='-O1 -g -std=c99 -Wall -Wextra -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie' \
  LDFLAGS='-fsanitize=address,undefined -no-pie' all check
```

## Differential fuzzing

This optional target needs Clang with libFuzzer, AddressSanitizer and UndefinedBehaviorSanitizer, plus OpenSSL 3.2 or later, an EC provider supporting deterministic RFC6979 ECDSA `nonce-type=1`, development files, `pkg-config`, and Python 3 for corpus generation. The oracle checks provider support at startup and fails if it is unavailable. It compiles both field backends into one executable. OpenSSL independently checks arithmetic, point encodings, equations, ECDSA, ECDH and SHAKE; custom Schnorr, HD and Elligator cases also use cross-backend checks and composed OpenSSL primitives. This is not an independent implementation of every protocol.

```sh
make fuzz-smoke                  # builds, generates corpus, requests 256 runs
make fuzz fuzz-corpus
build/fuzz-g6-p5/differential build/fuzz-g6-p5/corpus -runs=500 -seed=521 -max_len=4096 -timeout=20 -artifact_prefix=build/fuzz-g6-p5/
# Replay one saved libFuzzer artifact without a mutation campaign:
build/fuzz-g6-p5/differential path/to/artifact
```

LibFuzzer executes the seed corpus even when it contains more files than the
requested run count. Without `-runs` or another limit, a corpus-directory
invocation starts an ongoing mutation campaign; stop it explicitly.

`FUZZ_BUILD` changes the build/corpus directory; `WINDOW_G` and `WINDOW_P` affect its default name. Use synthetic keys only: libFuzzer preserves failing input bytes. The structured corpus contains malformed and canonical encodings, scalar boundaries, hash, signature, HD and Elligator cases. Preserve failure artifacts and the configuration for replay.

An optional persistent Go oracle checks the upstream profile as well, including Schnorr and HD. It requires Go 1.24 or later, Git, and access to the pinned upstream checkout or network access to obtain it; it is only built on explicit request:

```sh
make fuzz-go FUZZ_REFERENCE=/tmp/libp521-reference
P521_FUZZ_GO="$PWD/build/fuzz-g6-p5/go-oracle" \
  build/fuzz-g6-p5/differential build/fuzz-g6-p5/corpus -runs=500 -seed=521 -max_len=4096 -timeout=20 -artifact_prefix=build/fuzz-g6-p5/
```

The helper uses the pinned upstream revision specified in `bench/compare.py`. With `P521_FUZZ_GO` unset no Go oracle is started; when set, oracle startup or protocol failures are fatal rather than silently ignored.

## Benchmarks

```sh
make bench                       # default public equation, ECDSA, field timings
make granular                    # detailed independent phases, 100 base iterations
build/58-g6-p5/bench --iterations 1000
python3 bench/granular.py --binary current=build/58-g6-p5/granular \
  --samples 5 --iterations 100 --output build/granular-current.json
make compare                     # Go reference comparison; needs Go, Git and reference checkout/network
```

The granular script can accept multiple `--binary label=path` arguments and optionally `--cpu auto`; it records samples, checksums and host metadata. Its phases include selection/checksum overhead and are not additive. The comparison's matched public equation workload should not be confused with comparing ECDSA and Schnorr as equivalent protocols. Report compiler, backend, window settings, CPU and measurement conditions. Measurements and AVX2 results in the historical sections of [CURVE.md](../CURVE.md) describe earlier code, not current performance; AVX2 has been removed.

### Measured optimization research

The retained changes combine Granger–Scott 9×58 multiplication, column-wise
squaring, lower-addition public point formulas, and cached `Z²`/`Z³` in the
variable-point table. Their bounds and memory tradeoffs are described in the
[implementation guide](IMPLEMENTATION.md#memory-and-public-group-arithmetic).
No compiler, ISA, backend-selection, or window defaults changed.

The final matched `aG+bP` run used an AMD Ryzen 5 2500U reported by a KVM guest,
CPU 0 affinity, GCC 16.2.1 with the default generic `-O3` flags, G6/P5, and
OpenSSL 4.1.0. Each implementation ran nine rotated samples of 3,000 equations
over 64 deterministic full-width scalar/point pairs. All implementations also
matched 85 independent Python-oracle edge/random vectors and every timed
checksum. Parsing, validation, per-equation table construction, and output
serialization are timed; immutable context setup is reported separately.
Baseline source is commit `117b88d756670ee3f312e8efc9cb9f5ad8581ba9`.

| Implementation | Median µs/equation | Equations/s | Sample min–max µs |
|---|---:|---:|---:|
| Previous 9×58 | 754.10 | 1,326 | 734.18–927.22 |
| Retained 9×58 | 478.05 | 2,092 | 452.79–551.18 |
| OpenSSL 4.1.0 | 537.14 | 1,862 | 513.40–553.88 |
| Previous 18×29 | 1,578.91 | 633 | 1,514.01–1,998.93 |
| Retained 18×29 | 1,523.04 | 657 | 1,471.60–2,240.81 |

The retained 9×58 path delivered **57.7% more equations/s than the baseline**
and **12.4% more than OpenSSL** in this run. A preceding seven-sample,
32-pair comparison also favored the retained implementation. These are
single-host workload measurements, not a portable speed guarantee or a claim
of equivalent side-channel behavior. Public equation arithmetic remains
variable-time. Outliers are retained, not filtered; the 18×29 measurements
are on x86-64, not native 32-bit execution.

Independent experiments separated field scheduling, the difference multiplier,
and point/table changes before combining them. The column-wise direct
multiplier improved the baseline, but the 45-product multiplier was faster
when paired with the scheduled square. Baseline `-march=native` and Clang
builds were slower here; neither became a default. Early-terminating carry
propagation had only a small, overlapping-sample gain and was not retained.
G10 gave a modest baseline gain at 16 times the generator-table entries; G6
remains the conservative default. A one-inversion affine variable table was
rejected by its arithmetic cost model, not by a benchmark.

[Raw measurements and verification record](../bench/autoresearch-results.json)
include the controls, isolated and combined experiments, final samples,
granular measurements, source fingerprints, compiler/host metadata, and
primary research links. Temporary experimental worktrees are not required
to use the retained implementation.

Reproduce the current comparison:

```sh
make -j4 all
make -j4 BACKEND=29 all
cc -O3 -std=c11 -Wall -Wextra bench/openssl_equation.c \
  $(pkg-config --libs libcrypto) -o build/openssl-equation
taskset -c 0 python3 bench/compare.py \
  --c-bin build/58-g6-p5/bench \
  --c-bin build/29-g6-p5/bench \
  --c-bin build/openssl-equation \
  --cases 64 --iterations 3000 --samples 9 \
  --output build/comparison.json
```

Choose an allowed CPU if CPU 0 is unavailable. To include the old baseline,
build commit `117b88d` in a separate checkout and pass its benchmark as another
`--c-bin`; never reuse objects across source revisions or compiler settings.

Verification of the retained source passed both full backend suites, the
forced no-128-bit scalar suite, all 34 API window configurations (widths 2–16
plus both asymmetric extremes), invalid-width compilation checks, both
MemorySanitizer secret-flow probes, and a 1,000-run ASan/UBSan differential
campaign seeded with 304 structured inputs. A temporary UBSan smoke compared
10,000 raw coefficient cases per backend against schoolbook multiplication
and squaring identities. The granular benchmark checks rescaled
equal/opposite points, signed digits, infinity, aliases, and cached powers
before timing. Clang also produced an i386 object with the 29-bit backend
and a stub for the absent libc `gnu/stubs-32.h`; native 32-bit linking and
execution remain unverified. These checks are not a security audit.

