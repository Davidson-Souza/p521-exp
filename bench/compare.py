#!/usr/bin/env python3
"""Cross-check identical public aG+bP equations, then time the same corpus.

Requires prebuilt C bench binaries, Python 3, git, and Go >= 1.24. The upstream
checkout is never edited: a temporary clone receives a small exported adapter.
No Schnorr signature is compared to ECDSA. C ECDSA timing is unmatched.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import tempfile

PIN = "848ce8e45789d1e3e310203b5d0944752354abce"
UPSTREAM = "https://github.com/Roasbeef/libp521.git"
PRIME = (1 << 521) - 1
ORDER = int("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 16)
GX = int("00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3d"
         "baa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66", 16)
GY = int("011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e66"
         "2c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650", 16)
GENERATOR = (GX, GY)


def add(p, q):
    """Independent, deliberately simple Python affine oracle (not timed)."""
    if p is None:
        return q
    if q is None:
        return p
    x, y = p
    xx, yy = q
    if x == xx:
        if (y + yy) % PRIME == 0:
            return None
        slope = (3 * x * x - 3) * pow(2 * y, -1, PRIME) % PRIME
    else:
        slope = (yy - y) * pow(xx - x, -1, PRIME) % PRIME
    rx = (slope * slope - x - xx) % PRIME
    return rx, (slope * (x - rx) - y) % PRIME


def mul(k, p=GENERATOR):
    result = None
    while k:
        if k & 1:
            result = add(result, p)
        p = add(p, p)
        k >>= 1
    return result


def scalar(k):
    return k.to_bytes(66, "big").hex()


def point(p):
    if p is None:
        return "00" * 133
    return "04" + scalar(p[0]) + scalar(p[1])


def draw(index, role):
    data = f"libp521-comparison-v1:{index}:{role}".encode("ascii")
    return int.from_bytes(hashlib.shake_256(data).digest(66), "big") % ORDER


def make_vectors(count):
    cases = [(a, 1, b) for a in (0, 1, ORDER - 1) for b in (0, 1, ORDER - 1)]
    cases += [(1, ORDER - 1, 1), (1 << 520, 1, ORDER - (1 << 520))]
    for bit in (28, 29, 57, 58, 63, 64, 127, 255, 511, 520):
        cases.append((1 << bit, 7, ORDER - (1 << bit)))
    random_cases = [(draw(i, "a"), draw(i, "point") or 1, draw(i, "b")) for i in range(count)]
    cases.extend(random_cases)
    encoded, expected = [], []
    cache = {1: GENERATOR, ORDER - 1: (GX, PRIME - GY)}
    for a, d, b in cases:
        if d not in cache:
            cache[d] = mul(d)
        encoded.append(f"{scalar(a)} {point(cache[d])} {scalar(b)}\n")
        expected.append(point(mul((a + b * d) % ORDER)))
    # The hot corpus contains full-width deterministic random scalars and varied
    # public points, not the exceptional zero/cancellation correctness cases.
    return "".join(encoded), expected, "".join(encoded[-count:])


def run(command, *, data=None, cwd=None):
    result = subprocess.run([str(x) for x in command], input=data, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd)
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(map(str, command))}\n{result.stderr}")
    return result.stdout


def checkout_reference(directory, source):
    checkout = directory / "upstream"
    # --no-hardlinks makes the temporary checkout independent of local object
    # storage. Neither adapters nor build artifacts touch the supplied clone.
    origin = str(source) if source.exists() else UPSTREAM
    run(["git", "clone", "--no-checkout", "--no-hardlinks", origin, checkout])
    try:
        run(["git", "cat-file", "-e", PIN + "^{commit}"], cwd=checkout)
    except RuntimeError:
        run(["git", "fetch", UPSTREAM, PIN], cwd=checkout)
    run(["git", "checkout", "--detach", PIN], cwd=checkout)
    if run(["git", "rev-parse", "HEAD"], cwd=checkout).strip() != PIN:
        raise RuntimeError("upstream pin mismatch")
    return checkout


def prepare_reference(directory, source):
    checkout = checkout_reference(directory, source)
    here = Path(__file__).resolve().parent
    shutil.copyfile(here / "reference_bridge.go", checkout / "internal/curve/comparison_bridge.go")
    command = checkout / "cmd/p521comparison"
    command.mkdir(parents=True)
    shutil.copyfile(here / "reference.go", command / "main.go")
    binary = directory / "reference"
    run(["go", "build", "-trimpath", "-o", binary, "./cmd/p521comparison"], cwd=checkout)
    return binary


def benchmark_sample(binary, workload, iterations):
    rows = [json.loads(line) for line in run(
        [binary, "--bench-vectors", iterations], data=workload).splitlines()]
    timing = next(row for row in rows if row.get("operation") == "aG+bP")
    return {"metadata": rows[0], "timing": timing}


def summarize(binary, runs):
    values = [row["timing"]["ns_per_op"] for row in runs]
    return {"binary": str(binary), "median_ns_per_op": statistics.median(values),
            "min_ns_per_op": min(values), "max_ns_per_op": max(values), "samples": runs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--c-bin", action="append", type=Path,
                        help="prebuilt C bench executable; repeat for multiple backends")
    parser.add_argument("--reference", type=Path, default=Path("/tmp/libp521-reference"))
    parser.add_argument("--cases", type=int, default=32, help="random cases in addition to deterministic edges")
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--output", type=Path, help="also save the complete JSON report")
    args = parser.parse_args()
    if min(args.cases, args.iterations, args.samples) <= 0:
        parser.error("cases, iterations, samples must be positive")
    binaries = [p.resolve() for p in (args.c_bin or [Path("build/58-g6-p5/bench")])]
    for binary in binaries:
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"missing executable {binary}; build the C benchmark first")
    vectors, expected, workload = make_vectors(args.cases)
    with tempfile.TemporaryDirectory(prefix="p521-comparison-") as temp:
        reference = prepare_reference(Path(temp), args.reference.resolve())
        for binary in [reference] + binaries:
            actual = run([binary, "--vectors"], data=vectors).splitlines()
            if len(actual) != len(expected):
                raise RuntimeError(f"{binary}: expected {len(expected)} results, received {len(actual)}")
            for index, (got, want) in enumerate(zip(actual, expected)):
                if got != want:
                    raise RuntimeError(f"{binary}: vector {index} mismatch\ninput: {vectors.splitlines()[index]}\ngot: {got}\nwant: {want}")
        implementations = [reference] + binaries
        samples = {binary: [] for binary in implementations}
        # Rotate sample order to avoid systematically favoring one backend as
        # the host warms up. Each executable times only its in-process loop.
        for sample in range(args.samples):
            offset = sample % len(implementations)
            for binary in implementations[offset:] + implementations[:offset]:
                samples[binary].append(benchmark_sample(binary, workload, args.iterations))
        baseline = summarize(reference, samples[reference])
        results = [summarize(binary, samples[binary]) for binary in binaries]
        checksum = baseline["samples"][0]["timing"]["checksum"]
        for result in [baseline] + results:
            if any(row["timing"]["checksum"] != checksum for row in result["samples"]):
                raise RuntimeError("timed workload checksum mismatch")
        for result in results:
            result["speedup_vs_upstream_separate_multiply"] = baseline["median_ns_per_op"] / result["median_ns_per_op"]
        report = {
            "upstream_url": UPSTREAM, "upstream_commit": PIN,
            "platform": platform.platform(), "machine": platform.machine(),
            "go_version": run(["go", "version"]).strip(),
            "python_version": platform.python_version(),
            "equation": "aG+bP; canonical scalars, validated SEC1 input, uncompressed output",
            "baseline_scope": "upstream mulBase(a).add(P.mul(b)); separate scalar multiplications, not joint wNAF",
            "protocol_scope": "equation only; upstream Schnorr is not ECDSA; C ECDSA timings are unmatched",
            "timing_scope": "hot equation including decoding/validation and serialization; setup reported separately; process startup excluded; rotated interleaved samples",
            "seed": "SHAKE256(libp521-comparison-v1:<index>:<role>) modulo n",
            "differential_vectors": len(expected), "random_vectors": args.cases,
            "vector_sha256": hashlib.sha256(vectors.encode("ascii")).hexdigest(),
            "workload_sha256": hashlib.sha256(workload.encode("ascii")).hexdigest(),
            "upstream": baseline, "c_results": results,
        }
        text = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(text, encoding="utf-8")
        print(text, end="")


if __name__ == "__main__":
    main()
