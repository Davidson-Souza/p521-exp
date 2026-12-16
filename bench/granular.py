#!/usr/bin/env python3
"""Run standalone granular binaries; preserve samples rather than subtract overhead.

Example (compile each granular.c against the corresponding source tree first):
  python3 bench/granular.py --binary before=/tmp/before-granular \
      --binary after=./build/granular --samples 5 --iterations 100 \
      --cpu auto --output granular-results.json

The first label is the ratio reference. Sample order rotates each round. Every
binary invocation validates its fixtures before timing; setup is not included in
operation timings. Independently measured phases are not an additive breakdown.
"""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import time


def positive(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def parse_binary(value):
    label, separator, filename = value.partition("=")
    if not separator or not label or not filename:
        raise argparse.ArgumentTypeError("expected LABEL=PATH")
    path = Path(filename).expanduser().resolve()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise argparse.ArgumentTypeError(f"not an executable file: {path}")
    return label, path


def digest_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_sample(stdout, label, iterations):
    records = [json.loads(line) for line in stdout.splitlines() if line.strip()]
    if not records or any(not isinstance(record, dict) for record in records):
        raise ValueError(f"{label}: expected JSON object records")
    metadata, *operations = records
    if (metadata.get("schema") != 1 or metadata.get("benchmark") != "p521-granular"
            or metadata.get("base_iterations") != iterations):
        raise ValueError(f"{label}: incompatible benchmark metadata")
    names = set()
    for record in operations:
        name = record.get("operation")
        count = record.get("iterations")
        duration = record.get("ns_per_op")
        elapsed = record.get("elapsed_ns")
        checksum = record.get("checksum")
        if not isinstance(name, str) or not name or name in names:
            raise ValueError(f"{label}: missing or duplicate operation")
        if type(count) is not int or count < 1:
            raise ValueError(f"{label}/{name}: invalid iteration count")
        if (not isinstance(duration, (int, float)) or not math.isfinite(duration) or duration <= 0
                or not isinstance(elapsed, (int, float)) or not math.isfinite(elapsed) or elapsed <= 0):
            raise ValueError(f"{label}/{name}: nonpositive/nonfinite timing; increase iterations")
        if abs(duration * count - elapsed) > 1 + count * 0.000001:
            raise ValueError(f"{label}/{name}: inconsistent operation normalization")
        if (not isinstance(checksum, str) or len(checksum) != 16
                or any(char not in "0123456789abcdef" for char in checksum)):
            raise ValueError(f"{label}/{name}: invalid result checksum")
        names.add(name)
    if not operations:
        raise ValueError(f"{label}: no operation samples")
    return metadata, operations


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", action="append", type=parse_binary, required=True, metavar="LABEL=PATH")
    parser.add_argument("--samples", type=positive, default=5, help="rounds per binary (default: 5)")
    parser.add_argument("--iterations", type=positive, default=100, help="base iterations; each phase reports its scaled count")
    parser.add_argument("--cpu", nargs="?", const="auto", metavar="auto|CPU", help="pin to one allowed CPU; auto selects the lowest")
    parser.add_argument("--output", type=Path, required=True, help="write raw samples, summary, and reference ratios as JSON")
    args = parser.parse_args()
    labels = [label for label, _ in args.binary]
    if len(set(labels)) != len(labels):
        parser.error("binary labels must be unique")
    allowed = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None
    selected = None
    if args.cpu is not None:
        if allowed is None or not hasattr(os, "sched_setaffinity"):
            parser.error("CPU affinity is unavailable on this platform")
        if args.cpu == "auto":
            selected = allowed[0]
        else:
            try:
                selected = int(args.cpu)
            except ValueError:
                parser.error("--cpu must be 'auto' or an integer CPU identifier")
            if selected not in allowed:
                parser.error(f"CPU {selected} is outside the allowed cpuset {allowed}")
        os.sched_setaffinity(0, {selected})
    result = {
        "schema": 1,
        "benchmark": "p521-granular-comparison",
        "reference": labels[0],
        "samples_per_binary": args.samples,
        "base_iterations": args.iterations,
        "host": {"platform": platform.platform(), "machine": platform.machine(),
                 "python": platform.python_version(), "allowed_cpus": allowed, "selected_cpu": selected},
        "ratio_definition": "reference median ns/op divided by binary median ns/op; greater than 1 is faster",
        "timing_contract": "Independent fixture timings; no subtraction of harness baselines and no additive phase totals.",
        "binaries": {},
        "execution_order": [],
        "raw_samples": [],
        "summary": {},
        "ratios_by_operation": {},
    }
    for label, path in args.binary:
        result["binaries"][label] = {"path": str(path), "sha256": digest_file(path)}
    expected_metadata = {}
    expected_results = {}
    representation_results = {}
    operation_names = None
    values = {label: {} for label in labels}
    for sample in range(args.samples):
        shift = sample % len(args.binary)
        order = args.binary[shift:] + args.binary[:shift]
        result["execution_order"].append([label for label, _ in order])
        for label, path in order:
            command = [str(path), "--iterations", str(args.iterations)]
            start = time.monotonic()
            completed = subprocess.run(command, check=False, text=True, capture_output=True)
            wall = time.monotonic() - start
            if completed.returncode:
                raise RuntimeError(f"{label}: exited {completed.returncode}\n{completed.stderr}\n{completed.stdout}")
            metadata, operations = parse_sample(completed.stdout, label, args.iterations)
            stable_metadata = {key: value for key, value in metadata.items() if key != "fixture_setup_and_validation_ns"}
            if label in expected_metadata and expected_metadata[label] != stable_metadata:
                raise ValueError(f"{label}: metadata changed between samples")
            expected_metadata[label] = stable_metadata
            names = [record["operation"] for record in operations]
            if operation_names is not None and names != operation_names:
                raise ValueError(f"{label}: operation set/order differs from other samples")
            operation_names = names
            for record in operations:
                name = record["operation"]
                key = (label, name)
                stable_result = (record["iterations"], record["checksum"])
                if key in expected_results and expected_results[key] != stable_result:
                    raise ValueError(f"{label}/{name}: iteration count or checksum changed between samples")
                expected_results[key] = stable_result
                representation = (metadata["backend"], metadata["window_g"],
                                  metadata["window_p"], name, record["iterations"])
                if (representation in representation_results
                        and representation_results[representation] != record["checksum"]):
                    raise ValueError(f"{label}/{name}: checksum differs between same-backend variants")
                representation_results[representation] = record["checksum"]
                values[label].setdefault(name, []).append(record["ns_per_op"])
            result["raw_samples"].append({"round": sample, "label": label, "command": command,
                                          "wall_seconds": wall, "metadata": metadata,
                                          "operations": operations, "stderr": completed.stderr})
            print(f"round {sample + 1}/{args.samples}: {label} complete ({wall:.3f}s wall)", file=sys.stderr)
    for label in labels:
        result["summary"][label] = {}
        for name in operation_names:
            timings = values[label][name]
            result["summary"][label][name] = {
                "samples": len(timings), "iterations_per_sample": expected_results[(label, name)][0],
                "median_ns_per_op": statistics.median(timings), "min_ns_per_op": min(timings),
                "max_ns_per_op": max(timings), "range_ns_per_op": max(timings) - min(timings),
            }
    for name in operation_names:
        reference = result["summary"][labels[0]][name]["median_ns_per_op"]
        result["ratios_by_operation"][name] = {
            label: reference / result["summary"][label][name]["median_ns_per_op"] for label in labels
        }
    args.output.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(f"Reference: {labels[0]}; ratios >1 are faster. Independent phases, not additive.")
    print(f"{'operation':43} {'binary':18} {'median ns/op':>14} {'min..max ns/op':>25} {'ratio':>9}")
    for name in operation_names:
        for label in labels:
            summary = result["summary"][label][name]
            span = f"{summary['min_ns_per_op']:.2f}..{summary['max_ns_per_op']:.2f}"
            print(f"{name:43} {label:18} {summary['median_ns_per_op']:14.2f} {span:>25} "
                  f"{result['ratios_by_operation'][name][label]:9.4f}")
    print(f"Raw samples and summaries: {args.output}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        print(f"granular.py: {error}", file=sys.stderr)
        sys.exit(1)
