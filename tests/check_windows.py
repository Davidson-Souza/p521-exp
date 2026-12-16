#!/usr/bin/env python3
"""Build and exercise configured wNAF widths against the OpenSSL API oracle."""
import argparse
import os
from pathlib import Path
import subprocess


def run(command, root, env):
    result = subprocess.run(command, cwd=root, env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode:
        raise RuntimeError(f"{' '.join(command)}\n{result.stdout}")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backends", nargs="+", choices=["58", "29", "avx2"],
                        default=["58", "29", "avx2"])
    parser.add_argument("--windows", nargs="+", type=int, choices=range(2, 17),
                        default=list(range(2, 17)))
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    env = dict(os.environ, P521_TEST_ITERS="4")
    for backend in args.backends:
        pairs = [(w, w) for w in args.windows]
        pairs.extend([(2, 16), (16, 2)])
        for g, p in dict.fromkeys(pairs):
            binary = f"build/{backend}-g{g}-p{p}/test_api"
            run(["make", "-j2", f"BACKEND={backend}", f"WINDOW_G={g}",
                 f"WINDOW_P={p}", binary], root, env)
            output = run([str(root / binary)], root, env)
            print(f"g={g:2d} p={p:2d} {output.strip()}", flush=True)
    # Both knobs must reject the two closest out-of-range values.
    for knob in ["P521_WINDOW_G", "P521_WINDOW_P"]:
        for width in [1, 17]:
            result = subprocess.run([os.environ.get("CC", "cc"), "-std=c99",
                                     "-fsyntax-only", f"-D{knob}={width}",
                                     "src/p521.c"], cwd=root, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if result.returncode == 0 or f"{knob} must be between 2 and 16" not in result.stderr:
                raise RuntimeError(f"invalid {knob}={width} was not rejected as expected")
    print("Window boundary rejection: ok")


if __name__ == "__main__":
    main()
