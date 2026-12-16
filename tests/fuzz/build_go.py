#!/usr/bin/env python3
"""Build the optional fuzz oracle from an independent, exactly pinned checkout.

Requires Go >= 1.24. Only this explicit build step may clone/fetch upstream;
P521_FUZZ_GO points the harness at the resulting binary, never this script.
"""
import argparse
from pathlib import Path
import shutil
import sys
import tempfile

# Import the repository helper rather than relying on the caller's cwd or an
# unrelated installed package named bench.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "bench"))
from compare import PIN, run, checkout_reference


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path,
                        default=Path("/tmp/libp521-reference"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="p521-fuzz-go-") as temporary:
        checkout = checkout_reference(Path(temporary), args.reference.resolve())
        command = checkout / "cmd" / "p521fuzz"
        command.mkdir(parents=True)
        shutil.copyfile(Path(__file__).with_name("go_main.go"), command / "main.go")
        run(["go", "build", "-trimpath", "-o", output, "./cmd/p521fuzz"],
            cwd=checkout)
    print(f"Built Go fuzz oracle at {output} (libp521 {PIN})")


if __name__ == "__main__":
    main()
