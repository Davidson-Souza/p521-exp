#!/usr/bin/env python3
"""Compare matching libp521/v4 Schnorr operations; run under taskset if desired."""
import argparse
import json
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import tempfile

from compare import PIN, checkout_reference, run

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, default=Path('/tmp/libp521-reference'))
    parser.add_argument('--iterations', type=int, default=100)
    parser.add_argument('--samples', type=int, default=5)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.iterations < 1 or args.samples < 1:
        parser.error('iterations and samples must be positive')
    with tempfile.TemporaryDirectory(prefix='p521-schnorr-bench-') as temporary:
        directory = Path(temporary)
        checkout = checkout_reference(directory, args.reference.resolve())
        command = checkout / 'cmd/p521schnorr'
        command.mkdir(parents=True)
        shutil.copyfile(ROOT / 'bench/schnorr_go.go', command / 'main.go')
        go_binary = directory / 'schnorr-go'
        run(['go', 'build', '-trimpath', '-o', go_binary, './cmd/p521schnorr'], cwd=checkout)
        binaries = [('Go libp521', go_binary)]
        for backend in ('58', '29'):
            lib = ROOT / f'build/{backend}-g6-p5/libp521.a'
            if not lib.is_file():
                raise RuntimeError(f'missing {lib}; run make BACKEND={backend} all')
            binary = directory / ('schnorr-' + backend)
            run(['cc', '-O3', '-std=c99', '-I' + str(ROOT / 'include'),
                 ROOT / 'bench/schnorr.c', lib, '-o', binary])
            binaries.append(('C ' + backend, binary))
        samples = {name: [] for name, _ in binaries}
        checksums = {}
        for sample in range(args.samples):
            offset = sample % len(binaries)
            for name, binary in binaries[offset:] + binaries[:offset]:
                rows = [json.loads(line) for line in run([binary, '--iterations', args.iterations]).splitlines()]
                if len(rows) != 3 or {row['operation'] for row in rows[1:]} != {'schnorr_sign', 'schnorr_verify'}:
                    raise RuntimeError(f'{name}: unexpected benchmark output')
                for row in rows[1:]:
                    if row['iterations'] != args.iterations or row['ns_per_op'] <= 0:
                        raise RuntimeError(f'{name}: invalid measurement')
                    previous = checksums.setdefault(row['operation'], row['checksum'])
                    if previous != row['checksum']:
                        raise RuntimeError(f'{name}: checksum mismatch for {row["operation"]}')
                samples[name].append(rows)
        summary = {}
        for name, measurements in samples.items():
            summary[name] = {}
            for operation in ('schnorr_sign', 'schnorr_verify'):
                times = [next(row['ns_per_op'] for row in rows[1:] if row['operation'] == operation)
                         for rows in measurements]
                summary[name][operation] = {'median_ns': statistics.median(times), 'min_ns': min(times),
                                            'max_ns': max(times), 'samples_ns': times}
        report = {'commit': PIN, 'platform': platform.platform(), 'go_version': run(['go', 'version']).strip(),
                  'cc_version': run(['cc', '--version']).splitlines()[0], 'iterations': args.iterations,
                  'samples': args.samples, 'checksums': checksums, 'summary': summary,
                  'metadata': {name: rows[0][0] for name, rows in samples.items()}}
        text = json.dumps(report, indent=2, sort_keys=True) + '\n'
        args.output.write_text(text, encoding='utf-8')
        print(text, end='')


if __name__ == '__main__':
    main()
