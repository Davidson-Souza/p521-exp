#!/usr/bin/env python3
"""Generate version-1 synthetic differential seeds; preserve other corpus files."""
import argparse
from pathlib import Path

P = (1 << 521) - 1
N = int('01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
        'fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409', 16)
GX = int('00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3d'
         'baa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66', 16)
GY = int('011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e66'
         '2c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650', 16)

def be(value, size=66):
    return value.to_bytes(size, 'big')

def generate():
    seeds = {}
    def add(name, op, flags, body=b''):
        data = bytes([op, flags]) + body
        assert len(data) <= 4096
        seeds[name] = data
    for op, modulus in [(0, P), (1, N)]:
        values = [0, 1, modulus - 1, modulus, 1 << 29, 1 << 58, 1 << 520, (1 << 528) - 1]
        for subop in range(6):
            for i, value in enumerate(values):
                add(f'arith-{op}-{subop}-{i}', op, 0, bytes([subop]) + be(value) + be(values[(i + 1) % len(values)]))
            add(f'arith-{op}-{subop}-carry', op, 0, bytes([subop]) + be(modulus - 1) * 2)
    for length in [0, 1, 65, 66, 135, 136, 137, 271, 272, 273, 1024]:
        message = bytes((i * 17 + length) & 255 for i in range(length))
        for outputlen in [0, 66, 136, 137, 512]:
            add(f'shake-{length}-{outputlen}', 2, 0, be(outputlen, 2) + b'\x02' + be(length // 2, 2) + message)
    packed = be(GX)
    compressed = b'\x02' + packed
    uncompressed = b'\x04' + packed + be(GY)
    for name, data in [('empty', b''), ('infinity', b'\x00'), ('compressed', compressed),
                       ('uncompressed', uncompressed), ('hybrid', b'\x06' + uncompressed[1:]),
                       ('field-p', b'\x02' + be(P)), ('short', compressed[:-1]),
                       ('long', compressed + b'\x00')]:
        add('sec1-' + name, 3, 0, data)
    for name, data in [('G', packed), ('minus-G', bytes([packed[0] ^ 128]) + packed[1:]),
                       ('zero', bytes(66)), ('p', be(P)), ('reserved', bytes([packed[0] | 2]) + packed[1:]),
                       ('max', bytes([255]) * 66)]:
        add('packed-' + name, 3, 2, data)
    for a, b, d in [(0, 0, 1), (1, 1, N-1), (1, N-1, 1), (N-1, N-1, 7),
                     (N, 1, 1), (1 << 520, 1 << 520, 3)]:
        add(f'equation-{a.bit_length()}-{b.bit_length()}-{d.bit_length()}', 4, 2, be(d) + be(a) + be(b))
    aux = bytes(range(32))
    for op in [5, 8]:
        for i, d in enumerate([0, 1, N-1, N, 1 << 520]):
            add(f'sign-{op}-key-{i}', op, 0, be(d) + aux + b'libp521 fuzz')
        for length in [0, 1, 64, 65, 66, 67, 136, 137, 1024]:
            add(f'sign-{op}-message-{length}', op, 1,
                be(3) + aux + bytes((i * 31) & 255 for i in range(length)))
    controls = bytearray(132)
    controls[:32] = aux
    controls[32:39] = bytes([131, 1, 0, 0, 1, 0, 128])
    for op in [6, 9]:
        add(f'verify-{op}-zero', op, 0, bytes(66 + 132))
        add(f'verify-{op}-range', op, 0, packed + be(N) * 2 + b'fuzz')
        for flags in [1, 5, 9, 17, 3, 7, 11, 15]:
            add(f'verify-{op}-generated-{flags}', op, flags, be(3) + controls + b'fuzz transcript')
    for name, d, peer, flags in [('valid', 3, 7, 3), ('zero-key', 0, GX, 0),
                                 ('invalid-key', N, GX, 0), ('zero-point', 1, 0, 0),
                                 ('invalid-point', 1, P, 0)]:
        add('ecdh-' + name, 7, flags, be(d) + be(peer))
    seed = bytes(range(32))
    for path in [[], [0], [0x80000007, 42], [42, 0x80000007], [0, 1, 0x7fffffff, 0xffffffff]]:
        for neuter in [255, *range(len(path) + 1)]:
            flags = 0 if neuter == 255 else 2
            suffix = '-'.join(str(x) for x in path) or 'root'
            body = bytes([len(seed)]) + seed + bytes([len(path)]) + b''.join(be(x, 4) for x in path) + bytes([neuter])
            add(f'hd-{suffix}-neuter-{neuter}', 10, flags, body)
    for length in [0, 31, 33, 64, 65]:
        add(f'hd-seed-{length}', 10, 0, bytes([length]) + bytes(range(length)) + b'\x00\xff')
    for kind, key in [(0, be(1)), (1, packed), (1, bytes(66))]:
        envelope = b'P521' + bytes([4, 1, kind, 0]) + bytes(72) + key
        assert len(envelope) == 146
        label = f'envelope-{kind}-{key[-1]}'
        add(label, 11, kind, envelope)
        for offset in [0, 4, 5, 6, 7, 8, 12, 80]:
            changed = bytearray(envelope); changed[offset] ^= 1
            add(f'{label}-mutation-{offset}', 11, kind, changed)
        add(label + '-short', 11, kind, envelope[:-1])
        add(label + '-long', 11, kind, envelope + b'\x00')
    half = (P + 1) // 2
    for i, (u, v) in enumerate([(0, 0), (P, P), (half, P-half), (1, P-1),
                                 ((1 << 528)-1, (1 << 528)-1), (17, 31)]):
        add(f'elligator-decode-{i}', 12, 0, be(u) + be(v))
    for d, flags in [(0, 0), (1, 0), (3, 3), (N-1, 3), (N, 0)]:
        add(f'elligator-exchange-{d.bit_length()}-{flags}', 13, flags,
            be(d) + aux + be(7) + bytes(reversed(aux)))
    return seeds

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    seeds = generate()
    for name, data in seeds.items():
        (args.output / ('seed-' + name)).write_bytes(data)
    print(f'wrote {len(seeds)} structured seeds across all 14 operation families to {args.output}')

if __name__ == '__main__':
    main()
