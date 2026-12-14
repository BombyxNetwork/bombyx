#!/usr/bin/env python3

import hashlib
import struct

PATTERN = [0, 1, 8, 9, 64, 65, 72, 73]
M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF
TAG = b"bombyx/test/x3-transcript"


def splitmix_i8(length: int, seed: int) -> list[int]:
    out, x = [], seed
    for _ in range(length):
        x = (x + 0x9E3779B97F4A7C15) & M64
        z = x
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
        z ^= z >> 31
        out.append(z % 255 - 128)
    return out


def valid_offset(o: int) -> bool:
    return o % 2 == 0 and o % 16 < 8 and o % 128 < 64


def full_tiles(dim: int) -> list[list[int]]:
    return [[o + d for d in PATTERN] for o in range(dim) if o + PATTERN[-1] < dim and valid_offset(o)]


def transcript(a: list[int], bt: list[int], m: int, n: int, k: int, r: int):
    rows_a = [a[i * k:(i + 1) * k] for i in range(m)]
    rows_b = [bt[j * k:(j + 1) * k] for j in range(n)]
    acc = [[0] * n for _ in range(m)]
    rt, ct = full_tiles(m), full_tiles(n)
    jps = [[0] * 16 for _ in range(len(rt) * len(ct))]

    def add(lo, hi):
        for i in range(m):
            ar, row = rows_a[i][lo:hi], acc[i]
            for j in range(n):
                row[j] += sum(p * q for p, q in zip(ar, rows_b[j][lo:hi]))

    chunks = k // r
    for ch in range(chunks):
        add(ch * r, (ch + 1) * r)
        tid = ch % 16
        for t, rows in enumerate(rt):
            for u, cols in enumerate(ct):
                x = 0
                for i in rows:
                    for j in cols:
                        x ^= acc[i][j] & M32
                jp = jps[t * len(ct) + u]
                jp[tid] = (((jp[tid] << 13) | (jp[tid] >> 19)) & M32) ^ x
    add(chunks * r, k)
    return acc, jps, len(rt), len(ct)


def digest(acc, jps) -> bytes:
    data = b"".join(struct.pack("<i", v) for row in acc for v in row)
    data += b"".join(struct.pack("<I", v) for jp in jps for v in jp)
    return hashlib.sha384(bytes([len(TAG)]) + TAG + data).digest()


CASES = [(80, 96, 1024, 64, 1, 2), (76, 130, 2112, 128, 3, 4)]


def main():
    assert [o for o in range(130) if valid_offset(o)][:6] == [0, 2, 4, 6, 16, 18]
    for m, n, k, r, sa, sb in CASES:
        a, bt = splitmix_i8(m * k, sa), splitmix_i8(n * k, sb)
        acc, jps, nrt, nct = transcript(a, bt, m, n, k, r)
        print(f"m={m} n={n} k={k} r={r} tiles={nrt}x{nct}")
        print("  a_head      ", a[:8])
        print("  c00         ", acc[0][0])
        print("  jackpot0    ", [hex(v) for v in jps[0][:4]])
        print("  digest      ", digest(acc, jps).hex())


if __name__ == "__main__":
    main()
