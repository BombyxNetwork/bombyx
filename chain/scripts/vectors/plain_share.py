#!/usr/bin/env python3

import hashlib
import struct

TILE_PATTERN = [0, 1, 8, 9, 64, 65, 72, 73]
LEAF = 1024


def leaf_indices(offset, k):
    out = set()
    for d in TILE_PATTERN:
        r = offset + d
        out.update(range(r * k // LEAF, ((r + 1) * k - 1) // LEAF + 1))
    return sorted(out)


def total_leaves(dim, k):
    return -(-dim * k // LEAF)


def sibling_count(leaves, total):
    cur, n, count = set(leaves), total, 0
    while n > 1 and cur:
        for i in sorted(cur):
            if i % 2 == 1:
                count += (i - 1) not in cur
            else:
                count += (i + 1) not in cur and i + 1 < n
        cur = {i // 2 for i in cur}
        n = -(-n // 2)
    return count


SHAPES = [
    (128, 1024, 0),
    (128, 2048, 0),
    (256, 1536, 16),
    (512, 1536, 32),
    (4096, 4096, 2048 + 384 + 16 + 4),
    (151936, 1024, 151936 - 128),
    (1 << 24, 16384, (1 << 24) - 128),
]


def opening(tag, offset, dim, k):
    leaves = leaf_indices(offset, k)
    sib = sibling_count(leaves, total_leaves(dim, k))
    data = b"".join(bytes((tag + j * 7 + i) % 256 for i in range(LEAF)) for j in range(len(leaves)))
    data += b"".join(bytes([(0xC0 + tag + j) % 256] * 32) for j in range(sib))
    return data


def share(m, n, k, rank, t_rows, t_cols):
    head = struct.pack("<IIIHII", m, n, k, rank, t_rows, t_cols)
    return head + opening(0xA0, t_rows, m, k) + opening(0xB0, t_cols, n, k)


def main():
    print("# (dim, k, offset) -> leaves, siblings")
    for dim, k, off in SHAPES:
        lv = leaf_indices(off, k)
        print(f"({dim}, {k}, {off}) -> {len(lv)}, {sibling_count(lv, total_leaves(dim, k))}")
    s = share(256, 512, 1536, 64, 16, 32)
    print("share(256, 512, 1536, 64, 16, 32): len", len(s), "sha384", hashlib.sha384(s).hexdigest())


if __name__ == "__main__":
    main()
