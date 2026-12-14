#!/usr/bin/env python3

import hashlib

IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
CHUNK_START, CHUNK_END, ROOT, KEYED_HASH = 1, 2, 8, 16
M32 = 0xFFFFFFFF


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def _g(s, a, b, c, d, x, y):
    s[a] = (s[a] + s[b] + x) & M32
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + y) & M32
    s[d] = _rotr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotr(s[b] ^ s[c], 7)


def _compress(cv, block, block_len, flags):
    m = [int.from_bytes(block[4 * i:4 * i + 4], "little") for i in range(16)]
    s = list(cv) + IV[:4] + [0, 0, block_len, flags]
    for rnd in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1])
        _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5])
        _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9])
        _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13])
        _g(s, 3, 4, 9, 14, m[14], m[15])
        if rnd < 6:
            m = [m[p] for p in PERM]
    return [s[i] ^ s[i + 8] for i in range(8)]


def blake3(data: bytes, key: bytes | None = None) -> bytes:
    assert len(data) <= 64, "single block only"
    if key is None:
        cv, flags = IV, 0
    else:
        assert len(key) == 32
        cv, flags = [int.from_bytes(key[4 * i:4 * i + 4], "little") for i in range(8)], KEYED_HASH
    out = _compress(cv, data.ljust(64, b"\0"), len(data), flags | CHUNK_START | CHUNK_END | ROOT)
    return b"".join(w.to_bytes(4, "little") for w in out)


LABEL_A = b"A_tensor".ljust(32, b"\0")
LABEL_B = b"B_tensor".ljust(32, b"\0")


def random_hash(index: int, label: bytes, key: bytes, slot: int) -> bytes:
    msg = bytearray(64)
    msg[4 * slot:4 * slot + 4] = (1 + index).to_bytes(4, "little", signed=True)
    msg[32:] = label
    return blake3(bytes(msg), key)


def uniform_rows(label: bytes, key: bytes, rows: list[int], r: int) -> list[list[int]]:
    out = []
    for row in rows:
        start = row * r
        stream = b"".join(random_hash(b, label, key, 0) for b in range(start // 32, (start + r + 31) // 32))
        off = start - (start // 32) * 32
        out.append([(x & 127) - 64 for x in stream[off:off + r]])
    return out


def permutation_factor(label: bytes, key: bytes, k: int, r: int) -> list[int]:
    res = []
    for c in range((k + r - 1) // r):
        words = []
        for b in range(c * r // 8, (c + 1) * r // 8):
            h = random_hash(b, label, key, 1)
            words += [int.from_bytes(h[4 * w:4 * w + 4], "little") for w in range(8)]
        perm = list(range(r))
        for i in range(r - 1, 0, -1):
            j = ((i + 1) * words[i]) >> 32
            perm[i], perm[j] = perm[j], perm[i]
        res += perm[:min(r, k - c * r)]
    return res


def noise(k: int, r: int, b_seed: bytes, a_seed: bytes, a_rows: list[int], b_cols: list[int]):
    e_al = uniform_rows(LABEL_A, a_seed, a_rows, r)
    e_ar_t = permutation_factor(LABEL_A, a_seed, k, r)
    e_bl = permutation_factor(LABEL_B, b_seed, k, r)
    e_br_t = uniform_rows(LABEL_B, b_seed, b_cols, r)
    na = [[row[p] for p in e_ar_t] for row in e_al]
    nb = [[col[p] for p in e_bl] for col in e_br_t]
    return e_al, e_ar_t, e_bl, na, nb


def i8(v: list[list[int]]) -> bytes:
    return bytes(x & 0xFF for row in v for x in row)


def tagged(tag: bytes, data: bytes) -> bytes:
    return hashlib.sha384(bytes([len(tag)]) + tag + data).digest()


A_SEED = bytes(range(32))
B_SEED = bytes(range(32, 64))
TILE = [0, 1, 8, 9, 64, 65, 72, 73]


def main():
    assert blake3(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    print("blake3_keyed_first_block", random_hash(0, LABEL_A, A_SEED, 1).hex())
    for k, r in [(1024, 64), (2112, 128)]:
        e_al, e_ar_t, e_bl, na, nb = noise(k, r, B_SEED, A_SEED, TILE, TILE)
        for f in (e_ar_t, e_bl):
            for c in range(k // r):
                assert sorted(f[c * r:(c + 1) * r]) == list(range(r))
        assert all(-64 <= x <= 63 for row in na + nb for x in row)
        print(f"k={k} r={r}")
        print("  e_al_row0_head", e_al[0][:8])
        print("  e_ar_t_head  ", e_ar_t[:8])
        print("  e_bl_head    ", e_bl[:8])
        print("  noise_digest ", tagged(b"bombyx/test/x7-noise", i8(na) + i8(nb)).hex())


if __name__ == "__main__":
    main()
