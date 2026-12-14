#!/usr/bin/env python3

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3
HRP = {"main": "bx", "test": "tbx", "dev": "dbx"}


def polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def create_checksum(hrp, data):
    pm = polymod(hrp_expand(hrp) + data + [0] * 6) ^ BECH32M_CONST
    return [(pm >> 5 * (5 - i)) & 31 for i in range(6)]


def verify(s):
    if any(ord(c) < 33 or ord(c) > 126 for c in s) or (s.lower() != s and s.upper() != s):
        return False
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s) or len(s) > 90:
        return False
    if not all(c in CHARSET for c in s[pos + 1:]):
        return False
    hrp, data = s[:pos], [CHARSET.find(c) for c in s[pos + 1:]]
    return polymod(hrp_expand(hrp) + data) == BECH32M_CONST


def convertbits(data, frombits, tobits):
    acc = bits = 0
    out = []
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & ((1 << tobits) - 1))
    if bits:
        out.append((acc << (tobits - bits)) & ((1 << tobits) - 1))
    return out


def encode(net, addr):
    assert len(addr) == 32
    hrp = HRP[net]
    data = [0] + convertbits(addr, 8, 5)
    return hrp + "1" + "".join(CHARSET[d] for d in data + create_checksum(hrp, data))


OFFICIAL_VALID = [
    "A1LQFN3A",
    "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
]

OFFICIAL_INVALID = [
    "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
    "qyrz8wqd2c9m",
    "1qyrz8wqd2c9m",
    "y1b0jsk6g",
    "lt1igcx5c0",
    "in1muywd",
    "mm1crxm3i",
    "au1s5cgom",
    "M1VUXWEZ",
    "16plkw9",
    "1p2gdwpf",
]

if __name__ == "__main__":
    for v in OFFICIAL_VALID:
        assert verify(v), v
    for v in OFFICIAL_INVALID:
        assert not verify(v), v
    assert not verify("a12uel5l")
    print("bip350 official vectors ok")
    for name, addr in [("zero", bytes(32)), ("ff", b"\xff" * 32), ("seq", bytes(range(32)))]:
        for net in ("main", "test", "dev"):
            t = encode(net, addr)
            assert verify(t) and len(t) <= 90
            print(name, net, len(t), t)
