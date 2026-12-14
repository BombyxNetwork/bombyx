#!/usr/bin/env python3

import hashlib


def tagged(tag: bytes, data: bytes) -> bytes:
    return hashlib.sha384(bytes([len(tag)]) + tag + data).digest()


def tagged32(tag: bytes, data: bytes) -> bytes:
    return hashlib.sha256(bytes([len(tag)]) + tag + data).digest()


def le(n: int, w: int) -> bytes:
    return n.to_bytes(w, "little")


def account(owner: bytes, balance: int, data: bytes, executable: bool) -> bytes:
    return owner + le(balance, 8) + bytes([1 if executable else 0]) + le(len(data), 4) + data


def value_hash(enc: bytes) -> bytes:
    return tagged(b"bombyx/v1/state-account", enc)


def leaf(i: bytes, v: bytes) -> bytes:
    return tagged(b"bombyx/v1/state-leaf", i + v)


def node(l: bytes, r: bytes) -> bytes:
    return tagged(b"bombyx/v1/state-node", l + r)


EMPTY = tagged(b"bombyx/v1/state-empty", b"")


def bit(i: bytes, d: int) -> int:
    return (i[d // 8] >> (7 - d % 8)) & 1


def root(items, d=0):
    if not items:
        return EMPTY
    if len(items) == 1:
        return leaf(*items[0])
    return node(root([x for x in items if bit(x[0], d) == 0], d + 1),
                root([x for x in items if bit(x[0], d) == 1], d + 1))


id_a = bytes([0x55]) * 32
id_b = bytes([0x55]) * 31 + bytes([0x54])
id_c = bytes([0xAA]) * 32
loader = tagged32(b"bombyx/v1/loader32", b"")
acc_a = account(bytes([0x11]) * 32, 123_456_789, b"bombyx", False)
acc_b = account(loader, 0, b"\x00asm\x01\x00\x00\x00", True)
acc_c = account(bytes([0x22]) * 32, 1, b"", False)
assert len(acc_a) == 45 + 6

print("account_a ", acc_a.hex())
print("value_a   ", value_hash(acc_a).hex())
print("empty     ", EMPTY.hex())
items = [(id_a, value_hash(acc_a)), (id_b, value_hash(acc_b)), (id_c, value_hash(acc_c))]
print("root_a    ", root(items[:1]).hex())
print("root_ab   ", root(items[:2]).hex())
print("root_abc  ", root(items).hex())
assert root(items) == root(items[::-1])

def chain_id(net: str) -> bytes:
    return tagged(b"bombyx/v1/chain-id", net.encode())


def base_header(chain, height, parent, anchor, tx_root, state_root, vote_key, ts, target, profile) -> bytes:
    b = (le(3, 4) + chain + le(height, 8) + parent + anchor + tx_root + state_root + vote_key
         + le(ts, 8) + target.to_bytes(32, "big") + le(profile, 4))
    assert len(b) == 344
    return b


base = base_header(chain_id("pouw-test"), 7, bytes([1]) * 48, bytes([4]) * 48, bytes([2]) * 48, bytes([3]) * 48, bytes([5]) * 48,
                   1_800_000_000, 1 << 230, 4)
print("challenge ", tagged(b"bombyx/v1/pouw-challenge", base).hex())

cb = bytes([1, 0]) + le(0, 8) + le(0, 2)
tx_root = tagged(b"bombyx/v1/merkle-leaf", tagged(b"bombyx/v1/wtx-id", cb))
pow_limit = 0x7FFFFF << 216
for net, ts, profile in [("bombyx-devnet", 1_796_572_800, 0),
                         ("bombyx-devnet-pouw", 1_796_572_800, 4),
                         ("bombyx-testnet", 1_796_659_200, 4)]:
    h = base_header(chain_id(net), 0, bytes(48), bytes(48), tx_root, EMPTY, bytes(48), ts, pow_limit, profile) + bytes(48)
    print(f"genesis {net:24}", tagged(b"bombyx/v1/block-id", h).hex())
