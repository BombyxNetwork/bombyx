#!/usr/bin/env python3

import hashlib


def tagged(tag: bytes, data: bytes) -> bytes:
    assert len(tag) < 256
    return hashlib.sha384(bytes([len(tag)]) + tag + data).digest()


def tagged32(tag: bytes, data: bytes) -> bytes:
    assert len(tag) < 256
    return hashlib.sha256(bytes([len(tag)]) + tag + data).digest()


def le(n: int, w: int) -> bytes:
    return n.to_bytes(w, "little")


def lst(items) -> bytes:
    return le(len(items), 2) + b"".join(items)


def byts(b: bytes) -> bytes:
    return le(len(b), 4) + b


def h48(b: int) -> bytes:
    return bytes([b]) * 48


def h32(b: int) -> bytes:
    return bytes([b]) * 32


DOMAINS = [
    "tx-id", "sighash", "block-id", "merkle-leaf", "merkle-node", "merkle-empty",
    "pouw-challenge", "certificate", "dev-work", "chain-id", "wtx-id", "order-id", "order-msg",
    "receipt", "pouw-statement", "p2p-kdf", "p2p-transcript", "svc-auth",
    "model-manifest", "batch-input", "batch-result", "gateway-body", "gateway-request",
    "wallet-key", "multisig-commit", "contract-sig", "contract-hash",
    "state-account", "state-leaf", "state-node", "state-empty",
    "vote-key", "vote", "tblock-id", "tblock-aux", "leader", "participation-slot", "seat-fees",
    "vote-id", "final-proof-id",
]
DOMAINS32 = ["address32", "dev-fund32", "program32", "pda32", "loader32", "program-meta32"]
FIXED = b"bombyx-vector"


def merkle_root(leaves):
    if not leaves:
        return tagged(b"bombyx/v1/merkle-empty", b"")
    level = [tagged(b"bombyx/v1/merkle-leaf", l) for l in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(tagged(b"bombyx/v1/merkle-node", level[i] + level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
    return level[0]


def prev(txid: bytes, index: int) -> bytes:
    return txid + le(index, 2)


def pay(value: int, addr: bytes) -> bytes:
    return le(value, 8) + b"\x00" + addr


def bond_unbound(value: int, provider: bytes) -> bytes:
    return le(value, 8) + b"\x01" + provider + b"\x00"


POLICY = bytes([0x01, 0x03]) + bytes([0x77]) * 1952
SIG = bytes([0x88]) * 3309
WITNESS = byts(POLICY) + byts(SIG)


def full(stripped: bytes, n_signed: int) -> bytes:
    return stripped + WITNESS * n_signed


def wtxid(stripped: bytes, n_signed: int) -> bytes:
    return tagged(b"bombyx/v1/wtx-id", full(stripped, n_signed))


def txid(stripped: bytes) -> bytes:
    return tagged(b"bombyx/v1/tx-id", stripped)


def sighash(chain: bytes, stripped: bytes, spent, idx: int) -> bytes:
    return tagged(b"bombyx/v1/sighash", chain + stripped + lst(spent) + le(idx, 2))


chain = tagged(b"bombyx/v1/chain-id", b"devnet")

coinbase = bytes([1, 0]) + le(7, 8) + lst([pay(5_000_000_000, h32(0x11)), pay(1_250, h32(0x12))])

transfer = bytes([1, 1]) + lst([prev(h48(0x21), 0), prev(h48(0x22), 3)]) \
    + lst([pay(900, h32(0x23)), pay(95, h32(0x24))])
transfer_spent = [pay(600, h32(0x25)), bond_unbound(400, h32(0x26))]

order = bytes([1, 2]) + prev(h48(0x31), 0) + b"\x01" + prev(h48(0x32), 1) + b"\x04" \
    + lst([prev(h48(0x33), 2)]) + lst([pay(1_000, h32(0x34))])
order_spent = [pay(50, h32(0x35))]

funding = [prev(h48(0x31), 2), prev(h48(0x32), 0)]
deploy = bytes([1, 3]) + lst(funding) + byts(b"\x00asm\x01\x00\x00\x00") + b"\x01" + h32(0x45) + h32(0x46) + lst([pay(500, h32(0x41))])
call_body = (h32(0x50)
             + lst([h32(0x51) + b"\x01", h32(0x52) + b"\x00"])
             + byts(b"hello")
             + b"\x01" + b"\x00" + le(136_000, 8)
             + le(1_000_000, 8) + le(3, 8))
call = bytes([1, 4]) + lst(funding) + call_body + lst([pay(700, h32(0x42))])
contract_spent = [pay(800_000, h32(0x43)), pay(300_000, h32(0x44))]

tx_root = merkle_root([wtxid(coinbase, 0), wtxid(transfer, 2)])
target = (1 << 240) - 1
base = (le(3, 4) + chain + le(7, 8) + h48(0x61) + h48(0x65) + tx_root + h48(0x62) + h48(0x66)
        + le(1_765_000_000, 8) + target.to_bytes(32, "big") + le(0x0102_0304, 4))
assert len(base) == 344
header = base + h48(0x63)


def main():
    for d in DOMAINS:
        print(f"domain {d}: {tagged(b'bombyx/v1/' + d.encode(), FIXED).hex()}")
    for d in DOMAINS32:
        print(f"domain32 {d}: {tagged32(b'bombyx/v1/' + d.encode(), FIXED).hex()}")
    print(f"chain_id devnet: {chain.hex()}")
    print(f"policy_address: {tagged32(b'bombyx/v1/address32', POLICY).hex()}")
    for n in [0, 1, 2, 3, 5]:
        print(f"merkle n={n}: {merkle_root([h48(i) for i in range(1, n + 1)]).hex()}")
    for name, enc, n in [("coinbase", coinbase, 0), ("transfer", transfer, 2), ("order", order, 1),
                         ("deploy", deploy, 2), ("call", call, 2)]:
        print(f"tx {name}: len={len(enc)} txid={txid(enc).hex()} full={len(full(enc, n))} wtxid={wtxid(enc, n).hex()}")
    for name, enc, spent in [("transfer", transfer, transfer_spent), ("order", order, order_spent),
                             ("deploy", deploy, contract_spent), ("call", call, contract_spent)]:
        for i in range(len(spent)):
            print(f"sighash {name}[{i}]: {sighash(chain, enc, spent, i).hex()}")
    print(f"tx_root: {tx_root.hex()}")
    print(f"challenge: {tagged(b'bombyx/v1/pouw-challenge', base).hex()}")
    print(f"block_id: {tagged(b'bombyx/v1/block-id', header).hex()}")


if __name__ == "__main__":
    main()
