#!/usr/bin/env python3

import hashlib

PK_LEN, SIG_LEN, ALG = 1952, 3309, 0x03


def tagged(tag: bytes, data: bytes) -> bytes:
    return hashlib.sha384(bytes([len(tag)]) + tag + data).digest()


def tagged32(tag: bytes, data: bytes) -> bytes:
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


def policy_v1(pk: bytes) -> bytes:
    return bytes([0x01, ALG]) + pk


def policy_v2(m: int, pks) -> bytes:
    pks = sorted(pks)
    assert 2 <= len(pks) <= 7 and 1 <= m <= len(pks) and len(set(pks)) == len(pks)
    return bytes([0x02, m, len(pks), ALG]) + b"".join(pks)


def witness_v1(policy: bytes, sig: bytes) -> bytes:
    return byts(policy) + byts(sig)


def witness_v2(policy: bytes, sigs) -> bytes:
    assert len(sigs) == policy[1] and [i for i, _ in sigs] == sorted({i for i, _ in sigs})
    return byts(policy) + b"".join(bytes([i]) + byts(s) for i, s in sigs)


def witness_ref(sigs) -> bytes:
    assert 1 <= len(sigs) <= 7
    return byts(b"") + bytes([len(sigs)]) + b"".join(bytes([i]) + byts(s) for i, s in sigs)


def address(policy: bytes) -> bytes:
    return tagged32(b"bombyx/v1/address32", policy)


def commitment(pk: bytes) -> bytes:
    return tagged(b"bombyx/v1/multisig-commit", bytes([ALG]) + pk)


def prev(txid: bytes, index: int) -> bytes:
    return txid + le(index, 2)


def pay(value: int, addr: bytes) -> bytes:
    return le(value, 8) + b"\x00" + addr


chain = tagged(b"bombyx/v1/chain-id", b"devnet")

pks = [bytes([0x93]) * PK_LEN, bytes([0x91]) * PK_LEN, bytes([0x92]) * PK_LEN]
ms = policy_v2(2, pks)
single = policy_v1(bytes([0x77]) * PK_LEN)
seven = policy_v2(7, [bytes([0x80 + i]) * PK_LEN for i in range(7)])

stripped = bytes([1, 1]) + lst([prev(h48(0x21), 0), prev(h48(0x22), 1)]) \
    + lst([pay(1_000_000, h32(0x23)), pay(98_000, address(ms))])
spent = [pay(800_000, address(ms)), pay(300_000, address(single))]
full = stripped \
    + witness_v2(ms, [(0, bytes([0xA1]) * SIG_LEN), (2, bytes([0xA2]) * SIG_LEN)]) \
    + witness_v1(single, bytes([0x88]) * SIG_LEN)

ref_ms = witness_ref([(0, bytes([0xA1]) * SIG_LEN), (2, bytes([0xA2]) * SIG_LEN)])
ref_single = witness_ref([(0, bytes([0x88]) * SIG_LEN)])
full_ref = stripped + ref_ms + ref_single


def sighash(idx: int) -> bytes:
    return tagged(b"bombyx/v1/sighash", chain + stripped + lst(spent) + le(idx, 2))


def main():
    print(f"policy_2of3: len={len(ms)}")
    print(f"address_2of3: {address(ms).hex()}")
    for b in (0x91, 0x92, 0x93):
        print(f"commit {b:#x}: {commitment(bytes([b]) * PK_LEN).hex()}")
    print(f"policy_7of7: len={len(seven)} address={address(seven).hex()}")
    print(f"tx: len={len(stripped)} txid={tagged(b'bombyx/v1/tx-id', stripped).hex()}")
    print(f"tx: full={len(full)} wtxid={tagged(b'bombyx/v1/wtx-id', full).hex()}")
    print(f"ref witness: single={len(ref_single)} 2of3={len(ref_ms)}")
    print(f"ref single head: {ref_single[:7].hex()}")
    print(f"tx ref: full={len(full_ref)} wtxid={tagged(b'bombyx/v1/wtx-id', full_ref).hex()}")
    for i in range(2):
        print(f"sighash[{i}]: {sighash(i).hex()}")


if __name__ == "__main__":
    main()
