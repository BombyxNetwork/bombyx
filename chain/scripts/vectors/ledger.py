#!/usr/bin/env python3

import hashlib


def tagged(tag: bytes, data: bytes) -> bytes:
    assert len(tag) < 256
    return hashlib.sha384(bytes([len(tag)]) + tag + data).digest()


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


def merkle_root(leaves):
    if not leaves:
        return tagged(b"bombyx/v1/merkle-empty", b"")
    level = [tagged(b"bombyx/v1/merkle-leaf", l) for l in leaves]
    while len(level) > 1:
        level = [tagged(b"bombyx/v1/merkle-node", level[i] + level[i + 1]) if i + 1 < len(level) else level[i]
                 for i in range(0, len(level), 2)]
    return level[0]


def chain_id(net: str) -> bytes:
    return tagged(b"bombyx/v1/chain-id", net.encode())


def m_header(chain, height, parent, anchor, tx_root, state_root, vote_key, ts, target, profile, stmt) -> bytes:
    b = (le(3, 4) + chain + le(height, 8) + parent + anchor + tx_root + state_root + vote_key
         + le(ts, 8) + target.to_bytes(32, "big") + le(profile, 4))
    assert len(b) == 344
    return b + stmt


def block_id(h: bytes) -> bytes:
    return tagged(b"bombyx/v1/block-id", h)


def pay(value: int, addr: bytes) -> bytes:
    return le(value, 8) + b"\x00" + addr


def coinbase(height, outputs) -> bytes:
    return bytes([1, 0]) + le(height, 8) + lst(outputs)


def wtxid(full: bytes) -> bytes:
    return tagged(b"bombyx/v1/wtx-id", full)


def t_header(chain, slot, lh, parent, mined_root, tx_root, state_root, leader, final_epochs, aux_root) -> bytes:
    b = (le(1, 4) + chain + le(slot, 8) + le(lh, 8) + parent + mined_root + tx_root + state_root + leader
         + le(final_epochs, 8) + aux_root)
    assert len(b) == 364
    return b


def tblock_id(h: bytes) -> bytes:
    return tagged(b"bombyx/v1/tblock-id", h)


def link(epoch, committee, source, ss, target, ts) -> bytes:
    b = le(epoch, 8) + committee + source + le(ss, 8) + target + le(ts, 8)
    assert len(b) == 168
    return b


def vote_msg(chain, lk) -> bytes:
    return tagged(b"bombyx/v1/vote", chain + lk)


def aux(votes, evidence, proof) -> bytes:
    return lst(votes) + lst(evidence) + (b"\x00" if proof is None else b"\x01" + proof)


def aux_root(a: bytes) -> bytes:
    return tagged(b"bombyx/v1/tblock-aux", a)


EMPTY_STATE = tagged(b"bombyx/v1/state-empty", b"")
VPK = bytes([0x77]) * 1312
VOTE_KEY = tagged(b"bombyx/v1/vote-key", VPK)
SIG = lambda b: bytes([b]) * 2420
ENC_TAG = b"vector/encoding"


def genesis():
    from genesis_state import genesis_state_root
    GENESIS_STATE = genesis_state_root()
    cb = coinbase(0, [])
    tx_root = merkle_root([wtxid(cb)])
    pow_limit = 0x7FFFFF << 216
    empty_aux = aux([], [], None)
    out = []
    for net, ts, profile in [("bombyx-devnet", 1_796_572_800, 0),
                             ("bombyx-devnet-pouw", 1_796_572_800, 4),
                             ("bombyx-testnet", 1_796_659_200, 4)]:
        c = chain_id(net)
        m = m_header(c, 0, bytes(48), bytes(48), tx_root, EMPTY_STATE, bytes(48), ts, pow_limit, profile, bytes(48))
        t = t_header(c, 0, 0, bytes(48), merkle_root([block_id(m)]), merkle_root([]), GENESIS_STATE, bytes(48), 0,
                     aux_root(empty_aux))
        out.append((net, block_id(m), tblock_id(t)))
    return out


def sample():
    chain = chain_id("devnet")
    cb = coinbase(11, [pay(5_000_000_000, h32(0x11))])
    m = m_header(chain, 11, h48(0x81), h48(0x82), merkle_root([wtxid(cb)]), bytes(48), VOTE_KEY,
                 1_765_000_000, (1 << 240) - 1, 0, h48(0x83))
    mentry = m + cb + VPK

    transfer = bytes([1, 1]) + lst([h48(0x21) + le(0, 2), h48(0x22) + le(3, 2)]) \
        + lst([pay(900, h32(0x23)), pay(95, h32(0x24))])
    policy = bytes([0x01, 0x03]) + bytes([0x77]) * 1952
    full = transfer + (byts(policy) + byts(bytes([0x88]) * 3309)) * 2

    key = h48(0xb1)
    l_a = link(3, h48(0x71), h48(0x72), 40, h48(0x73), 41)
    l_b = link(3, h48(0x71), h48(0x72), 40, h48(0x74), 41)
    v_a = l_a + key + SIG(0x91)
    v_b = l_b + key + SIG(0x92)
    ev0 = b"\x00" + b"".join(sorted([v_a, v_b]))
    hx = t_header(chain, 99, 7, h48(0xc1), h48(0xc2), h48(0xc3), h48(0xc4), key, 0, h48(0xc5))
    hy = t_header(chain, 99, 7, h48(0xc1), h48(0xc2), h48(0xc6), h48(0xc4), key, 0, h48(0xc5))
    pair = sorted([(tblock_id(hx), hx + SIG(0x93)), (tblock_id(hy), hy + SIG(0x94))])
    ev1 = b"\x01" + pair[0][1] + pair[1][1]
    proof = l_a + lst([h48(0xd1) + SIG(0x95), h48(0xd2) + SIG(0x96)])
    a = aux([v_a], [ev0, ev1], proof)

    t = t_header(chain, 1_234, 56, h48(0xa1), merkle_root([block_id(m)]), merkle_root([wtxid(full)]), h48(0xa2),
                 h48(0xa3), 2, aux_root(a))
    signed = t + SIG(0x98) + lst([mentry]) + lst([full]) + a
    vote_id = lambda v: tagged(b"bombyx/v1/vote-id", v)
    proof_ids = [vote_id(l_a + h48(0xd1) + SIG(0x95)), vote_id(l_a + h48(0xd2) + SIG(0x96))]
    compact = t + SIG(0x98) + lst([block_id(m)]) + lst([wtxid(full)]) + lst([vote_id(v_a)]) + lst([ev0, ev1]) \
        + b"\x01" + l_a + lst(proof_ids)
    return {
        "vote_key": VOTE_KEY,
        "mblock_id": block_id(m),
        "vote_msg": vote_msg(chain, l_a),
        "evidence0": tagged(ENC_TAG, ev0),
        "evidence1": tagged(ENC_TAG, ev1),
        "aux_root": aux_root(a),
        "tblock_id": tblock_id(t),
        "signed": tagged(ENC_TAG, signed),
        "signed_len": len(signed),
        "vote_id": vote_id(v_a),
        "final_proof_id": tagged(b"bombyx/v1/final-proof-id", proof),
        "compact": tagged(ENC_TAG, compact),
        "compact_len": len(compact),
        "mblock": tagged(ENC_TAG, mentry + le(2, 2) + byts(bytes([0xe1]) * 100)),
    }


def context():
    chain = chain_id("devnet")
    seats = []
    for slot in [0, 1, 1_234, 2**64 - 1]:
        h = tagged(b"bombyx/v1/leader", chain + le(41, 8) + h48(0x61) + le(slot, 8))
        seats.append(int.from_bytes(h[:8], "little") % 401)
    h = tagged(b"bombyx/v1/participation-slot", chain + h48(0x63))
    part = [first + int.from_bytes(h[:8], "little") % (end - first + 1) for first, end in [(100, 100), (100, 699), (7, 2**40)]]
    return seats, tagged(b"bombyx/v1/seat-fees", h48(0x62)), part


def main():
    for net, m, t in genesis():
        print(f"genesis {net:24} m={m.hex()}\n{'':32} t={t.hex()}")
    print(f"empty_aux_root: {aux_root(aux([], [], None)).hex()}")
    for k, v in sample().items():
        print(f"{k}: {v if isinstance(v, int) else v.hex()}")
    seats, fees, part = context()
    print(f"leader_seats: {seats}")
    print(f"seat_fees_txid: {fees.hex()}")
    print(f"participation_slots: {part}")


if __name__ == "__main__":
    main()
