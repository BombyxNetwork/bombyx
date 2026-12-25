#!/usr/bin/env python3

import hashlib


def tagged(tag: bytes, data: bytes) -> bytes:
    return hashlib.sha384(bytes([len(tag)]) + tag + data).digest()


def tagged32(tag: bytes, data: bytes) -> bytes:
    return hashlib.sha256(bytes([len(tag)]) + tag + data).digest()


def seeds(*ss: bytes) -> bytes:
    assert len(ss) <= 16 and all(len(s) <= 32 for s in ss)
    return bytes([len(ss)]) + b"".join(bytes([len(s)]) + s for s in ss)


prog = bytes([0x11]) * 32
enc = seeds(b"vault", bytes([0x22]) * 4)
assert enc == bytes([2, 5]) + b"vault" + bytes([4, 0x22, 0x22, 0x22, 0x22])
print("pda       ", tagged32(b"bombyx/v1/pda32", prog + enc).hex())
print("program_id", tagged32(b"bombyx/v1/program32", bytes([0x33]) * 48 + (2).to_bytes(2, "little")).hex())
print("loader    ", tagged32(b"bombyx/v1/loader32", b"").hex())
dom, data = b"dom", b"abc"
print("hash      ", tagged(b"bombyx/v1/contract-hash", bytes([len(dom)]) + dom + data).hex())
print("program_id_salted", tagged32(b"bombyx/v1/program-salted32", bytes([0x45]) * 32 + bytes([0x46]) * 32 + b"\x00asm\x01\x00\x00\x00").hex())
for name in ["brc1", "multisig", "escrow", "airdrop", "wbomx"]:
    print("system_program", name, tagged32(b"bombyx/v1/system-program32", name.encode()).hex())
