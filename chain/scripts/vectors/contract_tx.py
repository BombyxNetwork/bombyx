#!/usr/bin/env python3

import hashlib


def tagged(tag: bytes, data: bytes) -> bytes:
    return hashlib.sha384(bytes([len(tag)]) + tag + data).digest()


def le(n: int, w: int) -> bytes:
    return n.to_bytes(w, "little")


TX_V1 = 1


def prev(txid: bytes, index: int) -> bytes:
    return txid + le(index, 2)


def pay(value: int, addr: bytes) -> bytes:
    return le(value, 8) + bytes([0]) + addr


def lst(items) -> bytes:
    return le(len(items), 2) + b"".join(items)


def byts(b: bytes) -> bytes:
    return le(len(b), 4) + b


funding = [prev(bytes([0x31]) * 48, 2), prev(bytes([0x32]) * 48, 0)]
code = b"\x00asm\x01\x00\x00\x00"
outputs_d = [pay(500, bytes([0x41]) * 32)]
deploy = bytes([TX_V1, 3]) + lst(funding) + byts(code) + b"\x01" + bytes([0x45]) * 32 + bytes([0x46]) * 32 + lst(outputs_d)
deploy_plain = bytes([TX_V1, 3]) + lst(funding) + byts(code) + b"\x00" + lst(outputs_d)

call_body = (bytes([0x50]) * 32
             + lst([bytes([0x51]) * 32 + b"\x01", bytes([0x52]) * 32 + b"\x00"])
             + byts(b"hello")
             + b"\x01" + b"\x00" + le(136_000, 8)
             + le(1_000_000, 8) + le(3, 8))
outputs_c = [pay(700, bytes([0x42]) * 32)]
call = bytes([TX_V1, 4]) + lst(funding) + call_body + lst(outputs_c)
call0 = bytes([TX_V1, 4]) + lst(funding[:1]) + (bytes([0x50]) * 32 + lst([]) + byts(b"") + b"\x00"
                                                + le(14_000, 8) + le(1, 8)) + lst([])

for name, enc in [("deploy", deploy), ("deploy_plain", deploy_plain), ("call", call), ("call_min", call0)]:
    print(f"{name}: len={len(enc)} txid={tagged(b'bombyx/v1/tx-id', enc).hex()}")
