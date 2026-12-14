#!/usr/bin/env python3

import hashlib


def tagged(tag: bytes, data: bytes) -> bytes:
    return hashlib.sha384(bytes([len(tag)]) + tag + data).digest()


def tagged32(tag: bytes, data: bytes) -> bytes:
    return hashlib.sha256(bytes([len(tag)]) + tag + data).digest()


def min_balance(n: int) -> int:
    return (400 + n) * 1000


def write(n: int) -> int:
    return 120_000 + 10 * (45 + n)


def deploy_deposit(n: int) -> int:
    return min_balance(n) + min_balance(33)


def deploy_fuel(n: int) -> int:
    return 28 * n + write(n) + write(33)


def meta(authority, idl: bytes) -> bytes:
    return (b"\x01" + authority if authority else b"\x00" + bytes(32)) + idl


def set_idl(program: bytes, idl: bytes) -> bytes:
    return b"\x00" + program + idl


def set_authority(program: bytes, authority) -> bytes:
    return b"\x01" + program + (b"\x01" + authority if authority else b"\x00")


prog = bytes([0x11]) * 32
auth = bytes([0x22]) * 32
print("meta_id         ", tagged32(b"bombyx/v1/program-meta32", prog).hex())
print("meta_some       ", meta(auth, b"{}").hex())
print("meta_none       ", meta(None, b"").hex())
print("ix_set_idl      ", set_idl(prog, b"{}").hex())
print("ix_set_auth     ", set_authority(prog, auth).hex())
print("ix_renounce     ", set_authority(prog, None).hex())
for n in (0, 100, 4096):
    print(f"deploy_deposit {n:<5}", deploy_deposit(n))
    print(f"deploy_fuel    {n:<5}", deploy_fuel(n))
