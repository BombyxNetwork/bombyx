#!/usr/bin/env python3

import hashlib
import struct
import unicodedata


def tagged(tag: bytes, data: bytes) -> bytes:
    return hashlib.sha384(bytes([len(tag)]) + tag + data).digest()


def bip39_seed(mnemonic: str, passphrase: str) -> bytes:
    m = unicodedata.normalize("NFKD", mnemonic).encode()
    salt = ("mnemonic" + unicodedata.normalize("NFKD", passphrase)).encode()
    return hashlib.pbkdf2_hmac("sha512", m, salt, 2048)


def key_seed(seed: bytes, net: int, account: int, index: int, alg: int = 1) -> bytes:
    data = seed + struct.pack("<HIII", alg, net, account, index)
    return tagged(b"bombyx/v1/wallet-key", data)[:32]


MNEMONIC = ("legal winner thank year wave sausage worth useful " * 3).strip()
MNEMONIC = MNEMONIC[: MNEMONIC.rfind(" ")] + " title"

seed = bip39_seed(MNEMONIC, "TREZOR")
assert seed.hex() == (
    "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a40"
    "21b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87"
), "BIP39 official vector mismatch"

for name, net, acct, idx in [("KS_DEV_0_0", 2, 0, 0), ("KS_DEV_0_1", 2, 0, 1), ("KS_DEV_1_0", 2, 1, 0), ("KS_MAIN_0_0", 0, 0, 0)]:
    print(name, key_seed(seed, net, acct, idx).hex())

for name, net, acct, idx in [("VS_DEV_0_0", 2, 0, 0), ("VS_DEV_0_1", 2, 0, 1), ("VS_MAIN_0_0", 0, 0, 0)]:
    print(name, key_seed(seed, net, acct, idx, alg=2).hex())
