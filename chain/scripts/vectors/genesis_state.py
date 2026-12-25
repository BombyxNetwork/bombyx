#!/usr/bin/env python3

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from state_root import account, root, tagged32, value_hash  # noqa: E402

LOADER = tagged32(b"bombyx/v1/loader32", b"")
SYSTEM = Path(__file__).resolve().parents[2] / "crates/bombyx-vm/system"

def genesis_state_root(verbose=False) -> bytes:
    items = []
    for name in ["brc1", "multisig", "escrow", "airdrop", "wbomx"]:
        code = (SYSTEM / f"{name}.wasm").read_bytes()
        pid = tagged32(b"bombyx/v1/system-program32", name.encode())
        meta = tagged32(b"bombyx/v1/program-meta32", pid)
        if verbose:
            print(f"{name:9} id={pid.hex()} sha384={hashlib.sha384(code).hexdigest()}")
        items.append((pid, value_hash(account(LOADER, 0, code, True))))
        items.append((meta, value_hash(account(LOADER, 0, bytes([0]) + bytes(32), False))))
    return root(sorted(items))


if __name__ == "__main__":
    print("genesis_state_root", genesis_state_root(True).hex())
