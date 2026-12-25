#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/contracts"
for name in brc1 multisig escrow airdrop wbomx; do
  env -u RUSTFLAGS -u CARGO_BUILD_TARGET cargo rustc --release --target wasm32v1-none --target-dir target -p "bombyx-std-$name" --lib --crate-type cdylib --quiet
  cp "target/wasm32v1-none/release/bombyx_std_$name.wasm" "$root/crates/bombyx-vm/system/$name.wasm"
done
cd "$root/crates/bombyx-vm/system"
shasum -a 384 *.wasm
