#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -z ${REEL_BIN:-} ]]; then
  cargo build -q --release -p bombyx-reel -p bombyxd
  REEL_BIN=$PWD/target/release/reel
fi
exec python3 scripts/devnet-reel.py "$REEL_BIN"
