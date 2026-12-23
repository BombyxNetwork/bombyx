#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

echo "== snippets"
python3 chain/scripts/docs-snippets.py > /dev/null

echo "== examples"
cargo build -q --locked --release --manifest-path chain/Cargo.toml -p bombyx-reel
reel="${CARGO_TARGET_DIR:-$root/chain/target}/release/reel"
for dir in docs/en/developers/code/*/; do
  echo "-- $(basename "$dir")"
  (cd "$dir" && unset CARGO_TARGET_DIR && "$reel" test > /dev/null 2>&1 || "$reel" test)
done

echo "== tutorials"
bash chain/scripts/devnet-tutorials.sh 2>&1 | grep -E '^(==|Failed|DEVNET)|matched|Missing'

echo 'DOCS-CHECK PASS'
