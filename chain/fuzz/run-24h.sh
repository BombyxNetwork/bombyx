#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
FUZZ="$ROOT/chain/fuzz"
OUT="${BOMBYX_FUZZ_OUT:-$FUZZ/results}"
SECS="${BOMBYX_FUZZ_SECS:-86400}"
CPUS="${BOMBYX_FUZZ_CPUS:-6}"
TARGETS="${BOMBYX_FUZZ_TARGETS:-tx block p2p vm rpc}"
DETACH="${BOMBYX_FUZZ_DETACH:-0}"
IMAGE="bombyx-l2-fuzz:nightly"

mkdir -p "$OUT/corpus" "$OUT/artifacts" "$OUT/logs"

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -t "$IMAGE" -f "$FUZZ/Dockerfile.fuzz" "$FUZZ"
fi

DOCKER_ARGS=(--rm --name bombyx-l2-fuzz --cpus="$CPUS")
if [ "$DETACH" = "1" ]; then
  DOCKER_ARGS=(-d --name bombyx-l2-fuzz --cpus="$CPUS")
fi

docker run "${DOCKER_ARGS[@]}" \
  -v "$ROOT/chain/Cargo.toml:/work/chain/Cargo.toml:ro" \
  -v "$ROOT/chain/Cargo.lock:/work/chain/Cargo.lock:ro" \
  -v "$ROOT/chain/crates:/work/chain/crates:ro" \
  -v "$ROOT/chain/fuzz/Cargo.toml:/work/chain/fuzz/Cargo.toml:ro" \
  -v "$ROOT/chain/fuzz/Cargo.lock:/work/chain/fuzz/Cargo.lock:ro" \
  -v "$ROOT/chain/fuzz/src:/work/chain/fuzz/src:ro" \
  -v "$ROOT/chain/fuzz/libfuzzer:/work/chain/fuzz/libfuzzer:ro" \
  -v "$OUT:/out" \
  -v bombyx-fuzz-cargo:/usr/local/cargo/registry \
  -v bombyx-fuzz-target:/fuzz-target \
  -e "SECS=$SECS" \
  -e "TARGETS=$TARGETS" \
  -e "CARGO_TARGET_DIR=/fuzz-target" \
  "$IMAGE" \
  bash -euo pipefail -c '
    mkdir -p /tmp/chain/fuzz
    cp -a /work/chain/Cargo.toml /work/chain/Cargo.lock /work/chain/crates /tmp/chain/
    cp -a /work/chain/fuzz/Cargo.toml /work/chain/fuzz/Cargo.lock /work/chain/fuzz/src /work/chain/fuzz/libfuzzer /tmp/chain/fuzz/
    cd /tmp/chain/fuzz
    for t in $TARGETS; do
      mkdir -p "/out/corpus/$t" "/out/artifacts/$t"
      echo "=== START $t ($(date -u +%FT%TZ)) max_total_time=${SECS}s ===" | tee -a "/out/logs/$t.log"
      cargo +nightly fuzz run --fuzz-dir /tmp/chain/fuzz/libfuzzer --release "$t" "/out/corpus/$t" -- \
        -max_total_time="$SECS" \
        -max_len=65536 \
        -artifact_prefix="/out/artifacts/$t/" \
        -print_final_stats=1 \
        2>&1 | tee -a "/out/logs/$t.log"
      echo "=== DONE $t ($(date -u +%FT%TZ)) ===" | tee -a "/out/logs/$t.log"
    done
  '
