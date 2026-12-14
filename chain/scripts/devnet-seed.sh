#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --release -p bombyxd
BIN="$PWD/target/release/bombyxd"
D="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; echo "logs kept in $D"' EXIT
P=$((19500 + RANDOM % 400))

rpc() { "$BIN" rpc --rpc 127.0.0.1:$((P+20+$1)) --rpc-cookie "$D/n$1.cookie" "${@:2}"; }
npeers() { rpc "$1" getpeers 2>/dev/null | jq '.peers | length' || echo 0; }
peerlist() { rpc "$1" getpeers | jq -r '[.peers[] | "\(.kind) \(.addr)"] | join(", ")'; }
field() { rpc "$1" getinfo | jq -r ".$2"; }
wait_for() { local what=$1 secs=$2; shift 2
  for _ in $(seq $((secs * 4))); do "$@" && return 0; sleep 0.25; done
  echo "TIMEOUT: $what"; exit 1; }
start() {
  local i=$1; shift
  "$BIN" --data "$D/n$i.redb" run --listen 127.0.0.1:$((P+i)) --json-rpc 127.0.0.1:$((P+20+i)) --allow-private "$@" \
    2>>"$D/n$i.log" &
}

"$BIN" keygen --out "$D/k0" >/dev/null
source scripts/devnet-lib.sh
devnet_vote_key
devnet_premine "$D/n0.redb" "$D/k0" 100
start 0 "${VOTE[@]}" --mine-key "$D/k0" --mine-interval-ms 300
sleep 0.5
T0=$(python3 -c 'import time;print(time.time())')
for i in 1 2 3 4; do start $i --seed "localhost:$((P))"; done

echo "== Each node connects to the other 4 (given seeds only)"
mesh() { for i in 0 1 2 3 4; do [ "$(npeers $i)" -ge 4 ] || return 1; done; }
wait_for "full mesh" 60 mesh
echo "mesh formed in $(python3 -c "import time;print(round(time.time()-$T0,2))")s"
for i in 0 1 2 3 4; do echo "n$i: $(peerlist $i) peers $(npeers $i)"; done

echo "== Tips match"
same() { local t; t=$(field 0 tip); for i in 1 2 3 4; do [ "$(field $i tip)" = "$t" ] || return 1; done; }
wait_for "tips equal" 30 same
echo "PASS tips equal at height $(field 0 height)"

echo "== Restart n2 without seeds, using only its address book"
kill "$(pgrep -f "$D/n2.redb")"; wait "$(pgrep -f "$D/n2.redb")" 2>/dev/null || true
sleep 1
[ -s "$D/n2.peers" ] || { echo "FAIL no address book file"; exit 1; }
start 2
reconnected() { local n; n=$(npeers 2); [ "${n:-0}" -ge 2 ]; }
wait_for "n2 reconnects" 30 reconnected
wait_for "n2 catches up" 30 same
echo "n2 after restart: $(peerlist 2) peers $(npeers 2)"
echo "PASS discovery; bans: $(cat "$D"/n*.log | grep -c '\] ban ' || true)"
