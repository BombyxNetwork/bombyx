#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --release -p bombyxd -p bombyx-prover
BIN="$PWD/target/release/bombyxd"
PROVER="$PWD/target/release/bombyx-prover"
D="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; echo "logs kept in $D"' EXIT
P=$((19000 + RANDOM % 500))

RA() { echo --rpc 127.0.0.1:$((P+10+$1)) --rpc-cookie "$D/n$1.cookie"; }
rpc() { "$BIN" rpc $(RA "$1") "${@:2}"; }
field() { rpc "$1" getinfo | jq -r ".$2"; }
height() { field "$1" height; }
height_ge() { local h; h=$(height "$1" 2>/dev/null); [ "${h:-0}" -ge "$2" ]; }
up() { rpc "$1" getinfo >/dev/null 2>&1; }
spendable() { rpc "$1" getutxos "[\"$2\"]" | jq -r '.[] | "\(.txid) \(.index) \(.amount)"'; }
has_funds() { [ -n "$(spendable "$1" "$2" 2>/dev/null)" ]; }
wait_for() {
  local what=$1 secs=$2; shift 2
  for _ in $(seq $((secs * 4))); do "$@" && return 0; sleep 0.25; done
  echo "TIMEOUT: $what"; exit 1
}

source scripts/devnet-lib.sh
for i in 1 2 3; do "$BIN" keygen --out "$D/k$i" >/dev/null; done
A1=$("$BIN" address --key "$D/k1")
A2=$("$BIN" address --key "$D/k2")
A3=$("$BIN" address --key "$D/k3")

echo "== Premine k1 on node 1; start two nodes, each with a vote key and neither with --mine-key"
devnet_vote_key n2; VOTE2=("${VOTE[@]}")
devnet_vote_key n1
devnet_premine "$D/n1.redb" "$D/k1"
"$BIN" --data "$D/n1.redb" run --listen 127.0.0.1:$((P+1)) --json-rpc 127.0.0.1:$((P+11)) "${VOTE[@]}" 2>"$D/n1.log" &
"$BIN" --data "$D/n2.redb" run --listen 127.0.0.1:$((P+2)) --json-rpc 127.0.0.1:$((P+12)) "${VOTE2[@]}" \
  --connect 127.0.0.1:$((P+1)) 2>"$D/n2.log" &
wait_for "node rpc up" 30 up 1; wait_for "node rpc up" 30 up 2
wait_for "node 2 synced" 120 height_ge 2 "$(height 1)"

echo "== Start two separate provers (prover1 → node 1, paid to k1; prover2 → node 2, paid to k2)"
"$PROVER" $(RA 1) --payee "$A1" --interval-ms 200 2>"$D/p1.log" &
"$PROVER" $(RA 2) --payee "$A2" --interval-ms 200 2>"$D/p2.log" &

echo "== Both provers mine blocks"
mined() { [ "$(grep -c -- '-> Accepted' "$D/p$1.log" 2>/dev/null || true)" -ge 1 ]; }
wait_for "prover1 mines" 300 mined 1; wait_for "prover2 mines" 300 mined 2
echo "node1 height $(height 1) mining height $(field 1 mining_height)"

echo "== Submit transfer k1 → k3 5 BOMX on node 2"
"$BIN" node-send $(RA 2) --key "$D/k1" --to "$A3" --amount 5
wait_for "k3 receives funds on node1" 120 has_funds 1 "$A3"
echo "k3 spendable on node1:"; spendable 1 "$A3"
TX=$(spendable 1 "$A3" | head -1 | cut -d' ' -f1)
final_tx() { [ "$(rpc 1 gettx "[\"$TX\"]" | jq -r .final)" = true ]; }
wait_for "transfer final" 600 final_tx
echo "included: $(rpc 1 gettx "[\"$TX\"]" | jq -c '{height, mining_height, final}')"

echo "== Both provers keep mining"
N1=$(grep -c -- "-> Accepted" "$D/p1.log" || true); N2=$(grep -c -- "-> Accepted" "$D/p2.log" || true)
echo "prover1 accepted $N1  prover2 accepted $N2"
[ "$N1" -ge 1 ] && [ "$N2" -ge 1 ] || { echo "FAIL a prover produced no block"; exit 1; }

echo "== Both nodes have the same tip"
sleep 2
for i in 1 2; do echo "node$i $(rpc $i getinfo)"; done
ok=0
for _ in $(seq 20); do
  T1=$(field 1 tip); T2=$(field 2 tip)
  if [ "$T1" = "$T2" ]; then ok=1; break; fi
  sleep 0.5
done
[ $ok = 1 ] && echo "PASS tips equal" || { echo "FAIL tips differ"; exit 1; }
echo "reorgs seen: $(cat "$D"/n*.log | grep -c 'reorg [1-9]' || true)  bans: $(cat "$D"/n*.log | grep -c '\] ban ' || true)  rejected: $(cat "$D"/p*.log | grep -c 'rejected' || true)"
