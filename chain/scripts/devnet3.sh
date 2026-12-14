#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --release -p bombyxd
BIN="$PWD/target/release/bombyxd"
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
python3 -I scripts/partition-relay.py $((P+21)):$((P+1)) $((P+22)):$((P+1)) >"$D/relay.log" 2>&1 &
RELAY=$!
wait_for "relay ready" 10 grep -q ready "$D/relay.log"
for i in 1 2 3; do "$BIN" keygen --out "$D/k$i" >/dev/null; done
A3=$("$BIN" address --key "$D/k3")

echo "== Premine k1 on node 1; two miners, each with its own vote key"
devnet_vote_key n2; VOTE2=("${VOTE[@]}")
devnet_vote_key n1
devnet_premine "$D/n1.redb" "$D/k1"
"$BIN" --data "$D/n1.redb" run --listen 127.0.0.1:$((P+1)) --json-rpc 127.0.0.1:$((P+11)) \
  --max-outbound 0 "${VOTE[@]}" --mine-key "$D/k1" --mine-interval-ms 200 2>"$D/n1.log" &
"$BIN" --data "$D/n2.redb" run --listen 127.0.0.1:$((P+2)) --json-rpc 127.0.0.1:$((P+12)) \
  --connect 127.0.0.1:$((P+21)) --max-outbound 0 "${VOTE2[@]}" --mine-key "$D/k2" --mine-interval-ms 200 2>"$D/n2.log" &
sleep 1
echo "== Both miners mine blocks"
mined() { grep -q -- '-> Accepted' "$D/n$1.log" 2>/dev/null; }
wait_for "miner 1 mines" 300 mined 1; wait_for "miner 2 mines" 300 mined 2
H=$(height 1)
echo "node1 height $H mining height $(field 1 mining_height)"

echo "== Node 3 syncs from scratch (connected to both miners)"
T0=$(python3 -c 'import time;print(time.time())')
"$BIN" --data "$D/n3.redb" run --listen 127.0.0.1:$((P+3)) --json-rpc 127.0.0.1:$((P+13)) \
  --connect 127.0.0.1:$((P+22)) --connect 127.0.0.1:$((P+2)) --max-outbound 0 2>"$D/n3.log" &
sleep 0.3
wait_for "node3 sync" 120 height_ge 3 "$H"
T1=$(python3 -c 'import time;print(time.time())')
echo "node3 synced to ≥ $H in $(python3 -c "print(round($T1-$T0, 2))")s (incl. startup)"

echo "== Submit transfer k1 → k3 5 BOMX on node 3"
"$BIN" node-send $(RA 3) --key "$D/k1" --to "$A3" --amount 5
wait_for "k3 receives funds on node3" 120 has_funds 3 "$A3"
echo "k3 spendable on node3:"; spendable 3 "$A3"
TX=$(spendable 3 "$A3" | head -1 | cut -d' ' -f1)
final_tx() { [ "$(rpc 3 gettx "[\"$TX\"]" | jq -r .final)" = true ]; }
wait_for "transfer final" 600 final_tx
echo "included: $(rpc 3 gettx "[\"$TX\"]" | jq -c '{height, mining_height, final}')"

echo "== All three tips match"
sleep 2
for i in 1 2 3; do echo "node$i $(rpc $i getinfo)"; done
ok=0
for _ in $(seq 20); do
  T1=$(field 1 tip); T2=$(field 2 tip); T3=$(field 3 tip)
  if [ "$T1" = "$T2" ] && [ "$T2" = "$T3" ]; then ok=1; break; fi
  sleep 0.5
done
[ $ok = 1 ] && echo "PASS tips equal" || { echo "FAIL tips differ"; exit 1; }
echo "reorgs seen: $(cat "$D"/n*.log | grep -c 'reorg [1-9]' || true)  bans: $(cat "$D"/n*.log | grep -c '\] ban ' || true)"

SPLIT=${SPLIT_SECS:-60}
echo "== Partition {node1} | {node2, node3} for ${SPLIT}s"
H0=$(height 1)
kill -USR1 $RELAY
isolated() { [ "$(field 1 peers)" = 0 ]; }
wait_for "node1 isolated" 30 isolated
sleep "$SPLIT"
for i in 1 2 3; do echo "node$i $(rpc $i getinfo | jq -c '{height, mining_height, final_height, tip}')"; done
[ "$(field 1 tip)" != "$(field 2 tip)" ] || { echo "FAIL tips did not diverge"; exit 1; }
for i in 1 2; do [ "$(height $i)" -gt "$H0" ] || { echo "FAIL node$i stopped producing during the split"; exit 1; }; done
declare -a FH FB
for i in 1 2 3; do FH[$i]=$(field $i final_height); FB[$i]=$(rpc $i getblockhash "[${FH[$i]}]"); done

echo "== Merge"
kill -USR2 $RELAY
converged() { local a b c; a=$(field 1 tip); b=$(field 2 tip); c=$(field 3 tip); [ "$a" = "$b" ] && [ "$b" = "$c" ]; }
wait_for "tips converge" 180 converged
HM=$(height 1)
echo "converged at height $HM"
final_past() { for i in 1 2 3; do [ "$(field $i final_height)" -ge "$1" ] || return 1; done; }
wait_for "finality passes the merge height" 300 final_past "$HM"
for i in 1 2 3; do
  for j in 1 2 3; do
    got=$(rpc $j getblockhash "[${FH[$i]}]")
    [ "$got" = "${FB[$i]}" ] || { echo "FAIL node$i final block at ${FH[$i]} is not on node$j's chain"; exit 1; }
  done
done
for i in 1 2 3; do echo "node$i $(rpc $i getinfo | jq -c '{height, mining_height, final_height}')"; done
echo "PASS partition merge: finals before merge ${FH[1]}/${FH[2]}/${FH[3]} all on the merged chain, finality past $HM"
echo "reorgs seen: $(cat "$D"/n*.log | grep -c 'reorg [1-9]' || true)  bans: $(cat "$D"/n*.log | grep -c '\] ban ' || true)"
