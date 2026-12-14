#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --release -p bombyxd
BIN="$PWD/target/release/bombyxd"
D="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; echo "logs kept in $D"' EXIT
P=$((19500 + RANDOM % 400))
R1=127.0.0.1:$((P+11)); R2=127.0.0.1:$((P+12))

RA() { echo --rpc "$1" --rpc-cookie "$D/n$(( ${1##*:} - P - 10 )).cookie"; }
rpc() { "$BIN" rpc $(RA "$1") "${@:2}"; }
height() { rpc "$1" getinfo | jq -r .height; }
mheight() { rpc "$1" getinfo | jq -r .mining_height; }
mheight_ge() { local h; h=$(mheight "$1" 2>/dev/null); [ "${h:-0}" -ge "$2" ]; }
spendable() { rpc "$R1" getutxos "[\"$1\"]" | jq -r '.[] | "\(.txid) \(.index) \(.amount)"'; }
bal() { spendable "$1" | awk '{s+=$3} END {print s+0}'; }
funded() { [ "$(spendable "$1" 2>/dev/null | grep -c .)" -ge 1 ]; }
wait_for() {
  local what=$1 secs=$2; shift 2
  for _ in $(seq $((secs * 4))); do "$@" && return 0; sleep 0.25; done
  echo "TIMEOUT: $what"; exit 1
}
check() {
  if [ "$2" = "$3" ]; then echo "  ok  $1 = $2"; else echo "FAIL  $1: got $2, want $3"; exit 1; fi
}
BOMX=100000000

for k in miner cust prov gw arb; do "$BIN" keygen --out "$D/$k" >/dev/null; done
addr() { "$BIN" address --key "$D/$1"; }
CUST=$(addr cust); PROV=$(addr prov); GW=$(addr gw); ARB=$(addr arb)

echo "== Premine until rewards settle; fund customer and provider"
source scripts/devnet-lib.sh
devnet_vote_key
devnet_premine "$D/n1.redb" "$D/miner"
"$BIN" --data "$D/n1.redb" run --listen 127.0.0.1:$((P+1)) --json-rpc "$R1" "${VOTE[@]}" \
  --mine-key "$D/miner" --mine-interval-ms 200 2>"$D/n1.log" &
"$BIN" --data "$D/n2.redb" run --listen 127.0.0.1:$((P+2)) --json-rpc "$R2" \
  --connect 127.0.0.1:$((P+1)) 2>"$D/n2.log" &
up() { rpc "$1" getinfo >/dev/null 2>&1; }
wait_for "node up" 30 up "$R1"
"$BIN" node-send $(RA "$R1") --key "$D/miner" --to "$CUST" --amount 30 >/dev/null
wait_for "customer funded" 60 funded "$CUST"
"$BIN" node-send $(RA "$R1") --key "$D/miner" --to "$PROV" --amount 10 >/dev/null
wait_for "provider funded" 60 funded "$PROV"
synced() { [ "$(height "$R2" 2>/dev/null || echo 0)" -ge "$(height "$R1")" ]; }
wait_for "node 2 synced" 300 synced
C0=$(bal "$CUST"); P0=$(bal "$PROV")
echo "customer $C0 atoms, provider $P0 atoms"

echo "== Open an order in three steps (budget 5, bond 2, dispute deposit 1, max slash 1; challenge/review/arbitration windows 5 blocks)"
"$BIN" order propose $(RA "$R2") --key "$D/cust" --provider "$PROV" --gateway "$GW" --arbitrator "$ARB" \
  --budget 5 --bond 2 --deposit 1 --max-penalty 1 --challenge-blocks 5 --review-blocks 5 --arb-blocks 5 \
  --out "$D/draft1" | tee "$D/oid"
OID=$(awk '{print $2}' "$D/oid")
"$BIN" order accept $(RA "$R1") --key "$D/prov" --draft "$D/draft1" --out "$D/draft2" 2>"$D/accept.log" >/dev/null
OPEN_FEE=$(awk '/^open fee/{print $3}' "$D/accept.log")
"$BIN" order open $(RA "$R2") --key "$D/cust" --draft "$D/draft2" 2>/dev/null
escrow_live() { "$BIN" order show $(RA "$R1") --order "$OID" | grep '^escrow [0-9a-f]' >/dev/null; }
wait_for "escrow on chain" 60 escrow_live
check "customer paid budget" "$(bal "$CUST")" $((C0 - 5 * BOMX))

act() {
  local r=$1; shift
  "$BIN" order act $(RA "$r") --order "$OID" --wait "$@" | sed 's/^/  /'
}
sign() {
  local k=$1 f=$2; shift 2
  "$BIN" order sign --key "$D/$k" --order "$OID" --out "$D/$f" "$@"
}

echo "== Checkpoint: customer signs a receipt for 1 BOMX cumulative, provider submits it"
sign cust r1 receipt --seq 1 --cumulative 1
act "$R1" checkpoint --receipt "$D/r1"

echo "== Deliver batch 2 (price 1) → customer disputes → arbitrator rules for the customer, slash 0.5"
sign cust b2 batch --seq 2 --cumulative 2 --price 1 --deliver-by $(( $(mheight "$R1") + 30 )) \
  --input "$(printf '07%.0s' $(seq 48))"
sign gw a2 avail --seq 2 --result "$(printf '08%.0s' $(seq 48))"
act "$R1" deliver --batch "$D/b2" --avail "$D/a2"
sign cust d2 dispute --seq 2
act "$R2" dispute --auth "$D/d2" --key "$D/cust"
sign arb rl2 ruling --seq 2 --penalty 0.5
act "$R1" ruling --auth "$D/rl2"

echo "== Provider starts a unilateral close (no receipt) → customer challenges with a receipt for 1.5 cumulative → settles when the window ends"
sign prov st start --party provider
act "$R1" start-close --auth "$D/st"
sign cust r3 receipt --seq 3 --cumulative 1.5
act "$R2" challenge --receipt "$D/r3"
"$BIN" order show $(RA "$R1") --order "$OID" | sed 's/^/  /'
DL=$("$BIN" order show $(RA "$R1") --order "$OID" | awk '/^closing/{print $NF}')
wait_for "challenge period over" 120 mheight_ge "$R1" "$DL"
act "$R2" finalize
"$BIN" order show $(RA "$R1") --order "$OID" | sed 's/^/  /'

echo "== Checks"
"$BIN" order show $(RA "$R1") --order "$OID" | grep '^escrow none' >/dev/null && echo "  ok  escrow closed" || { echo "FAIL escrow still live"; exit 1; }
"$BIN" order show $(RA "$R1") --order "$OID" | grep '^bond   none' >/dev/null && echo "  ok  bond released" || { echo "FAIL bond still bound"; exit 1; }
check "customer net" "$(bal "$CUST")" $((C0 - 1 * BOMX))
PROV_SHARE=$(python3 -c "c=150000000; m=-(-c*2//100); d=c//100; print(c-m-d)")
check "provider net" "$(bal "$PROV")" $((P0 - OPEN_FEE - BOMX / 2 + PROV_SHARE))
echo "PASS order lifecycle across two nodes"
