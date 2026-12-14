#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --release -p bombyxd -p bombyx-gateway
BIN="$PWD/target/release/bombyxd"
GWB="$PWD/target/release/bombyx-gw"
D="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; echo "logs kept in $D"' EXIT
P=$((19900 + RANDOM % 400))
R1=127.0.0.1:$((P+11)); R2=127.0.0.1:$((P+12)); GWA=127.0.0.1:$((P+21))

RA() { echo --rpc "$1" --rpc-cookie "$D/n$(( ${1##*:} - P - 10 )).cookie"; }
rpc() { "$BIN" rpc $(RA "$1") "${@:2}"; }
mheight() { rpc "$1" getinfo | jq -r .mining_height; }
spendable() { rpc "$R1" getutxos "[\"$1\"]" | jq -r '.[] | "\(.txid) \(.index) \(.amount)"'; }
bal() { spendable "$1" | awk '{s+=$3} END {print s+0}'; }
wait_for() {
  local what=$1 secs=$2; shift 2
  for _ in $(seq $((secs * 4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done
  echo "TIMEOUT: $what"; exit 1
}
check() {
  if [ "$2" = "$3" ]; then echo "  ok  $1 = $2"; else echo "FAIL  $1: got $2, want $3"; exit 1; fi
}
mheight_at_least() { [ "$(mheight "$1")" -ge "$2" ]; }
funded() { [ "$(spendable "$1" | grep -c .)" -ge 1 ]; }
BOMX=100000000

for k in miner cust prov gw arb; do "$BIN" keygen --out "$D/$k" >/dev/null; done
addr() { "$BIN" address --key "$D/$1"; }
CUST=$(addr cust); PROV=$(addr prov); GW=$(addr gw); ARB=$(addr arb)
mkdir -p "$D/cdir" "$D/pdir"
"$GWB" dev-model --dir "$D/model" --price-in 5000000000 --price-out 1250000000 | sed 's/^/  /'
REQ() { printf '{"custom_id":"%s","method":"POST","url":"/v1/chat/completions","body":{"model":"toy-1","messages":[{"role":"user","content":"%s"}],"max_tokens":4}}\n' "$1" "$2"; }
{ REQ 1 hello; REQ 2 world; } >"$D/in1"
REQ 3 again >"$D/in2"
MODEL="$GWB dev-echo"

source scripts/devnet-lib.sh
echo "== Premine offline until rewards settle; fund customer and provider"
devnet_vote_key
devnet_premine "$D/n1.redb" "$D/miner"
"$BIN" --data "$D/n1.redb" run --listen 127.0.0.1:$((P+1)) --json-rpc "$R1" \
  "${VOTE[@]}" --mine-key "$D/miner" --mine-interval-ms 200 2>"$D/n1.log" &
"$BIN" --data "$D/n2.redb" run --listen 127.0.0.1:$((P+2)) --json-rpc "$R2" \
  --connect 127.0.0.1:$((P+1)) 2>"$D/n2.log" &
wait_for "node 1 up" 30 rpc "$R1" getinfo
wait_for "node 2 up" 30 rpc "$R2" getinfo
"$BIN" node-send $(RA "$R1") --key "$D/miner" --to "$CUST" --amount 30 >/dev/null
wait_for "customer funded" 60 funded "$CUST"
"$BIN" node-send $(RA "$R1") --key "$D/miner" --to "$PROV" --amount 10 >/dev/null
wait_for "provider funded" 60 funded "$PROV"
C0=$(bal "$CUST"); P0=$(bal "$PROV")
synced() { [ "$(rpc "$R2" getinfo | jq -r .height)" -ge "$1" ]; }
wait_for "node 2 synced" 120 synced "$(rpc "$R1" getinfo | jq -r .height)"
echo "customer $C0 atoms, provider $P0 atoms"

echo "== Start gateway"
if "$GWB" serve --data "$D/gw.bad" --key "$D/gw" $(RA "$R1") --listen "$GWA" --network bombyx-testnet \
  --manifest "$D/model/manifest.json" --tokenizer "$D/model/tokenizer.json" 2>"$D/gw-bad.log"; then
  echo "FAIL gateway started against a node on another network"; exit 1
fi
grep -q "node is on network" "$D/gw-bad.log" && echo "  ok  gateway refuses a node on another network"
"$GWB" serve --data "$D/gw.d" --key "$D/gw" $(RA "$R1") --listen "$GWA" \
  --manifest "$D/model/manifest.json" --tokenizer "$D/model/tokenizer.json" 2>"$D/gw.log" &
wait_for "gateway up" 20 grep -q "listening on" "$D/gw.log"
C=(--gateway "$GWA" --key "$D/cust" --dir "$D/cdir")
PV=(--gateway "$GWA" --key "$D/prov" --dir "$D/pdir")

echo "== Open an order in three steps, drafts relayed by the gateway (budget 5, bond 2; gateway = gw key; review window 5 blocks)"
"$BIN" order propose $(RA "$R2") --key "$D/cust" --provider "$PROV" --gateway "$GW" --arbitrator "$ARB" \
  --budget 5 --bond 2 --deposit 1 --max-penalty 1 --challenge-blocks 5 --review-blocks 5 --arb-blocks 5 \
  --out "$D/draft1" | tee "$D/oid"
OID=$(awk '{print $2}' "$D/oid")
check "proposal relayed" "$("$GWB" customer post-proposal "${C[@]}" --draft "$D/draft1")" "order $OID"
"$GWB" provider proposals "${PV[@]}" | tee "$D/inbox" | sed 's/^/  /'
check "provider inbox" "$(awk '{print $1" "$3" "$5}' "$D/inbox")" "$OID 500000000 200000000"
if "$GWB" customer fetch-accepted "${C[@]}" --order "$OID" --out "$D/draft2" 2>/dev/null; then
  echo "FAIL fetched an acceptance before the provider accepted"; exit 1
fi
"$BIN" order accept $(RA "$R1") --key "$D/prov" --draft "$D/pdir/$OID.proposal" --out "$D/pdir/$OID.accepted" 2>"$D/accept.log" >/dev/null
OPEN_FEE=$(awk '/^open fee/{print $3}' "$D/accept.log")
"$GWB" provider post-accepted "${PV[@]}" --order "$OID" --draft "$D/pdir/$OID.accepted"
check "provider inbox after accept" "$("$GWB" provider proposals "${PV[@]}" | wc -l | tr -d ' ')" 0
"$GWB" customer fetch-accepted "${C[@]}" --order "$OID" --out "$D/draft2"
"$BIN" order open $(RA "$R2") --key "$D/cust" --draft "$D/draft2" 2>/dev/null
escrow_live() { "$BIN" order show $(RA "$R1") --order "$OID" | grep '^escrow [0-9a-f]'; }
wait_for "escrow on chain" 60 escrow_live
check "customer paid budget" "$(bal "$CUST")" $((C0 - 5 * BOMX))

echo "== Start the provider loop"
"$GWB" provider work --gateway "$GWA" --key "$D/prov" --dir "$D/pdir" --cmd "$MODEL" --interval-ms 300 \
  >"$D/provider.log" 2>&1 &
act() {
  local r=$1; shift
  "$BIN" order act $(RA "$r") --order "$OID" --wait "$@" | sed 's/^/  /'
}

echo "== Batch 1: quote → run → customer checks the gateway signature and result commitment → metered receipt via the gateway"
check "quote 1" "$("$GWB" customer quote "${C[@]}" --manifest "$D/model/manifest.json" --input "$D/in1" | awk '/^max_price/{print $2}')" $BOMX
if "$GWB" customer submit-batch "${C[@]}" $(RA "$R2") --order "$OID" --manifest "$D/model/manifest.json" --input "$D/in1" --max-price 0.99 2>/dev/null; then
  echo "FAIL submitted above --max-price"; exit 1
fi
"$GWB" customer submit-batch "${C[@]}" $(RA "$R2") --order "$OID" --manifest "$D/model/manifest.json" --input "$D/in1" --max-price 1 | sed 's/^/  /'
wait_for "batch 1 result" 30 "$GWB" customer fetch-result "${C[@]}" $(RA "$R2") --order "$OID" --seq 1 --out "$D/out1" --receipt
check "result 1" "$(cat "$D/out1")" "$("$GWB" dev-echo <"$D/in1")"
check "receipt 1 cumulative" "$(awk '/^cumulative/{print $2}' "$D/cdir/$OID-1.receipt")" 92500000

echo "== Batch 2 (quote 0.5 on top of metered receipt 1, relayed by the gateway): customer refuses to sign, provider delivers on chain"
"$GWB" customer submit-batch "${C[@]}" $(RA "$R2") --order "$OID" --manifest "$D/model/manifest.json" --input "$D/in2" | tee "$D/b2" | sed 's/^/  /'
check "batch 2 cumulative" "$(awk '/^cumulative/{print $2}' "$D/b2")" 142500000
wait_for "provider result 2" 30 grep -q "done $OID 2 " "$D/provider.log"
AFTER=$(awk -v o="$OID" '$1=="done" && $2==o && $3==2 {print $5}' "$D/provider.log")
echo "  avail released to the provider at mining height $AFTER (now $(mheight "$R1"))"
if "$GWB" provider fetch-avail "${PV[@]}" --order "$OID" --seq 2 2>"$D/early.log"; then
  [ "$(mheight "$R1")" -ge "$AFTER" ] || { echo "FAIL provider got avail inside the grace period"; exit 1; }
else
  grep -q "released to the provider at height $AFTER" "$D/early.log" && echo "  ok  provider refused avail during the grace period"
fi
wait_for "grace period over" 180 mheight_at_least "$R1" "$AFTER"
"$GWB" provider fetch-avail "${PV[@]}" --order "$OID" --seq 2 | sed 's/^/  /'
"$GWB" provider fetch-receipt "${PV[@]}" --order "$OID" --seq 1 | sed 's/^/  /'
act "$R1" deliver --batch "$D/pdir/$OID-2.batch" --avail "$D/pdir/$OID-2.avail" --receipt "$D/pdir/$OID-1.receipt"
check "settled/seq after deliver" "$("$BIN" order show $(RA "$R1") --order "$OID" | awk '/^settled/{print $2" "$5}')" "0.92500000 1"
RD=$("$BIN" order show $(RA "$R1") --order "$OID" | awk '/^pending/{for(i=1;i<NF;i++) if($i=="review_deadline") print $(i+1)}')
echo "  review deadline $RD"
wait_for "review window over" 120 mheight_at_least "$R1" "$RD"
act "$R1" expire

echo "== Cooperative close at 1.425 cumulative"
"$BIN" order sign --key "$D/cust" --order "$OID" --out "$D/cc" close --cumulative 1.425
"$BIN" order sign --key "$D/prov" --order "$OID" --out "$D/pc" close --cumulative 1.425
act "$R1" coop-close --customer "$D/cc" --provider "$D/pc"

echo "== Checks"
"$BIN" order show $(RA "$R1") --order "$OID" | grep '^escrow none' >/dev/null && echo "  ok  escrow closed" || { echo "FAIL escrow still live"; exit 1; }
check "customer net" "$(bal "$CUST")" $((C0 - 142500000))
PROV_SHARE=$(python3 -c "c=142500000; m=-(-c*2//100); d=c//100; print(c-m-d)")
check "provider net" "$(bal "$PROV")" $((P0 - OPEN_FEE + PROV_SHARE))
"$GWB" view --gateway "$GWA" --key "$D/arb" --order "$OID" >"$D/view.json"
EV=$(python3 -c "import json,sys; v=json.load(open(sys.argv[1])); print(';'.join(','.join(e['kind'] for e in b['events']) for b in v['batches']))" "$D/view.json")
check "gateway events" "$EV" "BatchAccepted,InputFetched,ResultAvailable,ResultFetched,ReceiptAccepted;BatchAccepted,InputFetched,ResultAvailable"
grep -q "done $OID 1" "$D/provider.log" && grep -q "done $OID 2" "$D/provider.log" && echo "  ok  provider executed batches 1 and 2"
test -f "$D/cdir/$OID-1.receipt" && test -f "$D/cdir/$OID-1.avail" && echo "  ok  customer kept avail and receipt for batch 1"
echo "PASS gateway order flow across two nodes"
