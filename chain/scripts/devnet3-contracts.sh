#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --release -p bombyxd
BIN="$PWD/target/release/bombyxd"
"$BIN" contract build --dir contracts >/dev/null
WASM=contracts/target/wasm32v1-none/release
D="$(mktemp -d)"
trap 'touch "$D/stop"; kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; echo "logs kept in $D"' EXIT
P=$((20400 + RANDOM % 400))
R1=127.0.0.1:$((P+11)); R2=127.0.0.1:$((P+12)); R3=127.0.0.1:$((P+13))
L1=127.0.0.1:$((P+1)); L2=127.0.0.1:$((P+2)); L3=127.0.0.1:$((P+3))

RA() { echo --rpc "$1" --rpc-cookie "$D/n$(( ${1##*:} - P - 10 )).cookie"; }
rpc() { "$BIN" rpc $(RA "$1") "${@:2}"; }
field() { rpc "$1" getinfo | jq -r ".$2"; }
spendable() { rpc "$1" getutxos "[\"$2\"]" | jq -r '.[] | "\(.txid) \(.index) \(.amount)"'; }
bal() { spendable "$1" "$2" | awk '{s+=$3} END {print s+0}'; }
wait_for() {
  local what=$1 secs=$2; shift 2
  for _ in $(seq $((secs * 4))); do "$@" && return 0; sleep 0.25; done
  echo "TIMEOUT: $what"; exit 1
}
check() { if [ "$2" = "$3" ]; then echo "  ok  $1 = $2"; else echo "FAIL  $1: got $2, want $3"; exit 1; fi; }
not_in_mempool() { [ "$(rpc "$1" getmempooltx "[\"$2\"]")" = null ]; }
mempool_empty() { [ "$(rpc "$1" getmempool)" = "[]" ]; }
settle() { sleep 0.3; wait_for "mempool drained" 120 mempool_empty "$1"; }
txid_of() { awk '/^txid/{print $2}'; }
hexof() { "$BIN" contract pda --program "$1" "${@:2}"; }
u64_at() { "$BIN" contract show $(RA "$1") --id "$2" | awk '/^data /{print $2}' | python3 -c "import sys;d=bytes.fromhex(sys.stdin.read().strip());print(int.from_bytes(d[$3:$3+8],'little'))"; }
converged() {
  local a b c
  a="$(field "$R1" tip) $(field "$R1" state_root)"; b="$(field "$R2" tip) $(field "$R2" state_root)"; c="$(field "$R3" tip) $(field "$R3" state_root)"
  [ "$a" = "$b" ] && [ "$b" = "$c" ]
}

start() {
  local i=$1; shift
  "$BIN" --data "$D/n$i.redb" run --listen 127.0.0.1:$((P+i)) --json-rpc 127.0.0.1:$((P+10+i)) "$@" 2>>"$D/n$i.log" &
  echo $! > "$D/n$i.pid"
}

source scripts/devnet-lib.sh
NA=6
for k in k1 k2 auth alice bob carol $(seq -f a%g 1 $NA); do "$BIN" keygen --out "$D/$k" >/dev/null; done
addr() { "$BIN" address --key "$D/$1"; }
AUTH=$(addr auth); ALICE=$(addr alice); BOB=$(addr bob); CAROL=$(addr carol)

echo "== Premine k1 until rewards settle; nodes 1 and 2 mine, each with its own vote key; node 3 only relays"
devnet_vote_key n2; VOTE2=("${VOTE[@]}")
devnet_vote_key n1
devnet_premine "$D/n1.redb" "$D/k1"
start 1 "${VOTE[@]}" --mine-key "$D/k1" --mine-interval-ms 200
start 2 --connect "$L1" "${VOTE2[@]}" --mine-key "$D/k2" --mine-interval-ms 200
start 3 --connect "$L1" --connect "$L2"
nodes_up() { rpc "$R1" getinfo && rpc "$R2" getinfo && rpc "$R3" getinfo; } >/dev/null 2>&1
wait_for "nodes up" 30 nodes_up
HS=$(field "$R1" height)
synced() { [ "$(field "$R2" height)" -ge "$HS" ] && [ "$(field "$R3" height)" -ge "$HS" ]; } 2>/dev/null
wait_for "nodes 2 and 3 synced" 120 synced

echo "== Funding from k1: auth 40, alice/bob 10, attackers 4 × 5 BOMX each"
"$BIN" node-send $(RA "$R1") --key "$D/k1" --to "$AUTH" --amount 40 >/dev/null
"$BIN" node-send $(RA "$R1") --key "$D/k1" --to "$ALICE" --amount 10 >/dev/null
"$BIN" node-send $(RA "$R1") --key "$D/k1" --to "$BOB" --amount 10 >/dev/null
for i in $(seq 1 $NA); do for j in 1 2 3 4; do
  "$BIN" node-send $(RA "$R1") --key "$D/k1" --to "$(addr a$i)" --amount 5 >/dev/null
done; done
settle "$R1"
check "attacker a1 coins" "$(spendable "$R1" "$(addr a1)" | wc -l | tr -d ' ')" 4

echo "== Deploy stress × 5 (different program IDs) and token"
PS=()
for _ in 1 2 3 4 5; do
  PS+=("$("$BIN" contract deploy $(RA "$R1") --key "$D/auth" --wasm $WASM/bombyx_example_stress.wasm | awk '/^program/{print $2}')")
  settle "$R1"
done
TP=$("$BIN" contract deploy $(RA "$R1") --key "$D/auth" --wasm $WASM/bombyx_example_token.wasm | awk '/^program/{print $2}'); settle "$R1"
BIG=$(hexof "${PS[0]}" --seed text:big --seed u32:7)
"$BIN" contract call $(RA "$R1") --program "${PS[0]}" --key "$D/auth" --account "$BIG:w" \
  --ix u8:0 --ix u32:7 --ix u32:65536 --deposit 0:min:65536 --fuel 50000000 >/dev/null; settle "$R1"
check "big account len" "$("$BIN" contract show $(RA "$R1") --id "$BIG" | awk '/^data /{print length($2)/2}')" 65536

MINT=$(hexof "$TP" --seed text:mint --seed "id:$AUTH" --seed text:SILK)
HA=$(hexof "$TP" --seed text:acct --seed "id:$MINT" --seed "id:$ALICE")
HB=$(hexof "$TP" --seed text:acct --seed "id:$MINT" --seed "id:$BOB")
tcall() { "$BIN" contract call $(RA "$R1") --program "$TP" "$@" >/dev/null; settle "$R1"; }
tcall --key "$D/auth" --account "$MINT:w" --ix u8:0 --ix short:SILK --ix "id:$AUTH" --ix u8:8 --deposit 0:min:42
tcall --key "$D/alice" --account "$MINT" --account "$HA:w" --ix u8:1 --ix "id:$ALICE" --deposit 1:min:73
tcall --key "$D/alice" --account "$MINT" --account "$HB:w" --ix u8:1 --ix "id:$BOB" --deposit 1:min:73
tcall --key "$D/auth" --account "$MINT:w" --account "$HA:w" --ix u8:2 --ix u64:1000
check "alice tokens" "$(u64_at "$R1" "$HA" 65)" 1000
ROOT0=$(field "$R1" state_root)

FUEL=69000000
attacker() {
  local i=$1 r=$2 n=$3
  while [ ! -f "$D/stop" ]; do
    local seq=$((i * 1000000 + n)) id
    id=$(hexof "${PS[0]}" --seed text:p --seed "u64:$seq")
    if "$BIN" contract call $(RA "$r") --program "${PS[0]}" --key "$D/a$i" \
        --account "$id:w" --account "$BIG" --account "${PS[1]}" --account "${PS[2]}" --account "${PS[3]}" --account "${PS[4]}" \
        --ix u8:1 --ix "u64:$seq" --ix u16:1024 --ix u8:4 --deposit 0:min:1024 --fuel $FUEL >>"$D/a$i.log" 2>&1; then
      n=$((n + 1))
    else
      sleep 0.3
    fi
  done
}
bal_gt() { [ "$(bal "$1" "$2")" -gt "$3" ]; }
users() {
  local r=$1 rounds=$2 want=$3 c0 t
  for _ in $(seq "$rounds"); do
    c0=$(bal "$r" "$CAROL")
    t=$("$BIN" contract call $(RA "$r") --program "$TP" --key "$D/alice" \
        --account "$HA:w" --account "$HB:w" --ix u8:3 --ix u64:10 | txid_of)
    "$BIN" node-send $(RA "$r") --key "$D/bob" --to "$CAROL" --amount 0.01 >/dev/null
    wait_for "token transfer $t mined" 60 not_in_mempool "$r" "$t"
    want=$((want - 10))
    check "alice tokens" "$(u64_at "$r" "$HA" 65)" $want
    wait_for "bob → carol mined" 60 bal_gt "$r" "$CAROL" "$c0"
  done
}

echo "== Attack: $NA attackers keep sending worst-case calls via node 3; normal users transact via nodes 1 and 2"
H0=$(field "$R1" height)
for i in $(seq 1 $NA); do attacker "$i" "$R3" 0 & done
sleep 5
users "$R1" 3 1000
users "$R2" 2 970
H1=$(field "$R1" height)
echo "== Contract fuel in ledger blocks $((H0 + 1))..$H1 during the attack (fuel cap per 60-block window)"
for h in $(seq $((H0 + 1)) "$H1"); do
  "$BIN" contract receipts $(RA "$R1") --block "$h" | awk '/^tx /{if ($6 > 60000000) {s+=1}} END {print s+0}'
done >"$D/stress.txt"
MAXW=$(awk '{c[NR]=$1; s+=$1; if (NR > 60) s-=c[NR-60]; if (s > m) m=s} END {print m+0}' "$D/stress.txt")
echo "  stress calls in ledger blocks: $(awk '{s+=$1} END {print s+0}' "$D/stress.txt") over $((H1 - H0)) blocks; max in a 60-block window: $MAXW"
[ "$MAXW" -ge 12 ] || { echo "FAIL attack did not fill the fuel window"; exit 1; }
check "contract state changed" "$([ "$(field "$R1" state_root)" != "$ROOT0" ] && echo yes)" yes

echo "== Attack stops: three nodes converge (tip + state_root), mempools drain"
touch "$D/stop"; wait_for "attackers stopped" 60 bash -c "! pgrep -f 'contract call --rpc' >/dev/null"
all_settled() { converged && mempool_empty "$R1" && mempool_empty "$R2" && mempool_empty "$R3"; }
wait_for "three nodes converge (tip + state_root), mempools empty" 600 all_settled 2>/dev/null
for i in 1 2 3; do echo "  node$i height $(field 127.0.0.1:$((P+10+i)) height) state_root $(field 127.0.0.1:$((P+10+i)) state_root | cut -c1-16)…"; done
check "alice tokens (node1)" "$(u64_at "$R1" "$HA" 65)" 950
check "bob tokens (node3)" "$(u64_at "$R3" "$HB" 65)" 50

echo "== Ledger block connect time (all nodes, all blocks)"
cat "$D"/n*.log | awk '/\] tblock .* accept /{for(i=1;i<=NF;i++) if ($i=="accept") {t=$(i+1); if (t>m) m=t; if ($8>0) {s+=t; c++}}} END {printf "  max %.1f ms; mean over blocks with txs %.1f ms (%d)\n", m/1000, (c?s/c/1000:0), c; exit !(m <= 1000000)}' \
  || { echo "FAIL a block took > 1 s to connect"; exit 1; }
echo "bans: $(cat "$D"/n*.log | grep -c '\] ban ' || true)"
echo PASS
