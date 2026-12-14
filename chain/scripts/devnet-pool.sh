#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
START=$(date +%s)
cargo build -q --release -p bombyxd -p bombyx-prover -p bombyx-pool
BIN="$PWD/target/release/bombyxd"
PROVER="$PWD/target/release/bombyx-prover"
POOL="$PWD/target/release/bombyx-pool"
D="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; echo "logs kept in $D"' EXIT
P=$((19500 + RANDOM % 500))
RPC=$((P+11)); PP=$((P+21)); PUB=127.0.0.1:$((P+22))
FEE_BPS=100

CK="$D/n1.cookie"
rpc() { "$BIN" rpc --rpc 127.0.0.1:$RPC --rpc-cookie "$CK" "$@"; }
mining_height() { rpc getinfo | jq -r .mining_height; }
mining_height_ge() { local h; h=$(mining_height 2>/dev/null); [ "${h:-0}" -ge "$1" ]; }
up() { rpc getinfo >/dev/null 2>&1; }
spendable() { rpc getutxos "[\"$1\"]" | jq -r '.[] | "\(.txid) \(.index) \(.amount)"'; }
wait_for() {
  local what=$1 secs=$2; shift 2
  for _ in $(seq $((secs * 4))); do "$@" && return 0; sleep 0.25; done
  echo "TIMEOUT: $what"; exit 1
}

source scripts/devnet-lib.sh
for k in pool m1 m2 m3 solo; do "$BIN" keygen --out "$D/$k" >/dev/null; done
APOOL=$("$BIN" address --key "$D/pool")
AM1=$("$BIN" address --key "$D/m1")
AM2=$("$BIN" address --key "$D/m2")
AM3=$("$BIN" address --key "$D/m3")
ASOLO=$("$BIN" address --key "$D/solo")

echo "== Premine until rewards settle; start node with a vote key (without --mine-key)"
devnet_vote_key
devnet_premine "$D/n1.redb" "$D/solo"
"$BIN" --data "$D/n1.redb" run --listen 127.0.0.1:$((P+1)) --json-rpc 127.0.0.1:$RPC "${VOTE[@]}" 2>"$D/n1.log" &
wait_for "node rpc up" 30 up

echo "== Start pool (ML-KEM encrypted channel, share-shift 4, fee 100 bps, settle 2 s, payout minimum 0.001 BOMX, payouts confirmed on finality; rate limit off because hash-lottery shares arrive very fast)"
"$POOL" serve --rpc 127.0.0.1:$RPC --rpc-cookie "$CK" --listen 127.0.0.1:$PP --key "$D/pool" --data "$D/pool.redb" \
  --share-shift 4 --fee-bps $FEE_BPS --settle-secs 2 \
  --payout --min-payout 0.001 --public-listen "$PUB" --share-rate 0 2>"$D/pool.log" &
wait_for "pool listening" 30 grep -q "listening" "$D/pool.log"

echo "== Start three pool-mode provers (m1 0 ms, m2 50 ms, m3 200 ms) and one solo prover (300 ms)"
PROVER_PIDS=""
"$PROVER" --pool 127.0.0.1:$PP --pool-id "$APOOL" --key "$D/m1" --worker rig-a --interval-ms 0 2>"$D/p1.log" & PROVER_PIDS+=" $!"
"$PROVER" --pool 127.0.0.1:$PP --key "$D/m2" --interval-ms 50 2>"$D/p2.log" & PROVER_PIDS+=" $!"
"$PROVER" --pool 127.0.0.1:$PP --key "$D/m3" --interval-ms 200 2>"$D/p3.log" & PROVER_PIDS+=" $!"
"$PROVER" --rpc 127.0.0.1:$RPC --rpc-cookie "$CK" --payee "$ASOLO" --interval-ms 300 2>"$D/solo.log" & PROVER_PIDS+=" $!"

MH0=$(mining_height)
echo "== Wait for mining height ≥ $((MH0 + 30))"
wait_for "mining reaches $((MH0 + 30))" 300 mining_height_ge $((MH0 + 30))
echo "node height $(rpc getinfo | jq -r .height) mining height $(mining_height)"

echo "== Wait for at least one pool block to settle (500 mining blocks after inclusion)"
wait_for "a pool block matures" 900 bash -c "'$POOL' blocks --pool 127.0.0.1:$PP 2>/dev/null | grep -q '\"status\":\"matured\"'"

echo "== Wait for at least one confirmed payout"
wait_for "a payout confirms" 600 bash -c "'$POOL' payouts --pool 127.0.0.1:$PP 2>/dev/null | grep -q '\"status\":\"confirmed\"'"

echo "== Stop provers (mining frozen) and wait for pool payouts to settle"
kill $PROVER_PIDS 2>/dev/null || true
wait $PROVER_PIDS 2>/dev/null || true
prev=""
for _ in $(seq 30); do
  sleep 2.5
  cur="$(mining_height) $("$POOL" payouts --pool 127.0.0.1:$PP)"
  [ "$cur" = "$prev" ] && break
  prev=$cur
done
[ "$cur" = "$prev" ] || { echo "TIMEOUT: payouts did not settle"; exit 1; }

echo "== Verify accounting"
for _ in $(seq 20); do
  "$POOL" blocks --pool 127.0.0.1:$PP >"$D/blocks0.json"
  for i in 1 2 3; do eval "A=\$AM$i"; "$POOL" stats --pool 127.0.0.1:$PP --address "$A" >"$D/stats$i.json"; done
  "$POOL" blocks --pool 127.0.0.1:$PP >"$D/blocks.json"
  cmp -s "$D/blocks0.json" "$D/blocks.json" && break
  sleep 0.5
done
SPEND=$(spendable "$APOOL")
"$POOL" payouts --pool 127.0.0.1:$PP >"$D/payouts.json"
for i in 1 2 3; do eval "A=\$AM$i"; spendable "$A" >"$D/spend$i.txt"; done

ok=1
python3 -I - "$D" "$FEE_BPS" <<'PY' || ok=0
import json, sys
d, fee = sys.argv[1], int(sys.argv[2])
blocks = json.load(open(f"{d}/blocks.json"))
stats = [json.load(open(f"{d}/stats{i}.json")) for i in (1, 2, 3)]
bad = 0
credit = {}
counts = {"pending": 0, "matured": 0, "orphaned": 0, "burned": 0}
for b in blocks:
    counts[b["status"]] = counts.get(b["status"], 0) + 1
    s = sum(int(c["amount_atoms"]) for c in b["credits"])
    if s + int(b["pool_atoms"]) != int(b["coinbase_atoms"]):
        print(f"FAIL block {b['id']} height {b['height']}: credits {s} + pool {int(b['pool_atoms'])} != coinbase {int(b['coinbase_atoms'])}"); bad = 1
    if int(b["pool_atoms"]) < int(b["coinbase_atoms"]) * fee // 10000:
        print(f"FAIL block {b['id']} height {b['height']}: pool {int(b['pool_atoms'])} < fee floor {int(b['coinbase_atoms']) * fee // 10000}"); bad = 1
    for c in b["credits"]:
        a = c["address"].lower()
        credit[a] = credit.get(a, 0) + int(c["amount_atoms"])
print(f"blocks {len(blocks)}  pending {counts['pending']}  matured {counts['matured']}  orphaned {counts['orphaned']}  burned {counts['burned']}")
tot_sh = sum(s["shares"] for s in stats) or 1
acct = 0
for i, s in enumerate(stats, 1):
    acct += int(s["pending_atoms"]) + int(s["matured_atoms"]) + int(s["orphaned_atoms"])
    print(f"m{i} shares {s['shares']:6d} ({100 * s['shares'] / tot_sh:5.1f}%)  matured {int(s['matured_atoms'])}  pending {int(s['pending_atoms'])}  orphaned {int(s['orphaned_atoms'])}")
    if s["shares"] < 1:
        print(f"FAIL m{i} has no shares"); bad = 1
mine = {s["address"].lower() for s in stats}
extra = {a: v for a, v in credit.items() if a not in mine}
if extra:
    print(f"FAIL credits to non-miner addresses: {extra}"); bad = 1
if acct != sum(credit.values()):
    print(f"FAIL miner accounts {acct} != total credits {sum(credit.values())}"); bad = 1
else:
    print(f"miner accounts == total credits == {acct}")
if counts["matured"] < 1:
    print("FAIL no matured block"); bad = 1

# payout reconciliation (mining stopped, pool state settled)
payouts = json.load(open(f"{d}/payouts.json"))
by = {}
fees = 0
for p in payouts:
    by[p["status"]] = by.get(p["status"], 0) + 1
    if p["status"] == "confirmed":
        fees += int(p["fee_atoms"])
paid_tot = 0
for i, s in enumerate(stats, 1):
    a = s["address"].lower()
    ent = lambda pred: sum(int(e["amount_atoms"]) for p in payouts if pred(p) for e in p["entries"] if e["address"].lower() == a)
    confirmed = ent(lambda p: p["status"] == "confirmed")
    # payouts included in a block but not yet final are also on chain (seen_height > 0)
    onchain = confirmed + ent(lambda p: p["status"] == "broadcast" and p["seen_height"] > 0)
    spend = sum(int(l.split()[2]) for l in open(f"{d}/spend{i}.txt") if l.strip())
    paid_tot += confirmed
    print(f"m{i} paid {int(s['paid_atoms'])}  in_flight {int(s['in_flight_atoms'])}  owed {int(s['owed_atoms'])}  matured {int(s['matured_atoms'])}  on-chain {spend}")
    if spend != onchain:
        print(f"FAIL m{i} on-chain spendable {spend} != payouts on chain {onchain}"); bad = 1
    if int(s["paid_atoms"]) != confirmed:
        print(f"FAIL m{i} stats paid {int(s['paid_atoms'])} != confirmed payouts {confirmed}"); bad = 1
    if int(s["paid_atoms"]) + int(s["in_flight_atoms"]) + int(s["owed_atoms"]) != int(s["matured_atoms"]):
        print(f"FAIL m{i} paid + in_flight + owed {int(s['paid_atoms']) + int(s['in_flight_atoms']) + int(s['owed_atoms'])} != matured {int(s['matured_atoms'])}"); bad = 1
if by.get("confirmed", 0) < 1:
    print("FAIL no confirmed payout"); bad = 1
if by.get("aborted", 0):
    print(f"FAIL {by['aborted']} aborted payout(s)"); bad = 1
print("payouts " + "  ".join(f"{k} {v}" for k, v in sorted(by.items())) + f"  total paid {paid_tot} atoms  fees {fees} atoms")
sys.exit(bad)
PY
echo "== R6: worker names, hashrate estimates, public read-only endpoint"
W=$(python3 -c 'import json,sys; print(",".join(w["name"] for w in json.load(open(sys.argv[1]))["hashrate"]["workers"]))' "$D/stats1.json")
[ "$W" = rig-a ] && echo "m1 workers: $W" || { echo "FAIL m1 workers: $W"; ok=0; }
PS=$(curl -sf "http://$PUB/v1/stats") || { echo "FAIL public /v1/stats"; ok=0; }
echo "public /v1/stats: $PS"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://$PUB/v1/share")" = 404 ] || { echo "FAIL public share not 404"; ok=0; }
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://$PUB/v1/job")" = 404 ] || { echo "FAIL public job not 404"; ok=0; }
if [ -n "$SPEND" ]; then
  echo "pool spendable outputs: $(printf '%s\n' "$SPEND" | grep -c .)"
else
  echo "FAIL pool address has no spendable outputs"; ok=0
fi

echo "rejected: $(cat "$D"/p*.log "$D"/solo.log | grep -c 'rejected' || true)  pool shares: $(cat "$D"/p[123].log | grep -c 'Share {' || true)  pool blocks: $(cat "$D"/p[123].log | grep -c 'Block {' || true)"
echo "elapsed $(( $(date +%s) - START )) s"
[ $ok = 1 ] && echo "PASS" || { echo "FAIL"; exit 1; }
