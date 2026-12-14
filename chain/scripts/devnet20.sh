#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
N=${NODES:-20}
DURATION=${DURATION_SECS:-1800}
ROUND=${CHURN_ROUND_SECS:-60}
DOWN=$(( (N * 34 + 99) / 100 ))
MINE_MS=${MINE_MS:-$((N * 3000))}
INTERVAL=200
cargo build -q --release -p bombyxd
BIN="$PWD/target/release/bombyxd"
D="$(mktemp -d)"
declare -a PID
cleanup() {
  for p in "${PID[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  kill $(jobs -p) 2>/dev/null || true
  wait 2>/dev/null || true
  echo "logs kept in $D"
}
trap cleanup EXIT
P=$((20000 + RANDOM % 400 * 100))

RA() { echo --rpc 127.0.0.1:$((P+50+$1)) --rpc-cookie "$D/n$1.cookie"; }
rpc() { "$BIN" rpc $(RA "$1") "${@:2}"; }
field() { rpc "$1" getinfo | jq -r ".$2"; }
up() { rpc "$1" getinfo >/dev/null 2>&1; }
wait_for() {
  local what=$1 secs=$2; shift 2
  for _ in $(seq $((secs * 4))); do "$@" && return 0; sleep 0.25; done
  echo "TIMEOUT: $what"; exit 1
}
now() { python3 -c 'import time;print(f"{time.time():.3f}")'; }

source scripts/devnet-lib.sh
for i in $(seq "$N"); do
  "$BIN" keygen --out "$D/k$i" >/dev/null
  devnet_vote_key "n$i"; eval "VOTE_$i=(\"\${VOTE[@]}\")"
done
VOTE=("${VOTE_1[@]}")
echo "== Premine on node 1"
devnet_premine "$D/n1.redb" "$D/k1"

start() {
  local i=$1 peers=() a b v
  a=$(( (i + N - 2) % N + 1 )); b=$(( (i + N - 3) % N + 1 ))
  for j in $a $b; do [ "$j" != "$i" ] && peers+=(--connect 127.0.0.1:$((P+j))); done
  eval "v=(\"\${VOTE_$i[@]}\")"
  "$BIN" --data "$D/n$i.redb" run --listen 127.0.0.1:$((P+i)) --json-rpc 127.0.0.1:$((P+50+i)) \
    --max-outbound 0 "${peers[@]}" "${v[@]}" --mine-key "$D/k$i" --mine-interval-ms "$INTERVAL" 2>>"$D/n$i.log" &
  PID[$i]=$!
}
for i in $(seq "$N"); do start "$i"; done
for i in $(seq "$N"); do wait_for "node$i rpc" 60 up "$i"; done

echo "== Warm up until the premined seats leave the window"
M0=$(field 1 mining_height)
past_premine() { [ "$(field 1 mining_height)" -ge $((M0 + 450)) ]; }
wait_for "seat window rotates" 900 past_premine
echo "mining height $(field 1 mining_height), final $(field 1 final_height), height $(field 1 height)"
echo "== Restart every node mining every ${MINE_MS} ms (about one mining block per $((MINE_MS / N)) ms network-wide)"
INTERVAL=$MINE_MS
for i in $(seq "$N"); do kill -TERM "${PID[$i]}"; done
for i in $(seq "$N"); do wait "${PID[$i]}" 2>/dev/null || true; start "$i"; done
for i in $(seq "$N"); do wait_for "node$i rpc" 60 up "$i"; done
caught_up() { [ $(( $(field 1 height) - $(field 1 final_height) )) -le 20 ]; }
wait_for "finality catches up" 900 caught_up
echo "height $(field 1 height), final $(field 1 final_height), mining height $(field 1 mining_height)"

: >"$D/trace"
( while :; do echo "$(now) $(rpc 1 getinfo | jq -r '"\(.height) \(.final_height)"')" >>"$D/trace" 2>/dev/null || true; sleep 0.5; done ) &
TRACER=$!
traffic() { nettop -P -L 1 -x -J bytes_in,bytes_out 2>/dev/null | awk -F, -v pids=" ${PID[*]} " '
  { split($1, a, "."); if (index(pids, " " a[length(a)] " ")) { i += $2; o += $3 } } END { print i + 0, o + 0 }'; }

HALF=$((DURATION / 2))
T0=$(now); B0=$(traffic)
echo "== Steady for ${HALF}s"
sleep "$HALF"
T1=$(now); B1=$(traffic)

echo "== Churn for $((DURATION - HALF))s: each ${ROUND}s round stops $DOWN of $N nodes, then restarts them"
END=$(( $(date +%s) + DURATION - HALF ))
while [ "$(date +%s)" -lt "$END" ]; do
  VICTIMS=$(seq 2 "$N" | sort -R | head -n "$DOWN" | tr '\n' ' ')
  for v in $VICTIMS; do
    if [ $((RANDOM % 2)) = 0 ]; then kill -KILL "${PID[$v]}"; else kill -TERM "${PID[$v]}"; fi
  done
  for v in $VICTIMS; do wait "${PID[$v]}" 2>/dev/null || true; done
  echo "$(now) down: $VICTIMS"
  sleep $((ROUND / 2))
  for v in $VICTIMS; do start "$v"; done
  sleep $((ROUND / 2))
done
T2=$(now)
kill "$TRACER"

echo "== All nodes converge"
for i in $(seq "$N"); do wait_for "node$i rpc" 60 up "$i"; done
converged() { local t; t=$(field 1 tip); for i in $(seq 2 "$N"); do [ "$(field "$i" tip)" = "$t" ] || return 1; done; }
wait_for "tips converge" 300 converged
HM=$(field 1 height)
final_past() { for i in $(seq "$N"); do [ "$(field "$i" final_height)" -ge "$1" ] || return 1; done; }
wait_for "finality passes height $HM on every node" 300 final_past "$HM"
for i in $(seq 2 "$N"); do
  f=$(field "$i" final_height)
  [ "$(rpc "$i" getblockhash "[$f]")" = "$(rpc 1 getblockhash "[$f]")" ] || { echo "FAIL node$i final block differs from node1 at $f"; exit 1; }
done
BANS=$(cat "$D"/n*.log | grep -c '\] ban ' || true)

python3 -I - "$D/trace" "$T0" "$T1" "$T2" "$B0" "$B1" "$N" "$BANS" <<'EOF'
import math, sys
trace, t0, t1, t2 = sys.argv[1], *map(float, sys.argv[2:5])
b0, b1 = (tuple(map(int, s.split())) for s in sys.argv[5:7])
n, bans = int(sys.argv[7]), int(sys.argv[8])
seen, lat, done = {}, [], 0
for line in open(trace):
    parts = line.split()
    if len(parts) != 3:
        continue
    t, h, f = float(parts[0]), int(parts[1]), int(parts[2])
    for x in range(max(seen, default=h - 1) + 1, h + 1):
        seen[x] = t
    for x in range(max(done, min(seen)), f + 1):
        if x in seen:
            lat.append((seen[x], t - seen[x]))
    done = max(done, f + 1)
def stats(a, b):
    v = sorted(d for s, d in lat if a <= s < b)
    if not v:
        return "no finalized blocks"
    q = lambda p: v[min(len(v) - 1, math.ceil(p * len(v)) - 1)]
    return f"blocks {len(v)}  p50 {q(.5):.1f}s  p95 {q(.95):.1f}s  max {v[-1]:.1f}s"
def mbps(x, y, secs):
    return f"in {8 * (y[0] - x[0]) / secs / n / 1e6:.2f} Mbps  out {8 * (y[1] - x[1]) / secs / n / 1e6:.2f} Mbps per node"
print(f"steady  {stats(t0, t1)}  {mbps(b0, b1, t1 - t0)}")
print(f"churn   {stats(t1, t2)}")
print(f"bans {bans}")
sys.exit(1 if bans else 0)
EOF
echo "PASS devnet$N: tips equal, every node final past $HM on one chain"
