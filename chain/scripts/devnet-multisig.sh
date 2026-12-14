#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --release -p bombyxd
BIN="$PWD/target/release/bombyxd"
D="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; echo "logs kept in $D"' EXIT
P=$((19900 + RANDOM % 80))
RPC=127.0.0.1:$((P+10))
CK="$D/n.cookie"
R=(--rpc "$RPC" --rpc-cookie "$CK")

rpc() { "$BIN" rpc "${R[@]}" "$@"; }
bal() { rpc getutxos "[\"$1\"]" | jq -r '[.[] | .amount | tonumber] | add // 0'; }
wait_for() { local what=$1 secs=$2; shift 2
  for _ in $(seq $((secs * 4))); do "$@" && return 0; sleep 0.25; done
  echo "TIMEOUT: $what"; exit 1; }
fail() { echo "FAIL: $*"; exit 1; }
expect_err() { local pat=$1 out; shift
  if out=$("$@" 2>&1 </dev/null); then fail "expected failure: $*"; fi
  grep -q "$pat" <<<"$out" || fail "expected '$pat', got: $out"; }
ok() { echo "  ok   $*"; }

export BOMBYX_WALLET_PASSWORD=pw
W="$BIN wallet"
MS="$W multisig"
for k in miner ka kc kx k2; do "$BIN" keygen --out "$D/$k" >/dev/null; done
$W create --file "$D/wb.json" --kdf-mem-mib 64 --yes >/dev/null 2>&1
K2=$("$BIN" address --key "$D/k2")

echo "== Premine until rewards settle"
source scripts/devnet-lib.sh
devnet_vote_key
devnet_premine "$D/n.redb" "$D/miner"
"$BIN" --data "$D/n.redb" run --listen 127.0.0.1:$((P+1)) --json-rpc "$RPC" "${VOTE[@]}" \
  --mine-key "$D/miner" --mine-interval-ms 50 2>"$D/n.log" &
up() { rpc getinfo >/dev/null 2>&1; }
wait_for "node up" 30 up

echo "== Three parties commit, reveal public keys and form a 2-of-3"
$MS commit --key "$D/ka" >"$D/ca"
$MS commit --key "$D/wb.json:1" >"$D/cb"
$MS commit --key "$D/kc" >"$D/cc"
C=(--commitment "$D/ca" --commitment "$D/cb" --commitment "$(cat "$D/cc")")
expect_err "not in the list" $MS reveal --key "$D/kx" "${C[@]}"
$MS reveal --key "$D/ka" "${C[@]}" >"$D/pa"
$MS reveal --key "$D/wb.json:1" "${C[@]}" >"$D/pb"
$MS reveal --key "$D/kc" "${C[@]}" >"$D/pc"
$W pubkey --key "$D/kx" >"$D/px"
[ "$(wc -c <"$D/pa" | tr -d ' ')" = 5185 ] || fail "pubkey hex length"
MA=$($MS create -m 2 "${C[@]}" --key "$D/pa" --key "$D/pb" --key "$(cat "$D/pc")" --out "$D/policy.json" | awk '{print $2}')
MB=$($MS create -m 2 --commitment "$D/cc" --commitment "$D/cb" --commitment "$D/ca" --key "$D/pc" --key "$D/pa" --key "$D/pb" --out "$D/policy2.json" | awk '{print $2}')
[ "$MA" = "$MB" ] && ok "key order does not change the address ($MA)" || fail "address depends on key order"
[ "$(jq -r '.m, .n' "$D/policy.json" | tr '\n' ' ')" = "2 3 " ] || fail "policy m/n"
expect_err "2 to 7 commitments" $MS create -m 1 --commitment "$D/ca" --key "$D/pa" --out "$D/p1.json"
expect_err "m must be 1..=n" $MS create -m 3 --commitment "$D/ca" --commitment "$D/cb" --key "$D/pa" --key "$D/pb" --out "$D/p3.json"
expect_err "duplicate" $MS create -m 1 --commitment "$D/ca" --commitment "$D/cb" --key "$D/pa" --key "$D/pa" --out "$D/pd.json"
expect_err "does not match any commitment" $MS create -m 2 "${C[@]}" --key "$D/pa" --key "$D/pb" --key "$D/px" --out "$D/px.json"
[ ! -e "$D/px.json" ] || fail "policy written for a swapped key"
ok "n = 1, m > n, duplicate keys and a swapped key rejected"

echo "== Multisig address receives 5 BOMX"
"$BIN" node-send "${R[@]}" --key "$D/miner" --to "$MA" --amount 5 >/dev/null
funded() { [ "$(bal "$MA")" = 500000000 ]; }
wait_for "multisig funded" 60 funded
$MS balance --policy "$D/policy.json" "${R[@]}" | grep -q "spendable 5.00000000 BOMX in 1 coins" || fail "multisig balance"
ok "multisig balance 5.00000000 BOMX"

echo "== Draft a payment: 2 BOMX → k2"
$MS spend --policy "$D/policy.json" "${R[@]}" --to "$K2" --amount 2 --out "$D/d0.json" | tee "$D/spend.out"
grep -q "^pay 2.00000000 BOMX to " "$D/spend.out" || fail "summary shows payee"
grep -q "(change back to the multisig)" "$D/spend.out" || fail "summary shows change"
FEE=$(awk '/^fee/{print $2}' "$D/spend.out" | python3 -c 'import sys;from decimal import Decimal as D;print(int(D(sys.stdin.read().strip())*10**8))')

echo "== Co-sign"
expect_err "refusing to sign without confirmation" $MS sign --key "$D/ka" --draft "$D/d0.json" --out "$D/dz.json"
ok "non-terminal sign without --yes refused"
expect_err "not a member" $MS sign --key "$D/kx" --draft "$D/d0.json" --out "$D/dx.json" --yes
ok "outsider cannot sign"
$MS sign --key "$D/ka" --draft "$D/d0.json" --out "$D/d1.json" --yes 2>"$D/sign1.err"
grep -q "1 of 2 signatures collected" "$D/sign1.err" || fail "sign progress: $(cat "$D/sign1.err")"
expect_err "1 of 2 valid signatures" $MS combine --draft "$D/d1.json" "${R[@]}"
ok "one signature cannot be broadcast"
$MS sign --key "$D/wb.json:1" --draft "$D/d0.json" --out "$D/d2.json" --yes 2>/dev/null
$MS combine --draft "$D/d1.json" --draft "$D/d2.json" "${R[@]}" | tee "$D/combine.out"
grep -q '^txid ' "$D/combine.out" || fail "combine did not broadcast"

echo "== Confirm on chain and check balances (per atom)"
paid() { [ "$(bal "$K2")" = 200000000 ]; }
wait_for "k2 receives" 60 paid
left() { [ "$(bal "$MA")" = $((300000000 - FEE)) ]; }
wait_for "multisig change" 60 left
ok "k2 = 2.00000000 BOMX, multisig = 3 BOMX − fee ($FEE atom)"
echo "PASS multisig 2-of-3"
