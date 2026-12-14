#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --release -p bombyxd
BIN="$PWD/target/release/bombyxd"
D="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; echo "logs kept in $D"' EXIT
P=$((19500 + RANDOM % 400))
RPC=127.0.0.1:$((P+10))
CK="$D/n.cookie"

rpc() { "$BIN" rpc --rpc "$RPC" --rpc-cookie "$CK" "$@"; }
height() { rpc getinfo | jq -r .height; }
bal() { rpc getutxos "[\"$1\"]" | jq -r '[.[] | .amount | tonumber] | add // 0'; }
wait_for() {
  local what=$1 secs=$2; shift 2
  for _ in $(seq $((secs * 4))); do "$@" && return 0; sleep 0.25; done
  echo "TIMEOUT: $what"; exit 1
}
fail() { echo "FAIL: $*"; exit 1; }
expect_err() {
  local pat=$1 out; shift
  if out=$("$@" 2>&1); then fail "expected failure: $*"; fi
  grep -q "$pat" <<<"$out" || fail "expected '$pat', got: $out"
}

export BOMBYX_WALLET_PASSWORD=pw-one
W="$BIN wallet"
"$BIN" keygen --out "$D/k1" >/dev/null
"$BIN" keygen --out "$D/k2" >/dev/null
K2=$("$BIN" address --key "$D/k2")

echo "== Premine until rewards settle"
source scripts/devnet-lib.sh
devnet_vote_key
devnet_premine "$D/n.redb" "$D/k1"
"$BIN" --data "$D/n.redb" run --listen 127.0.0.1:$((P+1)) --json-rpc "$RPC" "${VOTE[@]}" \
  --mine-key "$D/k1" --mine-interval-ms 50 2>"$D/n.log" &
up() { rpc getinfo >/dev/null 2>&1; }
wait_for "node up" 30 up

echo "== Create a wallet (Argon2id 64 MiB, non-interactive)"
T0=$(python3 -c 'import time;print(time.time())')
$W create --file "$D/w.json" --kdf-mem-mib 64 --yes >"$D/create.out" 2>"$D/create.err"
echo "create took $(python3 -c "import time;print(round(time.time()-$T0,2))")s"
MNEMONIC=$(head -1 "$D/create.out")
[ "$(echo "$MNEMONIC" | wc -w | tr -d ' ')" = 24 ] || fail "mnemonic is not 24 words"
grep -q '"argon2id"' "$D/w.json" && ! grep -q "$(echo "$MNEMONIC" | cut -d' ' -f1-3)" "$D/w.json" || fail "keystore leaks mnemonic"
[ "$(stat -f %Lp "$D/w.json" 2>/dev/null || stat -c %a "$D/w.json")" = 600 ] || fail "keystore mode"
A0=$($W address --file "$D/w.json" --next | awk '{print $2}')
A1=$($W address --file "$D/w.json" --next | awk '{print $2}')
[ "$A0" = "$(awk '/^address/{print $2}' "$D/create.out")" ] || fail "index 0 address mismatch"
[ "$A0" != "$A1" ] || fail "indices 0 and 1 share an address"

echo "== Two derived addresses receive one payment each (3 + 4 BOMX)"
"$BIN" node-send --rpc "$RPC" --rpc-cookie "$CK" --key "$D/k1" --to "$A0" --amount 3 >/dev/null
"$BIN" node-send --rpc "$RPC" --rpc-cookie "$CK" --key "$D/k1" --to "$A1" --amount 4 >/dev/null
funded() { [ "$($W balance --file "$D/w.json" --rpc "$RPC" --rpc-cookie "$CK" | awk '/^total/{print $2}')" = 7.00000000 ]; }
wait_for "wallet funded" 60 funded
$W balance --file "$D/w.json" --rpc "$RPC" --rpc-cookie "$CK"

echo "== Wallet pays 6 BOMX → k2 (must spend from both addresses; change goes to index 2)"
$W send --file "$D/w.json" --rpc "$RPC" --rpc-cookie "$CK" --to "$K2" --amount 6 | tee "$D/send.out"
grep -q "change_index 2" "$D/send.out" || fail "change index"
FEE=$(awk '/^fee/{print $2}' "$D/send.out")
k2_paid() { [ "$(bal "$K2")" = 600000000 ]; }
wait_for "k2 receives" 60 k2_paid
$W balance --file "$D/w.json" --rpc "$RPC" --rpc-cookie "$CK" | tee "$D/bal1.out"
EXPECT=$(python3 -c "from decimal import Decimal as D; print(f'{D(7)-D(6)-D(\"$FEE\"):.8f}')")
[ "$(awk '/^total/{print $2}' "$D/bal1.out")" = "$EXPECT" ] || fail "remaining balance != 1 BOMX - fee"
grep -q "^next_index 3" "$D/bal1.out" || fail "next_index after send"
A2=$($W address --file "$D/w.json" --index 2 | awk '{print $2}')

echo "== Key spec <file>:<index> (shared by --key)"
[ "$("$BIN" address --key "$D/w.json:2")" = "$A2" ] || fail "key spec :2"

echo "== Show mnemonic / restore from mnemonic (scans on-chain balances)"
[ "$($W show-mnemonic --file "$D/w.json")" = "$MNEMONIC" ] || fail "show-mnemonic"
BOMBYX_WALLET_MNEMONIC="$MNEMONIC" BOMBYX_WALLET_PASSWORD=pw-two \
  $W restore --file "$D/w2.json" --kdf-mem-mib 64 --rpc "$RPC" --rpc-cookie "$CK" | tee "$D/restore.out"
[ "$(awk '/^total/{print $2}' "$D/restore.out")" = "$EXPECT" ] || fail "restored balance"
grep -q "^next_index 3" "$D/restore.out" || fail "restored next_index"
[ "$(BOMBYX_WALLET_PASSWORD=pw-two "$BIN" address --key "$D/w2.json:2")" = "$A2" ] || fail "restored index 2"

echo "== Error paths"
BOMBYX_WALLET_PASSWORD=wrong expect_err "wrong password" $W list --file "$D/w.json"
BOMBYX_WALLET_MNEMONIC="$(echo "$MNEMONIC" | cut -d' ' -f1-12)" expect_err "24 words" $W restore --file "$D/w3.json"
expect_err "refusing to overwrite" $W create --file "$D/w.json" --yes
sed 's/"dev"/"main"/' "$D/w.json" >"$D/wm.json"
expect_err "network class" $W list --file "$D/wm.json"
expect_err "no derivation index" "$BIN" address --key "$D/k1:1"

echo "== Change passphrase"
BOMBYX_WALLET_NEW_PASSWORD=pw-three $W passwd --file "$D/w.json" --kdf-mem-mib 64
BOMBYX_WALLET_PASSWORD=pw-one expect_err "wrong password" $W list --file "$D/w.json"
[ "$(BOMBYX_WALLET_PASSWORD=pw-three $W address --file "$D/w.json" --index 2 | awk '{print $2}')" = "$A2" ] || fail "rekeyed wallet"
grep -q '"next_index": 3' "$D/w.json" || fail "next_index lost on rekey"

echo "PASS wallet devnet (height $(height))"
