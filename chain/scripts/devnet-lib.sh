VOTE=()

devnet_vote_key() {
  local n=${1:-vote}
  printf 'pw-%s' "$n" >"$D/$n.pw"
  BOMBYX_WALLET_NEW_PASSWORD="pw-$n" "$BIN" wallet vote-key --random --out "$D/$n.json" --kdf-mem-mib 64 >/dev/null
  VOTE=(--vote-keystore "$D/$n.json" --vote-password-file "$D/$n.pw")
}

devnet_premine() {
  "$BIN" --data "$1" mine --key "$2" --blocks "${3:-1000}" "${VOTE[@]}" >/dev/null
}
