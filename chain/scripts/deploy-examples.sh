#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 4 || ! $1 =~ ^https?:// || ! $2 =~ ^(devnet|devnet-pouw)$ ]]; then
    echo "Usage: deploy-examples.sh RPC_URL NETWORK WALLET PASSWORD_FILE" >&2
    exit 1
fi
root=$(cd "$(dirname "$0")/.." && pwd)
bin=${BOMBYXD:-"$root/target/release/bombyxd"}
std="$root/contracts/standards"
wasm="$root/contracts/target/wasm32v1-none/release"
out=deploy-examples.out.json
[[ ! -e $out ]] || { echo "Move $out before starting another deployment" >&2; exit 1; }
unset BOMBYX_WALLET_PASSWORD
export BOMBYX_WALLET_PASSWORD_FILE=$4
key="$3:0"
rpc=(--rpc "$1")
network=$2
cli() { "$bin" --network "$network" "$@"; }
owner=$(cli address --key "$key")
second=$(cli address --key "$3:1")
third=$(cli address --key "$3:2")
cli rpc "${rpc[@]}" getinfo | jq -e --arg network "bombyx-$network" '.network == $network' >/dev/null
cli contract build --dir "$root/contracts"
printf '{"programs":{},"transactions":{}}\n' > "$out"
submit() {
    local label=$1 cmd=$2 result txid program state logs
    shift 2
    result=$(cli contract "$cmd" "${rpc[@]}" --key "$key" "$@")
    txid=$(awk '/^txid /{print $2}' <<<"$result")
    program=$(awk '/^program /{print $2}' <<<"$result")
    echo "$label $txid"
    [[ $txid =~ ^[0-9a-f]{96}$ ]]
    jq --arg label "$label" --arg id "$txid" --arg program "$program" \
        '.transactions[$label]=$id | if $program!="" then .programs[$label]=$program else . end' "$out" > "$out.tmp"
    mv "$out.tmp" "$out"
    for ((i=0; i<300; i++)); do
        sleep 2
        state=$(cli rpc "${rpc[@]}" txstatus "[\"$txid\"]")
        if jq -e '.status=="confirmed" and .final==true' <<<"$state" >/dev/null; then
            if [[ $cmd != deploy ]]; then
                logs=$(cli contract logs "${rpc[@]}" --txid "$txid")
                grep -q '^tx [0-9]* ok 1 ' <<<"$logs" || { echo "$logs" >&2; exit 1; }
            fi
            return
        fi
    done
    echo "Finality timeout for $label ($txid). Check its status before retrying." >&2
    exit 1
}
for name in brc1 multisig escrow; do
    submit "$name" deploy --wasm "$wasm/bombyx_std_$name.wasm"
    program=$(jq -er --arg name "$name" '.programs[$name]' "$out")
    submit "$name-idl" idl-set --program "$program" --idl "$std/$name/$name.idl.json"
done
token=$(jq -r .programs.brc1 "$out")
multisig=$(jq -r .programs.multisig "$out")
escrow=$(jq -r .programs.escrow "$out")
pda() { cli contract pda --program "$1" --seed "text:$2" --seed "id:$3" --seed "$4"; }
encode() {
    local name=$1 ix=$2
    shift 2
    cli contract encode --idl "$std/$name/$name.idl.json" --instruction "$ix" "${@/#/--arg=}"
}
idhex() { encode brc1 init_account "owner=$1" | sed 's/^hex:01//'; }
mint=$(pda "$token" mint "$owner" text:SILK)
source_account=$(pda "$token" acct "$mint" "id:$owner")
dest_account=$(pda "$token" acct "$mint" "id:$second")
submit init-mint call --program "$token" --account "$mint:w" --ix "$(encode brc1 init_mint tag=text:SILK "authority=$owner" decimals=8)" --deposit 0:min:42
for pair in "$owner:$source_account" "$second:$dest_account"; do
    submit "account-${pair#*:}" call --program "$token" --account "$mint" --account "${pair#*:}:w" \
        --ix "$(encode brc1 init_account "owner=${pair%%:*}")" --deposit 1:min:73
done
submit mint call --program "$token" --account "$mint:w" --account "$source_account:w" --ix "$(encode brc1 mint_to amount=1000)"
submit transfer call --program "$token" --account "$source_account:w" --account "$dest_account:w" --ix "$(encode brc1 transfer amount=400)"
vault=$(pda "$multisig" msig "$owner" text:ops)
members="hex:$(idhex "$owner")$(idhex "$second")$(idhex "$third")$(printf '%0320d' 0)"
submit vault call --program "$multisig" --account "$vault:w" --ix "$(encode multisig create tag=text:ops threshold=2 n=3 "members=$members")" --deposit 0:min:140
submit deposit call --program "$multisig" --account "$vault:w" --ix "$(encode multisig deposit)" --deposit 0:1000000
offer=$(pda "$escrow" offer "$owner" text:x)
holder=$(pda "$token" acct "$mint" "id:$offer")
submit offer call --program "$escrow" --account "$offer:w" --account "$token" --account "$mint" --account "$holder:w" --account "$source_account:w" \
    --ix "$(encode escrow create tag=text:x "maker=$owner" give_amount=300 want_kind=0 "want_mint=$(printf '%064d' 0)" want_amount=50000000 expiry=0)" --deposit 0:1060000
cat "$out"
