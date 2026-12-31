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
submit testtokens deploy --wasm "$wasm/bombyx_example_testtokens.wasm" --keep-idl --salt "$(printf 'testtokens' | shasum -a 256 | cut -c1-64)"
system() { cli contract system | awk -v n="$1" '$1 == n {print $2}'; }
token=$(system brc1)
multisig=$(system multisig)
escrow=$(system escrow)
tt=$(jq -r .programs.testtokens "$out")
tt_auth=$(cli contract pda --program "$tt" --seed text:auth)
pda() { cli contract pda --program "$1" --seed "text:$2" --seed "id:$3" --seed "$4"; }
encode() {
    local idl=$1 ix=$2
    shift 2
    cli contract encode --idl "$idl" --instruction "$ix" "${@/#/--arg=}"
}
cpi=(--gas 10000000)
for tag in tUSDC tUSDT; do
    m=$(pda "$token" mint "$tt_auth" "text:$tag")
    meta=$(cli contract pda --program "$token" --seed text:meta --seed "id:$m")
    submit "init-$tag" call "${cpi[@]}" --program "$tt" --account "$m:w" --account "$token" \
        --ix "$(encode "$wasm/bombyx_example_testtokens.wasm" init "tag=text:$tag" decimals=6)" --deposit 0:min:42
    submit "describe-$tag" call "${cpi[@]}" --program "$tt" --account "$m" --account "$meta:w" --account "$token" \
        --ix "$(encode "$wasm/bombyx_example_testtokens.wasm" describe "tag=text:$tag")" --deposit 1:min:310
done
idhex() { encode "$std/brc1/brc1.idl.json" init_account "owner=$1" | sed 's/^hex:01//'; }
mint=$(pda "$token" mint "$owner" text:SILK)
source_account=$(pda "$token" acct "$mint" "id:$owner")
dest_account=$(pda "$token" acct "$mint" "id:$second")
brc1() { encode "$std/brc1/brc1.idl.json" "$@"; }
submit init-mint call --program "$token" --account "$mint:w" --ix "$(brc1 init_mint tag=text:SILK "authority=$owner" decimals=8)" --deposit 0:min:42
for pair in "$owner:$source_account" "$second:$dest_account"; do
    submit "account-${pair#*:}" call --program "$token" --account "$mint" --account "${pair#*:}:w" \
        --ix "$(brc1 init_account "owner=${pair%%:*}")" --deposit 1:min:77
done
submit mint call --program "$token" --account "$mint:w" --account "$source_account:w" --ix "$(brc1 mint_to amount=1000)"
submit transfer call --program "$token" --account "$source_account:w" --account "$dest_account:w" --ix "$(brc1 transfer amount=400)"
vault=$(pda "$multisig" msig "$owner" text:ops)
members="hex:$(idhex "$owner")$(idhex "$second")$(idhex "$third")$(printf '%0320d' 0)"
submit vault call --program "$multisig" --account "$vault:w" \
    --ix "$(encode "$std/multisig/multisig.idl.json" create tag=text:ops threshold=2 n=3 "members=$members")" --deposit 0:min:180
submit deposit call --program "$multisig" --account "$vault:w" --ix "$(encode "$std/multisig/multisig.idl.json" deposit)" --deposit 0:1000000
offer=$(pda "$escrow" offer "$owner" text:x)
holder=$(pda "$token" acct "$mint" "id:$offer")
submit offer call "${cpi[@]}" --program "$escrow" --account "$offer:w" --account "$token" --account "$mint" --account "$holder:w" --account "$source_account:w" \
    --ix "$(encode "$std/escrow/escrow.idl.json" create tag=text:x "maker=$owner" "refund_to=$owner" give_amount=300 want_kind=0 "want_mint=$(printf '%064d' 0)" want_amount=50000000 expiry=0)" --deposit 0:1096000
cat "$out"
