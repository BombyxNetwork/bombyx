# Canonical vectors (`bombyx-vectors/1`)

Byte-exact reference data for the SDKs (`sdk/ts`, `sdk/python`) and implementations in other languages. The Rust implementation generates these files, and the committed copies must match its output byte for byte. An independent implementation, `scripts/vectors/sdk_vectors.py` (Python standard library only), recomputes every entry from the rules and checks it.

Vectors change only when an encoding rule changes. Regenerate and verify with:

```sh
BOMBYX_UPDATE_VECTORS=1 cargo test -p bombyx-wallet --test vectors
python3 -I scripts/vectors/sdk_vectors.py vectors
```

## 1. Conventions

- Every file has top-level `format` (= `bombyx-vectors/1`) and `about` fields.
- Bytes are always lowercase hex strings; 48-byte hashes (transaction, block, and order IDs, commitments) are 96 hex characters; 32-byte addresses, program IDs, and account IDs are 64.
- **Every u64 is a decimal string** (amounts, heights, sequence numbers, gas, and so on), because JavaScript numbers lose precision above 2^53. u8/u16/u32 are JSON numbers, booleans are JSON booleans, and absent optional fields are `null`.
- Hashing: `H(tag, data) = SHA-384(len(tag):u8 ‖ tag ‖ data)`, with domain tags such as `bombyx/v1/tx-id`. Addresses, program IDs, and program-derived account IDs use `H32(tag, data) = SHA-256(len(tag):u8 ‖ tag ‖ data)`, with domain tags such as `bombyx/v1/address32`.
- Signatures are deterministic ML-DSA-65 (FIPS 204, `rnd = 0`, context string `bombyx/v1/ml-dsa-65`). On-chain signatures are hedged and verify under the same rules; SDKs hold no private keys and only need to parse and forward them.
- Example keys are derived from 32-byte seeds: alice = `01×32`, bob = `02×32`, gateway = `03×32`, arbitrator = `04×32`. The seeds are used only to generate the vectors and do not appear in the files.

## 2. Transaction JSON decoded form (`decoded` in `tx.json`, `spent` in `sighash.json`)

Lossless: re-encoding it yields exactly the same bytes.

```text
Tx       = {kind:"coinbase", height, outputs}
         | {kind:"transfer", inputs:[Input], outputs}
         | {kind:"order", escrow_in:Prev, bond_in:Prev|null, action:Action, funding:[Input], outputs}
         | {kind:"deploy", funding:[Input], code:hex, outputs}
         | {kind:"call", funding:[Input], call:Call, outputs}
Prev     = {txid, index}
Input    = {txid, index, policy:hex, signature:hex}          // witness carried with the input (single-key policy 01 03 ‖ pubkey)
         | {txid, index, policy:hex, sigs:[{key_index, signature:hex}]}  // threshold multisig policy 02 ‖ m ‖ n ‖ 03 ‖ pubkey×n (exactly m signatures)
Output   = {value, lock:Lock}
Lock     = {type:"pay", address}
         | {type:"bond", provider, order:hash|null}
         | {type:"escrow", order_id, terms:Terms, settled, seq, penalty,
            closing:{cumulative, seq, deadline}|null,
            pending:{seq, cumulative, price, input_commitment, result_commitment, review_deadline, arb_deadline|null}|null}
Terms    = {customer, provider, gateway, arbitrator, budget, bond_required, dispute_deposit, max_penalty,
            challenge_blocks, review_blocks, arb_blocks}
Auth     = {policy:hex, signature:hex}
Receipt  = {seq, cumulative, auth:Auth}
Action   = {type:"checkpoint", receipt, provider:Auth}
         | {type:"coop_close", cumulative, customer:Auth, provider:Auth}
         | {type:"start_close", initiator:"customer"|"provider", auth, receipt:Receipt|null, anchor}
         | {type:"challenge", receipt, provider:Auth}
         | {type:"finalize"}
         | {type:"deliver", batch:{seq, cumulative, price, deliver_by, input_commitment, auth},
            result_commitment, gateway:Auth, receipt:Receipt|null, anchor}
         | {type:"dispute", auth, anchor}
         | {type:"ruling", for_provider:bool, penalty, auth}
         | {type:"expire"}
Call     = {program, accounts:[{id, writable}], data:hex, deposit:{account, amount}|null, gas_limit, gas_price}
```

## 3. Files

| File | Contents |
|---|---|
| `address.json` | `chain_ids` (three network names → `H(CHAIN_ID, name)`); `tagged_hash` samples (SHA-384) and `tagged_hash32` samples (SHA-256); `policies` (policy bytes `01 03 ‖ pubkey` → address `H32(ADDRESS, policy)` → Bech32m text on all three networks); `addresses` (raw address → text); `invalid_text` (texts that must be rejected, with reasons); `uppercase_valid` (all-uppercase text is valid) |
| `tx.json` | `txs[]`: `hex` (full encoding), `stripped_len` (the stripped encoding is a prefix of `hex`), `txid = H(TX_ID, stripped)`, `wtxid = H(WTX_ID, hex)`, `decoded`. Covers coinbase, transfer (including an unbound Bond input), order opening, all nine order actions, deploy, and call (with and without a deposit) |
| `sighash.json` | Devnet `chain_id`; `cases[]`: `tx` (name in `tx.json`), `input_index` (index of the signed input), `spent` (the outputs spent by each signed input, in decoded form) and `spent_hex`, `sighash`. Signed inputs are the inputs of a Transfer and the funding inputs of an Order, Deploy, or Call |
| `auth.json` | `order_id`: terms encoding `terms_hex` and first input → `H(ORDER_ID, terms ‖ txid ‖ index:u16)`; `escrow_hex`: full escrow lock encoding; `messages[]`: off-chain authorization kinds, `bombyx-auth v1` fields, and the digest of the signed message; `file`: a complete authorization file text (canonical form: first line `bombyx-auth v1`, then `kind`, `order`, remaining fields in byte order of key name, and finally `auth`, each line `key value\n`; parsers accept any line order, but producers must emit the canonical form) and its `auth_hex` (`u32 length ‖ policy ‖ u32 length ‖ signature`) |
| `idl.json` | Source of the example token IDL (format: [Contract IDL](../../docs/en/specs/contract-idl.md)); `encode[]` (instruction + arguments → instruction data); `invalid[]` (argument values that must be rejected); `types[]` (argument type strings at the limits: the token IDL with its `bytes(32)` argument replaced by `type` parses only when `valid`, and `size` is the encoded size); `events[]` (log → event, `null` when the log does not belong to this IDL); `deposits` (storage deposits in atoms: `account` by data length, `deploy` by code length for the program and its 33-byte metadata account); `ids` (loader, `program_id(txid, index)`, program metadata account, PDA; `seeds` holds each seed in hex, `seeds_hex` is the seed encoding `n:u8 ‖ (len:u8 ‖ seed)×n`) |
