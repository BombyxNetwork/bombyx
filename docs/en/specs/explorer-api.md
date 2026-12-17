# Explorer indexer and HTTP API

This specification defines indexing rules and response formats. For connection steps and request examples, see the [Explorer API reference](https://github.com/BombyxNetwork/docs/blob/main/docs/en/reference/explorer-api.md).

## 1. Data source: node JSON-RPC v2

The indexer reads from the node over [JSON-RPC v2](node-rpc.md), using only read-only methods.

- Endpoint: `--rpc <ip:port>`.
- Authentication: HTTP Basic. Use exactly one of `--rpc-cookie <cookie-file>` or `--rpc-user` + `--rpc-password-file`. With cookie authentication, a 401 triggers one retry after the cookie file is reread, because node restarts replace the cookie.
- Transport and node errors are retried; data inconsistencies are reported separately.

| RPC method | Purpose |
|---|---|
| `getinfo` | Fetch `network`, `height`, `tip`, and `mempool.txs` |
| `getblock [h, 1]`, then `getblock [id, 0]` | Fetch metadata, then fetch encoded bytes by immutable ID to avoid a reorg between two height queries; `size` must match the encoded length |
| `getblockhash [h]` | Check for reorgs without transferring the full block |
| `getreceipts [block_id]` | Contract receipts; `null` for blocks outside the best chain |
| `getmempool` | List of txids |
| `getmempooltx [txid]` | Transaction encoding; `null` for transactions outside the mempool |
| `getaccount [id]` | Current contract account state at the node's chain tip; `null` if absent |


## 2. Indexing

### 2.1 Following the node

In each polling round (`--poll-ms`):

1. Call `getinfo`. A node network name that differs from the index's network name is a data error and stops indexing. Record `node_height` and `mempool_txs`.
2. Check for reorgs. If the local tip (h, id) differs from the node's `getblockhash h`, roll back one block at a time until they match. A mismatch at height 0 means the genesis blocks differ and is a data error.
3. Advance by fetching `block_at(h+1)`, then `receipts(id)`, one block at a time.
   - If receipts are `null`, a reorg occurred between the two requests; return to step 2.
   - If the block's parent is not the local tip (`NotChild`), return to step 2.
   - Apply the block in **one redb write transaction**, committing the block and its undo records together.
   - Receipts must correspond one-to-one, in order, to Deploy/Call transactions in the block. Otherwise, indexing stops with a data inconsistency.
4. Poll the mempool (`poll_mempool`, after following the chain each round). Call `getmempool` and emit SSE `tx` events for txids not seen in the previous round, at most 1000 per round. Skip this round on transport errors.

- Rollback uses only local undo records; it does not request old blocks from the node. A reorg deeper than `--undo-keep` causes the indexer to report a data error and stop indexing. The error is exposed as `error` in `/api/stats`. Delete the index database and resync to recover.
- Error categories:
  - Transport errors, such as an unreachable node, are recorded in `error` and cleared after the next successful round.
  - Data errors, such as decoding failures or inconsistencies with the local index, are recorded in `error` and set `halted`. Indexing stops until manual intervention and a restart. Partial blocks are never written.
  - Status is reported in `/api/stats` through `error` and also in `/api/health`.
- **Observation only**: the indexer follows the node's main chain without repeating consensus checks such as signature or order-rule validation. It checks local index consistency, including whether inputs exist and are unspent.
- All amounts are integers in atoms (`u64`, with checked arithmetic). They are emitted as **decimal strings** in JSON to avoid loss of precision in JS.

### 2.2 Storage

- The storage format version is recorded in `meta.schema`; the **current version is 10**. Version 5 added source program IDs to receipt logs; version 6 added cumulative mining income to address summaries; version 7 stores addresses, program IDs, and account IDs as 32 bytes; version 8 indexes ledger blocks, included mining blocks, and seat settlement. Version 9 adds activity, contract state and holder history. Version 10 adds a mining height index. Databases with a different version are rejected: delete the database file and resync.
  - Version 2 added contract receipts to `txs` and `meta.contracts`; version 3 added `exit_code/error/return_data` to receipts; version 4 added order participants, provider statistics, order fee splits, program and account transaction tables, and `BlockSummary.order_fees`.
- Heights and positions within blocks use big-endian encoding in keys for range scans.

| Table | Key | Value |
|---|---|---|
| `blocks` | Ledger height | `BlockSummary`: height, ID, parent, slot, timestamp, mining height, leader key, `final_epochs`, `tx_root`, size, included mining block IDs, settled, burned, fees, `order_fees`, txids, settlement entry txids |
| `block_ids` | `block_id` | Height |
| `txs` | txid | Height ‖ position within block ‖ transaction encoding ‖ contract receipt? Mining block coinbases are stored at their inclusion position |
| `outputs` | txid ‖ output index | Output, creation height, settlement flag, `spent_by?`; includes contract-appended outputs, indexed after declared outputs. Coinbase outputs are created when their seat settles, not on inclusion |
| `addr_txs` | Address ‖ height ‖ position within block | txid ‖ received ‖ spent; counts only Pay outputs |
| `addr_stats` | Address | Pay balance, Bond amount, transaction count, cumulative mining income, mined block count, pending mining reward |
| `orders` | `order_id` | Latest Escrow state + closed flag + settled amount |
| `order_events` | `order_id` ‖ height ‖ position within block | txid ‖ action ‖ settled amount |
| `order_party` | Participant address ‖ opening height ‖ position within block ‖ `order_id` | Role bits: 1 customer, 2 provider, 4 gateway, 8 arbitrator; combined when one address has multiple roles |
| `order_seq` | Opening height ‖ position within block ‖ `order_id` | Empty; network-wide order-opening sequence |
| `provider_stats` | Provider address | `ProviderStats` (§3.4) |
| `programs` | Program ID | Deployment height ‖ index ‖ deploy txid ‖ code length ‖ deploy deposit |
| `account_txs` | Account ID ‖ height ‖ position within block | txid ‖ flags (§3.5) |
| `seats` | Mining block ID | Mining height ‖ inclusion ledger height ‖ coinbase txid ‖ settlement (ledger height ‖ paid ‖ seat fees)? |
| `seat_txs` | Settlement entry txid | Mining block ID ‖ entry kind (reward or seat fees) |
| `program_accounts` | Program ID ‖ account ID | First height at which the account was declared writable in a successful call to this program, excluding the program itself |
| `mining_blocks` | Mining height | Mining ID, header time, target, payee, certificate length and containing ledger block ID |
| `activity` | Ledger time and height | Transaction count and mining payees in each nonempty block |
| `contract_state` | Account ID | Contract account after replay |
| `holder_events` | Mint, height, transaction index, account ID | Owner, transaction ID and balances before and after |
| `meta` | `tip` / `supply` / `burned` / `contracts` / `orders` / `network` / `schema` | Chain tip (height ‖ id), circulating supply (UTXOs + contract accounts), cumulative burned seat rewards and fees, contract holdings, order totals (`OrderTotals`), network name, storage format version |
| `undo` | Height | Every write this block makes to the tables above: (table, key, old value?), in write order; restored in reverse order on rollback |

- **Contract transactions**: appended outputs come from node receipts. Funds entering contract accounts through deploy deposits or call deposits are not fees and are counted in `meta.contracts`; appended outputs, including withdrawals and refunds, are subtracted from it.
- **Contract accounts**: the index uses only transaction contents: the declared call accounts and the called program, plus program IDs derived from deployments. It does not store account contents. The API queries the node's chain tip for current account state with `getaccount`.
- **Order fee splits**: whenever the settled amount increases from s to s′, the consensus fee split of (s, s′) divides it among the provider, development fund, and miner. These amounts accumulate in `meta.orders` and `provider_stats`. The miner share is not paid to an output; it appears as transaction inputs minus outputs, so it contributes to block `fees` and is also listed separately in `BlockSummary.order_fees`.
  - An order closes when its Escrow is spent without a replacement Escrow for that order in the same transaction, which occurs only for CoopClose / Finalize. The final settled amount is CoopClose's `cumulative`, or the closing state's `cumulative` for Finalize.
- **Order counters**: Dispute increments the dispute count. Ruling increments `rulings_for` or `rulings_against` according to `for_provider`, and adds `penalty` to `penalties`.

## 3. HTTP JSON API

The API is read-only, uses `GET`, and allows all CORS origins.

Common rules:
- Every response includes `Access-Control-Allow-Origin: *`; all responses except SSE use `Content-Type: application/json`. Methods other than `GET` return 405.
- Addresses are emitted as Bech32m text (devnet `dbx1…`, testnet `tbx1…`, mainnet `bx1…`). Path and query parameters accept both Bech32m and 64 hex digits; addresses for other networks return 400.
- Block IDs, txids, and order IDs use 96 lowercase hex digits. Program and account IDs use 64.
- **Amounts**: each amount has `<name>_atoms`, a decimal string in atoms, and `<name>_bomx`, a string with exactly 8 decimal places and no unit, without rounding. The descriptions below list only `<name>_atoms` and omit `_bomx`.
- **Pagination**: `limit` defaults to 20 and is capped at 100; 0 or a nonnumeric value returns 400. `before` is a height cursor that selects heights strictly less than before; a nonnumeric value returns 400. Pages never split a height: after `limit` is reached, the remaining entries at the last height are included, so a page can exceed `limit`. The next page uses `before` equal to the last height on this page, without gaps or duplicates.
- **Errors**: `{"error": "..."}`. 400 for invalid parameters; 404 for missing resources or paths; 500 for internal index errors; 502 for an unreachable node, a node/index network mismatch, or an undecodable node response. See individual endpoints for 503.
- Storage reads within a request use one read-only snapshot.

### 3.1 Endpoints

| Path | Parameters | Response (200) |
|---|---|---|
| `/api/health` | – | §3.2 |
| `/api/stats` | – | §3.2 |
| `/api/blocks` | `before, limit` | Blocks in descending height order (§3.3) |
| `/api/block/{height\|id}` | – | Block details (§3.3) |
| `/api/tx/{txid}` | – | Transaction details (§3.3) |
| `/api/transactions` | `cursor, limit, kind, status, address, direction, min, max, from, to` | Indexed transactions (§3.3) |
| `/api/accounts` | `limit` | Top Pay balances (§3.3) |
| `/api/address/{addr}` | `before, limit` | Address (§3.3) |
| `/api/mempool` | `limit` | Mempool (§3.3) |
| `/api/supply` | `from, to` | Issuance schedule segments (§3.3) |
| `/api/issuance` | – | Issuance and circulation (§3.3) |
| `/api/miners` | `window` | Block production distribution (§3.3) |
| `/api/order/{id}` | – | Order details (§3.4) |
| `/api/orders` | `party, status, before, limit` | Orders (§3.4) |
| `/api/order-stats` | – | Network-wide order totals (§3.4) |
| `/api/providers` | `limit` | Providers (§3.4) |
| `/api/provider/{addr}` | – | Provider summary (§3.4) |
| `/api/program/{id}` | `before, limit` | Program (§3.5) |
| `/api/programs` | `after, limit, hash` | Indexed deployments (§3.5) |
| `/api/tokens` | `owner, mint, cursor, limit` | BRC-1 mints or holdings (§3.5.1) |
| `/api/token/{mint}` | – | Current mint details (§3.5.1) |
| `/api/token/{mint}/holders/history` | `cursor, limit` | Indexed holder changes (§3.5.1) |
| `/api/token-transfers` | `kind, mint, cursor, limit` | Resolved BRC-1 events (§3.5.1) |
| `/api/program/{id}/accounts` | `after, limit` | Program accounts (§3.5) |
| `/api/account/{id}` | `before, limit` | Contract account (§3.5) |
| `/api/mining-block/{height_or_id}` | – | Mining block details |
| `/api/mining-blocks` | `cursor, limit` | Latest mining blocks |
| `/api/search` | `q` | `{kind, key}` (§3.3) |
| `/api/stream` | – | SSE (§3.6) |

### 3.2 Health and statistics

**`/api/health`**: `{ok, indexed_height, node_height, lag, halted, error}`.
- `ok` = not `halted`, `error` is null, and `lag` ≤ 2 (`HEALTH_MAX_LAG`). Returns 200 when `ok`, otherwise 503 with the same body.
- `lag` = `node_height − indexed_height`, floored at 0. If either is null, `lag` is null and the service is unhealthy.
- Failure to read the indexed tip returns 503 `{ok: false, error}`.

**`/api/stats`**: `{network, height, tip, indexed_height, node_height, final_height, mining_height, supply_atoms, in_contracts_atoms, block_reward_atoms, mempool_txs, tx_count_24h, active_miners_24h, avg_block_secs_last_100, avg_mining_block_secs, error?}`
- `height` and `indexed_height` are the indexed ledger tip height; `tip` is its ID; `mining_height` is its mining height. All are null before indexing begins. `node_height`, `final_height`, and `mempool_txs` come from the latest successful `getinfo`, or are null if none has succeeded.
- `supply` = all unspent outputs + contract account balances = Σsettled outputs − Σtransaction fees. Rewards and fees of seats awaiting settlement are not in circulation.
- `in_contracts` = contract account holdings = Σcontract inflows − Σappended outputs.
- `block_reward` = `block_reward(mining_height+1)`, using mining height 1 before indexing.
- In the interval (server time − 86,400 seconds, server time], using ledger timestamps, `tx_count_24h` counts transactions including coinbases. Settlement entries are excluded. `active_miners_24h` counts distinct Pay addresses on included coinbases, regardless of settlement.
- `avg_mining_block_secs` uses the latest 100 included mining blocks or all available if fewer. Divide elapsed mining header seconds by the number of intervals (at most 99) and round down. Fewer than two blocks or a negative elapsed time gives null.
- `avg_block_secs_last_100` = (tip timestamp − timestamp at height `height − n`) / n, where n = min(height, 100), rounded down to whole seconds. Null at height 0 or before indexing.
- `error` appears only when an error exists (§2.1).

### 3.3 Blocks, transactions, addresses, and issuance

**Block list entry** (`/api/blocks`): `{height, id, slot, timestamp, mining_height, final, txs, mined_blocks, size, fees_atoms, order_fees_atoms, settled_atoms, burned_atoms}`
- Entries are ledger blocks. `mining_height` is the height of the last mining block included up to this block. `final` is true when `height` ≤ the node's `final_height`.
- `txs` counts entries in `txids` (included mining block coinbases, then transactions); `mined_blocks` counts included mining blocks; `size` is the full encoded block length in bytes.
- `fees` = sum of non-coinbase transaction fees in the block, including order miner shares; `order_fees` is the portion from order settlement (§2.2).
- `settled` = outputs created by seats settling in this block (rewards and seat fees); `burned` = rewards and seat fees of seats burned in this block.

**`/api/mining-block/{height_or_id}`** accepts a decimal mining height or a 96-digit hex mining block ID. It returns `{mining_height, mblock_id, timestamp, miner, difficulty, certificate_bytes, included_height, included_block_id, seat}`. The timestamp comes from the mining header. The miner is the first Pay address in the coinbase or null. Difficulty is the integer work implied by the target, in decimal as a string. Certificate size counts proof payload bytes without framing. It is null when unavailable at indexing time. Inclusion refers to the ledger block. The seat uses the transaction format below, including its current settlement status. Invalid keys return 400 and missing blocks return 404.

**`/api/mining-blocks`** returns `{mining_blocks, next_cursor}` with the same details in descending mining height order. Start with an empty or omitted cursor. Use the last height as the exclusive cursor for the next page. A null next cursor marks the end. The limit defaults to 20 and is capped at 100.

**`/api/block/{height|id}`**: block list entry + `{parent, leader_key, final_epochs, tx_root, mined[], txids[], settled_txids[]}`. `mined` lists included mining block IDs in order; the first entries of `txids` are their coinbase txids, in the same order. `settled_txids` lists settlement entries, at positions after `txids`. A value containing only digits is interpreted as a height; otherwise the value must be a 96-hex-digit block ID. Only the indexed main chain is searched. Invalid values return 400; no match returns 404.

**`/api/transactions`** returns `{address, transactions:[…], next_cursor}`. The address is the normalized Bech32m filter or null. Each item follows the transaction detail format below, omitting IDL lookup and decoded fields. Only indexed transactions appear.

- Results descend by height and transaction index. Settlement entries (see `/api/tx`) follow a block's transactions and have `kind: "settlement"`. Unlike a height-only cursor, `cursor=height-index` excludes that exact position and can split a block. Pass `next_cursor` unchanged with the same filters until it is null. Pages may be empty with a non-null cursor when a scan ends before a match.
- Each request examines up to 128 transactions and, without `address`, up to 4,096 blocks; when the block limit ends a scan, `next_cursor` is the boundary `height-0`. It stops after the transaction that brings the total encoded transaction size to at least 4 MiB or the number of returned outputs to at least 4,096.
- `kind` selects one of the five transaction kinds or `settlement`. `status=failed` selects failed executions and `status=success` selects successful executions and non-contract transactions. `from` and `to` are inclusive block times in Unix seconds.
- With `address`, each row also has signed Pay balance change `delta_atoms`. Only then may callers filter by `direction=in` (positive), `direction=out` (negative), or inclusive absolute change in atoms between `min` and `max`. Invalid filters and reversed ranges return 400.

**`/api/accounts`** returns `{accounts:[{address, balance_atoms, tx_count}], truncated}` in descending Pay balance order. Rewards awaiting settlement are not included. It examines at most the first 10,000 addresses in byte order. When `truncated` is true, the ranking covers only this subset. The response limit alone does not set this flag.

**`/api/tx/{txid}`**:

```text
{txid, height, block_id, index, timestamp, final, kind, seat?, contract?, order_action?, order_id?,
 inputs:[{txid, index, value_atoms, lock, …}], outputs:[{index, appended, value_atoms, lock, …, spent_by?}],
 net, fee_atoms, contract_in_atoms?, receipt?, size}
```
- The index is searched first, then the node's mempool (`getmempooltx`). The endpoint returns 404 if the transaction is absent from both. For mempool transactions, `height`, `block_id`, and `index` are null, `final` is false, and `receipt` is absent.
- `net` maps each Pay address in the inputs and outputs to a signed decimal string in atoms. It sums outputs including change and appended payments, then subtracts inputs. An unresolved input makes the entire field null.
- `timestamp` is the block time in Unix seconds, or null for pending transactions.
- `final` is true when `height` ≤ the node's `final_height`.
- `kind`: `coinbase | transfer | order | deploy | call | settlement`.
- `seat` (coinbases and settlement entries): `{mblock_id, mining_height, included_height, coinbase, status, settled_height?, fees_atoms?}`. `status` is `pending` until the seat settles, then `paid` or `burned`. A coinbase has no outputs until its seat is paid.
- Settlement entries: a paid seat creates its coinbase outputs under the coinbase txid and, when the seat earned fees, one Pay output to the coinbase's first Pay address under a separate seat-fee txid. `/api/tx` with a seat-fee txid, and history rows at settlement positions, return `{txid, height, block_id, index, timestamp, final, kind: "settlement", entry: "reward"|"seat_fees", seat, inputs: [], outputs, value_atoms, fee_atoms: "0"}`.
- `order_action`: the action name for order transactions (`checkpoint, coop_close, start_close, challenge, finalize, deliver, dispute, ruling, expire`); `open` for a transfer that creates an Escrow output. `order_id` comes from the spent or created Escrow.
- `inputs`: includes `value_atoms` and lock fields when the output is indexed. Otherwise, for a mempool transaction spending an unconfirmed output, `value_atoms`/`value_bomx` are null and lock fields are absent.
- `outputs`: declared outputs first (`appended: false`), then receipt-appended outputs (`appended: true`, withdrawals or failure refunds, with consecutive indices). Spent outputs include `spent_by`.
- Lock fields are siblings of `lock`, not nested: `pay` adds `address`; `bond` adds `provider` and optional `order`; `escrow` adds `order_id`.
- `fee` = inputs − declared outputs − `contract_in`; 0 for coinbase. `fee_atoms`/`fee_bomx` are null if any input amount is unknown. Appended outputs do not affect fee calculation.
- `contract_in` (Deploy/Call only) = funds entering contract accounts: deployments use the storage deposit for the program and its metadata account (`deploy_deposit(code.len())`); calls use the deposit amount.
- `contract` (Deploy/Call only): deployments use `{program_id, accounts: [], code_bytes}`, with `program_id` derived from the txid by consensus rules; calls use `{program_id, accounts:[{id, writable}]}`. This describes transaction contents only and does not establish execution success or current account existence.
- `receipt` (confirmed Deploy/Call only): `{ok, fuel_used, exit_code, error, return_data, logs, log_programs}`
  - `error` is null on success; `return_data` is hex; `logs` is an array of hex strings. `log_programs` corresponds one-to-one with `logs`, identifying the program that wrote each entry, including the callee for logs written during CPI.
  - For calls, IDLs are looked up by program (§3.5, same lookup order as `/api/program`):
    - `events`: appears when the called program or any log source program has a valid IDL. Corresponds one-to-one with `logs`, using **each log's source program** IDL to decode `{program, name, fields:{field_name: string_value}}`. An individual element is null if that log's source program has no IDL or the log cannot be decoded.
    - `idl_source`: appears when the called program has a valid IDL; `"registry"`, `"chain"`, or `"operator"`.
    - `error_name`: appears when the called program has a valid IDL and the call failed. The IDL's error name for `exit_code`, or null if absent.
  - If IDLs are missing or invalid, the corresponding fields are omitted without an error.
- `size` is the encoded transaction length in bytes.

**`/api/address/{addr}?before=&limit=`**: `{address, balance_atoms, pending_atoms, bonded_atoms, mined_atoms, mined_blocks, tx_count, txs:[{txid, height, delta_atoms}]}`. `mined_atoms` is the sum of all settled reward and seat-fee Pay outputs ever received by this address, including spent outputs. `mined_blocks` counts paid seats whose coinbase paid this address. Both are rolled back using undo records during reorgs.
- `balance` = sum of unspent Pay outputs. `pending` = Pay outputs of included coinbases whose seats have not settled yet. `bonded` = unspent Bond outputs whose provider is this address.
- `txs` is ordered by (height, index) in descending order. `delta_atoms` and `delta_bomx` are signed strings counting only changes to Pay outputs.
- A valid address with no history returns 200 and all zeros.

**`/api/mempool?limit=`**: `[{txid, size, fee_atoms?}]`. Takes the first `limit` txids in the order returned by the node's `getmempool`. Transactions that leave the mempool before retrieval are skipped, so the result can contain fewer than `limit` entries. `fee` appears only when all inputs are indexed; otherwise it is omitted.

**`/api/supply?from=&to=`**: issuance schedule `[{height_from, height_to, reward_atoms}]`. `from` defaults to 0; `to` defaults to the indexed tip's mining height, or 0 before indexing. Heights are mining heights. `from > to` returns 400. Segments follow the consensus block reward schedule.

**`/api/issuance`**: `{height, mining_height, settled_mining_height, scheduled_atoms, supply_atoms, burned_atoms, in_contracts_atoms, schedule:[{height_from, height_to, reward_atoms}]}`
- `height` and `mining_height` describe the indexed tip; returns 503 before indexing. `settled_mining_height` = `mining_height − coinbase_maturity`, floored at 0: seats up to it have settled.
- `scheduled` = Σ `block_reward(h)`, h = 0..=`settled_mining_height`. `schedule` contains segments over the same range, as in `/api/supply`.
- `supply` is as in `/api/stats`; `burned` is the cumulative rewards and seat fees of burned seats.
- `in_contracts` is as in `/api/stats`.

**`/api/miners?window=`**: `{from_height, to_height, blocks, miners:[{address, blocks, share_bps}]}`
- Covers the mining blocks included in the latest `window` indexed ledger blocks. `window` defaults to 1000 and is capped at 10000; 0 returns 400.
- Each mining block is attributed to the first Pay address of its coinbase. `blocks` counts attributed mining blocks; `from_height`/`to_height` are the ledger height bounds of the window, or null before indexing.
- `miners` is ordered by descending block count, with ties broken by address bytes. `share_bps` = block count × 10000 / `blocks`, rounded down to an integer.

**`/api/search?q=`**: `{kind: block|mining-block|tx|address|order, key}`.
- Missing or empty `q` returns 400.
- Values containing only digits: looks up a block by height; `key` is the block ID. Returns 404 if the height is absent.
- An `m` followed by a decimal height selects a mining block. The kind is `mining-block` and the key is its ID.
- 96 hex digits: searches, in order, mining blocks, ledger blocks, transactions (including the node mempool, with node errors ignored), and orders. Returns 404 if none match.
- 64 hex digits: looks up an address. Returns 404 if the address has no history. Program and account IDs are not searched; use `/api/account/{id}`.
- Any other value: parsed as a Bech32m address. A valid address returns `address` without requiring history; an invalid address or an address for another network returns 400.

### 3.4 Orders and providers

**`/api/order/{id}`**: `{order_id, status, customer, provider, budget_atoms, settled_atoms, seq, penalty_atoms, deadlines{…}, events:[{height, txid, action, settled_atoms}]}`; 404 if absent.
- `status`: `open | closing | pending_delivery | disputed | closed`, with precedence `closed > disputed > pending_delivery > closing > open`.
- `settled`: the Escrow's settled amount while open, or the final settled amount after closure (§2.2).
- `deadlines` keys: `challenge_blocks`, `review_blocks`, and `arb_blocks` count mining blocks; `close_deadline`, `review_deadline`, and `arb_deadline`, when present, are mining heights.
- `events` is ordered by (height, index) in ascending order; `action` is `open` or an order action from §3.3.

**`/api/orders?party=&status=&before=&limit=`**: `{orders:[…], next_before, truncated}`
- List entry: `{order_id, status, opened_height, roles?, customer, provider, budget_atoms, settled_atoms}`, ordered by opening (height, index) in descending order.
- `party`, an optional address: restricts results to orders involving this address (`order_party`) and adds `roles`, an array of `customer | provider | gateway | arbitrator`. When omitted, results cover the network (`order_seq`) without `roles`.
- `status`, optional: restricts results to this status. It must be one of the values listed for `/api/order/{id}`; any other value returns 400. Filtering scans older orders in batches of 100 until `limit` matches are found or about 10000 orders have been checked (`SCAN_CAP`, checked at batch boundaries). A page can therefore contain fewer than `limit` entries or be empty while `next_before` remains non-null.
- `before` is an opening-height cursor. Pages end at a complete height and can exceed `limit` entries.
- `next_before`: the next page's `before`, equal to the last height checked on this page. Null means no more results. When the page fills or reaches `SCAN_CAP`, one extra row is inspected to determine whether orders exist below that height, so a final page with exactly `limit` entries also returns null.
- `truncated`: is true exactly when `next_before` is non-null, meaning unchecked orders exist below `next_before`, as with unread rows beyond the range in `/api/providers`. With `status`, those orders need not match, so the next page can be empty.

**`/api/order-stats`**: `{orders, closed, disputes, settled_atoms, provider_atoms, dev_fund_atoms, miner_atoms, penalties_atoms}`
- `orders` counts opened orders; `closed` counts closed orders; `disputes` counts disputes.
- `settled` = cumulative settled amount = `provider + dev_fund + miner`, split by `fee_split` (§2.2). `penalties` is the cumulative amount deducted from bonds and awarded to customers by rulings.

**Provider summary** (`ProviderStats`): `{address, orders, closed, disputes, rulings_for, rulings_against, settled_atoms, earned_atoms, penalties_atoms}`
- `orders`/`closed`: orders with this address as the provider, and the subset that are closed.
- `settled` = cumulative settled amount before fee splitting; `earned` = the provider's share, from the provider portion of `fee_split`.
- `rulings_for`/`rulings_against`: rulings in favor of the provider / customer, respectively; `penalties`: cumulative penalties imposed by rulings.

**`/api/providers?limit=`**: `{providers:[provider summaries…], truncated}`
- Sorted by `settled` in descending order, with ties broken by address bytes. Returns the first `limit` entries.
- Reads at most 10000 providers (`SCAN_CAP`, in address-byte order) before sorting. If more exist, `truncated: true`; sorting then applies only to the records read.

**`/api/provider/{addr}`**: one provider summary; 404 if this address has never opened an order as the provider.

### 3.5 Programs and contract accounts

**IDL lookup**, shared by `/api/program` and `/api/tx`:
1. The IDL registered in the program's metadata account (`contract-idl.md` §8), read from the node at its chain tip, sets `idl_source: "registry"`.
2. Otherwise, the `bombyx.idl` WASM custom section in deployed code (`contract-idl.md` §1; `bombyxd contract deploy` strips this section by default, and `--keep-idl` retains it) sets `idl_source: "chain"`.
3. Otherwise, `<program-ID>.json` under `--idl-dir` is used, with `"operator"` as the source. The file is rejected if it exceeds 16 KiB, and trailing whitespace is removed after reading.
4. If none exists, there is no IDL. An existing but invalid IDL, including malformed sections, non-UTF-8 content, JSON that does not conform to the IDL specification, or excessive length, is reported through `idl_error` without trying the next source. So is a node failure while reading the metadata account.

**`/api/programs?after=&limit=`** returns `{programs:[{program_id, deploy_txid, height, code_bytes, deposit_atoms}], next_after}` in ascending ID byte order. Pass the last program ID as `after` (exclusive, 64 hex digits) until `next_after` is null. With `hash=1`, each entry also includes `code_sha256`, with a maximum of 10 deployments per page.

**`/api/program/{id}?before=&limit=`**: `{program_id, deploy_txid, height, code_bytes, code_sha256, deposit_atoms, authority?, idl, idl_source?, idl_error?, txs:[…]}`
- `code_sha256` is the lowercase SHA-256 digest of the exact deployed WASM bytes. A matching file establishes byte equality only. Source and identity verification are separate.
- Recognizes only indexed deployments; returns 404 if the deployment is absent.
- `height` is the deployment height; `code_bytes` is the code length; `deposit` is the storage deposit locked into the program and its metadata account at deployment.
- `authority`: the address that can change the registered IDL, or null if it has been given up. Omitted if the node cannot be reached.
- `idl`: an IDL JSON object, or null if absent or invalid. Valid IDLs include `idl_source`; invalid IDLs include the string `idl_error`.
- `txs`: contract transactions involving this program, with entries `{txid, height, ok, writable, program, deploy}` ordered by (height, index) in descending order. `before`/`limit` follow the common pagination rules.
  - Flags: `writable` means declared writable; `ok` means the call succeeded and is always true for deployments; `program` means this ID is the called program; `deploy` means this transaction deployed the program.

**`/api/program/{id}/accounts?after=&limit=`**: `{accounts:[{id, first_height}], next_after}`
- Accounts declared writable during successful calls to this program, excluding the program itself, ordered by account ID in ascending order. `first_height` is the first height at which each appeared.
- `after`: the previous page's last account ID, exclusive. Must be 64 hex digits; otherwise returns 400.
- `next_after`: the last ID when the page has `limit` entries, otherwise null. An absent program returns 404.

**`/api/account/{id}?before=&limit=`**: `{id, network, source: "node", indexed_height, node_height, state, owner?, owner_kind?, executable?, balance_atoms?, data_len?, data_hex?, data_truncated?, value_hash?, txs:[…]}`
- `txs`: from the index's `account_txs`, with the same entries and pagination as `/api/program`'s `txs`.
- Account state is read using the node's `getaccount` at the node's chain tip. It is neither stored in the index nor a historical snapshot at a block height. `indexed_height` is the index's tip height, and `node_height` is the node's height from a `getinfo` call made for this request; the two can differ.
- `state`:
  - `"latest"`: the node has this account; includes `owner, owner_kind, executable, balance_atoms, data_len, data_hex, data_truncated, value_hash`.
  - `"absent"`: the node does not have this account, but the index has transaction history; state fields are omitted.
- `owner_kind`: `loader | unowned | program`; `owner` is a 64-hex-digit program ID, not a Pay address. Program accounts have `executable: true` and WASM as their data.
- `data_len` is the full byte length; `data_hex` contains at most the first 256 bytes, with `data_truncated: true` when longer. `value_hash` hashes the full canonical account encoding; it is not a state proof.
- Errors: 400 for an invalid ID; 404 if the node lacks the account and the index has no history; 502 if the node is unreachable, its network differs from the index, or its response cannot be decoded, even when the index has history.

#### 3.5.1 Token discovery and activity

The explorer recognizes BRC-1 account layouts and events. Matching a layout does not verify program identity or the accuracy of its metadata. Mint and holding state comes from the latest node, which may differ from the indexed block. `node_height` is observed at the start of each request. Node failures or network mismatches return 502. Token `supply` and `amount` are decimal strings in token base units. Use the mint’s `decimals` (0–18), independent of BOMX precision.

**`/api/token/{mint}`** returns `{mint, program_id, authority, supply, decimals, metadata, node_height}`. The mint ID has 64 hex digits. Missing mints or unindexed programs return 404. A zero authority becomes null. Metadata is `{name, symbol}` or null.

**`/api/tokens`** returns `{items, node_height, scanned, next_cursor}`. The explorer scans indexed programs and accounts declared writable in successful calls in ascending ID order. Discovery is limited to these accounts. A request considers up to 32 new programs and uses a small, bounded account lookup budget.

- With no filter, items describe mints as above, with `node_height` on the page.
- An `owner` address or a `mint` ID switches to nonzero holdings `{mint, program_id, account, owner, address, amount, decimals}`. Filters may be combined. `owner` is the raw ID, and `address` is its network encoding. A holding must match its program-derived account ID and the mint’s program.

**`/api/token/{mint}/holders/history`** returns `{mint, events, next_cursor}`. Each event has `{kind, height, index, txid, account, owner, before, after}`. Successful calls are replayed at the indexed block, including calls between programs. Each holding account contributes at most one net change per transaction. A missing account has a null balance. An existing balance is a decimal string in token base units, including zero. The kinds are `created`, `balance_changed` and `closed`. Both account and owner are 64-digit hex IDs.

Events descend by ledger height, transaction index and holding account ID. Use an empty or omitted cursor initially, then pass the opaque `next_cursor` unchanged for that mint until null. The default limit is 20 and the maximum is 100. An unknown mint returns an empty list.

**`/api/token-transfers`** returns `{items, node_height, scanned, unresolved, next_cursor}`. Items have `{mint, program_id, kind, from, to, amount, decimals, txid, height, timestamp, log_index}`. Filter by `mint` or `kind` (`mint`, `transfer`, `burn`). The endpoints of a transfer are holding account IDs. Minting has a null source and burning a null destination.

- The scan reads successful receipts from newest transaction to oldest, in log order within a transaction. It stops after 256 transactions, 8 MiB of encoded transactions, or the account lookup budget. It uses the emitting program and current account state to resolve the mint. Matching event layouts that cannot be resolved, for example after an account closes, are skipped and counted in `unresolved`.
- For both lists, `scanned` counts candidate accounts or transactions examined. Preserve the filters and pass each non-null `next_cursor` unchanged as `cursor`, even after an empty page. Only a null cursor ends the scan.

### 3.6 Notifications: `/api/stream` (SSE)

`GET /api/stream`: `text/event-stream`, with `Access-Control-Allow-Origin: *`. Emits only events after subscription, with no historical replay. Clients should fetch current state through REST after connecting.

| Event name | data (JSON) | Source |
|---|---|---|
| `block` | `{height, id, txs}` | Newly indexed block; `txs` is the transaction count |
| `rollback` | `{height, id}` | Rolled-back tip; emitted per block during a reorg, before new blocks |
| `tx` | `{txid}` | New mempool transaction (§2.1 step 4, at most 1000 per round) |

- Each subscriber has a backlog limit of 256 events (`EVENT_BACKLOG`). Connections that fall further behind are closed; clients reconnect and fill gaps through REST. Connections also close on service shutdown.
- At most 256 concurrent streams are allowed (`MAX_STREAMS`); excess connections return 503 `{"error": "too many streams"}` with `Content-Type: application/json`.
- A keep-alive comment is sent every 15 s.

## 4. Web interface

- Routes: `/` for statistics, recent blocks, and the mempool; `/block/[id]`, `/tx/[id]`, `/address/[id]`, `/order/[id]`. There is one search box at the top.
- The main website's old `/explorer/*` URLs retain redirects.
- API base URL: `https://explorer-api.devnet.bombyx.network`.

- The web interface supports program/contract account details at `/account/{id}` and direct navigation through `account:<64hex>` and `program:<64hex>` searches. A bare 64-digit value is looked up as a program or account first, then as an address.
