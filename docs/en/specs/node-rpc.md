# Node RPC v2 (JSON-RPC 2.0)

This specification defines transport, limits and method contracts. For connection steps and request examples, see the [Node RPC reference](https://github.com/BombyxNetwork/docs/blob/main/docs/en/reference/node-rpc.md).

## 1. Transport

| Item | Requirement |
|---|---|
| Listener | `bombyxd run --json-rpc <ip:port>`. A non-loopback address also requires `--rpc-allow <CIDR>` (repeatable); otherwise startup fails |
| Source check | The peer IP must be loopback or within a `--rpc-allow` subnet; otherwise the connection closes before the request is read |
| HTTP | `POST /`, `Content-Type: application/json`; the body contains a single request or a batch array |
| WebSocket | `GET /` with `Upgrade: websocket`; each text frame contains a request or a batch array. Replies are sent as text frames. See §5 for notifications |
| Authentication | HTTP Basic (`Authorization: Basic base64(user:password)`), required for both HTTP requests and WS upgrade requests |
| Cookie | Without `--rpc-user`, the node writes a new cookie file next to the data file on each startup. The cookie filename is formed by replacing the data file's extension with `.cookie` (`node.redb` becomes `node.cookie`). The file has permissions 0600 and contains `__cookie__:<64-hex-digit random value>` (256 bits). The `stop` method deletes it |
| Username and password | `--rpc-user <name>` with `--rpc-password-file <file>`; the node reads the first line of the password file and removes its trailing newline. Plaintext passwords on the command line are not accepted |

## 2. Limits

| Item | Value | When exceeded |
|---|---|---|
| Concurrent connections, including WS | 64 | HTTP 503, then the connection closes immediately |
| Request body / WS message | 8 MiB | HTTP 413 / the WS connection closes |
| Batch array length | 50 | One `-32600` error for the entire batch |
| Reading request headers / body | 10 s each | The connection closes / HTTP 408 |
| Subscriptions per WS connection | 16 total for `newtip`/`newtx`, plus 64 for `addr:` | Error `-32005` |
| WS notification backlog | 256 messages | The slow consumer's WS connection closes |

## 3. Encoding conventions

- Hashes (block IDs, txids, order IDs): 96 lowercase hex digits. Program and account IDs: 64 lowercase hex digits.
- Address input: 64 hex digits or Bech32m for this network (a Bech32m address for another network returns `-32602`). Address output: 64 hex digits for the machine protocol.
- Amounts: **decimal strings** in atoms, such as `"150000000"`, never JSON numbers.
- Heights, counts, byte lengths, and gas: JSON numbers, all < 2^53.
- `height` is the ledger height (the transaction block's sequence number). `mining_height` is the mining height, which order deadlines, anchors and reward settlement use. `final` means the block is final, by votes or at a mining depth of 720; final blocks are never reorganized.
- Binary data (transactions, blocks, headers, certificates, outputs, logs, return data): lowercase hex strings in fields whose names end in `_hex` or are `hex`.
- A lookup by ID with no match returns `null`, not an error.

## 4. Errors

HTTP statuses: 204 with no body when every request in the payload is a notification; 400 when the body cannot be read; 401 for unauthenticated requests, with `WWW-Authenticate: Basic realm="bombyxd"`; 405 for requests that are neither POST nor WS upgrades; 408; 413; 503. Before returning 401, the server reads and discards the body within the body-size and read-time limits. This prevents a connection-close RST from discarding the response. All other errors use HTTP 200 with a JSON-RPC error object.

| code | Meaning |
|---|---|
| -32700 | JSON parsing failed |
| -32600 | Invalid request object, empty batch, or batch larger than 50 |
| -32601 | Method not found |
| -32602 | Incorrect parameter count, type, or format, such as an incorrect hex length or an address for another network |
| -32603 | Internal node error, such as a storage error |
| -32001 | Transaction rejected (`sendrawtx`); `data` is a string containing the rejection reason. `testtx` returns `ok:false` in its result instead of an error |
| -32002 | Block or work rejected (`submitwork`); `data` is the reason |
| -32003 | Expired or unknown template (`submitwork`) |
| -32004 | Method requires WebSocket (`subscribe`, `unsubscribe`) |
| -32005 | Subscription limit exceeded |
| -32006 | Another `simulatecall` is running; only one call runs at a time |

Parameters can be supplied as positional arrays or named objects; both forms are equivalent. The table below lists parameters in positional order. The names are the keys for named parameters, `=x` denotes a default, and `?` denotes an optional parameter. The `block` parameter accepts a height (a JSON number on the best chain) or a block ID (96 hex digits, including side-chain blocks).

## 5. Methods

| Method | Parameters | Result |
|---|---|---|
| `getinfo` | – | `{network, chain_id, height, mining_height, final_height, tip, state_root, peers, mempool:{txs, bytes}, orphans, version}`; `final_height` is the ledger height of the final block |
| `getpeers` | – | `{book:{new, tried}, auto_outbound, peers:[{id, addr, kind:"in"\|"out"\|"static", best_height}]}` |
| `getblockhash` | `height` | Block ID at the specified height on the best chain, or `null` |
| `getseat` | `mining_height` | `{mblock_id, mining_height, status:"pending"\|"paid"\|"burned"}` for the mined block at that height on the best chain, or `null`. `status` is decided when the reward settles, 500 mined blocks later |
| `getsettlement` | `block` | Seats settled by a best-chain ledger block, one per mining height m the block crosses, for the mining block at m − 500, in ascending mining height: `[{mining_height, mblock_id, status:"paid"\|"burned", reward, fees, outputs:[{txid, index, amount, txout_hex}]}]`. `reward` is the mining block's coinbase total and `fees` the fees the seat earned as leader. `outputs` are the outputs this block creates: empty when burned; rewards keep the coinbase txid and the fee output uses `seat_fees_txid`. `null` if the block is not on the best chain |
| `getblock` | `block`, `verbosity`=1 | Returns `null` if the ledger block is absent. Level `0` returns the encoded block as hex. Level `1` returns `{id, height, mining_height, active, final, size, header:{…}, mined:[{id, height, coinbase, cert_bytes}], aux:{votes, evidence, final_proof}, txids:[…]}`. `header` has the `getblockheader` fields. `mined` lists the mining blocks included in this ledger block. `coinbase` gives the coinbase transaction ID. `cert_bytes` counts the bytes in the certificate’s `proof`, including public data and excluding the version and length prefix. Older nodes omit this field, as do nodes without the certificate. `txids` lists the coinbases before the other transactions. Level `2` replaces `txids` with `txs:[{txid, hex}]` |
| `getblockheader` | `block` | `{id, height, mining_height, active, final, version, chain_id, slot, time, parent, mined_root, tx_root, state_root, leader_key, final_epochs, aux_root, hex}` or `null`; `time` = genesis time + slot × slot seconds |
| `gettx` | `txid` | `{hex, height, mining_height, block, index, final}` from the best-chain transaction index, or `null`; `index` is the position in the block, counting mining-block coinbases first; use `getmempooltx` for mempool transactions |
| `txstatus` | `txid`, `hex`? | `{status:"mempool"}` / `{status:"confirmed", height, final, block}` / `{status:"missing"}` / `{status:"conflicted"}`. Without `hex`, only the first two statuses and `"unknown"` can be distinguished. With `hex`, missing and conflicted are distinguished by whether the inputs remain unspent |
| `getutxos` | `address`, `timed`=false | `[{txid, index, amount, mining_height, coinbase, unlock?}]`: this address's Pay outputs, excluding those spent in the mempool. With `timed`, also its Timed outputs whose `unlock` is at or below the tip mining height, each with `unlock`; sign them as `Timed(address, unlock)`, not `Pay`. All are spendable. `coinbase` marks a reward or fee paid at seat settlement; use `getseat` for rewards not yet settled |
| `getpolicy` | `address` | `{policy, height}` or `null`: the spend policy registered on the best chain by this address's first signed spend (`policy` is its encoding as hex, `height` the ledger height that registered it). A registered address spends with a reference witness |
| `getaddresstxs` | `address`, `before`?, `limit`=50 | `{txs:[{txid, height, index}], next}`: best-chain transactions that received or spent this address's Pay outputs, including contract-appended outputs, newest first. `index` is the position within the block. `limit` ranges from 1 to 100, inclusive. `before` is the previous page's `next` (the cursor `"<height>:<index>"`, which selects strictly earlier entries). `next` is the last entry's cursor when the page has `limit` entries; otherwise, it is `null`. Genesis and the mempool are excluded |
| `addressesused` | `addresses` | `[bool]`, in input order: whether each address has received or spent Pay outputs on the best chain, for wallet gap scanning. Fully spent addresses remain `true`. Accepts 1–256 addresses |
| `sendrawtx` | `hex` | txid |
| `testtx` | `hex` | `{ok:true, txid, fee, size}` or `{ok:false, txid, error}`; the transaction neither enters the mempool nor is broadcast |
| `estimatefee` | `target_blocks`=6 | `{atoms_per_byte, blocks}`: fee-rate percentile for byte-priced transactions in the last 300 best-chain blocks. P75 for a target of at most 2 blocks, P50 for at most 6, and P25 otherwise; see §5.1 |
| `getmempool` | – | Array of txids |
| `getmempooltx` | `txid` | Transaction hex or `null` |
| `getorder` | `order_id` | `{mining_height, escrow, bond, escrow_spent_in_mempool}`; `escrow` and `bond` are `{txid, index, amount, txout_hex}` or `null`. The SDK decodes lock contents to JSON |
| `getordersof` | `address` | `{mining_height, orders:[{order_id, roles, escrow:{txid, index, amount, txout_hex}, escrow_spent_in_mempool}]}`: **unsettled** orders in which this address is a customer, provider, gateway, or arbitrator, with the escrow output still in the UTXO set. Ordered by escrow outpoint bytes. `roles` is a subset of `["customer","provider","gateway","arbitrator"]`, in that order. Closed orders are excluded; use the explorer index for history |
| `getaccount` | `id` | `{id, owner, balance, executable, data_hex}` or `null` |
| `getmultipleaccounts` | `ids` | `[{id, owner, balance, executable, data_hex} \| null]` in input order from a single MVCC snapshot; accepts 1–100 64-hex account IDs |
| `getprogramaccounts` | `program`, `prefix_hex`?, `data_size`?, `after`?, `limit`=50 | `{accounts:[{id, owner, balance, executable, data_hex}], next, truncated}`: accounts owned by `program`, optionally filtered by `prefix_hex` (≤ 64 bytes) and exact `data_size`. `limit` ranges from 1 to 100; scans at most 20,000 entries per call. Disallowed inside batch requests |
| `getlogs` | `program`, `from_height`?, `to_height`?, `topic`?, `limit`=100 | `{from_height, to_height, logs:[{height, block, tx, txid, program, data_hex}], truncated}`: contract logs emitted by `program` across `[from_height, to_height]` (default last 64 blocks, max 256 blocks), optionally filtered by 1–8 ASCII event `topic`. `limit` ranges from 1 to 200. Disallowed inside batch requests |
| `getrecentpriorityfees` | `accounts`? | `{window_blocks, mempool_txs, mempool_bytes, byte_fee_p50, byte_fee_p90, gas_price_p50, gas_price_p90, samples:[…]}`: fee-rate and contract `gas_price` percentiles across up to the last 20 best-chain blocks, optionally filtered to contract calls writing to any of up to 16 `accounts` |
| `getreceipts` | `block_id` | `null` outside the best chain; otherwise `[{tx, ok, gas_used, exit_code, error, return_hex, appended:[{index, amount, txout_hex}], logs_hex:[…], log_programs:[…]}]`. Each `log_programs` entry corresponds to an entry in `logs_hex` and identifies the program that wrote the log, including the callee for logs written during CPI. `tx` is the position within the block; the appended output `index` starts at the transaction's declared output count; `error` is `null` on success |
| `simulatecall` | `program`, `accounts`, `data_hex`, `gas`, `deposit`?, `signers`? | Simulates one call on a read-only snapshot at the best-chain tip, using the same execution code as block connection. The environment uses tip height + 1 and the tip timestamp. The simulation ignores the mempool, does not verify signatures, and does not write state. `accounts` = `[{id, writable}]` (≤ 31); `gas` ≤ `max_block_gas`; `deposit` = `{account, amount}`, where `account` is the declared account index; `signers` lists addresses treated as signers (≤ 31). With a `deposit`, it must contain at least one address; the first receives the refund if the call fails. Result: `{tip, height, ok, gas_used, exit_code, error, return_hex, logs_hex:[…], log_programs:[…], appended:[{amount, txout_hex}], changed_accounts:[{id, account}]}`. `account` is the `getaccount` result without `id`, or `null` if deleted; `changed_accounts` is empty on failure. Invalid requests, including those that fail stateless checks or exceed limits, return -32602. Only one call runs at a time; a call returns -32006 when another is running |
| `gettemplate` | `payee` | `{id, height, header_hex, reward, anchor, vote_key}` (`id` = challenge); fails when the node has no vote key loaded |
| `submitwork` | `header_hex`, `cert_version`, `cert_hex` | `{block_id, result:"accepted"\|"already_known"}` |
| `validateaddress` | `str` | `{valid, network?, hex?, error?}` |
| `ban` | `ip`, `seconds`=86400 | `true`. `seconds` ranges from 1 to 315360000, inclusive. Disconnects existing connections from this IP and preserves an existing expiry if it is later |
| `unban` | `ip` | Whether the IP was banned |
| `listbanned` | – | `[{ip, until}]`, sorted by IP; `until` is in Unix seconds |
| `stop` | – | `"stopping"`; deletes the cookie and exits after about 200 ms. The in-process miner stops after its current block |
| `subscribe` | `topic` | Subscription ID: a string containing a decimal counter that increases within this connection only. WS only. `topic` = `"newtip"` \| `"newtx"` \| `"addr:<address>"` \| `"logs:<program_id>"` \| `"account:<account_id>"`; addresses follow §3. Invalid arguments return `-32602` |
| `unsubscribe` | `subscription` | Whether the subscription existed |

### 5.1 Fee estimation

- One sample per included **byte-priced transaction**, with rate = ⌊byte fee / transaction bytes⌋. The byte fee is the transfer fee; for calls, subtract `gas_limit × gas_price`; for deployments, subtract `deploy_gas × minimum gas price`. Deposits are already excluded from fees. Order actions pay only the consensus miner share and are not byte-priced, so they are not sampled. This uses the same definition as the mempool minimum relay fee rate.
- Samples come from the node's local `blockfees` table. Records are written when a block is connected, deleted when it is disconnected, and kept for the latest 1,800 blocks once final. Blocks connected before the upgrade have no records; `blocks` counts blocks with records in the window.
- With fewer than 20 samples, the result is the minimum relay fee rate (1 atom/byte). The result never falls below that rate. The percentile selects index ⌊(n−1)·p/100⌋ in the sample list sorted in ascending order.

Notifications (WS only): `{"jsonrpc":"2.0","method":"subscription","params":{"subscription":<ID>,"result":<event>}}`.

| Topic | Event |
|---|---|
| `newtip` | `{id, height, mining_height, disconnected}`: once after each chain-tip change, including reorgs; `disconnected` is the number of disconnected old-chain blocks |
| `newtx` | `{txid}`: a transaction enters the mempool through local submission, peer relay, or reorg reinsertion. For a single chain-tip change, `newtip` precedes `newtx` for reinserted transactions |
| `addr:<address>` | When a transaction enters the mempool and receives or spends this address's Pay outputs: `{txid}`. After a chain-tip change: one `{txid, height}` per such transaction in newly connected blocks, in chain order, with at most 100 per subscription per update |

- Events cover changes after subscription, with no historical replay. After subscribing, clients should fetch the current state with `getinfo` / `getmempool` / `getaddresstxs`.
- `addr:` is a notification, not a ledger. Reorgs can emit the same transaction again; if an update has more than 100 transactions, only the latest 100 are emitted. Clients must use `getaddresstxs` and `getutxos` as the source of truth. Newly connected transactions are address-history entries above the connection's known old tip height minus the disconnected block count. The old tip height comes from the node when the first `addr:` subscription is created and is then updated with `newtip`.
- Subscriptions belong to a single WS connection and expire when it closes. Calling `subscribe` as a notification without `id` still creates a subscription, but the client does not receive its ID.
- Close codes: 1008 for backlog above 256 messages (slow consumer); 1001 for node shutdown; 1011 for request-processing exceptions; 1003 for binary frames.

## 6. Conformance

A conforming node returns `-32602` for every method called with the wrong parameter count or types, returns exactly the result fields listed in §5, and enforces every limit in §2 and every HTTP status in §4.

## 7. Client conventions

- All client binaries connect with the same parameters: `--rpc <ip:port>` plus exactly one authentication mode, `--rpc-cookie <cookie-file>` or `--rpc-user <name> --rpc-password-file <file>`. The Python miner binding takes the same options: `bombyx_native.Miner(rpc=…, rpc_cookie=… | rpc_user=…, rpc_password_file=…)`.
- Scripts and operations: `bombyxd rpc --rpc … --rpc-cookie … <method> ['<parameters-JSON>']`. String results are printed verbatim; other results are printed as single-line JSON. On error, the command exits with code 1 and writes `error: rpc <code>: <message>[: <data>]` to stderr.
- Clients parse results strictly. Clients accept amounts only as decimal digit strings and use checked conversion. The txids returned by `sendrawtx` and block IDs returned by `submitwork` must match locally computed values. For `getorder`/`getreceipts`, `amount` must match the decoded `txout_hex` value.
- Chain-tip notifications: clients subscribe to `newtip`, then call `getinfo` for the current tip because notifications do not replay history. While disconnected, the tip is unknown, so templates are not classified as stale; reconnection starts after 2 s.
