# Local wallet API

This specification defines session rules, permissions and request formats. For connection steps and request examples, see the [Wallet API reference](https://github.com/BombyxNetwork/docs/blob/main/docs/en/reference/wallet-api.md).

The local web wallet backend, `bombyxd wallet serve`, also signs requests for `bombyx-client --wallet`.
Unless stated otherwise, all amount fields on this page are decimal strings with atom as the unit. Amount objects of the form `{atoms, bomx}` are for display only.

## 1. Security model

- Listen only on loopback. `Host` must be `127.0.0.1:<port>` or `localhost:<port>`; other values return 421 to prevent DNS rebinding. If `Origin` is present, it must be same-origin; otherwise, return 403. No CORS headers are sent.
- **Session token**: a random 256-bit token is generated at each startup and appears only in the `#token=` fragment of the startup URL. Except for the bridge endpoints in §5, all `/api/*` endpoints require `Authorization: Bearer <session-token>`. The token is compared in constant time; failure returns 401.
- **Bridge token** (§5): issued to `bombyx-client` during pairing. Only its hash is held in memory. It can access only the endpoints in §5.2; session endpoints return 401. Session tokens also cannot access bridge endpoints.
- POST requests require `Content-Type: application/json`; otherwise, return 415. Request headers are always limited to 16 KiB. Request bodies are also limited to 16 KiB, except for deployment and `bridge/open/finish`, whose body limit is 2 × the code-size limit + 4 KiB. Exceeding either limit returns 400.
- The seed exists only in process memory. Automatic idle locking defaults to 15 minutes; `--idle-lock-mins 0` disables it. Locking clears the seed and all pending confirmations. Bridge requests do not count as activity and do not postpone locking.
- Watch-only mode (`--watch <file>`, `bombyx-watch/1`) has no keys; all signing endpoints return 403.
- Two-step signing: `prepare` returns a summary computed from the content to be signed and a one-time `id` valid for 120 s. At most 16 confirmations may be pending. `confirm {id}` performs only that action. Payment and contract `prepare` responses also include `tx_hex`, the full signed transaction encoding, and `spent_hex`, the encodings of the `TxOut` values spent by signed inputs, in input order. The SDK independently decodes these, recomputes the txid and amounts, and checks them against the intended action before calling `confirm`.
- Common status codes: 400 invalid parameters, oversized request, or a call simulation rejected by the node; 401 token failure; 403 watch-only or unauthorized; 404 unknown resource; 409 state changed between steps; 410 expired; 423 locked; 429 too many pending confirmations; 502 node error.

## 2. Basics

| Method | Path | Description |
|---|---|---|
| GET | `/api/status` | `{network, locked, watch_only, idle_lock_secs, node_height, node_reachable, next_index, explorer}` |
| POST | `/api/unlock` | `{password}` returns `{locked:false}`. An incorrect passphrase returns 403 after a 1 s delay |
| POST | `/api/lock` | Lock immediately |
| GET | `/api/balance` | `{total, addresses:[…], next_index}`; scanning uses the node's `addressesused` to determine whether an address has been used |
| GET | `/api/addresses` | `{addresses:[{index, address}]}` |
| POST | `/api/address/new` | `{index, address}` |
| POST | `/api/send/prepare` | `{to, amount}` returns `{id, txid, to, amount, change, fee, inputs_total, …}`. `amount` is a decimal string in BOMX with at most 8 decimal places |
| POST | `/api/send/confirm` | `{id}` returns `{txid}` |
| GET | `/api/history` | Use the explorer indexer if configured; otherwise, merge the node's `getaddresstxs` results with `source:"node"`, up to 50 transactions |

## 3. Orders

- `GET /api/orders`: returns unfinished orders involving this wallet's addresses, merged from the node's `getordersof` results. The response includes terms, on-chain state, `roles`, and the wallet's signed records, `signed:{receipt, batch}`.
- `POST /api/order/{id}/authorize/prepare`: `{kind, seq?, cumulative?, price?, deliver_by?, input?, role?}`, with `kind ∈ receipt | batch | close | start | dispute`. Returns `{id, preview, expires_in_secs}`. `preview.delta` is the cumulative amount above the maximum of the on-chain settled amount and this wallet's highest signed receipt.
- `POST /api/order/{id}/authorize/confirm`: `{id}`: recompute the preview from the current on-chain state and signed records. A mismatch returns 409. Sign and record in `<wallet-file>.auths.json`, then return `{auth: "bombyx-auth v1 …", preview}`.

## 4. Contracts

- `POST /api/contract/call/prepare`: `{program, accounts:[{id, writable}], data_hex, deposit?:{account, amount}, fuel_limit?, fuel_price?, fee_atoms?, from_index?}`. If `fuel_limit` is omitted, simulate and use the minimum of consumed fuel × 3/2 + 10,000 and the block limit. Returns a summary and simulation results. The summary includes `signers`: the addresses of all transaction funding inputs, deduplicated in input order. These are the signers visible to the contract; the first is `refund_address`. The returned simulation uses this signer set.
- `POST /api/contract/deploy/prepare`: `{code_hex, fee_atoms?, from_index?}` returns a summary, the program ID, and the deployment deposit.
- When the optional address index `from_index` is specified, only that address's coins are spent, and change is returned to the same address without allocating a new one. The signer and failure refund address are fixed to that address, supporting repeated signing by a contract identity such as a mint authority, holder, delegate, or multisig member. When the index is omitted, coin selection uses all wallet coins, the funding inputs determine the signers, the first signer is the failure refund address, and change goes to a new address. The index must already be allocated; otherwise, return 400. If that address has no spendable coins, return 400 `no spendable coins at from_index`. The summary echoes `from_index`, or `null` if omitted.
- `POST /api/contract/{call,deploy}/confirm`: `{id}` returns `{txid}`.
- `GET /api/contract/idl/{program}`: read the program's IDL from the node: the one registered in its metadata account (`contract-idl.md` §8) if present, otherwise the `bombyx.idl` section of its deployed code. The web wallet uses this on-chain IDL to encode and display calls; locally imported IDL is a fallback. This endpoint is read-only and available while locked or in watch-only mode, but still requires a session token. Fields follow the explorer's `/api/program` convention: a valid IDL returns `{program, authority, idl, idl_source}`, with `idl_source` set to `"registry"` or `"chain"`; no IDL returns `{program, authority, idl:null}`; a malformed section, non-UTF-8 content, invalid IDL, or excess length returns `{program, authority, idl:null, idl_error}`. `authority` is the address that can change the registered IDL, or null if it has been given up. A non-program account (missing, non-executable, or not owned by the loader) returns 404. A `program` value that is not exactly 64 hexadecimal characters returns 400. Node errors return 502.

## 5. Bridge pairing for delegated signing

To delegate limited signing from one wallet address to `bombyx-client`, use `bombyx-client serve --wallet 127.0.0.1:<port> --wallet-token-file <f>` instead of `--key`. The private key never enters the bridge process. The bridge verifies every wallet response before using it: request signatures against locally recomputed digests, order authorization signatures, draft terms, the completed order's txid against the draft, and dispute transaction authorizations.

### 5.1 Session endpoints (web wallet)

| Method | Path | Description |
|---|---|---|
| POST | `/api/bridge/pair` | `{gateway, index, cap, ttl_secs?}`; `index` must be the index of an address the wallet has already generated, `ttl_secs` is 60..=2 592 000, default 86 400 → `{token, pairing}`. At most 4 pairings |
| GET | `/api/bridge/pairings` | `{pairings:[{id, address, index, gateway, cap, spent, expires_in_secs, orders}]}` |
| POST | `/api/bridge/unpair` | `{id}`: invalidate the token immediately and discard its pending approval requests |
| GET | `/api/bridge/pending` | `{pending:[{id, pairing, request, cost, allowance_left, age_secs}]}`; `request` contains order terms, an authorization preview, or a dispute summary |
| POST | `/api/bridge/approve` | `{id, approve: bool}` returns `{result: approved | rejected | failed, error?}`. Revalidate and execute on approval |

### 5.2 Bridge token endpoints

| Method | Path | Request → response |
|---|---|---|
| GET | `/api/bridge/info` | `{id, address, gateway, network, cap, spent, expires_in_secs}`; `address` and `gateway` are 64 hexadecimal characters |
| POST | `/api/bridge/sign-request` | `{method, path, body_hash, time, nonce}` returns `{auth_hex}`: sign a request digest for the paired gateway. Only the request body hash is supplied |
| POST | `/api/bridge/open/propose` | `{terms}` returns `{draft, order}`. `terms.customer` must be the paired address and `terms.gateway` must be the paired gateway |
| POST | `/api/bridge/open/finish` | `{draft}` returns `{tx_hex}`. Sign only orders proposed by this pairing, identified by order ID, and ensure the wallet pays exactly the budget |
| POST | `/api/bridge/authorize` | Accepts the same fields as prepare in §3, plus `order`, and returns `{auth, preview}`. Sign only as the customer and only for orders with the paired gateway |
| POST | `/api/bridge/dispute` | `{order, seq}` returns `{tx_hex}`: a signed dispute transaction with the deposit funded by the paired address. The bridge submits it |
| GET | `/api/bridge/result/{id}` | Returns 202 `{status:"waiting"}`; after approval, returns 200 with the original request's response. Refusal returns 403. A result can be retrieved only once |

While the wallet is locked, all of these endpoints except `info` and `result` return 423.

### 5.3 Allowance

The pairing's `cap` (atom) is accounted for as follows. When `spent + cost > cap`, the request enters the approval queue and returns 202 `{pending_id, cost, allowance_left}`. The bridge polls `result/{id}` for up to 10 minutes:

- Orders proposed through this pairing are charged their budget at `open/propose`. Later preauthorizations, receipts, closures, and unilateral closures for that order incur no further allowance charge. Consensus and preview validation enforce the budget cap.
- For other orders with the same gateway, this pairing tracks the highest authorized cumulative amount, `h`, initialized to the maximum of the on-chain settled amount and this wallet's highest signed receipt. Cost is the maximum of zero and the new cumulative amount minus `h`. A preauthorization and subsequent receipt for the same amount count only once.
- Dispute transactions cost the dispute deposit plus the miner share. The deposit is outside the budget, so it counts even for orders proposed by this pairing.
- Request-header signatures involve no funds and incur no charge. Zero-cost requests are signed even when the allowance is exhausted.
- Orders with another gateway, or orders for which this address is not the customer, return 403.
