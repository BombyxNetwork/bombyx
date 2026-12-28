# Client bridge API v1

## 1. Purpose and boundaries

Browsers and the OpenAI SDK do not support the ML-KEM service channel or requests signed with ML-DSA. The bridge runs on the customer's machine and holds the customer's key. It exposes a loopback HTTP API compatible with OpenAI Batch and connects to the gateway (`bombyx-gw serve`) and the node's JSON-RPC API. The customer uploads JSONL, creates batches, and retrieves results. The bridge opens orders, preauthorizes work, splits batches into micro-batches, verifies results, and accepts them at the metered price.

- **Loopback binding only**; every request requires a local API key.
- **Keys**: `--key` loads the key at startup. The keystore is decrypted once, and secrets are wiped from memory on exit. Alternatively, use `--wallet <host:port> --wallet-token-file <file>` to request signatures from `bombyxd wallet serve`. The private key never enters the bridge process. Signatures that exceed the pairing allowance wait for approval from the wallet user.
- **Gateway amounts are not trusted**: the bridge quotes the preauthorization price using the manifest. It meters the cumulative receipt amount using locally stored input, the manifest, and received results (`service-pricing.md` §5). Results must carry an avail signature from the gateway named in the on-chain terms. The result commitment is recomputed from the received bytes.

## 2. Startup

```
bombyx-client keys create --data <dir> --label <name>     # Prints the key once (bx-…); only SHA-256 is stored
bombyx-client serve --data <dir> --key <customer-key> --gateway <host:port> --rpc <ip:port> --rpc-cookie <file> \
  --provider <address> --arbitrator <address> --bond <BOMX> --deposit <BOMX> --max-penalty <BOMX> \
  --min-budget <BOMX> --max-batch-price <BOMX> [--deliver-in 120] [--manual-accept] [--listen 127.0.0.1:8090]
```

| Parameter | Meaning |
|---|---|
| `--provider`/`--arbitrator`/`--bond`/`--deposit`/`--max-penalty`/`--*-blocks` | Terms template for new orders: customer = this key, gateway = `--gateway` |
| `--min-budget` | Minimum budget for a new order: budget = max(remaining quote for this batch, this value). The balance is available for later batches. |
| `--max-batch-price` | Required. Spending cap for one batch. `metadata.max_price` can only lower it. |
| `--deliver-in` | Each micro-batch's delivery deadline = chain tip + this number of blocks. It must be > 2K + 30 = 90 for the provider to be bound by the grace period against front-running. Startup warns below this threshold |
| `--manual-accept` | Disable automatic acceptance: verified results remain in `review` until `accept` or `dispute` is called. |

`<data>/client.redb` stores files, batches, and orders opened by the bridge. `<data>/evidence/<order>-<seq>.{batch,input,manifest,result,avail,receipt}` contains signing evidence in the same format as `bombyx-gw customer`. Disputes and on-chain delivery require this evidence; **do not delete it**. Each line of `<data>/api-keys` is `<sha256> <created-at> <label>`. The file has permissions 0600 and is reread for every request, so keys can be added or removed while the bridge runs.

## 3. Authentication and errors

Send `Authorization: Bearer <key>`. Requests with a missing or invalid key return 401. Errors use the OpenAI format: `{"error":{"message","type","param":null,"code":null}}`. A `no such …` error returns 404. Reusing an idempotency key with different parameters returns 409 (§4.2), as does a changed acceptance preview (§4 `accept`/`dispute`). Other validation failures return 400. All amount fields are decimal strings denominated in atom.

## 4. Endpoints

| Method | Path | Request and response |
|---|---|---|
| GET | `/v1/models` | Returns `{object:"list", data:[{id: model_name, object:"model", created:0, owned_by: gateway_address, bombyx: model_entry}]}`, where `model_entry` is the gateway's `/v1/info` model entry. |
| GET | `/v1/models/{id}` | Returns one model. `bombyx.available` is `true` when the configured provider is online and serves the model. |
| POST | `/v1/files` | Multipart request: `purpose=batch`, `file`. Returns a file object with `status:"processed"`. Limit: 128 MiB. |
| GET | `/v1/files`, `/v1/files/{id}` | Returns a file list or a file object, respectively. |
| GET | `/v1/files/{id}/content` | Returns file bytes (`application/octet-stream`). |
| POST | `/v1/quotes` | Request: `{input_file_id}`. Returns `{object:"quote", model, manifest, lines, micro_batches, input_tokens, max_output_tokens, max_price, unit:"atom"}`. No signing occurs. |
| POST | `/v1/batches` | Optional `Idempotency-Key` header. Request: `{input_file_id, endpoint:"/v1/chat/completions", completion_window:"24h", metadata?}`. Returns a batch object. |
| GET | `/v1/batches?limit=&after=` | Returns a batch list, newest first. `limit` ranges from 1 to 100 inclusive and defaults to 20. |
| GET | `/v1/batches/{id}` | Returns a batch object. |
| POST | `/v1/batches/{id}/cancel` | Stops subsequent micro-batches and waits for the current one to finish. Returns a batch. |
| POST | `/v1/batches/{id}/accept` | Available only with `--manual-accept`. Accepts the current micro-batch and returns a batch. The body must contain the preview the customer saw: `{order, seq, receipt_cumulative, metered}`, taken from `review`. Amounts are decimal strings in atomic units. Extra fields are ignored, so the whole `review` object can be returned unchanged. The bridge recomputes the preview with the same function. Any difference returns 409 `review changed: …`. Recording acceptance and checking that the same `order`/`seq`/micro-batch is still current take place in one write transaction. The driver then signs that stored result, binding the signature to what the customer saw. Missing or malformed fields return 400. |
| POST | `/v1/batches/{id}/dispute` | Available only with `--manual-accept`. Refuses to sign the current micro-batch, monitors the on-chain dispute, and returns a batch. The body and validation rules match `accept`: the preview the customer saw is required, changes return 409, and missing fields return 400. Refusal retires the order and can spend the dispute deposit, so it is also bound to the micro-batch the customer reviewed. |
| GET | `/v1/batches/{id}/review` | Read-only acceptance preview. Requires `bombyx.phase = "review"`; otherwise, returns 400 `no result is awaiting review`. Returns `{object:"batch.review", batch_id, order, seq, micro_batch, lines:{start,end}, request_counts, input_tokens, output_tokens, metered, authorized_price, receipt_cumulative, deliver_by, unit:"atom"}`. The amounts are computed from the same stored result, using the same function as `accept`. `receipt_cumulative` is the cumulative receipt amount to be signed; `metered` is this micro-batch's metered charge. |
| GET | `/v1/batches/{id}/review/content` | Returns result JSONL for the micro-batch awaiting review: the exact bytes being metered. The same conditions as above apply. |
| GET | `/v1/billing` | Returns billing information (§7). |
| POST | `/v1/orders/{order}/close` | Stops using the order, starts closing it at the latest receipt, and finalizes after the challenge period. 404 for an unknown order, 409 while a batch still uses it. |

### 4.1 Upload validation

Accept LF or CRLF, ignore empty lines, and normalize to JSONL with LF line endings. Whole-file validation checks that the file is UTF-8, each line is a JSON object, line size is at most the gateway's `max_line_bytes`, `custom_id` values are unique across the entire file, and `body.model` is the same throughout. Full per-line validation, including the field allowlist and token limits (`service-pricing.md` §3), runs for each micro-batch during quoting or batch creation.

### 4.1b Tool expansion

The bridge fetches and pins data for tool-based tasks and inserts it into messages at upload time. The stored file (`/v1/files/{id}/content`) contains the expanded bytes. Quotes, input commitments, and customer signatures all refer to these bytes. The gateway, provider, and pricing rules therefore treat the lines as standard lines with no concept of tools. The `body` key allowlist in `service-pricing.md` §3 already rejects `bombyx_tools`.

**Request extension.** A line's `body` can include `bombyx_tools`: an array of 1–8 objects. Each object must have exactly the following keys:

| `tool` | Other keys | Constraints |
|---|---|---|
| `"chain"` | `calls`: 1–16 `{method, params}` objects | `method` must be a read-only method: `getblockhash`, `getblock`, `getblockheader`, `gettx`, `getutxos`, `getaddresstxs`, `getorder`, `getordersof`, `getaccount`, `getreceipts`, or `validateaddress`. `params` is an object or array passed to the node unchanged. |
| `"code"` | `repo`, `commit`, `paths`, optional `diff_from` | `repo` is an `https://` URL with a length of at most 512, containing only `0x21..=0x7e`. `commit`/`diff_from` consists of 40 or 64 lowercase hexadecimal characters. `paths` has 1–32 entries. Each entry contains 1–512 `0x20..=0x7e` characters, no `\`, no leading `/`, and no empty, `.`, or `..` segments. |

**Fetching and pinning.**

- `chain`: call `getinfo` to obtain `(height, tip)`, execute `calls` in order, then call `getinfo` again. If the two `tip` values differ, fetch the whole group again. At most 3 attempts are made, including the first; if the tip changes during all of them, the upload fails. Node errors cause the upload to fail and are not included in the data. Results that depend on current state or the mempool are pinned as observed at that chain tip; see **Verification** for which results can be fetched again later.
- `code`: run `git fetch --depth=1 <repo> <commit>` in an isolated temporary repository. Only HTTPS is allowed. User and system Git configuration are ignored, interactive prompts are disabled, and each operation has a 120-second timeout. Verify that the fetched object ID equals `commit`. Without `diff_from`, run `git show <commit>:<path>` for each path. With `diff_from`, fetch that commit too, then run `git diff --no-color --no-ext-diff <diff_from> <commit> -- <paths…>`. Content must be UTF-8.

**Rendering: canonical, byte-exact format.** Each tool object renders as one block:

```text
[tool: chain @ height <H> block <tip hex>]\n<J>     J = {"calls":[{"method":…,"params":…,"result":…},…]}
[tool: code @ <repo> <commit>]\n<J>                      J = {"files":[{"content":…,"path":…},…]} (in paths order)
[tool: code @ <repo> <diff_from>..<commit>]\n<J>         J = {"diff":"<git diff output>"}
```

`J` is canonical JSON: UTF-8, object keys in ascending byte order, and no whitespace. Strings escape only `"`, `\`, and 0x00–0x1f. Use the short forms `\b \f \n \r \t`; use lowercase `\u00xx` for the rest. All other characters are emitted unchanged. Numbers must be integers. A non-integer number in the results causes the upload to fail.

Append blocks in array order, separated by `"\n\n"`, to the `content` of the last `role = "user"` message, then remove `bombyx_tools`. If there is no user message, the upload fails. Reserialize the entire expanded line as canonical JSON using the rules above, then recheck it under §4.1. The line-size limit applies to the expanded bytes. Lines without `bombyx_tools` remain byte-for-byte unchanged.

**Verification.** With the pinned values, anyone can fetch reproducible data again, render it by these rules, and compare it byte for byte with the signed input. `code` data is reproducible from the repo and commits. For `chain` data, while the pinned tip remains on the best chain: `getblockhash`, `getblock`, `getblockheader`, `getreceipts`, `gettx`, and `getaddresstxs` can be reproduced at any later tip by excluding everything above the pinned height and calculating `confirmations` from that height; `validateaddress` does not depend on the chain tip. `getaccount` returns only current state, so it can be reproduced only while the node's tip is the pinned tip. `getutxos`, `getorder`, and `getordersof` also depend on the node's mempool and might not be reproducible even at that tip. Canonical vectors are in `chain/crates/bombyx-client/tests/vectors/tools.json`: input line + raw fetched results → expanded line.

### 4.1c Row selection

Counting and summing many rows is unreliable for a model. With `bombyx_select`, the model only lists the matching rows of a pinned array, and the bridge does the arithmetic.

**Request extension.** A line with `bombyx_tools` can include `bombyx_select`, an object with exactly the keys `tool`, `call`, `path`, and optionally `sum` and `pick`:

| Key | Constraints |
|---|---|
| `tool` | Index of a `chain` tool in `bombyx_tools` |
| `call` | Index of a call in that tool |
| `path` | 0–8 strings: object keys leading from the call's `result` to an array `A` of 0–1024 objects |
| `sum` | 1–8 distinct strings. Each names a key whose value in every element of `A` is an unsigned integer, or a string of decimal digits without leading zeros (amounts in RPC results are strings); the total over all of `A` is at most 2⁶⁴−1 |
| `pick` | 1–8 distinct strings. Each names a key present in every element of `A` |

The line must not set `response_format`. These checks run on the fetched data; a failure fails the upload.

**Expansion.** After the tool blocks, the bridge appends `"\n\n"` and the following text to the same user message, where `<T>`, `<C>` and `<P>` are `tool`, `call` and the canonical JSON of `path`:

```text
[select: tool <T> call <C> path <P>] Answer {"rows":[...]} with the zero-based positions of the matching entries.
```

It sets `response_format` to `{"json_schema":{"name":"bombyx_select","schema":S,"strict":true},"type":"json_schema"}` with `n = |A|` and

```text
S = {"additionalProperties":false,"properties":{"rows":{"items":{"maximum":max(n−1,0),"minimum":0,"type":"integer"},"maxItems":n,"type":"array"}},"required":["rows"],"type":"object"}
```

then removes `bombyx_select`. The bridge keeps `sum`, `pick` and those fields of `A` locally. Canonical vectors are in `chain/crates/bombyx-client/tests/vectors/select.json`.

**Results.** In the batch output file, each successful line with a selection gains the top-level key `bombyx_select`. Its value is `{"count":k,"pick":{key:[values…]},"rows":R,"sum":{key:total}}`, with each total an integer, where `R` is the selected positions in ascending order and `pick` lists values in the order of `R`. If the content is not `{"rows":[…]}` with distinct positions below `n`, the value is `{"error":message}`. Metering, review and `/v1/batches/{id}/review/content` use the delivered bytes unchanged.

### 4.2 Creating a batch

1. `endpoint` must be `/v1/chat/completions` and `completion_window` must be `24h`. `metadata` is an object with arbitrary values. A BOMX string in `max_price` sets this batch's cap and must be at most `--max-batch-price`. If supplied, `plain_shares` must be `"allow"` or `"forbid"`; other values return 400. With `"forbid"`, every micro-batch upload carries `plain_shares:"forbid"`, asking the provider not to send the winning tile's plaintext witness to the pool when mining (enforced by the provider). The default is to allow this.
2. Find the gateway manifest by model name and verify its bytes against the hash. Greedily split the batch into micro-batches using `min(manifest.max_lines, gateway max_lines)` lines and the gateway's `max_input_bytes`, then quote each micro-batch. If the total quote exceeds the cap, return 400 without signing anything.
3. On success, set `status:"validating"` and hand off to the driver thread.
4. **Idempotency keys** prevent duplicate batch creation and duplicate order spending. The `Idempotency-Key` header must contain from 1 to 255 visible ASCII characters, inclusive; otherwise, return 400. Keys are stored in the `idempotency` table in `client.redb` and remain valid permanently within this bridge.
   - First use: key lookup, batch insertion, and key insertion occur in one write transaction. Concurrent requests with the same key create one batch.
   - Reuse with the same parameters: compare `input_file_id`, `endpoint`, `completion_window`, and `metadata` as JSON values, regardless of key order. Missing metadata is treated as `{}`. Return the original batch's current state with `Idempotent-Replayed: true`, without requoting, creating a batch, or opening an order.
   - Reuse with different parameters returns 409 without creating a batch.
   - Each request without the header continues to create a new batch.

### 4.3 Batch object

All OpenAI fields are present: `id, object:"batch", endpoint, errors, input_file_id, completion_window, status, output_file_id, error_file_id, created_at, in_progress_at, expires_at(= created_at + 86400), finalizing_at, completed_at, failed_at, expired_at(null), cancelling_at, cancelled_at, request_counts{total, completed, failed}, metadata`. The `bombyx` extension contains:

| Field | Meaning |
|---|---|
| `phase` | Driver phase (§5) |
| `order` | Order currently occupied by the batch; null when the batch is in a terminal state |
| `model`, `manifest` | Model name and manifest hash |
| `max_price`, `quote`, `metered` | Cap, total quote, and total accepted metered charges (atom) |
| `micro_batches` | `[{lines:[start,end), seq, quote, metered}]` |
| `last_error` | Most recent retryable error |

`status` uses only OpenAI values: `validating` (waiting for an order) → `in_progress` → `completed` / `failed` / `cancelling` → `cancelled`. Disputes have no separate status: `status:"failed"`, `errors.data[0].code = "disputed"`. Other failure codes are `order_not_accepted`, `order_rejected` (the provider changed the terms), `order_not_opened`, `submit_failed`, and `provider_timeout`.

`request_counts.completed`/`failed` count only accepted micro-batches, matching the output and error files. Micro-batches awaiting review or for which a signature was refused do not count.

Output: when the batch is in a terminal state, concatenate completed micro-batch results in order. Lines whose `error` is null go to `output_file_id`; the rest go to `error_file_id`. A file with no lines is null. Both files use `purpose:"batch_output"`. Failed and cancelled batches also return their completed portion.

## 5. Driver state machine

Every `--poll-ms` (default 1000), the driver thread advances each unfinished batch by one step. State is stored in the database, and processing resumes from that state after a restart.

| Phase | Action | Next phase |
|---|---|---|
| `pending` | Find an order opened by the bridge that is neither retired nor occupied by another batch: its provider and arbitrator match the template, the gateway can accept the next batch, and `budget − base ≥ remaining quote`. If none exists and no other batch is opening an order, generate an order draft from the template (`propose`). | `ready` / `proposed` |
| `proposed` | Submit the proposal if the gateway does not have it. After the provider accepts, the escrow output's order ID, terms, and amount must exactly match the original draft. Then `finish_open` verifies that the customer pays exactly the budget, signs, and broadcasts. After `--accept-timeout`, withdraw and mark the batch as failed. | `opening` |
| `opening` | When the escrow appears on-chain, the order is usable. Resubmit if absent from the mempool. On timeout, retire the order and mark the batch as failed. | `ready` |
| `ready` | Checked in this order: all micro-batches complete → completed, even if cancellation was requested; cancellation requested → cancelled; otherwise continue | `submitting` |
| `submitting` | If the gateway's unfinished batch is this micro-batch and is byte-for-byte identical to the local `.input`, reuse its sequence number to recover from an interruption after upload. Otherwise, call `submit_batch`; the price must equal the quote at batch creation. If failure continues for over 600 seconds, mark the batch as failed. | `submitted` |
| `submitted` | When the gateway has a result, retrieve it, verify the avail signature and result commitment, and count successful and failed lines. If the chain tip passes `deliver_by` with no result, retire the order and mark the batch as failed (`provider_timeout`). | `review` |
| `review` | Automatic mode immediately accepts at the metered price. Manual mode waits for `accept` or `dispute`. A dispute retires the order, registers dispute monitoring, and fails the batch. | `ready` |

Constraints: an order is occupied by at most one batch at a time. Only one batch can be opening an order (`proposed`/`opening`) at a time, preventing two drafts from spending the same coins.

**Dispute monitoring**: for a micro-batch for which a signature was refused, if the provider delivers on-chain using avail after the grace period and the on-chain `pending.seq` matches without an existing dispute, the bridge signs a `dispute` authorization with its key, pays the deposit, and starts an on-chain dispute. Monitoring ends when the on-chain batch is disputed, the order closes, or the chain tip passes `deliver_by` without delivery.

## 6. Known limitations (v1)

- Orders retired because of timeouts or disputes are not closed automatically. `POST /v1/orders/{order}/close` closes one at the latest receipt and finalizes it after the challenge period; `closing` stays true until then. After a timeout retires an order, expired preauthorizations no longer count toward `authorized_unsettled`. Without settlement, `refundable` equals the entire budget, which is returned in full when the order closes. Order actions have no per-byte fee; miners receive only 2% of newly settled amounts.
- Only orders opened by the bridge itself are reused.
- If the gateway returns a result with an invalid signature, the micro-batch remains in `submitted` and repeatedly records `last_error`, without signing anything. Manual intervention is required.
- `completion_window` expresses only OpenAI semantics; `--deliver-in` determines the on-chain deadline.

## 7. Billing

```json
{"object":"billing","unit":"atom","wallet":"…","settled":"…","authorized_unsettled":"…","refundable":"…",
 "orders":[{"order","open":true,"retired","budget","settled","authorized_unsettled","refundable","disputing","closing"}
          | {"order","open":false,"budget","settled","refunded","penalty_received","closed_height","closing_txid"}],
 "batches":[{"batch","status","quote","metered"}]}
```

For each order, `settled` is the amount settled on-chain. `committed` is the highest cumulative amount this key can still be charged: the maximum of signed receipt totals, still-valid preauthorization totals, and settled funds. A preauthorization is still valid when no receipt has been signed for it and either the chain tip is at or below `deliver_by` or the batch is pending on-chain. `authorized_unsettled = committed − settled`; `refundable = budget − committed`. `wallet` is the customer's spendable balance.

Closed orders: the node indexes only unspent outputs, so escrow state is unavailable after closure. Final amounts come from the explorer indexer's `/api/order/{id}`, configured with `bombyx-client serve --explorer <IP:PORT>`. This uses plaintext HTTP and allows only loopback or private-network addresses. The bridge verifies that the order ID matches, the status is `closed`, and the customer is the bridge's address. It then returns `settled` (final settlement), `refunded = budget − settled` (returned to the customer at closure), `penalty_received` (total bond penalties awarded to the customer by rulings), and `closed_height`/`closing_txid` (the closing transaction). Without `--explorer`, only `{order, open:false}` is returned. If the explorer is unreachable, has not indexed the closure, or fails verification, the response also includes `history_error` and omits the other fields. Top-level totals include only open orders.
