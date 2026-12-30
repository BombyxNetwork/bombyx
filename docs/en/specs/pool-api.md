# Pool HTTP API

The pool service (`bombyx-pool`), prover (`bombyx-prover --pool`), inference mining worker (`bombyx-worker` / `bombyx_native.Miner`), and read-only explorer pages use this interface.

Read the [public pool statistics](https://pool.devnet.bombyx.network/v1/stats) over HTTPS. Use `GET /v1/info`, `/v1/stats`, `/v1/blocks`, `/v1/payouts` or `/v1/miner/{address}`. [Miners](https://github.com/BombyxNetwork/docs/blob/main/docs/en/guides/mining.md) submit shares over the encrypted connection to `pool.devnet.bombyx.network:18460`.

```bash
curl -fsS https://pool.devnet.bombyx.network/v1/info
```

## 1. General conventions

### 1.1 Transport

| Listener | Options | Transport | Routes | Bind address |
|---|---|---|---|---|
| Main endpoint (default) | `--listen` + `--key` | ML-KEM-768 service channel, authenticated by the pool address key | All (§2) | Any |
| Main endpoint (development) | `--listen` + `--plaintext` | Plaintext HTTP/1.1 | All (§2) | Loopback or private only |
| Public read-only endpoint | `--public-listen` | Plaintext HTTP/1.1 | Read-only subset: `info / miner / blocks / payouts / stats`; no `job` or `share` | Loopback or private only; place behind a reverse proxy for public deployment |

- Private addresses are IPv4 loopback and RFC 1918 addresses, and IPv6 loopback and `fc00::/7` addresses.
- Encrypted channel: each connection starts with a handshake (ML-KEM encapsulation and an ML-DSA identity frame), then carries HTTP/1.1 over the decrypted stream. Handshakes are rate-limited by source to 4 per second, with a burst of 16. IPv6 sources are grouped by /64. Loopback is exempt from this rate limit. Limits: at most 64 concurrent handshakes, at most 256 connections, a 10 s handshake timeout, a 120 s idle timeout, and a 600 s connection lifetime.
- Client endpoint syntax: `host:port` for an encrypted channel; `plain://host:port` for plaintext.
- Both transports provide handlers with `ConnectInfo<SocketAddr>`, the TCP peer address, for share rate limiting by peer IP (§4).

### 1.2 Authentication

- Only `POST /v1/share` requires a signature; other endpoints are anonymous.
- Signing and replay protection are the same as the gateway's. The service address is the pool address (`/v1/info.pool`).
- Request headers:

| Header | Value |
|---|---|
| `x-bombyx-time` | Unix seconds in decimal |
| `x-bombyx-nonce` | u64 in decimal, randomly chosen for each request |
| `x-bombyx-auth` | Hex-encoded `Authorization` bytes: ML-DSA signing policy and signature |

- Signed digest (integers are little-endian):

```text
body_hash      = H(GATEWAY_BODY, request body)
request_digest = H(GATEWAY_REQUEST, chain_id ‖ pool address ‖ u32 length ‖ "POST" ‖ u32 length ‖ path (including query string)
                                    ‖ body_hash ‖ time:u64 ‖ nonce:u64)
```

- The path is the original `path_and_query` from the request line, including `?worker=…`. Changing the worker name changes the digest and invalidates the signature. Someone intercepting a share cannot change its worker name or credited address.
- Time window: `|time − server time| ≤ 120 s` (`MAX_CLOCK_SKEW_SECS`).
- Replay protection: seen digests are retained until `time + 120`; a duplicate digest returns 401. The cache holds at most 500 000 entries. When the cache is full, it removes expired entries first. If it is still full, the service returns 503.
- Shares are credited to the signer's address, not to any request field.

### 1.3 Common formats

- Every response listed in §1.4, including errors, has `Content-Type: application/json` and `Access-Control-Allow-Origin: *`. Requests rejected by the HTTP layer before reaching an endpoint, such as malformed HTTP, are the only exception.
- **Amounts**: `<name>_atoms`, decimal strings in atoms. There are no `_bomx` fields.
- **Work and hashrate** (U256): lowercase hex with a `0x` prefix and no leading zeros; zero is `"0x0"`.
- **Share target** `share_target`: 64 lowercase hex digits (32 bytes, big-endian), without a `0x` prefix.
- Addresses in responses use Bech32m text: `dbx1…` for devnet, `tbx1…` for testnet, and `bx1…` for mainnet. Only `/v1/info.pool` uses 64 hex digits. Path parameters accept both Bech32m and 64-digit hex, except on mainnet, where only Bech32m is accepted. An address for another network returns 400.
- Block IDs, txid, and `chain_id` are encoded as 96 lowercase hex digits. Times: integer Unix seconds.
- **Errors**: `{"error": "<description>"}`.

### 1.4 Status codes

| Code | Meaning |
|---|---|
| 200 | Success, including `block_rejected` (§3.3) |
| 400 | Invalid parameters; malformed share, unknown job, invalid certificate, or share target not met |
| 401 | Missing or invalid signature, time outside the window, or replay |
| 404 | Unknown path (`{"error": "no such endpoint"}`) |
| 405 | The path exists, but the method does not match (`{"error": "method not allowed"}`, with JSON and CORS headers) |
| 409 | `duplicate share` / `stale job` |
| 413 | Share request body is too large |
| 429 | Share rate limit reached (§4) |
| 500 | Pool storage error or blocking task failure (`internal`) |
| 502 | `/v1/job` failed to fetch the node template or chain tip |
| 503 | Replay cache is full or corrupted |

## 2. Routes

| Method and path | Signature | Public endpoint | Response (200) |
|---|---|---|---|
| `GET /v1/info` | No | Yes | Pool parameters (§3.1) |
| `GET /v1/job` | No | No | Current job (§3.2) |
| `POST /v1/share[?worker=<name>]` | Yes | No | Share result (§3.3) |
| `GET /v1/miner/{addr}` | No | Yes | Miner statistics and hashrate (§3.4) |
| `GET /v1/blocks?before=&limit=` | No | Yes | Blocks and credits, in descending height order (§3.5) |
| `GET /v1/payouts?before=&limit=` | No | Yes | Payouts, in descending sequence order (§3.6) |
| `GET /v1/stats` | No | Yes | Pool-wide statistics (§3.7) |

Handlers other than `/v1/info` run on the blocking thread pool: ML-DSA, certificate verification, redb, and node RPC are synchronous.

## 3. Endpoints

### 3.1 `GET /v1/info`

This endpoint takes no parameters and does not access storage or the node. It always returns 200.

| Field | Type | Description |
|---|---|---|
| `pool` | string | Pool address, 64 hex digits; clients use it as the service address for signing |
| `pool_address` | string | Bech32m text for the same address |
| `chain_id` | string | 96 hex digits, used in the signing digest |
| `network` | string | Node network name, such as `bombyx-devnet` |
| `share_shift` | int | Share target shift (§3.2) |
| `fee_bps` | int | Pool fee in basis points |
| `window_factor` | int | PPLNS window = `window_factor` × expected work per block |

### 3.2 `GET /v1/job`

| Field | Type | Description |
|---|---|---|
| `id` | string | Job ID, equal to the header challenge: 96 hex digits |
| `height` | int | Template height |
| `header_hex` | string | Hex encoding of the 392 B header; the miner fills in `statement_commitment` |
| `reward_atoms` | string | Block reward of the mined block |
| `share_target` | string | 64 hex digits representing 32 bytes in big-endian order |

- `share_target = max(round_to_compact(block_target << share_shift), block_target)`; left-shift overflow yields `U256::MAX`. `share_shift ≤ 64`.
- The template changes when the chain tip changes. Tip changes are detected by polling the node at most once every 100 ms or by a node `newtip` notification. The template changes immediately when a pool-produced block becomes the tip. It also refreshes after 30 s (`JOB_REFRESH_SECS`) to include new transactions. The pool retains the latest 16 jobs (`MAX_JOBS`).
- Status codes: 200; 502 if node `info`/`template` fails; 500 (`internal`).
- The client (`pool_job`) checks that `id` and `height` match the header and that `share_target` has exactly 64 hex digits and is no lower than the block target.

### 3.3 `POST /v1/share`

**Query string**: only `worker=<name>` is allowed. Other parameters return 400 (`unknown query parameter`).
- Worker name: at most 32 bytes, using the character set `[A-Za-z0-9._-]`, with no percent decoding. An empty or omitted name means the worker is unnamed. If the parameter is repeated, the last value is used.
- The query string is part of the signed path (§1.2).

**Request body** (binary):

| Offset | Length | Contents |
|---|---|---|
| 0 | 392 | Encoded block header (`HEADER_LEN`) |
| 392 | 2 | Version, u16 LE: certificate version, or `0x8005` for a plaintext witness share (§3.3b) |
| 394 | ≤ 237 568 / ≤ 522 262 | Certificate proof bytes (`MAX_CERTIFICATE_BYTES` = 232 KiB) or plaintext witness (`MAX_PLAIN_SHARE_BYTES`), through the end of the body |

The request body limit `MAX_SHARE_BODY` is 392 + 2 + max(237 568, 522 262) = 522 656 bytes.

**Processing order** (on failure, processing returns immediately without recording, except as described below):

| Step | Check | Failure |
|---|---|---|
| 1 | Read the body with a size limit (≤ `MAX_SHARE_BODY`) | 413 `share body too large` |
| 2 | Rate-limit by peer IP when `ConnectInfo` is present | 429 `too many shares from this IP` |
| 3 | Parse the worker name from the query string | 400 |
| 4 | Verify the signature, time window, and replay protection (§1.2) | 401; 503 for the replay cache |
| 5 | Rate-limit by signer address | 429 `too many shares from this miner` |
| 6 | Parse: the body must be at least 394 B, with a decodable header of exactly 392 B | 400 `share body too short` / `header: …` |
| 7 | Look up the job by challenge; base header fields must match the job byte for byte, since miners can only fill in the statement commitment | 400 `unknown job` |
| 8 | Stale job: its height is below the latest template height and it is outside the grace period | 409 `stale job` |
| 9 | Verify the certificate against the block target first; if only the target check fails, verify against the share target. For plaintext shares, see §3.3b | 400 `certificate: …` / `share: …` / `plain share: …` |
| 10 | Deduplicate by `challenge ‖ statement_commitment` in the same transaction as recording the share | 409 `duplicate share` |
| 11 | If the block target is met, submit through the node's `submitwork`. For plaintext shares, the pool generates a proof first. After the node accepts the block, record it and allocate PPLNS credits | See below |

- Grace period (step 8): for 2 s after the latest template height changes (`STALE_GRACE_SECS`), jobs one block below it are still accepted, allowing miners time to fetch a new job. Earlier jobs are always stale.
- Each share requires at most one ZK verification. The winning value is checked before ZK verification.
- Rerandomizing a proof of the same witness leaves the statement commitment unchanged, so the share is a duplicate.
- Share work is `block_work(share_target)`. Shares meeting the block target are also credited at the share target.

**Result** (200):

| `result` | Fields | Meaning |
|---|---|---|
| `share` | `seq` | Recorded as a share |
| `block` | `seq, block_id, outcome` | Also a mined block, accepted by the node; `outcome` is `accepted` or `already_known` |
| `block_rejected` | `seq, reason` | Met the block target, but the node rejected it or submission failed; still recorded as a share |

- `seq`: global share sequence number, u64, increasing from 0.
- 500: storage error. If block accounting (`record_block`) fails, the share has already been recorded, but the response is 500.

**Status codes**: 200 / 400 / 401 / 409 / 413 / 429 / 503 / 500 (`GET` returns 405).

### 3.3b Plaintext witness shares

The miner submits the winning tile's plaintext witness without generating a ZK proof. The pool recomputes the same statement as the circuit. This is outside consensus: the network sees only the ZK certificate generated by the pool.

**Privacy**: a plaintext share reveals the winning tile's 8 rows of A (an activation fragment from one layer) and 8 rows of Bᵀ (public weights) to the pool. It is sent only to the miner's chosen pool. Orders can forbid plaintext shares through an off-chain field; they are allowed by default. The customer sets `metadata.plain_shares` to `"forbid"` when creating a batch (client-api §4.2). The gateway records it with the micro-batch and sets `BOMBYX_PLAIN_SHARES=forbid` when starting the provider's model command. The inference worker (`bombyx-worker run --plain-shares`) submits ZK shares instead when it sees the value forbid. Enforcement depends on the provider's software; neither the chain nor the pool can enforce this field.

**Encoding** (version `SHARE_PLAIN` = `0x8005`, or `0x8000 | certificate version 0x0005`; little-endian):

| Offset | Length | Contents |
|---|---|---|
| 0 | 4 | m: number of rows in A, ≤ 2^24 |
| 4 | 4 | n: number of rows in Bᵀ, ≤ 2^24 |
| 8 | 4 | k: 1024 ≤ k ≤ 16384, k % 64 = 0 |
| 12 | 2 | rank: 64 or 128; max(1024, 16r) ≤ k ≤ 4r² |
| 14 | 4 | `t_rows`: starting tile row |
| 18 | 4 | `t_cols`: starting tile column |
| 22 | na × 1024 | Merkle leaves of A, in ascending index order |
| … | sa × 32 | Sibling hashes for A |
| … | nb × 1024 | Merkle leaves of Bᵀ |
| … | sb × 32 | Sibling hashes for Bᵀ |

- The tile pattern is fixed at `[0,1,8,9,64,65,72,73]` (8×8). Rows = `t_rows` + pattern; columns = `t_cols` + pattern. Each start must satisfy `t & 0x49 = 0` and `t + 73 < dimension`.
- A (m×k) and Bᵀ (n×k) are row-major int7 byte matrices, zero-padded to a 1024-byte boundary. Each has a keyed-BLAKE3 Merkle tree: the proof library's `pearl_blake3`, key = `job_key`, with 1024-byte leaves. Roots are not transmitted; they are recomputed from the opening paths.
- na, sa, nb, and sb are determined by the shape. Leaf indices are the union of `[⌊r·k/1024⌋, ⌊((r+1)·k−1)/1024⌋]` covered by each tile row r. Sibling counts are computed by simulating the proof library's `get_multileaf_proof` level by level. The total length must match exactly, or decoding fails. Trailing bytes are forbidden.
- The limit `MAX_PLAIN_SHARE_BYTES` = 22 + 2 × (136 × 1024 + 136 × 28 × 32) = 522 262 B. Actual sizes are much smaller: about 25 KiB for k = 1536 and 66 KiB for k = 4096.
- Normative vectors: `scripts/vectors/plain_share.py` under `chain/` in the [bombyx repository](https://github.com/BombyxNetwork/bombyx/tree/main/chain) contains shape tables and the SHA-384 of a deterministic share.

**Pool step 9, replacing certificate verification**:

1. Validate the share target as in §3.2 and perform bounded canonical decoding. Failure: `plain share: malformed certificate`.
2. Recompute: reconstruct both tree roots from the opening paths, then run the proof library's `parse_plain_proof`, which fixes tree sizes, extracts rows, and verifies roots with the circuit's BLAKE program. Next, run `sanity_check` and the int7 range check, then derive noise from the header with the prover's function. Fold the tile, compute the winning hash, and produce 164 B of public data, in that order. Failure: `plain share: …`.
3. The public data must pass `check_profile`. `H(POUW_STATEMENT, 0x0005 ‖ public data)` must equal the header's `statement_commitment`, or the share is rejected. The miner must therefore compute the public data and fill in the header first. The deduplication key in step 10 is the same as for ZK shares: the same witness is credited only once, regardless of its submitted form.
4. Check the winning value against the share target using the certificate difficulty bound and work accounting, as the node does. Failure: `share: work does not meet target`. Then check the block target to determine whether the share qualifies as a block.

**When the block target is met**: record the share and claim the `(height, parent)` slot first, then hand proving to a dedicated background thread (which holds the optional `--hold-lock` shared lock while sealing, verifies that the prover's public data matches step 2 byte for byte, submits the block via `submitwork`, and records the block). The HTTP call returns immediately with `{"result": "share", "seq": …, "proving_block": true, "block_id": "…"}`, keeping backward compatibility with older clients while preventing reverse-proxy timeouts.

**Pool without a plaintext backend**: the host hash-placeholder build of `bombyx-pool` returns 400 `plain shares not accepted by this pool`. The PoUW build, `bombyx-pool-pouw`, enables the plaintext backend by default.

**Miner**: `bombyx-prover-pouw --pool … --plain-shares`.

### 3.4 `GET /v1/miner/{addr}`

`addr`: Bech32m or 64-digit hex (§1.3). Parse errors return 400. For an address with no records, the response contains zeros rather than a 404 status. Storage errors return 500.

| Field | Description |
|---|---|
| `address` | Bech32m |
| `shares` | Total accepted shares across the entire history |
| `work` | Cumulative share work (`0x` hex) |
| `pending_atoms` | Sum of credits in blocks awaiting maturity |
| `matured_atoms` | Cumulative matured credits: the `MATURED` table contains credits from matured blocks plus direct faucet credits; `paid + in_flight + owed = matured` |
| `orphaned_atoms` | Sum of credits in orphaned or burned blocks |
| `paid_atoms` | Sum of `confirmed` payouts |
| `in_flight_atoms` | Sum of `prepared` / `broadcast` payouts |
| `owed_atoms` | Amount owed = `MATURED` table − `COMMITTED` table (§5.2) |
| `hashrate` | See below |

`hashrate`: `{window_secs, shares, work, rate, workers:[{name, shares, work, rate, last_share}]}`

- `window_secs` = 900 (`HASHRATE_WINDOW_SECS`). Only shares from the `RECENT` table with times in `[now − 900, now]` are counted.
- `shares` and `work`: share count and total work within the window.
- Hashrate: `rate_of(work, first, now) = work / span`, where `span = clamp(now − first, 60, 900)` seconds (`HASHRATE_MIN_SPAN_SECS` = 60). Integer division rounds down; the unit is work per second.
  - Total: `first` is the miner's earliest share time within the window. If there are no shares, `rate` is `0x0`.
  - Per worker: `first` is the worker's own earliest share time. Each `rate` is computed separately, so worker rates do not necessarily sum to the total.
- Entries in `workers` are sorted by name in byte order. An unnamed worker's `name` is `""`. `last_share` is the worker's latest share time within the window.

### 3.5 `GET /v1/blocks`

**Pagination**, shared with §3.6:
- `limit`: default 20, capped at 100. Values above 100 are treated as 100. Any value that is not a positive 64-bit integer, including 0, a negative number, or an empty value, returns 400.
- `before`: exclusive cursor; unbounded by default. Any value that is not a nonnegative 64-bit integer returns 400.
- The query string is not percent-decoded. Unknown parameters are ignored.

Blocks are selected using `height < before` and sorted by (height, share sequence) in descending order. After reaching `limit`, the page includes every remaining block at its last height, keeping side-chain blocks at the same height together. A page can therefore contain more than `limit` entries.

`{blocks: [...], next_before}`
- `next_before`: the page's last height if lower-height blocks exist; otherwise, `null`, meaning there are no more pages. The next page uses `before = next_before`, with no omissions or duplicates.

| List entry field | Description |
|---|---|
| `id` | Block ID |
| `height` | Height |
| `time` | Time recorded by the pool |
| `coinbase_atoms` | Total coinbase amount: reward and fees |
| `pool_atoms` | Pool earnings: fees and rounding remainder |
| `finder` | Signer of the block-producing share, in Bech32m |
| `status` | `pending`: awaiting maturity; `matured`: on the main chain at maturity and its reward was paid; `orphaned`: not on the main chain at maturity, with credits voided; `burned`: on the main chain, but its seat did not qualify and the reward was burned, with credits voided |
| `credits` | `[{address, amount_atoms}]`, in address byte order |

- Maturity checks run every `--settle-secs`. Once the node's tip height is ≥ block height + coinbase maturity, the pool checks whether this block is still the main-chain block at that height.
- Status codes: 200 / 400 / 500.

### 3.6 `GET /v1/payouts`

The parameters are the same as in §3.5. `before` is a payout sequence cursor, selecting `id < before`. Results are in descending `id` order, with at most `limit` entries per page.

`{payouts: [...], next_before}`: if more entries exist, `next_before` is the page's last `id`; otherwise it is `null`.

| List entry field | Description |
|---|---|
| `id` | Payout sequence number, increasing from 0 |
| `status` | `prepared` / `broadcast` / `confirmed` / `dropped` / `aborted`; the last three are terminal. Amounts from `dropped` / `aborted` payouts are added back to the amount owed. `confirmed` means the payout's block is final |
| `txid` | Payout transaction ID |
| `created` | Creation time |
| `fee_atoms` | Transaction fee |
| `seen_height` | Most recently observed inclusion height; 0 means not included |
| `entries` | `[{address, amount_atoms}]` |

Status codes: 200 / 400 / 500.

### 3.7 `GET /v1/stats`

| Field | Description |
|---|---|
| `hashrate.window_secs` | 900 |
| `hashrate.miners` | Distinct miner addresses with shares in the window |
| `hashrate.shares` / `hashrate.work` | Pool-wide share count and work within the window |
| `hashrate.rate` | `rate_of(work, earliest pool-wide share time in the window, now)`; `0x0` if there are no shares |
| `shares` | Total entries in the share table across the entire history |
| `blocks.pending` / `blocks.matured` / `blocks.orphaned` / `blocks.burned` | Block counts by status |

Status codes: 200 / 500.

## 4. Share rate limits

In-memory token buckets use integer millitokens, with no floating-point arithmetic. Each key has a bucket with a capacity of `burst`, refilled at `rate` tokens per second. Each request costs 1 token. Buckets for new keys start full.

| Table | Key | Rate | Burst | Applied |
|---|---|---|---|---|
| `by_ip` | TCP peer IP | `rate × 4` (`IP_FACTOR`) | `burst × 4` | After reading the body, before signature verification |
| `by_miner` | Signer address | `rate` | `burst` | After signature verification, before parsing |

- Defaults: `--share-rate 20`, `--share-burst 100`; per IP: 80/s, burst 400. `rate = 0` disables both rate-limit tables. The minimum `burst` is 1.
- Limits apply only to `POST /v1/share`; read endpoints are not rate-limited.
- Each table holds at most 100 000 keys (`MAX_KEYS`). When a new key arrives and the table is full, fully refilled buckets are removed first. This is equivalent to never having seen those keys. If the table is still full, the new key is rejected with 429; existing keys are unaffected.
- Tokens are not returned for rejected requests. An IP rejection skips signature verification and does not consume miner-bucket tokens.
- Behind a reverse proxy, the peer IP is the proxy's IP: `X-Forwarded-For` is not read. All clients share one IP bucket. The encrypted main endpoint should not be placed behind an HTTP proxy.
- Rate-limit state is not persisted and resets on restart.

## 5. Storage (redb, schema 5)

### 5.1 Tables

| Table | Key | Value |
|---|---|---|
| `meta` | `schema` / `next_seq` / `next_payout` / `last_claim` | u64 |
| `open_payouts` | Payout ID | Unit |
| `shares` | Share sequence number | Share record; see below |
| `seen` | challenge ‖ `statement_commitment` (96 B) | Share height; cleanup removes entries below chain tip − 17 |
| `miners` | Address (32 B) | Share count u64 LE ‖ cumulative work 32 B big-endian |
| `blocks` | Block ID | Block record V1: version ‖ id ‖ height ‖ coinbase ‖ seq ‖ time ‖ finder ‖ pool ‖ status (u64 LE) |
| `credits` | Block ID ‖ address | Credit in atoms |
| `matured` | Address | Cumulative matured credits in atoms, including direct faucet credits |
| `committed` | Address | Cumulative committed payouts in atoms |
| `payouts` | Payout sequence number | Payout record V1, including the raw transaction persisted before broadcast |
| `recent` | Address ‖ share sequence (big-endian) | Work 32 B big-endian ‖ time u64 LE ‖ worker name (length byte ‖ name); entries earlier than now − 900 are removed on each maturity check |

Share record: `0x02` ‖ miner 32 B ‖ work 32 B big-endian ‖ time u64 LE ‖ height u64 LE ‖ worker length u8 ‖ worker name (0–32 B). The part before the worker name length is 81 B.

### 5.2 Balances

```text
matured(a)   = Σ credits to a in matured blocks + direct credits (faucet)
committed(a) = Σ amounts paid to a in payouts that are neither dropped nor aborted
owed(a)      = matured(a) − committed(a) ≥ 0
```

The transaction that creates a payout record checks `committed ≤ matured` for each entry. Any violation rolls back the entire transaction. Concurrent batches reserve disjoint inputs. A pending transaction’s outputs stay unavailable until finality. On restart the payer checks each transaction ID, rebroadcasts the same signed bytes if missing, and releases unpaid credit only on proof of a different final spend. The faucet persists the latest claim with the rate limits and replays it against the last credited ID.

### 5.3 Schema version

- A new database is written with `meta.schema = 5`.
- Opening schema 4 atomically migrates the pending ID from `open_payout` to `open_payouts`. Other versions are rejected.

## 6. Clients

### 6.1 `bombyx-prover`

```text
bombyx-prover --pool <host:port | plain://host:port> --key <key file> [--pool-id <pool address>] [--worker <name>] [--blocks N] [--interval-ms N]
```

- At startup, `pool_info` fetches `pool` (hex), `chain_id`, and `network`. If `--pool-id` is given, the returned `pool` must equal that address; over an encrypted channel, the pool must also prove that identity. If `--pool-id` is in Bech32m form, the network in its prefix must match the returned `network`; the 64-digit hex form carries no network, so this check is skipped.
- Loop: call `pool_job`, generate a certificate, then call `pool_share` with a signature. When `worker` is nonempty, the path is `/v1/share?worker=<name>`.
- `--worker` is first validated locally: at most 32 bytes, using `[A-Za-z0-9._-]`.
- `--blocks N`: in pool mode, exit after N accepted shares.

### 6.2 Python (`bombyx_native` / `bombyx-worker`)

- `bombyx_native.Miner(pool="host:port", key="<key file>", pool_id=None, worker=None)`; `worker=None` is equivalent to `""`, meaning unnamed.
- `bombyx-worker run … --pool <endpoint> --key <key> [--pool-id <address>] [--worker <name>]` passes `--worker` unchanged to `Miner(worker=…)`.

### 6.3 `bombyx-pool` CLI

```text
bombyx-pool serve --rpc … --listen <ip:port> (--key <file>[:index] | --plaintext --address <address>) --data <file.redb> [options]
```

| Option | Default | Description |
|---|---|---|
| `--listen` | – | Main endpoint; encrypted mode can bind to any address |
| `--key` | – | Pool address key: coinbase recipient, channel identity, and hot wallet for `--payout`; required in encrypted mode |
| `--address` | From `--key` | Must match when both are given; `--address` alone requires `--plaintext` |
| `--plaintext` | No | Plaintext HTTP; main endpoint accepts only loopback or private bind addresses |
| `--public-listen` | None | Read-only plaintext endpoint (§1.1); loopback or private bind address only |
| `--data` | – | Storage file |
| `--share-shift` | 8 | Share target shift (≤ 64) |
| `--fee-bps` | 100 | Pool fee |
| `--window-factor` | 2 | PPLNS window multiplier (≥ 1) |
| `--settle-secs` | 10 | Interval for maturity checks, cleanup, and payouts; minimum 1 |
| `--payout` | No | Enable payouts; requires `--key` |
| `--min-payout` | `1` | Minimum amount owed to a miner before a payout (BOMX) |
| `--payout-outputs` | 50 | Maximum number of recipients per payout |
| `--share-rate` | 20 | Shares per miner per second, ×4 per IP; 0 disables rate limits |
| `--share-burst` | 100 | Share burst, ×4 per IP |

Query subcommands use the `--pool` endpoint syntax from §1.1 and write JSON to stdout:

| Command | Request | Output |
|---|---|---|
| `bombyx-pool stats --pool <endpoint> --address <address>` | `GET /v1/miner/{address}` | Response unchanged |
| `bombyx-pool blocks --pool <endpoint>` | `GET /v1/blocks?limit=100[&before=…]`, page by page | All list entries combined into one array |
| `bombyx-pool payouts --pool <endpoint>` | `GET /v1/payouts?limit=100[&before=…]`, page by page | Same as above |

Pagination stops when `next_before` is `null` or equals the previous page's cursor.
