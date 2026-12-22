# AI service manifest and pricing v1

This is outside consensus, but customers, providers, gateways, and arbitrators must agree byte for byte and atom for atom. Normative vectors are in §6.

## 1. Design rationale

- On-chain preauthorization has one fixed `price`. In v0, preauthorization uses the quoted price, with output charged at the limit; the receipt uses actual usage, which is at most the quote. Once the customer signs a metered receipt, that batch sequence number is consumed. The provider can no longer deliver it on-chain at the full price. The next batch's base amount is this batch's base plus `metered`, rather than this batch's base plus `price`. The on-chain Checkpoint and delivery-with-receipt rules stay unchanged.
- The manifest contains the prices. Its hash is already part of the input commitment signed by the customer, so the arbitrator can verify which prices apply. Changing prices requires a new manifest.
- Front-running prevention: a provider that obtains avail and delivers on-chain before customer acceptance can settle at the full price. The gateway withholds avail from the provider during the grace period: `avail_after = h_r + min(30, (deliver_by − h_r) ⊖ 2K)`. It never issues avail after customer acceptance.

## 2. Manifest

The manifest is a JSON object in canonical byte form, with keys in ascending byte order, no whitespace, and no trailing newline. Strings contain only `0x20..=0x7e`, excluding `"` and `\`. Integers are written in unsigned decimal notation without leading zeros. Parsing and reserializing must reproduce the original bytes exactly; otherwise, the manifest is rejected. The manifest must contain exactly the following keys:

| Key | Type | Constraint |
|---|---|---|
| `decoding` | string | 1–128 characters; describes the decoding configuration |
| `eval_suite_hash` | hash string | Quality evaluation suite hash |
| `kernel_profile` | string | 1–128 characters |
| `max_input_tokens` | integer | Input token limit per line, from 1 to 1 048 576 inclusive |
| `max_lines` | integer | Line limit per batch, from 1 to 1 048 576 inclusive. The gateway also has a hard limit; the lower limit applies. |
| `max_output_tokens` | integer | Output token limit per line, from 1 to 1 048 576 inclusive |
| `model_weights_hash` | hash string | Model weights hash |
| `name` | string | `[a-z0-9._-]{1,64}`; the request line's `body.model` |
| `price_in_per_1k` | integer | Price per 1000 input tokens (atom), 0..=2^53−1 |
| `price_out_per_1k` | integer | Price per 1000 output tokens (atom), 0..=2^53−1 |
| `quantization` | string | 1–128 characters |
| `runtime` | string | 1–128 characters; runtime and version |
| `tokenizer_sha256` | string | 64 lowercase hex digits; SHA-256 of the bytes in the `tokenizer.json` file |

A hash string has the form `algorithm:hex`, where the algorithm matches `[a-z0-9]{1,16}` and the hex part has 32–128 lowercase digits. `price_in_per_1k` and `price_out_per_1k` cannot both be 0.

`manifest_hash = H(MODEL_MANIFEST, manifest bytes)` is unchanged.

## 3. Input lines (OpenAI Batch format subset)

Input is nonempty JSONL, ending in `\n`, with one JSON object per line. The gateway's byte and line limits apply separately. Each line has the following form:

```json
{"custom_id":"r1","method":"POST","url":"/v1/chat/completions","body":{"model":"<name>","messages":[{"role":"user","content":"..."}],"max_tokens":256}}
```

- The top-level keys are exactly `custom_id`, `method`, `url`, and `body`. `custom_id` contains 1–64 characters in `0x20..=0x7e` and is unique within the batch. `method` is `"POST"`; `url` is `"/v1/chat/completions"`.
- Tool calls are not represented here: during upload, the client bridge expands `bombyx_tools` into messages and removes the key (`client-api.md` §4.1b). These expanded lines are what pricing and input commitments cover.
- The allowed `body` keys are `model` (required, equal to the manifest's `name`), `messages` (required), `max_tokens` or `max_completion_tokens` (at most one; both can be omitted), `temperature` (from 0 to 2 inclusive), `top_p` (greater than 0 and at most 1), `seed` (integer), `stop` (a string or an array of at most 4 strings), and `response_format`. All other keys are rejected.
- `response_format` is `{"type":"text"}`, `{"type":"json_object"}`, or `{"type":"json_schema","json_schema":S}`. `S` has the keys `name` (1–64 characters from `[A-Za-z0-9_-]`) and `schema` (an object), optionally `description` (a string) and `strict` (a boolean), and no others. `schema` serialized without whitespace is at most 8192 bytes. The provider constrains decoding: `json_object` yields one JSON object, `json_schema` yields a JSON value that satisfies `schema`. A schema the provider's runtime cannot compile fails only that line, with error code `invalid_response_format`. Pricing is unaffected.
- `messages` contains 1–256 objects, each with exactly the keys `role` and `content`. `role` is one of `system`, `user`, or `assistant`; `content` is a string.
- The output limit `max_out` for a line is `max_tokens` or `max_completion_tokens`, defaulting to the manifest's `max_output_tokens`. It must be from 1 to `max_output_tokens` inclusive.
- The input token count `in` for a line must be at most `max_input_tokens`.

## 4. Result lines

Results are JSONL with the same number of lines as the input. The `custom_id` on result line i must equal that on input line i. Each line has exactly the following top-level keys: `id` (string), `custom_id`, `response`, and `error`. Exactly one of `response` and `error` is `null`:

- Success: `response` is `{"status_code":200,"body":{...}}`, with an optional `request_id` string. `body.choices` is an array containing exactly 1 element whose `message.content` is a string. Other keys in `body` and `choices[0]`, such as `usage` and `finish_reason`, are not checked.
- Failure, in either form: `response` is `null` and `error` = `{"code":string,"message":string}`; or `error` is `null` and `response.status_code` is an integer other than 200. In the second form, `body` is optional and not checked.

## 5. Metering

The token count, written `tok(s)`, is the length of the string encoded with the manifest's `tokenizer.json`, without adding special tokens.

```text
in(line)   = Σ_messages (tok(content) + 5) + 3          # Approximate chat-template overhead: a billing definition, not the model's actual prompt length
out(line)  = min(tok(result content), max_out(line))     # Successful lines only
quote     max_price = ceil( Σ_all_lines (in·p_in + max_out·p_out) / 1000 )
settlement     metered   = ceil( Σ_successful_lines (in·p_in + out·p_out)    / 1000 )
```

- Arithmetic uses unsigned integers with u128 intermediate values. The result must not exceed the maximum amount, 10¹⁷ atoms (1,000,000,000 BOMX); otherwise, the calculation fails. Floating-point arithmetic is not allowed. Failed lines, where `error` is non-null or the status code is not 200, are not charged.
- `metered ≤ max_price` always holds. `metered` can be 0 when every line fails.
- The preauthorization's `price` must equal `max_price` exactly. The cumulative amount in the customer's receipt must equal the batch base plus `metered`, where the batch base is `cumulative − price`.

## 6. Normative vectors

`chain/crates/bombyx-gateway/tests/vectors/pricing.json` contains manifest bytes and hashes, per-line `in`/`out`, `max_price`, and `metered` for input/result pairs. The tokenizer is Qwen3's `tokenizer.json` (SHA-256 `aeb13307…dae4`).
