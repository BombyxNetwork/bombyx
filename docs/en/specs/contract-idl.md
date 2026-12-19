# Contract IDL

The SDK macros `#[program]`, `#[state]` and `instructions!` generate this format. `bombyxd contract idl / encode / gen` reads it.

IDL describes **off-chain** conventions: how clients encode instructions, which accounts they pass, and how they decode events and error codes. It is not part of consensus. The executor ignores wasm custom sections, so changing the IDL does not affect the execution of any deployed program.

## 1. Storage

| Item | Requirement |
|---|---|
| Location | A wasm custom section named `bombyx.idl`. Its contents are the UTF-8 JSON specified in §3, without a BOM or trailing newline |
| Count | At most 1 section. More than 1 makes the IDL invalid |
| Length | At most 16 KiB of content |
| Generation | `#[program]` or `instructions!` writes the section at compile time and exports `pub const IDL: &str` with the same contents |
| Deployment | `bombyxd contract deploy` **strips** this section by default. On each call, the executor charges a loading fee for the total code size (28 fuel/byte). The deployment deposit also depends on the byte count. `--keep-idl` preserves the section so the explorer can read the IDL directly from the program account. An IDL can also be registered after deployment (§8) |

Stripping removes only sections with id = 0 and the name `bombyx.idl`. All other bytes remain unchanged.

## 2. Macro syntax

`#[program]` produces the same IDL as the `instructions!` declaration below: one instruction per `pub fn`, accounts from its `#[derive(Accounts)]` struct (`mut` and `signer` as annotations), arguments from its parameters, events from `#[event]` structs and errors from `#[error_code]` variants, named in SCREAMING_SNAKE_CASE. See [Macros and types](https://github.com/BombyxNetwork/docs/blob/main/docs/en/developers/syntax.md).

```rust
bombyx_contract::instructions! {
    instructions {
        0 => init_mint(mint: mut; tag: bytes(32), authority: id, decimals: u8);
        3 => transfer(from: mut, to: mut; amount: u64);
    }
    events {                       // Optional
        transfer(from: id, to: id, amount: u64);
    }
    errors {                       // Optional
        NOT_AUTHORITY = 0;         // Error code = 100 + 0
    }
}

fn init_mint(ctx: &Ctx, mint: Acc, tag: &[u8], authority: Id, decimals: u8) -> Result { … }
fn transfer(ctx: &Ctx, from: Acc, to: Acc, amount: u64) -> Result { … }
```

- Each instruction has the form `tag => name(account_list; argument_list)`. Both lists can be empty (`f(; x: u8)`, `f(a)`, `f()`).
- The contract implements the handler with the signature `fn name(ctx: &Ctx, accounts…: Acc, arguments…) -> Result`. See §4 for the Rust argument types.
- Account annotations: `mut` requires the account to be writable in the current frame; otherwise, `NOT_WRITABLE`=7 is returned. `signer` requires the account ID to be a signer; otherwise, `MISSING_SIGNER`=2 is returned. Both annotations can be combined as `mut signer`.
- The generated dispatcher reads the tag, decodes all arguments in order, and rejects trailing bytes. It then checks that the account count is at least the declared count, checks each account's annotations in order, and calls the handler. It returns `BAD_INSTRUCTION`=1 for an unknown tag, undecodable arguments, trailing bytes, or too few accounts. Extra accounts are allowed; the handler can read them with `ctx.account(i)`.
- On `wasm32`, the macro generates `entrypoint`; the contract must not also invoke `entrypoint!`, because the duplicate definition fails to compile.
- Events generate `events::name(ctx: &Ctx, fields…) -> Result`, which emits a log in the form `EVT ‖ topic:8 ‖ encoded_fields` (§5).
- Errors generate `pub const name: Error = Error::custom(n)`.
- Compile-time checks reject duplicate tags, instruction names, event names, error names, or error codes; duplicate account and argument names within an instruction; names that do not match `[A-Za-z_][A-Za-z0-9_]*` or exceed 64 bytes; event names over 8 bytes; variable-length event fields; `bytes(N)` outside 1 ≤ N ≤ 255; `array(N)` outside 1 ≤ N ≤ 1024; and an IDL larger than 16 KiB.

## 3. JSON format

In canonical form, keys appear in the order shown below, with no whitespace. Integers are decimal JSON numbers.

```text
{"bombyx_idl":2,"name":N,"version":V,"instructions":[I…],"accounts":[S…],"events":[E…],"errors":[R…]}
I = {"tag":t,"name":n,"accounts":[{"name":a,"writable":bool,"signer":bool}…],"args":[F…]}
S = {"name":n,"tag":t|null,"trailing":bool,"fields":[F…]}
E = {"name":n,"topic":"<16 hexadecimal digits>","fields":[F…]}
F = {"name":f,"type":T}
R = {"name":n,"code":c}
```

| Field | Description |
|---|---|
| `bombyx_idl` | Format version, currently 2. Version 1 has no `accounts` key. Readers accept 1 and 2 and reject other versions |
| `name` / `version` | The contract crate's `CARGO_PKG_NAME` / `CARGO_PKG_VERSION` (character set `[A-Za-z0-9._+-]`) |
| `instructions` | In macro declaration order; `tag` ranges from 0 to 255, inclusive |
| `accounts` | Account data layouts from `#[state]`: every state used by an instruction's `Account<T>` or `Uninit<T>`, then every `#[state]` declared in the `#[program]` module, each name once. `tag` is the type byte or `null`; `trailing` allows extra bytes after the fields. `instructions!` writes `[]` |
| `topic` | The 8-byte event topic in hexadecimal: the ASCII name padded with zeros |
| `errors.code` | The actual return code (at least 100). SDK built-in error codes 1–10 are omitted; see §6 |

Readers must reject missing or extra keys, incorrect types, and violations of any constraint in §2.

## 4. Types and encoding

Instruction data = `tag:u8 ‖ argument1 ‖ argument2 ‖ …`. Trailing bytes are not allowed.

| IDL type | Encoding | Handler argument type | Event field argument type |
|---|---|---|---|
| `u8` `u16` `u32` `u64` | Fixed-width, little-endian | `u8` … `u64` | Same as handler |
| `bool` | 1 byte, 0 or 1 (other values return `BAD_INSTRUCTION`) | `bool` | `bool` |
| `id` | 32 bytes (an account, program, or address ID) | `Id` | `&Id` |
| `bytes(N)` | `len:u8 ‖ bytes`, len ≤ N (exceeding N returns `BAD_INSTRUCTION`) | `&[u8]` | Not allowed |
| `array(N)` | N bytes unchanged | `[u8; N]` | `&[u8; N]` |

### Account data

Account data = `tag:u8` (if not `null`) `‖ field1 ‖ field2 ‖ …`, little-endian, with no length prefix. `bytes(N)` always takes `1 + N` bytes: the length byte, then the value padded with zeros. A layout matches when the length is exact, or longer with `trailing`, and the first byte equals `tag`. Decoders use the single tagged layout that matches; with no tagged match, exactly one untagged layout must match, otherwise the data is not decoded.

## 5. Events

Log = `"EVT" ‖ topic:8 ‖ field1 ‖ field2 ‖ …`, with fields encoded as in §4 and at most 1 KiB (`MAX_EVENT_DATA`) of total data. Logs are not included in consensus commitments. Decoders identify events by the prefix and topic. A length mismatch means the log is not an event from this IDL.

## 6. SDK built-in error codes

| Code | Name | Meaning |
|---|---|---|
| 1 | `BAD_INSTRUCTION` | The instruction cannot be parsed, or too few accounts were provided |
| 2 | `MISSING_SIGNER` | A required signer is missing |
| 3 | `WRONG_ACCOUNT` | The account is not owned by this program or is not the expected account |
| 4 | `ALREADY_INITIALIZED` | The account is already initialized |
| 5 | `INSUFFICIENT` | Insufficient balance or amount |
| 6 | `OVERFLOW` | Arithmetic overflow |
| 7 | `NOT_WRITABLE` | The account is not writable |
| 8 | `BAD_TIMING` | Invalid timing |
| 9 | `BAD_ARGUMENT` | Invalid argument value |
| 10 | `BUFFER_FULL` | The buffer or event data limit has been exceeded |
| ≥ 100 | Program-defined | See the IDL `errors` |

## 7. Test vectors

The full IDL for the example token contract is in `chain/contracts/examples/token/token.idl.json`.

## 8. On-chain registration

Deploying a program also creates its **metadata account**, which holds an authority and an IDL. The authority starts as the address that funded the first input of the deployment; the IDL starts empty.

| Item | Rule |
|---|---|
| Account ID | `SHA-256(len(tag):u8 ‖ tag ‖ program_id)` with `tag = "bombyx/v1/program-meta32"`; the owner is the loader |
| Account data | `has_authority:u8 ‖ authority:32 ‖ idl`. `has_authority` is 0 or 1; when it is 0, `authority` is 32 zero bytes |
| Set the IDL | Call the loader with data `0x00 ‖ program_id:32 ‖ idl`. An empty `idl` clears the registration |
| Set the authority | Call the loader with data `0x01 ‖ program_id:32 ‖ 0x01 ‖ new_authority:32`, or `0x01 ‖ program_id:32 ‖ 0x00` to give it up. After that the registered IDL can never change |
| Call shape | Exactly one declared account: the metadata account, writable. A deposit, if any, must target it. The authority must sign |
| Storage deposit | The balance must cover the minimum for the new data length. Any excess is paid to the authority that signed |
| Length | At most 16,351 bytes of IDL, because instruction data is limited to 16 KiB |

The chain does not check the contents of the IDL; readers do. `bombyxd contract idl-set` and `bombyxd contract authority` build these calls.

Readers look for an IDL in this order: the registered IDL, the `bombyx.idl` section of the deployed code, then any source of their own. A registered IDL that is invalid is an error; readers do not continue to the next source.
