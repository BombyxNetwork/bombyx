# Standard contracts

The BRC-1 token, multisig vault, and escrow swap contracts have fixed IDLs in `chain/contracts/standards/<name>/<name>.idl.json`. Their source code is in `chain/contracts/standards/{brc1,multisig,escrow}`.

Standard contracts are ordinary v1 programs. They do not change consensus or the VM. They are deployed once per network, with program IDs determined by their deployment transactions. Clients and explorers identify them through a table of known standard program IDs. v1 programs cannot be upgraded; account layouts are frozen on deployment.

## 1. Common conventions

- Integers are little-endian; `id` is 32 bytes. The all-zero ID, written `0³²`, means none or renounced.
- See `contract-idl.md` for instruction encoding, IDL, and event formats.
- Seeds are listed in order, separated by `‖`. An ID is one 32-byte seed.
- The storage deposit is `min_balance(len) = (400 + len) × 1,000` atom. A Call has only one deposit target. To create multiple accounts, deposit into the first account; the program uses `transfer` within the same call to fund subsequent accounts.
- **Signer inheritance**: during CPI, the callee sees the original transaction signers plus signers that the immediate caller proves with PDA seeds (parent-derived PDA signers are not re-forwarded across a second CPI hop). Calling an untrusted program therefore grants it the authority of the transaction's signers. These contracts only invoke programs recorded in account data and selected by the user.
- Closing an account always pays its deposit to an **address** through `withdraw` (`close_withdraw`). If the address is a PDA, no one can spend the output. Callers must pass an address backed by a real key.

## 2. BRC-1 fungible tokens

Amounts use `u64`, with at most 18 decimal places, as in SPL Token. Mint and holding account layouts are compatible with `examples/token`. Metadata and allowance accounts are added.

### 2.1 Accounts

| Account | Seeds | Length | Layout (offsets) |
|---|---|---|---|
| Mint | `"mint" ‖ creator ‖ tag(≤32)` | 42 | `'M'`@0 ‖ mint authority:32@1 ‖ supply:u64@33 ‖ decimals:u8@41 |
| Holding | `"acct" ‖ mint ‖ holder` | 77 | `'A'`@0 ‖ mint:32@1 ‖ holder:32@33 ‖ amount:u64@65 ‖ allowances:u32@73 |
| Metadata | `"meta" ‖ mint` | 310 | `'D'`@0 ‖ mint:32@1 ‖ metadata authority:32@33 ‖ name len:u8@65 + 32@66 ‖ symbol len:u8@98 + 10@99 ‖ URI len:u8@109 + 200@110 |
| Allowance | `"allow" ‖ holding_account ‖ delegate` | 105 | `'L'`@0 ‖ holding account:32@1 ‖ holder:32@33 ‖ delegate:32@65 ‖ allowance:u64@97 |

- The creator is the mint authority at creation. The authority can later be transferred or renounced; the mint ID remains unchanged.
- Unused bytes in string fields must be 0. A `len` that exceeds capacity returns `BAD_INSTRUCTION`; the macro's `bytes(N)` enforces this limit.
- Each holding account tracks its active allowance count (`allowances`); closing a holding account while any allowance remains active fails with `ACTIVE_ALLOWANCES`, preventing stale allowances from reviving when the same ID is reopened.
- Invariant: supply = the sum of amounts in all holding accounts for that mint.

### 2.2 Instructions

“X signs” means `ctx.require_signer(X)`; otherwise, return `MISSING_SIGNER`. “Validate that holding account a belongs to mint m” means that a is owned by this program, has length 77, starts with `'A'`, and has its mint field set to m's ID; otherwise, return `WRONG_ACCOUNT`. All amount arguments must be > 0, otherwise `BAD_ARGUMENT`; the only exceptions are `expected` and `amount` in `approve`, which can be 0. All additions and subtractions use checked arithmetic (`OVERFLOW` / `INSUFFICIENT`).

| Tag | Instruction | Accounts | Arguments | Rules |
|---|---|---|---|---|
| 0 | `init_mint` | mint (writable) | `tag:bytes(32)`, `authority:id`, `decimals:u8` | The mint authority signs; decimals ≤ 18; create the PDA from the seeds; direct the deposit to the mint |
| 1 | `init_account` | mint, holding (writable) | `owner:id` | Anyone can call; create the PDA from the seeds, funded by a deposit or a transfer from the calling program |
| 2 | `mint_to` | mint (writable), holding (writable) | `amount:u64` | The mint authority is not 0³² (otherwise, return `RENOUNCED`) and signs; the holding account belongs to this mint |
| 3 | `transfer` | from (writable), to (writable) | `amount:u64` | The source holder signs; both accounts use the same mint |
| 4 | `burn` | mint (writable), from (writable) | `amount:u64` | The source holder signs |
| 5 | `set_mint_authority` | mint (writable) | `new_authority:id` | The current mint authority is not 0³² and signs; new = 0³² permanently renounces authority |
| 6 | `init_metadata` | mint, metadata (writable) | `name:bytes(32)`, `symbol:bytes(10)`, `uri:bytes(200)` | The mint authority is not 0³² and signs; metadata authority := current mint authority |
| 7 | `update_metadata` | metadata (writable) | Same as above | The metadata authority is not 0³² and signs; replace all fields |
| 8 | `set_metadata_authority` | metadata (writable) | `new_authority:id` | Same as 5 |
| 9 | `approve` | holding (writable), allowance (writable) | `spender:id`, `expected:u64`, `amount:u64` | The holder signs. If the allowance account is not owned by this program—either absent or an ownerless account created by a deposit—create it from the seeds, require expected = 0, and increment holding `allowances`. Otherwise, the current allowance must equal expected, or return `ALLOWANCE_CHANGED`. New allowance can be 0 |
| 10 | `revoke` | holding (writable), allowance (writable) | `refund_to:id` | Allowance belongs to holding and the recorded holder signs; decrement holding `allowances`, close the allowance account, and pay its deposit to the recipient address |
| 11 | `transfer_from` | allowance (writable), from (writable), to (writable) | `amount:u64` | The delegate signs; allowance's holding account = from; allowance −= amount; the source and destination use the same mint |
| 12 | `burn_from` | allowance (writable), mint (writable), from (writable) | `amount:u64` | Same as 11; also reduce the supply |
| 13 | `close_account` | holding (writable) | `refund_to:id` | The holder signs; amount = 0 (otherwise `NOT_EMPTY`) and `allowances` = 0 (otherwise `ACTIVE_ALLOWANCES`); pay the deposit to the recipient address |

- The expected current allowance in `approve` implements compare-and-set. It prevents the ERC-20 front-running case in which a delegate spends N before an allowance changes from N to M, then spends M as well.
- Holders and delegates can be PDAs, with their owning programs proving signatures through CPI. Multisig and escrow use this mechanism to compose contracts.
- Anyone can transfer tokens into any holding account. A holding account cannot be closed while its amount is greater than 0. Programs that depend on closing a holding account must first transfer out its **entire** amount (see §4).

### 2.3 Events and errors

| Event (topic) | Fields |
|---|---|
| `mint` | `mint:id`, `to:id`, `amount:u64` |
| `transfer` | `from:id`, `to:id`, `amount:u64` (`transfer_from` also emits this event) |
| `burn` | `mint:id`, `from:id`, `amount:u64` (`burn_from` also emits this event) |
| `approve` | `account:id`, `spender:id`, `amount:u64` (the event emits the remaining allowance after `transfer_from`/`burn_from`; `revoke` emits 0) |
| `set_auth` | `target:id` (mint or metadata account), `new_authority:id` |
| `metadata` | `mint:id` |
| `close` | `account:id` |

| Error | Code |
|---|---|
| `RENOUNCED` | 100 — Authority has been renounced |
| `ALLOWANCE_CHANGED` | 101 — Current allowance differs from the expected value |
| `NOT_EMPTY` | 102 — Closing a nonempty holding account |
| `ACTIVE_ALLOWANCES` | 103 — Closing a holding account that still has active allowances |

## 3. Multisig vault

The vault is m-of-n, with at most 8 members. Members and threshold change only through a `config` proposal approved by the current threshold. Members approve a proposal in separate transactions; once the threshold is met, anyone can execute it.

### 3.1 Accounts

| Account | Seeds | Length | Layout |
|---|---|---|---|
| Vault | `"msig" ‖ creator ‖ tag(≤32)` | 84 + 32n | `'V'`@0 ‖ threshold:u8@1 ‖ n:u8@2 ‖ next sequence:u64@3 ‖ tag len:u8@11 + 32@12 ‖ creator:32@44 ‖ since:u64@76 ‖ members:32×n@84 |
| Proposal | `"prop" ‖ vault ‖ sequence:u64(8 bytes)` | 219 | `'P'`@0 ‖ vault:32@1 ‖ sequence:u64@33 ‖ proposer:32@41 ‖ refund_to:32@73 ‖ expiry height:u64@105 ‖ approval bitmap:u8@113 ‖ action:u8@114 ‖ program:32@115 ‖ from:32@147 ‖ to:32@179 ‖ amount:u64@211 |

- The creator is member 0 at creation and may later be removed. The vault stores creator and tag so it can sign as the vault PDA during execution.
- Proposals with sequence < `since` are stale: they cannot be approved or executed, and anyone can cancel them.
- Action 0 withdraws BOMX: `to` is the recipient address, `amount` is in atom, and `program`/`from` must be 0³².
- Action 1 transfers BRC-1 tokens: call `program`'s `transfer(from, to, amount)` through CPI, with the vault PDA signing as the source holder. The proposal records `program`, which is approved by enough members to meet the threshold. Clients must check that it is a known BRC-1 program ID.
- Action 2 changes the configuration: `from` is a member to remove or 0³², `to` is an address to add or 0³², at least one is set; `amount` is the new threshold; `program` must be 0³². `from` must be a member and `to` must not be. The result must have 1 ≤ threshold ≤ n ≤ 8. Replacing keeps the slot; removing moves the last member into the freed slot; adding appends. Execution resizes the vault (the vault balance must cover the new deposit) and sets `since` to the next sequence, so every pending proposal becomes stale.
- Arbitrary CPI is not supported because its attack surface is too large.

### 3.2 Instructions

| Tag | Instruction | Accounts | Arguments | Rules |
|---|---|---|---|---|
| 0 | `create` | vault (writable) | `tag:bytes(32)`, `threshold:u8`, `n:u8`, `members:array(256)` | Member 0 signs; 1 ≤ threshold ≤ n ≤ 8; members are distinct and ≠ 0³²; bytes of `members` from offset 32n onward must all be 0; deposit → vault |
| 1 | `deposit` | vault (writable) | – | Checks only that the account is a vault; BOMX comes from this call's deposit |
| 2 | `propose` | vault (writable), proposal (writable) | `proposer:id`, `refund_to:id`, `action:u8`, `program:id`, `from:id`, `to:id`, `amount:u64`, `expiry:u64` | The proposer is a member and signs; `refund_to` ≠ 0³²; amount > 0; expiry > current height; actions 0 and 1 require `to` ≠ 0³²; action 2 is checked as above; create the proposal PDA using the vault's current next sequence, then increment the sequence by 1; the proposer automatically approves; direct the deposit to the proposal |
| 3 | `approve` | vault, proposal (writable) | `member:id` | The member signs; not past expiry; not stale; the member has not already approved, otherwise return `ALREADY_APPROVED` |
| 4 | `unapprove` | vault, proposal (writable) | `member:id` | The member signs; not past expiry; not stale; the member has approved, otherwise return `NOT_APPROVED` |
| 5 | `execute` | vault (writable), proposal (writable); action 1 also requires program, from (writable), to (writable) | – | Current height ≤ expiry; not stale; approval count ≥ threshold, otherwise return `BELOW_THRESHOLD`; the additional account IDs match the proposal; execute the action, then close the proposal and pay its deposit to `refund_to` |
| 6 | `cancel` | vault, proposal (writable) | – | The proposer signs, or anyone can cancel when current height > expiry or the proposal is stale; close the proposal and pay its deposit to `refund_to` |

- “Not past expiry” means current height ≤ expiry height. A member is one of the first n entries in the vault's member list; otherwise, return `NOT_MEMBER`.
- The proposal must belong to the vault: its vault field equals the vault ID, and its ID equals the PDA derived from the sequence. Otherwise, return `WRONG_ACCOUNT`.
- The sequence only increases; closed proposal IDs are never recreated.
- After a withdrawal, the vault balance must remain at least equal to its storage deposit. Otherwise, the entire call fails at the executor's final check.
- Proposal rent is refunded to the explicit `refund_to` address rather than hardcoded to the proposer, allowing PDA members to propose safely.

### 3.3 Events and errors

| Event | Fields |
|---|---|
| `proposed` | `vault:id`, `seq:u64`, `proposer:id` |
| `approved` | `vault:id`, `seq:u64`, `member:id`, `approvals:u8` |
| `unapprov` | `vault:id`, `seq:u64`, `member:id`, `approvals:u8` |
| `executed` | `vault:id`, `seq:u64` |
| `canceled` | `vault:id`, `seq:u64` |

| Error | Code |
|---|---|
| `NOT_MEMBER` | 100 |
| `ALREADY_APPROVED` | 101 |
| `NOT_APPROVED` | 102 |
| `BELOW_THRESHOLD` | 103 |
| `STALE` | 104 — the proposal predates the last configuration change |

All expiry violations use the built-in error `BAD_TIMING` (8).

## 4. Escrow swaps

A maker locks BRC-1 token A in exchange for a specified amount of token B or BOMX. A taker fills the entire offer in one transaction; v1 does not support partial fills.

### 4.1 Accounts

| Account | Seeds | Length | Layout |
|---|---|---|---|
| Offer | `"offer" ‖ maker ‖ tag(≤32)` (this program) | 219 | `'O'`@0 ‖ maker:32@1 ‖ refund_to:32@33 ‖ token program:32@65 ‖ give mint:32@97 ‖ give amount:u64@129 ‖ want kind:u8@137 ‖ want mint:32@138 ‖ want amount:u64@170 ‖ expiry height:u64@178 ‖ tag len:u8@186 + 32@187 |
| Escrow holding | BRC-1 holding account `"acct" ‖ give_mint ‖ offer` (token program PDA) | 77 | BRC-1 §2.1, holder = offer |

- Want kind 0 means BOMX and requires want mint to be 0³²; 1 means token B under the same token program.
- Expiry height 0 means no expiry.
- The token program passed to `take`/`cancel` must equal the program recorded in the offer; otherwise, return `WRONG_ACCOUNT`. Substituting a no-op program would let every CPI succeed and close the offer, permanently locking the escrowed tokens.
- An offer trusts its recorded token program. The taker's client must verify that the token program is a known BRC-1 program ID, that the give mint and escrow holding account exist, and that the holding amount is at least the give amount.

### 4.2 Instructions

“Validate escrow holding” means that the account has ID `pda(token_program, "acct" ‖ give_mint ‖ offer)`, belongs to the token program, and has the BRC-1 holding layout with holder = offer. “Validate that the maker's holding account a belongs to mint m” means that a belongs to the token program, has the BRC-1 holding layout, and has mint = m and holder = maker.

| Tag | Instruction | Accounts | Arguments | Rules |
|---|---|---|---|---|
| 0 | `create` | offer (writable), token program, give mint, escrow holding (writable), maker source (writable) | `tag:bytes(32)`, `maker:id`, `refund_to:id`, `give_amount:u64`, `want_kind:u8`, `want_mint:id`, `want_amount:u64`, `expiry:u64` | The maker signs; `refund_to` ≠ 0³²; amounts > 0; expiry = 0 or > current height; create the offer PDA and direct the deposit to the offer, requiring at least `min_balance(219) + min_balance(77)` = 1,096,000 atom. If the escrow holding account does not exist, invoke `init_account(give_mint, escrow_holding; offer)` through CPI and transfer `min_balance(77)` from the offer to it. If it already belongs to the token program, validate and reuse it to prevent front-running creation. Invoke `transfer(maker_source, escrow_holding, give_amount)` through CPI with the inherited maker signature. Finally, withdraw the portion of the offer's balance above `min_balance(219)` to `refund_to`. Otherwise, when reusing an account, `take` would count its extra holding deposit as a BOMX payment |
| 1 | `take` | offer (writable), token program, escrow holding (writable), taker destination (writable); kind 1 also requires taker source (writable), maker destination (writable) | `give_amount:u64`, `want_amount:u64` | The terms the taker saw: want amount must equal the offer's, and the escrow holding must hold at least give amount, otherwise `TERMS_CHANGED`. Not past expiry. Kind 0: offer balance − `min_balance(219)` ≥ want amount; BOMX enters the offer through this call's deposit, otherwise `INSUFFICIENT`. Kind 1: validate that maker destination belongs to want mint, then invoke `transfer(taker_source, maker_destination, want_amount)` through CPI. Then settle as below |
| 2 | `cancel` | offer (writable), token program, escrow holding (writable), maker destination (writable) | – | The maker signs, or anyone can cancel if expiry ≠ 0 and current height > expiry; validate that maker destination belongs to give mint; settle to maker destination |

**Settlement**: `take` settles to taker destination; `cancel` settles to maker destination.

1. Validate escrow holding and read its **entire current amount** q, which must be at least give amount. Include tokens transferred in by others; otherwise, the holding account cannot be closed and the escrow remains locked.
2. Sign as the offer PDA and invoke `transfer(escrow_holding, destination, q)` through CPI.
3. Sign as the offer PDA and invoke `close_account(escrow_holding; refund_to)` through CPI, paying the deposit to `refund_to`.
4. Run `close_withdraw(refund_to)` on the offer, paying its entire balance to `refund_to`: the deposit, the kind 0 payment, and funds transferred in by others.

- The taker destination has no holder restriction; the taker chooses the receiving account. BRC-1 `transfer` enforces the requirement that both accounts use the same mint.
- Settlement deletes both the offer and the escrow holding account. The same maker and tag can create another offer.
- Deposit amounts such as `min_balance(219)` are compiled into escrow and Wrapped BOMX. Changing the rent parameters requires new program versions.

### 4.3 Events

| Event | Fields |
|---|---|
| `created` | `offer:id`, `maker:id`, `give_amount:u64`, `want_amount:u64` |
| `taken` | `offer:id`, `taker_dst:id`, `amount:u64` (the actual amount q transferred) |
| `canceled` | `offer:id`, `amount:u64` |

`TERMS_CHANGED` (100) — the offer differs from the terms passed to `take`. A maker can cancel and recreate an offer under the same ID; without this check a pending `take` would fill the new terms.

Other failures: invalid kinds or arguments use `BAD_ARGUMENT`; expired or unexpired timing violations use `BAD_TIMING`; account mismatches use `WRONG_ACCOUNT`; insufficient payment uses `INSUFFICIENT`.

## 5. Test requirements

Each contract has `Sandbox` tests for normal behavior and the attack cases below.

- BRC-1: transfer or burn by a non-holder; forged mint or holding accounts with a different owning program, incorrect length, or incorrect first byte; transfers across mints; excess `transfer_from`; mismatched `approve` expectation; minting and metadata changes after renouncing mint authority; closing a nonempty account; overflow; `transfer_from` after revocation.
- Multisig: proposals or approvals by non-members; duplicate approvals; execution below the threshold; execution or approval after expiry; a second execution after the proposal is closed; a proposal from another vault; thresholds 1/n and n/n; substituted additional accounts for action 1; withdrawals leaving the vault below its deposit; cancellation by anyone after expiry and by a non-proposer before expiry.
- Escrow: missing maker signature; an escrow holding account created in advance and reused; fills and cancellations after extra tokens are transferred into the escrow holding account; insufficient BOMX payment; maker destination replaced with another holder's account for kind 1; filling after expiry; cancellation by someone else before expiry; duplicate fills after the offer is deleted; the escrow holding account replaced with an account for another mint.
