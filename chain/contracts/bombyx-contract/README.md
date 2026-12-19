# bombyx-contract

Write [Bombyx](https://bombyx.network) smart contracts in Rust. Contracts compile to WebAssembly (`wasm32v1-none`) and run on every Bombyx node.

Write a program as a `#[program]` module: every `pub fn` is an instruction, `#[derive(Accounts)]` checks the accounts it receives, and `#[state]` structs are the account data. The macros generate the entry point and the interface description (IDL). The crate is `no_std`.

Create a project with [Reel](https://crates.io/crates/bombyx-reel):

```sh
reel init counter
cd counter
reel test
```

The generated project depends on this crate and on [`bombyx-contract-test`](https://crates.io/crates/bombyx-contract-test) for sandbox tests:

```toml
[dependencies]
bombyx-contract = "0.3"

[dev-dependencies]
bombyx-contract-test = "0.3"
```

```rust,ignore
#![cfg_attr(target_arch = "wasm32", no_std)]

use bombyx_contract::prelude::*;

#[program]
pub mod counter {
    use super::*;

    pub fn bump(_ctx: &Ctx, accounts: &mut Bump, by: u64) -> Result {
        let counter = &mut accounts.counter;
        counter.value = counter.value.checked_add(by).ok_or(Error::OVERFLOW)?;
        Ok(())
    }
}

#[state]
pub struct Counter {
    pub owner: Id,
    pub value: u64,
}

#[derive(Accounts)]
pub struct Bump {
    #[account(mut, signed_by = owner)]
    pub counter: Account<Counter>,
}
```

Guides, tutorials and the full reference are on the [developer site](https://developers.bombyx.network).

## License

Apache-2.0
