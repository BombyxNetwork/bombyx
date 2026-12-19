# bombyx-contract

Write [Bombyx](https://bombyx.network) smart contracts in Rust. Contracts compile to WebAssembly (`wasm32v1-none`) and run on every Bombyx node.

The crate provides the `instructions!` macro, which declares instructions, events and errors and generates the entry point and the interface description (IDL), plus account handles, program-derived addresses, cross-program calls and byte codecs. It is `no_std`.

Create a project with [Reel](https://crates.io/crates/bombyx-reel):

```sh
reel init counter
cd counter
reel test
```

The generated project depends on this crate and on [`bombyx-contract-test`](https://crates.io/crates/bombyx-contract-test) for sandbox tests:

```toml
[dependencies]
bombyx-contract = "0.1"

[dev-dependencies]
bombyx-contract-test = "0.1"
```

```rust,ignore
#![cfg_attr(target_arch = "wasm32", no_std)]

use bombyx_contract::{Acc, Ctx, Error, Id, Result, instructions, require};

instructions! {
    instructions {
        0 => init(counter: mut; owner: id);
        1 => bump(counter: mut; by: u64);
    }
    events {
        bumped(counter: id, value: u64);
    }
    errors {
        NOT_OWNER = 0;
    }
}
```

Guides, tutorials and the full reference are on the [developer site](https://developers.bombyx.network).

## License

Apache-2.0
