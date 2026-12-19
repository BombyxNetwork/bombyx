<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/logo-dark.svg">
  <img src="assets/readme/logo-light.svg" width="96" height="96" alt="Bombyx logo">
</picture>

<h1>Bombyx</h1>

**A post-quantum proof-of-useful-work blockchain for AI inference.**

[![Release](https://img.shields.io/github/v/release/BombyxNetwork/bombyx?color=6d4cf5)](https://github.com/BombyxNetwork/bombyx/releases/latest) [![crates.io](https://img.shields.io/crates/v/bombyxd.svg?label=crates.io)](https://crates.io/crates/bombyxd) [![docs.rs](https://img.shields.io/docsrs/bombyx-contract?label=docs.rs)](https://docs.rs/bombyx-contract) [![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-b7410e.svg)](chain/Cargo.toml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[**Website**](https://bombyx.network) · [**Documentation**](https://docs.bombyx.network) · [Developers](https://developers.bombyx.network) · [Whitepaper](docs/whitepaper/bombyx-whitepaper.pdf) · [Releases](https://github.com/BombyxNetwork/bombyx/releases)

</div>

## Why Bombyx

<table>
<tr><td width="50%" valign="top"><b>Useful work secures the chain</b><br>Miners prove verifiable matrix work, and the same work serves AI inference.</td><td width="50%" valign="top"><b>Post-quantum from genesis</b><br>Every signature is ML-DSA-87; transport keys use ML-KEM-768.</td></tr>
<tr><td width="50%" valign="top"><b>Inference as a native order</b><br>Customers fund orders in BOMX, providers earn from metered results and arbitrators resolve disputes, all enforced by consensus.</td><td width="50%" valign="top"><b>Contracts in Rust</b><br>Write programs with <code>bombyx-contract</code> macros, test them in a sandbox and deploy with <code>reel</code>.</td></tr>
</table>

## Get started

<table>
<tr><th width="50%">Install the tools</th><th width="50%">Create a contract</th></tr>
<tr><td valign="top">

```sh
curl -LO https://github.com/BombyxNetwork/\
bombyx/releases/latest/download/install.sh
sh install.sh v0.2.0
```

Installs `reel`, `bombyxd`, `bombyx-wallet` and `bombyx-client` for Apple silicon Macs and x86-64 or ARM64 Linux.

</td><td valign="top">

```sh
reel init counter && cd counter
reel test
reel node      # in a second terminal
reel deploy
```

Follow the [quickstart](https://docs.bombyx.network/guides/quickstart) or the [contract quickstart](https://docs.bombyx.network/guides/contract-quickstart).

</td></tr>
</table>

## Write a contract

```rust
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

## Crates

| Crate | | Contents |
| --- | --- | --- |
| [`bombyx-contract`](https://crates.io/crates/bombyx-contract) | [![](https://img.shields.io/crates/v/bombyx-contract.svg?label=)](https://crates.io/crates/bombyx-contract) | Contract SDK and macros |
| [`bombyx-contract-test`](https://crates.io/crates/bombyx-contract-test) | [![](https://img.shields.io/crates/v/bombyx-contract-test.svg?label=)](https://crates.io/crates/bombyx-contract-test) | Sandbox for contract tests |
| [`bombyx-reel`](https://crates.io/crates/bombyx-reel) | [![](https://img.shields.io/crates/v/bombyx-reel.svg?label=)](https://crates.io/crates/bombyx-reel) | `reel` contract tool |
| [`bombyx`](https://crates.io/crates/bombyx) | [![](https://img.shields.io/crates/v/bombyx.svg?label=)](https://crates.io/crates/bombyx) | Rust SDK, also published as `bombyx-sdk` |
| [`bombyxd`](https://crates.io/crates/bombyxd) | [![](https://img.shields.io/crates/v/bombyxd.svg?label=)](https://crates.io/crates/bombyxd) | Node and command-line tools |
| [`bombyx-client`](https://crates.io/crates/bombyx-client) | [![](https://img.shields.io/crates/v/bombyx-client.svg?label=)](https://crates.io/crates/bombyx-client) | Local OpenAI Batch compatible bridge for inference orders |
| [`bombyx-consensus`](https://crates.io/crates/bombyx-consensus) | [![](https://img.shields.io/crates/v/bombyx-consensus.svg?label=)](https://crates.io/crates/bombyx-consensus) | Blocks, headers and block checks |
| [`bombyx-orders`](https://crates.io/crates/bombyx-orders) | [![](https://img.shields.io/crates/v/bombyx-orders.svg?label=)](https://crates.io/crates/bombyx-orders) | Order escrow, bonds and fee splits |
| [`bombyx-crypto`](https://crates.io/crates/bombyx-crypto) | [![](https://img.shields.io/crates/v/bombyx-crypto.svg?label=)](https://crates.io/crates/bombyx-crypto) | ML-DSA-87 signatures, spending policies and addresses |

All crates are in the [Rust workspace](chain/).

## Choose a workflow

| Goal | Guide | Source |
| --- | --- | --- |
| Run a node | [Node operations](https://docs.bombyx.network/guides/node-operations) | [Rust workspace](chain/) |
| Mine | [Mining](https://docs.bombyx.network/guides/mining) | [mining](https://github.com/BombyxNetwork/mining) |
| Request inference | [Customer guide](https://docs.bombyx.network/guides/ai-service-customer) | [compute](https://github.com/BombyxNetwork/compute) |
| Serve orders | [Provider guide](https://docs.bombyx.network/guides/ai-service-provider) | [Gateway](chain/crates/bombyx-gateway/) · [mining](https://github.com/BombyxNetwork/mining) |
| Review disputes | [Arbitrator guide](https://docs.bombyx.network/guides/arbitrator) | [Orders](chain/crates/bombyx-orders/) |
| Integrate an app | [SDK guide](https://docs.bombyx.network/guides/sdk) | [sdk](https://github.com/BombyxNetwork/sdk) |
| Hold BOMX | [Wallet](https://docs.bombyx.network/guides/wallet) | [wallet](https://github.com/BombyxNetwork/wallet) |

## Build from source

```sh
git clone https://github.com/BombyxNetwork/bombyx.git
cd bombyx/chain
cargo build --release -p bombyxd
```

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License 2.0](LICENSE).
