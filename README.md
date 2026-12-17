# Bombyx

Bombyx is a proof-of-useful-work blockchain for AI inference. Customers fund orders in BOMX, providers earn from metered work, and arbitrators resolve disputes. The protocol uses ML-DSA-87 signatures and ML-KEM-768 for transport key establishment.

This repository contains the node, consensus rules, native orders, smart contract SDK and the command-line tools. See the [Rust workspace](chain/) for crates, build commands and local network scripts.

## Install

[Releases](https://github.com/BombyxNetwork/bombyx/releases) include `reel`, `bombyxd`, `bombyx-wallet` and `bombyx-client` for Apple silicon Macs and x86-64 or ARM64 Linux. Download `install.sh` from a release and pass it the release tag.

```sh
sh install.sh v0.1.0
```

## Build from source

Install Git and Rust 1.85 or later, then build the node and inspect its commands.

```sh
git clone https://github.com/BombyxNetwork/bombyx.git
cd bombyx/chain
cargo build --release -p bombyxd
./target/release/bombyxd --help
```

Follow the [quickstart](https://docs.bombyx.network/guides/quickstart) to run a local network, create a wallet and send a transaction.

## Choose a workflow

| Goal | Guide | Source |
| --- | --- | --- |
| Run a node | [Node operations](https://docs.bombyx.network/guides/node-operations) | [Rust workspace](chain/) |
| Mine | [Mining](https://docs.bombyx.network/guides/mining) | [mining](https://github.com/BombyxNetwork/mining) |
| Request inference | [Customer guide](https://docs.bombyx.network/guides/ai-service-customer) | [compute](https://github.com/BombyxNetwork/compute) |
| Serve orders | [Provider guide](https://docs.bombyx.network/guides/ai-service-provider) | [Gateway](chain/crates/bombyx-gateway/) · [mining](https://github.com/BombyxNetwork/mining) |
| Review disputes | [Arbitrator guide](https://docs.bombyx.network/guides/arbitrator) | [Orders](chain/crates/bombyx-orders/) |
| Write a contract | [Contract quickstart](https://docs.bombyx.network/guides/contract-quickstart) | [Reel](chain/crates/bombyx-reel/) · [Contracts](chain/contracts/) |
| Integrate an app | [SDK guide](https://docs.bombyx.network/guides/sdk) | [sdk](https://github.com/BombyxNetwork/sdk) |
| Hold BOMX | [Wallet](https://docs.bombyx.network/guides/wallet) | [wallet](https://github.com/BombyxNetwork/wallet) |

The [whitepaper](docs/whitepaper/bombyx-whitepaper.pdf) describes the design. Its LaTeX source is in [docs/whitepaper](docs/whitepaper/).

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md) for checks and [SECURITY.md](SECURITY.md) for private reporting.

## License

Licensed under the [Apache License 2.0](LICENSE).
