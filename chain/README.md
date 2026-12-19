# Bombyx chain

Bombyx is a post-quantum blockchain (ML-DSA-87 signatures, ML-KEM-768 transport) secured by proof of useful work. It has native AI inference orders (escrow, metered receipts, disputes, and arbitration) and Rust/Wasm smart contracts. This directory is its Rust workspace.

## Where to start

| Task | Guide |
|---|---|
| Run a local network | [Quickstart](https://github.com/BombyxNetwork/docs/blob/main/docs/en/guides/quickstart.md) |
| Run a node and use JSON-RPC | [Node operations](https://github.com/BombyxNetwork/docs/blob/main/docs/en/guides/node-operations.md) |
| Use the wallet and the browser wallet | [Wallet](https://github.com/BombyxNetwork/docs/blob/main/docs/en/guides/wallet.md) |
| Mine | [Mining](https://github.com/BombyxNetwork/docs/blob/main/docs/en/guides/mining.md) |
| Write a contract | [Contract quickstart](https://github.com/BombyxNetwork/docs/blob/main/docs/en/guides/contract-quickstart.md) |
| Buy AI inference | [AI service: customer](https://github.com/BombyxNetwork/docs/blob/main/docs/en/guides/ai-service-customer.md) |
| Sell AI inference | [AI service: provider](https://github.com/BombyxNetwork/docs/blob/main/docs/en/guides/ai-service-provider.md) |
| Arbitrate disputes | [Arbitrator](https://github.com/BombyxNetwork/docs/blob/main/docs/en/guides/arbitrator.md) |
| Use the TypeScript or Python SDK | [SDK](https://github.com/BombyxNetwork/docs/blob/main/docs/en/guides/sdk.md) |
| Interface specifications | [`docs/en/specs/`](../docs/en/specs/) |

## Repository layout

| Directory | Contents |
|---|---|
| `chain/` | This Rust workspace: node, wallet, gateway, client bridge, prover, pool, contract executor |
| `chain/contracts/` | Contract SDK (`bombyx-contract`), examples, and standard contracts (separate workspace, target `wasm32v1-none`) |
| `chain/scripts/` | Local network scripts |
| `chain/vectors/` | Canonical test vectors for independent implementations |
| `docs/en/specs/` | Interface specifications |
| `docs/whitepaper/` | Whitepaper source and PDF |

The PoUW node, miner and inference worker are in [mining](https://github.com/BombyxNetwork/mining), the TypeScript and Python SDKs in [sdk](https://github.com/BombyxNetwork/sdk), the wallet in [wallet](https://github.com/BombyxNetwork/wallet) and the documentation in [docs](https://github.com/BombyxNetwork/docs).

## Crates

| Crate | Contents |
|---|---|
| `bombyx-primitives` | Domain-separated SHA-384 and SHA-256, amounts in integer atoms, issuance schedule, ASERT difficulty, cumulative work |
| `bombyx-crypto` | ML-DSA-87 (hedged signing, strict encoding), spending policies, addresses and Bech32m text format |
| `bombyx-tx` | Canonical encoding, transactions (Transfer, Order, Deploy, Call), signature digests, txids |
| `bombyx-consensus` | Block header, block ID, work certificates and verification, network parameters, genesis |
| `bombyx-pouw` | Consensus binding of PoUW work certificates |
| `bombyx-orders` | Order escrow and bond state transitions and fee splits |
| `bombyx-vm` | wasmi contract executor, fuel metering, host functions |
| `bombyx-chain` | redb storage, contextual validation, chain selection and atomic reorgs, contract state, pruning |
| `bombyx-channel` | ML-KEM-768 encrypted transport for P2P and service connections |
| `bombyx-net` | P2P networking, mempool, peer discovery |
| `bombyx-wallet` | Wallet library: HD derivation, keystore, coin selection, order authorizations, request signing, node RPC client |
| `bombyxd` | Node and CLI (`run`, `rpc`, `wallet`, `order`, `contract`), JSON-RPC v2 server, `wallet serve` |
| `bombyx-prover` / `bombyx-pool` | Standalone prover / mining pool (PPLNS, payouts) |
| `bombyx-gateway` | Task gateway and provider tools, binary `bombyx-gw` (`serve`, `provider work`, `provider status-serve`) |
| `bombyx-client` | Client bridge `bombyx-client`: local OpenAI Batch compatible API |
| `bombyx-reel` | Contract tool `reel`: create, test, deploy and call contracts |
| `bombyx` / `bombyx-sdk` | Rust SDK: keys, payments, contract deployment and calls, receipts and events, explorer API |
| `bombyx-contract-test` | Contract test framework (`Sandbox`, running the same executor as the node) |
| `bombyx-contract-tests` | Tests for the example contracts |

## Build and test

You need a Rust toolchain with edition 2024 support. To write contracts, also run `rustup target add wasm32v1-none`.

```bash
cd chain
cargo build --release -p bombyxd -p bombyx-gateway -p bombyx-client
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The binaries `bombyxd`, `bombyx-gw`, and `bombyx-client` are written to `chain/target/release/`.

Workspace rules: no `unsafe`; no floating-point arithmetic (enforced by clippy); all amounts are integer atoms (1 BOMX = 10^8 atoms) with checked overflow; every consensus or serialization change comes with canonical test vectors.

## PoUW node

The PoUW node links the upstream zk-pow proof library and is built in containers from the [mining](https://github.com/BombyxNetwork/mining) repository. `bombyx-pouw` binds its certificates to consensus without depending on that library.

## Local network scripts

Each script in `chain/scripts/` starts a local network, checks the results, and stops its processes on exit. Run them from `chain/`:

```bash
bash scripts/devnet3.sh            # three-node sync and transfers
bash scripts/devnet-pool.sh        # pool accounting and payouts
bash scripts/devnet-gateway.sh     # orders, gateway, provider
bash scripts/devnet-wallet.sh      # wallet
bash scripts/devnet-multisig.sh    # 2-of-3 multisig
```
