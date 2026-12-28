# Bombyx L2 Fuzz Harness

Five fuzz targets covering untrusted network, consensus, VM, and RPC boundaries:

- `tx`: `Transaction::decode` (with canonical `encode()` round-trip, `txid`, `wtxid`), `OrderAction::from_bytes`, `PublicData::parse`, `PlainShare::decode`
- `block`: `Block::decode`, `SignedTBlock::decode`, `CompactTBlock::decode`, `MEntry::decode_mined`, `Vote`/`FinalProof`/`Evidence` (all with round-trip assertions)
- `p2p`: `Message::decode` (round-trip), `AddrBook::decode`
- `vm`: `validate_code` + bounded `execute` (`gas_limit = 200_000`, asserting `gas_used <= gas_limit`), `Account::decode`, `Meta::decode`, `LoaderIx::decode`
- `rpc`: `bombyxd::rpc::handle_http_payload` against a live in-memory `Service`

## Stable-Rust Mutation Fuzzer

```sh
cd chain/fuzz
cargo test
cargo run --release -- --target all --iters 200000
```

## 24h libFuzzer Campaign (Linux nightly + `cargo-fuzz`)

For P3 L2 (`>= 24 h` per target with coverage-guided libFuzzer + ASan):

```sh
rustup toolchain install nightly
cargo install cargo-fuzz
cd chain/fuzz/libfuzzer
for t in tx block p2p vm rpc; do
  cargo +nightly fuzz run "$t" -- -max_total_time=86400 -max_len=65536
done
```
