# bombyx-reel

Reel builds, tests and deploys [Bombyx](https://bombyx.network) smart contracts, and runs a local chain with funded test accounts.

```sh
cargo install bombyx-reel
reel init counter
cd counter
reel test
reel node          # in a second terminal
reel deploy
reel call counter init owner='$signer' --deposit counter:min:40
reel call counter bump by=5
```

Contracts are written with [`bombyx-contract`](https://crates.io/crates/bombyx-contract). Building needs Rust and the `wasm32v1-none` target. Prebuilt binaries and the full guide are on the [developer site](https://developers.bombyx.network).

## License

Apache-2.0
