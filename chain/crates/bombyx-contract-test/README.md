# bombyx-contract-test

Sandbox tests for [Bombyx](https://bombyx.network) contracts. `Sandbox` deploys and calls contracts with the same executor and fuel rules as a node, entirely in memory, so tests can check balances, events, fuel and rejected calls before anything is deployed.

```toml
[dev-dependencies]
bombyx-contract-test = "0.1"
```

Projects created with `reel init` include sandbox tests in `tests/sandbox.rs`; run them with `reel test`. See the [testing guide](https://developers.bombyx.network/testing).

## License

Apache-2.0
