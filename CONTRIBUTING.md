# Contributing to Bombyx

Start with a small change that can be tested independently. Check the relevant [specification](docs/en/specs/) and existing tests first. For protocol changes, describe compatibility, deployment order and rollback before implementation.

## Check your change

Run the checks for the component you changed.

| Component | Checks |
| --- | --- |
| Rust node | From `chain/`, run `cargo test -p bombyxd` or substitute the affected crate. Run `cargo test --workspace` for changes shared across crates. |
| Smart contracts | Install the `wasm32v1-none` target and follow the [contract guide](https://github.com/BombyxNetwork/docs/blob/main/docs/en/guides/contract-quickstart.md). |
| SDKs | Follow the [TypeScript](https://github.com/BombyxNetwork/sdk/blob/main/ts/README.md) or [Python](https://github.com/BombyxNetwork/sdk/blob/main/python/README.md) package instructions. Preserve public API docs and check shared test vectors. |
| Web applications | Run `npm ci` and `npm run build` in each affected application. Check narrow and wide layouts, empty results and failures. |
| Documentation | Update [English](https://github.com/BombyxNetwork/docs/tree/main/docs/en) first, synchronize [Chinese](https://github.com/BombyxNetwork/docs/tree/main/docs/guides) sources for `/zh` and build the [docs site](https://github.com/BombyxNetwork/docs/tree/main/docs-site). |

Use disposable local data for tests. Keep amounts in integer atoms throughout calculation and serialization. Include boundary cases for changes to addresses, transaction IDs or contract data. Never include real wallet material, credentials or local configuration in fixtures or logs.

## Submit for review

Keep unrelated edits in separate commits. Explain the behavior change, list the checks you ran and call out any checks you could not run. Add screenshots for visible changes and remove private information from them. Preserve applicable copyright notices and check the package license before contributing third-party code.

Report potential vulnerabilities through the [private reporting process](SECURITY.md).
