# bombyx-sdk

The Rust SDK for [Bombyx](https://bombyx.network), also published as [`bombyx`](https://crates.io/crates/bombyx). This crate re-exports `bombyx` unchanged, so either name works:

```toml
[dependencies]
bombyx-sdk = "0.1"
```

```rust,no_run
fn main() -> bombyx_sdk::Result<()> {
    let client = bombyx_sdk::Client::public_devnet()?;
    println!("height {}", client.info()?.height);
    Ok(())
}
```

See the [`bombyx` documentation](https://docs.rs/bombyx) for keys, payments, contracts and the explorer API.
