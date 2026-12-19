# bombyx

Rust SDK for [Bombyx](https://bombyx.network): keys, payments, contract deployment and calls, receipts and events, node RPC and the explorer API.

```toml
[dependencies]
bombyx = "0.1"
```

The same crate is also published as `bombyx-sdk`.

## Connect

```rust,no_run
use bombyx::{Client, Explorer};

fn main() -> bombyx::Result<()> {
    let client = Client::public_devnet()?;
    println!("height {}", client.info()?.height);

    let stats = Explorer::public_devnet().stats()?;
    println!("{stats}");
    Ok(())
}
```

`Client::local` connects to a node's authenticated RPC with its cookie file, for example a local chain started with `reel node`. Each client signs for one network and refuses to connect to a node on another chain.

## Send BOMX

```rust,no_run
use bombyx::{Client, Network, keys};

fn main() -> bombyx::Result<()> {
    let client = Client::public_devnet()?;
    let key = keys::load("wallet.json", 0, "your password")?;
    let to = bombyx::address("dbx1q6y9gwzp43wwj8d4jn338flr0pdlfkq4aukjmtr82067y54xfk4hsw8nkza")?;
    let sent = client.send(&key, &to, bombyx::bomx("1.5")?)?;
    println!("confirmed in block {} at height {}", sent.block, sent.height);
    let _ = Network::DevnetPouw;
    Ok(())
}
```

Methods that send a transaction wait until it is in a block, so the next transaction from the same key can spend the change.

## Deploy and call a contract

```rust,no_run
use bombyx::contract::pda;
use bombyx::{Call, Client, keys};

fn main() -> bombyx::Result<()> {
    let client = Client::public_devnet()?;
    let key = keys::load("wallet.json", 0, "your password")?;
    let owner = keys::address(&key);

    let wasm = std::fs::read("target/wasm32v1-none/release/counter.wasm").expect("build the contract first");
    let deployed = client.deploy(&key, &wasm)?;
    let program = deployed.program;
    let idl = client.idl(&program)?.expect("the module carries an IDL");

    let counter = pda(&program, &[b"counter", owner.0.as_bytes()])?;
    let init = Call::builder(program, &idl, "init")
        .arg("owner", owner)
        .account("counter", counter)
        .deposit_min("counter", 40)?
        .build()?;
    client.call(&key, &init)?;

    let bump = Call::builder(program, &idl, "bump").arg("by", 5u64).account("counter", counter).build()?;
    let receipt = client.call(&key, &bump)?;
    for event in receipt.events(&idl) {
        println!("{} value={}", event.name, event.field("value").unwrap_or("?"));
    }
    Ok(())
}
```

Each call is simulated first to set its fuel limit. A call that would fail returns `Error::Rejected` with the exit code and the error name from the IDL, and nothing is sent.

## Modules

| Item | Purpose |
|---|---|
| `Client` | Node RPC: chain info, balances, accounts, payments, deployment, calls, simulation, receipts |
| `keys` | Recovery phrases, wallet files and the public test accounts of a local chain |
| `contract` | IDL, call builder, account addresses (PDAs), storage deposits, event decoding |
| `Explorer` | Indexed blocks, transactions, addresses, contracts and tokens |

## License

Apache-2.0
