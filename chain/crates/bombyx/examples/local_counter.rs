use bombyx::contract::pda;
use bombyx::{Call, Client, Error, LOCAL_RPC, Network, keys};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(wasm), Some(cookie)) = (args.next(), args.next()) else {
        return Err("usage: local_counter <counter.wasm> <reel node cookie file>".into());
    };
    let client = Client::local(LOCAL_RPC, &cookie, Network::Devnet)?;
    let owner = keys::dev(0)?;
    let stranger = keys::dev(1)?;
    let owner_id = keys::address(&owner);

    let deployed = client.deploy(&owner, &std::fs::read(&wasm)?)?;
    let program = deployed.program;
    let idl = client.idl(&program)?.ok_or("program has no IDL")?;
    println!("deployed {program} idl {}", deployed.idl.is_some());

    let counter = pda(&program, &[b"counter", owner_id.0.as_bytes()])?;
    let init = Call::builder(program, &idl, "init").arg("owner", owner_id).account("counter", counter).deposit_min("counter", 40)?.build()?;
    client.call(&owner, &init)?;

    let bump = Call::builder(program, &idl, "bump").arg("by", 5u64).account("counter", counter).build()?;
    let receipt = client.call(&owner, &bump)?;
    for event in receipt.events(&idl) {
        println!("event {} value={}", event.name, event.field("value").unwrap_or("?"));
    }
    let value = |c: &Client| -> bombyx::Result<u64> {
        let data = c.account(&counter)?.map(|a| a.data).unwrap_or_default();
        Ok(data.get(32..40).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap_or_default())))
    };
    println!("counter value={}", value(&client)?);

    match client.call(&stranger, &bump) {
        Err(Error::Rejected { exit_code, name, .. }) => println!("rejected exit_code={exit_code} name={}", name.unwrap_or_default()),
        other => return Err(format!("expected a rejected simulation, got {other:?}").into()),
    }
    match client.call(&stranger, &bump.clone().with_fuel(1_000_000)) {
        Err(Error::Failed { receipt, name }) => {
            println!("failed on chain exit_code={} name={} ok={}", receipt.exit_code, name.unwrap_or_default(), receipt.ok)
        }
        other => return Err(format!("expected a failed call, got {other:?}").into()),
    }
    println!("counter value after failures={}", value(&client)?);

    let fresh = keys::generate(Network::Devnet)?;
    let to = keys::address(&fresh.keypair);
    let sent = client.send(&keys::dev(2)?, &to, bombyx::bomx("1.5")?)?;
    println!("sent at height {} balance={}", sent.height, client.balance(&to)?);
    Ok(())
}
