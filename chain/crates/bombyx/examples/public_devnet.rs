use bombyx::{Client, Explorer, explorer::Page};

fn main() -> bombyx::Result<()> {
    let client = Client::public_devnet()?;
    let info = client.info()?;
    println!("node {} height {} final {}", info.network, info.height, info.final_height);

    let explorer = Explorer::public_devnet();
    println!("explorer height {}", explorer.stats()?["height"]);

    let blocks = explorer.blocks(&Page { limit: Some(1), before: None })?;
    let id = blocks[0]["id"].as_str().unwrap_or_default().to_string();
    let block = explorer.block(&id)?.unwrap_or_default();
    println!("block {} at height {} has {} transactions", &id[..16], block["height"], block["txs"]);
    Ok(())
}
