use bombyx_crypto::Address;
use bombyx_tx::ChainId;
use bombyx_wallet::Result;
use bombyx_wallet::{parse_address_hex, parse_hash};

pub use bombyx_wallet::http::{Client, Endpoint, Response, http};

pub struct Info {
    pub gateway: Address,
    pub chain: ChainId,
    pub manifests: Vec<bombyx_primitives::Hash48>,
}

pub fn info(addr: impl Into<Endpoint>) -> Result<Info> {
    let (resp, peer) = bombyx_wallet::http::http_peer(addr, "GET", "/v1/info", &[], b"")?;
    let v = resp.json()?;
    let s = |k: &str| v.get(k).and_then(serde_json::Value::as_str).ok_or_else(|| format!("info: missing {k}"));
    let manifests = v
        .get("manifests")
        .and_then(serde_json::Value::as_array)
        .ok_or("info: missing manifests")?
        .iter()
        .map(|m| parse_hash(m.as_str().unwrap_or("")))
        .collect::<Result<_>>()?;
    let gateway = parse_address_hex(s("gateway")?)?;
    if let Some(p) = peer
        && p != gateway
    {
        return Err(format!("gateway channel identity {} does not match /v1/info gateway {}", p.0, gateway.0));
    }
    Ok(Info { gateway, chain: ChainId(parse_hash(s("chain_id")?)?), manifests })
}

