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
    let v = http(addr, "GET", "/v1/info", &[], b"")?.json()?;
    let s = |k: &str| v.get(k).and_then(serde_json::Value::as_str).ok_or_else(|| format!("info: missing {k}"));
    let manifests = v
        .get("manifests")
        .and_then(serde_json::Value::as_array)
        .ok_or("info: missing manifests")?
        .iter()
        .map(|m| parse_hash(m.as_str().unwrap_or("")))
        .collect::<Result<_>>()?;
    Ok(Info { gateway: parse_address_hex(s("gateway")?)?, chain: ChainId(parse_hash(s("chain_id")?)?), manifests })
}

