//! Read-only client for the explorer API, which indexes blocks, transactions, addresses, contracts and tokens.
//!
//! Responses are returned as JSON values with the fields described in the explorer API reference.

use std::time::Duration;

use serde_json::Value;

use crate::{Error, Result};

const MAX_RESPONSE: u64 = 16 * 1024 * 1024;

/// An explorer API endpoint, such as [`PUBLIC_DEVNET_EXPLORER`](crate::PUBLIC_DEVNET_EXPLORER).
#[derive(Clone, Debug)]
pub struct Explorer {
    base: String,
    agent: ureq::Agent,
}

/// Paging for list endpoints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Page {
    /// Maximum number of items.
    pub limit: Option<u32>,
    /// Cursor returned by the previous page.
    pub before: Option<String>,
}

impl Explorer {
    /// Creates a client for the explorer at `base`, for example `https://explorer-api.devnet.bombyx.network`.
    pub fn new(base: &str) -> Self {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        Self { base: base.trim_end_matches('/').to_string(), agent }
    }

    /// The public devnet explorer.
    pub fn public_devnet() -> Self {
        Self::new(crate::PUBLIC_DEVNET_EXPLORER)
    }

    fn get(&self, path: &str, query: &[(&str, String)]) -> Result<Option<Value>> {
        let mut req = self.agent.get(format!("{}{path}", self.base));
        for (k, v) in query {
            req = req.query(*k, v);
        }
        let mut r = req.call().map_err(|e| Error::Network(format!("explorer {path}: {e}")))?;
        let status = r.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        let body = r.body_mut().with_config().limit(MAX_RESPONSE).read_to_vec()
            .map_err(|e| Error::Network(format!("explorer {path}: {e}")))?;
        if !(200..300).contains(&status) {
            let msg = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v["error"].as_str().map(str::to_string)).unwrap_or_default();
            return Err(Error::Network(format!("explorer {path}: HTTP {status} {msg}").trim_end().to_string()));
        }
        serde_json::from_slice(&body).map(Some).map_err(|e| Error::Network(format!("explorer {path}: {e}")))
    }

    fn found(&self, path: &str, query: &[(&str, String)]) -> Result<Value> {
        self.get(path, query)?.ok_or_else(|| Error::Network(format!("explorer {path}: not found")))
    }

    fn page(p: &Page) -> Vec<(&'static str, String)> {
        let mut q = Vec::new();
        if let Some(l) = p.limit {
            q.push(("limit", l.to_string()));
        }
        if let Some(b) = &p.before {
            q.push(("before", b.clone()));
        }
        q
    }

    /// Chain height, supply and indexer status.
    pub fn stats(&self) -> Result<Value> {
        self.found("/api/stats", &[])
    }

    /// Recent blocks, newest first.
    pub fn blocks(&self, page: &Page) -> Result<Value> {
        self.found("/api/blocks", &Self::page(page))
    }

    /// A block by height or ID.
    pub fn block(&self, height_or_id: &str) -> Result<Option<Value>> {
        self.get(&format!("/api/block/{}", seg(height_or_id)), &[])
    }

    /// A transaction by ID.
    pub fn tx(&self, txid: &str) -> Result<Option<Value>> {
        self.get(&format!("/api/tx/{}", seg(txid)), &[])
    }

    /// An address: balance and transaction history.
    pub fn address(&self, address: &str, page: &Page) -> Result<Option<Value>> {
        self.get(&format!("/api/address/{}", seg(address)), &Self::page(page))
    }

    /// A contract account or program.
    pub fn account(&self, id: &str) -> Result<Option<Value>> {
        self.get(&format!("/api/account/{}", seg(id)), &[])
    }

    /// An AI service order.
    pub fn order(&self, id: &str) -> Result<Option<Value>> {
        self.get(&format!("/api/order/{}", seg(id)), &[])
    }

    /// Transactions waiting in the mempool.
    pub fn mempool(&self, limit: Option<u32>) -> Result<Value> {
        self.found("/api/mempool", &limit.map(|l| vec![("limit", l.to_string())]).unwrap_or_default())
    }

    /// Finds a block, transaction, address, account or order from free text.
    pub fn search(&self, q: &str) -> Result<Option<Value>> {
        self.get("/api/search", &[("q", q.to_string())])
    }

    /// Any other `GET` endpoint of the explorer API, such as `/api/tokens`.
    pub fn request(&self, path: &str, query: &[(&str, String)]) -> Result<Option<Value>> {
        if !path.starts_with('/') {
            return Err(Error::Invalid("explorer path must start with /".into()));
        }
        self.get(path, query)
    }
}

fn seg(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}
