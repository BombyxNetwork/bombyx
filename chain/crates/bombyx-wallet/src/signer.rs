use std::time::{Duration, Instant};

use bombyx_crypto::{Address, Keypair};
use bombyx_primitives::{Hash32, Hash48};
use bombyx_tx::{Authorization, ChainId, OrderAction, OrderTerms, Transaction};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::auth::{AuthFile, AuthRequest};
use crate::http::{Endpoint, http};
use crate::open::Draft;
use crate::rpc::Rpc;
use crate::service::{Request, body_hash, request_digest};
use crate::{Result, address_of, parse_address_hex};

pub const APPROVAL_WAIT: Duration = Duration::from_secs(600);

pub enum Signer {
    Local(Keypair),
    Wallet(WalletLink),
}

impl From<Keypair> for Signer {
    fn from(k: Keypair) -> Self {
        Self::Local(k)
    }
}

#[derive(Clone)]
pub struct WalletLink {
    pub addr: std::net::SocketAddr,
    token: std::sync::Arc<Zeroizing<String>>,
    pub address: Address,
    pub gateway: Address,
    pub network: String,
}

impl WalletLink {
    pub fn connect(addr: std::net::SocketAddr, token: &str) -> Result<Self> {
        if !addr.ip().is_loopback() {
            return Err("wallet address must be a loopback address".into());
        }
        let mut l = Self { addr, token: std::sync::Arc::new(Zeroizing::new(token.trim().to_string())), address: Address(Hash32::ZERO), gateway: Address(Hash32::ZERO), network: String::new() };
        let v = l.call("GET", "/api/bridge/info", None)?.1;
        let s = |k: &str| v.get(k).and_then(Value::as_str).ok_or_else(|| format!("wallet info: missing {k}"));
        l.address = parse_address_hex(s("address")?)?;
        l.gateway = parse_address_hex(s("gateway")?)?;
        l.network = s("network")?.to_string();
        Ok(l)
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<(u16, Value)> {
        let b = body.map(|v| v.to_string().into_bytes()).unwrap_or_default();
        let mut hdrs = vec![("Authorization", format!("Bearer {}", self.token.as_str()))];
        if method == "POST" {
            hdrs.push(("Content-Type", "application/json".into()));
        }
        let r = http(Endpoint::Plain(self.addr), method, path, &hdrs, &b)?;
        let v: Value = serde_json::from_slice(&r.body).map_err(|e| format!("wallet {path}: bad reply: {e}"))?;
        if !(200..300).contains(&r.status) {
            let msg = v.get("error").and_then(Value::as_str).unwrap_or("error");
            return Err(format!("wallet {path}: {} {msg}", r.status));
        }
        Ok((r.status, v))
    }

    fn call_approved(&self, path: &str, body: Value) -> Result<Value> {
        let (st, v) = self.call("POST", path, Some(body))?;
        if st != 202 {
            return Ok(v);
        }
        let id = v.get("pending_id").and_then(Value::as_str).ok_or("wallet: 202 without pending_id")?.to_string();
        eprintln!("[signer] {path}: over the pairing allowance; waiting for approval in the wallet ({id})");
        let t0 = Instant::now();
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let (st, v) = self.call("GET", &format!("/api/bridge/result/{id}"), None)?;
            if st == 200 {
                return Ok(v);
            }
            if t0.elapsed() > APPROVAL_WAIT {
                return Err(format!("wallet approval for {path} timed out"));
            }
        }
    }
}

pub fn terms_json(t: &OrderTerms) -> Value {
    json!({
        "customer": t.customer.0.to_string(), "provider": t.provider.0.to_string(),
        "gateway": t.gateway.0.to_string(), "arbitrator": t.arbitrator.0.to_string(),
        "budget": t.budget.atoms().to_string(), "bond_required": t.bond_required.atoms().to_string(),
        "dispute_deposit": t.dispute_deposit.atoms().to_string(), "max_penalty": t.max_penalty.atoms().to_string(),
        "challenge_blocks": t.challenge_blocks, "review_blocks": t.review_blocks, "arb_blocks": t.arb_blocks,
    })
}

pub fn terms_from_json(v: &Value) -> Result<OrderTerms> {
    let s = |k: &str| v.get(k).and_then(Value::as_str).ok_or_else(|| format!("terms: missing {k}"));
    let a = |k: &str| -> Result<Address> { parse_address_hex(s(k)?) };
    let m = |k: &str| -> Result<bombyx_primitives::Amount> {
        let x = s(k)?;
        if x.is_empty() || !x.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("terms: {k} must be an atom decimal string"));
        }
        crate::atoms(x.parse().map_err(|_| format!("terms: {k} overflows"))?)
    };
    let n = |k: &str| -> Result<u32> { v.get(k).and_then(Value::as_u64).and_then(|x| u32::try_from(x).ok()).ok_or_else(|| format!("terms: {k} must be a block count")) };
    Ok(OrderTerms {
        customer: a("customer")?,
        provider: a("provider")?,
        gateway: a("gateway")?,
        arbitrator: a("arbitrator")?,
        budget: m("budget")?,
        bond_required: m("bond_required")?,
        dispute_deposit: m("dispute_deposit")?,
        max_penalty: m("max_penalty")?,
        challenge_blocks: n("challenge_blocks")?,
        review_blocks: n("review_blocks")?,
        arb_blocks: n("arb_blocks")?,
    })
}

pub fn auth_request_json(order: Hash48, req: AuthRequest) -> Result<Value> {
    let a = |x: bombyx_primitives::Amount| Value::String(x.atoms().to_string());
    Ok(match req {
        AuthRequest::Receipt { seq, cumulative } => json!({ "order": order.to_string(), "kind": "receipt", "seq": seq, "cumulative": a(cumulative) }),
        AuthRequest::Checkpoint { seq, cumulative } => json!({ "order": order.to_string(), "kind": "checkpoint", "seq": seq, "cumulative": a(cumulative) }),
        AuthRequest::Challenge { seq, cumulative } => json!({ "order": order.to_string(), "kind": "challenge", "seq": seq, "cumulative": a(cumulative) }),
        AuthRequest::Batch { seq, cumulative, price, deliver_by, input } => json!({
            "order": order.to_string(), "kind": "batch", "seq": seq, "cumulative": a(cumulative), "price": a(price),
            "deliver_by": deliver_by, "input": input.to_string() }),
        AuthRequest::Close { cumulative } => json!({ "order": order.to_string(), "kind": "close", "cumulative": a(cumulative) }),
        AuthRequest::Dispute { seq } => json!({ "order": order.to_string(), "kind": "dispute", "seq": seq }),
        AuthRequest::Start { party, receipt } => match receipt {
            None => json!({ "order": order.to_string(), "kind": "start", "role": crate::authorize::role_name(party) }),
            Some((seq, cumulative)) => json!({ "order": order.to_string(), "kind": "start", "role": crate::authorize::role_name(party), "seq": seq, "cumulative": a(cumulative) }),
        },
        AuthRequest::Avail { .. } | AuthRequest::Deliver { .. } | AuthRequest::Ruling { .. } => return Err("the wallet does not sign gateway, deliver, or arbitrator authorizations".into()),
    })
}

impl Signer {
    pub fn address(&self) -> Address {
        match self {
            Self::Local(k) => address_of(k),
            Self::Wallet(w) => w.address,
        }
    }

    pub fn keypair(&self) -> Result<&Keypair> {
        match self {
            Self::Local(k) => Ok(k),
            Self::Wallet(_) => Err("this operation needs a local key (--key), not a wallet pairing".into()),
        }
    }

    pub fn sign_request(&self, chain: &ChainId, gateway: &Address, r: &Request<'_>) -> Result<Authorization> {
        match self {
            Self::Local(k) => crate::service::sign_request(chain, gateway, k, r),
            Self::Wallet(w) => {
                if *gateway != w.gateway {
                    return Err("the wallet pairing is for another gateway".into());
                }
                let body = json!({ "method": r.method, "path": r.path, "body_hash": body_hash(r.body).to_string(), "time": r.time, "nonce": r.nonce });
                let v = w.call("POST", "/api/bridge/sign-request", Some(body))?.1;
                let b = crate::hex_bytes(v.get("auth_hex").and_then(Value::as_str).ok_or("wallet: missing auth_hex")?)?;
                let auth = Authorization::from_bytes(&b).map_err(|e| format!("wallet auth: {e}"))?;
                let d = request_digest(chain, gateway, r);
                if auth.policy.address() != w.address || auth.policy.authorizes(&d, &auth.signature) != Ok(true) {
                    return Err("wallet returned an invalid request signature".into());
                }
                Ok(auth)
            }
        }
    }

    pub fn sign_auth(&self, chain: &ChainId, order: Hash48, req: AuthRequest) -> Result<AuthFile> {
        match self {
            Self::Local(k) => crate::auth::sign(chain, k, order, req),
            Self::Wallet(w) => {
                let v = w.call_approved("/api/bridge/authorize", auth_request_json(order, req.clone())?)?;
                let f = AuthFile::decode(v.get("auth").and_then(Value::as_str).ok_or("wallet: missing auth")?)?;
                f.verify(chain, &w.address, order, req)?;
                Ok(f)
            }
        }
    }

    pub fn propose(&self, rpc: &Rpc, terms: OrderTerms) -> Result<Draft> {
        match self {
            Self::Local(k) => crate::open::propose(rpc, k, terms),
            Self::Wallet(w) => {
                let v = w.call_approved("/api/bridge/open/propose", json!({ "terms": terms_json(&terms) }))?;
                let d = Draft::decode(v.get("draft").and_then(Value::as_str).ok_or("wallet: missing draft")?)?;
                if d.escrow()?.terms != terms {
                    return Err("wallet returned a draft with different terms".into());
                }
                Ok(d)
            }
        }
    }

    pub fn finish_open(&self, chain: &ChainId, d: Draft) -> Result<Transaction> {
        match self {
            Self::Local(k) => crate::open::finish_open(chain, k, d),
            Self::Wallet(w) => {
                let want = d.tx.txid();
                let v = w.call_approved("/api/bridge/open/finish", json!({ "draft": d.encode() }))?;
                let tx = Transaction::decode(&crate::hex_bytes(v.get("tx_hex").and_then(Value::as_str).ok_or("wallet: missing tx_hex")?)?).map_err(|e| e.to_string())?;
                if tx.txid() != want {
                    return Err("wallet returned a different open transaction".into());
                }
                Ok(tx)
            }
        }
    }

    pub fn dispute_tx(&self, rpc: &Rpc, chain: &ChainId, dev_fund: Address, order: Hash48, seq: u64) -> Result<Transaction> {
        match self {
            Self::Local(k) => {
                let auth = crate::auth::sign(chain, k, order, AuthRequest::Dispute { seq })?;
                let action = OrderAction::Dispute { auth: auth.auth, anchor: 0 };
                Ok(crate::action::build_action(rpc, chain, dev_fund, &order, &action, Some(k))?.0)
            }
            Self::Wallet(w) => {
                let v = w.call_approved("/api/bridge/dispute", json!({ "order": order.to_string(), "seq": seq }))?;
                let tx = Transaction::decode(&crate::hex_bytes(v.get("tx_hex").and_then(Value::as_str).ok_or("wallet: missing tx_hex")?)?).map_err(|e| e.to_string())?;
                match &tx {
                    Transaction::Order { action: OrderAction::Dispute { auth, .. }, .. } => {
                        let (_, _, msg) = crate::auth::message(chain, order, AuthRequest::Dispute { seq });
                        if auth.policy.address() != w.address || auth.policy.authorizes(&msg, &auth.signature) != Ok(true) {
                            return Err("wallet returned a dispute with an invalid authorization".into());
                        }
                    }
                    _ => return Err("wallet returned something other than a dispute".into()),
                }
                Ok(tx)
            }
        }
    }
}

pub fn read_token(p: &std::path::Path) -> Result<String> {
    let s = crate::read_file(p)?;
    let t = s.lines().next().unwrap_or("").trim().to_string();
    if t.is_empty() {
        return Err(format!("{}: empty token file", p.display()));
    }
    Ok(t)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn terms_json_round_trips_and_rejects_loose_amounts() {
        let a = |i: u8| Address(Hash32([i; 32]));
        let m = |v: u64| crate::atoms(v).unwrap();
        let t = OrderTerms {
            customer: a(1),
            provider: a(2),
            gateway: a(3),
            arbitrator: a(4),
            budget: m(5_000),
            bond_required: m(2_000),
            dispute_deposit: m(1_000),
            max_penalty: m(500),
            challenge_blocks: 20,
            review_blocks: 30,
            arb_blocks: 40,
        };
        let v = terms_json(&t);
        assert_eq!(terms_from_json(&v).unwrap(), t);
        for bad in [json!(5000), json!("-1"), json!("1e3"), json!(""), json!("99999999999999999999999")] {
            let mut w = v.clone();
            w["budget"] = bad.clone();
            assert!(terms_from_json(&w).is_err(), "{bad}");
        }
        let mut w = v.clone();
        w["review_blocks"] = json!(1u64 << 32);
        assert!(terms_from_json(&w).is_err());
    }

    #[test]
    fn wallet_link_refuses_non_loopback() {
        assert!(WalletLink::connect("10.0.0.1:8090".parse().unwrap(), "t").is_err());
    }
}
