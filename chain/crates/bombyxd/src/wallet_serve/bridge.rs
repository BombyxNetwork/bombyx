use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use bombyx_crypto::{Address, Keypair};
use bombyx_primitives::{Amount, Hash48, tagged_hash};
use bombyx_tx::{OrderAction, OrderTerms, authorize};
use bombyx_wallet::account::slot;
use bombyx_wallet::auth::AuthRequest;
use bombyx_wallet::authorize::{AuthPreview, preview};
use bombyx_wallet::open::{Draft, finish_open, propose};
use bombyx_wallet::rpc::state;
use bombyx_wallet::service::request_digest_hashed;
use bombyx_wallet::signer::{terms_from_json, terms_json};
use bombyx_wallet::{parse_hash, parse_id, parse_user_address};
use serde_json::{Value, json};

use super::orders::{auth_request, escrow_of, opt_atoms};
use super::{Response, WalletServer, err, lock, ok, random_hex};

const MAX_PAIRINGS: usize = 4;
const MAX_TTL_SECS: u64 = 30 * 86_400;
const MAX_PENDING: usize = 16;
const PENDING_TTL: Duration = Duration::from_secs(600);
const MAX_PATH: usize = 2048;
const TOKEN_TAG: &[u8] = b"bombyx/wallet-bridge-token";

struct Pairing {
    id: String,
    token_hash: Hash48,
    gateway: Address,
    index: u32,
    address: Address,
    cap: Amount,
    spent: Amount,
    expires: Instant,
    owned: HashSet<Hash48>,
    high: HashMap<Hash48, Amount>,
}

impl Pairing {
    fn left(&self) -> Amount {
        self.cap.checked_sub(self.spent).unwrap_or(Amount::ZERO)
    }
    fn json(&self, net: bombyx_wallet::hd::NetClass) -> Value {
        json!({
            "id": self.id, "address": self.address.to_text(net), "index": self.index, "gateway": self.gateway.to_text(net),
            "cap": self.cap.atoms().to_string(), "spent": self.spent.atoms().to_string(),
            "expires_in_secs": self.expires.saturating_duration_since(Instant::now()).as_secs(), "orders": self.owned.len(),
        })
    }
}

enum Op {
    Propose(OrderTerms),
    Finish(Box<Draft>),
    Authorize(Hash48, AuthRequest),
    Dispute(Hash48, u64),
}

enum State {
    Waiting,
    Done(Value),
    Failed(u16, String),
}

struct Pending {
    pairing: String,
    op: Op,
    shown: Value,
    cost: Amount,
    created: Instant,
    state: State,
}

#[derive(Default)]
pub(super) struct Bridges {
    pairings: Vec<Pairing>,
    pending: HashMap<String, Pending>,
}

impl Bridges {
    fn prune(&mut self) {
        let now = Instant::now();
        self.pairings.retain(|p| p.expires > now);
        let live: HashSet<String> = self.pairings.iter().map(|p| p.id.clone()).collect();
        self.pending.retain(|_, x| x.created.elapsed() < PENDING_TTL && live.contains(&x.pairing));
    }
}

type Fail = (u16, String);

fn fail(status: u16, msg: impl Into<String>) -> Fail {
    (status, msg.into())
}

enum Outcome {
    Done(Value),
    OverCap { cost: Amount, shown: Value },
}

pub(super) fn bridge_token_route(method: &str, rest: &str) -> bool {
    matches!((method, rest), ("GET", "info") | ("POST", "sign-request" | "open/propose" | "open/finish" | "authorize" | "dispute"))
        || (method == "GET" && rest.starts_with("result/"))
}

fn add(a: Amount, b: Amount) -> Result<Amount, Fail> {
    a.checked_add(b).map_err(|e| fail(500, e.to_string()))
}

impl WalletServer {
    pub(super) fn bridge_session(&self, method: &str, rest: &str, body: &Value) -> Response {
        if let Err(r) = self.signing() {
            return r;
        }
        let mut g = lock(&self.bridges);
        g.prune();
        let net = self.net();
        match (method, rest) {
            ("POST", "pair") => self.pair(&mut g, body),
            ("GET", "pairings") => ok(json!({ "pairings": g.pairings.iter().map(|p| p.json(net)).collect::<Vec<_>>() })),
            ("POST", "unpair") => {
                let Some(id) = body.get("id").and_then(Value::as_str) else { return err(400, "id required") };
                let n = g.pairings.len();
                g.pairings.retain(|p| p.id != id);
                if g.pairings.len() == n {
                    return err(404, "unknown pairing");
                }
                g.pending.retain(|_, x| x.pairing != id);
                ok(json!({ "unpaired": id }))
            }
            ("GET", "pending") => {
                let list: Vec<Value> = g
                    .pending
                    .iter()
                    .filter(|(_, x)| matches!(x.state, State::Waiting))
                    .filter_map(|(id, x)| {
                        let p = g.pairings.iter().find(|p| p.id == x.pairing)?;
                        Some(json!({ "id": id, "pairing": p.json(net), "request": x.shown, "cost": x.cost.atoms().to_string(),
                                     "allowance_left": p.left().atoms().to_string(), "age_secs": x.created.elapsed().as_secs() }))
                    })
                    .collect();
                ok(json!({ "pending": list }))
            }
            ("POST", "approve") => self.approve(&mut g, body),
            _ => err(404, "not found"),
        }
    }

    fn pair(&self, g: &mut Bridges, body: &Value) -> Response {
        let net = self.net();
        let gateway = match body.get("gateway").and_then(Value::as_str).map(|s| parse_user_address(s, net)) {
            Some(Ok(a)) => a,
            Some(Err(e)) => return err(400, format!("gateway: {e}")),
            None => return err(400, "gateway required"),
        };
        let Some(index) = body.get("index").and_then(Value::as_u64).and_then(|i| u32::try_from(i).ok()) else { return err(400, "index required") };
        let cap = match opt_atoms(body, "cap") {
            Ok(Some(c)) => c,
            Ok(None) => return err(400, "cap required"),
            Err(e) => return err(400, e),
        };
        let ttl = body.get("ttl_secs").and_then(Value::as_u64).unwrap_or(86_400);
        if !(60..=MAX_TTL_SECS).contains(&ttl) {
            return err(400, format!("ttl_secs must be 60..={MAX_TTL_SECS}"));
        }
        let known = match self.known_addresses() {
            Ok(k) => k,
            Err(r) => return r,
        };
        let Some(&(_, address)) = known.iter().find(|(i, _)| *i == index) else { return err(400, "index is not one of this wallet's addresses") };
        if g.pairings.len() >= MAX_PAIRINGS {
            return err(429, "too many pairings; unpair one first");
        }
        let (token, id) = match (random_hex::<32>(), random_hex::<8>()) {
            (Ok(t), Ok(i)) => (t, i),
            _ => return err(500, "system rng"),
        };
        let p = Pairing {
            id,
            token_hash: tagged_hash(TOKEN_TAG, token.as_bytes()),
            gateway,
            index,
            address,
            cap,
            spent: Amount::ZERO,
            expires: Instant::now() + Duration::from_secs(ttl),
            owned: HashSet::new(),
            high: HashMap::new(),
        };
        let shown = p.json(net);
        g.pairings.push(p);
        ok(json!({ "token": token, "pairing": shown }))
    }

    fn approve(&self, g: &mut Bridges, body: &Value) -> Response {
        let Some(id) = body.get("id").and_then(Value::as_str) else { return err(400, "id required") };
        let Some(yes) = body.get("approve").and_then(Value::as_bool) else { return err(400, "approve (bool) required") };
        let Bridges { pairings, pending } = g;
        let Some(x) = pending.get_mut(id).filter(|x| matches!(x.state, State::Waiting)) else { return err(404, "unknown or settled request") };
        if !yes {
            x.state = State::Failed(403, "rejected in the wallet".into());
            return ok(json!({ "id": id, "result": "rejected" }));
        }
        let Some(p) = pairings.iter_mut().find(|p| p.id == x.pairing) else { return err(410, "pairing expired") };
        x.state = match self.run(p, &x.op, true) {
            Ok(Outcome::Done(v)) => State::Done(v),
            Ok(Outcome::OverCap { .. }) => State::Failed(500, "over allowance after approval".into()),
            Err((s, m)) => State::Failed(s, m),
        };
        match &x.state {
            State::Done(_) => ok(json!({ "id": id, "result": "approved" })),
            State::Failed(_, m) => ok(json!({ "id": id, "result": "failed", "error": m })),
            State::Waiting => err(500, "unreachable"),
        }
    }

    pub(super) fn bridge_call(&self, token: &str, method: &str, rest: &str, body: &Value) -> Response {
        let th = tagged_hash(TOKEN_TAG, token.as_bytes());
        let mut g = lock(&self.bridges);
        g.prune();
        let Bridges { pairings, pending } = &mut *g;
        let Some(p) = pairings.iter_mut().find(|p| p.token_hash == th) else { return err(401, "missing, bad or expired bridge token") };
        if method == "GET" && rest == "info" {
            return ok(json!({
                "id": p.id, "address": p.address.0.to_string(), "gateway": p.gateway.0.to_string(), "network": self.params.network,
                "cap": p.cap.atoms().to_string(), "spent": p.spent.atoms().to_string(),
                "expires_in_secs": p.expires.saturating_duration_since(Instant::now()).as_secs(),
            }));
        }
        if let Some(id) = rest.strip_prefix("result/") {
            let Some(x) = pending.get(id).filter(|x| x.pairing == p.id) else { return err(404, "unknown request") };
            if matches!(x.state, State::Waiting) {
                return Response { status: 202, ..ok(json!({ "status": "waiting" })) };
            }
            return match pending.remove(id).map(|x| x.state) {
                Some(State::Done(v)) => ok(v),
                Some(State::Failed(s, m)) => err(s, m),
                _ => err(500, "unreachable"),
            };
        }
        if lock(&self.seed).is_none() {
            return err(423, "wallet is locked");
        }
        if rest == "sign-request" {
            return self.sign_request(p, body).unwrap_or_else(|(s, m)| err(s, m));
        }
        let op = match parse_op(rest, body) {
            Ok(op) => op,
            Err((s, m)) => return err(s, m),
        };
        match self.run(p, &op, false) {
            Ok(Outcome::Done(v)) => ok(v),
            Ok(Outcome::OverCap { cost, shown }) => {
                if pending.len() >= MAX_PENDING {
                    return err(429, "too many requests awaiting approval");
                }
                let Ok(id) = random_hex::<16>() else { return err(500, "system rng") };
                let left = p.left();
                pending.insert(id.clone(), Pending { pairing: p.id.clone(), op, shown, cost, created: Instant::now(), state: State::Waiting });
                Response {
                    status: 202,
                    ..ok(json!({ "pending_id": id, "cost": cost.atoms().to_string(), "allowance_left": left.atoms().to_string() }))
                }
            }
            Err((s, m)) => err(s, m),
        }
    }

    fn pair_key(&self, p: &Pairing) -> Result<Keypair, Fail> {
        let g = lock(&self.seed);
        let seed = g.as_ref().ok_or_else(|| fail(423, "wallet is locked"))?;
        let s = slot(seed, self.net(), p.index);
        if s.address != p.address {
            return Err(fail(500, "pairing address does not match the wallet"));
        }
        Ok(s.key)
    }

    fn sign_request(&self, p: &Pairing, body: &Value) -> Result<Response, Fail> {
        let s = |k: &str| body.get(k).and_then(Value::as_str).ok_or_else(|| fail(400, format!("{k} required")));
        let n = |k: &str| body.get(k).and_then(Value::as_u64).ok_or_else(|| fail(400, format!("{k} (integer) required")));
        let method = s("method")?;
        if !matches!(method, "GET" | "POST" | "PUT" | "DELETE") {
            return Err(fail(400, "unsupported method"));
        }
        let path = s("path")?;
        if !path.starts_with('/') || path.len() > MAX_PATH {
            return Err(fail(400, "bad path"));
        }
        let bh = parse_hash(s("body_hash")?).map_err(|e| fail(400, e))?;
        let d = request_digest_hashed(&self.params.chain_id, &p.gateway, method, path, &bh, n("time")?, n("nonce")?);
        let auth = authorize(&self.pair_key(p)?, &d).map_err(|e| fail(500, e.to_string()))?;
        Ok(ok(json!({ "auth_hex": hex::encode(auth.to_bytes()) })))
    }

    fn run(&self, p: &mut Pairing, op: &Op, force: bool) -> Result<Outcome, Fail> {
        let net = self.net();
        let over = |p: &Pairing, cost: Amount| -> Result<bool, Fail> { Ok(!force && cost > Amount::ZERO && add(p.spent, cost)? > p.cap) };
        match op {
            &Op::Propose(terms) => {
                if terms.customer != p.address || terms.gateway != p.gateway {
                    return Err(fail(403, "the pairing signs only as its own address, for its own gateway"));
                }
                let cost = terms.budget;
                if over(p, cost)? {
                    let mut t = terms_json(&terms);
                    for k in ["customer", "provider", "gateway", "arbitrator"] {
                        let a = t[k].as_str().and_then(|h| parse_id(h).ok()).map(|h| Address(h).to_text(net));
                        t[k] = json!(a);
                    }
                    return Ok(Outcome::OverCap { cost, shown: json!({ "op": "open", "terms": t }) });
                }
                let d = propose(&self.rpc, &self.pair_key(p)?, terms).map_err(|e| fail(502, e))?;
                let oid = d.order_id().map_err(|e| fail(500, e))?;
                p.spent = add(p.spent, cost)?;
                p.owned.insert(oid);
                Ok(Outcome::Done(json!({ "draft": d.encode(), "order": oid.to_string() })))
            }
            Op::Finish(d) => {
                let d = Draft { tx: d.tx.clone(), spent: d.spent.clone() };
                let oid = d.order_id().map_err(|e| fail(400, e))?;
                if !p.owned.contains(&oid) {
                    return Err(fail(403, "this draft was not proposed through this pairing"));
                }
                let tx = finish_open(&self.params.chain_id, &self.pair_key(p)?, d).map_err(|e| fail(400, e))?;
                Ok(Outcome::Done(json!({ "tx_hex": hex::encode(tx.encode()) })))
            }
            &Op::Authorize(order, ref req) => {
                let (pv, _) = self.bridge_preview(p, order, req)?;
                let owned = p.owned.contains(&order);
                let (cost, high) = match pv.cumulative {
                    Some(c) if !owned => {
                        let committed = c.checked_sub(pv.delta.unwrap_or(Amount::ZERO)).map_err(|e| fail(500, e.to_string()))?;
                        let base = p.high.get(&order).copied().unwrap_or(Amount::ZERO).max(committed);
                        (c.checked_sub(base).unwrap_or(Amount::ZERO), Some(c.max(base)))
                    }
                    _ => (Amount::ZERO, None),
                };
                if over(p, cost)? {
                    return Ok(Outcome::OverCap { cost, shown: json!({ "op": "authorize", "preview": pv.to_json() }) });
                }
                let file = bombyx_wallet::authorize::sign(&self.params.chain_id, &self.pair_key(p)?, &pv).map_err(|e| fail(500, e))?;
                self.with_log(|l| l.record(&pv)).map_err(|e| fail(500, format!("signed but could not record it: {e}")))?;
                p.spent = add(p.spent, cost)?;
                if let Some(h) = high {
                    p.high.insert(order, h);
                }
                Ok(Outcome::Done(json!({ "auth": file.encode(), "preview": pv.to_json() })))
            }
            &Op::Dispute(order, seq) => {
                let (pv, terms) = self.bridge_preview(p, order, &AuthRequest::Dispute { seq })?;
                let key = self.pair_key(p)?;
                let chain = &self.params.chain_id;
                let auth = bombyx_wallet::authorize::sign(chain, &key, &pv).map_err(|e| fail(500, e))?;
                let action = OrderAction::Dispute { auth: auth.auth, anchor: 0 };
                let (tx, _, miner) = bombyx_wallet::action::build_action(&self.rpc, chain, self.params.dev_fund, &order, &action, Some(&key)).map_err(|e| fail(502, e))?;
                let deposit = terms.dispute_deposit;
                let cost = add(deposit, miner)?;
                if over(p, cost)? {
                    return Ok(Outcome::OverCap { cost, shown: json!({ "op": "dispute", "order": order.to_string(), "seq": seq, "deposit": deposit.atoms().to_string() }) });
                }
                p.spent = add(p.spent, cost)?;
                Ok(Outcome::Done(json!({ "tx_hex": hex::encode(tx.encode()) })))
            }
        }
    }

    fn bridge_preview(&self, p: &Pairing, order: Hash48, req: &AuthRequest) -> Result<(AuthPreview, OrderTerms), Fail> {
        let st = state(&self.rpc, &order).map_err(|e| fail(502, e))?;
        let (_, out) = st.escrow.ok_or_else(|| fail(404, "order is not open on chain"))?;
        let e = escrow_of(&out).ok_or_else(|| fail(502, "order escrow output has no escrow lock"))?;
        if e.terms.gateway != p.gateway {
            return Err(fail(403, "the order is with another gateway"));
        }
        if e.terms.customer != p.address {
            return Err(fail(403, "the pairing's address is not the order's customer"));
        }
        let signed = self.signed(&order).map_err(|e| fail(500, e))?;
        Ok((preview(order, e, p.address, req, signed, st.mining_height).map_err(|e| fail(400, e))?, e.terms))
    }
}

fn parse_op(rest: &str, body: &Value) -> Result<Op, Fail> {
    let order = || parse_hash(body.get("order").and_then(Value::as_str).unwrap_or("")).map_err(|_| fail(400, "order (96 hex) required"));
    Ok(match rest {
        "open/propose" => Op::Propose(terms_from_json(body.get("terms").unwrap_or(&Value::Null)).map_err(|e| fail(400, e))?),
        "open/finish" => Op::Finish(Box::new(Draft::decode(body.get("draft").and_then(Value::as_str).unwrap_or("")).map_err(|e| fail(400, e))?)),
        "authorize" => Op::Authorize(order()?, auth_request(body).map_err(|e| fail(400, e))?),
        "dispute" => Op::Dispute(order()?, body.get("seq").and_then(Value::as_u64).ok_or_else(|| fail(400, "seq required"))?),
        _ => return Err(fail(404, "not found")),
    })
}
