use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use bombyx_tx::{Lock, OutPoint, TimedLock, TxOut};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use bombyx_crypto::Address;
use bombyx_primitives::{Amount, Hash32, Hash48};

use crate::http::{Endpoint, http};
use crate::{Result, atoms, hex_bytes, parse_hash, parse_id, txout_from};

#[derive(Clone)]
pub struct Rpc {
    target: Target,
    auth: Arc<std::sync::Mutex<Zeroizing<String>>>,
    cookie: Option<Arc<std::path::PathBuf>>,
}

#[derive(Clone)]
enum Target {
    Local(SocketAddr),
    Public(ureq::http::Uri, ureq::Agent),
}

fn retry_delay(attempt: usize) -> Option<Duration> {
    [2, 4, 8, 16, 32, 60].get(attempt).copied().map(Duration::from_secs)
}

fn public_call(url: &ureq::http::Uri, agent: &ureq::Agent, body: &str) -> Result<Value> {
    let mut attempt = 0;
    loop {
        let mut r = agent.post(url.clone()).header("Content-Type", "application/json").send(body)
            .map_err(|e| format!("rpc request: {e}"))?;
        if r.status().as_u16() == 429 {
            let delay = retry_delay(attempt).ok_or("rpc rate limit (HTTP 429)")?;
            std::thread::sleep(delay);
            attempt += 1;
            continue;
        }
        if !r.status().is_success() {
            return Err(format!("rpc HTTP {}", r.status()));
        }
        let bytes = r.body_mut().with_config().limit(crate::http::MAX_RESPONSE).read_to_vec()
            .map_err(|e| format!("rpc response: {e}"))?;
        return reply_result(serde_json::from_slice(&bytes).map_err(|e| format!("rpc json: {e}"))?);
    }
}

fn basic(user: &str, password: &str) -> Result<Zeroizing<String>> {
    if user.is_empty() || user.contains(':') || password.is_empty() {
        return Err("rpc user must be non-empty without ':', password non-empty".into());
    }
    let pair = Zeroizing::new(format!("{user}:{password}"));
    let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(pair.as_bytes()));
    Ok(Zeroizing::new(format!("Basic {}", b64.as_str())))
}

fn cookie_auth(path: &Path) -> Result<Zeroizing<String>> {
    let s = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("rpc cookie {}: {e}", path.display()))?);
    let (u, p) = s.trim_end_matches(['\r', '\n']).split_once(':').ok_or_else(|| format!("rpc cookie {}: malformed", path.display()))?;
    basic(u, p)
}

impl std::fmt::Debug for Rpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rpc").field("addr", &self.endpoint()).finish_non_exhaustive()
    }
}

impl Rpc {
    pub fn endpoint(&self) -> String {
        match &self.target {
            Target::Local(addr) => addr.to_string(),
            Target::Public(uri, _) => uri.authority().map_or_else(String::new, ToString::to_string),
        }
    }

    pub fn is_url(&self) -> bool {
        matches!(self.target, Target::Public(..))
    }

    pub fn public(input: &str) -> Result<Self> {
        let invalid = "RPC URL must be HTTP(S) without credentials or fragment";
        let uri = input.parse::<ureq::http::Uri>().map_err(|_| invalid)?;
        if !matches!(uri.scheme_str(), Some("http" | "https")) || input.contains('#')
            || uri.authority().is_none_or(|a| a.as_str().contains('@') || a.host().is_empty()
                || (a.as_str().rsplit(']').next().is_some_and(|s| s.contains(':')) && a.port_u16().is_none()))
        {
            return Err(invalid.into());
        }
        let agent = ureq::Agent::config_builder().max_redirects(0).http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(30))).build().into();
        Ok(Self { target: Target::Public(uri, agent), auth: Arc::default(), cookie: None })
    }

    pub fn new(addr: SocketAddr, user: &str, password: &str) -> Result<Self> {
        Ok(Self { target: Target::Local(addr), auth: Arc::new(std::sync::Mutex::new(basic(user, password)?)), cookie: None })
    }

    pub fn with_cookie(addr: SocketAddr, path: &Path) -> Result<Self> {
        let auth = cookie_auth(path)?;
        Ok(Self { target: Target::Local(addr), auth: Arc::new(std::sync::Mutex::new(auth)), cookie: Some(Arc::new(path.to_path_buf())) })
    }

    fn auth(&self) -> Zeroizing<String> {
        self.auth.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    fn reload(&self) -> bool {
        let Some(path) = &self.cookie else { return false };
        let Ok(new) = cookie_auth(path) else { return false };
        let mut g = self.auth.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *g == new {
            return false;
        }
        *g = new;
        true
    }

    pub fn with_password_file(addr: SocketAddr, user: &str, path: &Path) -> Result<Self> {
        let s = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("rpc password file {}: {e}", path.display()))?);
        Self::new(addr, user, s.lines().next().unwrap_or(""))
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
        let addr = match &self.target {
            Target::Public(url, agent) => return public_call(url, agent, &body),
            Target::Local(addr) => *addr,
        };
        let post = || {
            let hdr = [("Authorization", self.auth().to_string()), ("Content-Type", "application/json".to_string())];
            http(Endpoint::Plain(addr), "POST", "/", &hdr, body.as_bytes()).map_err(|e| format!("rpc {}: {e}", addr))
        };
        let mut r = post()?;
        if r.status == 401 && self.reload() {
            r = post()?;
        }
        if r.status == 401 {
            return Err(format!("rpc {}: unauthorized (check --rpc-cookie / --rpc-user)", addr));
        }
        reply_result(r.json()?)
    }

    pub fn subscribe(&self, topic: &str) -> Result<Subscription> {
        let mut ws = match self.ws_connect() {
            Err(e) if self.reload() => self.ws_connect().map_err(|_| e)?,
            r => r?,
        };
        let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "subscribe", "params": [topic] }).to_string();
        ws.send(tungstenite::Message::text(msg)).map_err(|e| format!("rpc ws: {e}"))?;
        let id = loop {
            match ws.read().map_err(|e| format!("rpc ws: {e}"))? {
                tungstenite::Message::Text(t) => {
                    let v: Value = serde_json::from_str(t.as_str()).map_err(|e| format!("rpc ws json: {e}"))?;
                    break str_of(&reply_result(v)?)?.to_string();
                }
                tungstenite::Message::Close(_) => return Err("rpc ws closed".into()),
                _ => {}
            }
        };
        ws.get_ref().set_read_timeout(None).map_err(|e| e.to_string())?;
        Ok(Subscription { ws, id })
    }

    fn ws_connect(&self) -> Result<tungstenite::WebSocket<std::net::TcpStream>> {
        use tungstenite::client::IntoClientRequest;
        let Target::Local(addr) = self.target else { return Err("URL RPC does not support WebSocket subscriptions".into()) };
        let mut req = format!("ws://{}/", addr).into_client_request().map_err(|e| e.to_string())?;
        req.headers_mut().insert("Authorization", self.auth().as_str().parse().map_err(|_| "bad rpc credentials")?);
        let tcp = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| format!("rpc connect {}: {e}", addr))?;
        tcp.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
        Ok(tungstenite::client::client(req, tcp).map_err(|e| format!("rpc ws {}: {e}", addr))?.0)
    }
}

fn reply_result(mut v: Value) -> Result<Value> {
    if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
        let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
        let msg = e.get("message").and_then(Value::as_str).unwrap_or("");
        return Err(match e.get("data").and_then(Value::as_str) {
            Some(d) => format!("rpc {code}: {msg}: {d}"),
            None => format!("rpc {code}: {msg}"),
        });
    }
    v.get_mut("result").map(Value::take).ok_or_else(|| "rpc reply has neither result nor error".into())
}

pub struct Subscription {
    ws: tungstenite::WebSocket<std::net::TcpStream>,
    pub id: String,
}

impl Subscription {
    pub fn recv(&mut self) -> Result<Value> {
        loop {
            match self.ws.read().map_err(|e| format!("rpc ws: {e}"))? {
                tungstenite::Message::Text(t) => {
                    let mut v: Value = serde_json::from_str(t.as_str()).map_err(|e| format!("rpc ws json: {e}"))?;
                    if v.get("method").and_then(Value::as_str) == Some("subscription")
                        && v["params"]["subscription"].as_str() == Some(self.id.as_str())
                    {
                        return Ok(v["params"]["result"].take());
                    }
                }
                tungstenite::Message::Close(f) => return Err(format!("rpc ws closed: {f:?}")),
                _ => {}
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct TipWatch(Arc<std::sync::Mutex<Option<(Hash48, u64)>>>);

impl TipWatch {
    pub fn start(rpc: Rpc) -> Self {
        let w = Self::default();
        let tip = w.clone();
        std::thread::spawn(move || {
            loop {
                if let Err(e) = tip.follow(&rpc) {
                    eprintln!("newtip subscription: {e}");
                }
                tip.set(None);
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        w
    }

    fn follow(&self, rpc: &Rpc) -> Result<()> {
        if rpc.is_url() {
            loop {
                let i = info(rpc)?;
                self.set(Some((i.tip, i.mining_height)));
                std::thread::sleep(Duration::from_secs(2));
            }
        }
        let mut s = rpc.subscribe("newtip")?;
        let i = info(rpc)?;
        self.set(Some((i.tip, i.mining_height)));
        loop {
            let ev = s.recv()?;
            self.set(Some((hash_at(&ev, "id")?, u64_at(&ev, "mining_height")?)));
        }
    }

    fn set(&self, t: Option<(Hash48, u64)>) {
        *self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = t;
    }

    pub fn tip(&self) -> Option<Hash48> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).map(|(t, _)| t)
    }

    pub fn mining_height(&self) -> Option<u64> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).map(|(_, m)| m)
    }

    pub fn stale(&self, parent: &Hash48) -> bool {
        self.tip().is_some_and(|t| t != *parent)
    }
}

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a Value> {
    v.get(k).ok_or_else(|| format!("rpc reply missing {k}"))
}

fn str_of(v: &Value) -> Result<&str> {
    v.as_str().ok_or_else(|| format!("rpc reply: expected string, got {v}"))
}

fn str_at<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    str_of(field(v, k)?).map_err(|e| format!("{k}: {e}"))
}

fn u64_at(v: &Value, k: &str) -> Result<u64> {
    field(v, k)?.as_u64().ok_or_else(|| format!("rpc reply {k}: expected non-negative integer"))
}

fn bool_at(v: &Value, k: &str) -> Result<bool> {
    field(v, k)?.as_bool().ok_or_else(|| format!("rpc reply {k}: expected bool"))
}

fn hash_at(v: &Value, k: &str) -> Result<Hash48> {
    parse_hash(str_at(v, k)?).map_err(|e| format!("{k}: {e}"))
}

fn id_at(v: &Value, k: &str) -> Result<Hash32> {
    parse_id(str_at(v, k)?).map_err(|e| format!("{k}: {e}"))
}

pub fn atoms_at(v: &Value, k: &str) -> Result<Amount> {
    let s = str_at(v, k)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("rpc reply {k}: bad amount {s:?}"));
    }
    atoms(s.parse().map_err(|_| format!("rpc reply {k}: amount overflow"))?)
}

fn outpoint_at(v: &Value) -> Result<OutPoint> {
    Ok(OutPoint { txid: hash_at(v, "txid")?, index: u16::try_from(u64_at(v, "index")?).map_err(|_| "index overflow")? })
}

#[derive(Clone, Debug)]
pub struct Info {
    pub network: String,
    pub height: u64,
    pub mining_height: u64,
    pub final_height: u64,
    pub tip: Hash48,
    pub state_root: Hash48,
    pub peers: u64,
    pub raw: Value,
}

pub fn info(rpc: &Rpc) -> Result<Info> {
    let v = rpc.call("getinfo", json!([]))?;
    Ok(Info {
        network: str_at(&v, "network")?.to_string(),
        height: u64_at(&v, "height")?,
        mining_height: u64_at(&v, "mining_height")?,
        final_height: u64_at(&v, "final_height")?,
        tip: hash_at(&v, "tip")?,
        state_root: hash_at(&v, "state_root")?,
        peers: u64_at(&v, "peers")?,
        raw: v,
    })
}

pub fn node_net(rpc: &Rpc) -> Result<bombyx_crypto::NetClass> {
    bombyx_crypto::NetClass::of(&info(rpc)?.network)
}

pub struct State {
    pub mining_height: u64,
    pub escrow: Option<(OutPoint, TxOut)>,
    pub bond: Option<(OutPoint, TxOut)>,
    pub pending_in_mempool: bool,
}

pub fn state(rpc: &Rpc, order: &Hash48) -> Result<State> {
    let v = rpc.call("getorder", json!([order.to_string()]))?;
    let out = |k: &str| -> Result<Option<(OutPoint, TxOut)>> {
        let o = field(&v, k)?;
        if o.is_null() {
            return Ok(None);
        }
        let t = txout_from(&hex_bytes(str_at(o, "txout_hex")?)?)?;
        if t.value != atoms_at(o, "amount")? {
            return Err(format!("rpc reply {k}: amount does not match txout"));
        }
        Ok(Some((outpoint_at(o)?, t)))
    };
    Ok(State { mining_height: u64_at(&v, "mining_height")?, escrow: out("escrow")?, bond: out("bond")?, pending_in_mempool: bool_at(&v, "escrow_spent_in_mempool")? })
}

static SIGNING_CHAIN: OnceLock<(&'static str, bombyx_tx::ChainId)> = OnceLock::new();

pub fn sign_for(network: &'static str, chain: bombyx_tx::ChainId) {
    let _ = SIGNING_CHAIN.set((network, chain));
}

fn same_chain(info: &Value, network: &str, chain: &bombyx_tx::ChainId) -> Result<()> {
    let have = str_at(info, "chain_id")?;
    if have == chain.0.to_string() {
        return Ok(());
    }
    let node = info["network"].as_str().unwrap_or("unknown");
    Err(format!(
        "node is on network {node} (chain_id {have}), but this binary signs for {network} (chain_id {}); use the bombyxd build for {node}",
        chain.0
    ))
}

pub fn submit_tx(rpc: &Rpc, tx: &bombyx_tx::Transaction) -> Result<Hash48> {
    if let Some((network, chain)) = SIGNING_CHAIN.get() {
        same_chain(&rpc.call("getinfo", json!([]))?, network, chain)?;
    }
    let v = rpc
        .call("sendrawtx", json!([hex::encode(tx.encode())]))
        .map_err(|e| format!("{e} (txid {}; check txstatus before sending again)", tx.txid()))?;
    let id = parse_hash(str_of(&v)?)?;
    if id != tx.txid() {
        return Err(format!("node returned txid {id}, expected {}", tx.txid()));
    }
    Ok(id)
}

pub fn test_tx(rpc: &Rpc, tx: &bombyx_tx::Transaction) -> Result<()> {
    let v = rpc.call("testtx", json!([hex::encode(tx.encode())]))?;
    if bool_at(&v, "ok")? { Ok(()) } else { Err(format!("transaction rejected: {}", str_at(&v, "error")?)) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxCheck {
    Mempool,
    Confirmed { height: u64, finalized: bool },
    Missing,
    Conflicted,
}

pub fn tx_check(rpc: &Rpc, tx: &bombyx_tx::Transaction) -> Result<TxCheck> {
    let v = rpc.call("txstatus", json!([tx.txid().to_string(), hex::encode(tx.encode())]))?;
    Ok(match str_at(&v, "status")? {
        "mempool" => TxCheck::Mempool,
        "confirmed" => TxCheck::Confirmed { height: u64_at(&v, "height")?, finalized: bool_at(&v, "final")? },
        "missing" => TxCheck::Missing,
        "conflicted" => TxCheck::Conflicted,
        s => return Err(format!("bad txstatus {s:?}")),
    })
}

pub fn spendable(rpc: &Rpc, a: Address) -> Result<Vec<(OutPoint, TxOut)>> {
    let v = rpc.call("getutxos", json!([a.0.to_string(), true]))?;
    let mut coins = Vec::new();
    for u in v.as_array().ok_or("getutxos: expected array")? {
        let lock = match u.get("unlock") {
            None => Lock::Pay(a),
            Some(h) => Lock::Timed(TimedLock { address: a, unlock: h.as_u64().ok_or("getutxos: bad unlock")? }),
        };
        coins.push((outpoint_at(u)?, TxOut { value: atoms_at(u, "amount")?, lock }));
    }
    coins.sort_by_key(|(_, o)| std::cmp::Reverse(o.value));
    Ok(coins)
}

pub fn registered(rpc: &Rpc, addrs: impl IntoIterator<Item = Address>) -> Result<std::collections::HashSet<Address>> {
    let mut seen = std::collections::HashSet::new();
    let mut out = std::collections::HashSet::new();
    for a in addrs {
        if seen.insert(a) && !rpc.call("getpolicy", json!([a.0.to_string()]))?.is_null() {
            out.insert(a);
        }
    }
    Ok(out)
}

pub fn addresses_used(rpc: &Rpc, addrs: &[Address]) -> Result<Vec<bool>> {
    let mut out = Vec::with_capacity(addrs.len());
    for chunk in addrs.chunks(256) {
        let list: Vec<String> = chunk.iter().map(|a| a.0.to_string()).collect();
        let v = rpc.call("addressesused", json!([list]))?;
        let a = v.as_array().ok_or("addressesused: expected array")?;
        if a.len() != chunk.len() {
            return Err(format!("addressesused: {} answers for {} addresses", a.len(), chunk.len()));
        }
        for b in a {
            out.push(b.as_bool().ok_or("addressesused: expected booleans")?);
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrTx {
    pub txid: Hash48,
    pub height: u64,
    pub index: u32,
}

pub fn address_txs(rpc: &Rpc, a: Address, before: Option<&str>, limit: u32) -> Result<(Vec<AddrTx>, Option<String>)> {
    let v = rpc.call("getaddresstxs", json!([a.0.to_string(), before, limit]))?;
    let txs = field(&v, "txs")?
        .as_array()
        .ok_or("getaddresstxs: txs must be an array")?
        .iter()
        .map(|t| {
            Ok(AddrTx {
                txid: hash_at(t, "txid")?,
                height: u64_at(t, "height")?,
                index: u32::try_from(u64_at(t, "index")?).map_err(|_| "getaddresstxs: index overflow")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let next = match field(&v, "next")? {
        Value::Null => None,
        n => Some(n.as_str().ok_or("getaddresstxs: next must be a string")?.to_string()),
    };
    Ok((txs, next))
}

#[derive(Clone, Debug)]
pub struct PartyOrder {
    pub order: Hash48,
    pub roles: Vec<String>,
    pub escrow: (OutPoint, TxOut),
    pub spent_in_mempool: bool,
}

pub fn orders_of(rpc: &Rpc, a: Address) -> Result<(u64, Vec<PartyOrder>)> {
    let v = rpc.call("getordersof", json!([a.0.to_string()]))?;
    let orders = field(&v, "orders")?
        .as_array()
        .ok_or("getordersof: orders must be an array")?
        .iter()
        .map(|o| {
            let e = field(o, "escrow")?;
            let out = txout_from(&hex_bytes(str_at(e, "txout_hex")?)?)?;
            if out.value != atoms_at(e, "amount")? {
                return Err("getordersof: amount does not match txout_hex".to_string());
            }
            let order = hash_at(o, "order_id")?;
            if !matches!(&out.lock, bombyx_tx::Lock::Escrow(x) if x.order_id == order) {
                return Err("getordersof: escrow output does not belong to the order".to_string());
            }
            let roles = field(o, "roles")?
                .as_array()
                .ok_or("getordersof: roles must be an array")?
                .iter()
                .map(|r| r.as_str().map(str::to_string).ok_or_else(|| "getordersof: roles must be strings".to_string()))
                .collect::<Result<_>>()?;
            Ok(PartyOrder { order, roles, escrow: (outpoint_at(e)?, out), spent_in_mempool: bool_at(o, "escrow_spent_in_mempool")? })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((u64_at(&v, "mining_height")?, orders))
}

pub fn mined(rpc: &Rpc, a: Address) -> Result<Amount> {
    let v = rpc.call("getutxos", json!([a.0.to_string()]))?;
    let mut total = Amount::ZERO;
    for u in v.as_array().ok_or("getutxos: expected array")? {
        if bool_at(u, "coinbase")? {
            total = total.checked_add(atoms_at(u, "amount")?).map_err(|e| format!("getutxos: {e}"))?;
        }
    }
    Ok(total)
}

pub fn select(coins: &[(OutPoint, TxOut)], need: Amount) -> Result<(Vec<(OutPoint, TxOut)>, Amount)> {
    let mut picked = Vec::new();
    let mut total = Amount::ZERO;
    for c in coins {
        if total >= need && !picked.is_empty() {
            break;
        }
        total = total.checked_add(c.1.value).map_err(|e| e.to_string())?;
        picked.push(c.clone());
    }
    if total < need || picked.is_empty() {
        return Err(format!("insufficient spendable funds: have {total}, need {need}"));
    }
    Ok((picked, total))
}

#[derive(Clone, Copy, Debug)]
pub enum At {
    Height(u64),
    Id(Hash48),
}

impl At {
    fn json(self) -> Value {
        match self {
            Self::Height(h) => json!(h),
            Self::Id(id) => json!(id.to_string()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeatStatus {
    Pending,
    Paid,
    Burned,
}

pub fn seat(rpc: &Rpc, mining_height: u64) -> Result<Option<(Hash48, SeatStatus)>> {
    let v = rpc.call("getseat", json!([mining_height]))?;
    if v.is_null() {
        return Ok(None);
    }
    if u64_at(&v, "mining_height")? != mining_height {
        return Err("getseat: mining height mismatch".into());
    }
    let status = match str_at(&v, "status")? {
        "pending" => SeatStatus::Pending,
        "paid" => SeatStatus::Paid,
        "burned" => SeatStatus::Burned,
        s => return Err(format!("getseat: unknown status {s:?}")),
    };
    Ok(Some((hash_at(&v, "mblock_id")?, status)))
}

pub fn block_hash(rpc: &Rpc, height: u64) -> Result<Option<Hash48>> {
    let v = rpc.call("getblockhash", json!([height]))?;
    if v.is_null() { Ok(None) } else { parse_hash(str_of(&v)?).map(Some) }
}

pub struct RawBlock {
    pub id: Hash48,
    pub height: u64,
    pub mining_height: u64,
    pub active: bool,
    pub finalized: bool,
    pub mined_cert_bytes: BTreeMap<Hash48, u64>,
    pub bytes: Vec<u8>,
}

fn mined_cert_bytes(block: &Value) -> Result<BTreeMap<Hash48, u64>> {
    let mut sizes = BTreeMap::new();
    if let Some(mined) = block.get("mined") {
        for entry in mined.as_array().ok_or("getblock: expected mined array")? {
            if entry.get("cert_bytes").is_some() {
                sizes.insert(hash_at(entry, "id")?, u64_at(entry, "cert_bytes")?);
            }
        }
    }
    Ok(sizes)
}

pub fn block(rpc: &Rpc, at: At) -> Result<Option<RawBlock>> {
    let m = rpc.call("getblock", json!([at.json(), 1]))?;
    if m.is_null() {
        return Ok(None);
    }
    let id = hash_at(&m, "id")?;
    let raw = rpc.call("getblock", json!([id.to_string(), 0]))?;
    if raw.is_null() {
        return Err(format!("block {id} vanished"));
    }
    let bytes = hex_bytes(str_of(&raw)?)?;
    if u64_at(&m, "size")? != bytes.len() as u64 {
        return Err("getblock size mismatch".into());
    }
    Ok(Some(RawBlock {
        id,
        height: u64_at(&m, "height")?,
        mining_height: u64_at(&m, "mining_height")?,
        active: bool_at(&m, "active")?,
        finalized: bool_at(&m, "final")?,
        mined_cert_bytes: mined_cert_bytes(&m)?,
        bytes,
    }))
}

#[derive(Clone, Debug)]
pub struct ChainTx {
    pub tx: bombyx_tx::Transaction,
    pub height: u64,
    pub mining_height: u64,
    pub block: Hash48,
    pub index: u32,
    pub finalized: bool,
}

pub fn chain_tx(rpc: &Rpc, txid: Hash48) -> Result<Option<ChainTx>> {
    let v = rpc.call("gettx", json!([txid.to_string()]))?;
    if v.is_null() {
        return Ok(None);
    }
    let tx = bombyx_tx::Transaction::decode(&hex_bytes(str_at(&v, "hex")?)?).map_err(|e| format!("gettx: {e}"))?;
    if tx.txid() != txid {
        return Err("gettx: transaction does not match its id".into());
    }
    let index = u32::try_from(u64_at(&v, "index")?).map_err(|_| "gettx: index overflow")?;
    Ok(Some(ChainTx {
        tx,
        height: u64_at(&v, "height")?,
        mining_height: u64_at(&v, "mining_height")?,
        block: hash_at(&v, "block")?,
        index,
        finalized: bool_at(&v, "final")?,
    }))
}

pub fn mempool(rpc: &Rpc) -> Result<Vec<Hash48>> {
    let v = rpc.call("getmempool", json!([]))?;
    v.as_array().ok_or("getmempool: expected array")?.iter().map(|t| parse_hash(str_of(t)?)).collect()
}

pub fn mempool_tx(rpc: &Rpc, txid: Hash48) -> Result<Option<Vec<u8>>> {
    let v = rpc.call("getmempooltx", json!([txid.to_string()]))?;
    if v.is_null() { Ok(None) } else { hex_bytes(str_of(&v)?).map(Some) }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountInfo {
    pub owner: Hash32,
    pub balance: u64,
    pub executable: bool,
    pub data: Vec<u8>,
}

pub fn account(rpc: &Rpc, id: Hash32) -> Result<Option<AccountInfo>> {
    let v = rpc.call("getaccount", json!([id.to_string()]))?;
    if v.is_null() {
        return Ok(None);
    }
    if id_at(&v, "id")? != id {
        return Err("getaccount returned another id".into());
    }
    Ok(Some(AccountInfo {
        owner: id_at(&v, "owner")?,
        balance: atoms_at(&v, "balance")?.atoms(),
        executable: bool_at(&v, "executable")?,
        data: hex_bytes(str_at(&v, "data_hex")?)?,
    }))
}

pub fn payee_error(executable: bool) -> String {
    let what = if executable { "a program" } else { "a contract account" };
    format!("this ID belongs to {what}, not a wallet; BOMX sent to it can never be spent. To fund a contract account, call its program with --deposit")
}

pub fn check_payee(rpc: &Rpc, to: Address) -> Result<()> {
    match account(rpc, to.0)? {
        Some(a) => Err(payee_error(a.executable)),
        None => Ok(()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub tx: u32,
    pub ok: bool,
    pub gas_used: u64,
    pub exit_code: i32,
    pub error: Option<String>,
    pub return_data: Vec<u8>,
    pub appended: Vec<(u16, TxOut)>,
    pub logs: Vec<bombyx_vm::Log>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settled {
    pub mining_height: u64,
    pub mblock_id: Hash48,
    pub paid: bool,
    pub reward: Amount,
    pub fees: Amount,
    pub outputs: Vec<(OutPoint, TxOut)>,
}

pub fn settlement(rpc: &Rpc, block: Hash48) -> Result<Option<Vec<Settled>>> {
    let v = rpc.call("getsettlement", json!([block.to_string()]))?;
    if v.is_null() {
        return Ok(None);
    }
    let seats = v.as_array().ok_or("getsettlement: expected array")?;
    seats
        .iter()
        .map(|s| {
            let paid = match str_at(s, "status")? {
                "paid" => true,
                "burned" => false,
                x => return Err(format!("getsettlement: bad status {x:?}")),
            };
            let outputs = field(s, "outputs")?
                .as_array()
                .ok_or("getsettlement: outputs must be an array")?
                .iter()
                .map(|o| {
                    let out = txout_from(&hex_bytes(str_at(o, "txout_hex")?)?)?;
                    if out.value != atoms_at(o, "amount")? {
                        return Err("getsettlement: amount does not match txout_hex".to_string());
                    }
                    Ok((outpoint_at(o)?, out))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(Settled {
                mining_height: u64_at(s, "mining_height")?,
                mblock_id: hash_at(s, "mblock_id")?,
                paid,
                reward: atoms_at(s, "reward")?,
                fees: atoms_at(s, "fees")?,
                outputs,
            })
        })
        .collect::<Result<_>>()
        .map(Some)
}

pub fn receipts(rpc: &Rpc, block: Hash48) -> Result<Option<Vec<Receipt>>> {
    let v = rpc.call("getreceipts", json!([block.to_string()]))?;
    if v.is_null() {
        return Ok(None);
    }
    v.as_array().ok_or("getreceipts: expected array")?.iter().map(parse_receipt).collect::<Result<_>>().map(Some)
}

fn parse_receipt(r: &Value) -> Result<Receipt> {
    let error = match field(r, "error")? {
        Value::Null => None,
        e => Some(str_of(e)?.to_string()),
    };
    let ok = bool_at(r, "ok")?;
    if ok != error.is_none() {
        return Err("receipt ok/error mismatch".into());
    }
    let mut appended = Vec::new();
    for a in field(r, "appended")?.as_array().ok_or("receipt appended: expected array")? {
        let o = txout_from(&hex_bytes(str_at(a, "txout_hex")?)?)?;
        if o.value != atoms_at(a, "amount")? {
            return Err("receipt appended amount does not match txout".into());
        }
        appended.push((u16::try_from(u64_at(a, "index")?).map_err(|_| "appended index overflow")?, o));
    }
    let data = field(r, "logs_hex")?.as_array().ok_or("receipt logs_hex: expected array")?;
    let programs = field(r, "log_programs")?.as_array().ok_or("receipt log_programs: expected array")?;
    if data.len() != programs.len() {
        return Err("receipt logs_hex and log_programs differ in length".into());
    }
    let logs = programs
        .iter()
        .zip(data)
        .map(|(p, d)| Ok(bombyx_vm::Log { program: parse_id(str_of(p)?).map_err(|e| format!("log_programs: {e}"))?, data: hex_bytes(str_of(d)?)? }))
        .collect::<Result<_>>()?;
    let exit = field(r, "exit_code")?.as_i64().and_then(|x| i32::try_from(x).ok()).ok_or("receipt exit_code: expected i32")?;
    Ok(Receipt {
        tx: u32::try_from(u64_at(r, "tx")?).map_err(|_| "receipt tx overflow")?,
        ok,
        gas_used: u64_at(r, "gas_used")?,
        exit_code: exit,
        error,
        return_data: hex_bytes(str_at(r, "return_hex")?)?,
        appended,
        logs,
    })
}

/// Command-line arguments for connecting to a node's RPC (flattened into each binary via `#[command(flatten)]`).
#[cfg(feature = "clap")]
#[derive(clap::Args, Debug, Clone, Default)]
pub struct RpcArgs {
    /// Node JSON-RPC address with authentication or a public HTTP(S) URL without credentials
    #[arg(long = "rpc", value_name = "IP:PORT|URL")]
    pub rpc: Option<String>,
    /// Node cookie file (`<node data file>.cookie`)
    #[arg(long = "rpc-cookie", value_name = "FILE", conflicts_with = "rpc_user")]
    pub rpc_cookie: Option<std::path::PathBuf>,
    /// RPC user name, used with --rpc-password-file
    #[arg(long = "rpc-user", requires = "rpc_password_file")]
    pub rpc_user: Option<String>,
    /// RPC password file (first line is used)
    #[arg(long = "rpc-password-file", value_name = "FILE", requires = "rpc_user")]
    pub rpc_password_file: Option<std::path::PathBuf>,
}

#[cfg(feature = "clap")]
impl RpcArgs {
    pub fn connect(&self) -> Result<Option<Rpc>> {
        let Some(input) = &self.rpc else {
            if self.rpc_cookie.is_some() || self.rpc_user.is_some() {
                return Err("--rpc-cookie/--rpc-user need --rpc".into());
            }
            return Ok(None);
        };
        let Ok(addr) = input.parse::<SocketAddr>() else {
            if self.rpc_cookie.is_some() || self.rpc_user.is_some() || self.rpc_password_file.is_some() {
                return Err("--rpc URL cannot be combined with --rpc-cookie, --rpc-user or --rpc-password-file".into());
            }
            return Rpc::public(input).map(Some).map_err(|_| "--rpc expects IP:PORT or an HTTP(S) URL without credentials or fragment".into());
        };
        rpc_from(addr, self.rpc_cookie.as_deref(), self.rpc_user.as_deref(), self.rpc_password_file.as_deref()).map(Some)
    }

    pub fn require(&self) -> Result<Rpc> {
        self.connect()?.ok_or_else(|| "--rpc is required".into())
    }
}

pub fn rpc_from(addr: SocketAddr, cookie: Option<&Path>, user: Option<&str>, password_file: Option<&Path>) -> Result<Rpc> {
    match (cookie, user, password_file) {
        (Some(c), None, None) => Rpc::with_cookie(addr, c),
        (None, Some(u), Some(p)) => Rpc::with_password_file(addr, u, p),
        _ => Err("node rpc needs --rpc-cookie <file>, or --rpc-user with --rpc-password-file".into()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn mined_certificate_lengths_are_optional_and_keyed_by_id() {
        let a = Hash48([1; 48]);
        let b = Hash48([2; 48]);
        let old = json!({"mined": [{"id": a.to_string()}]});
        assert!(mined_cert_bytes(&old).unwrap().is_empty());
        let block = json!({"mined": [{"id": b.to_string(), "cert_bytes": 191000}, {"id": a.to_string(), "cert_bytes": 8}]});
        assert_eq!(mined_cert_bytes(&block).unwrap(), BTreeMap::from([(a, 8), (b, 191000)]));
        assert!(mined_cert_bytes(&json!({"mined": [{"id": a.to_string(), "cert_bytes": -1}]})).is_err());
    }

    #[test]
    fn receipt_logs_pair_with_programs() {
        let p = Hash32([3; 32]).to_string();
        let r = |programs: Value| json!({"tx": 0, "ok": true, "gas_used": 1, "exit_code": 0, "error": null, "return_hex": "", "appended": [], "logs_hex": ["6869", ""], "log_programs": programs});
        let got = parse_receipt(&r(json!([p, p]))).unwrap();
        assert_eq!(got.logs, vec![bombyx_vm::Log { program: Hash32([3; 32]), data: b"hi".to_vec() }, bombyx_vm::Log { program: Hash32([3; 32]), data: vec![] }]);
        assert!(parse_receipt(&r(json!([p]))).is_err());
        assert!(parse_receipt(&r(json!([p, p, p]))).is_err());
        assert!(parse_receipt(&r(json!([p, "zz"]))).is_err());
    }

    #[test]
    fn chain_mismatch_names_both_networks() {
        let chain = bombyx_tx::ChainId(Hash48([7; 48]));
        let info = |id: &Hash48| json!({"network": "bombyx-devnet-pouw", "chain_id": id.to_string()});
        assert!(same_chain(&info(&chain.0), "devnet", &chain).is_ok());
        let other = Hash48([8; 48]);
        let e = same_chain(&info(&other), "devnet", &chain).unwrap_err();
        assert_eq!(
            e,
            format!(
                "node is on network bombyx-devnet-pouw (chain_id {other}), but this binary signs for devnet (chain_id {}); use the bombyxd build for bombyx-devnet-pouw",
                chain.0
            )
        );
        assert!(same_chain(&json!({"network": "x"}), "devnet", &chain).is_err());
    }

    #[test]
    fn reply_mapping() {
        assert_eq!(reply_result(json!({"jsonrpc":"2.0","id":1,"result":[1]})).unwrap(), json!([1]));
        assert_eq!(reply_result(json!({"id":1,"result":null})).unwrap(), Value::Null);
        let e = reply_result(json!({"id":1,"error":{"code":-32001,"message":"transaction rejected","data":"double spend"}})).unwrap_err();
        assert_eq!(e, "rpc -32001: transaction rejected: double spend");
        assert_eq!(reply_result(json!({"id":1,"error":{"code":-32601,"message":"no"}})).unwrap_err(), "rpc -32601: no");
        assert!(reply_result(json!({"id":1})).is_err());
    }

    #[test]
    fn amounts_are_strict_decimal_strings() {
        assert_eq!(atoms_at(&json!({"a":"150000000"}), "a").unwrap().atoms(), 150_000_000);
        for bad in [json!({"a":150}), json!({"a":""}), json!({"a":"-1"}), json!({"a":"1.5"}), json!({"a":" 1"}), json!({"a":"+1"}), json!({"a":"99999999999999999999999"})] {
            assert!(atoms_at(&bad, "a").is_err(), "{bad}");
        }
    }

    #[test]
    fn credentials() {
        let d = std::env::temp_dir().join(format!("bombyx-rpc-cred-{}", std::process::id()));
        std::fs::write(&d, "__cookie__:abcd\n").unwrap();
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let r = Rpc::with_cookie(a, &d).unwrap();
        let want = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("__cookie__:abcd"));
        assert_eq!(r.auth().as_str(), want);
        std::fs::write(&d, "nocolon\n").unwrap();
        assert!(Rpc::with_cookie(a, &d).is_err());
        std::fs::write(&d, "pw\nsecond\n").unwrap();
        let r = Rpc::with_password_file(a, "u", &d).unwrap();
        assert_eq!(r.auth().as_str(), format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("u:pw")));
        assert!(rpc_from(a, None, None, None).is_err());
        assert!(rpc_from(a, Some(&d), Some("u"), Some(&d)).is_err());
        assert!(format!("{r:?}").find("Basic").is_none());
        std::fs::remove_file(&d).unwrap();
    }

    #[test]
    fn bounded_rate_limit_backoff() {
        assert_eq!((0..6).map(|i| retry_delay(i).unwrap().as_secs()).collect::<Vec<_>>(), [2, 4, 8, 16, 32, 60]);
        assert_eq!(retry_delay(6), None);
        assert_eq!(retry_delay(usize::MAX), None);
    }

    #[cfg(feature = "clap")]
    #[test]
    fn public_rpc_has_no_credentials() {
        let args = |s: &str| RpcArgs { rpc: Some(s.to_string()), ..RpcArgs::default() };
        for s in ["http://127.0.0.1:1", "https://example.org/v1", "http://[::1]:65535"] {
            assert!(args(s).require().unwrap().is_url());
        }
        for s in ["", "127.0.0.1:18911", "https://", "http://x:65536", "http://x:bad", "ws://x", "https://user@x", "https://x/#a"] {
            assert!(args(s).require().is_err(), "{s}");
        }
        for a in [
            RpcArgs { rpc_cookie: Some("missing".into()), ..args("https://x") },
            RpcArgs { rpc_user: Some("u".into()), rpc_password_file: Some("missing".into()), ..args("https://x") },
        ] {
            assert!(a.require().unwrap_err().contains("cannot be combined"));
        }
    }

    #[cfg(feature = "clap")]
    #[test]
    fn public_post_retries_only_rate_limit() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc = Rpc::public(&format!("http://{}/rpc", l.local_addr().unwrap())).unwrap();
        let srv = std::thread::spawn(move || {
            for status in ["429 Too Many Requests", "200 OK", "302 Found"] {
                let (mut s, _) = l.accept().unwrap();
                let mut data = Vec::new();
                while !data.ends_with(b"}") {
                    let mut buf = [0; 2048];
                    let n = s.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    data.extend_from_slice(&buf[..n]);
                }
                let req = String::from_utf8(data).unwrap();
                assert!(req.starts_with("POST /rpc "));
                assert!(!req.to_lowercase().contains("authorization:"));
                let body = r#"{"id":1,"result":7}"#;
                write!(s, "HTTP/1.1 {status}\r\nConnection: close\r\nLocation: /other\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        assert_eq!(rpc.call("getinfo", json!([])).unwrap(), json!(7));
        assert!(rpc.call("getinfo", json!([])).is_err());
        srv.join().unwrap();
    }

    #[cfg(feature = "clap")]
    #[test]
    fn lost_submit_reply_reports_txid() {
        use std::io::{Read, Write};
        let key = bombyx_crypto::Keypair::from_seed(&[7; 32]);
        let me = crate::address_of(&key);
        let amount = |n| Amount::from_atoms(n).unwrap();
        let coin = OutPoint { txid: Hash48([1; 48]), index: 0 };
        let chain = bombyx_tx::ChainId::from_network("bombyx-devnet");
        let tx = bombyx_tx::build_signed_transfer(&chain, &[(coin, TxOut::pay(amount(100_000), me), &key)], vec![TxOut::pay(amount(1_000), me)]).unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc = Rpc::public(&format!("http://{}", l.local_addr().unwrap())).unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut data = Vec::new();
            while !data.ends_with(b"}") {
                let mut buf = [0; 4096];
                let n = s.read(&mut buf).unwrap();
                assert_ne!(n, 0);
                data.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let e = submit_tx(&rpc, &tx).unwrap_err();
        srv.join().unwrap();
        assert!(e.contains("502") && e.contains(&tx.txid().to_string()), "{e}");
    }

    #[test]
    fn cookie_reloaded_after_401() {
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("bombyx-rpc-reload-{}", std::process::id()));
        std::fs::write(&dir, "__cookie__:old\n").unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let rpc = Rpc::with_cookie(addr, &dir).unwrap();
        std::fs::write(&dir, "__cookie__:new\n").unwrap();
        let b = |p: &str| base64::engine::general_purpose::STANDARD.encode(format!("__cookie__:{p}"));
        let (old, new) = (b("old"), b("new"));
        let srv = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..3 {
                let (mut s, _) = l.accept().unwrap();
                let (mut req, mut buf) = (Vec::new(), [0u8; 4096]);
                while !req.ends_with(b"}") {
                    let n = s.read(&mut buf).unwrap();
                    assert!(n > 0);
                    req.extend_from_slice(&buf[..n]);
                }
                let req = String::from_utf8_lossy(&req).to_string();
                let ok = req.contains(&format!("Basic {new}"));
                seen.push(if ok { "new" } else if req.contains(&format!("Basic {old}")) { "old" } else { "?" });
                let body = r#"{"jsonrpc":"2.0","id":1,"result":7}"#;
                let resp = if ok {
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                };
                s.write_all(resp.as_bytes()).unwrap();
            }
            seen
        });
        assert_eq!(rpc.call("x", json!([])).unwrap(), json!(7));
        std::fs::write(&dir, "__cookie__:other\n").unwrap();
        let rpc2 = Rpc::with_cookie(addr, &dir).unwrap();
        assert!(rpc2.call("x", json!([])).unwrap_err().contains("unauthorized"));
        assert_eq!(srv.join().unwrap(), vec!["old", "new", "?"]);
        std::fs::remove_file(&dir).unwrap();
    }
}
