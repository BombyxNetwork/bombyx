use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bombyx_consensus::ConsensusParams;
use bombyx_crypto::Address;
use bombyx_primitives::{ATOMS_PER_BOMX, Amount};
use bombyx_tx::{Lock, Transaction};
use bombyx_wallet::account::{DEFAULT_GAP, build_payment, scan, slot};
use bombyx_wallet::hd::MasterSeed;
use bombyx_wallet::keystore::Keystore;
use bombyx_wallet::hd::NetClass;
use bombyx_wallet::rpc::{Rpc, spendable, submit_tx};
use bombyx_wallet::{Result, parse_bomx, parse_user_address};
use serde_json::{Value, json};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 16 * 1024;
const MAX_DEPLOY_BODY: usize = 2 * bombyx_vm::MAX_CODE_BYTES + 4 * 1024;
const LARGE_BODY_PATHS: [&str; 2] = ["/api/contract/deploy/prepare", "/api/bridge/open/finish"];
const PREPARED_TTL: Duration = Duration::from_secs(120);
const MAX_PREPARED: usize = 16;
const INDEX_HTML: &str = include_str!("../../wallet-ui/index.html");

mod bridge;
mod contracts;
mod orders;

enum Action {
    Pay { tx: Transaction, change_index: u32 },
    Tx { tx: Transaction, change_index: u32, kind: &'static str },
    Auth { preview: Box<bombyx_wallet::authorize::AuthPreview>, index: u32 },
}

struct Prepared {
    action: Action,
    created: Instant,
}

pub const WATCH_FORMAT: &str = "bombyx-watch/1";

pub struct WalletServer {
    file: PathBuf,
    params: ConsensusParams,
    rpc: Rpc,
    explorer: Option<SocketAddr>,
    token: String,
    origins: [String; 2],
    hosts: [String; 2],
    ks: Mutex<Keystore>,
    seed: Mutex<Option<MasterSeed>>,
    prepared: Mutex<HashMap<String, Prepared>>,
    watch: Option<Vec<Address>>,
    idle: Option<Duration>,
    last_used: Mutex<Instant>,
    auth_log: Mutex<Option<bombyx_wallet::authorize::AuthLog>>,
    bridges: Mutex<bridge::Bridges>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn random_hex<const N: usize>() -> Result<String> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| format!("system rng: {e}"))?;
    Ok(hex::encode(b))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn fmt_bomx(atoms: u64) -> String {
    format!("{}.{:08}", atoms / ATOMS_PER_BOMX, atoms % ATOMS_PER_BOMX)
}

fn amount_json(a: Amount) -> Value {
    json!({ "atoms": a.atoms().to_string(), "bomx": fmt_bomx(a.atoms()) })
}

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

fn ok(v: Value) -> Response {
    Response { status: 200, content_type: "application/json", body: v.to_string().into_bytes() }
}

fn err(status: u16, msg: impl Into<String>) -> Response {
    Response { status, content_type: "application/json", body: json!({ "error": msg.into() }).to_string().into_bytes() }
}

pub struct Request {
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub origin: Option<String>,
    pub auth: Option<String>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl WalletServer {
    pub fn new(file: &Path, params: ConsensusParams, rpc: Rpc, explorer: Option<SocketAddr>, port: u16, ks: Keystore) -> Result<Self> {
        Self::build(file, params, rpc, explorer, port, ks, None)
    }

    pub fn new_watch(file: &Path, params: ConsensusParams, rpc: Rpc, explorer: Option<SocketAddr>, port: u16) -> Result<Self> {
        let net = NetClass::of(params.network)?;
        let v: Value = serde_json::from_str(&bombyx_wallet::read_file(file)?).map_err(|e| format!("{}: {e}", file.display()))?;
        if v.get("format").and_then(Value::as_str) != Some(WATCH_FORMAT) {
            return Err(format!("{}: not a {WATCH_FORMAT} file", file.display()));
        }
        if v.get("network").and_then(Value::as_str) != Some(params.network) {
            return Err(format!("{}: watch file is for another network", file.display()));
        }
        let addrs = v
            .get("addresses")
            .and_then(Value::as_array)
            .ok_or("watch file: addresses must be an array")?
            .iter()
            .map(|a| parse_user_address(a.as_str().ok_or("watch file: addresses must be strings")?, net))
            .collect::<Result<Vec<_>>>()?;
        if addrs.is_empty() || addrs.len() > MAX_WATCH {
            return Err(format!("watch file must list 1..={MAX_WATCH} addresses"));
        }
        let ks = Keystore::create(net, &[0u8; 32], "", "watch-only", bombyx_wallet::keystore::KDF_MIN)?;
        Self::build(file, params, rpc, explorer, port, ks, Some(addrs))
    }

    fn build(file: &Path, params: ConsensusParams, rpc: Rpc, explorer: Option<SocketAddr>, port: u16, ks: Keystore, watch: Option<Vec<Address>>) -> Result<Self> {
        let hosts = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
        let origins = [format!("http://{}", hosts[0]), format!("http://{}", hosts[1])];
        Ok(Self {
            file: file.to_path_buf(),
            params,
            rpc,
            explorer,
            token: random_hex::<32>()?,
            origins,
            hosts,
            ks: Mutex::new(ks),
            seed: Mutex::new(None),
            prepared: Mutex::new(HashMap::new()),
            watch,
            idle: Some(DEFAULT_IDLE),
            last_used: Mutex::new(Instant::now()),
            auth_log: Mutex::new(None),
            bridges: Mutex::new(bridge::Bridges::default()),
        })
    }

    pub fn set_idle(&mut self, idle: Option<Duration>) {
        self.idle = idle;
    }

    pub fn idle_check(&self) {
        let Some(idle) = self.idle else { return };
        if lock(&self.last_used).elapsed() >= idle {
            self.lock_now();
        }
    }

    fn lock_now(&self) {
        *lock(&self.seed) = None;
        lock(&self.prepared).clear();
    }

    fn signing(&self) -> std::result::Result<(), Response> {
        if self.watch.is_some() { Err(err(403, "watch-only wallet: no keys")) } else { Ok(()) }
    }

    fn stash(&self, action: Action) -> std::result::Result<String, Response> {
        let id = random_hex::<16>().map_err(|e| err(500, e))?;
        let mut p = lock(&self.prepared);
        p.retain(|_, x| x.created.elapsed() < PREPARED_TTL);
        if p.len() >= MAX_PREPARED {
            return Err(err(429, "too many pending confirmations"));
        }
        p.insert(id.clone(), Prepared { action, created: Instant::now() });
        Ok(id)
    }

    fn take(&self, body: &Value) -> std::result::Result<Action, Response> {
        let id = body.get("id").and_then(Value::as_str).ok_or_else(|| err(400, "id required"))?;
        let p = lock(&self.prepared).remove(id).ok_or_else(|| err(404, "unknown or already used id"))?;
        if p.created.elapsed() >= PREPARED_TTL {
            return Err(err(410, "expired; prepare again"));
        }
        if lock(&self.seed).is_none() {
            return Err(err(423, "wallet is locked"));
        }
        Ok(p.action)
    }

    pub fn url(&self) -> String {
        format!("http://{}/#token={}", self.hosts[0], self.token)
    }

    pub fn unlock(&self, password: &str) -> Result<()> {
        if self.watch.is_some() {
            return Err("watch-only wallet".into());
        }
        let seed = lock(&self.ks).unlock(password)?.seed;
        *lock(&self.seed) = Some(seed);
        Ok(())
    }

    fn seed(&self) -> std::result::Result<MutexGuard<'_, Option<MasterSeed>>, Response> {
        let g = lock(&self.seed);
        if g.is_none() {
            return Err(err(423, "wallet is locked"));
        }
        Ok(g)
    }

    pub fn handle(&self, r: &Request) -> Response {
        if !r.host.as_deref().is_some_and(|h| self.hosts.iter().any(|x| x == h)) {
            return err(421, "bad host");
        }
        if r.origin.as_deref().is_some_and(|o| !self.origins.iter().any(|x| x == o)) {
            return err(403, "cross-origin request refused");
        }
        if r.method == "GET" && r.path == "/" {
            return Response { status: 200, content_type: "text/html; charset=utf-8", body: INDEX_HTML.as_bytes().to_vec() };
        }
        if !r.path.starts_with("/api/") {
            return err(404, "not found");
        }
        let presented = r.auth.as_deref().and_then(|a| a.strip_prefix("Bearer ")).unwrap_or("");
        let bridge_op = r.path.strip_prefix("/api/bridge/").filter(|rest| bridge::bridge_token_route(&r.method, rest));
        if bridge_op.is_none() && !ct_eq(presented.as_bytes(), self.token.as_bytes()) {
            return err(401, "missing or bad session token");
        }
        self.idle_check();
        if bridge_op.is_none() {
            *lock(&self.last_used) = Instant::now();
        }
        let body: Value = if r.method == "POST" {
            if r.content_type.as_deref().map(|c| c.split(';').next().unwrap_or("").trim()) != Some("application/json") {
                return err(415, "content-type must be application/json");
            }
            match serde_json::from_slice(&r.body) {
                Ok(v) => v,
                Err(e) => return err(400, format!("bad json: {e}")),
            }
        } else {
            Value::Null
        };
        if let Some(rest) = bridge_op {
            if let Err(r) = self.signing() {
                return r;
            }
            return self.bridge_call(presented, &r.method, rest, &body);
        }
        let res = match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/api/status") => self.status(),
            ("POST", "/api/unlock") => return self.api_unlock(&body),
            ("POST", "/api/lock") => {
                self.lock_now();
                Ok(json!({ "locked": true }))
            }
            ("GET", "/api/balance") => return self.balance(),
            ("GET", "/api/addresses") => return self.addresses(),
            ("POST", "/api/address/new") => return self.new_address(),
            ("POST", "/api/send/prepare") => return self.prepare(&body),
            ("POST", "/api/send/confirm") => return self.confirm(&body),
            ("GET", "/api/history") => return self.history(),
            ("GET", "/api/orders") => return self.orders(),
            ("POST", p) if p.starts_with("/api/order/") => return self.order_post(p, &body),
            (m, p) if p.starts_with("/api/bridge/") => return self.bridge_session(m, &p["/api/bridge/".len()..], &body),
            ("GET", p) if p.starts_with("/api/contract/idl/") => return self.contract_idl(&p["/api/contract/idl/".len()..]),
            ("POST", p) if p.starts_with("/api/contract/") => return self.contract_post(&p["/api/contract/".len()..], &body),
            _ => return err(404, "not found"),
        };
        res.map_or_else(|e| err(502, e), ok)
    }

    fn status(&self) -> Result<Value> {
        let info = bombyx_wallet::rpc::info(&self.rpc).ok();
        let height = info.as_ref().map(|i| i.height);
        Ok(json!({
            "network": self.params.network.to_string(),
            "locked": lock(&self.seed).is_none(),
            "watch_only": self.watch.is_some(),
            "idle_lock_secs": self.idle.map(|d| d.as_secs()),
            "node_height": height,
            "node_reachable": info.is_some(),
            "next_index": if self.watch.is_some() { 0 } else { lock(&self.ks).next_index.max(1) },
            "explorer": self.explorer.is_some(),
        }))
    }

    fn api_unlock(&self, body: &Value) -> Response {
        let Some(pw) = body.get("password").and_then(Value::as_str) else { return err(400, "password required") };
        let pw = zeroize::Zeroizing::new(pw.to_string());
        match self.unlock(&pw) {
            Ok(()) => ok(json!({ "locked": false })),
            Err(_) => {
                std::thread::sleep(Duration::from_secs(1));
                err(403, "wrong password")
            }
        }
    }

    fn persist_next(&self, next: u32) -> Result<()> {
        let mut ks = lock(&self.ks);
        if next > ks.next_index {
            ks.next_index = next;
            ks.save_replace(&self.file)?;
        }
        Ok(())
    }

    fn known_addresses(&self) -> std::result::Result<Vec<(u32, Address)>, Response> {
        if let Some(w) = &self.watch {
            return w.iter().enumerate().map(|(i, a)| Ok((u32::try_from(i).map_err(|_| err(500, "too many"))?, *a))).collect();
        }
        let g = self.seed()?;
        let Some(seed) = g.as_ref() else { return Err(err(423, "wallet is locked")) };
        let ks = lock(&self.ks);
        Ok((0..ks.next_index.max(1)).map(|i| (i, slot(seed, ks.net, i).address)).collect())
    }

    fn net(&self) -> NetClass {
        lock(&self.ks).net
    }

    fn watch_balance(&self, addrs: &[Address]) -> Response {
        let net = self.net();
        let (mut rows, mut total) = (Vec::new(), Amount::ZERO);
        for (i, a) in addrs.iter().enumerate() {
            let coins = match spendable(&self.rpc, *a) {
                Ok(c) => c,
                Err(e) => return err(502, e),
            };
            let Ok(sum) = Amount::sum(coins.iter().map(|(_, o)| o.value)) else { return err(500, "balance overflow") };
            let Ok(t) = total.checked_add(sum) else { return err(500, "balance overflow") };
            total = t;
            if !coins.is_empty() {
                rows.push(json!({ "index": i, "address": a.to_text(net), "atoms": sum.atoms().to_string(), "bomx": fmt_bomx(sum.atoms()), "coins": coins.len() }));
            }
        }
        ok(json!({ "total": amount_json(total), "addresses": rows, "next_index": addrs.len() }))
    }

    fn balance(&self) -> Response {
        if let Some(w) = &self.watch {
            return self.watch_balance(w);
        }
        let g = match self.seed() {
            Ok(g) => g,
            Err(r) => return r,
        };
        let Some(seed) = g.as_ref() else { return err(423, "wallet is locked") };
        let (net, next) = {
            let ks = lock(&self.ks);
            (ks.net, ks.next_index)
        };
        let s = match scan(&self.rpc, seed, net, next, DEFAULT_GAP) {
            Ok(s) => s,
            Err(e) => return err(502, e),
        };
        let mut rows = Vec::new();
        for (k, sl) in s.slots.iter().enumerate() {
            let mut sum = 0u64;
            let mut n = 0usize;
            for (_, _, o) in s.coins.iter().filter(|(i, _, _)| *i == k) {
                sum = match sum.checked_add(o.value.atoms()) {
                    Some(v) => v,
                    None => return err(500, "balance overflow"),
                };
                n += 1;
            }
            if n > 0 {
                rows.push(json!({ "index": sl.index, "address": sl.address.to_text(net), "atoms": sum.to_string(), "bomx": fmt_bomx(sum), "coins": n }));
            }
        }
        let total = match s.total() {
            Ok(t) => t,
            Err(e) => return err(500, e),
        };
        drop(g);
        if let Err(e) = self.persist_next(s.next_index) {
            return err(500, e);
        }
        ok(json!({ "total": amount_json(total), "addresses": rows, "next_index": s.next_index }))
    }

    fn addresses(&self) -> Response {
        let net = self.net();
        match self.known_addresses() {
            Ok(l) => ok(json!({ "addresses": l.iter().map(|(i, a)| json!({ "index": i, "address": a.to_text(net) })).collect::<Vec<_>>() })),
            Err(r) => r,
        }
    }

    fn new_address(&self) -> Response {
        if let Err(r) = self.signing() {
            return r;
        }
        let g = match self.seed() {
            Ok(g) => g,
            Err(r) => return r,
        };
        let Some(seed) = g.as_ref() else { return err(423, "wallet is locked") };
        let mut ks = lock(&self.ks);
        let i = ks.next_index;
        let Some(next) = i.checked_add(1) else { return err(500, "index overflow") };
        ks.next_index = next;
        if let Err(e) = ks.save_replace(&self.file) {
            return err(500, e);
        }
        ok(json!({ "index": i, "address": slot(seed, ks.net, i).address.to_text(ks.net) }))
    }

    fn prepare(&self, body: &Value) -> Response {
        if let Err(r) = self.signing() {
            return r;
        }
        let net = lock(&self.ks).net;
        let to = match body.get("to").and_then(Value::as_str).map(|s| parse_user_address(s, net)) {
            Some(Ok(a)) => a,
            Some(Err(e)) => return err(400, e),
            None => return err(400, "to required"),
        };
        let amount = match body.get("amount").and_then(Value::as_str).map(parse_bomx) {
            Some(Ok(a)) if a > Amount::ZERO => a,
            Some(Ok(_)) => return err(400, "amount must be positive"),
            Some(Err(e)) => return err(400, e),
            None => return err(400, "amount (BOMX string) required"),
        };
        let fee = match body.get("fee_atoms") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_str().and_then(|s| s.parse::<u64>().ok()).map(Amount::from_atoms) {
                Some(Ok(f)) => Some(f),
                _ => return err(400, "fee_atoms must be a decimal string"),
            },
        };
        match bombyx_wallet::rpc::account(&self.rpc, to.0) {
            Ok(None) => {}
            Ok(Some(a)) => return err(400, bombyx_wallet::rpc::payee_error(a.executable)),
            Err(e) => return err(502, e),
        }
        let g = match self.seed() {
            Ok(g) => g,
            Err(r) => return r,
        };
        let Some(seed) = g.as_ref() else { return err(423, "wallet is locked") };
        let (net, next) = {
            let ks = lock(&self.ks);
            (ks.net, ks.next_index)
        };
        let s = match scan(&self.rpc, seed, net, next, DEFAULT_GAP) {
            Ok(s) => s,
            Err(e) => return err(502, e),
        };
        let change_index = s.next_index;
        let change = slot(seed, net, change_index).address;
        let coins: Vec<_> = s.coins.iter().map(|(k, op, o)| (*op, o.clone(), &s.slots[*k].key)).collect();
        let reg = match bombyx_wallet::rpc::registered(&self.rpc, coins.iter().filter_map(|(_, o, _)| o.lock.signer())) {
            Ok(r) => r,
            Err(e) => return err(502, e),
        };
        let (tx, fee) = match build_payment(&self.params.chain_id, &coins, &reg, to, amount, fee, change) {
            Ok(v) => v,
            Err(e) => return err(400, e),
        };
        let summary = match summarize(&tx, to, change, |op| s.coins.iter().find(|(_, o, _)| o == op).map(|(_, _, t)| t.value)) {
            Ok(v) => v,
            Err(e) => return err(500, e),
        };
        drop(g);
        if summary.paid != amount || summary.fee != fee {
            return err(500, "internal: built transaction does not match request");
        }
        let size = tx.encode().len();
        let txid = tx.txid().to_string();
        let tx_hex = hex::encode(tx.encode());
        let Some(spent) = spent_hex(&tx, |op| s.coins.iter().find(|(_, o, _)| o == op).map(|(_, _, t)| t)) else {
            return err(500, "internal: spent output missing");
        };
        let id = match self.stash(Action::Pay { tx, change_index }) {
            Ok(id) => id,
            Err(r) => return r,
        };
        ok(json!({
            "id": id,
            "txid": txid,
            "to": to.to_text(net),
            "amount": amount_json(summary.paid),
            "fee": amount_json(summary.fee),
            "change": amount_json(summary.change),
            "change_address": change.to_text(net),
            "inputs": summary.inputs,
            "inputs_total": amount_json(summary.inputs_total),
            "size": size,
            "tx_hex": tx_hex,
            "spent_hex": spent,
            "expires_in_secs": PREPARED_TTL.as_secs(),
        }))
    }

    fn confirm(&self, body: &Value) -> Response {
        let (tx, change_index) = match self.take(body) {
            Ok(Action::Pay { tx, change_index }) => (tx, change_index),
            Ok(_) => return err(400, "id is not a payment"),
            Err(r) => return r,
        };
        let Some(next) = change_index.checked_add(1) else { return err(500, "index overflow") };
        if let Err(e) = self.persist_next(next) {
            return err(500, e);
        }
        match submit_tx(&self.rpc, &tx) {
            Ok(_) => ok(json!({ "txid": tx.txid().to_string() })),
            Err(e) => err(502, format!("node refused: {e}")),
        }
    }

    fn history(&self) -> Response {
        let known = match self.known_addresses() {
            Ok(l) => l,
            Err(r) => return r,
        };
        let Some(ex) = self.explorer else {
            let addrs: Vec<Address> = known.iter().map(|(_, a)| *a).collect();
            return self.node_history(&addrs).map_or_else(|e| err(502, e), ok);
        };
        let addrs: Vec<String> = known.iter().map(|(_, a)| a.0.to_string()).collect();
        let mut merged: HashMap<String, (Option<u64>, i128)> = HashMap::new();
        let mut truncated = false;
        for a in &addrs {
            let v = match http_get_json(ex, &format!("/api/address/{a}?limit={HISTORY_LIMIT}")) {
                Ok(v) => v,
                Err(e) => return err(502, format!("explorer: {e}")),
            };
            let list = v.get("txs").and_then(Value::as_array);
            truncated |= list.is_some_and(|l| l.len() >= HISTORY_LIMIT);
            for t in list.into_iter().flatten() {
                let (Some(txid), Some(d)) = (t.get("txid").and_then(Value::as_str), t.get("delta_atoms").and_then(Value::as_str)) else {
                    continue;
                };
                let Ok(d) = d.parse::<i128>() else { continue };
                let e = merged.entry(txid.to_string()).or_insert((t.get("height").and_then(Value::as_u64), 0));
                e.1 = e.1.saturating_add(d);
            }
        }
        let mut list: Vec<(String, Option<u64>, i128)> = merged.into_iter().map(|(k, (h, d))| (k, h, d)).collect();
        list.sort_by(|a, b| b.1.unwrap_or(u64::MAX).cmp(&a.1.unwrap_or(u64::MAX)).then(a.0.cmp(&b.0)));
        let txs: Vec<Value> = list
            .into_iter()
            .map(|(txid, h, d)| {
                let mag = u64::try_from(d.unsigned_abs()).unwrap_or(u64::MAX);
                json!({ "txid": txid, "height": h, "delta_atoms": d.to_string(), "delta_bomx": format!("{}{}", if d < 0 { "-" } else { "" }, fmt_bomx(mag)) })
            })
            .collect();
        ok(json!({ "available": true, "truncated": truncated, "txs": txs }))
    }
}

const HISTORY_LIMIT: usize = 100;
const MAX_WATCH: usize = 1_000;
pub const DEFAULT_IDLE: Duration = Duration::from_secs(15 * 60);

struct Summary {
    paid: Amount,
    fee: Amount,
    change: Amount,
    inputs: usize,
    inputs_total: Amount,
}

pub(super) fn spent_hex<'a>(tx: &Transaction, out_of: impl Fn(&bombyx_tx::OutPoint) -> Option<&'a bombyx_tx::TxOut>) -> Option<Vec<String>> {
    tx.spent_outpoints()
        .iter()
        .map(|op| {
            out_of(op).map(|o| {
                let mut w = bombyx_tx::codec::Writer::new();
                o.write(&mut w);
                hex::encode(w.into_bytes())
            })
        })
        .collect()
}

fn summarize(tx: &Transaction, to: Address, change: Address, value_of: impl Fn(&bombyx_tx::OutPoint) -> Option<Amount>) -> Result<Summary> {
    let Transaction::Transfer { inputs, outputs } = tx else { return Err("not a transfer".into()) };
    let add = |a: Amount, b: Amount| a.checked_add(b).map_err(|e| e.to_string());
    let (mut paid, mut back, mut out_total, mut in_total) = (Amount::ZERO, Amount::ZERO, Amount::ZERO, Amount::ZERO);
    for o in outputs {
        match &o.lock {
            Lock::Pay(a) if *a == to => paid = add(paid, o.value)?,
            Lock::Pay(a) if *a == change => back = add(back, o.value)?,
            _ => return Err("unexpected output in built transaction".into()),
        }
        out_total = add(out_total, o.value)?;
    }
    for op in tx.spent_outpoints() {
        in_total = add(in_total, value_of(&op).ok_or("input not owned by this wallet")?)?;
    }
    let fee = in_total.checked_sub(out_total).map_err(|e| e.to_string())?;
    Ok(Summary { paid, fee, change: back, inputs: inputs.len(), inputs_total: in_total })
}

fn http_get_json(addr: SocketAddr, path: &str) -> Result<Value> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    write!(s, "GET {path} HTTP/1.0\r\nHost: {addr}\r\nAccept: application/json\r\n\r\n").map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.take(4 * 1024 * 1024).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let pos = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad http response")?;
    let head = String::from_utf8_lossy(&buf[..pos]);
    if head.lines().next().is_none_or(|l| l.split_whitespace().nth(1) != Some("200")) {
        return Err(head.lines().next().unwrap_or("").to_string());
    }
    serde_json::from_slice(&buf[pos + 4..]).map_err(|e| e.to_string())
}

fn read_request(s: &TcpStream) -> Result<Request> {
    let mut r = BufReader::new(s.try_clone().map_err(|e| e.to_string())?.take((MAX_HEAD + MAX_DEPLOY_BODY) as u64));
    let mut line = String::new();
    let mut head_len = 0usize;
    let mut next_line = |r: &mut BufReader<_>, line: &mut String| -> Result<()> {
        line.clear();
        let n = r.read_line(line).map_err(|e| e.to_string())?;
        head_len += n;
        if n == 0 || head_len > MAX_HEAD {
            return Err("bad request head".into());
        }
        Ok(())
    };
    next_line(&mut r, &mut line)?;
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or("no method")?.to_string();
    let target = parts.next().ok_or("no path")?;
    let path = target.split('?').next().unwrap_or("").to_string();
    let (mut host, mut origin, mut auth, mut ctype, mut len) = (None, None, None, None, 0usize);
    loop {
        next_line(&mut r, &mut line)?;
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        let Some((k, v)) = l.split_once(':') else { return Err("bad header".into()) };
        let v = v.trim().to_string();
        match k.trim().to_ascii_lowercase().as_str() {
            "host" => host = Some(v),
            "origin" => origin = Some(v),
            "authorization" => auth = Some(v),
            "content-type" => ctype = Some(v),
            "content-length" => len = v.parse().map_err(|_| "bad content-length")?,
            "transfer-encoding" => return Err("transfer-encoding not supported".into()),
            _ => {}
        }
    }
    if len > if LARGE_BODY_PATHS.contains(&path.as_str()) { MAX_DEPLOY_BODY } else { MAX_BODY } {
        return Err("body too large".into());
    }
    // Read incrementally instead of pre-allocating full Content-Length before bytes arrive.
    let mut body = Vec::with_capacity(len.min(4096));
    r.take(len as u64).read_to_end(&mut body).map_err(|e| e.to_string())?;
    if body.len() != len {
        return Err("truncated request body".into());
    }
    Ok(Request { method, path, host, origin, auth, content_type: ctype, body })
}

fn write_response(mut s: &TcpStream, r: &Response) {
    let reason = match r.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        410 => "Gone",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        423 => "Locked",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let csp = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src data:; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
    let head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {csp}\r\nConnection: close\r\n\r\n",
        r.status,
        r.content_type,
        r.body.len()
    );
    let _ = s.write_all(head.as_bytes()).and_then(|()| s.write_all(&r.body));
}

pub fn serve(l: TcpListener, srv: Arc<WalletServer>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const MAX_CONNS: usize = 32;
    let active = Arc::new(AtomicUsize::new(0));
    let w = Arc::downgrade(&srv);
    std::thread::spawn(move || {
        while let Some(s) = w.upgrade() {
            s.idle_check();
            drop(s);
            std::thread::sleep(Duration::from_secs(30));
        }
    });
    for s in l.incoming().flatten() {
        let cur = active.fetch_add(1, Ordering::AcqRel);
        if cur >= MAX_CONNS {
            active.fetch_sub(1, Ordering::AcqRel);
            write_response(&s, &err(503, "wallet server busy"));
            continue;
        }
        let (srv, active) = (srv.clone(), active.clone());
        std::thread::spawn(move || {
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
            match read_request(&s) {
                Ok(req) => write_response(&s, &srv.handle(&req)),
                Err(e) => write_response(&s, &err(400, e)),
            }
            active.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use bombyx_crypto::Keypair;
    use bombyx_wallet::hd::{NetClass, new_entropy};
    use bombyx_wallet::keystore::KDF_MIN;
    use bombyx_wallet::rpc::spendable;

    use super::*;
    use crate::testnode::TestNode;

    const PORT: u16 = 8091;

    struct T {
        node: TestNode,
        n: Arc<bombyx_net::NodeHandle>,
        rpc: Rpc,
        srv: WalletServer,
        dir: PathBuf,
    }

    impl T {
        fn new(tag: &str) -> Self {
            let node = TestNode::new(&format!("wserve-{tag}"), &[]);
            let p = node.n.params().clone();
            let (n, rpc, dir) = (node.n.clone(), node.rpc.clone(), node.dir.clone());
            let file = dir.join("w.json");
            let net = NetClass::of(p.network).unwrap();
            Keystore::create(net, &new_entropy().unwrap(), "", "pw", KDF_MIN).unwrap().save_new(&file).unwrap();
            let srv = WalletServer::new(&file, p, rpc.clone(), None, PORT, Keystore::load(&file).unwrap()).unwrap();
            Self { node, n, rpc, srv, dir }
        }
        fn mine_to(&self, a: Address) {
            self.node.fund(a);
        }
        fn req(&self, method: &str, path: &str, body: Option<Value>) -> Request {
            Request {
                method: method.into(),
                path: path.into(),
                host: Some(format!("127.0.0.1:{PORT}")),
                origin: Some(format!("http://127.0.0.1:{PORT}")),
                auth: Some(format!("Bearer {}", self.srv.token)),
                content_type: body.as_ref().map(|_| "application/json".into()),
                body: body.map(|b| b.to_string().into_bytes()).unwrap_or_default(),
            }
        }
        fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
            let r = self.srv.handle(&self.req(method, path, body));
            (r.status, serde_json::from_slice(&r.body).unwrap_or(Value::Null))
        }
    }

    #[test]
    fn browser_attack_surface_is_closed() {
        let t = T::new("sec");
        assert_eq!(t.call("GET", "/api/status", None).0, 200);
        let mut r = t.req("GET", "/api/status", None);
        r.host = Some(format!("evil.example:{PORT}"));
        assert_eq!(t.srv.handle(&r).status, 421);
        let mut r = t.req("GET", "/", None);
        r.host = None;
        assert_eq!(t.srv.handle(&r).status, 421);
        let mut r = t.req("GET", "/api/status", None);
        r.origin = Some("https://evil.example".into());
        assert_eq!(t.srv.handle(&r).status, 403);
        for auth in [None, Some("Bearer x".to_string()), Some(format!("Bearer {}", "0".repeat(64)))] {
            let mut r = t.req("GET", "/api/status", None);
            r.auth = auth;
            assert_eq!(t.srv.handle(&r).status, 401);
        }
        let mut r = t.req("POST", "/api/lock", Some(json!({})));
        r.content_type = Some("application/x-www-form-urlencoded".into());
        assert_eq!(t.srv.handle(&r).status, 415);
        assert_eq!(t.call("GET", "/api/addresses", None).0, 423);
        assert_eq!(t.call("POST", "/api/send/prepare", Some(json!({"to": "x", "amount": "1"}))).0, 400);
        assert_eq!(t.call("POST", "/api/unlock", Some(json!({"password": "nope"}))).0, 403);
        assert_eq!(t.call("POST", "/api/unlock", Some(json!({"password": "pw"}))).0, 200);
        assert_eq!(t.call("GET", "/api/addresses", None).0, 200);
    }

    #[test]
    fn two_step_payment_signs_exactly_what_is_shown() {
        let t = T::new("pay");
        t.call("POST", "/api/unlock", Some(json!({"password": "pw"})));
        let (_, a) = t.call("GET", "/api/addresses", None);
        let me = bombyx_crypto::Address::from_text(a["addresses"][0]["address"].as_str().unwrap()).unwrap().1;
        let other = bombyx_wallet::address_of(&Keypair::from_seed(&[9; 32]));
        t.mine_to(me);
        let (st, b) = t.call("GET", "/api/balance", None);
        assert_eq!(st, 200);
        let reward: u64 = b["total"]["atoms"].as_str().unwrap().parse().unwrap();
        assert!(reward > 0);

        let to = Address(bombyx_primitives::Hash32([0x55; 32]));
        for bad in [to.to_text(NetClass::Main), to.to_text(NetClass::Test), to.to_text(NetClass::Dev).replace("dbx1q", "dbx1p")] {
            assert_eq!(t.call("POST", "/api/send/prepare", Some(json!({"to": bad, "amount": "1.5"}))).0, 400);
        }
        let (st, p) = t.call("POST", "/api/send/prepare", Some(json!({"to": to.to_text(NetClass::Dev), "amount": "1.5"})));
        assert_eq!(st, 200, "{p}");
        assert_eq!(p["to"], to.to_text(NetClass::Dev));
        let n = |v: &Value| v["atoms"].as_str().unwrap().parse::<u64>().unwrap();
        assert_eq!(n(&p["amount"]), 150_000_000);
        assert_eq!(n(&p["amount"]) + n(&p["change"]) + n(&p["fee"]), n(&p["inputs_total"]));
        assert_eq!(n(&p["inputs_total"]), reward);
        let tx = Transaction::decode(&hex::decode(p["tx_hex"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(tx.txid().to_string(), p["txid"]);
        let spent: Vec<_> = p["spent_hex"].as_array().unwrap().iter().map(|h| hex::decode(h.as_str().unwrap()).unwrap()).collect();
        assert_eq!(spent.len(), tx.spent_outpoints().len());
        let spent_total: u64 = spent.iter().map(|b| u64::from_le_bytes(b[..8].try_into().unwrap())).sum();
        assert_eq!(spent_total, n(&p["inputs_total"]));
        assert!(t.n.mempool().unwrap().is_empty());
        let id = p["id"].as_str().unwrap();
        let (st, c) = t.call("POST", "/api/send/confirm", Some(json!({"id": id})));
        assert_eq!(st, 200, "{c}");
        assert_eq!(c["txid"], p["txid"]);
        assert_eq!(t.call("POST", "/api/send/confirm", Some(json!({"id": id}))).0, 404);
        t.mine_to(other);
        assert_eq!(spendable(&t.rpc, to).unwrap().iter().map(|(_, o)| o.value.atoms()).sum::<u64>(), 150_000_000);
        assert!(Keystore::load(&t.dir.join("w.json")).unwrap().next_index >= 2);
        let (_, p2) = t.call("POST", "/api/send/prepare", Some(json!({"to": to.0.to_string(), "amount": "0.1"})));
        t.call("POST", "/api/lock", Some(json!({})));
        assert_eq!(t.call("POST", "/api/send/confirm", Some(json!({"id": p2["id"]}))).0, 404);
        t.call("POST", "/api/unlock", Some(json!({"password": "pw"})));
        for bad in ["-1", "1e3", "0.000000001", "0"] {
            assert_eq!(t.call("POST", "/api/send/prepare", Some(json!({"to": to.0.to_string(), "amount": bad}))).0, 400, "{bad}");
        }
    }

    #[test]
    fn http_parser_limits() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            read_request(&s).map(|r| r.body.len())
        });
        let mut c = TcpStream::connect(a).unwrap();
        write!(c, "POST /api/x HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n", MAX_BODY + 1).unwrap();
        assert!(h.join().unwrap().unwrap_err().contains("too large"));
    }

    fn slot0(t: &T) -> Keypair {
        let ks = Keystore::load(&t.srv.file).unwrap();
        slot(&ks.unlock("pw").unwrap().seed, ks.net, 0).key
    }

    #[test]
    fn idle_lock_and_watch_only() {
        let mut t = T::new("idle");
        t.srv.set_idle(Some(Duration::from_millis(50)));
        assert_eq!(t.call("POST", "/api/unlock", Some(json!({"password": "pw"}))).0, 200);
        assert_eq!(t.call("GET", "/api/addresses", None).0, 200);
        std::thread::sleep(Duration::from_millis(80));
        t.srv.idle_check();
        assert_eq!(t.call("GET", "/api/addresses", None).0, 423, "auto-locks after idle");
        assert_eq!(t.call("GET", "/api/status", None).1["locked"], json!(true));

        let me = bombyx_wallet::address_of(&slot0(&t));
        t.mine_to(me);
        let wf = t.dir.join("watch.json");
        std::fs::write(&wf, json!({"format": WATCH_FORMAT, "network": "bombyx-devnet", "addresses": [me.to_text(NetClass::Dev)]}).to_string()).unwrap();
        let w = WalletServer::new_watch(&wf, ConsensusParams::devnet(), t.rpc.clone(), None, PORT).unwrap();
        let call = |m: &str, p: &str, b: Option<Value>| {
            let mut r = t.req(m, p, b);
            r.auth = Some(format!("Bearer {}", w.token));
            let x = w.handle(&r);
            (x.status, serde_json::from_slice::<Value>(&x.body).unwrap_or(Value::Null))
        };
        let (st, b) = call("GET", "/api/balance", None);
        assert_eq!(st, 200, "{b}");
        assert_eq!(b["addresses"][0]["address"], me.to_text(NetClass::Dev));
        assert_eq!(call("GET", "/api/status", None).1["watch_only"], json!(true));
        assert_eq!(call("POST", "/api/unlock", Some(json!({"password": "pw"}))).0, 403);
        assert_eq!(call("POST", "/api/send/prepare", Some(json!({"to": me.to_text(NetClass::Dev), "amount": "1"}))).0, 403);
        assert_eq!(call("POST", "/api/address/new", Some(json!({}))).0, 403);
        let oid = "0".repeat(96);
        assert_eq!(call("POST", &format!("/api/order/{oid}/authorize/prepare"), Some(json!({"kind": "close", "cumulative": "1"}))).0, 403);
        assert_eq!(call("GET", "/api/orders", None).1["orders"], json!([]));
        let (st, h) = call("GET", "/api/history", None);
        assert_eq!((st, h["source"].clone()), (200, json!("node")), "{h}");
        assert_eq!(h["txs"].as_array().unwrap().len(), 1);
        std::fs::write(&wf, json!({"format": WATCH_FORMAT, "network": "bombyx-testnet", "addresses": [me.to_text(NetClass::Dev)]}).to_string()).unwrap();
        assert!(WalletServer::new_watch(&wf, ConsensusParams::devnet(), t.rpc.clone(), None, PORT).is_err());
    }

    #[test]
    fn order_list_and_two_step_authorization() {
        use bombyx_tx::OrderTerms;
        use bombyx_wallet::open::{Draft, accept, finish_open, propose};
        let t = T::new("orders");
        let chain = t.srv.params.chain_id;
        let cust = slot0(&t);
        let prov = Keypair::from_seed(&[2; 32]);
        let (ca, pa) = (bombyx_wallet::address_of(&cust), bombyx_wallet::address_of(&prov));
        t.mine_to(ca);
        t.mine_to(pa);
        let bomx = |v: u64| Amount::from_atoms(v * 1_000).unwrap();
        let terms = OrderTerms {
            customer: ca,
            provider: pa,
            gateway: Address(bombyx_primitives::Hash32([3; 32])),
            arbitrator: Address(bombyx_primitives::Hash32([4; 32])),
            budget: bomx(5_000),
            bond_required: bomx(2_000),
            dispute_deposit: bomx(1_000),
            max_penalty: bomx(1_000),
            challenge_blocks: 20,
            review_blocks: 20,
            arb_blocks: 20,
        };
        let d = propose(&t.rpc, &cust, terms).unwrap();
        let d = accept(&t.rpc, &chain, &prov, Draft::decode(&d.encode()).unwrap()).unwrap();
        let oid = d.order_id().unwrap();
        submit_tx(&t.rpc, &finish_open(&chain, &cust, d).unwrap()).unwrap();
        t.mine_to(pa);

        t.call("POST", "/api/unlock", Some(json!({"password": "pw"})));
        let (st, l) = t.call("GET", "/api/orders", None);
        assert_eq!(st, 200, "{l}");
        let o = &l["orders"][0];
        assert_eq!((o["order_id"].as_str(), o["roles"].clone()), (Some(oid.to_string().as_str()), json!(["customer"])));
        assert_eq!(o["terms"]["budget"], json!(bomx(5_000).atoms().to_string()));
        assert_eq!(o["signed"], json!({"receipt": null, "batch": null}));

        let path = |op: &str| format!("/api/order/{oid}/authorize/{op}");
        let rc = |c: u64| json!({"kind": "receipt", "seq": 1, "cumulative": c.to_string()});
        let (st, p) = t.call("POST", &path("prepare"), Some(rc(1_000)));
        assert_eq!(st, 200, "{p}");
        let pv = &p["preview"];
        assert_eq!((pv["kind"].as_str(), pv["role"].as_str(), pv["delta"].as_str()), (Some("receipt"), Some("customer"), Some("1000")));
        assert_eq!(pv["counterparty"], json!(pa.0.to_string()));
        let (st, c) = t.call("POST", &path("confirm"), Some(json!({"id": p["id"]})));
        assert_eq!(st, 200, "{c}");
        let f = bombyx_wallet::auth::AuthFile::decode(c["auth"].as_str().unwrap()).unwrap();
        let msg = bombyx_tx::order::receipt_msg(&chain, &oid, pv["seq"].as_u64().unwrap(), Amount::from_atoms(pv["cumulative"].as_str().unwrap().parse().unwrap()).unwrap());
        assert_eq!(f.auth.policy.address(), ca);
        assert_eq!(f.auth.policy.authorizes(&msg, &f.auth.signature), Ok(true));
        assert_eq!(t.call("POST", &path("confirm"), Some(json!({"id": p["id"]}))).0, 404, "single use");
        assert_eq!(t.call("GET", "/api/orders", None).1["orders"][0]["signed"]["receipt"], json!({"seq": 1, "cumulative": "1000"}));
        assert_eq!(t.call("POST", &path("prepare"), Some(rc(900))).0, 400);
        let (_, p2) = t.call("POST", &path("prepare"), Some(json!({"kind": "receipt", "seq": 2, "cumulative": "1500"})));
        assert_eq!(p2["preview"]["delta"], json!("500"));
        let (_, lo) = t.call("POST", &path("prepare"), Some(json!({"kind": "receipt", "seq": 2, "cumulative": "1200"})));
        assert_eq!(t.call("POST", &path("confirm"), Some(json!({"id": p2["id"]}))).0, 200);
        assert_ne!(t.call("POST", &path("confirm"), Some(json!({"id": lo["id"]}))).0, 200);
        assert_eq!(t.call("POST", &path("prepare"), Some(json!({"kind": "start", "role": "provider"}))).0, 400);
        assert_eq!(t.call("POST", &format!("/api/order/{}/authorize/prepare", "1".repeat(96)), Some(rc(1))).0, 404);
        assert_eq!(t.call("POST", &path("prepare"), Some(json!({"kind": "receipt", "seq": 3, "cumulative": 5}))).0, 400);
        let (_, cl) = t.call("POST", &path("prepare"), Some(json!({"kind": "close", "cumulative": "1500"})));
        let ra = bombyx_wallet::auth::AuthFile::decode(&bombyx_wallet::auth::sign(&chain, &cust, oid, bombyx_wallet::auth::AuthRequest::Receipt { seq: 2, cumulative: Amount::from_atoms(1500).unwrap() }).unwrap().encode()).unwrap();
        let pa_cp = bombyx_wallet::auth::sign(&chain, &prov, oid, bombyx_wallet::auth::AuthRequest::Checkpoint { seq: 2, cumulative: Amount::from_atoms(1500).unwrap() }).unwrap();
        let ck = bombyx_tx::OrderAction::Checkpoint { receipt: ra.receipt().unwrap(), provider: pa_cp.auth };
        let (tx, _, _) = bombyx_wallet::action::build_action(&t.rpc, &chain, t.srv.params.dev_fund, &oid, &ck, None).unwrap();
        submit_tx(&t.rpc, &tx).unwrap();
        t.mine_to(pa);
        assert_eq!(t.call("POST", &path("confirm"), Some(json!({"id": cl["id"]}))).0, 409);
    }

    #[test]
    fn bridge_pairing_allowance_and_approval() {
        use bombyx_tx::OrderTerms;
        use bombyx_wallet::open::{Draft, accept, finish_open, propose};
        use bombyx_wallet::signer::{Signer, WalletLink};
        let t = T::new("bridge");
        let chain = t.srv.params.chain_id;
        let cust = slot0(&t);
        let prov = Keypair::from_seed(&[2; 32]);
        let (ca, pa) = (bombyx_wallet::address_of(&cust), bombyx_wallet::address_of(&prov));
        let (gw, gw2) = (Address(bombyx_primitives::Hash32([3; 32])), Address(bombyx_primitives::Hash32([5; 32])));
        for _ in 0..3 {
            t.mine_to(ca);
            t.mine_to(pa);
        }
        let k = |v: u64| Amount::from_atoms(v * 1_000).unwrap();
        let terms = |g: Address| OrderTerms {
            customer: ca,
            provider: pa,
            gateway: g,
            arbitrator: Address(bombyx_primitives::Hash32([4; 32])),
            budget: k(5_000),
            bond_required: k(2_000),
            dispute_deposit: k(1_000),
            max_penalty: k(1_000),
            challenge_blocks: 20,
            review_blocks: 20,
            arb_blocks: 20,
        };
        let open_local = |g: Address| {
            let d = accept(&t.rpc, &chain, &prov, propose(&t.rpc, &cust, terms(g)).unwrap()).unwrap();
            let oid = d.order_id().unwrap();
            submit_tx(&t.rpc, &finish_open(&chain, &cust, d).unwrap()).unwrap();
            t.mine_to(pa);
            oid
        };
        let (a, c) = (open_local(gw), open_local(gw2));

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let file = t.dir.join("w.json");
        let srv = Arc::new(WalletServer::new(&file, t.srv.params.clone(), t.rpc.clone(), None, addr.port(), Keystore::load(&file).unwrap()).unwrap());
        std::thread::spawn({
            let s = srv.clone();
            move || serve(l, s)
        });
        let call = |tok: &str, m: &str, p: &str, b: Option<Value>| {
            let r = Request {
                method: m.into(),
                path: p.into(),
                host: Some(addr.to_string()),
                origin: None,
                auth: Some(format!("Bearer {tok}")),
                content_type: b.as_ref().map(|_| "application/json".into()),
                body: b.map(|b| b.to_string().into_bytes()).unwrap_or_default(),
            };
            let x = srv.handle(&r);
            (x.status, serde_json::from_slice::<Value>(&x.body).unwrap_or(Value::Null))
        };
        let st = srv.token.clone();
        let sess = |m: &str, p: &str, b: Option<Value>| call(&st, m, p, b);
        assert_eq!(sess("POST", "/api/unlock", Some(json!({"password": "pw"}))).0, 200);
        let pair = |idx: u64| sess("POST", "/api/bridge/pair", Some(json!({"gateway": gw.to_text(NetClass::Dev), "index": idx, "cap": k(6_000).atoms().to_string(), "ttl_secs": 3600})));
        assert_eq!(pair(99).0, 400, "nonexistent address index");
        let (s, pr) = pair(0);
        assert_eq!(s, 200, "{pr}");
        let bt = pr["token"].as_str().unwrap().to_string();
        let bridge = |m: &str, p: &str, b: Option<Value>| call(&bt, m, p, b);
        assert_eq!(bridge("GET", "/api/status", None).0, 401);
        assert_eq!(bridge("GET", "/api/bridge/pending", None).0, 401);
        assert_eq!(bridge("POST", "/api/bridge/pair", Some(json!({}))).0, 401);
        assert_eq!(sess("GET", "/api/bridge/info", None).0, 401);
        let spent = || bridge("GET", "/api/bridge/info", None).1["spent"].as_str().unwrap().parse::<u64>().unwrap();

        let link = WalletLink::connect(addr, &bt).unwrap();
        assert_eq!((link.address, link.gateway, link.network.as_str()), (ca, gw, "bombyx-devnet"));
        let signer = Signer::Wallet(link.clone());
        let rq = bombyx_wallet::service::Request { method: "POST", path: "/v1/proposals", body: b"draft", time: 1, nonce: 2 };
        let au = signer.sign_request(&chain, &gw, &rq).unwrap();
        assert_eq!(au.policy.address(), ca);
        assert!(signer.sign_request(&chain, &gw2, &rq).is_err());

        let d = signer.propose(&t.rpc, terms(gw)).unwrap();
        assert_eq!(spent(), k(5_000).atoms());
        let d = accept(&t.rpc, &chain, &prov, Draft::decode(&d.encode()).unwrap()).unwrap();
        let b = d.order_id().unwrap();
        submit_tx(&t.rpc, &signer.finish_open(&chain, d).unwrap()).unwrap();
        t.mine_to(pa);
        let rc = |seq, c| bombyx_wallet::auth::AuthRequest::Receipt { seq, cumulative: k(c) };
        signer.sign_auth(&chain, b, rc(1, 4_000)).unwrap();
        assert_eq!(spent(), k(5_000).atoms());
        let foreign = accept(&t.rpc, &chain, &prov, propose(&t.rpc, &cust, terms(gw)).unwrap()).unwrap();
        assert_eq!(bridge("POST", "/api/bridge/open/finish", Some(json!({"draft": foreign.encode()}))).0, 403);

        let tip = bombyx_wallet::rpc::state(&t.rpc, &a).unwrap().mining_height;
        let batch = bombyx_wallet::auth::AuthRequest::Batch { seq: 1, cumulative: k(300), price: k(300), deliver_by: tip + 50, input: bombyx_primitives::Hash48([9; 48]) };
        signer.sign_auth(&chain, a, batch).unwrap();
        assert_eq!(spent(), k(5_300).atoms());
        signer.sign_auth(&chain, a, rc(1, 300)).unwrap();
        assert_eq!(spent(), k(5_300).atoms());
        signer.sign_auth(&chain, a, rc(2, 700)).unwrap();
        assert_eq!(spent(), k(5_700).atoms());
        assert_eq!(bridge("POST", "/api/bridge/authorize", Some(json!({"order": c.to_string(), "kind": "close", "cumulative": "1"}))).0, 403);
        assert_eq!(bridge("POST", "/api/bridge/dispute", Some(json!({"order": a.to_string(), "seq": 1}))).0, 400);

        let over = json!({"order": a.to_string(), "kind": "receipt", "seq": 3, "cumulative": k(1_200).atoms().to_string()});
        let (s, q) = bridge("POST", "/api/bridge/authorize", Some(over.clone()));
        assert_eq!((s, q["cost"].as_str()), (202, Some(k(500).atoms().to_string().as_str())), "{q}");
        let id = q["pending_id"].as_str().unwrap().to_string();
        assert_eq!(bridge("GET", &format!("/api/bridge/result/{id}"), None).0, 202);
        let (_, pl) = sess("GET", "/api/bridge/pending", None);
        assert_eq!(pl["pending"][0]["request"]["preview"]["cumulative"], over["cumulative"], "{pl}");
        assert_eq!(sess("POST", "/api/bridge/approve", Some(json!({"id": id, "approve": false}))).1["result"], "rejected");
        assert_eq!(bridge("GET", &format!("/api/bridge/result/{id}"), None).0, 403);
        assert_eq!(bridge("GET", &format!("/api/bridge/result/{id}"), None).0, 404, "result can be fetched only once");
        assert_eq!(spent(), k(5_700).atoms());

        let h = std::thread::spawn({
            let s = Signer::Wallet(link.clone());
            let r = rc(3, 1_200);
            move || s.sign_auth(&chain, a, r)
        });
        let id = (0..100)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(100));
                sess("GET", "/api/bridge/pending", None).1["pending"][0]["id"].as_str().map(String::from)
            })
            .unwrap();
        assert_eq!(sess("POST", "/api/bridge/approve", Some(json!({"id": id, "approve": true}))).1["result"], "approved");
        let f = h.join().unwrap().unwrap();
        assert_eq!(f.receipt().unwrap().cumulative, k(1_200));
        assert_eq!(spent(), k(6_200).atoms());

        signer.sign_auth(&chain, b, rc(2, 4_500)).unwrap();
        assert_eq!(spent(), k(6_200).atoms());

        sess("POST", "/api/lock", Some(json!({})));
        assert_eq!(bridge("POST", "/api/bridge/authorize", Some(json!({"order": b.to_string(), "kind": "receipt", "seq": 3, "cumulative": k(4_500).atoms().to_string()}))).0, 423);
        sess("POST", "/api/unlock", Some(json!({"password": "pw"})));
        let pid = pr["pairing"]["id"].as_str().unwrap();
        assert_eq!(sess("POST", "/api/bridge/unpair", Some(json!({"id": pid}))).0, 200);
        assert_eq!(bridge("GET", "/api/bridge/info", None).0, 401);
        assert!(WalletLink::connect(addr, &bt).is_err());
    }

    #[test]
    fn contract_deploy_and_call_two_step() {
        let t = T::new("contract");
        t.call("POST", "/api/unlock", Some(json!({"password": "pw"})));
        let me = bombyx_wallet::address_of(&slot0(&t));
        for _ in 0..3 {
            t.mine_to(me);
        }
        let code = crate::contract::tests::token_wasm();
        let n = |v: &Value| v["atoms"].as_str().unwrap().parse::<u64>().unwrap();
        let (st, d) = t.call("POST", "/api/contract/deploy/prepare", Some(json!({"code_hex": hex::encode(&code)})));
        assert_eq!(st, 200, "{d}");
        assert_eq!(n(&d["locked"]), bombyx_vm::deploy_deposit(code.len()));
        assert_eq!(n(&d["fee"]) + n(&d["locked"]) + n(&d["change"]), n(&d["inputs_total"]));
        assert_eq!(t.call("POST", "/api/contract/call/confirm", Some(json!({"id": d["id"]}))).0, 400, "kind mismatch");
        let (st, d2) = t.call("POST", "/api/contract/deploy/prepare", Some(json!({"code_hex": hex::encode(&code)})));
        assert_eq!(st, 200);
        let (st, c) = t.call("POST", "/api/contract/deploy/confirm", Some(json!({"id": d2["id"]})));
        assert_eq!((st, c["txid"].clone()), (200, d2["txid"].clone()), "{c}");
        t.mine_to(me);
        let prog = bombyx_wallet::parse_id(d2["program_id"].as_str().unwrap()).unwrap();
        assert!(bombyx_wallet::rpc::account(&t.rpc, prog).unwrap().unwrap().executable);
        let (st, e) = t.call("POST", "/api/send/prepare", Some(json!({"to": bombyx_crypto::Address(prog).to_text(NetClass::Dev), "amount": "1"})));
        assert_eq!(st, 400);
        assert!(e["error"].as_str().unwrap().contains("a program"), "{e}");
        assert!(bombyx_wallet::rpc::check_payee(&t.rpc, me).is_ok());

        let dev = NetClass::Dev;
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let me_text = me.to_text(dev);
        let mint = crate::contract::pda_of(&prog, &s(&["text:mint", &format!("id:{}", me.0), "text:SILK"]), dev).unwrap();
        let data = crate::contract::concat(&s(&["u8:0", "short:SILK", &format!("id:{me_text}"), "u8:8"]), dev).unwrap();
        let dep = crate::contract::parse_deposit("0:min:58").unwrap();
        let req = json!({
            "program": prog.to_string(),
            "accounts": [{"id": mint.to_string(), "writable": true}],
            "data_hex": hex::encode(&data),
            "deposit": {"account": 0, "amount": dep.amount.atoms().to_string()},
        });
        let (st, p) = t.call("POST", "/api/contract/call/prepare", Some(req.clone()));
        assert_eq!(st, 200, "{p}");
        let sim = &p["simulation"];
        assert_eq!(sim["ok"], json!(true), "{sim}");
        let used = sim["gas_used"].as_u64().unwrap();
        assert_eq!(p["gas_limit"].as_u64().unwrap(), (used * 3).div_ceil(2) + 10_000);
        assert_eq!(n(&p["locked"]), dep.amount.atoms());
        assert_eq!(n(&p["fee"]) + n(&p["locked"]) + n(&p["change"]), n(&p["inputs_total"]));
        assert_eq!(p["refund_address"], json!(me_text));
        let spent_signers = |p: &Value| {
            let mut want: Vec<String> = Vec::new();
            for h in p["spent_hex"].as_array().unwrap() {
                let b = hex::decode(h.as_str().unwrap()).unwrap();
                let a = bombyx_tx::TxOut::read(&mut bombyx_tx::codec::Reader::new(&b)).unwrap().lock.signer().unwrap().to_text(dev);
                if !want.contains(&a) {
                    want.push(a);
                }
            }
            json!(want)
        };
        assert_eq!(p["signers"], spent_signers(&p));
        assert_eq!(p["signers"][0], p["refund_address"]);
        let tx = Transaction::decode(&hex::decode(p["tx_hex"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(tx.txid().to_string(), p["txid"]);
        assert_eq!(p["spent_hex"].as_array().unwrap().len(), tx.spent_outpoints().len());
        let (st, _) = t.call("POST", "/api/contract/call/confirm", Some(json!({"id": p["id"]})));
        assert_eq!(st, 200);
        t.mine_to(me);
        let acct = bombyx_wallet::rpc::account(&t.rpc, mint).unwrap().unwrap();
        assert_eq!(acct.owner, prog);
        assert_eq!(hex::encode(&acct.data), sim["changed_accounts"][0]["account"]["data_hex"].as_str().unwrap());
        let mut bad = req.clone();
        bad["accounts"] = json!(vec![json!({"id": mint.to_string(), "writable": false}); 32]);
        assert_eq!(t.call("POST", "/api/contract/call/prepare", Some(bad)).0, 400);
        let mut bad = req.clone();
        bad["deposit"]["account"] = json!(3);
        assert_eq!(t.call("POST", "/api/contract/call/prepare", Some(bad)).0, 400);
        assert_eq!(t.call("POST", "/api/contract/deploy/prepare", Some(json!({"code_hex": "zz"}))).0, 400);

        let (_, na) = t.call("POST", "/api/address/new", Some(json!({})));
        let (fi, fa) = (na["index"].as_u64().unwrap(), na["address"].as_str().unwrap().to_string());
        let fa_addr = parse_user_address(&fa, dev).unwrap();
        t.mine_to(fa_addr);
        let mint2 = crate::contract::pda_of(&prog, &s(&["text:mint", &format!("id:{}", fa_addr.0), "text:SIL2"]), dev).unwrap();
        let data2 = crate::contract::concat(&s(&["u8:0", "short:SIL2", &format!("id:{fa}"), "u8:8"]), dev).unwrap();
        let mut req2 = req.clone();
        req2["accounts"] = json!([{"id": mint2.to_string(), "writable": true}]);
        req2["data_hex"] = json!(hex::encode(&data2));
        req2["from_index"] = json!(fi);
        let (st, p) = t.call("POST", "/api/contract/call/prepare", Some(req2.clone()));
        assert_eq!(st, 200, "{p}");
        assert_eq!((p["from_index"].as_u64(), p["inputs"].as_u64()), (Some(fi), Some(1)), "the address holds a single coin");
        assert_eq!((p["refund_address"].as_str(), p["change_address"].as_str()), (Some(fa.as_str()), Some(fa.as_str())));
        assert_eq!(p["signers"], json!([fa]));
        let tx = Transaction::decode(&hex::decode(p["tx_hex"].as_str().unwrap()).unwrap()).unwrap();
        assert!(tx.outputs().iter().all(|o| o.lock == Lock::Pay(fa_addr)), "the only output is change back to the same address");
        assert_eq!(p["simulation"]["ok"], json!(true), "{p}");
        let addrs = || t.call("GET", "/api/addresses", None).1["addresses"].as_array().unwrap().len();
        let before = addrs();
        assert_eq!(t.call("POST", "/api/contract/call/confirm", Some(json!({"id": p["id"]}))).0, 200);
        t.mine_to(me);
        assert_eq!(addrs(), before, "change returns to the source address without advancing next_index");
        assert_eq!(bombyx_wallet::rpc::account(&t.rpc, mint2).unwrap().unwrap().owner, prog);
        req2["data_hex"] = json!(hex::encode(crate::contract::concat(&s(&["u8:0", "short:SIL3", &format!("id:{fa}"), "u8:8"]), dev).unwrap()));
        req2["accounts"] = json!([{"id": crate::contract::pda_of(&prog, &s(&["text:mint", &format!("id:{}", fa_addr.0), "text:SIL3"]), dev).unwrap().to_string(), "writable": true}]);
        let (st, p) = t.call("POST", "/api/contract/call/prepare", Some(req2.clone()));
        assert_eq!((st, p["refund_address"].as_str()), (200, Some(fa.as_str())), "{p}");
        let (_, empty) = t.call("POST", "/api/address/new", Some(json!({})));
        for (v, why) in [(json!(9_999), "not one of"), (empty["index"].clone(), "no spendable coins at from_index"), (json!("0"), "not one of")] {
            req2["from_index"] = v;
            let (st, e) = t.call("POST", "/api/contract/call/prepare", Some(req2.clone()));
            assert_eq!(st, 400, "{e}");
            assert!(e["error"].as_str().unwrap().contains(why), "{e}");
        }
        let (st, e) = t.call("POST", "/api/contract/deploy/prepare", Some(json!({"code_hex": hex::encode(&code), "from_index": fi})));
        assert_eq!((st, e["change_address"].as_str(), e["refund_address"].as_str()), (200, Some(fa.as_str()), Some(fa.as_str())), "{e}");
        let (_, bal) = t.call("GET", "/api/balance", None);
        let me_atoms = bal["addresses"].as_array().unwrap().iter().find(|r| r["address"] == json!(me_text)).unwrap()["atoms"].as_str().unwrap().to_string();
        let mut both = req.clone();
        both["fee_atoms"] = json!(me_atoms);
        let (st, p) = t.call("POST", "/api/contract/call/prepare", Some(both));
        assert_eq!(st, 200, "{p}");
        assert!(p["signers"].as_array().unwrap().len() >= 2 && p["signers"][0] == json!(me_text), "{p}");
        assert_eq!(p["signers"], spent_signers(&p));

        let idl_of = |p: &str| t.call("GET", &format!("/api/contract/idl/{p}"), None);
        let frozen: Value =
            serde_json::from_str(&std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/examples/token/token.idl.json")).unwrap()).unwrap();
        let (st, v) = idl_of(&prog.to_string());
        assert_eq!((st, &v["idl"], v["idl_source"].as_str(), v["program"].as_str()), (200, &frozen, Some("chain"), Some(prog.to_string().as_str())), "{v}");
        let stripped = bombyx_wallet::idl::strip(&code).unwrap();
        let mut bad_idl = stripped.clone();
        let payload = [&[10u8][..], b"bombyx.idl", b"{\"not\":\"an idl\"}"].concat();
        bad_idl.push(0);
        bad_idl.push(u8::try_from(payload.len()).unwrap());
        bad_idl.extend_from_slice(&payload);
        let mut deployed = Vec::new();
        for c in [&stripped, &bad_idl] {
            let (st, d) = t.call("POST", "/api/contract/deploy/prepare", Some(json!({"code_hex": hex::encode(c)})));
            assert_eq!(st, 200, "{d}");
            assert_eq!(t.call("POST", "/api/contract/deploy/confirm", Some(json!({"id": d["id"]}))).0, 200);
            deployed.push(d["program_id"].as_str().unwrap().to_string());
        }
        t.mine_to(me);
        let (st, v) = idl_of(&deployed[0]);
        assert_eq!((st, v["idl"].is_null(), v.get("idl_source"), v.get("idl_error")), (200, true, None, None), "{v}");
        assert!(v["authority"].is_string(), "{v}");
        let (st, v) = idl_of(&deployed[1]);
        assert_eq!((st, v["idl"].is_null(), v.get("idl_source")), (200, true, None), "{v}");
        assert!(v["idl_error"].is_string(), "{v}");
        let register = |p: &str, data: Vec<u8>, min_len: usize| {
            let (_, v) = idl_of(p);
            let at = parse_user_address(v["authority"].as_str().unwrap(), dev).unwrap();
            let rows = t.call("GET", "/api/addresses", None).1;
            let row = rows["addresses"].as_array().unwrap().iter().find(|r| r["address"] == v["authority"]).unwrap().clone();
            t.mine_to(at);
            let mid = bombyx_vm::program_meta_id(&bombyx_wallet::parse_id(p).unwrap());
            let mut b = json!({"program": bombyx_vm::loader_id().to_string(), "accounts": [{"id": mid.to_string(), "writable": true}],
                "data_hex": hex::encode(data), "from_index": row["index"]});
            if min_len > 0 {
                b["deposit"] = json!({"account": 0, "amount": bombyx_vm::min_balance(min_len).to_string()});
            }
            let (st, d) = t.call("POST", "/api/contract/call/prepare", Some(b));
            assert_eq!((st, &d["simulation"]["ok"]), (200, &json!(true)), "{d}");
            assert_eq!(t.call("POST", "/api/contract/call/confirm", Some(json!({"id": d["id"]}))).0, 200);
            t.mine_to(me);
        };
        use bombyx_vm::LoaderIx;
        let pid = |p: &str| bombyx_wallet::parse_id(p).unwrap();
        let mut renamed = frozen.clone();
        renamed["name"] = json!("renamed");
        let text = serde_json::to_vec(&renamed).unwrap();
        for p in [&deployed[0], &deployed[1], &prog.to_string()] {
            register(p, LoaderIx::SetIdl { program: pid(p), idl: text.clone() }.encode(), text.len());
            let (st, v) = idl_of(p);
            assert_eq!((st, &v["idl"], v["idl_source"].as_str(), v.get("idl_error")), (200, &renamed, Some("registry"), None), "{v}");
        }
        let p0 = deployed[0].clone();
        register(&p0, LoaderIx::SetIdl { program: pid(&p0), idl: b"junk".to_vec() }.encode(), 0);
        let (_, v) = idl_of(&p0);
        assert!(v["idl"].is_null() && v.get("idl_source").is_none() && v["idl_error"].is_string(), "{v}");
        register(&p0, LoaderIx::SetAuthority { program: pid(&p0), authority: None }.encode(), 0);
        assert_eq!(idl_of(&p0).1["authority"], Value::Null);
        assert_eq!(idl_of(&mint.to_string()).0, 404, "a plain account is not a program");
        assert_eq!(idl_of(&bombyx_primitives::Hash32([9; 32]).to_string()).0, 404, "nonexistent");
        assert_eq!(idl_of("zz").0, 400);
        t.call("POST", "/api/lock", Some(json!({})));
        assert_eq!(idl_of(&prog.to_string()).0, 200);
    }
}
