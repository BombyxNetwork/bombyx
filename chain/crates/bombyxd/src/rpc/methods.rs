use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bombyx_chain::MinedOutcome;
use bombyx_consensus::ledger::{SignedTBlock, TBlockHeader};
use bombyx_crypto::NetClass;
use bombyx_net::{BlockRef, NODE_STOPPED, TxCheck};
use bombyx_primitives::{Hash32, Hash48};
use bombyx_tx::{OutPoint, Transaction, TxOut};
use bombyx_wallet::txout_bytes;
use serde_json::{Value, json};

use crate::Service;

#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), data: None }
    }
    pub fn parse() -> Self {
        Self::new(-32700, "parse error")
    }
    pub fn invalid_request(m: impl Into<String>) -> Self {
        Self::new(-32600, m)
    }
    pub fn method_not_found(m: &str) -> Self {
        Self::new(-32601, format!("method not found: {m}"))
    }
    pub fn params(m: impl Into<String>) -> Self {
        Self::new(-32602, m)
    }
    pub fn internal(m: impl Into<String>) -> Self {
        Self::new(-32603, m)
    }
    pub fn ws_only() -> Self {
        Self::new(-32004, "method is only available over WebSocket")
    }
    fn rejected(code: i64, message: &str, reason: String) -> Self {
        Self { code, message: message.into(), data: Some(Value::String(reason)) }
    }
    pub fn to_json(&self) -> Value {
        let mut e = json!({ "code": self.code, "message": self.message });
        if let Some(d) = &self.data {
            e["data"] = d.clone();
        }
        e
    }
}

pub type RpcResult = std::result::Result<Value, RpcError>;

pub struct Params<'a> {
    v: Option<&'a Value>,
    names: &'static [&'static str],
}

impl<'a> Params<'a> {
    pub fn new(v: Option<&'a Value>, names: &'static [&'static str]) -> Result<Self, RpcError> {
        match v {
            None | Some(Value::Null) => {}
            Some(Value::Array(a)) if a.len() <= names.len() => {}
            Some(Value::Array(_)) => return Err(RpcError::params(format!("at most {} params", names.len()))),
            Some(Value::Object(o)) => {
                if let Some(k) = o.keys().find(|k| !names.contains(&k.as_str())) {
                    return Err(RpcError::params(format!("unknown param {k}")));
                }
            }
            Some(_) => return Err(RpcError::params("params must be an array or an object")),
        }
        Ok(Self { v, names })
    }

    pub fn opt(&self, i: usize) -> Option<&'a Value> {
        let x = match self.v {
            Some(Value::Array(a)) => a.get(i),
            Some(Value::Object(o)) => o.get(self.names[i]),
            _ => None,
        };
        x.filter(|x| !x.is_null())
    }

    pub fn req(&self, i: usize) -> Result<&'a Value, RpcError> {
        self.opt(i).ok_or_else(|| RpcError::params(format!("missing param {}", self.names[i])))
    }

    pub fn u64(&self, i: usize) -> Result<Option<u64>, RpcError> {
        self.opt(i)
            .map(|x| x.as_u64().ok_or_else(|| RpcError::params(format!("{} must be a non-negative integer", self.names[i]))))
            .transpose()
    }

    pub fn req_u64(&self, i: usize) -> Result<u64, RpcError> {
        self.u64(i)?.ok_or_else(|| RpcError::params(format!("missing param {}", self.names[i])))
    }

    pub fn req_str(&self, i: usize) -> Result<&'a str, RpcError> {
        self.req(i)?.as_str().ok_or_else(|| RpcError::params(format!("{} must be a string", self.names[i])))
    }

    pub fn opt_str(&self, i: usize) -> Result<Option<&'a str>, RpcError> {
        self.opt(i)
            .map(|x| x.as_str().ok_or_else(|| RpcError::params(format!("{} must be a string", self.names[i]))))
            .transpose()
    }

    pub fn hash(&self, i: usize) -> Result<Hash48, RpcError> {
        parse_hash48(self.req_str(i)?).ok_or_else(|| RpcError::params(format!("{} must be 96 hex characters", self.names[i])))
    }

    pub fn id(&self, i: usize) -> Result<Hash32, RpcError> {
        bombyx_wallet::parse_id(self.req_str(i)?).map_err(|_| RpcError::params(format!("{} must be 64 hex characters", self.names[i])))
    }

    pub fn bytes(&self, i: usize) -> Result<Vec<u8>, RpcError> {
        hex::decode(self.req_str(i)?).map_err(|e| RpcError::params(format!("{}: {e}", self.names[i])))
    }

    pub fn block_ref(&self, i: usize) -> Result<BlockRef, RpcError> {
        match self.req(i)? {
            Value::String(s) => parse_hash48(s).map(BlockRef::Id),
            v => v.as_u64().map(BlockRef::Height),
        }
        .ok_or_else(|| RpcError::params(format!("{} must be a height or a 96-hex block id", self.names[i])))
    }

    pub fn address(&self, svc: &Service, i: usize) -> Result<bombyx_crypto::Address, RpcError> {
        crate::rpc_address(&svc.node, self.req_str(i)?).map_err(|e| RpcError::params(format!("{}: {e}", self.names[i])))
    }

    pub fn ip(&self, i: usize) -> Result<IpAddr, RpcError> {
        self.req_str(i)?.parse::<IpAddr>().map_err(|e| RpcError::params(format!("{}: {e}", self.names[i])))
    }
}

fn parse_hash48(s: &str) -> Option<Hash48> {
    if s.len() != 96 {
        return None;
    }
    hex::decode(s).ok().and_then(|b| b.try_into().ok()).map(Hash48)
}

type Handler = fn(&Service, &Params<'_>) -> RpcResult;

pub const METHODS: &[(&str, &[&str], Handler)] = &[
    ("getinfo", &[], getinfo),
    ("getpeers", &[], getpeers),
    ("getblockhash", &["height"], getblockhash),
    ("getseat", &["mining_height"], getseat),
    ("getsettlement", &["block"], getsettlement),
    ("getblock", &["block", "verbosity"], getblock),
    ("getblockheader", &["block"], getblockheader),
    ("gettx", &["txid"], gettx),
    ("txstatus", &["txid", "hex"], txstatus),
    ("getutxos", &["address", "timed"], getutxos),
    ("getpolicy", &["address"], getpolicy),
    ("getaddresstxs", &["address", "before", "limit"], getaddresstxs),
    ("addressesused", &["addresses"], addressesused),
    ("sendrawtx", &["hex"], sendrawtx),
    ("testtx", &["hex"], testtx),
    ("estimatefee", &["target_blocks"], estimatefee),
    ("getmempool", &[], getmempool),
    ("getmempooltx", &["txid"], getmempooltx),
    ("getorder", &["order_id"], getorder),
    ("getordersof", &["address"], getordersof),
    ("getaccount", &["id"], getaccount),
    ("getmultipleaccounts", &["ids"], getmultipleaccounts),
    ("getprogramaccounts", &["program", "prefix_hex", "data_size", "after", "limit"], getprogramaccounts),
    ("getlogs", &["program", "from_height", "to_height", "topic", "limit"], getlogs),
    ("getrecentpriorityfees", &["accounts"], getrecentpriorityfees),
    ("getreceipts", &["block_id"], getreceipts),
    ("simulatecall", &["program", "accounts", "data_hex", "gas", "deposit", "signers"], simulatecall),
    ("gettemplate", &["payee"], gettemplate),
    ("submitwork", &["header_hex", "cert_version", "cert_hex"], submitwork),
    ("validateaddress", &["str"], validateaddress),
    ("ban", &["ip", "seconds"], ban),
    ("unban", &["ip"], unban),
    ("listbanned", &[], listbanned),
    ("stop", &[], stop),
];

pub const WS_ONLY: &[&str] = &["subscribe", "unsubscribe"];

pub fn dispatch(svc: &Service, method: &str, params: Option<&Value>) -> RpcResult {
    if WS_ONLY.contains(&method) {
        return Err(RpcError::ws_only());
    }
    let (_, names, f) = METHODS.iter().find(|(m, _, _)| *m == method).ok_or_else(|| RpcError::method_not_found(method))?;
    f(svc, &Params::new(params, names)?)
}

fn node_err(e: String) -> RpcError {
    RpcError::internal(e)
}

fn rejected(code: i64, message: &str) -> impl Fn(String) -> RpcError {
    move |e| if e == NODE_STOPPED { RpcError::internal(e) } else { RpcError::rejected(code, message, e) }
}

fn atoms(a: u64) -> Value {
    Value::String(a.to_string())
}

fn opt_json<T>(v: Option<T>, f: impl FnOnce(T) -> Value) -> Value {
    v.map_or(Value::Null, f)
}

fn decode_tx(p: &Params<'_>, i: usize) -> Result<Transaction, RpcError> {
    Transaction::decode(&p.bytes(i)?).map_err(|e| RpcError::params(format!("{}: {e}", p.names[i])))
}

fn getinfo(svc: &Service, _: &Params<'_>) -> RpcResult {
    let n = &*svc.node;
    let i = n.info().map_err(node_err)?;
    Ok(json!({
        "network": n.params().network,
        "chain_id": n.params().chain_id.0.to_string(),
        "height": i.height,
        "mining_height": i.mining_height,
        "final_height": i.final_height,
        "tip": i.tip.to_string(),
        "state_root": i.state_root.to_string(),
        "peers": i.peers,
        "mempool": { "txs": i.mempool_txs, "bytes": i.mempool_bytes },
        "orphans": i.orphans,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

fn getpeers(svc: &Service, _: &Params<'_>) -> RpcResult {
    let p = svc.node.peers().map_err(node_err)?;
    let peers: Vec<Value> = p
        .peers
        .iter()
        .map(|x| json!({ "id": x.id, "addr": x.addr.to_string(), "kind": x.kind.name(), "best_height": x.best_height }))
        .collect();
    Ok(json!({ "book": { "new": p.book_new, "tried": p.book_tried }, "auto_outbound": p.dialing, "peers": peers }))
}

fn getseat(svc: &Service, p: &Params<'_>) -> RpcResult {
    let h = p.req_u64(0)?;
    Ok(opt_json(svc.node.seat(h).map_err(node_err)?, |(id, seat)| {
        let status = match seat.map(|s| s.paid) {
            None => "pending",
            Some(true) => "paid",
            Some(false) => "burned",
        };
        json!({ "mblock_id": id.to_string(), "mining_height": h, "status": status })
    }))
}

fn getsettlement(svc: &Service, p: &Params<'_>) -> RpcResult {
    let id = match p.block_ref(0)? {
        BlockRef::Id(id) => id,
        BlockRef::Height(h) => match svc.node.active_id(h).map_err(node_err)? {
            Some(id) => id,
            None => return Ok(Value::Null),
        },
    };
    Ok(opt_json(svc.node.settlement(id).map_err(node_err)?, |list| {
        list.iter()
            .map(|s| {
                json!({
                    "mining_height": s.mining_height,
                    "mblock_id": s.mblock_id.to_string(),
                    "status": if s.paid { "paid" } else { "burned" },
                    "reward": atoms(s.reward),
                    "fees": atoms(s.fees),
                    "outputs": s.outputs.iter().map(|(op, o)| outpoint_json(op, o)).collect::<Vec<_>>(),
                })
            })
            .collect()
    }))
}

fn getblockhash(svc: &Service, p: &Params<'_>) -> RpcResult {
    let h = p.req_u64(0)?;
    Ok(opt_json(svc.node.active_id(h).map_err(node_err)?, |id| Value::String(id.to_string())))
}

fn header_fields(svc: &Service, h: &TBlockHeader) -> serde_json::Map<String, Value> {
    let pr = svc.node.params();
    let time = h.slot.checked_mul(pr.ledger.slot_secs).and_then(|t| t.checked_add(pr.genesis_timestamp));
    let v = json!({
        "version": h.version,
        "chain_id": h.chain_id.0.to_string(),
        "slot": h.slot,
        "time": time,
        "parent": h.parent.to_string(),
        "mined_root": h.mined_root.to_string(),
        "tx_root": h.tx_root.to_string(),
        "state_root": h.state_root.to_string(),
        "leader_key": h.leader_key.to_string(),
        "final_epochs": h.final_epochs,
        "aux_root": h.aux_root.to_string(),
        "hex": hex::encode(h.encode()),
    });
    match v {
        Value::Object(m) => m,
        _ => unreachable!("json! object literal"),
    }
}

fn load_block(svc: &Service, at: BlockRef) -> Result<Option<(bombyx_net::BlockRaw, SignedTBlock)>, RpcError> {
    let Some(raw) = svc.node.block(at).map_err(node_err)? else { return Ok(None) };
    let b = SignedTBlock::decode(&raw.bytes).map_err(|e| RpcError::internal(format!("stored block: {e}")))?;
    Ok(Some((raw, b)))
}

fn block_place(raw: &bombyx_net::BlockRaw) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("id".into(), Value::String(raw.id.to_string()));
    m.insert("height".into(), raw.height.into());
    m.insert("mining_height".into(), raw.mining_height.into());
    m.insert("active".into(), raw.active.into());
    m.insert("final".into(), raw.finalized.into());
    m
}

fn getblock(svc: &Service, p: &Params<'_>) -> RpcResult {
    let at = p.block_ref(0)?;
    let verbosity = p.u64(1)?.unwrap_or(1);
    if verbosity > 2 {
        return Err(RpcError::params("verbosity must be 0, 1 or 2"));
    }
    if verbosity == 0 {
        return Ok(opt_json(svc.node.block(at).map_err(node_err)?, |r| Value::String(hex::encode(&r.bytes))));
    }
    let Some((raw, b)) = load_block(svc, at)? else { return Ok(Value::Null) };
    let mut m = block_place(&raw);
    m.insert("size".into(), raw.bytes.len().into());
    m.insert("header".into(), Value::Object(header_fields(svc, &b.header)));
    let mut mined = Vec::with_capacity(b.mined.len());
    for e in &b.mined {
        let id = e.id();
        let mut entry = json!({ "id": id.to_string(), "height": e.header.height, "coinbase": e.coinbase.txid().to_string() });
        if let Some(size) = svc.node.mined_cert_bytes(id).map_err(node_err)? {
            entry["cert_bytes"] = size.into();
        }
        mined.push(entry);
    }
    m.insert("mined".into(), mined.into());
    m.insert(
        "aux".into(),
        json!({ "votes": b.aux.votes.len(), "evidence": b.aux.evidence.len(), "final_proof": b.aux.final_proof.is_some() }),
    );
    let mut v = Value::Object(m);
    if verbosity == 1 {
        v["txids"] = b.all_txs().map(|t| Value::String(t.txid().to_string())).collect();
    } else {
        v["txs"] = b.all_txs().map(|t| json!({ "txid": t.txid().to_string(), "hex": hex::encode(t.encode()) })).collect();
    }
    Ok(v)
}

fn getblockheader(svc: &Service, p: &Params<'_>) -> RpcResult {
    let Some((raw, b)) = load_block(svc, p.block_ref(0)?)? else { return Ok(Value::Null) };
    let mut m = block_place(&raw);
    m.extend(header_fields(svc, &b.header));
    Ok(Value::Object(m))
}

fn gettx(svc: &Service, p: &Params<'_>) -> RpcResult {
    let txid = p.hash(0)?;
    Ok(opt_json(svc.node.tx(txid).map_err(node_err)?, |t| {
        json!({
            "hex": hex::encode(t.tx.encode()),
            "height": t.height,
            "mining_height": t.mining_height,
            "block": t.block.to_string(),
            "index": t.index,
            "final": t.finalized,
        })
    }))
}

fn confirmed(svc: &Service, height: u64, finalized: bool) -> RpcResult {
    let block = svc.node.active_id(height).map_err(node_err)?;
    Ok(json!({ "status": "confirmed", "height": height, "final": finalized, "block": opt_json(block, |b| Value::String(b.to_string())) }))
}

fn txstatus(svc: &Service, p: &Params<'_>) -> RpcResult {
    let txid = p.hash(0)?;
    let n = &*svc.node;
    if p.opt_str(1)?.is_some() {
        let tx = decode_tx(p, 1)?;
        if tx.txid() != txid {
            return Err(RpcError::params("hex does not encode the transaction txid"));
        }
        return match n.tx_check(tx).map_err(node_err)? {
            TxCheck::Mempool => Ok(json!({ "status": "mempool" })),
            TxCheck::Confirmed { height, finalized } => confirmed(svc, height, finalized),
            TxCheck::Missing => Ok(json!({ "status": "missing" })),
            TxCheck::Conflicted => Ok(json!({ "status": "conflicted" })),
        };
    }
    if n.mempool_tx(txid).map_err(node_err)?.is_some() {
        return Ok(json!({ "status": "mempool" }));
    }
    match n.tx(txid).map_err(node_err)? {
        Some(t) => Ok(json!({ "status": "confirmed", "height": t.height, "final": t.finalized, "block": t.block.to_string() })),
        None => Ok(json!({ "status": "unknown" })),
    }
}

fn getutxos(svc: &Service, p: &Params<'_>) -> RpcResult {
    let addr = p.address(svc, 0)?;
    let timed = p.opt(1).map(|v| v.as_bool().ok_or_else(|| RpcError::params("timed must be a boolean"))).transpose()?.unwrap_or(false);
    let (_, utxos) = svc.node.utxos(addr, timed).map_err(node_err)?;
    Ok(utxos
        .iter()
        .map(|(op, e)| {
            let mut u = json!({
                "txid": op.txid.to_string(),
                "index": op.index,
                "amount": atoms(e.out.value.atoms()),
                "mining_height": e.height,
                "coinbase": e.coinbase,
            });
            if let Some(h) = e.out.lock.unlock_height() {
                u["unlock"] = json!(h);
            }
            u
        })
        .collect())
}

fn getpolicy(svc: &Service, p: &Params<'_>) -> RpcResult {
    let addr = p.address(svc, 0)?;
    let r = svc.node.policy(addr).map_err(node_err)?;
    Ok(opt_json(r, |(policy, height)| json!({ "policy": hex::encode(policy.to_bytes()), "height": height })))
}

pub const ADDR_TXS_MAX: u64 = 100;
const ADDR_TXS_DEFAULT: u64 = 50;
pub const ADDRS_USED_MAX: usize = 256;

fn getaddresstxs(svc: &Service, p: &Params<'_>) -> RpcResult {
    let addr = p.address(svc, 0)?;
    let before = p
        .opt_str(1)?
        .map(|c| {
            c.split_once(':')
                .and_then(|(h, i)| Some((h.parse::<u64>().ok()?, i.parse::<u32>().ok()?)))
                .ok_or_else(|| RpcError::params("before must be a cursor \"<height>:<index>\" from a previous page"))
        })
        .transpose()?;
    let limit = p.u64(2)?.unwrap_or(ADDR_TXS_DEFAULT);
    if !(1..=ADDR_TXS_MAX).contains(&limit) {
        return Err(RpcError::params(format!("limit must be in 1..={ADDR_TXS_MAX}")));
    }
    let limit = usize::try_from(limit).map_err(|_| RpcError::params("limit"))?;
    let txs = svc.node.addr_txs(addr, before, limit).map_err(node_err)?;
    let next = (txs.len() == limit).then(|| txs.last().map(|t| format!("{}:{}", t.height, t.index))).flatten();
    Ok(json!({
        "txs": txs.iter().map(|t| json!({ "txid": t.txid.to_string(), "height": t.height, "index": t.index })).collect::<Vec<_>>(),
        "next": next,
    }))
}

fn addressesused(svc: &Service, p: &Params<'_>) -> RpcResult {
    let list = p.req(0)?.as_array().ok_or_else(|| RpcError::params("addresses must be an array"))?;
    if list.is_empty() || list.len() > ADDRS_USED_MAX {
        return Err(RpcError::params(format!("addresses must have 1..={ADDRS_USED_MAX} entries")));
    }
    let addrs = list
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let s = v.as_str().ok_or_else(|| RpcError::params(format!("addresses[{i}] must be a string")))?;
            crate::rpc_address(&svc.node, s).map_err(|e| RpcError::params(format!("addresses[{i}]: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(svc.node.addrs_used(addrs).map_err(node_err)?.into_iter().map(Value::Bool).collect())
}

fn sendrawtx(svc: &Service, p: &Params<'_>) -> RpcResult {
    let tx = decode_tx(p, 0)?;
    let txid = svc.node.submit_tx(tx).map_err(rejected(-32001, "transaction rejected"))?;
    Ok(Value::String(txid.to_string()))
}

fn testtx(svc: &Service, p: &Params<'_>) -> RpcResult {
    let tx = decode_tx(p, 0)?;
    let txid = tx.txid().to_string();
    Ok(match svc.node.test_tx(tx).map_err(node_err)? {
        Ok(c) => json!({ "ok": true, "txid": txid, "fee": atoms(c.fee.atoms()), "size": c.size }),
        Err(e) => json!({ "ok": false, "txid": txid, "error": e }),
    })
}

pub const FEE_WINDOW: u64 = 300;
const _: () = assert!(FEE_WINDOW <= bombyx_chain::FEE_SAMPLE_BLOCKS);
pub const FEE_MIN_SAMPLES: usize = 20;

fn estimatefee(svc: &Service, p: &Params<'_>) -> RpcResult {
    let target = p.u64(0)?.unwrap_or(6);
    if target == 0 {
        return Err(RpcError::params("target_blocks must be at least 1"));
    }
    let (rates, blocks) = svc.fee_rates(FEE_WINDOW).map_err(node_err)?;
    let floor = bombyx_net::mempool::MIN_FEE_PER_BYTE;
    let rate = if rates.len() < FEE_MIN_SAMPLES {
        floor
    } else {
        let pct: usize = match target {
            1..=2 => 75,
            3..=6 => 50,
            _ => 25,
        };
        rates[(rates.len() - 1) * pct / 100].max(floor)
    };
    Ok(json!({ "atoms_per_byte": rate, "blocks": blocks }))
}

fn getmempool(svc: &Service, _: &Params<'_>) -> RpcResult {
    Ok(svc.node.mempool().map_err(node_err)?.iter().map(|t| Value::String(t.to_string())).collect())
}

fn getmempooltx(svc: &Service, p: &Params<'_>) -> RpcResult {
    let txid = p.hash(0)?;
    Ok(opt_json(svc.node.mempool_tx(txid).map_err(node_err)?, |t| Value::String(hex::encode(t.encode()))))
}

fn outpoint_json(op: &OutPoint, out: &TxOut) -> Value {
    json!({ "txid": op.txid.to_string(), "index": op.index, "amount": atoms(out.value.atoms()), "txout_hex": hex::encode(txout_bytes(out)) })
}

fn getorder(svc: &Service, p: &Params<'_>) -> RpcResult {
    let s = svc.node.order(p.hash(0)?).map_err(node_err)?;
    let f = |v: &Option<(OutPoint, bombyx_chain::UtxoEntry)>| opt_json(v.as_ref(), |(op, e)| outpoint_json(op, &e.out));
    Ok(json!({
        "mining_height": s.height,
        "escrow": f(&s.escrow),
        "bond": f(&s.bond),
        "escrow_spent_in_mempool": s.escrow_spent_in_mempool,
    }))
}

fn getordersof(svc: &Service, p: &Params<'_>) -> RpcResult {
    let addr = p.address(svc, 0)?;
    let (height, list) = svc.node.orders_of(addr).map_err(node_err)?;
    let mut orders = Vec::with_capacity(list.len());
    for (op, e, spent) in &list {
        let bombyx_tx::Lock::Escrow(x) = &e.out.lock else {
            return Err(RpcError::internal("party index points to a non-escrow output"));
        };
        let t = &x.terms;
        let roles: Vec<&str> = [(t.customer, "customer"), (t.provider, "provider"), (t.gateway, "gateway"), (t.arbitrator, "arbitrator")]
            .into_iter()
            .filter(|(a, _)| *a == addr)
            .map(|(_, r)| r)
            .collect();
        orders.push(json!({
            "order_id": x.order_id.to_string(),
            "roles": roles,
            "escrow": outpoint_json(op, &e.out),
            "escrow_spent_in_mempool": spent,
        }));
    }
    Ok(json!({ "mining_height": height, "orders": orders }))
}

fn getaccount(svc: &Service, p: &Params<'_>) -> RpcResult {
    let id = p.id(0)?;
    Ok(opt_json(svc.node.account(id).map_err(node_err)?, |a| {
        json!({
            "id": id.to_string(),
            "owner": a.owner.to_string(),
            "balance": atoms(a.balance),
            "executable": a.executable,
            "data_hex": hex::encode(&a.data),
        })
    }))
}

const MAX_MULTI_ACCOUNTS: usize = 100;
const MAX_RPC_ACCOUNT_DATA_BYTES: usize = 2 * 1024 * 1024;
const MAX_PROGRAM_ACCOUNTS_LIMIT: usize = 100;
const DEFAULT_PROGRAM_ACCOUNTS_LIMIT: usize = 50;
const MAX_PROGRAM_ACCOUNTS_SCAN: usize = 20_000;
const MAX_PREFIX_BYTES: usize = 64;
const MAX_LOG_RANGE: u64 = 256;
const DEFAULT_LOG_RANGE: u64 = 64;
const MAX_LOGS_LIMIT: usize = 200;
const DEFAULT_LOGS_LIMIT: usize = 100;
const PRIORITY_FEE_WINDOW: u64 = 20;
const MAX_PRIORITY_ACCOUNTS: usize = 16;

fn account_obj(id: Hash32, a: &bombyx_vm::Account) -> Value {
    json!({
        "id": id.to_string(),
        "owner": a.owner.to_string(),
        "balance": atoms(a.balance),
        "executable": a.executable,
        "data_hex": hex::encode(&a.data),
    })
}

fn getmultipleaccounts(svc: &Service, p: &Params<'_>) -> RpcResult {
    let arr = p
        .req(0)?
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= MAX_MULTI_ACCOUNTS)
        .ok_or_else(|| RpcError::params(format!("ids must be an array of 1..={MAX_MULTI_ACCOUNTS} 64-hex account IDs")))?;
    let mut ids = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| RpcError::params(format!("ids[{i}] must be a 64-hex string")))?;
        let id = bombyx_wallet::parse_id(s).map_err(|_| RpcError::params(format!("ids[{i}] must be 64 hex characters")))?;
        ids.push(id);
    }
    let snap = svc.node.snapshot().map_err(node_err)?;
    let list = snap
        .accounts(&ids, MAX_RPC_ACCOUNT_DATA_BYTES)
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("exceeds size cap") {
                RpcError::params(format!("response account data exceeds {MAX_RPC_ACCOUNT_DATA_BYTES} bytes"))
            } else {
                RpcError::internal(msg)
            }
        })?;
    drop(snap);
    Ok(Value::Array(
        ids.into_iter()
            .zip(list)
            .map(|(id, a)| opt_json(a, |acc| account_obj(id, &acc)))
            .collect(),
    ))
}

fn getprogramaccounts(svc: &Service, p: &Params<'_>) -> RpcResult {
    let program = p.id(0)?;
    let prefix = match p.opt_str(1)? {
        None | Some("") => Vec::new(),
        Some(h) => {
            let b = hex::decode(h).map_err(|e| RpcError::params(format!("prefix_hex: {e}")))?;
            if b.len() > MAX_PREFIX_BYTES {
                return Err(RpcError::params(format!("prefix_hex exceeds {MAX_PREFIX_BYTES} bytes")));
            }
            b
        }
    };
    let data_size = match p.u64(2)? {
        None => None,
        Some(n) => Some(usize::try_from(n).map_err(|_| RpcError::params("data_size out of range"))?),
    };
    let after = match p.opt_str(3)? {
        None => None,
        Some(s) => Some(bombyx_wallet::parse_id(s).map_err(|_| RpcError::params("after must be 64 hex characters"))?),
    };
    let limit = match p.u64(4)? {
        None => DEFAULT_PROGRAM_ACCOUNTS_LIMIT,
        Some(n) if (1..=MAX_PROGRAM_ACCOUNTS_LIMIT as u64).contains(&n) => usize::try_from(n).unwrap_or(DEFAULT_PROGRAM_ACCOUNTS_LIMIT),
        Some(_) => return Err(RpcError::params(format!("limit must be in 1..={MAX_PROGRAM_ACCOUNTS_LIMIT}"))),
    };
    let snap = svc.node.snapshot().map_err(node_err)?;
    let (matches, next, truncated) = snap
        .program_accounts(
            &program,
            &prefix,
            data_size,
            after.as_ref(),
            limit,
            MAX_PROGRAM_ACCOUNTS_SCAN,
            MAX_RPC_ACCOUNT_DATA_BYTES,
        )
        .map_err(|e| RpcError::internal(e.to_string()))?;
    drop(snap);
    let accounts: Vec<Value> = matches.into_iter().map(|(id, a)| account_obj(id, &a)).collect();
    Ok(json!({
        "accounts": accounts,
        "next": opt_json(next, |id| Value::String(id.to_string())),
        "truncated": truncated,
    }))
}

fn getlogs(svc: &Service, p: &Params<'_>) -> RpcResult {
    let program = p.id(0)?;
    let tip_h = svc.node.info().map_err(node_err)?.height;
    let to_h = p.u64(2)?.unwrap_or(tip_h).min(tip_h);
    let default_from = to_h.saturating_sub(DEFAULT_LOG_RANGE.saturating_sub(1));
    let from_h = p.u64(1)?.unwrap_or(default_from);
    if from_h > to_h {
        return Err(RpcError::params("from_height must be <= to_height"));
    }
    if to_h.saturating_sub(from_h).saturating_add(1) > MAX_LOG_RANGE {
        return Err(RpcError::params(format!("block range exceeds maximum of {MAX_LOG_RANGE} blocks")));
    }
    let topic_prefix: Option<Vec<u8>> = match p.opt_str(3)? {
        None | Some("") => None,
        Some(t) => {
            if t.len() > 8 || !t.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(RpcError::params("topic must be 1..=8 printable ASCII characters"));
            }
            let mut v = Vec::with_capacity(11);
            v.extend_from_slice(b"EVT");
            let mut padded = [0u8; 8];
            padded[..t.len()].copy_from_slice(t.as_bytes());
            v.extend_from_slice(&padded);
            Some(v)
        }
    };
    let limit = match p.u64(4)? {
        None => DEFAULT_LOGS_LIMIT,
        Some(n) if (1..=MAX_LOGS_LIMIT as u64).contains(&n) => usize::try_from(n).unwrap_or(DEFAULT_LOGS_LIMIT),
        Some(_) => return Err(RpcError::params(format!("limit must be in 1..={MAX_LOGS_LIMIT}"))),
    };

    let mut logs = Vec::new();
    let mut total_log_bytes = 0usize;
    let mut truncated = false;
    'blocks: for h in from_h..=to_h {
        let Some(bid) = svc.node.active_id(h).map_err(node_err)? else { continue };
        let Some(rs) = svc.node.receipts(bid).map_err(node_err)? else { continue };
        if rs.is_empty() {
            continue;
        }
        // Only load and decode the full block lazily if at least one log in this block matches the filter.
        let mut block_opt = None;
        for r in &rs {
            let mut txid: Option<Option<String>> = None;
            for l in &r.logs {
                if l.program != program {
                    continue;
                }
                if let Some(pref) = &topic_prefix
                    && !l.data.starts_with(pref)
                {
                    continue;
                }
                if logs.len() >= limit
                    || (!logs.is_empty() && total_log_bytes.saturating_add(l.data.len()) > MAX_RPC_ACCOUNT_DATA_BYTES)
                {
                    truncated = true;
                    break 'blocks;
                }
                let txid_val = match &txid {
                    Some(cached) => cached.clone(),
                    None => {
                        if block_opt.is_none() {
                            block_opt = Some(load_block(svc, BlockRef::Id(bid))?);
                        }
                        let resolved = block_opt
                            .as_ref()
                            .and_then(|o| o.as_ref())
                            .and_then(|(_, b)| usize::try_from(r.tx).ok().and_then(|i| b.tx_at(i)))
                            .map(|t| t.txid().to_string());
                        txid = Some(resolved.clone());
                        resolved
                    }
                };
                total_log_bytes = total_log_bytes.saturating_add(l.data.len());
                logs.push(json!({
                    "height": h,
                    "block": bid.to_string(),
                    "tx": r.tx,
                    "txid": txid_val,
                    "program": l.program.to_string(),
                    "data_hex": hex::encode(&l.data),
                }));
            }
        }
    }
    Ok(json!({
        "from_height": from_h,
        "to_height": to_h,
        "logs": logs,
        "truncated": truncated,
    }))
}

fn percentile_u64(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1)).saturating_mul(pct) / 100;
    sorted[idx]
}

fn getrecentpriorityfees(svc: &Service, p: &Params<'_>) -> RpcResult {
    let filter_accounts: Vec<Hash32> = match p.opt(0) {
        None => Vec::new(),
        Some(v) => {
            let arr = v
                .as_array()
                .filter(|a| a.len() <= MAX_PRIORITY_ACCOUNTS)
                .ok_or_else(|| RpcError::params(format!("accounts must be an array of at most {MAX_PRIORITY_ACCOUNTS} 64-hex IDs")))?;
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| RpcError::params(format!("accounts[{i}] must be a 64-hex string")))?;
                out.push(bombyx_wallet::parse_id(s).map_err(|_| RpcError::params(format!("accounts[{i}] must be 64 hex characters")))?);
            }
            out
        }
    };
    let info = svc.node.info().map_err(node_err)?;
    let tip = info.height;
    let start = tip.saturating_sub(PRIORITY_FEE_WINDOW.saturating_sub(1)).max(1);
    let mut all_byte_rates: Vec<u64> = Vec::new();
    let mut all_gas_prices: Vec<u64> = Vec::new();
    let mut samples = Vec::new();

    if tip >= 1 {
        for h in start..=tip {
            let Some(bid) = svc.node.active_id(h).map_err(node_err)? else { continue };
            let mut b_rates: Vec<u64> = svc
                .node
                .block_fees(bid)
                .map_err(node_err)?
                .unwrap_or_default()
                .into_iter()
                .map(|s| if s.size > 0 { s.byte_fee / u64::from(s.size) } else { 0 })
                .collect();
            let mut g_prices: Vec<u64> = Vec::new();
            let mut tx_count = b_rates.len();
            if !b_rates.is_empty()
                && let Some((_, blk)) = load_block(svc, BlockRef::Id(bid))?
            {
                let mut calls_matched = 0usize;
                for tx in &blk.txs {
                    if let Transaction::Call { call, .. } = tx {
                        let hit = filter_accounts.is_empty()
                            || filter_accounts.contains(&call.program)
                            || call.accounts.iter().any(|m| m.writable && filter_accounts.contains(&m.id));
                        if hit {
                            g_prices.push(call.gas_price);
                            calls_matched += 1;
                        }
                    }
                }
                if !filter_accounts.is_empty() {
                    tx_count = calls_matched;
                }
            }
            b_rates.sort_unstable();
            g_prices.sort_unstable();
            all_byte_rates.extend_from_slice(&b_rates);
            all_gas_prices.extend_from_slice(&g_prices);
            samples.push(json!({
                "height": h,
                "txs": tx_count,
                "min_byte_fee": b_rates.first().copied().unwrap_or(0),
                "p50_byte_fee": percentile_u64(&b_rates, 50),
                "max_byte_fee": b_rates.last().copied().unwrap_or(0),
                "p50_gas_price": percentile_u64(&g_prices, 50),
                "max_gas_price": g_prices.last().copied().unwrap_or(0),
            }));
        }
    }
    all_byte_rates.sort_unstable();
    all_gas_prices.sort_unstable();
    let min_byte = bombyx_net::mempool::MIN_FEE_PER_BYTE;
    let min_gas = bombyx_tx::contract::MIN_GAS_PRICE;
    Ok(json!({
        "window_blocks": samples.len(),
        "mempool_txs": info.mempool_txs,
        "mempool_bytes": info.mempool_bytes,
        "byte_fee_p50": percentile_u64(&all_byte_rates, 50).max(min_byte),
        "byte_fee_p90": percentile_u64(&all_byte_rates, 90).max(min_byte),
        "gas_price_p50": percentile_u64(&all_gas_prices, 50).max(min_gas),
        "gas_price_p90": percentile_u64(&all_gas_prices, 90).max(min_gas),
        "samples": samples,
    }))
}

fn getreceipts(svc: &Service, p: &Params<'_>) -> RpcResult {
    let id = p.hash(0)?;
    let Some(rs) = svc.node.receipts(id).map_err(node_err)? else { return Ok(Value::Null) };
    if rs.is_empty() {
        return Ok(json!([]));
    }
    let (_, b) = load_block(svc, BlockRef::Id(id))?.ok_or_else(|| RpcError::internal("block with receipts not stored"))?;
    let mut out = Vec::with_capacity(rs.len());
    for r in &rs {
        let tx = usize::try_from(r.tx).ok().and_then(|i| b.tx_at(i)).ok_or_else(|| RpcError::internal("receipt tx index out of range"))?;
        let base = tx.outputs().len();
        let appended: Vec<Value> = r
            .appended
            .iter()
            .enumerate()
            .map(|(k, o)| json!({ "index": base + k, "amount": atoms(o.value.atoms()), "txout_hex": hex::encode(txout_bytes(o)) }))
            .collect();
        out.push(json!({
            "tx": r.tx,
            "ok": r.ok,
            "gas_used": r.gas_used,
            "exit_code": r.exit_code,
            "error": r.error,
            "return_hex": hex::encode(&r.return_data),
            "appended": appended,
            "logs_hex": r.logs.iter().map(|l| hex::encode(&l.data)).collect::<Vec<_>>(),
            "log_programs": r.logs.iter().map(|l| l.program.to_string()).collect::<Vec<_>>(),
        }));
    }
    Ok(Value::Array(out))
}

fn simulatecall(svc: &Service, p: &Params<'_>) -> RpcResult {
    let program = p.id(0)?;
    let metas = p.req(1)?.as_array().filter(|a| a.len() <= bombyx_tx::contract::MAX_CALL_ACCOUNTS);
    let metas = metas.ok_or_else(|| RpcError::params("accounts must be an array of at most 31 entries"))?;
    let mut accounts = Vec::with_capacity(metas.len());
    for (i, m) in metas.iter().enumerate() {
        let bad = || RpcError::params(format!("accounts[{i}] must be {{id: 64 hex, writable: bool}}"));
        let o = m.as_object().filter(|o| o.keys().all(|k| k == "id" || k == "writable")).ok_or_else(bad)?;
        let id = o.get("id").and_then(Value::as_str).and_then(|s| bombyx_wallet::parse_id(s).ok()).ok_or_else(bad)?;
        let writable = o.get("writable").and_then(Value::as_bool).ok_or_else(bad)?;
        accounts.push(bombyx_tx::AccountMeta { id, writable });
    }
    let data = p.bytes(2)?;
    const MAX_RPC_SIM_GAS: u64 = 250_000_000;
    let raw_gas = p.req_u64(3)?;
    if raw_gas > svc.node.params().max_block_gas {
        return Err(RpcError::params("gas exceeds block limit"));
    }
    // Clamp simulation gas instead of rejecting so wallets/CLI passing max_block_gas for gas estimation
    // keep working while preventing 1B-gas single-IP sim_busy starvation.
    let gas_limit = raw_gas.min(MAX_RPC_SIM_GAS);
    let deposit = p
        .opt(4)
        .map(|d| {
            let bad = || RpcError::params("deposit must be {account: index, amount: decimal string}");
            let o = d.as_object().filter(|o| o.keys().all(|k| k == "account" || k == "amount")).ok_or_else(bad)?;
            let account = o.get("account").and_then(Value::as_u64).and_then(|a| u8::try_from(a).ok()).ok_or_else(bad)?;
            let amount = o.get("amount").and_then(Value::as_str).and_then(|a| a.parse::<u64>().ok()).ok_or_else(bad)?;
            let amount = bombyx_primitives::Amount::from_atoms(amount).map_err(|e| RpcError::params(format!("deposit amount: {e}")))?;
            Ok(bombyx_tx::Deposit { account, amount })
        })
        .transpose()?;
    let signers = match p.opt(5) {
        None => vec![],
        Some(v) => {
            let a = v.as_array().filter(|a| a.len() <= bombyx_tx::contract::MAX_CALL_ACCOUNTS).ok_or_else(|| RpcError::params("signers must be an array of at most 31 addresses"))?;
            a.iter()
                .map(|x| x.as_str().ok_or(()).and_then(|s| crate::rpc_address(&svc.node, s).map_err(|_| ())).map_err(|()| RpcError::params("signers: bad address")))
                .collect::<Result<Vec<_>, _>>()?
        }
    };
    let body = bombyx_tx::CallBody { program, accounts, data, deposit, gas_limit, gas_price: bombyx_tx::contract::MIN_GAS_PRICE };
    let Ok(_one) = svc.sim_busy.try_lock() else { return Err(RpcError::new(-32006, "another simulation is running")) };
    let snap = svc.node.snapshot().map_err(node_err)?;
    let r = snap.simulate_call(&body, &signers).map_err(|e| match e {
        bombyx_chain::ChainError::BadSimulation(m) => RpcError::params(m),
        e => RpcError::internal(e.to_string()),
    })?;
    drop(snap);
    let (exit_code, error) = match &r.failure {
        None => (0, None),
        Some(f) => {
            let c = match f {
                bombyx_vm::Failure::Exit(c) | bombyx_vm::Failure::Abort(c) => *c,
                _ => 0,
            };
            (c, Some(bombyx_chain::store::receipt_error(f)))
        }
    };
    let account_json = |a: &bombyx_vm::Account| {
        json!({ "owner": a.owner.to_string(), "balance": atoms(a.balance), "executable": a.executable, "data_hex": hex::encode(&a.data) })
    };
    Ok(json!({
        "tip": r.tip.to_string(),
        "height": r.height,
        "ok": r.failure.is_none(),
        "gas_used": r.gas_used,
        "exit_code": exit_code,
        "error": error,
        "return_hex": hex::encode(&r.return_data),
        "logs_hex": r.logs.iter().map(|l| hex::encode(&l.data)).collect::<Vec<_>>(),
        "log_programs": r.logs.iter().map(|l| l.program.to_string()).collect::<Vec<_>>(),
        "withdrawals": r.withdrawals.iter().map(|o| json!({ "amount": atoms(o.value.atoms()), "txout_hex": hex::encode(txout_bytes(o)) })).collect::<Vec<_>>(),
        "appended": r.appended.iter().map(|o| json!({ "amount": atoms(o.value.atoms()), "txout_hex": hex::encode(txout_bytes(o)) })).collect::<Vec<_>>(),
        "changed_accounts": r.changed.iter().map(|(id, a)| json!({ "id": id.to_string(), "account": opt_json(a.as_ref(), account_json) })).collect::<Vec<_>>(),
    }))
}

fn gettemplate(svc: &Service, p: &Params<'_>) -> RpcResult {
    let payee = p.address(svc, 0)?;
    let t = svc.templates.issue(&svc.node, payee).map_err(node_err)?;
    let reward = t.coinbase.outputs().iter().try_fold(0u64, |s, o| s.checked_add(o.value.atoms())).ok_or_else(|| RpcError::internal("reward overflow"))?;
    Ok(json!({
        "id": t.header.challenge().to_string(),
        "height": t.header.height,
        "header_hex": hex::encode(t.header.encode()),
        "reward": atoms(reward),
        "anchor": t.header.anchor.to_string(),
        "vote_key": t.header.vote_key.to_string(),
    }))
}

fn submitwork(svc: &Service, p: &Params<'_>) -> RpcResult {
    let version = u16::try_from(p.req_u64(1)?).map_err(|_| RpcError::params("cert_version must fit u16"))?;
    let (header, cert) = crate::work::parse_work(p.req_str(0)?, version, p.req_str(2)?).map_err(RpcError::params)?;
    let entry = svc.templates.complete(&header).map_err(|e| RpcError::new(-32003, e))?;
    let id = entry.id();
    let result = match svc.node.submit_mined(entry, cert).map_err(rejected(-32002, "block rejected"))? {
        MinedOutcome::Accepted => "accepted",
        MinedOutcome::AlreadyKnown => "already_known",
    };
    Ok(json!({ "block_id": id.to_string(), "result": result }))
}

fn validateaddress(svc: &Service, p: &Params<'_>) -> RpcResult {
    let s = p.req_str(0)?;
    let here = NetClass::of(svc.node.params().network).map_err(node_err)?;
    Ok(match bombyx_wallet::parse_user_address_any(s) {
        Err(e) => json!({ "valid": false, "error": e }),
        Ok((Some(g), _)) if g != here => json!({
            "valid": false,
            "network": g.name(),
            "error": format!("address is for the {} network, this node runs {}", g.name(), here.name()),
        }),
        Ok((g, a)) => {
            let mut v = json!({ "valid": true, "hex": a.0.to_string() });
            if let Some(g) = g {
                v["network"] = g.name().into();
            }
            v
        }
    })
}

const MAX_BAN_SECS: u64 = 10 * 365 * 24 * 3600;

fn ban(svc: &Service, p: &Params<'_>) -> RpcResult {
    let ip = p.ip(0)?;
    let secs = p.u64(1)?.unwrap_or(86_400);
    if !(1..=MAX_BAN_SECS).contains(&secs) {
        return Err(RpcError::params(format!("seconds must be in 1..={MAX_BAN_SECS}")));
    }
    svc.node.ban(ip, Duration::from_secs(secs)).map_err(node_err)?;
    Ok(Value::Bool(true))
}

fn unban(svc: &Service, p: &Params<'_>) -> RpcResult {
    Ok(Value::Bool(svc.node.unban(p.ip(0)?)))
}

fn listbanned(svc: &Service, _: &Params<'_>) -> RpcResult {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    Ok(svc
        .node
        .banned()
        .iter()
        .map(|(ip, left)| json!({ "ip": ip.to_string(), "until": now.saturating_add(left.as_secs()) }))
        .collect())
}

fn stop(svc: &Service, _: &Params<'_>) -> RpcResult {
    svc.stop.request();
    Ok(Value::String("stopping".into()))
}
