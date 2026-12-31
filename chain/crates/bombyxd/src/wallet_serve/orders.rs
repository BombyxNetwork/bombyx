use std::collections::{BTreeMap, HashMap};

use bombyx_crypto::Address;
use bombyx_primitives::{Amount, Hash48};
use bombyx_tx::{Lock, OutPoint, Transaction, TxOut};
use bombyx_wallet::account::slot;
use bombyx_wallet::auth::AuthRequest;
use bombyx_wallet::authorize::{AuthLog, AuthPreview, Signed, preview, sign};
use bombyx_wallet::rpc::{ChainTx, chain_tx, orders_of, receipts, state};
use bombyx_wallet::{Result, parse_hash};
use serde_json::{Value, json};

use super::{Action, Response, WalletServer, err, lock, ok};

const NODE_HISTORY: usize = 50;

fn atoms_str(a: Amount) -> Value {
    Value::String(a.atoms().to_string())
}

pub(super) fn opt_atoms(body: &Value, k: &str) -> std::result::Result<Option<Amount>, String> {
    match body.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v.as_str().filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).ok_or(format!("{k} must be an atom decimal string"))?;
            Amount::from_atoms(s.parse().map_err(|_| format!("{k} overflows"))?).map(Some).map_err(|e| e.to_string())
        }
    }
}

fn req_u64(body: &Value, k: &str) -> std::result::Result<u64, String> {
    body.get(k).and_then(Value::as_u64).ok_or(format!("{k} (integer) required"))
}

pub(super) fn auth_request(body: &Value) -> std::result::Result<AuthRequest, String> {
    let need = |k: &str| opt_atoms(body, k)?.ok_or(format!("{k} required"));
    Ok(match body.get("kind").and_then(Value::as_str) {
        Some("receipt") => AuthRequest::Receipt { seq: req_u64(body, "seq")?, cumulative: need("cumulative")? },
        Some("checkpoint") => AuthRequest::Checkpoint { seq: req_u64(body, "seq")?, cumulative: need("cumulative")? },
        Some("challenge") => AuthRequest::Challenge { seq: req_u64(body, "seq")?, cumulative: need("cumulative")? },
        Some("batch") => AuthRequest::Batch {
            seq: req_u64(body, "seq")?,
            cumulative: need("cumulative")?,
            price: need("price")?,
            deliver_by: req_u64(body, "deliver_by")?,
            input: parse_hash(body.get("input").and_then(Value::as_str).ok_or("input required")?)?,
        },
        Some("close") => AuthRequest::Close { cumulative: need("cumulative")? },
        Some("start") => {
            let party = match body.get("role").and_then(Value::as_str) {
                Some("customer") => bombyx_tx::Party::Customer,
                Some("provider") => bombyx_tx::Party::Provider,
                _ => return Err("role (customer|provider) required".into()),
            };
            let seq = match body.get("seq") {
                None | Some(Value::Null) => None,
                Some(v) => Some(v.as_u64().ok_or("seq (integer) required")?),
            };
            let cum = opt_atoms(body, "cumulative")?;
            let receipt = match (seq, cum) {
                (None, None) => None,
                (Some(s), Some(c)) => Some((s, c)),
                _ => return Err("start receipt requires both seq and cumulative".into()),
            };
            AuthRequest::Start { party, receipt }
        }
        Some("dispute") => AuthRequest::Dispute { seq: req_u64(body, "seq")? },
        _ => return Err("kind must be receipt, checkpoint, challenge, batch, close, start or dispute".into()),
    })
}

pub(super) fn escrow_of(o: &TxOut) -> Option<&bombyx_tx::EscrowLock> {
    match &o.lock {
        Lock::Escrow(e) => Some(e),
        _ => None,
    }
}

fn signed_json(s: Signed) -> Value {
    let pair = |x: Option<(u64, Amount)>| x.map_or(Value::Null, |(q, a)| json!({ "seq": q, "cumulative": atoms_str(a) }));
    json!({ "receipt": pair(s.receipt), "batch": pair(s.batch) })
}

impl WalletServer {
    pub(super) fn with_log<T>(&self, f: impl FnOnce(&mut AuthLog) -> Result<T>) -> Result<T> {
        let mut g = lock(&self.auth_log);
        if g.is_none() {
            *g = Some(AuthLog::open(&self.file.with_extension("auths.json"))?);
        }
        f(g.as_mut().ok_or("auth log")?)
    }

    pub(super) fn signed(&self, order: &Hash48) -> Result<Signed> {
        if self.watch.is_some() {
            return Ok(Signed::default());
        }
        self.with_log(|l| Ok(l.get(order)))
    }

    pub(super) fn orders(&self) -> Response {
        let known = match self.known_addresses() {
            Ok(l) => l,
            Err(r) => return r,
        };
        self.order_list(&known).map_or_else(|e| err(502, e), ok)
    }

    fn order_list(&self, known: &[(u32, Address)]) -> Result<Value> {
        let net = self.net();
        let text = |a: Address| a.to_text(net);
        let mut height = 0;
        let mut seen: BTreeMap<Hash48, Value> = BTreeMap::new();
        for (i, a) in known {
            let (h, list) = orders_of(&self.rpc, *a)?;
            height = height.max(h);
            for o in list {
                if seen.contains_key(&o.order) {
                    continue;
                }
                let e = escrow_of(&o.escrow.1).ok_or("getordersof returned a non-escrow output")?;
                let t = &e.terms;
                let mine: Vec<&str> = [(t.customer, "customer"), (t.provider, "provider"), (t.gateway, "gateway"), (t.arbitrator, "arbitrator")]
                    .into_iter()
                    .filter(|(x, _)| known.iter().any(|(_, k)| k == x))
                    .map(|(_, r)| r)
                    .collect();
                let pending = e.pending.map_or(Value::Null, |p| {
                    json!({ "seq": p.seq, "cumulative": atoms_str(p.cumulative), "price": atoms_str(p.price),
                            "review_deadline": p.review_deadline, "arb_deadline": p.arb_deadline,
                            "input_commitment": p.input_commitment.to_string(), "result_commitment": p.result_commitment.to_string() })
                });
                let closing = e.closing.map_or(Value::Null, |c| json!({ "cumulative": atoms_str(c.cumulative), "seq": c.seq, "deadline": c.deadline }));
                seen.insert(
                    o.order,
                    json!({
                        "order_id": o.order.to_string(),
                        "roles": mine,
                        "first_address_index": i,
                        "escrow": { "txid": o.escrow.0.txid.to_string(), "index": o.escrow.0.index, "amount": atoms_str(o.escrow.1.value) },
                        "spent_in_mempool": o.spent_in_mempool,
                        "terms": {
                            "customer": text(t.customer), "provider": text(t.provider), "gateway": text(t.gateway), "arbitrator": text(t.arbitrator),
                            "budget": atoms_str(t.budget), "bond_required": atoms_str(t.bond_required), "dispute_deposit": atoms_str(t.dispute_deposit),
                            "max_penalty": atoms_str(t.max_penalty), "challenge_blocks": t.challenge_blocks, "review_blocks": t.review_blocks, "arb_blocks": t.arb_blocks,
                        },
                        "settled": atoms_str(e.settled),
                        "seq": e.seq,
                        "penalty": atoms_str(e.penalty),
                        "closing": closing,
                        "pending": pending,
                        "signed": signed_json(self.signed(&o.order)?),
                    }),
                );
            }
        }
        Ok(json!({ "height": height, "orders": seen.into_values().collect::<Vec<_>>() }))
    }

    pub(super) fn order_post(&self, path: &str, body: &Value) -> Response {
        let rest = path.strip_prefix("/api/order/").unwrap_or("");
        let Some((id, op)) = rest.split_once('/') else { return err(404, "not found") };
        let Ok(order) = parse_hash(id) else { return err(400, "order id must be 96 hex characters") };
        if let Err(r) = self.signing() {
            return r;
        }
        match op {
            "authorize/prepare" => self.auth_prepare(order, body),
            "authorize/confirm" => self.auth_confirm(order, body),
            _ => err(404, "not found"),
        }
    }

    fn fresh_preview(&self, order: Hash48, req: &AuthRequest) -> std::result::Result<(AuthPreview, u32), Response> {
        let st = state(&self.rpc, &order).map_err(|e| err(502, e))?;
        let (_, out) = st.escrow.ok_or_else(|| err(404, "order is not open on chain"))?;
        let e = escrow_of(&out).ok_or_else(|| err(502, "order escrow output has no escrow lock"))?;
        let known = self.known_addresses()?;
        let (index, signer) = known
            .iter()
            .find(|(_, a)| *a == e.terms.customer)
            .or_else(|| known.iter().find(|(_, a)| *a == e.terms.provider))
            .copied()
            .ok_or_else(|| err(403, "no address of this wallet is the customer or provider of the order"))?;
        let signed = self.signed(&order).map_err(|e| err(500, e))?;
        let p = preview(order, e, signer, req, signed, st.mining_height).map_err(|e| err(400, e))?;
        Ok((p, index))
    }

    fn auth_prepare(&self, order: Hash48, body: &Value) -> Response {
        let req = match auth_request(body) {
            Ok(r) => r,
            Err(e) => return err(400, e),
        };
        let (p, index) = match self.fresh_preview(order, &req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let shown = p.to_json();
        match self.stash(Action::Auth { preview: Box::new(p), index }) {
            Ok(id) => ok(json!({ "id": id, "preview": shown, "expires_in_secs": super::PREPARED_TTL.as_secs() })),
            Err(r) => r,
        }
    }

    fn auth_confirm(&self, order: Hash48, body: &Value) -> Response {
        let (stored, index) = match self.take(body) {
            Ok(Action::Auth { preview, index }) if preview.order == order => (preview, index),
            Ok(_) => return err(400, "id is not an authorization for this order"),
            Err(r) => return r,
        };
        let req = match stored.request() {
            Ok(r) => r,
            Err(e) => return err(500, e),
        };
        let (fresh, fresh_index) = match self.fresh_preview(order, &req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        if fresh != *stored || fresh_index != index {
            return err(409, "the order or this wallet's signed record changed since prepare; prepare again");
        }
        let file = {
            let g = lock(&self.seed);
            let Some(seed) = g.as_ref() else { return err(423, "wallet is locked") };
            let key = slot(seed, self.net(), index).key;
            match sign(&self.params.chain_id, &key, &stored) {
                Ok(f) => f,
                Err(e) => return err(500, e),
            }
        };
        if let Err(e) = self.with_log(|l| l.record(&stored)) {
            return err(500, format!("signed but could not record it: {e}"));
        }
        ok(json!({ "auth": file.encode(), "preview": stored.to_json() }))
    }

    pub(super) fn node_history(&self, addrs: &[Address]) -> Result<Value> {
        let mut all: Vec<(u64, u32, Hash48)> = Vec::new();
        let mut truncated = false;
        for a in addrs {
            let (page, next) = bombyx_wallet::rpc::address_txs(&self.rpc, *a, None, 50)?;
            truncated |= next.is_some();
            all.extend(page.into_iter().map(|t| (t.height, t.index, t.txid)));
        }
        all.sort_unstable_by(|x, y| y.cmp(x));
        all.dedup();
        truncated |= all.len() > NODE_HISTORY;
        all.truncate(NODE_HISTORY);
        let mine = |o: &TxOut| matches!(o.lock, Lock::Pay(a) if addrs.contains(&a));
        let mut cache: HashMap<Hash48, ChainTx> = HashMap::new();
        let mut txs = Vec::new();
        for (height, _, txid) in all {
            let t = self.tx_cached(&mut cache, txid)?;
            let tx = &t.tx;
            let mut d: i128 = 0;
            for o in outputs_of(&self.rpc, &t)? {
                if mine(&o) {
                    d += i128::from(o.value.atoms());
                }
            }
            if !tx.is_coinbase() {
                for op in tx.spent_outpoints() {
                    let o = self.output_at(&mut cache, op)?;
                    if mine(&o) {
                        d -= i128::from(o.value.atoms());
                    }
                }
            }
            let mag = u64::try_from(d.unsigned_abs()).unwrap_or(u64::MAX);
            txs.push(json!({ "txid": txid.to_string(), "height": height, "delta_atoms": d.to_string(),
                             "delta_bomx": format!("{}{}", if d < 0 { "-" } else { "" }, super::fmt_bomx(mag)) }));
        }
        Ok(json!({ "available": true, "source": "node", "truncated": truncated, "txs": txs }))
    }

    fn tx_cached(&self, cache: &mut HashMap<Hash48, ChainTx>, txid: Hash48) -> Result<ChainTx> {
        if let Some(v) = cache.get(&txid) {
            return Ok(v.clone());
        }
        let t = chain_tx(&self.rpc, txid)?.ok_or_else(|| format!("transaction {txid} left the best chain; retry"))?;
        cache.insert(txid, t.clone());
        Ok(t)
    }

    fn output_at(&self, cache: &mut HashMap<Hash48, ChainTx>, op: OutPoint) -> Result<TxOut> {
        let t = self.tx_cached(cache, op.txid)?;
        outputs_of(&self.rpc, &t)?.into_iter().nth(usize::from(op.index)).ok_or_else(|| format!("output {}:{} not found", op.txid, op.index))
    }
}

fn outputs_of(rpc: &bombyx_wallet::rpc::Rpc, t: &ChainTx) -> Result<Vec<TxOut>> {
    let mut outs = t.tx.outputs().to_vec();
    if matches!(t.tx, Transaction::Deploy { .. } | Transaction::Call { .. }) {
        let rs = receipts(rpc, t.block)?.ok_or("block left the best chain; retry")?;
        if let Some(r) = rs.iter().find(|r| r.tx == t.index) {
            outs.extend(r.appended.iter().map(|(_, o)| o.clone()));
        }
    }
    Ok(outs)
}
