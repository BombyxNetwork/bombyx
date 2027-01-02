use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bombyx_consensus::ConsensusParams;
use bombyx_crypto::Address;
use bombyx_gateway::cli::{self, Conn};
use bombyx_gateway::pricing::Pricer;
use bombyx_gateway::rules;
use bombyx_primitives::{Amount, Hash48};
use bombyx_tx::{Lock, OrderAction, OrderTerms, Party, Transaction};
use bombyx_wallet::action::build_action;
use bombyx_wallet::auth::{AuthFile, AuthRequest};
use bombyx_wallet::http::{http, now};
use bombyx_wallet::open::Draft;
use bombyx_wallet::rpc::{Rpc, mempool, spendable, state, submit_tx};
use bombyx_wallet::service::manifest_hash;
use bombyx_wallet::{Result, parse_address_hex, parse_bomx, parse_hash};
use serde_json::{Value, json};

use crate::input::{self, check_upload};
use crate::keys::{self, KeyEntry};
use crate::store::{BatchError, BatchRec, Chunk, DisputeWatch, FileRec, OrderRec, Phase, Store};

#[derive(Clone, Debug)]
pub struct OrderPolicy {
    pub provider: Address,
    pub arbitrator: Address,
    pub bond: Amount,
    pub deposit: Amount,
    pub max_penalty: Amount,
    pub challenge_blocks: u32,
    pub review_blocks: u32,
    pub arb_blocks: u32,
    pub min_budget: Amount,
}

pub struct Config {
    pub data: PathBuf,
    pub conn: Conn,
    pub rpc: Rpc,
    pub params: ConsensusParams,
    pub policy: OrderPolicy,
    pub max_batch_price: Amount,
    pub deliver_in: u64,
    pub manual_accept: bool,
    pub accept_timeout: u64,
    pub open_timeout: u64,
    pub submit_timeout: u64,
    pub explorer: Option<std::net::SocketAddr>,
    pub origins: Vec<String>,
}

pub const CHAT_ENDPOINT: &str = "/v1/chat/completions";
pub const TOOL_ENDPOINT: &str = "/v1/bombyx/tools/";
pub const EMBEDDING_ENDPOINT: &str = bombyx_gateway::pricing::EMBEDDING_ENDPOINT;
pub const RERANK_ENDPOINT: &str = bombyx_gateway::pricing::RERANK_ENDPOINT;

#[derive(Clone, Debug)]
pub struct GatewayInfo {
    pub address: Address,
    pub models: Vec<(String, Hash48)>,
    pub max_input_bytes: usize,
    pub max_lines: u64,
    pub max_line_bytes: usize,
    pub raw: Value,
}

impl GatewayInfo {
    pub fn fetch(conn: &Conn) -> Result<Self> {
        let ep = match conn.service.get() {
            Some(a) => conn.gateway.expecting(*a),
            None => conn.gateway,
        };
        let (resp, peer) = bombyx_wallet::http::http_peer(ep, "GET", "/v1/info", &[], b"")?;
        let v = resp.json()?;
        let u = |k: &str| v["limits"][k].as_u64().ok_or_else(|| format!("gateway info: bad limits.{k}"));
        let size = |k: &str| u(k).and_then(|x| usize::try_from(x).map_err(|e| e.to_string()));
        let models = v["models"]
            .as_array()
            .ok_or("gateway info: missing models")?
            .iter()
            .map(|m| Ok((m["name"].as_str().ok_or("gateway info: bad model name")?.to_string(), parse_hash(m["manifest"].as_str().unwrap_or(""))?)))
            .collect::<Result<_>>()?;
        let address = parse_address_hex(v["gateway"].as_str().ok_or("gateway info: missing gateway")?)?;
        if let Some(p) = peer
            && p != address
        {
            return Err(format!("gateway channel identity {} does not match /v1/info gateway {}", p.0, address.0));
        }
        let _ = conn.service.set(address);
        Ok(Self {
            address,
            models,
            max_input_bytes: size("max_input_bytes")?,
            max_lines: u("max_lines")?,
            max_line_bytes: size("max_line_bytes")?,
            raw: v,
        })
    }
}

pub struct Bridge {
    pub cfg: Config,
    pub store: Store,
    pub gw: GatewayInfo,
    tick_lock: Mutex<Option<Instant>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub model: String,
    pub manifest: Hash48,
    pub manifest_bytes: Vec<u8>,
    pub chunks: Vec<Chunk>,
    pub input_tokens: u64,
    pub max_output_tokens: u64,
    pub total: Amount,
}

fn new_id(prefix: &str) -> Result<String> {
    let mut r = [0u8; 12];
    getrandom::fill(&mut r).map_err(|e| format!("random: {e}"))?;
    Ok(format!("{prefix}{}", hex::encode(r)))
}

fn atoms(a: u64) -> Result<Amount> {
    Amount::from_atoms(a).map_err(|e| e.to_string())
}

fn replay(prior: BatchRec, input_file_id: &str, endpoint: &str, window: &str, metadata: &Value) -> Result<(BatchRec, bool)> {
    let same = prior.input_file_id == input_file_id && prior.endpoint == endpoint && prior.completion_window == window && &prior.metadata == metadata;
    if !same {
        return Err(format!("idempotency key reused with different parameters (batch {})", prior.id));
    }
    Ok((prior, true))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub order: String,
    pub seq: u64,
    pub receipt_cumulative: u64,
    pub metered: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Accept,
    Dispute,
}

fn awaiting_review(b: &BatchRec, manual: bool) -> Result<()> {
    if !manual {
        return Err("the bridge signs receipts automatically (start it with --manual-accept)".into());
    }
    if !matches!(b.phase, Phase::Review { .. }) {
        return Err("no result is awaiting review".into());
    }
    Ok(())
}

fn sum(xs: impl IntoIterator<Item = u64>) -> Result<u64> {
    xs.into_iter().try_fold(0u64, |a, x| a.checked_add(x).ok_or_else(|| "amount overflow".to_string()))
}

impl Bridge {
    pub fn new(cfg: Config) -> Result<Self> {
        let store = Store::open(&cfg.data)?;
        let gw = GatewayInfo::fetch(&cfg.conn)?;
        Ok(Self { cfg, store, gw, tick_lock: Mutex::new(None) })
    }

    fn me(&self) -> Result<Address> {
        Ok(cli::connect(&self.cfg.conn)?.signer.address())
    }

    fn evidence(&self, order: &Hash48, seq: u64, ext: &str) -> PathBuf {
        cli::file(&self.cfg.conn, order, seq, ext)
    }

    pub fn upload(&self, filename: &str, purpose: &str, raw: &[u8]) -> Result<FileRec> {
        if purpose != "batch" {
            return Err("purpose must be \"batch\"".into());
        }
        let u = check_upload(raw, self.gw.max_line_bytes)?;
        let tmp = self.cfg.data.join("tmp");
        let expanded = crate::tools::expand(&u.data, || crate::tools::Live::new(self.cfg.rpc.clone(), &tmp))?;
        let u = if expanded.data == u.data { u } else { check_upload(&expanded.data, self.gw.max_line_bytes)? };
        let f = FileRec {
            id: new_id("file-")?,
            filename: filename.chars().filter(|c| !c.is_control()).take(256).collect(),
            bytes: u.data.len() as u64,
            created_at: now(),
            purpose: purpose.into(),
            lines: u.lines,
        };
        if !expanded.selects.is_empty() {
            let selects = serde_json::to_vec(&expanded.selects).map_err(|e| e.to_string())?;
            self.store.put_blob(&format!("select/{}", f.id), &selects)?;
        }
        self.store.put_file(&f, &u.data)?;
        Ok(f)
    }

    fn gateway_ep(&self) -> bombyx_wallet::http::Endpoint {
        self.cfg.conn.gateway.expecting(self.gw.address)
    }

    fn manifest_bytes(&self, m: &Hash48) -> Result<Vec<u8>> {
        let key = format!("manifest/{m}");
        if let Some(b) = self.store.blob(&key)? {
            return Ok(b);
        }
        let b = http(self.gateway_ep(), "GET", &format!("/v1/models/{m}/manifest"), &[], b"")?.ok()?;
        if manifest_hash(&b) != *m {
            return Err("gateway returned a manifest that does not match its hash".into());
        }
        self.store.put_blob(&key, &b)?;
        Ok(b)
    }

    fn meter(&self, manifest: &[u8]) -> Result<Pricer> {
        cli::meter(&self.cfg.conn, manifest)
    }

    pub fn provider_info(&self) -> Result<Option<Value>> {
        let v = http(self.gateway_ep(), "GET", "/v1/providers", &[], b"")?.json()?;
        let me = self.cfg.policy.provider.0.to_string();
        Ok(v.as_array().and_then(|a| a.iter().find(|p| p["provider"].as_str() == Some(me.as_str()))).cloned())
    }

    pub fn provider_manifests(&self) -> Result<Option<Vec<Hash48>>> {
        let Some(p) = self.provider_info()? else {
            return Ok(None);
        };
        let Some(arr) = p["manifests"].as_array() else {
            return Ok(Some(Vec::new()));
        };
        let mut out = Vec::with_capacity(arr.len());
        for x in arr {
            if let Some(s) = x.as_str() {
                out.push(parse_hash(s)?);
            }
        }
        Ok(Some(out))
    }

    pub fn provider_serves(&self, manifest: &Hash48) -> Result<Option<bool>> {
        Ok(self.provider_manifests()?.map(|l| l.is_empty() || l.contains(manifest)))
    }

    pub fn resolve_manifest(&self, model: &str) -> Result<(Hash48, Value)> {
        let fresh = GatewayInfo::fetch(&self.cfg.conn)?;
        let candidates: Vec<(Hash48, Value)> = fresh
            .raw["models"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|m| m["name"].as_str() == Some(model))
            .filter_map(|m| parse_hash(m["manifest"].as_str()?).ok().map(|h| (h, m.clone())))
            .collect();
        if candidates.is_empty() {
            return Err(format!("the gateway does not serve model {model:?}"));
        }
        let served = self.provider_manifests()?;
        if let Some(list) = &served {
            if let Some((h, v)) = candidates.iter().find(|(h, _)| list.is_empty() || list.contains(h)) {
                return Ok((*h, v.clone()));
            }
            return Err(format!("the provider does not serve model {model:?}"));
        }
        let chosen = candidates
            .iter()
            .find(|(_, v)| v["tier"].as_str() == Some("official"))
            .unwrap_or(&candidates[0]);
        Ok(chosen.clone())
    }

    pub fn plan(&self, input_file_id: &str) -> Result<Plan> {
        let f = self.store.file(input_file_id)?.ok_or_else(|| format!("no such file {input_file_id}"))?;
        if f.purpose != "batch" {
            return Err(format!("file {input_file_id} is not a batch input"));
        }
        let data = self.store.blob(input_file_id)?.ok_or("file content missing")?;
        let model = check_upload(&data, self.gw.max_line_bytes)?.model;
        let (manifest, _) = self.resolve_manifest(&model)?;
        let manifest_bytes = self.manifest_bytes(&manifest)?;
        let meter = self.meter(&manifest_bytes)?;
        let max_lines = meter.max_lines().min(self.gw.max_lines);
        let (mut chunks, mut tin, mut tout) = (Vec::new(), 0u64, 0u64);
        for (start, end) in input::split(&data, max_lines, self.gw.max_input_bytes)? {
            let q = meter.quote(&input::lines(&data, start, end)?).map_err(|e| format!("lines {}..{}: {e}", start + 1, end))?;
            tin = tin.checked_add(q.input_tokens).ok_or("token overflow")?;
            tout = tout.checked_add(q.max_output_tokens).ok_or("token overflow")?;
            chunks.push(Chunk { start, end, quote: q.max_price.atoms(), seq: None, metered: None, succeeded: 0, failed: 0 });
        }
        let total = atoms(sum(chunks.iter().map(|c| c.quote))?)?;
        Ok(Plan { model, manifest, manifest_bytes, chunks, input_tokens: tin, max_output_tokens: tout, total })
    }

    pub fn create_batch(&self, input_file_id: &str, endpoint: &str, window: &str, metadata: Value, key: Option<&str>) -> Result<(BatchRec, bool)> {
        self.create_batch_for_key(input_file_id, endpoint, window, metadata, key, None)
    }

    pub fn create_batch_for_key(
        &self,
        input_file_id: &str,
        endpoint: &str,
        window: &str,
        metadata: Value,
        key: Option<&str>,
        api_key: Option<&KeyEntry>,
    ) -> Result<(BatchRec, bool)> {
        let metadata = if metadata.is_null() { json!({}) } else { metadata };
        if let Some(k) = key {
            if k.is_empty() || k.len() > 255 || !k.bytes().all(|c| c.is_ascii_graphic()) {
                return Err("Idempotency-Key must be 1..=255 visible ASCII characters".into());
            }
            if let Some(prior) = self.store.batch_by_key(k)? {
                return replay(prior, input_file_id, endpoint, window, &metadata);
            }
        }
        if endpoint != CHAT_ENDPOINT && endpoint != EMBEDDING_ENDPOINT && endpoint != RERANK_ENDPOINT && !endpoint.starts_with(TOOL_ENDPOINT) {
            return Err(format!("endpoint must be {CHAT_ENDPOINT}, {EMBEDDING_ENDPOINT}, {RERANK_ENDPOINT} or {TOOL_ENDPOINT}<tool>"));
        }
        if window != "24h" {
            return Err("completion_window must be 24h".into());
        }
        if !metadata.is_object() {
            return Err("metadata must be an object".into());
        }
        let mut cap = self.cfg.max_batch_price;
        if let Some(m) = metadata.get("max_price") {
            let want = parse_bomx(m.as_str().ok_or("metadata.max_price must be a BOMX string")?)?;
            if want > cap {
                return Err(format!("metadata.max_price {want} exceeds the bridge limit {cap}"));
            }
            cap = want;
        }
        let forbid_plain = rules::parse_plain_shares(metadata.get("plain_shares")).map_err(|e| format!("metadata.{e}"))?;
        if forbid_plain && self.provider_info()?.and_then(|p| p["supports_forbid_plain"].as_bool()) == Some(false) {
            return Err("the provider does not support plain_shares=forbid".into());
        }
        let p = self.plan(input_file_id)?;
        let want = if bombyx_gateway::pricing::is_tool_manifest(&p.manifest_bytes) {
            bombyx_gateway::pricing::ToolManifest::parse(&p.manifest_bytes)?.url()
        } else if bombyx_gateway::pricing::is_embedding_manifest(&p.manifest_bytes) {
            EMBEDDING_ENDPOINT.to_string()
        } else if bombyx_gateway::pricing::is_rerank_manifest(&p.manifest_bytes) {
            RERANK_ENDPOINT.to_string()
        } else {
            CHAT_ENDPOINT.to_string()
        };
        if endpoint != want {
            return Err(format!("model {} takes endpoint {want}", p.model));
        }
        if p.total > cap {
            return Err(format!("quote {} exceeds the price limit {cap}", p.total));
        }
        let reserved_atoms = if let Some(ak) = api_key {
            keys::reserve_spend(&self.cfg.data, ak, &p.model, p.total.atoms())?;
            p.total.atoms()
        } else {
            0
        };
        let refund = |dir: &std::path::Path| {
            if let Some(ak) = api_key {
                let _ = keys::release_spend(dir, ak, reserved_atoms);
            }
        };
        let id = match new_id("batch_") {
            Ok(id) => id,
            Err(e) => {
                refund(&self.cfg.data);
                return Err(e);
            }
        };
        let b = BatchRec {
            id,
            input_file_id: input_file_id.into(),
            endpoint: endpoint.into(),
            completion_window: window.into(),
            metadata,
            model: p.model,
            manifest: p.manifest.to_string(),
            created_at: now(),
            status: "validating".into(),
            max_price: cap.atoms(),
            chunks: p.chunks,
            next: 0,
            phase: Phase::Pending,
            cancel_requested: false,
            accept_requested: false,
            dispute_requested: false,
            output_file_id: None,
            error_file_id: None,
            errors: Vec::new(),
            last_error: None,
            in_progress_at: None,
            finalizing_at: None,
            completed_at: None,
            failed_at: None,
            cancelling_at: None,
            cancelled_at: None,
        };
        match self.store.insert_batch(&b, key) {
            Ok(Ok(())) => Ok((b, false)),
            Ok(Err(prior)) => {
                refund(&self.cfg.data);
                replay(prior, input_file_id, &b.endpoint, &b.completion_window, &b.metadata)
            }
            Err(e) => {
                refund(&self.cfg.data);
                Err(e)
            }
        }
    }

    pub fn cancel(&self, id: &str) -> Result<BatchRec> {
        self.store.update_batch(id, |b| {
            if b.terminal() {
                return Err(format!("batch is already {}", b.status));
            }
            if !b.cancel_requested {
                b.cancel_requested = true;
                b.cancelling_at = Some(now());
                b.status = "cancelling".into();
            }
            Ok(())
        })
    }

    pub fn decide(&self, id: &str, seen: &Seen, d: Decision) -> Result<BatchRec> {
        let manual = self.cfg.manual_accept;
        self.store.batch(id)?.ok_or_else(|| format!("no such batch {id}")).and_then(|b| {
            if b.terminal() {
                return Err(format!("batch is already {}", b.status));
            }
            awaiting_review(&b, manual)
        })?;
        let (p, _) = self.review_preview(id)?;
        let micro = p["micro_batch"].as_u64().ok_or("bad review")?;
        let num = |k: &str| p[k].as_str().and_then(|s| s.parse::<u64>().ok());
        let now = Seen {
            order: p["order"].as_str().unwrap_or_default().to_string(),
            seq: p["seq"].as_u64().ok_or("bad review")?,
            receipt_cumulative: num("receipt_cumulative").ok_or("bad review")?,
            metered: num("metered").ok_or("bad review")?,
        };
        if now != *seen {
            return Err(format!(
                "review changed: now order {} seq {} receipt_cumulative {} metered {}",
                now.order, now.seq, now.receipt_cumulative, now.metered
            ));
        }
        self.store.update_batch(id, |b| {
            if b.terminal() {
                return Err(format!("batch is already {}", b.status));
            }
            awaiting_review(b, manual)?;
            match &b.phase {
                Phase::Review { order, seq } if *order == seen.order && *seq == seen.seq && b.next as u64 == micro => {}
                _ => return Err("review changed: the micro-batch under review moved on; fetch the review again".into()),
            }
            match d {
                Decision::Accept => b.accept_requested = true,
                Decision::Dispute => b.dispute_requested = true,
            }
            Ok(())
        })
    }

    pub fn tick(&self) {
        self.tick_inner(None);
    }

    pub fn tick_paced(&self, min_interval: Duration) -> bool {
        self.tick_inner(Some(min_interval))
    }

    fn tick_inner(&self, min_interval: Option<Duration>) -> bool {
        let mut last = self.tick_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let (Some(gap), Some(prev)) = (min_interval, *last)
            && prev.elapsed() < gap
        {
            return false;
        }
        *last = Some(Instant::now());
        let batches = match self.store.batches() {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[client] {e}");
                return true;
            }
        };
        for b in batches.iter().filter(|b| !b.terminal()) {
            if let Err(e) = self.step(b) {
                eprintln!("[client] {}: {e}", b.id);
                let _ = self.store.update_batch(&b.id, |r| {
                    r.last_error = Some(e);
                    Ok(())
                });
            }
        }
        if let Err(e) = self.watch_disputes() {
            eprintln!("[client] disputes: {e}");
        }
        if let Err(e) = self.watch_closes() {
            eprintln!("[client] closes: {e}");
        }
        true
    }

    fn set_phase(&self, id: &str, phase: Phase, f: impl FnOnce(&mut BatchRec)) -> Result<BatchRec> {
        self.store.update_batch(id, |r| {
            r.phase = phase;
            r.last_error = None;
            f(r);
            Ok(())
        })
    }

    fn step(&self, b: &BatchRec) -> Result<()> {
        match b.phase.clone() {
            Phase::Pending => self.assign_order(b),
            Phase::Proposed { order, draft, since } => self.await_acceptance(b, &order, &draft, since),
            Phase::Opening { order, tx, since } => self.await_open(b, &order, &tx, since),
            Phase::Ready { order } => self.next_chunk(b, &order),
            Phase::Submitting { order, since } => self.submit_chunk(b, &order, since),
            Phase::Submitted { order, seq, deliver_by } => self.await_result(b, &order, seq, deliver_by),
            Phase::Review { order, seq } => self.review(b, &order, seq),
            Phase::Done => Ok(()),
        }
    }

    fn leased(&self, except: &str) -> Result<HashSet<String>> {
        Ok(self
            .store
            .batches()?
            .iter()
            .filter(|b| b.id != except && !b.terminal())
            .filter_map(|b| b.phase.order().map(str::to_string))
            .collect())
    }

    fn usable(&self, order: &Hash48, need: Amount) -> Result<bool> {
        let c = cli::connect(&self.cfg.conn)?;
        let nb = cli::next_batch(&self.cfg.conn, &c, &self.cfg.rpc, order)?;
        let t = &nb.escrow.terms;
        let p = &self.cfg.policy;
        let left = t.budget.checked_sub(nb.base).map_err(|e| e.to_string())?;
        Ok(t.provider == p.provider && t.arbitrator == p.arbitrator && nb.escrow.closing.is_none() && left > need)
    }

    fn assign_order(&self, b: &BatchRec) -> Result<()> {
        if b.cancel_requested {
            return self.finish(b, "cancelled", None);
        }
        let need = atoms(b.remaining_quote()?)?;
        let leased = self.leased(&b.id)?;
        for o in self.store.orders()?.iter().filter(|o| !o.retired && !leased.contains(&o.order)) {
            let oid = parse_hash(&o.order)?;
            match self.usable(&oid, need) {
                Ok(true) => {
                    let order = o.order.clone();
                    self.set_phase(&b.id, Phase::Ready { order }, |r| {
                        r.status = "in_progress".into();
                        r.in_progress_at.get_or_insert(now());
                    })?;
                    return Ok(());
                }
                Ok(false) => {}
                Err(e) if e.contains("no live escrow") => self.store.update_order(&o.order, |r| r.retired = true)?,
                Err(_) => {}
            }
        }
        let opening = self.store.batches()?.iter().any(|x| x.id != b.id && matches!(x.phase, Phase::Proposed { .. } | Phase::Opening { .. }));
        if opening {
            return Ok(());
        }
        let p = &self.cfg.policy;
        let me = self.me()?;
        let min_open_budget = need.checked_add(Amount::from_atoms(1).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let terms = OrderTerms {
            customer: me,
            provider: p.provider,
            gateway: self.gw.address,
            arbitrator: p.arbitrator,
            budget: min_open_budget.max(p.min_budget),
            bond_required: p.bond,
            dispute_deposit: p.deposit,
            max_penalty: p.max_penalty,
            challenge_blocks: p.challenge_blocks,
            review_blocks: p.review_blocks,
            arb_blocks: p.arb_blocks,
        };
        let d = cli::connect(&self.cfg.conn)?.signer.propose(&self.cfg.rpc, terms)?;
        let order = d.order_id()?.to_string();
        eprintln!("[client] {}: proposing order {order} budget {}", b.id, terms.budget);
        self.set_phase(&b.id, Phase::Proposed { order, draft: d.encode(), since: now() }, |_| {})?;
        Ok(())
    }

    fn proposal_path(order: &str) -> String {
        format!("/v1/proposals/{order}")
    }

    fn await_acceptance(&self, b: &BatchRec, order: &str, draft: &str, since: u64) -> Result<()> {
        let c = cli::connect(&self.cfg.conn)?;
        let withdraw = || c.call("DELETE", &Self::proposal_path(order), b"");
        if b.cancel_requested {
            let _ = withdraw();
            return self.finish(b, "cancelled", None);
        }
        if now() > since.saturating_add(self.cfg.accept_timeout) {
            let _ = withdraw();
            return self.finish(b, "failed", Some(("order_not_accepted", "the provider did not accept the order in time".into())));
        }
        let r = c.call("GET", &Self::proposal_path(order), b"")?;
        if r.status == 404 {
            c.call("POST", "/v1/proposals", draft.as_bytes())?.json()?;
            return Ok(());
        }
        let v = r.json()?;
        let Some(accepted) = v["accepted"].as_str() else { return Ok(()) };
        let (mine, theirs) = (Draft::decode(draft)?, Draft::decode(accepted)?);
        if theirs.escrow()? != mine.escrow()? {
            let _ = withdraw();
            return self.finish(b, "failed", Some(("order_rejected", "the provider returned a draft with different order terms".into())));
        }
        let tx = c.signer.finish_open(&self.cfg.params.chain_id, theirs)?;
        self.store.put_order(&OrderRec { order: order.into(), created_at: now(), retired: false, dispute: None, close_requested: false })?;
        self.set_phase(&b.id, Phase::Opening { order: order.into(), tx: hex::encode(tx.encode()), since: now() }, |_| {})?;
        if let Err(e) = submit_tx(&self.cfg.rpc, &tx) {
            eprintln!("[client] {}: open tx: {e} (will retry)", b.id);
        }
        Ok(())
    }

    fn await_open(&self, b: &BatchRec, order: &str, tx: &str, since: u64) -> Result<()> {
        let oid = parse_hash(order)?;
        if state(&self.cfg.rpc, &oid)?.escrow.is_some() {
            eprintln!("[client] {}: order {order} open", b.id);
            self.set_phase(&b.id, Phase::Ready { order: order.into() }, |r| {
                r.status = if r.cancel_requested { "cancelling".into() } else { "in_progress".into() };
                r.in_progress_at.get_or_insert(now());
            })?;
            return Ok(());
        }
        if now() > since.saturating_add(self.cfg.open_timeout) {
            self.store.update_order(order, |r| r.retired = true)?;
            return self.finish(b, "failed", Some(("order_not_opened", "the order-opening transaction did not confirm in time".into())));
        }
        let tx = Transaction::decode(&hex::decode(tx).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        if !mempool(&self.cfg.rpc)?.contains(&tx.txid()) {
            submit_tx(&self.cfg.rpc, &tx)?;
        }
        Ok(())
    }

    fn next_chunk(&self, b: &BatchRec, order: &str) -> Result<()> {
        if b.next >= b.chunks.len() {
            return self.finish(b, "completed", None);
        }
        if b.cancel_requested {
            return self.finish(b, "cancelled", None);
        }
        self.set_phase(&b.id, Phase::Submitting { order: order.into(), since: now() }, |_| {})?;
        self.submit_chunk(b, order, now())
    }

    fn chunk_input(&self, b: &BatchRec) -> Result<Vec<u8>> {
        let data = self.store.blob(&b.input_file_id)?.ok_or("input file missing")?;
        let c = &b.chunks[b.next];
        input::lines(&data, c.start, c.end)
    }

    fn submit_chunk(&self, b: &BatchRec, order: &str, since: u64) -> Result<()> {
        let oid = parse_hash(order)?;
        let chunk = self.chunk_input(b)?;
        let conn = &self.cfg.conn;
        let c = cli::connect(conn)?;
        let open = cli::order_view(&c, &oid)?.and_then(|v| v["open_batch"].as_u64());
        let seq = match open.filter(|&s| std::fs::read(self.evidence(&oid, s, "input")).ok().as_deref() == Some(chunk.as_slice())) {
            Some(s) => s,
            None => {
                let manifest = self.manifest_bytes(&parse_hash(&b.manifest)?)?;
                let text = String::from_utf8(chunk).map_err(|_| "input is not UTF-8")?;
                let quote = atoms(b.chunks[b.next].quote)?;
                let forbid_plain = rules::parse_plain_shares(b.metadata.get("plain_shares"))?;
                match cli::submit_batch(conn, &self.cfg.rpc, &oid, &manifest, &text, Some(quote), self.cfg.deliver_in, forbid_plain) {
                    Ok((s, _, price)) if price == quote => s,
                    Ok((_, _, price)) => return Err(format!("internal: price {price} differs from quote {quote}")),
                    Err(e) if now() > since.saturating_add(self.cfg.submit_timeout) => {
                        return self.finish(b, "failed", Some(("submit_failed", e)));
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        let auth = AuthFile::decode(&std::fs::read_to_string(self.evidence(&oid, seq, "batch")).map_err(|e| e.to_string())?)?.batch()?;
        let i = b.next;
        self.set_phase(&b.id, Phase::Submitted { order: order.into(), seq, deliver_by: auth.deliver_by }, |r| r.chunks[i].seq = Some(seq))?;
        Ok(())
    }

    fn await_result(&self, b: &BatchRec, order: &str, seq: u64, deliver_by: u64) -> Result<()> {
        let oid = parse_hash(order)?;
        let c = cli::connect(&self.cfg.conn)?;
        let view = cli::order_view(&c, &oid)?.ok_or("gateway does not know the order")?;
        let ready = view["batches"]
            .as_array()
            .and_then(|bs| bs.iter().find(|x| x["seq"].as_u64() == Some(seq)))
            .is_some_and(|x| x["result_commitment"].is_string());
        if !ready {
            if state(&self.cfg.rpc, &oid)?.mining_height > deliver_by {
                self.store.update_order(order, |r| r.retired = true)?;
                return self.finish(b, "failed", Some(("provider_timeout", format!("no result for micro-batch {seq} before height {deliver_by}"))));
            }
            return Ok(());
        }
        let result = cli::fetch_result(&self.cfg.conn, &self.cfg.rpc, &oid, seq, false)?;
        let usage = self.meter(&self.manifest_bytes(&parse_hash(&b.manifest)?)?)?.metered(&self.chunk_input(b)?, &result)?;
        let (ok, n) = (usage.succeeded, usage.lines.len() as u64);
        self.store.put_blob(&format!("{}/{}", b.id, b.next), &result)?;
        let i = b.next;
        let rec = self.set_phase(&b.id, Phase::Review { order: order.into(), seq }, |r| {
            r.chunks[i].succeeded = ok;
            r.chunks[i].failed = n - ok;
        })?;
        if self.cfg.manual_accept {
            return Ok(());
        }
        self.receipt(&rec, order, seq)
    }

    fn receipt(&self, b: &BatchRec, order: &str, seq: u64) -> Result<()> {
        let oid = parse_hash(order)?;
        let result = self.store.blob(&format!("{}/{}", b.id, b.next))?.ok_or("chunk result missing")?;
        let c = cli::connect(&self.cfg.conn)?;
        let cumulative = cli::sign_receipt(&self.cfg.conn, &c, &oid, seq, &result)?;
        let auth = AuthFile::decode(&std::fs::read_to_string(self.evidence(&oid, seq, "batch")).map_err(|e| e.to_string())?)?.batch()?;
        let base = auth.cumulative.checked_sub(auth.price).map_err(|e| e.to_string())?;
        let metered = cumulative.checked_sub(base).map_err(|e| e.to_string())?.atoms();
        let i = b.next;
        self.set_phase(&b.id, Phase::Ready { order: order.into() }, |r| {
            r.chunks[i].metered = Some(metered);
            r.next = i + 1;
            r.accept_requested = false;
        })?;
        Ok(())
    }

    pub fn review_preview(&self, id: &str) -> Result<(Value, Vec<u8>)> {
        let b = self.store.batch(id)?.ok_or_else(|| format!("no such batch {id}"))?;
        let Phase::Review { order, seq } = &b.phase else { return Err("no result is awaiting review".into()) };
        let oid = parse_hash(order)?;
        let result = self.store.blob(&format!("{}/{}", b.id, b.next))?.ok_or("chunk result missing")?;
        let (cumulative, usage) = cli::receipt_preview(&self.cfg.conn, &oid, *seq, &result)?;
        let auth = AuthFile::decode(&std::fs::read_to_string(self.evidence(&oid, *seq, "batch")).map_err(|e| e.to_string())?)?.batch()?;
        let c = &b.chunks[b.next];
        let n = usage.lines.len() as u64;
        let v = json!({
            "object": "batch.review",
            "batch_id": b.id,
            "order": order,
            "seq": seq,
            "micro_batch": b.next,
            "lines": { "start": c.start, "end": c.end },
            "request_counts": { "total": n, "completed": usage.succeeded, "failed": n - usage.succeeded },
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "metered": usage.cost.atoms().to_string(),
            "authorized_price": auth.price.atoms().to_string(),
            "receipt_cumulative": cumulative.atoms().to_string(),
            "deliver_by": auth.deliver_by,
            "unit": "atom",
        });
        Ok((v, result))
    }

    fn review(&self, b: &BatchRec, order: &str, seq: u64) -> Result<()> {
        if b.dispute_requested {
            let oid = parse_hash(order)?;
            let auth = AuthFile::decode(&std::fs::read_to_string(self.evidence(&oid, seq, "batch")).map_err(|e| e.to_string())?)?.batch()?;
            self.store.update_order(order, |r| {
                r.retired = true;
                r.dispute = Some(DisputeWatch { seq, deliver_by: auth.deliver_by, submitted: false });
            })?;
            return self.finish(b, "failed", Some(("disputed", format!("micro-batch {seq} refused; the bridge disputes it if the provider delivers it on chain"))));
        }
        if b.accept_requested || !self.cfg.manual_accept {
            return self.receipt(b, order, seq);
        }
        Ok(())
    }

    pub fn request_close(&self, order: &str) -> Result<Value> {
        let rec = self.store.orders()?.into_iter().find(|o| o.order == order).ok_or_else(|| format!("no such order {order}"))?;
        self.store.update_order(order, |r| {
            r.retired = true;
            r.close_requested = true;
        })?;
        if self.leased("")?.contains(order) {
            self.store.update_order(order, |r| {
                r.retired = rec.retired;
                r.close_requested = rec.close_requested;
            })?;
            return Err("a batch is still using this order; wait for it to finish or cancel it".into());
        }
        Ok(json!({ "order": order, "close_requested": true }))
    }

    fn close_step(&self, o: &OrderRec) -> Result<()> {
        let oid = parse_hash(&o.order)?;
        let st = state(&self.cfg.rpc, &oid)?;
        let e = match st.escrow.as_ref().map(|(_, out)| &out.lock) {
            Some(Lock::Escrow(e)) => **e,
            _ => return self.store.update_order(&o.order, |r| r.close_requested = false),
        };
        if st.pending_in_mempool || e.pending.is_some() {
            return Ok(());
        }
        let p = &self.cfg.params;
        let (action, what) = match e.closing {
            None => {
                let auth = cli::connect(&self.cfg.conn)?.signer.sign_auth(
                    &p.chain_id,
                    oid,
                    AuthRequest::Start { party: Party::Customer, receipt: None },
                )?;
                (OrderAction::StartClose { initiator: Party::Customer, auth: auth.auth, receipt: None, anchor: 0 }, "started closing")
            }
            Some(c) if st.mining_height > c.deadline => (OrderAction::Finalize, "finalized"),
            Some(_) => return Ok(()),
        };
        let (tx, _, _) = build_action(&self.cfg.rpc, &p.chain_id, p.dev_fund, &oid, &action, None)?;
        let txid = submit_tx(&self.cfg.rpc, &tx)?;
        eprintln!("[client] order {}: {what} (tx {txid})", o.order);
        Ok(())
    }

    fn watch_closes(&self) -> Result<()> {
        let leased = self.leased("")?;
        for o in self.store.orders()?.into_iter().filter(|o| o.close_requested && !leased.contains(&o.order)) {
            if let Err(e) = self.close_step(&o) {
                eprintln!("[client] order {}: close: {e}", o.order);
            }
        }
        Ok(())
    }

    fn watch_disputes(&self) -> Result<()> {
        for o in self.store.orders()? {
            if let Err(err) = self.watch_one_dispute(&o) {
                eprintln!("[client] order {}: dispute watch: {err}", o.order);
            }
        }
        Ok(())
    }

    fn watch_one_dispute(&self, o: &OrderRec) -> Result<()> {
        let Some(w) = o.dispute else { return Ok(()) };
        let oid = parse_hash(&o.order)?;
        let st = state(&self.cfg.rpc, &oid)?;
        let escrow = st.escrow.as_ref().and_then(|(_, out)| match &out.lock {
            bombyx_tx::Lock::Escrow(e) => Some(e.as_ref()),
            _ => None,
        });
        let pending = escrow.and_then(|e| e.pending);
        match pending {
            Some(p) if !w.submitted && p.seq == w.seq && p.arb_deadline.is_none() && !st.pending_in_mempool => {
                let signer = cli::connect(&self.cfg.conn)?.signer;
                let tx = signer.dispute_tx(&self.cfg.rpc, &self.cfg.params.chain_id, self.cfg.params.dev_fund, oid, w.seq)?;
                let txid = submit_tx(&self.cfg.rpc, &tx)?;
                eprintln!("[client] order {}: disputed micro-batch {} (tx {txid})", o.order, w.seq);
            }
            Some(p) if !w.submitted && p.seq == w.seq && p.arb_deadline.is_some() => {
                self.store.update_order(&o.order, |r| r.dispute = Some(DisputeWatch { submitted: true, ..w }))?;
            }
            Some(p)
                if p.seq == w.seq
                    && p.arb_deadline.is_some_and(|d| st.mining_height < d)
                    && !st.pending_in_mempool =>
            {
                // Submit arbitrator ruling on-chain as soon as it is posted so provider bond penalties
                // are enforced before arb_deadline (Expire sets penalty = 0). Verify arbitrator sig & bounds first.
                if let Some(e) = escrow
                    && let Ok(gw) = cli::connect(&self.cfg.conn)
                    && let Ok(resp) = gw.call("GET", &format!("/v1/orders/{oid}/batches/{}/ruling", p.seq), b"")
                    && resp.status == 200
                    && let Ok(txt) = std::str::from_utf8(&resp.body)
                    && let Ok(af) = bombyx_wallet::auth::AuthFile::decode(txt)
                    && af.order == oid
                    && af.kind == "ruling"
                    && af.u64("seq").ok() == Some(p.seq)
                    && af.bool("for_provider").ok() == Some(false)
                    && let Ok(penalty) = af.amount("penalty")
                    && penalty.atoms() <= e.terms.max_penalty.atoms().saturating_sub(e.penalty.atoms())
                    && af.auth.policy.address() == e.terms.arbitrator
                    && af
                        .auth
                        .policy
                        .authorizes(
                            &bombyx_tx::order::ruling_msg(&self.cfg.params.chain_id, &oid, p.seq, false, penalty),
                            &af.auth.signature,
                        )
                        .unwrap_or(false)
                {
                    let act = bombyx_tx::OrderAction::Ruling { for_provider: false, penalty, auth: af.auth };
                    let (tx, _, _) = bombyx_wallet::action::build_action(
                        &self.cfg.rpc,
                        &self.cfg.params.chain_id,
                        self.cfg.params.dev_fund,
                        &oid,
                        &act,
                        None,
                    )?;
                    let txid = submit_tx(&self.cfg.rpc, &tx)?;
                    eprintln!("[client] order {}: submitted arbitrator ruling on batch {} (tx {txid})", o.order, p.seq);
                }
            }
            Some(p) if p.seq == w.seq && p.arb_deadline.is_some_and(|d| st.mining_height >= d) && !st.pending_in_mempool => {
                let (tx, _, _) = bombyx_wallet::action::build_action(
                    &self.cfg.rpc,
                    &self.cfg.params.chain_id,
                    self.cfg.params.dev_fund,
                    &oid,
                    &bombyx_tx::OrderAction::Expire,
                    None,
                )?;
                let txid = submit_tx(&self.cfg.rpc, &tx)?;
                eprintln!("[client] order {}: expired timed-out arbitration on batch {} (tx {txid})", o.order, p.seq);
            }
            None if st.escrow.is_none() || w.submitted || st.mining_height > w.deliver_by => {
                self.store.update_order(&o.order, |r| r.dispute = None)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn finish(&self, b: &BatchRec, status: &str, error: Option<(&str, String)>) -> Result<()> {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (mut n_out, mut n_err) = (0u64, 0u64);
        let selects = self.store.blob(&format!("select/{}", b.input_file_id))?;
        let selects: serde_json::Map<String, Value> = match selects {
            Some(s) => serde_json::from_slice(&s).map_err(|e| e.to_string())?,
            None => serde_json::Map::new(),
        };
        for i in 0..b.next {
            let r = self.store.blob(&format!("{}/{i}", b.id))?.ok_or("chunk result missing")?;
            for line in r.split(|&c| c == b'\n').filter(|l| !l.is_empty()) {
                let v: Value = serde_json::from_slice(line).map_err(|e| e.to_string())?;
                let (buf, n) = if v["error"].is_null() { (&mut out, &mut n_out) } else { (&mut err, &mut n_err) };
                let line = if selects.is_empty() { line.to_vec() } else { crate::tools::annotate(line, &selects)? };
                buf.extend_from_slice(&line);
                buf.push(b'\n');
                *n += 1;
            }
        }
        let save = |data: &[u8], lines: u64, suffix: &str| -> Result<Option<String>> {
            if data.is_empty() {
                return Ok(None);
            }
            let f = FileRec {
                id: new_id("file-")?,
                filename: format!("{}_{suffix}.jsonl", b.id),
                bytes: data.len() as u64,
                created_at: now(),
                purpose: "batch_output".into(),
                lines,
            };
            self.store.put_file(&f, data)?;
            Ok(Some(f.id))
        };
        let (oid, eid) = (save(&out, n_out, "output")?, save(&err, n_err, "error")?);
        let t = now();
        self.set_phase(&b.id, Phase::Done, |r| {
            r.status = status.into();
            r.output_file_id = oid;
            r.error_file_id = eid;
            if let Some((code, message)) = error {
                r.errors.push(BatchError { code: code.into(), message });
            }
            match status {
                "completed" => {
                    r.finalizing_at = Some(t);
                    r.completed_at = Some(t);
                }
                "cancelled" => r.cancelled_at = Some(t),
                _ => r.failed_at = Some(t),
            }
        })?;
        eprintln!("[client] {}: {status}", b.id);
        Ok(())
    }

    fn closed_order(&self, order: &str, me: &Address) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("order".into(), json!(order));
        m.insert("open".into(), json!(false));
        let Some(ex) = self.cfg.explorer else { return Value::Object(m) };
        let got = http(bombyx_wallet::http::Endpoint::Plain(ex), "GET", &format!("/api/order/{order}"), &[], b"")
            .and_then(|r| r.json())
            .and_then(|v| closed_history(&v, order, me, &self.cfg.conn.network));
        match got {
            Ok(h) => m.extend(h),
            Err(e) => {
                m.insert("history_error".into(), json!(e));
            }
        }
        Value::Object(m)
    }

    pub fn billing(&self) -> Result<Value> {
        let rpc = &self.cfg.rpc;
        let me = self.me()?;
        let wallet = sum(spendable(rpc, me)?.iter().map(|(_, o)| o.value.atoms()))?;
        let mut orders = Vec::new();
        let (mut t_settled, mut t_auth, mut t_refund) = (0u64, 0u64, 0u64);
        for o in self.store.orders()? {
            let oid = parse_hash(&o.order)?;
            let st = state(rpc, &oid)?;
            let Some(e) = st.escrow.and_then(|(_, out)| match out.lock {
                bombyx_tx::Lock::Escrow(e) => Some(*e),
                _ => None,
            }) else {
                orders.push(self.closed_order(&o.order, &me));
                continue;
            };
            let committed = self.committed(&oid, st.mining_height, e.pending.map(|p| p.seq))?.max(e.settled.atoms());
            let settled = e.settled.atoms();
            let authorized = committed - settled;
            let refundable = e.terms.budget.atoms().saturating_sub(committed);
            t_settled = t_settled.checked_add(settled).ok_or("overflow")?;
            t_auth = t_auth.checked_add(authorized).ok_or("overflow")?;
            t_refund = t_refund.checked_add(refundable).ok_or("overflow")?;
            orders.push(json!({
                "order": o.order,
                "open": true,
                "retired": o.retired,
                "budget": e.terms.budget.atoms().to_string(),
                "settled": settled.to_string(),
                "authorized_unsettled": authorized.to_string(),
                "refundable": refundable.to_string(),
                "disputing": o.dispute.is_some(),
                "closing": o.close_requested,
            }));
        }
        let batches: Vec<Value> = self
            .store
            .batches()?
            .iter()
            .map(|b| {
                json!({
                    "batch": b.id,
                    "status": b.status,
                    "quote": b.chunks.iter().map(|c| c.quote).sum::<u64>().to_string(),
                    "metered": b.chunks.iter().filter_map(|c| c.metered).sum::<u64>().to_string(),
                })
            })
            .collect();
        Ok(json!({
            "object": "billing",
            "unit": "atom",
            "wallet": wallet.to_string(),
            "settled": t_settled.to_string(),
            "authorized_unsettled": t_auth.to_string(),
            "refundable": t_refund.to_string(),
            "orders": orders,
            "batches": batches,
        }))
    }

    fn committed(&self, order: &Hash48, tip: u64, chain_pending: Option<u64>) -> Result<u64> {
        let dir = &self.cfg.conn.dir;
        let prefix = format!("{order}-");
        let mut best = 0u64;
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => return Ok(0),
        };
        for ent in rd {
            let name = ent.map_err(|e| e.to_string())?.file_name();
            let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(&prefix)) else { continue };
            let Some((seq, ext)) = rest.split_once('.') else { continue };
            let Ok(seq) = seq.parse::<u64>() else { continue };
            let f = || AuthFile::decode(&std::fs::read_to_string(dir.join(&name)).map_err(|e| e.to_string())?);
            match ext {
                "receipt" => best = best.max(f()?.receipt()?.cumulative.atoms()),
                "batch" if !self.evidence(order, seq, "receipt").exists() => {
                    let a = f()?.batch()?;
                    if tip <= a.deliver_by || chain_pending == Some(seq) {
                        best = best.max(a.cumulative.atoms());
                    }
                }
                _ => {}
            }
        }
        Ok(best)
    }

    pub fn prepare_chat_completion(&self, req: &Value, api_key: Option<&KeyEntry>) -> Result<ChatBatch> {
        let obj = req.as_object().ok_or("request body must be a JSON object")?;
        let model = obj.get("model").and_then(Value::as_str).ok_or("model must be a string")?.to_string();
        let messages = obj.get("messages").and_then(Value::as_array).ok_or("messages must be a non-empty array")?;
        if messages.is_empty() {
            return Err("messages must be a non-empty array".into());
        }
        let stream = match obj.get("stream") {
            None | Some(Value::Null) => false,
            Some(v) => v.as_bool().ok_or("stream must be a boolean")?,
        };
        let mut body = serde_json::Map::new();
        for key in ["model", "messages", "max_tokens", "max_completion_tokens", "temperature", "top_p", "seed", "stop", "response_format"] {
            if let Some(v) = obj.get(key)
                && !v.is_null()
            {
                body.insert(key.to_string(), v.clone());
            }
        }
        let mut meta = serde_json::Map::new();
        let mut timeout_secs = 180u64;
        if let Some(bx) = obj.get("bombyx")
            && !bx.is_null()
        {
            let bx_obj = bx.as_object().ok_or("bombyx must be an object")?;
            if let Some(ps) = bx_obj.get("plain_shares") {
                meta.insert("plain_shares".into(), ps.clone());
            }
            if let Some(mp) = bx_obj.get("max_price") {
                meta.insert("max_price".into(), mp.clone());
            }
            if let Some(ts) = bx_obj.get("timeout_secs") {
                timeout_secs = ts.as_u64().ok_or("bombyx.timeout_secs must be an integer")?.clamp(5, 600);
            }
        }
        let line = json!({
            "custom_id": "chat-1",
            "method": "POST",
            "url": CHAT_ENDPOINT,
            "body": Value::Object(body),
        });
        if let Some(k) = api_key {
            crate::keys::check_model(k, &model)?;
        }
        let raw = format!("{line}\n");
        let file = self.upload("chat.jsonl", "batch", raw.as_bytes())?;
        let (batch, _) = self.create_batch_for_key(&file.id, CHAT_ENDPOINT, "24h", Value::Object(meta), None, api_key)?;
        Ok(ChatBatch { batch_id: batch.id, model, created_at: batch.created_at, timeout_secs, stream })
    }

    pub fn prepare_embedding(&self, req: &Value, api_key: Option<&KeyEntry>) -> Result<ChatBatch> {
        let obj = req.as_object().ok_or("request body must be a JSON object")?;
        let model = obj.get("model").and_then(Value::as_str).ok_or("model must be a string")?.to_string();
        if obj.get("input").is_none() {
            return Err("input is required".into());
        }
        let mut body = serde_json::Map::new();
        for key in ["model", "input", "encoding_format"] {
            if let Some(v) = obj.get(key)
                && !v.is_null()
            {
                body.insert(key.to_string(), v.clone());
            }
        }
        let (meta, timeout_secs) = parse_bombyx_meta(obj.get("bombyx"))?;
        let line = json!({
            "custom_id": "embed-1",
            "method": "POST",
            "url": EMBEDDING_ENDPOINT,
            "body": Value::Object(body),
        });
        if let Some(k) = api_key {
            crate::keys::check_model(k, &model)?;
        }
        let raw = format!("{line}\n");
        let file = self.upload("embeddings.jsonl", "batch", raw.as_bytes())?;
        let (batch, _) = self.create_batch_for_key(&file.id, EMBEDDING_ENDPOINT, "24h", Value::Object(meta), None, api_key)?;
        Ok(ChatBatch { batch_id: batch.id, model, created_at: batch.created_at, timeout_secs, stream: false })
    }

    pub fn prepare_rerank(&self, req: &Value, api_key: Option<&KeyEntry>) -> Result<ChatBatch> {
        let obj = req.as_object().ok_or("request body must be a JSON object")?;
        let model = obj.get("model").and_then(Value::as_str).ok_or("model must be a string")?.to_string();
        if !obj.get("query").is_some_and(Value::is_string) {
            return Err("query must be a string".into());
        }
        if !obj.get("documents").is_some_and(Value::is_array) {
            return Err("documents must be an array".into());
        }
        let mut body = serde_json::Map::new();
        for key in ["model", "query", "documents", "top_n"] {
            if let Some(v) = obj.get(key)
                && !v.is_null()
            {
                body.insert(key.to_string(), v.clone());
            }
        }
        let (meta, timeout_secs) = parse_bombyx_meta(obj.get("bombyx"))?;
        let line = json!({
            "custom_id": "rerank-1",
            "method": "POST",
            "url": RERANK_ENDPOINT,
            "body": Value::Object(body),
        });
        if let Some(k) = api_key {
            crate::keys::check_model(k, &model)?;
        }
        let raw = format!("{line}\n");
        let file = self.upload("rerank.jsonl", "batch", raw.as_bytes())?;
        let (batch, _) = self.create_batch_for_key(&file.id, RERANK_ENDPOINT, "24h", Value::Object(meta), None, api_key)?;
        Ok(ChatBatch { batch_id: batch.id, model, created_at: batch.created_at, timeout_secs, stream: false })
    }

    pub fn extract_online_result(&self, b: &BatchRec, order_hint: Option<&str>) -> Result<Value> {
        if let Some(err_id) = &b.error_file_id
            && let Some(raw) = self.store.blob(err_id)?
            && let Ok(text) = std::str::from_utf8(&raw)
            && let Some(first) = text.lines().find(|l| !l.trim().is_empty())
            && let Ok(row) = serde_json::from_str::<Value>(first)
            && let Some(msg) = row["error"]["message"].as_str()
        {
            return Err(format!("provider error: {msg}"));
        }
        let out_id = b.output_file_id.as_deref().ok_or("batch completed without output file")?;
        let raw = self.store.blob(out_id)?.ok_or("output file content missing")?;
        let text = std::str::from_utf8(&raw).map_err(|_| "output file is not UTF-8")?;
        let first = text.lines().find(|l| !l.trim().is_empty()).ok_or("output file is empty")?;
        let row: Value = serde_json::from_str(first).map_err(|e| format!("bad output json: {e}"))?;
        if let Some(err) = row.get("error").filter(|e| !e.is_null()) {
            let msg = err.get("message").and_then(Value::as_str).unwrap_or("provider returned an error");
            return Err(format!("provider error: {msg}"));
        }
        let mut resp_body = row["response"]["body"].clone();
        let obj = resp_body.as_object_mut().ok_or("bad output response.body")?;
        if !obj.contains_key("model") {
            obj.insert("model".into(), json!(b.model));
        }
        let seq = b.chunks.first().and_then(|c| c.seq);
        let metered: u64 = b.chunks.iter().filter_map(|c| c.metered).sum();
        let order = b.phase.order().or(order_hint).map(str::to_string);
        obj.insert(
            "bombyx".into(),
            json!({
                "batch_id": b.id,
                "order": order,
                "seq": seq,
                "metered_atoms": metered.to_string(),
            }),
        );
        Ok(resp_body)
    }

    pub fn poll_stream_chunks(&self, order: &Hash48, seq: u64, after: u64, wait_ms: u64) -> Result<Value> {
        let c = cli::connect(&self.cfg.conn)?;
        c.call("GET", &format!("/v1/orders/{order}/batches/{seq}/chunks?after={after}&wait_ms={wait_ms}"), b"")?.json()
    }

    pub fn extract_chat_result(&self, b: &BatchRec, order_hint: Option<&str>) -> Result<Value> {
        if let Some(err_id) = &b.error_file_id
            && let Some(raw) = self.store.blob(err_id)?
            && let Ok(text) = std::str::from_utf8(&raw)
            && let Some(first) = text.lines().find(|l| !l.trim().is_empty())
            && let Ok(row) = serde_json::from_str::<Value>(first)
            && let Some(msg) = row["error"]["message"].as_str()
        {
            return Err(format!("provider error: {msg}"));
        }
        let out_id = b.output_file_id.as_deref().ok_or("batch completed without output file")?;
        let raw = self.store.blob(out_id)?.ok_or("output file content missing")?;
        let text = std::str::from_utf8(&raw).map_err(|_| "output file is not UTF-8")?;
        let first = text.lines().find(|l| !l.trim().is_empty()).ok_or("output file is empty")?;
        let row: Value = serde_json::from_str(first).map_err(|e| format!("bad output json: {e}"))?;
        if let Some(err) = row.get("error").filter(|e| !e.is_null()) {
            let msg = err.get("message").and_then(Value::as_str).unwrap_or("provider returned an error");
            return Err(format!("provider error: {msg}"));
        }
        let mut resp_body = row["response"]["body"].clone();
        let obj = resp_body.as_object_mut().ok_or("bad output response.body")?;
        obj.insert("id".into(), json!(format!("chatcmpl-{}", b.id)));
        obj.insert("object".into(), json!("chat.completion"));
        if !obj.contains_key("created") {
            obj.insert("created".into(), json!(b.created_at));
        }
        if !obj.contains_key("model") {
            obj.insert("model".into(), json!(b.model));
        }
        let seq = b.chunks.first().and_then(|c| c.seq);
        let metered: u64 = b.chunks.iter().filter_map(|c| c.metered).sum();
        let order = b.phase.order().or(order_hint).map(str::to_string);
        obj.insert(
            "bombyx".into(),
            json!({
                "batch_id": b.id,
                "order": order,
                "seq": seq,
                "metered_atoms": metered.to_string(),
            }),
        );
        Ok(resp_body)
    }
}

fn parse_bombyx_meta(bx: Option<&Value>) -> Result<(serde_json::Map<String, Value>, u64)> {
    let mut meta = serde_json::Map::new();
    let mut timeout_secs = 180u64;
    if let Some(v) = bx
        && !v.is_null()
    {
        let bx_obj = v.as_object().ok_or("bombyx must be an object")?;
        if let Some(ps) = bx_obj.get("plain_shares") {
            meta.insert("plain_shares".into(), ps.clone());
        }
        if let Some(mp) = bx_obj.get("max_price") {
            meta.insert("max_price".into(), mp.clone());
        }
        if let Some(ts) = bx_obj.get("timeout_secs") {
            timeout_secs = ts.as_u64().ok_or("bombyx.timeout_secs must be an integer")?.clamp(5, 600);
        }
    }
    Ok((meta, timeout_secs))
}

#[derive(Clone, Debug)]
pub struct ChatBatch {
    pub batch_id: String,
    pub model: String,
    pub created_at: u64,
    pub timeout_secs: u64,
    pub stream: bool,
}

pub fn closed_history(v: &Value, order: &str, me: &Address, network: &str) -> Result<serde_json::Map<String, Value>> {
    if v["order_id"].as_str() != Some(order) {
        return Err("explorer returned a different order".into());
    }
    if v["status"].as_str() != Some("closed") {
        return Err(format!("explorer has not indexed the close yet (status {})", v["status"]));
    }
    let net = bombyx_wallet::hd::NetClass::of(network)?;
    if bombyx_wallet::parse_user_address(v["customer"].as_str().unwrap_or(""), net)? != *me {
        return Err("explorer reports a different customer for this order".into());
    }
    let atoms = |k: &str| -> Result<u64> { v[k].as_str().and_then(|s| s.parse::<u64>().ok()).ok_or_else(|| format!("explorer reply: bad {k}")) };
    let (budget, settled, penalty) = (atoms("budget_atoms")?, atoms("settled_atoms")?, atoms("penalty_atoms")?);
    let refunded = budget.checked_sub(settled).ok_or("explorer reply: settled exceeds budget")?;
    let closed = v["events"].as_array().and_then(|e| e.last()).filter(|e| e["action"].as_str().is_some_and(|a| a != "open"));
    let closed_height = closed.and_then(|e| e["height"].as_u64()).ok_or("explorer reply: no closing event")?;
    let mut m = serde_json::Map::new();
    m.insert("budget".into(), json!(budget.to_string()));
    m.insert("settled".into(), json!(settled.to_string()));
    m.insert("refunded".into(), json!(refunded.to_string()));
    m.insert("penalty_received".into(), json!(penalty.to_string()));
    m.insert("closed_height".into(), json!(closed_height));
    m.insert("closing_txid".into(), closed.map_or(Value::Null, |e| e["txid"].clone()));
    Ok(m)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod closed_history_tests {
    use super::*;

    fn reply(order: &str, customer: &Address) -> Value {
        json!({
            "order_id": order,
            "status": "closed",
            "customer": customer.0.to_string(),
            "budget_atoms": "1000",
            "settled_atoms": "700",
            "penalty_atoms": "50",
            "events": [
                {"height": 10, "txid": "aa", "action": "open", "settled_atoms": "0"},
                {"height": 20, "txid": "bb", "action": "coop_close", "settled_atoms": "700"}
            ]
        })
    }

    #[test]
    fn closed_history_checks_and_derives() {
        let (me, other) = (Address(bombyx_primitives::Hash32([7; 32])), Address(bombyx_primitives::Hash32([8; 32])));
        let o = Hash48([1; 48]).to_string();
        let m = closed_history(&reply(&o, &me), &o, &me, "bombyx-devnet").unwrap();
        assert_eq!(Value::Object(m), json!({"budget": "1000", "settled": "700", "refunded": "300", "penalty_received": "50", "closed_height": 20, "closing_txid": "bb"}));
        let bad = |f: &dyn Fn(&mut Value)| {
            let mut v = reply(&o, &me);
            f(&mut v);
            closed_history(&v, &o, &me, "bombyx-devnet").unwrap_err()
        };
        assert!(bad(&|v| v["order_id"] = json!(Hash48([2; 48]).to_string())).contains("different order"));
        assert!(bad(&|v| v["status"] = json!("closing")).contains("not indexed the close"));
        assert!(bad(&|v| v["customer"] = json!(other.0.to_string())).contains("different customer"));
        assert!(bad(&|v| v["settled_atoms"] = json!("1001")).contains("exceeds budget"));
        assert!(bad(&|v| v["budget_atoms"] = json!(1000)).contains("bad budget_atoms"));
        assert!(bad(&|v| v["events"] = json!([{"height": 10, "action": "open"}])).contains("no closing event"));
    }
}
