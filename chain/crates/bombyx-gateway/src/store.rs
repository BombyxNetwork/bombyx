use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use bombyx_crypto::Address;
use bombyx_primitives::{Amount, Hash48, ID_LEN};
use bombyx_tx::codec::{Reader, Writer};
use bombyx_tx::{BatchAuth, EscrowLock, Receipt};
use bombyx_wallet::Result;
use bombyx_wallet::auth::AuthFile;
use bombyx_wallet::service::body_hash;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition, TableHandle, WriteTransaction};

use crate::rules::{self, Gateway, Progress};

const ORDERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("orders");
const BATCHES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("batches");
const EVENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("events");
const PARTY_ORDERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("party_orders");
const PROVIDER_TODO: TableDefinition<&[u8], &[u8]> = TableDefinition::new("provider_todo");
const PROPOSALS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("proposals");
const PROPOSAL_INBOX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("proposal_inbox");
const MANIFESTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("manifests");
const PROVIDER_METRICS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("provider_metrics");

pub const MAX_LATENCY_SAMPLES: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProviderMetrics {
    pub accepted: u64,
    pub delivered: u64,
    pub receipted: u64,
    pub disputed: u64,
    pub latencies: Vec<u64>,
}

impl ProviderMetrics {
    pub fn push_latency(&mut self, secs: u64) {
        self.latencies.push(secs);
        if self.latencies.len() > MAX_LATENCY_SAMPLES {
            let extra = self.latencies.len() - MAX_LATENCY_SAMPLES;
            self.latencies.drain(..extra);
        }
    }

    pub fn median_latency_secs(&self) -> Option<u64> {
        if self.latencies.is_empty() {
            return None;
        }
        let mut s = self.latencies.clone();
        s.sort_unstable();
        let n = s.len();
        if n % 2 == 1 {
            Some(s[n / 2])
        } else {
            let (a, b) = (s[n / 2 - 1], s[n / 2]);
            Some((a / 2) + (b / 2) + ((a % 2 + b % 2) / 2))
        }
    }

    pub fn p95_latency_secs(&self) -> Option<u64> {
        if self.latencies.is_empty() {
            return None;
        }
        let mut s = self.latencies.clone();
        s.sort_unstable();
        let n = s.len();
        let idx = (n * 95).div_ceil(100).saturating_sub(1).min(n - 1);
        Some(s[idx])
    }

    pub fn success_rate_bps(&self, in_flight: u64) -> Option<u32> {
        let resolved = self.accepted.saturating_sub(in_flight);
        if resolved == 0 {
            return None;
        }
        let succeeded = self.delivered.saturating_sub(self.disputed).min(resolved);
        let bps = (u128::from(succeeded) * 10_000) / u128::from(resolved);
        Some(u32::try_from(bps).unwrap_or(10_000))
    }

    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        let n = u16::try_from(self.latencies.len().min(MAX_LATENCY_SAMPLES)).unwrap_or(0);
        w.u8(RECORD_V1).u64(self.accepted).u64(self.delivered).u64(self.receipted).u64(self.disputed).u16(n);
        for &v in self.latencies.iter().rev().take(usize::from(n)).rev() {
            w.u64(v);
        }
        w.into_bytes()
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        if rd(r.u8())? != RECORD_V1 {
            return Err("corrupt gateway record: metrics version".into());
        }
        let accepted = rd(r.u64())?;
        let delivered = rd(r.u64())?;
        let receipted = rd(r.u64())?;
        let disputed = rd(r.u64())?;
        let n = usize::from(rd(r.u16())?);
        if n > MAX_LATENCY_SAMPLES {
            return Err("corrupt gateway record: too many latency samples".into());
        }
        let mut latencies = Vec::with_capacity(n);
        for _ in 0..n {
            latencies.push(rd(r.u64())?);
        }
        rd(r.finish())?;
        Ok(Self { accepted, delivered, receipted, disputed, latencies })
    }
}

const MAX_MANIFEST_BYTES: usize = 64 << 10;

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredManifest {
    owner: Address,
    registered_at: u64,
    manifest: Vec<u8>,
    tokenizer_blob: Hash48,
}

impl StoredManifest {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(RECORD_V1).id(&self.owner.0).u64(self.registered_at).bytes(&self.manifest).hash(&self.tokenizer_blob);
        w.into_bytes()
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        if rd(r.u8())? != RECORD_V1 {
            return Err("corrupt gateway record: manifest version".into());
        }
        let owner = Address(rd(r.id())?);
        let registered_at = rd(r.u64())?;
        let manifest = rd(r.bytes("manifest", MAX_MANIFEST_BYTES))?.to_vec();
        let tokenizer_blob = rd(r.hash())?;
        rd(r.finish())?;
        Ok(Self { owner, registered_at, manifest, tokenizer_blob })
    }
}

pub const MAX_DRAFT_TEXT: usize = 128 << 10;
pub const PROPOSAL_TTL_SECS: u64 = 86_400;
pub const MAX_INBOX: usize = 256;
pub const MAX_INBOX_PER_CUSTOMER: usize = 8;
pub const MAX_PROPOSALS_TOTAL: usize = 4_096;
pub const MAX_PROPOSALS_PER_CUSTOMER: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub customer: Address,
    pub provider: Address,
    pub created: u64,
    pub draft: String,
    pub accepted: Option<String>,
    pub accepted_at: Option<u64>,
}

impl Proposal {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(RECORD_V2).id(&self.customer.0).id(&self.provider.0).u64(self.created).bytes(self.draft.as_bytes());
        match &self.accepted {
            None => w.u8(0),
            Some(a) => w.u8(1).bytes(a.as_bytes()),
        };
        opt_u64(&mut w, self.accepted_at);
        w.into_bytes()
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let ver = rd(r.u8())?;
        if ver != RECORD_V1 && ver != RECORD_V2 {
            return Err("corrupt gateway record: proposal version".into());
        }
        let (customer, provider, created) = (Address(rd(r.id())?), Address(rd(r.id())?), rd(r.u64())?);
        let utf8 = |b: &[u8]| String::from_utf8(b.to_vec()).map_err(|_| "corrupt gateway record: draft not utf-8".to_string());
        let draft = utf8(rd(r.bytes("draft", MAX_DRAFT_TEXT))?)?;
        let accepted = if flag(&mut r)? { Some(utf8(rd(r.bytes("accepted", MAX_DRAFT_TEXT))?)?) } else { None };
        let accepted_at = if ver >= RECORD_V2 {
            if flag(&mut r)? { Some(rd(r.u64())?) } else { None }
        } else {
            accepted.as_ref().map(|_| created)
        };
        rd(r.finish())?;
        Ok(Self { customer, provider, created, draft, accepted, accepted_at })
    }

    pub fn expired(&self, now: u64) -> bool {
        self.created.saturating_add(PROPOSAL_TTL_SECS) <= now
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Party {
    Customer = 0,
    Provider = 1,
    Arbitrator = 2,
}

pub const MAX_PAGE: usize = 500;

const RECORD_V1: u8 = 1;
const RECORD_V2: u8 = 2;
const RECORD_V3: u8 = 3;
const MAX_AUTH_TEXT: usize = 64 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EventKind {
    BatchAccepted = 1,
    InputFetched = 2,
    ResultAvailable = 3,
    ResultFetched = 4,
    ReceiptAccepted = 5,
    RulingAccepted = 6,
}

impl EventKind {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            1 => Self::BatchAccepted,
            2 => Self::InputFetched,
            3 => Self::ResultAvailable,
            4 => Self::ResultFetched,
            5 => Self::ReceiptAccepted,
            6 => Self::RulingAccepted,
            _ => return Err(format!("unknown event kind {v}")),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub time: u64,
    pub kind: EventKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderRecord {
    pub customer: Address,
    pub provider: Address,
    pub arbitrator: Address,
    pub progress: Progress,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredResult {
    pub blob: Hash48,
    pub commitment: Hash48,
    pub avail: String,
    pub release_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchRecord {
    pub auth: String,
    pub manifest: Hash48,
    pub input: Hash48,
    pub result: Option<StoredResult>,
    pub receipt: Option<String>,
    pub ruling: Option<String>,
    pub forbid_plain: bool,
}

impl BatchRecord {
    pub fn batch(&self) -> Result<BatchAuth> {
        AuthFile::decode(&self.auth)?.batch()
    }
}

fn rd<T>(r: std::result::Result<T, bombyx_tx::codec::DecodeError>) -> Result<T> {
    r.map_err(|e| format!("corrupt gateway record: {e}"))
}

fn text<'a>(r: &mut Reader<'a>, what: &'static str) -> Result<String> {
    let b = rd(r.bytes(what, MAX_AUTH_TEXT))?;
    String::from_utf8(b.to_vec()).map_err(|_| format!("corrupt gateway record: {what} not utf-8"))
}

fn opt_u64(w: &mut Writer, v: Option<u64>) {
    match v {
        None => w.u8(0),
        Some(s) => w.u8(1).u64(s),
    };
}

fn flag(r: &mut Reader<'_>) -> Result<bool> {
    match rd(r.u8())? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err("corrupt gateway record: bad flag".into()),
    }
}

impl OrderRecord {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(RECORD_V1).id(&self.customer.0).id(&self.provider.0).id(&self.arbitrator.0);
        let p = &self.progress;
        w.u64(p.last_seq).u64(p.receipted.atoms());
        opt_u64(&mut w, p.open_batch);
        w.into_bytes()
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        if rd(r.u8())? != RECORD_V1 {
            return Err("corrupt gateway record: order version".into());
        }
        let customer = Address(rd(r.id())?);
        let provider = Address(rd(r.id())?);
        let arbitrator = Address(rd(r.id())?);
        let last_seq = rd(r.u64())?;
        let receipted = Amount::from_atoms(rd(r.u64())?).map_err(|e| e.to_string())?;
        let open_batch = if flag(&mut r)? { Some(rd(r.u64())?) } else { None };
        rd(r.finish())?;
        Ok(Self { customer, provider, arbitrator, progress: Progress { last_seq, receipted, open_batch } })
    }
}

impl BatchRecord {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(RECORD_V3).bytes(self.auth.as_bytes()).hash(&self.manifest).hash(&self.input);
        match &self.result {
            None => w.u8(0),
            Some(s) => w.u8(1).hash(&s.blob).hash(&s.commitment).bytes(s.avail.as_bytes()).u64(s.release_at),
        };
        for t in [&self.receipt, &self.ruling] {
            match t {
                None => w.u8(0),
                Some(s) => w.u8(1).bytes(s.as_bytes()),
            };
        }
        w.u8(u8::from(self.forbid_plain));
        w.into_bytes()
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let ver = rd(r.u8())?;
        if !(RECORD_V1..=RECORD_V3).contains(&ver) {
            return Err("corrupt gateway record: batch version".into());
        }
        let v2 = ver >= RECORD_V2;
        let auth = text(&mut r, "batch auth")?;
        let manifest = rd(r.hash())?;
        let input = rd(r.hash())?;
        let result = if flag(&mut r)? {
            let (blob, commitment, avail) = (rd(r.hash())?, rd(r.hash())?, text(&mut r, "avail")?);
            let release_at = if v2 { rd(r.u64())? } else { 0 };
            Some(StoredResult { blob, commitment, avail, release_at })
        } else {
            None
        };
        let receipt = if flag(&mut r)? { Some(text(&mut r, "receipt")?) } else { None };
        let ruling = if v2 && flag(&mut r)? { Some(text(&mut r, "ruling")?) } else { None };
        let forbid_plain = ver >= RECORD_V3 && flag(&mut r)?;
        rd(r.finish())?;
        Ok(Self { auth, manifest, input, result, receipt, ruling, forbid_plain })
    }
}

fn batch_key(order: &Hash48, seq: u64) -> Vec<u8> {
    let mut k = order.as_bytes().to_vec();
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

fn event_key(order: &Hash48, seq: u64, n: u32) -> Vec<u8> {
    let mut k = batch_key(order, seq);
    k.extend_from_slice(&n.to_be_bytes());
    k
}

fn party_key(party: Party, who: &Address, order: &Hash48) -> Vec<u8> {
    let mut k = vec![party as u8];
    k.extend_from_slice(who.0.as_bytes());
    k.extend_from_slice(order.as_bytes());
    k
}

fn todo_key(provider: &Address, order: &Hash48) -> Vec<u8> {
    let mut k = provider.0.as_bytes().to_vec();
    k.extend_from_slice(order.as_bytes());
    k
}

fn hash_at(key: &[u8], at: usize) -> Result<Hash48> {
    Ok(Hash48(key.get(at..at + 48).and_then(|s| s.try_into().ok()).ok_or("corrupt gateway key")?))
}

fn seq_of(key: &[u8]) -> Result<u64> {
    let b: [u8; 8] = key.get(48..56).and_then(|s| s.try_into().ok()).ok_or("corrupt gateway key")?;
    Ok(u64::from_be_bytes(b))
}

fn after_prefix(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last < 0xff {
            end.push(last + 1);
            return end;
        }
    }
    vec![0xff; prefix.len() + 1]
}

fn se<E: std::fmt::Display>(e: E) -> String {
    format!("gateway store: {e}")
}

pub struct Store {
    pub gw: Gateway,
    db: Database,
    blobs: PathBuf,
}

impl Store {
    pub fn open(dir: &Path, gw: Gateway) -> Result<Self> {
        let blobs = dir.join("blobs");
        fs::create_dir_all(&blobs).map_err(|e| format!("create {}: {e}", blobs.display()))?;
        let db = Database::create(dir.join("gateway.redb")).map_err(se)?;
        let txn = db.begin_write().map_err(se)?;
        let fresh_index = !txn.list_tables().map_err(se)?.any(|t| t.name() == PARTY_ORDERS.name());
        let fresh_metrics = !txn.list_tables().map_err(se)?.any(|t| t.name() == PROVIDER_METRICS.name());
        for t in [ORDERS, BATCHES, EVENTS, PARTY_ORDERS, PROVIDER_TODO, PROPOSALS, PROPOSAL_INBOX, MANIFESTS, PROVIDER_METRICS] {
            txn.open_table(t).map_err(se)?;
        }
        if fresh_index {
            Self::backfill_index(&txn)?;
        }
        if fresh_metrics {
            Self::backfill_metrics(&txn)?;
        }
        txn.commit().map_err(se)?;
        let store = Self { gw, db, blobs };
        store.load_manifests()?;
        Ok(store)
    }

    fn load_manifests(&self) -> Result<()> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(MANIFESTS).map_err(se)?;
        for item in t.iter().map_err(se)? {
            let (_, v) = item.map_err(se)?;
            let sm = StoredManifest::decode(v.value())?;
            let tok = self.blob(&sm.tokenizer_blob)?;
            self.gw.load_community(sm.owner, sm.manifest, tok, sm.registered_at)?;
        }
        Ok(())
    }

    pub fn register_manifest(&self, owner: Address, manifest_bytes: &[u8], tokenizer: Option<&[u8]>, now: u64) -> Result<(Hash48, String, bool)> {
        let (model, tok, is_new) = self.gw.admit_community_manifest(owner, manifest_bytes, tokenizer)?;
        let hash = model.meter.hash();
        let name = model.meter.name().to_string();
        if !is_new {
            // Refresh registration timestamp in memory and on disk so active re-registration resets TTL across restarts.
            self.write(|txn| {
                let _ = self.gw.insert_community(owner, std::sync::Arc::clone(&model), now)?;
                if let Some(raw) = Self::get(txn, MANIFESTS, hash.as_bytes())? {
                    let mut sm = StoredManifest::decode(&raw)?;
                    if sm.owner == owner && now > sm.registered_at {
                        sm.registered_at = now;
                        Self::put(txn, MANIFESTS, hash.as_bytes(), &sm.encode())?;
                    }
                }
                Ok(())
            })?;
            return Ok((hash, name, false));
        }
        let tok_blob = self.put_blob(&tok)?;
        let sm = StoredManifest { owner, registered_at: now, manifest: manifest_bytes.to_vec(), tokenizer_blob: tok_blob };
        let res = self.write(|txn| {
            let inserted = self.gw.insert_community(owner, std::sync::Arc::clone(&model), now)?;
            if inserted {
                Self::put(txn, MANIFESTS, hash.as_bytes(), &sm.encode())?;
            }
            Ok(inserted)
        });
        let inserted = match res {
            Ok(v) => v,
            Err(e) => {
                // Avoid leaking an orphan tokenizer blob if insert_community failed under the write lock.
                let referenced = self
                    .db
                    .begin_read()
                    .map_err(se)
                    .and_then(|txn| {
                        let t = txn.open_table(MANIFESTS).map_err(se)?;
                        for item in t.iter().map_err(se)? {
                            let (_, v) = item.map_err(se)?;
                            if StoredManifest::decode(v.value())?.tokenizer_blob == tok_blob {
                                return Ok(true);
                            }
                        }
                        Ok(false)
                    })
                    .unwrap_or(true);
                if !referenced {
                    let _ = std::fs::remove_file(self.blob_path(&tok_blob));
                }
                return Err(e);
            }
        };
        Ok((hash, name, inserted))
    }

    pub fn remove_manifest(&self, hash: &Hash48) -> Result<bool> {
        let (removed_db, orphan_blob) = self.write(|txn| {
            let mut t = txn.open_table(MANIFESTS).map_err(se)?;
            let prev = t.remove(hash.as_bytes().as_slice()).map_err(se)?.map(|v| StoredManifest::decode(v.value())).transpose()?;
            let Some(prev) = prev else {
                return Ok((false, None));
            };
            let mut still_referenced = false;
            for item in t.iter().map_err(se)? {
                let (_, v) = item.map_err(se)?;
                if StoredManifest::decode(v.value())?.tokenizer_blob == prev.tokenizer_blob {
                    still_referenced = true;
                    break;
                }
            }
            Ok((true, (!still_referenced).then_some(prev.tokenizer_blob)))
        })?;
        let removed_mem = self.gw.remove_community(hash);
        if let Some(blob) = orphan_blob {
            let _ = fs::remove_file(self.blob_path(&blob));
        }
        Ok(removed_db || removed_mem)
    }

    pub fn prune_community_manifests(&self, now: u64, ttl_secs: u64) -> Result<usize> {
        self.prune_community_manifests_except(now, ttl_secs, &std::collections::HashSet::new())
    }

    pub fn prune_community_manifests_except(
        &self,
        now: u64,
        ttl_secs: u64,
        active_live: &std::collections::HashSet<Hash48>,
    ) -> Result<usize> {
        let candidates = self.gw.expired_community(now, ttl_secs);
        if candidates.is_empty() {
            return Ok(0);
        }
        let cutoff = now.saturating_sub(ttl_secs);
        let used: std::collections::HashSet<Hash48> = {
            let txn = self.db.begin_read().map_err(se)?;
            let mut active = active_live.clone();
            for item in txn.open_table(BATCHES).map_err(se)?.iter().map_err(se)? {
                let (k, v) = item.map_err(se)?;
                let br = BatchRecord::decode(v.value())?;
                if candidates.contains(&br.manifest) && !active.contains(&br.manifest) {
                    let order = hash_at(k.value(), 0)?;
                    let seq = seq_of(k.value())?;
                    let last = self.events(&order, seq)?.last().map_or(0, |e| e.time);
                    if last > cutoff {
                        active.insert(br.manifest);
                    }
                }
            }
            active
        };
        let mut removed = 0usize;
        for h in candidates {
            if !used.contains(&h) && self.remove_manifest(&h)? {
                removed += 1;
            }
        }
        Ok(removed)
    }

    fn backfill_index(txn: &WriteTransaction) -> Result<()> {
        let mut recs = Vec::new();
        for item in txn.open_table(ORDERS).map_err(se)?.iter().map_err(se)? {
            let (k, v) = item.map_err(se)?;
            recs.push((hash_at(k.value(), 0)?, OrderRecord::decode(v.value())?));
        }
        for (order, rec) in recs {
            Self::index_order(txn, &order, &rec)?;
            if let Some(seq) = rec.progress.open_batch
                && Self::batch_w(txn, &order, seq)?.is_some_and(|b| b.result.is_none())
            {
                Self::put(txn, PROVIDER_TODO, &todo_key(&rec.provider, &order), &seq.to_be_bytes())?;
            }
        }
        Ok(())
    }

    fn backfill_metrics(txn: &WriteTransaction) -> Result<()> {
        let mut order_info = std::collections::HashMap::new();
        for item in txn.open_table(ORDERS).map_err(se)?.iter().map_err(se)? {
            let (k, v) = item.map_err(se)?;
            let rec = OrderRecord::decode(v.value())?;
            order_info.insert(hash_at(k.value(), 0)?, (rec.customer, rec.provider));
        }
        let mut by_provider: std::collections::BTreeMap<Address, ProviderMetrics> = std::collections::BTreeMap::new();
        let mut batches = Vec::new();
        for item in txn.open_table(BATCHES).map_err(se)?.iter().map_err(se)? {
            let (k, v) = item.map_err(se)?;
            batches.push((hash_at(k.value(), 0)?, seq_of(k.value())?, BatchRecord::decode(v.value())?));
        }
        for (order, seq, br) in batches {
            let Some(&(cust, prov)) = order_info.get(&order) else { continue };
            if cust == prov {
                continue;
            }
            let m = by_provider.entry(prov).or_default();
            m.accepted = m.accepted.saturating_add(1);
            if br.result.is_some() {
                m.delivered = m.delivered.saturating_add(1);
                let evs = Self::events_w(txn, &order, seq)?;
                if let (Some(a), Some(d)) = (
                    evs.iter().find(|e| e.kind == EventKind::BatchAccepted),
                    evs.iter().find(|e| e.kind == EventKind::ResultAvailable),
                ) {
                    m.push_latency(d.time.saturating_sub(a.time));
                }
            }
            if br.receipt.is_some() {
                m.receipted = m.receipted.saturating_add(1);
            }
            if let Some(ref raw_ruling) = br.ruling
                && AuthFile::decode(raw_ruling).and_then(|f| f.bool("for_provider")).ok() == Some(false)
            {
                m.disputed = m.disputed.saturating_add(1);
            }
        }
        for (prov, m) in by_provider {
            Self::put(txn, PROVIDER_METRICS, prov.0.as_bytes(), &m.encode())?;
        }
        Ok(())
    }

    fn metrics_w(txn: &WriteTransaction, provider: &Address) -> Result<ProviderMetrics> {
        Ok(Self::get(txn, PROVIDER_METRICS, provider.0.as_bytes())?.map(|b| ProviderMetrics::decode(&b)).transpose()?.unwrap_or_default())
    }

    fn update_metrics_w(txn: &WriteTransaction, provider: &Address, f: impl FnOnce(&mut ProviderMetrics)) -> Result<()> {
        let mut m = Self::metrics_w(txn, provider)?;
        f(&mut m);
        Self::put(txn, PROVIDER_METRICS, provider.0.as_bytes(), &m.encode())
    }

    fn index_order(txn: &WriteTransaction, order: &Hash48, rec: &OrderRecord) -> Result<()> {
        for (p, a) in [(Party::Customer, rec.customer), (Party::Provider, rec.provider), (Party::Arbitrator, rec.arbitrator)] {
            Self::put(txn, PARTY_ORDERS, &party_key(p, &a, order), &[])?;
        }
        Ok(())
    }

    fn blob_path(&self, h: &Hash48) -> PathBuf {
        self.blobs.join(h.to_string())
    }

    fn put_blob(&self, data: &[u8]) -> Result<Hash48> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let h = body_hash(data);
        let p = self.blob_path(&h);
        if p.exists() {
            return Ok(h);
        }
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self.blobs.join(format!("{h}.{}.{seq}.tmp", std::process::id()));
        let write_res = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
            fs::rename(&tmp, &p)?;
            fs::File::open(&self.blobs)?.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(format!("write blob: {e}"));
        }
        Ok(h)
    }

    pub fn blob(&self, h: &Hash48) -> Result<Vec<u8>> {
        let b = fs::read(self.blob_path(h)).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => format!("data {h} was deleted after the retention period"),
            _ => format!("read blob {h}: {e}"),
        })?;
        if body_hash(&b) != *h {
            return Err(format!("blob {h} is corrupt"));
        }
        Ok(b)
    }

    fn get(txn: &WriteTransaction, t: TableDefinition<&[u8], &[u8]>, k: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(txn.open_table(t).map_err(se)?.get(k).map_err(se)?.map(|v| v.value().to_vec()))
    }

    fn put(txn: &WriteTransaction, t: TableDefinition<&[u8], &[u8]>, k: &[u8], v: &[u8]) -> Result<()> {
        txn.open_table(t).map_err(se)?.insert(k, v).map_err(se)?;
        Ok(())
    }

    fn order_w(txn: &WriteTransaction, order: &Hash48) -> Result<Option<OrderRecord>> {
        Self::get(txn, ORDERS, order.as_bytes())?.map(|b| OrderRecord::decode(&b)).transpose()
    }

    fn batch_w(txn: &WriteTransaction, order: &Hash48, seq: u64) -> Result<Option<BatchRecord>> {
        Self::get(txn, BATCHES, &batch_key(order, seq))?.map(|b| BatchRecord::decode(&b)).transpose()
    }

    fn events_w(txn: &WriteTransaction, order: &Hash48, seq: u64) -> Result<Vec<Event>> {
        let t = txn.open_table(EVENTS).map_err(se)?;
        let lo = batch_key(order, seq);
        let hi = after_prefix(&lo);
        let mut out = Vec::new();
        for item in t.range(lo.as_slice()..hi.as_slice()).map_err(se)? {
            let (_, v) = item.map_err(se)?;
            out.push(decode_event(v.value())?);
        }
        Ok(out)
    }

    fn event_w(txn: &WriteTransaction, order: &Hash48, seq: u64, kind: EventKind, now: u64, once: bool) -> Result<()> {
        let evs = Self::events_w(txn, order, seq)?;
        if once && evs.iter().any(|e| e.kind == kind) {
            return Ok(());
        }
        let n = u32::try_from(evs.len()).map_err(|_| "too many events")?;
        let mut w = Writer::new();
        w.u64(now).u8(kind as u8);
        Self::put(txn, EVENTS, &event_key(order, seq, n), &w.into_bytes())
    }

    fn write<T>(&self, f: impl FnOnce(&WriteTransaction) -> Result<T>) -> Result<T> {
        let txn = self.db.begin_write().map_err(se)?;
        let v = f(&txn)?;
        txn.commit().map_err(se)?;
        Ok(v)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_batch(
        &self,
        escrow: &EscrowLock,
        tip_height: u64,
        auth: &AuthFile,
        manifest: &Hash48,
        input: &[u8],
        forbid_plain: bool,
        now: u64,
    ) -> Result<BatchAuth> {
        let order = escrow.order_id;
        let canon = auth.encode();
        // Perform CPU-heavy tokenization, ML-DSA verification, and blob fsync outside redb's write lock.
        if let Ok(seq) = auth.u64("seq")
            && let Some(old) = self.batch(&order, seq)?
        {
            return if old.auth == canon && old.manifest == *manifest && old.input == body_hash(input) && old.forbid_plain == forbid_plain {
                old.batch()
            } else {
                Err(format!("batch {seq} already exists with different content"))
            };
        }
        let progress0 = self.order(&order)?.map(|r| r.progress).unwrap_or_default();
        let b = rules::admit_batch(&self.gw, escrow, tip_height, &progress0, auth, manifest, input)?;
        let input_blob = self.put_blob(input)?;
        self.write(|txn| {
            let rec = Self::order_w(txn, &order)?;
            if let Some(old) = Self::batch_w(txn, &order, b.seq)? {
                return if old.auth == canon && old.manifest == *manifest && old.input == input_blob && old.forbid_plain == forbid_plain {
                    old.batch()
                } else {
                    Err(format!("batch {} already exists with different content", b.seq))
                };
            }
            let progress = rec.map(|r| r.progress).unwrap_or_default();
            if progress != progress0 {
                // Re-validate state-dependent checks if concurrent batch/receipt updated progress.
                rules::admit_batch(&self.gw, escrow, tip_height, &progress, auth, manifest, input)?;
            }
            let t = &escrow.terms;
            let rec = OrderRecord {
                customer: t.customer,
                provider: t.provider,
                arbitrator: t.arbitrator,
                progress: rules::after_batch(&progress, &b),
            };
            Self::put(txn, ORDERS, order.as_bytes(), &rec.encode())?;
            Self::index_order(txn, &order, &rec)?;
            if let Some(p) = Self::proposal_w(txn, &order)? {
                Self::drop_proposal_w(txn, &order, &p)?;
            }
            Self::put(txn, PROVIDER_TODO, &todo_key(&rec.provider, &order), &b.seq.to_be_bytes())?;
            let br = BatchRecord { auth: canon, manifest: *manifest, input: input_blob, result: None, receipt: None, ruling: None, forbid_plain };
            Self::put(txn, BATCHES, &batch_key(&order, b.seq), &br.encode())?;
            Self::event_w(txn, &order, b.seq, EventKind::BatchAccepted, now, false)?;
            if rec.customer != rec.provider {
                Self::update_metrics_w(txn, &rec.provider, |m| m.accepted = m.accepted.saturating_add(1))?;
            }
            Ok(b)
        })
    }

    pub fn submit_result(&self, order: &Hash48, seq: u64, result: &[u8], tip: u64, now: u64) -> Result<StoredResult> {
        // Perform CPU-heavy result metering, blob fsync, and ML-DSA signing outside redb's exclusive write lock.
        let br0 = self.batch(order, seq)?.ok_or_else(|| format!("no batch {seq} for order {order}"))?;
        if let Some(r) = br0.result {
            return if r.blob == body_hash(result) { Ok(r) } else { Err(format!("batch {seq} already has a different result")) };
        }
        let batch = br0.batch()?;
        if tip >= batch.deliver_by {
            return Err(format!("batch {seq} expired at height {} (tip {tip})", batch.deliver_by));
        }
        let input = self.blob(&br0.input)?;
        let usage = rules::check_result(&self.gw, &br0.manifest, &input, result)?;
        let blob = self.put_blob(result)?;
        let stored = self.blob(&blob)?;
        let (commitment, avail_text) = if usage.cost > Amount::ZERO && usage.succeeded > 0 {
            let (rc, avail) = rules::avail_unchecked(&self.gw, order, &batch, &stored)?;
            (rc, avail.encode())
        } else {
            (bombyx_wallet::service::result_commitment(order, batch.seq, &batch.input_commitment, &stored), String::new())
        };
        // Require uploading at least AVAIL_GRACE_BLOCKS + MIN_ONCHAIN_DELIVER_BLOCKS before deliver_by
        // so both parties are protected: a malicious provider cannot strip the customer's 30-block grace period,
        // and an honest provider is not trapped into delivering free compute without an avail release.
        let min_needed = rules::AVAIL_GRACE_BLOCKS + rules::MIN_ONCHAIN_DELIVER_BLOCKS;
        if tip.saturating_add(min_needed) > batch.deliver_by {
            return Err(format!(
                "batch {seq} is too close to deliver_by {} at tip {tip} (need at least {min_needed} blocks for avail grace)",
                batch.deliver_by
            ));
        }
        let release_at = rules::avail_release(&batch, tip);
        let r = StoredResult { blob, commitment, avail: avail_text, release_at };
        self.write(|txn| {
            let mut br = Self::batch_w(txn, order, seq)?.ok_or_else(|| format!("no batch {seq} for order {order}"))?;
            if let Some(existing) = br.result {
                return if existing.blob == r.blob { Ok(existing) } else { Err(format!("batch {seq} already has a different result")) };
            }
            br.result = Some(r.clone());
            Self::put(txn, BATCHES, &batch_key(order, seq), &br.encode())?;
            let rec = Self::order_w(txn, order)?.ok_or("order record missing")?;
            let tk = todo_key(&rec.provider, order);
            if Self::get(txn, PROVIDER_TODO, &tk)?.as_deref() == Some(&seq.to_be_bytes()[..]) {
                txn.open_table(PROVIDER_TODO).map_err(se)?.remove(tk.as_slice()).map_err(se)?;
            }
            let accepted_at = Self::events_w(txn, order, seq)?.iter().find(|e| e.kind == EventKind::BatchAccepted).map(|e| e.time);
            Self::event_w(txn, order, seq, EventKind::ResultAvailable, now, false)?;
            if rec.customer != rec.provider && usage.succeeded > 0 {
                Self::update_metrics_w(txn, &rec.provider, |m| {
                    m.delivered = m.delivered.saturating_add(1);
                    if let Some(t0) = accepted_at {
                        m.push_latency(now.saturating_sub(t0));
                    }
                })?;
            }
            Ok(r)
        })
    }

    pub fn submit_receipt(&self, escrow: &EscrowLock, f: &AuthFile, now: u64) -> Result<Receipt> {
        let order = escrow.order_id;
        let canon = f.encode();
        // Perform CPU-heavy tokenization and ML-DSA verification outside redb's exclusive write lock.
        let rec0 = self.order(&order)?.ok_or("order has no batches at this gateway")?;
        let seq = match rec0.progress.open_batch {
            Some(s) => s,
            None => {
                let s = rec0.progress.last_seq;
                return match self.batch(&order, s)?.and_then(|b| b.receipt) {
                    Some(old) if old == canon => f.receipt(),
                    _ => Err("no open batch to receipt".into()),
                };
            }
        };
        let br0 = self.batch(&order, seq)?.ok_or("open batch record missing")?;
        let stored = br0.result.as_ref().ok_or_else(|| format!("batch {seq} has no result yet"))?;
        let usage = rules::check_result(&self.gw, &br0.manifest, &self.blob(&br0.input)?, &self.blob(&stored.blob)?)?;
        let r = rules::admit_receipt(&self.gw, escrow, &br0.batch()?, &usage, f)?;
        self.write(|txn| {
            let mut rec = Self::order_w(txn, &order)?.ok_or("order has no batches at this gateway")?;
            if rec.progress.open_batch != Some(seq) {
                return match Self::batch_w(txn, &order, seq)?.and_then(|b| b.receipt) {
                    Some(old) if old == canon => Ok(r.clone()),
                    _ => Err("no open batch to receipt".into()),
                };
            }
            let mut br = Self::batch_w(txn, &order, seq)?.ok_or("open batch record missing")?;
            br.receipt = Some(canon);
            rec.progress = rules::after_receipt(&rec.progress, &r);
            Self::put(txn, BATCHES, &batch_key(&order, seq), &br.encode())?;
            Self::put(txn, ORDERS, order.as_bytes(), &rec.encode())?;
            Self::event_w(txn, &order, seq, EventKind::ReceiptAccepted, now, false)?;
            if rec.customer != rec.provider {
                Self::update_metrics_w(txn, &rec.provider, |m| m.receipted = m.receipted.saturating_add(1))?;
            }
            Ok(r)
        })
    }

    pub fn submit_ruling(&self, order: &Hash48, seq: u64, f: &AuthFile, now: u64) -> Result<()> {
        let canon = f.encode();
        self.write(|txn| {
            let mut br = Self::batch_w(txn, order, seq)?.ok_or_else(|| format!("no batch {seq} for order {order}"))?;
            match &br.ruling {
                Some(old) if *old == canon => return Ok(()),
                Some(_) => return Err(format!("batch {seq} already has a different ruling")),
                None => {}
            }
            br.ruling = Some(canon);
            Self::put(txn, BATCHES, &batch_key(order, seq), &br.encode())?;
            Self::event_w(txn, order, seq, EventKind::RulingAccepted, now, false)?;
            if let Some(rec) = Self::order_w(txn, order)?
                && rec.customer != rec.provider
                && f.bool("for_provider").ok() == Some(false)
            {
                Self::update_metrics_w(txn, &rec.provider, |m| m.disputed = m.disputed.saturating_add(1))?;
            }
            Ok(())
        })
    }

    pub fn fetch_input(&self, order: &Hash48, seq: u64, record: Option<u64>) -> Result<Vec<u8>> {
        self.fetch(order, seq, record, EventKind::InputFetched, |b| Ok(b.input))
    }

    pub fn fetch_result(&self, order: &Hash48, seq: u64, record: Option<u64>) -> Result<Vec<u8>> {
        self.fetch(order, seq, record, EventKind::ResultFetched, |b| {
            b.result.as_ref().map(|r| r.blob).ok_or_else(|| format!("batch {seq} has no result yet"))
        })
    }

    pub fn note_result_fetched(&self, order: &Hash48, seq: u64, now: u64) -> Result<()> {
        self.write(|txn| Self::event_w(txn, order, seq, EventKind::ResultFetched, now, true))
    }

    fn fetch(
        &self,
        order: &Hash48,
        seq: u64,
        record: Option<u64>,
        kind: EventKind,
        pick: impl FnOnce(&BatchRecord) -> Result<Hash48>,
    ) -> Result<Vec<u8>> {
        let br = self.batch(order, seq)?.ok_or_else(|| format!("no batch {seq} for order {order}"))?;
        let data = self.blob(&pick(&br)?)?;
        if let Some(now) = record {
            self.write(|txn| Self::event_w(txn, order, seq, kind, now, true))?;
        }
        Ok(data)
    }

    fn proposal_w(txn: &WriteTransaction, order: &Hash48) -> Result<Option<Proposal>> {
        Self::get(txn, PROPOSALS, order.as_bytes())?.map(|b| Proposal::decode(&b)).transpose()
    }

    fn drop_proposal_w(txn: &WriteTransaction, order: &Hash48, p: &Proposal) -> Result<()> {
        txn.open_table(PROPOSALS).map_err(se)?.remove(order.as_bytes().as_slice()).map_err(se)?;
        txn.open_table(PROPOSAL_INBOX).map_err(se)?.remove(todo_key(&p.provider, order).as_slice()).map_err(se)?;
        Ok(())
    }

    pub fn submit_proposal(&self, order: &Hash48, customer: Address, provider: Address, draft: &str, now: u64) -> Result<()> {
        if draft.len() > MAX_DRAFT_TEXT {
            return Err("draft too large".into());
        }
        self.write(|txn| {
            if let Some(old) = Self::proposal_w(txn, order)? {
                if old.draft == draft && !old.expired(now) {
                    return Ok(());
                }
                if !old.expired(now) {
                    return Err(format!("a different proposal for order {order} is pending"));
                }
                Self::drop_proposal_w(txn, order, &old)?;
            }
            let lo = provider.0.as_bytes().to_vec();
            let hi = after_prefix(&lo);
            let mut pending = Vec::new();
            for item in txn.open_table(PROPOSAL_INBOX).map_err(se)?.range(lo.as_slice()..hi.as_slice()).map_err(se)? {
                pending.push(hash_at(item.map_err(se)?.0.value(), ID_LEN)?);
            }
            let mut live_inbox = 0usize;
            let mut mine = 0usize;
            for o in &pending {
                match Self::proposal_w(txn, o)? {
                    Some(p) if !p.expired(now) => {
                        live_inbox += 1;
                        if p.customer == customer {
                            mine += 1;
                        }
                    }
                    Some(p) => Self::drop_proposal_w(txn, o, &p)?,
                    None => {
                        txn.open_table(PROPOSAL_INBOX).map_err(se)?.remove(todo_key(&provider, o).as_slice()).map_err(se)?;
                    }
                }
            }
            if live_inbox >= MAX_INBOX {
                return Err("the provider's proposal inbox is full; retry later".into());
            }
            if mine >= MAX_INBOX_PER_CUSTOMER {
                return Err(format!("at most {MAX_INBOX_PER_CUSTOMER} pending proposals per customer and provider"));
            }
            let new_inputs: std::collections::HashSet<bombyx_tx::OutPoint> = bombyx_wallet::open::Draft::decode(draft)
                .map(|d| d.tx.signed_inputs().iter().map(|i| i.prev).collect())
                .unwrap_or_default();
            let mut total = 0usize;
            let mut customer_total = 0usize;
            let mut stale_global = Vec::new();
            const ACCEPTED_HANDOFF_TTL_SECS: u64 = 900;
            for item in txn.open_table(PROPOSALS).map_err(se)?.iter().map_err(se)? {
                let (k, v) = item.map_err(se)?;
                let oid = hash_at(k.value(), 0)?;
                let p = Proposal::decode(v.value())?;
                let opened = Self::order_w(txn, &oid)?.is_some();
                let accepted_stale = p.accepted.is_some()
                    && now >= p.accepted_at.unwrap_or(p.created).saturating_add(ACCEPTED_HANDOFF_TTL_SECS);
                if p.expired(now) || opened || accepted_stale {
                    if stale_global.len() < 128 {
                        stale_global.push((oid, p));
                    }
                    continue;
                }
                total += 1;
                if p.customer == customer {
                    customer_total += 1;
                    if let Ok(other) = bombyx_wallet::open::Draft::decode(&p.draft)
                        && other.tx.signed_inputs().iter().any(|i| new_inputs.contains(&i.prev))
                    {
                        return Err("customer coin is already committed to another active proposal".into());
                    }
                }
            }
            for (o, p) in &stale_global {
                Self::drop_proposal_w(txn, o, p)?;
            }
            if customer_total >= MAX_PROPOSALS_PER_CUSTOMER {
                return Err(format!("at most {MAX_PROPOSALS_PER_CUSTOMER} active proposals per customer"));
            }
            if total >= MAX_PROPOSALS_TOTAL {
                return Err("gateway proposal registry is full; retry later".into());
            }
            let p = Proposal { customer, provider, created: now, draft: draft.to_string(), accepted: None, accepted_at: None };
            Self::put(txn, PROPOSALS, order.as_bytes(), &p.encode())?;
            Self::put(txn, PROPOSAL_INBOX, &todo_key(&provider, order), &[])
        })
    }

    pub fn accept_proposal(&self, order: &Hash48, accepted: &str, now: u64) -> Result<()> {
        if accepted.len() > MAX_DRAFT_TEXT {
            return Err("draft too large".into());
        }
        self.write(|txn| {
            let mut p = Self::proposal_w(txn, order)?.filter(|p| !p.expired(now)).ok_or("no pending proposal for this order")?;
            match &p.accepted {
                Some(a) if a == accepted => return Ok(()),
                Some(_) => return Err("proposal already accepted with a different draft".into()),
                None => {}
            }
            p.accepted = Some(accepted.to_string());
            p.accepted_at = Some(now);
            Self::put(txn, PROPOSALS, order.as_bytes(), &p.encode())?;
            txn.open_table(PROPOSAL_INBOX).map_err(se)?.remove(todo_key(&p.provider, order).as_slice()).map_err(se)?;
            Ok(())
        })
    }

    pub fn drop_proposal(&self, order: &Hash48) -> Result<()> {
        self.write(|txn| match Self::proposal_w(txn, order)? {
            Some(p) => Self::drop_proposal_w(txn, order, &p),
            None => Err("no proposal for this order".into()),
        })
    }

    pub fn proposal(&self, order: &Hash48) -> Result<Option<Proposal>> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(PROPOSALS).map_err(se)?;
        t.get(order.as_bytes().as_slice()).map_err(se)?.map(|v| Proposal::decode(v.value())).transpose()
    }

    pub fn inbox(&self, provider: &Address, now: u64) -> Result<Vec<(Hash48, Proposal)>> {
        let txn = self.db.begin_read().map_err(se)?;
        let (idx, t) = (txn.open_table(PROPOSAL_INBOX).map_err(se)?, txn.open_table(PROPOSALS).map_err(se)?);
        let lo = provider.0.as_bytes().to_vec();
        let hi = after_prefix(&lo);
        let mut out = Vec::new();
        for item in idx.range(lo.as_slice()..hi.as_slice()).map_err(se)? {
            let order = hash_at(item.map_err(se)?.0.value(), ID_LEN)?;
            let p = Proposal::decode(t.get(order.as_bytes().as_slice()).map_err(se)?.ok_or("inbox points at a missing proposal")?.value())?;
            if !p.expired(now) {
                out.push((order, p));
            }
        }
        Ok(out)
    }

    pub fn sweep_proposals(&self, now: u64) -> Result<usize> {
        const BATCH: usize = 512;
        let mut total = 0usize;
        loop {
            let removed = self.write(|txn| {
                let mut old = Vec::new();
                for item in txn.open_table(PROPOSALS).map_err(se)?.iter().map_err(se)? {
                    let (k, v) = item.map_err(se)?;
                    let p = Proposal::decode(v.value())?;
                    if p.expired(now) {
                        old.push((hash_at(k.value(), 0)?, p));
                        if old.len() >= BATCH {
                            break;
                        }
                    }
                }
                for (o, p) in &old {
                    Self::drop_proposal_w(txn, o, p)?;
                }
                Ok(old.len())
            })?;
            total += removed;
            if removed < BATCH {
                return Ok(total);
            }
        }
    }

    pub fn prune(&self, now: u64, retain_secs: u64) -> Result<usize> {
        let cutoff = now.saturating_sub(retain_secs);
        self.write(|txn| {
            let mut open = std::collections::HashMap::new();
            for item in txn.open_table(ORDERS).map_err(se)?.iter().map_err(se)? {
                let (k, v) = item.map_err(se)?;
                open.insert(hash_at(k.value(), 0)?, OrderRecord::decode(v.value())?.progress.open_batch);
            }
            let mut batches = Vec::new();
            for item in txn.open_table(BATCHES).map_err(se)?.iter().map_err(se)? {
                let (k, v) = item.map_err(se)?;
                batches.push((hash_at(k.value(), 0)?, seq_of(k.value())?, BatchRecord::decode(v.value())?));
            }
            let (mut drop, mut keep) = (std::collections::HashSet::new(), std::collections::HashSet::new());
            for (order, seq, br) in batches {
                let settled = br.receipt.is_some() || open.get(&order).copied().flatten() != Some(seq);
                let last = Self::events_w(txn, &order, seq)?.last().map_or(0, |e| e.time);
                let set = if settled && last <= cutoff { &mut drop } else { &mut keep };
                set.insert(br.input);
                set.extend(br.result.map(|r| r.blob));
            }
            let mut n = 0;
            for h in drop.difference(&keep) {
                match fs::remove_file(self.blob_path(h)) {
                    Ok(()) => n += 1,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("delete blob {h}: {e}")),
                }
            }
            Ok(n)
        })
    }

    pub fn order(&self, order: &Hash48) -> Result<Option<OrderRecord>> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(ORDERS).map_err(se)?;
        t.get(order.as_bytes().as_slice()).map_err(se)?.map(|v| OrderRecord::decode(v.value())).transpose()
    }

    pub fn batch(&self, order: &Hash48, seq: u64) -> Result<Option<BatchRecord>> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(BATCHES).map_err(se)?;
        t.get(batch_key(order, seq).as_slice()).map_err(se)?.map(|v| BatchRecord::decode(v.value())).transpose()
    }

    pub fn batches(&self, order: &Hash48) -> Result<Vec<(u64, BatchRecord)>> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(BATCHES).map_err(se)?;
        let lo = order.as_bytes().to_vec();
        let hi = after_prefix(&lo);
        let mut out = Vec::new();
        for item in t.range(lo.as_slice()..hi.as_slice()).map_err(se)? {
            let (k, v) = item.map_err(se)?;
            out.push((seq_of(k.value())?, BatchRecord::decode(v.value())?));
        }
        Ok(out)
    }

    pub fn events(&self, order: &Hash48, seq: u64) -> Result<Vec<Event>> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(EVENTS).map_err(se)?;
        let lo = batch_key(order, seq);
        let hi = after_prefix(&lo);
        let mut out = Vec::new();
        for item in t.range(lo.as_slice()..hi.as_slice()).map_err(se)? {
            out.push(decode_event(item.map_err(se)?.1.value())?);
        }
        Ok(out)
    }

    pub fn provider_metrics(&self, provider: &Address) -> Result<ProviderMetrics> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(PROVIDER_METRICS).map_err(se)?;
        Ok(t.get(provider.0.as_bytes().as_slice()).map_err(se)?.map(|v| ProviderMetrics::decode(v.value())).transpose()?.unwrap_or_default())
    }

    pub fn todo_for_provider(&self, provider: &Address) -> Result<Vec<(Hash48, u64)>> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(PROVIDER_TODO).map_err(se)?;
        let lo = provider.0.as_bytes().to_vec();
        let hi = after_prefix(&lo);
        let mut out = Vec::new();
        for item in t.range(lo.as_slice()..hi.as_slice()).map_err(se)? {
            let (k, v) = item.map_err(se)?;
            let seq = u64::from_be_bytes(v.value().try_into().map_err(|_| "corrupt gateway todo")?);
            out.push((hash_at(k.value(), ID_LEN)?, seq));
        }
        Ok(out)
    }

    pub fn has_any_order(&self, who: &Address) -> bool {
        [Party::Customer, Party::Provider, Party::Arbitrator]
            .into_iter()
            .any(|p| self.orders_of(p, who, None, 16).is_ok_and(|v| v.iter().any(|(_, r)| r.customer != r.provider)))
    }

    pub fn orders_of(&self, party: Party, who: &Address, after: Option<&Hash48>, limit: usize) -> Result<Vec<(Hash48, OrderRecord)>> {
        let txn = self.db.begin_read().map_err(se)?;
        let idx = txn.open_table(PARTY_ORDERS).map_err(se)?;
        let orders = txn.open_table(ORDERS).map_err(se)?;
        let prefix = party_key(party, who, &Hash48::ZERO)[..1 + ID_LEN].to_vec();
        let lo = match after {
            Some(o) => after_prefix(&party_key(party, who, o)),
            None => prefix.clone(),
        };
        let hi = after_prefix(&prefix);
        let mut out = Vec::new();
        if lo >= hi {
            return Ok(out);
        }
        for item in idx.range(lo.as_slice()..hi.as_slice()).map_err(se)?.take(limit.min(MAX_PAGE)) {
            let order = hash_at(item.map_err(se)?.0.value(), 1 + ID_LEN)?;
            let v = orders.get(order.as_bytes().as_slice()).map_err(se)?.ok_or("index points at a missing order")?;
            out.push((order, OrderRecord::decode(v.value())?));
        }
        Ok(out)
    }
}

fn decode_event(b: &[u8]) -> Result<Event> {
    let mut r = Reader::new(b);
    let time = rd(r.u64())?;
    let kind = EventKind::from_u8(rd(r.u8())?)?;
    rd(r.finish())?;
    Ok(Event { time, kind })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use bombyx_crypto::{Keypair, SpendPolicy};
    use bombyx_tx::order::avail_msg;
    use bombyx_tx::{ChainId, OrderTerms};
    use bombyx_wallet::auth::{AuthRequest, sign};
    use bombyx_wallet::service::{input_commitment, result_commitment};

    use super::*;
    use bombyx_primitives::Hash32;
    use crate::pricing::tests::ok_line;
    use crate::rules::Limits;
    use crate::rules::tests::{M, Q, input, result, toy_model};

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; 32])
    }
    fn addr(k: &Keypair) -> Address {
        SpendPolicy::MlDsa65(k.public_key().clone()).address()
    }
    fn amt(v: u64) -> Amount {
        Amount::from_atoms(v).unwrap()
    }

    struct TmpDir(PathBuf);
    impl TmpDir {
        fn new(tag: &str) -> Self {
            use std::sync::atomic::{AtomicU32, Ordering};
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("bombyx-gw-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            Self(p)
        }
    }
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn gateway() -> Gateway {
        Gateway::new(ChainId::from_network("devnet"), kp(4), vec![toy_model()], Limits::default()).unwrap()
    }

    struct T {
        gw: Gateway,
        cust: Keypair,
        e: EscrowLock,
        m: Hash48,
        prov: Address,
    }

    fn setup() -> T {
        let (cust, prov) = (kp(1), kp(2));
        let gw = gateway();
        let m = gw.models[0].meter.hash();
        let terms = OrderTerms {
            customer: addr(&cust),
            provider: addr(&prov),
            gateway: gw.address,
            arbitrator: addr(&kp(5)),
            budget: amt(1_000),
            bond_required: amt(200),
            dispute_deposit: amt(100),
            max_penalty: amt(100),
            challenge_blocks: 5,
            review_blocks: 5,
            arb_blocks: 5,
        };
        let e = EscrowLock {
            order_id: Hash48([0x10; 48]),
            terms,
            settled: Amount::ZERO,
            seq: 0,
            penalty: Amount::ZERO,
            closing: None,
            pending: None,
        };
        T { gw, cust, e, m, prov: addr(&prov) }
    }

    impl T {
        fn batch(&self, seq: u64, cum: u64, price: u64, input: &[u8]) -> AuthFile {
            let ic = input_commitment(&self.m, &self.e.order_id, seq, input);
            let req = AuthRequest::Batch { seq, cumulative: amt(cum), price: amt(price), deliver_by: 100, input: ic };
            sign(&self.gw.chain, &self.cust, self.e.order_id, req).unwrap()
        }
        fn receipt(&self, seq: u64, cum: u64) -> AuthFile {
            sign(&self.gw.chain, &self.cust, self.e.order_id, AuthRequest::Receipt { seq, cumulative: amt(cum) }).unwrap()
        }
    }

    fn kinds(s: &Store, o: &Hash48, seq: u64) -> Vec<(u64, EventKind)> {
        s.events(o, seq).unwrap().into_iter().map(|e| (e.time, e.kind)).collect()
    }

    #[test]
    fn lifecycle_persists_across_reopen() {
        let t = setup();
        let dir = TmpDir::new("life");
        let o = t.e.order_id;
        let (inp_v, res_v) = (input(), result());
        let (inp, res) = (inp_v.as_slice(), res_v.as_slice());
        {
            let s = Store::open(&dir.0, gateway()).unwrap();
            let f1 = t.batch(1, Q, Q, inp);
            assert_eq!(s.submit_batch(&t.e, 10, &f1, &t.m, inp, false, 1000).unwrap().seq, 1);
            assert_eq!(s.submit_batch(&t.e, 10, &f1, &t.m, inp, false, 1001).unwrap().seq, 1);
            assert!(s.submit_batch(&t.e, 10, &f1, &t.m, inp, true, 1001).unwrap_err().contains("different content"));
            let other = b"{\"id\":9}\n";
            assert!(s.submit_batch(&t.e, 10, &t.batch(1, Q, Q, other), &t.m, other, false, 1001).is_err());
            assert_eq!(s.todo_for_provider(&t.prov).unwrap(), vec![(o, 1)]);
            assert!(s.todo_for_provider(&t.e.terms.customer).unwrap().is_empty());

            assert_eq!(s.fetch_input(&o, 1, Some(1005)).unwrap(), inp);
            assert_eq!(s.fetch_input(&o, 1, Some(1006)).unwrap(), inp);
            assert!(s.fetch_result(&o, 1, None).unwrap_err().contains("no result"));
        }
        let s = Store::open(&dir.0, gateway()).unwrap();
        assert_eq!(s.order(&o).unwrap().unwrap().progress.open_batch, Some(1));
        let stored = s.submit_result(&o, 1, res, 10, 1010).unwrap();
        assert_eq!(stored.release_at, 10 + crate::rules::AVAIL_GRACE_BLOCKS);
        let avail = AuthFile::decode(&stored.avail).unwrap();
        let ic = input_commitment(&t.m, &o, 1, inp);
        let rc = result_commitment(&o, 1, &ic, res);
        assert_eq!(avail.hash("result").unwrap(), rc);
        let m = avail_msg(&t.gw.chain, &o, 1, &rc);
        assert_eq!(avail.auth.policy.authorizes(&m, &avail.auth.signature), Ok(true));
        assert!(s.todo_for_provider(&t.prov).unwrap().is_empty());

        assert_eq!(s.submit_result(&o, 1, res, 11, 1011).unwrap(), stored);
        let r2 = format!("{}\n{}\n", ok_line("1", "X"), ok_line("2", "B"));
        assert!(s.submit_result(&o, 1, r2.as_bytes(), 12, 1012).unwrap_err().contains("different result"));
        assert!(s.submit_result(&o, 2, res, 12, 1012).unwrap_err().contains("no batch"));

        assert_eq!(s.fetch_result(&o, 1, Some(1020)).unwrap(), res);
        s.note_result_fetched(&o, 1, 1021).unwrap();

        let f2 = t.batch(2, M + Q, Q, inp);
        assert!(s.submit_batch(&t.e, 10, &f2, &t.m, inp, false, 1030).unwrap_err().contains("still open"));
        assert!(s.submit_receipt(&t.e, &t.receipt(1, Q), 1031).unwrap_err().contains("metered"));
        let rf = t.receipt(1, M);
        assert_eq!(s.submit_receipt(&t.e, &rf, 1031).unwrap().cumulative, amt(M));
        assert!(s.submit_receipt(&t.e, &rf, 1032).is_ok());
        assert!(s.submit_receipt(&t.e, &t.receipt(2, M), 1032).unwrap_err().contains("no open batch"));
        assert_eq!(s.submit_batch(&t.e, 10, &f2, &t.m, inp, false, 1040).unwrap().cumulative, amt(M + Q));
        assert!(s.submit_receipt(&t.e, &t.receipt(2, M + 1), 1041).unwrap_err().contains("no result"));

        let rec = s.order(&o).unwrap().unwrap();
        assert_eq!(rec.progress, Progress { last_seq: 2, receipted: amt(M), open_batch: Some(2) });
        assert_eq!(s.batches(&o).unwrap().iter().map(|(q, _)| *q).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(s.batch(&o, 1).unwrap().unwrap().receipt, Some(rf.encode()));
        assert_eq!(
            kinds(&s, &o, 1),
            vec![
                (1000, EventKind::BatchAccepted),
                (1005, EventKind::InputFetched),
                (1010, EventKind::ResultAvailable),
                (1020, EventKind::ResultFetched),
                (1031, EventKind::ReceiptAccepted),
            ]
        );
        assert_eq!(kinds(&s, &o, 2), vec![(1040, EventKind::BatchAccepted)]);
    }

    #[test]
    fn party_index_pages_and_backfills() {
        let t = setup();
        let dir = TmpDir::new("idx");
        let inp_v = input();
        let inp = inp_v.as_slice();
        let (cust, arb) = (t.e.terms.customer, t.e.terms.arbitrator);
        let orders: Vec<Hash48> = (0..3u8).map(|i| Hash48([0x10 + i; 48])).collect();
        {
            let s = Store::open(&dir.0, gateway()).unwrap();
            for o in &orders {
                let e = EscrowLock { order_id: *o, ..t.e };
                let ic = input_commitment(&t.m, o, 1, inp);
                let req = AuthRequest::Batch { seq: 1, cumulative: amt(Q), price: amt(Q), deliver_by: 100, input: ic };
                let f = sign(&t.gw.chain, &t.cust, *o, req).unwrap();
                s.submit_batch(&e, 10, &f, &t.m, inp, false, 1).unwrap();
            }
            s.submit_result(&orders[1], 1, &result(), 10, 2).unwrap();
            let ids = |v: Vec<(Hash48, OrderRecord)>| v.into_iter().map(|(o, _)| o).collect::<Vec<_>>();
            assert_eq!(ids(s.orders_of(Party::Customer, &cust, None, 10).unwrap()), orders);
            assert_eq!(ids(s.orders_of(Party::Customer, &cust, None, 2).unwrap()), orders[..2]);
            assert_eq!(ids(s.orders_of(Party::Customer, &cust, Some(&orders[1]), 10).unwrap()), orders[2..]);
            assert!(s.orders_of(Party::Customer, &cust, Some(&orders[2]), 10).unwrap().is_empty());
            assert_eq!(ids(s.orders_of(Party::Arbitrator, &arb, None, 10).unwrap()), orders);
            assert!(s.orders_of(Party::Provider, &cust, None, 10).unwrap().is_empty());
            assert!(s.orders_of(Party::Customer, &t.prov, None, 10).unwrap().is_empty());
            assert_eq!(s.todo_for_provider(&t.prov).unwrap(), vec![(orders[0], 1), (orders[2], 1)]);
            let txn = s.db.begin_write().unwrap();
            assert!(txn.delete_table(PARTY_ORDERS).unwrap() && txn.delete_table(PROVIDER_TODO).unwrap());
            txn.commit().unwrap();
        }
        let s = Store::open(&dir.0, gateway()).unwrap();
        assert_eq!(s.orders_of(Party::Provider, &t.prov, None, 10).unwrap().len(), 3);
        assert_eq!(s.todo_for_provider(&t.prov).unwrap(), vec![(orders[0], 1), (orders[2], 1)]);
    }

    #[test]
    fn prune_drops_only_settled_expired_unshared_blobs() {
        let t = setup();
        let dir = TmpDir::new("prune");
        let (o1, o2) = (t.e.order_id, Hash48([0x11; 48]));
        let e2 = EscrowLock { order_id: o2, ..t.e };
        let (inp_v, res_v) = (input(), result());
        let (inp, res) = (inp_v.as_slice(), res_v.as_slice());
        let other = format!("{}\n", crate::pricing::tests::req("1", "z", Some(4))).into_bytes();
        let s = Store::open(&dir.0, gateway()).unwrap();
        s.submit_batch(&t.e, 10, &t.batch(1, Q, Q, inp), &t.m, inp, false, 100).unwrap();
        s.submit_result(&o1, 1, res, 10, 100).unwrap();
        s.submit_receipt(&t.e, &t.receipt(1, M), 100).unwrap();
        let ic = input_commitment(&t.m, &o2, 1, inp);
        let f = sign(&t.gw.chain, &t.cust, o2, AuthRequest::Batch { seq: 1, cumulative: amt(Q), price: amt(Q), deliver_by: 100, input: ic }).unwrap();
        s.submit_batch(&e2, 10, &f, &t.m, inp, false, 100).unwrap();
        assert_eq!(s.prune(150, 100).unwrap(), 0);
        assert_eq!(s.prune(200, 100).unwrap(), 1);
        assert_eq!(s.fetch_input(&o1, 1, None).unwrap(), inp);
        assert!(s.fetch_result(&o1, 1, None).unwrap_err().contains("retention"));
        assert!(s.batch(&o1, 1).unwrap().unwrap().result.is_some());
        assert_eq!(kinds(&s, &o1, 1).len(), 3);
        s.submit_batch(&t.e, 10, &t.batch(2, M + 17, 17, &other), &t.m, &other, false, 300).unwrap();
        s.submit_result(&o2, 1, res, 10, 300).unwrap();
        s.submit_receipt(&e2, &sign(&t.gw.chain, &t.cust, o2, AuthRequest::Receipt { seq: 1, cumulative: amt(M) }).unwrap(), 300).unwrap();
        assert_eq!(s.prune(399, 100).unwrap(), 0);
        assert_eq!(s.prune(400, 100).unwrap(), 2);
        assert!(s.fetch_input(&o2, 1, None).unwrap_err().contains("retention"));
        assert_eq!(s.fetch_input(&o1, 2, None).unwrap(), other);
    }

    #[test]
    fn proposal_lifecycle() {
        let dir = TmpDir::new("prop");
        let s = Store::open(&dir.0, gateway()).unwrap();
        let (o, o2) = (Hash48([1; 48]), Hash48([2; 48]));
        let (c, p) = (Address(Hash32([3; 32])), Address(Hash32([4; 32])));
        s.submit_proposal(&o, c, p, "d1", 100).unwrap();
        s.submit_proposal(&o, c, p, "d1", 101).unwrap();
        assert!(s.submit_proposal(&o, c, p, "d2", 102).unwrap_err().contains("pending"));
        s.submit_proposal(&o2, c, p, "e1", 100).unwrap();
        assert_eq!(s.inbox(&p, 200).unwrap().iter().map(|(x, _)| *x).collect::<Vec<_>>(), vec![o, o2]);
        assert!(s.inbox(&c, 200).unwrap().is_empty());
        s.accept_proposal(&o, "a1", 300).unwrap();
        s.accept_proposal(&o, "a1", 301).unwrap();
        assert!(s.accept_proposal(&o, "a2", 301).is_err());
        assert_eq!(s.inbox(&p, 300).unwrap().len(), 1);
        assert_eq!(s.proposal(&o).unwrap().unwrap().accepted.as_deref(), Some("a1"));
        s.drop_proposal(&o2).unwrap();
        assert!(s.inbox(&p, 300).unwrap().is_empty());
        assert!(s.accept_proposal(&o2, "x", 300).is_err());
        let late = 100 + PROPOSAL_TTL_SECS;
        assert!(s.accept_proposal(&o, "a1", late).is_err());
        s.submit_proposal(&o2, c, p, "e2", 100).unwrap();
        assert!(s.inbox(&p, late).unwrap().is_empty());
        s.submit_proposal(&o2, c, p, "e3", late).unwrap();
        assert_eq!(s.inbox(&p, late).unwrap()[0].1.draft, "e3");
        // submit_proposal proactively pruned the expired accepted proposal `o`.
        assert!(s.proposal(&o).unwrap().is_none());
        assert!(s.proposal(&o2).unwrap().is_some());
        assert_eq!(s.sweep_proposals(late + PROPOSAL_TTL_SECS).unwrap(), 1);
        assert!(s.proposal(&o2).unwrap().is_none());
        // Re-submit o2 so the per-customer cap loop below has 1 existing slot.
        s.submit_proposal(&o2, c, p, "e3", late).unwrap();
        let id = |i: u64| {
            let mut h = [9u8; 48];
            h[..8].copy_from_slice(&i.to_be_bytes());
            Hash48(h)
        };
        for i in 0..MAX_INBOX_PER_CUSTOMER as u64 - 1 {
            s.submit_proposal(&id(i), c, p, "f", late).unwrap();
        }
        assert!(s.submit_proposal(&id(99), c, p, "f", late).unwrap_err().contains("per customer"));
        for i in MAX_INBOX_PER_CUSTOMER as u64..MAX_INBOX as u64 {
            s.submit_proposal(&id(i), Address(Hash32(id(i).0[..32].try_into().unwrap())), p, "f", late).unwrap();
        }
        assert!(s.submit_proposal(&Hash48([0xee; 48]), Address(Hash32([0xee; 32])), p, "f", late).unwrap_err().contains("full"));
    }

    #[test]
    fn bad_result_is_not_stored_and_corrupt_blob_detected() {
        let t = setup();
        let dir = TmpDir::new("bad");
        let o = t.e.order_id;
        let (inp_v, res_v) = (input(), result());
        let (inp, res) = (inp_v.as_slice(), res_v.as_slice());
        let s = Store::open(&dir.0, gateway()).unwrap();
        s.submit_batch(&t.e, 10, &t.batch(1, Q, Q, inp), &t.m, inp, false, 1).unwrap();
        assert!(s.submit_result(&o, 1, b"{\"id\":1}\n", 10, 2).is_err());
        assert!(s.batch(&o, 1).unwrap().unwrap().result.is_none());
        assert_eq!(kinds(&s, &o, 1).len(), 1);
        s.submit_result(&o, 1, res, 10, 3).unwrap();
        let blob = s.batch(&o, 1).unwrap().unwrap().result.unwrap().blob;
        fs::write(s.blob_path(&blob), b"{\"id\":1,\"out\":\"Z\"}\n{\"id\":2,\"out\":\"B\"}\n").unwrap();
        assert!(s.fetch_result(&o, 1, None).unwrap_err().contains("corrupt"));
    }

    #[test]
    fn record_encoding_roundtrip_and_strict() {
        let r = OrderRecord {
            customer: Address(Hash32([1; 32])),
            provider: Address(Hash32([2; 32])),
            arbitrator: Address(Hash32([3; 32])),
            progress: Progress { last_seq: 7, receipted: amt(500), open_batch: Some(7) },
        };
        let b = r.encode();
        assert_eq!(b.len(), 1 + 3 * 32 + 8 + 8 + 1 + 8);
        assert_eq!(OrderRecord::decode(&b).unwrap(), r);
        let mut extra = b.clone();
        extra.push(0);
        assert!(OrderRecord::decode(&extra).is_err());
        let mut badflag = b.clone();
        badflag[1 + 96 + 16] = 2;
        assert!(OrderRecord::decode(&badflag).is_err());

        let br = BatchRecord {
            auth: "a".into(),
            manifest: Hash48([4; 48]),
            input: Hash48([5; 48]),
            result: Some(StoredResult { blob: Hash48([6; 48]), commitment: Hash48([7; 48]), avail: "v".into(), release_at: 9 }),
            receipt: None,
            ruling: Some("r".into()),
            forbid_plain: true,
        };
        assert_eq!(BatchRecord::decode(&br.encode()).unwrap(), br);
        assert!(BatchRecord::decode(&{ let mut b = br.encode(); *b.last_mut().unwrap() = 2; b }).is_err());
        let mut v2 = br.encode();
        v2[0] = RECORD_V2;
        v2.pop();
        assert!(!BatchRecord::decode(&v2).unwrap().forbid_plain);
        let mut w = Writer::new();
        w.u8(RECORD_V1).bytes(b"a").hash(&Hash48([4; 48])).hash(&Hash48([5; 48]));
        w.u8(1).hash(&Hash48([6; 48])).hash(&Hash48([7; 48])).bytes(b"v").u8(1).bytes(b"c");
        let v1 = BatchRecord::decode(&w.into_bytes()).unwrap();
        assert_eq!((v1.result.unwrap().release_at, v1.receipt.as_deref(), v1.ruling), (0, Some("c"), None));
        assert_eq!(after_prefix(&[1, 0xff]), vec![2]);
        assert_eq!(seq_of(&batch_key(&Hash48::ZERO, 0x0102)).unwrap(), 0x0102);
    }

    #[test]
    fn provider_metrics_persist_and_backfill() {
        let t = setup();
        let dir = TmpDir::new("metrics");
        let o = t.e.order_id;
        let (inp_v, res_v) = (input(), result());
        let (inp, res) = (inp_v.as_slice(), res_v.as_slice());
        {
            let s = Store::open(&dir.0, gateway()).unwrap();
            s.submit_batch(&t.e, 10, &t.batch(1, Q, Q, inp), &t.m, inp, false, 1000).unwrap();
            s.submit_result(&o, 1, res, 10, 1004).unwrap();
            s.submit_receipt(&t.e, &t.receipt(1, M), 1005).unwrap();
            s.submit_batch(&t.e, 10, &t.batch(2, M + Q, Q, inp), &t.m, inp, false, 2000).unwrap();
            s.submit_result(&o, 2, res, 10, 2010).unwrap();
            let pm = s.provider_metrics(&t.prov).unwrap();
            assert_eq!((pm.accepted, pm.delivered, pm.receipted, pm.disputed), (2, 2, 1, 0));
            assert_eq!(pm.latencies, vec![4, 10]);
            assert_eq!(pm.median_latency_secs(), Some(7));
            assert_eq!(pm.p95_latency_secs(), Some(10));
            assert_eq!(pm.success_rate_bps(0), Some(10_000));
            let txn = s.db.begin_write().unwrap();
            assert!(txn.delete_table(PROVIDER_METRICS).unwrap());
            txn.commit().unwrap();
        }
        let s = Store::open(&dir.0, gateway()).unwrap();
        let pm = s.provider_metrics(&t.prov).unwrap();
        assert_eq!((pm.accepted, pm.delivered, pm.receipted, pm.disputed), (2, 2, 1, 0));
        assert_eq!(pm.median_latency_secs(), Some(7));

        let mut ring = ProviderMetrics::default();
        for i in 1..=100u64 {
            ring.push_latency(i);
        }
        assert_eq!(ring.latencies.len(), MAX_LATENCY_SAMPLES);
        assert_eq!(ring.latencies[0], 37);
        assert_eq!(ProviderMetrics::decode(&ring.encode()).unwrap(), ring);
    }

    #[test]
    fn zero_cost_all_error_result_withholds_avail() {
        let t = setup();
        let dir = TmpDir::new("zero-cost");
        let o = t.e.order_id;
        let inp_v = input();
        let inp = inp_v.as_slice();
        let s = Store::open(&dir.0, gateway()).unwrap();
        s.submit_batch(&t.e, 10, &t.batch(1, Q, Q, inp), &t.m, inp, false, 1).unwrap();
        let all_err = concat!(
            "{\"id\":\"b-1\",\"custom_id\":\"1\",\"response\":null,\"error\":{\"code\":\"server_error\",\"message\":\"oom\"}}\n",
            "{\"id\":\"b-2\",\"custom_id\":\"2\",\"response\":null,\"error\":{\"code\":\"server_error\",\"message\":\"oom\"}}\n",
        );
        let stored = s.submit_result(&o, 1, all_err.as_bytes(), 10, 2).unwrap();
        assert!(stored.avail.is_empty(), "all-error zero-cost result must not issue a signed avail");
        assert_eq!(s.provider_metrics(&t.prov).unwrap().delivered, 0);
    }

    #[test]
    fn live_community_manifest_survives_ttl_and_opened_proposals_do_not_exhaust_slots() {
        let t = setup();
        let dir = TmpDir::new("liveness-gw");
        let gw = Gateway::new(ChainId::from_network("devnet"), kp(4), vec![toy_model()], Limits::default())
            .unwrap()
            .with_provider_manifests(true);
        let s = Store::open(&dir.0, gw).unwrap();

        // 1) Live-advertised community manifest survives TTL pruning, while dead unadvertised one is pruned.
        let tok = toy_model().file.clone();
        let mut live_v: serde_json::Value = serde_json::from_slice(&toy_model().manifest).unwrap();
        live_v["name"] = serde_json::json!("toy-live");
        let mut dead_v = live_v.clone();
        dead_v["name"] = serde_json::json!("toy-dead");
        let live_json = serde_json::to_vec(&live_v).unwrap();
        let dead_json = serde_json::to_vec(&dead_v).unwrap();
        let (live_id, _, is_new1) = s.register_manifest(t.prov, &live_json, Some(&tok), 100).unwrap();
        let (dead_id, _, is_new2) = s.register_manifest(t.prov, &dead_json, Some(&tok), 100).unwrap();
        assert!(is_new1 && is_new2);
        let mut live_set = std::collections::HashSet::new();
        live_set.insert(live_id);
        let pruned = s.prune_community_manifests_except(100 + 30 * 86_400 + 10, 30 * 86_400, &live_set).unwrap();
        assert_eq!(pruned, 1);
        assert!(s.gw.model(&live_id).is_ok(), "live-advertised community manifest must survive TTL");
        assert!(s.gw.model(&dead_id).is_err(), "unadvertised expired community manifest must be pruned");

        // Owner re-registration refreshes TTL across restarts.
        let (_, _, is_new3) = s.register_manifest(t.prov, &live_json, None, 100 + 25 * 86_400).unwrap();
        assert!(!is_new3);
        let pruned_after_refresh = s.prune_community_manifests(100 + 30 * 86_400 + 10, 30 * 86_400).unwrap();
        assert_eq!(pruned_after_refresh, 0, "refreshed community manifest must not expire at old TTL");

        // 2) Sequential accepted+opened orders clean up their proposals on submit_batch, so >32 orders never hit MAX_INBOX_PER_CUSTOMER.
        let inp_v = input();
        let inp = inp_v.as_slice();
        let cust_addr = addr(&t.cust);
        for i in 0..(MAX_INBOX_PER_CUSTOMER + 8) {
            let mut oid = [0u8; 48];
            oid[0..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            let oid = Hash48(oid);
            s.submit_proposal(&oid, cust_addr, t.prov, "draft", 1000).unwrap();
            s.accept_proposal(&oid, "accepted", 1001).unwrap();
            let mut e = t.e;
            e.order_id = oid;
            let ic = input_commitment(&t.m, &oid, 1, inp);
            let req = AuthRequest::Batch { seq: 1, cumulative: amt(Q), price: amt(Q), deliver_by: 100, input: ic };
            let f = sign(&t.gw.chain, &t.cust, oid, req).unwrap();
            s.submit_batch(&e, 10, &f, &t.m, inp, false, 1002).unwrap();
            assert!(s.proposal(&oid).unwrap().is_none(), "submit_batch must clear opened proposal {i}");
        }

        // 3) Proposal accepted 30 min after creation must NOT be wiped immediately on the next submit_proposal.
        let delayed_oid = Hash48([0xD1; 48]);
        let other_oid = Hash48([0xD2; 48]);
        s.submit_proposal(&delayed_oid, cust_addr, t.prov, "draft-d", 1000).unwrap();
        s.accept_proposal(&delayed_oid, "accepted-d", 2800).unwrap();
        s.submit_proposal(&other_oid, cust_addr, t.prov, "draft-o", 2805).unwrap();
        assert!(s.proposal(&delayed_oid).unwrap().is_some(), "accepted proposal must survive 900s from accepted_at, not created");

        // 4) Late result upload (<40 blocks before deliver_by) is rejected so neither party is trapped
        // (malicious provider cannot strip customer's 30-block grace; honest provider cannot deliver free compute).
        let late_oid = Hash48([0xE1; 48]);
        let mut le = t.e;
        le.order_id = late_oid;
        let ic = input_commitment(&t.m, &late_oid, 1, inp);
        let req = AuthRequest::Batch { seq: 1, cumulative: amt(Q), price: amt(Q), deliver_by: 100, input: ic };
        let f = sign(&t.gw.chain, &t.cust, late_oid, req).unwrap();
        s.submit_batch(&le, 10, &f, &t.m, inp, false, 3000).unwrap();
        assert!(
            s.submit_result(&late_oid, 1, &result(), 90, 3010).is_err(),
            "late upload at deliver_by - 10 must be rejected"
        );
        let ok_res = s.submit_result(&late_oid, 1, &result(), 50, 3011).unwrap();
        assert_eq!(ok_res.release_at, 50 + crate::rules::AVAIL_GRACE_BLOCKS);

        // 5) Provider-winning ruling (for_provider=true) must NOT increment provider's disputed counter.
        let before_disputed = s.provider_metrics(&t.prov).unwrap().disputed;
        let win = sign(&t.gw.chain, &kp(5), late_oid, AuthRequest::Ruling { seq: 1, for_provider: true, penalty: Amount::ZERO }).unwrap();
        s.submit_ruling(&late_oid, 1, &win, 3020).unwrap();
        assert_eq!(s.provider_metrics(&t.prov).unwrap().disputed, before_disputed);
    }
}
