use std::collections::{HashSet, VecDeque};
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::Instant;

use bombyx_consensus::{Certificate, HEADER_LEN, Header, MAX_CERTIFICATE_BYTES, WorkError, WorkVerifier};
use bombyx_pouw::plain::{MAX_PLAIN_SHARE_BYTES, PlainShareBackend, PlainVerdict, SHARE_PLAIN, prove_plain_share, verify_plain_share};
use bombyx_crypto::Address;
use bombyx_primitives::{Amount, Hash48, Target, U256, block_work, round_to_compact};
use bombyx_prover::{Outcome, Template, get_template, submit_work};
use bombyx_wallet::rpc::{SeatStatus, seat};
use bombyx_tx::ChainId;
use bombyx_tx::codec::Reader;
use bombyx_wallet::rpc::{Rpc, TipWatch};
use bombyx_wallet::Result;

use crate::store::{BlockRecord, BlockStatus, HASHRATE_WINDOW_SECS, Recorded, Share, Store, WorkerName};
use crate::vardiff::{Vardiff, VardiffConfig};

pub const TIP_CHECK: std::time::Duration = std::time::Duration::from_millis(100);
pub const JOB_REFRESH_SECS: u64 = 30;
pub const STALE_GRACE_SECS: u64 = 2;
pub const MAX_JOBS: usize = 16;
pub const MAX_SHARE_BODY: usize =
    HEADER_LEN + 2 + if MAX_CERTIFICATE_BYTES > MAX_PLAIN_SHARE_BYTES { MAX_CERTIFICATE_BYTES } else { MAX_PLAIN_SHARE_BYTES };
pub const MAX_SHARE_SHIFT: u32 = 64;

#[derive(Clone, Debug)]
pub struct Config {
    pub rpc: Rpc,
    pub address: Address,
    pub share_shift: u32,
    pub fee_bps: u64,
    pub window_factor: u64,
    pub vardiff: VardiffConfig,
}

#[derive(Clone, Copy, Debug)]
pub struct Job {
    pub header: Header,
    pub share_target: Target,
    pub coinbase: Amount,
    pub issued: u64,
}

impl Job {
    pub fn id(&self) -> Hash48 {
        self.header.challenge()
    }
}

pub fn share_target(block_target: Target, shift: u32) -> Target {
    let t = if block_target.bits() + shift as usize > 256 { U256::MAX } else { block_target << shift as usize };
    round_to_compact(t).max(block_target)
}

struct Jobs {
    list: VecDeque<Job>,
    tip: Hash48,
    mined: u64,
    best: u64,
    best_changed_at: u64,
    refetch: bool,
    checked_at: Option<std::time::Instant>,
    proving_slots: HashSet<(u64, Hash48)>,
    won_slots: VecDeque<(u64, Hash48)>,
}

struct BlockSlotGuard<'a> {
    jobs: &'a Mutex<Jobs>,
    slot: (u64, Hash48),
    won: bool,
    owns_proving: bool,
}

impl Drop for BlockSlotGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut j) = self.jobs.lock() {
            if self.owns_proving || self.won {
                j.proving_slots.remove(&self.slot);
            }
            if self.won && !j.won_slots.contains(&self.slot) {
                if j.won_slots.len() >= MAX_JOBS * 4 {
                    j.won_slots.pop_front();
                }
                j.won_slots.push_back(self.slot);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reject {
    Invalid(String),
    Duplicate,
    Stale,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    Share { seq: u64 },
    BlockPending { seq: u64, id: Hash48 },
    Block { seq: u64, id: Hash48, outcome: Outcome },
    BlockRejected { seq: u64, reason: String },
}

pub struct PendingBlock {
    seq: u64,
    miner: Address,
    worker: WorkerName,
    header: Header,
    coinbase: Amount,
    now: u64,
    verdict: PlainVerdict,
    slot: (u64, Hash48),
}

struct SharedLockGuard(std::fs::File);

impl Drop for SharedLockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn acquire_shared_lock(path: &Path) -> Result<SharedLockGuard> {
    let f = OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.lock_shared().map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(SharedLockGuard(f))
}

pub struct Pool {
    pub cfg: Config,
    pub chain: ChainId,
    pub network: String,
    pub net: bombyx_crypto::NetClass,
    pub maturity: u64,
    pub store: Store,
    verifier: Box<dyn WorkVerifier>,
    plain: Option<Box<dyn PlainShareBackend>>,
    hold_lock: Option<PathBuf>,
    prover_tx: Mutex<Option<SyncSender<PendingBlock>>>,
    jobs: Mutex<Jobs>,
    refresh_lock: Mutex<()>,
    vardiff: Mutex<Vardiff>,
    tips: TipWatch,
}

struct NodeInfo {
    network: String,
    mining_height: u64,
    final_height: u64,
    tip: Hash48,
}

fn node_info(rpc: &Rpc) -> Result<NodeInfo> {
    let i = bombyx_wallet::rpc::info(rpc)?;
    Ok(NodeInfo { network: i.network, mining_height: i.mining_height, final_height: i.final_height, tip: i.tip })
}

pub(crate) fn node_heights(rpc: &Rpc) -> Result<(u64, u64)> {
    let i = bombyx_wallet::rpc::info(rpc)?;
    Ok((i.height, i.final_height))
}


pub fn parse_share(body: &[u8]) -> std::result::Result<(Header, Certificate), Reject> {
    let bad = |m: &str| Reject::Invalid(m.into());
    if body.len() < HEADER_LEN + 2 {
        return Err(bad("share body too short"));
    }
    if body.len() > MAX_SHARE_BODY {
        return Err(bad("share body too long"));
    }
    let (hb, rest) = body.split_at(HEADER_LEN);
    let mut r = Reader::new(hb);
    let header = Header::read(&mut r).map_err(|e| Reject::Invalid(format!("header: {e}")))?;
    r.finish().map_err(|e| Reject::Invalid(format!("header: {e}")))?;
    let version = u16::from_le_bytes([rest[0], rest[1]]);
    Ok((header, Certificate { version, proof: rest[2..].to_vec() }))
}

impl Pool {
    pub fn new(cfg: Config, store: Store, verifier: Box<dyn WorkVerifier>, maturity: u64) -> Result<Self> {
        if cfg.share_shift > MAX_SHARE_SHIFT {
            return Err(format!("share_shift must be ≤ {MAX_SHARE_SHIFT}"));
        }
        if cfg.fee_bps > crate::ledger::MAX_FEE_BPS {
            return Err(format!("fee_bps must be ≤ {}", crate::ledger::MAX_FEE_BPS));
        }
        if cfg.window_factor == 0 {
            return Err("window_factor must be ≥ 1".into());
        }
        cfg.vardiff.check()?;
        let i = node_info(&cfg.rpc)?;
        let tips = TipWatch::start(cfg.rpc.clone());
        let chain = ChainId::from_network(&i.network);
        let net = bombyx_crypto::NetClass::of(&i.network)?;
        let jobs = Jobs {
            list: VecDeque::new(),
            tip: Hash48::ZERO,
            mined: 0,
            best: 0,
            best_changed_at: 0,
            refetch: true,
            checked_at: None,
            proving_slots: HashSet::new(),
            won_slots: VecDeque::new(),
        };
        let vardiff = Mutex::new(Vardiff::new(cfg.vardiff));
        Ok(Self {
            cfg,
            chain,
            network: i.network,
            net,
            maturity,
            store,
            verifier,
            plain: None,
            hold_lock: None,
            prover_tx: Mutex::new(None),
            jobs: Mutex::new(jobs),
            refresh_lock: Mutex::new(()),
            vardiff,
            tips,
        })
    }

    pub fn with_plain(mut self, backend: Box<dyn PlainShareBackend>) -> Self {
        self.plain = Some(backend);
        self
    }

    pub fn with_hold_lock(mut self, path: PathBuf) -> Self {
        self.hold_lock = Some(path);
        self
    }

    pub fn has_plain(&self) -> bool {
        self.plain.is_some()
    }

    pub fn enable_async_plain(&self) -> Receiver<PendingBlock> {
        let (tx, rx) = mpsc::sync_channel(4);
        if let Ok(mut g) = self.prover_tx.lock() {
            *g = Some(tx);
        }
        rx
    }

    pub fn stop_async_plain(&self) {
        if let Ok(mut g) = self.prover_tx.lock() {
            *g = None;
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Jobs>> {
        self.jobs.lock().map_err(|_| "pool jobs poisoned".to_string())
    }

    fn vardiff_lock(&self) -> Result<std::sync::MutexGuard<'_, Vardiff>> {
        self.vardiff.lock().map_err(|_| "pool vardiff poisoned".to_string())
    }

    pub fn job_for(&self, who: Option<(Address, WorkerName)>, now: u64) -> Result<(Job, u32)> {
        let mut job = self.job(now)?;
        let shift = match who {
            Some((miner, worker)) => self.vardiff_lock()?.job_shift(miner, worker, self.cfg.share_shift, now),
            None => self.cfg.share_shift,
        };
        job.share_target = share_target(job.header.target, shift);
        Ok((job, shift))
    }

    pub fn worker_shift(&self, miner: &Address, worker: &WorkerName) -> u32 {
        self.vardiff
            .lock()
            .map(|v| v.current_shift(miner, worker, self.cfg.share_shift))
            .unwrap_or(self.cfg.share_shift)
    }

    pub fn job(&self, now: u64) -> Result<Job> {
        // Fast path under short lock: return cached fresh job without blocking on RPC.
        let (need_check, mut fresh, current, prev_mined) = {
            let mut j = self.lock()?;
            let fresh = std::mem::take(&mut j.refetch);
            let need_check = j.checked_at.is_none_or(|t| t.elapsed() >= TIP_CHECK) || self.tips.stale(&j.tip);
            let current = j.list.back().copied();
            if !need_check
                && !fresh
                && let Some(c) = current
                && now < c.issued.saturating_add(JOB_REFRESH_SECS)
            {
                return Ok(c);
            }
            (need_check, fresh, current, j.mined)
        };
        // Serialize RPC refreshes with a dedicated lock so submit_share never blocks on node RPC latency.
        let _refresh = self.refresh_lock.lock().map_err(|_| "pool refresh lock poisoned".to_string())?;
        let (need_check, current, prev_mined) = {
            let mut j = self.lock()?;
            if std::mem::take(&mut j.refetch) {
                fresh = true;
            }
            let nc = need_check && (j.checked_at.is_none_or(|t| t.elapsed() >= TIP_CHECK) || self.tips.stale(&j.tip));
            let cur = j.list.back().copied();
            if !nc
                && !fresh
                && let Some(c) = cur
                && now < c.issued.saturating_add(JOB_REFRESH_SECS)
            {
                return Ok(c);
            }
            (nc, cur.or(current), j.mined.max(prev_mined))
        };
        if need_check {
            let i = node_info(&self.cfg.rpc)?;
            let mut j = self.lock()?;
            j.checked_at = Some(std::time::Instant::now());
            j.tip = i.tip;
            if i.mining_height != prev_mined {
                j.mined = i.mining_height;
                fresh = true;
            }
        }
        if !fresh
            && let Some(c) = current
            && now < c.issued.saturating_add(JOB_REFRESH_SECS)
        {
            return Ok(c);
        }
        let t: Template = get_template(&self.cfg.rpc, &self.cfg.address.0.to_string())?;
        let coinbase = Amount::from_atoms(t.reward).map_err(|e| e.to_string())?;
        let job = Job { header: t.header, share_target: share_target(t.header.target, self.cfg.share_shift), coinbase, issued: now };
        let mut j = self.lock()?;
        if job.header.height != j.best {
            j.best = job.header.height;
            j.best_changed_at = now;
        }
        if let Some(pos) = j.list.iter().position(|x| x.id() == job.id()) {
            j.list.remove(pos);
            j.list.push_back(job);
        } else {
            if j.list.len() >= MAX_JOBS {
                j.list.pop_front();
            }
            j.list.push_back(job);
        }
        Ok(job)
    }

    pub fn submit_share(&self, miner: Address, worker: WorkerName, body: &[u8], now: u64) -> Result<std::result::Result<Accepted, Reject>> {
        self.submit_share_inner(miner, worker, body, now, false)
    }

    pub fn submit_web_share(&self, miner: Address, worker: WorkerName, body: &[u8], now: u64) -> Result<std::result::Result<Accepted, Reject>> {
        self.submit_share_inner(miner, worker, body, now, true)
    }

    fn submit_share_inner(&self, miner: Address, worker: WorkerName, body: &[u8], now: u64, is_web: bool) -> Result<std::result::Result<Accepted, Reject>> {
        let (header, cert) = match parse_share(body) {
            Ok(v) => v,
            Err(r) => return Ok(Err(r)),
        };
        let id = header.challenge();
        let job = {
            let j = self.lock()?;
            let Some(job) = j.list.iter().find(|x| x.id() == id).copied() else {
                return Ok(Err(Reject::Invalid("unknown job".into())));
            };
            if job.header.encode_base() != header.encode_base() {
                return Ok(Err(Reject::Invalid("unknown job".into())));
            }
            let recent = job.header.height.saturating_add(1) >= j.best && now <= j.best_changed_at.saturating_add(STALE_GRACE_SECS);
            if job.header.height < j.best && !recent {
                return Ok(Err(Reject::Stale));
            }
            if self.tips.mining_height().is_some_and(|m| header.height.saturating_add(1) < m) {
                return Ok(Err(Reject::Stale));
            }
            job
        };
        // Fast deduplication check before running expensive PoUW verification.
        let mut dedup = [0u8; 96];
        dedup[..48].copy_from_slice(id.as_bytes());
        dedup[48..].copy_from_slice(header.statement_commitment.as_bytes());
        if self.store.is_seen(&dedup)? {
            return Ok(Err(Reject::Duplicate));
        }
        // Unauthenticated web shares must never read or mutate authenticated native workers' vardiff state.
        let (cur_shift, grace_shift) = if is_web {
            (self.cfg.share_shift, None)
        } else {
            self.vardiff_lock()?.accepted_shifts(&miner, &worker, self.cfg.share_shift, now)
        };
        let cur_target = share_target(job.header.target, cur_shift);
        let base_target = share_target(job.header.target, self.cfg.share_shift);
        let (is_block, plain, credited_target) = if cert.version == SHARE_PLAIN {
            let Some(backend) = self.plain.as_deref() else {
                return Ok(Err(Reject::Invalid("plain shares not accepted by this pool".into())));
            };
            let (v, matched) = match verify_plain_share(backend, &header, &cert.proof, cur_target) {
                Ok(v) => (v, cur_target),
                Err(WorkError::Target) => {
                    if let Some(prev_shift) = grace_shift {
                        let prev_target = share_target(job.header.target, prev_shift);
                        match verify_plain_share(backend, &header, &cert.proof, prev_target) {
                            Ok(v) => (v, prev_target),
                            Err(WorkError::Target) => return Ok(Err(Reject::Invalid(format!("share: {}", WorkError::Target)))),
                            Err(e) => return Ok(Err(Reject::Invalid(format!("plain share: {e}")))),
                        }
                    } else {
                        return Ok(Err(Reject::Invalid(format!("share: {}", WorkError::Target))));
                    }
                }
                Err(e) => return Ok(Err(Reject::Invalid(format!("plain share: {e}")))),
            };
            let credited = if cur_shift > self.cfg.share_shift
                && matched == cur_target
                && (v.is_block
                    || backend.meets(
                        &bombyx_pouw::pouw_header(&header),
                        &v.public_data,
                        bombyx_primitives::target_to_compact(base_target),
                    ))
            {
                base_target
            } else {
                matched
            };
            (v.is_block, Some(v), credited)
        } else {
            let (is_block, matched) = match self.verifier.verify(&header, &cert) {
                Ok(()) => (true, cur_target),
                Err(WorkError::Target) => match self.verifier.verify_share(&header, &cert, cur_target) {
                    Ok(()) => (false, cur_target),
                    Err(WorkError::Target) => {
                        if let Some(prev_shift) = grace_shift {
                            let prev_target = share_target(job.header.target, prev_shift);
                            match self.verifier.verify_share(&header, &cert, prev_target) {
                                Ok(()) => (false, prev_target),
                                Err(e) => return Ok(Err(Reject::Invalid(format!("share: {e}")))),
                            }
                        } else {
                            return Ok(Err(Reject::Invalid(format!("share: {}", WorkError::Target))));
                        }
                    }
                    Err(e) => return Ok(Err(Reject::Invalid(format!("share: {e}")))),
                },
                Err(e) => return Ok(Err(Reject::Invalid(format!("certificate: {e}")))),
            };
            let credited = if cur_shift > self.cfg.share_shift
                && matched == cur_target
                && (is_block || self.verifier.verify_share(&header, &cert, base_target).is_ok())
            {
                base_target
            } else {
                matched
            };
            (is_block, None, credited)
        };
        let share = Share { miner, work: block_work(credited_target), time: now, height: header.height, worker };
        let seq = match self.store.record_share(&dedup, &share)? {
            Recorded::Accepted { seq } => seq,
            Recorded::Duplicate => return Ok(Err(Reject::Duplicate)),
        };
        if !is_web {
            let _ = self.vardiff_lock()?.record_share(&miner, &worker, self.cfg.share_shift, now);
        }
        if !is_block {
            return Ok(Ok(Accepted::Share { seq }));
        }
        let slot = (header.height, header.parent);
        let guard = {
            let mut j = self.lock()?;
            if j.won_slots.contains(&slot) {
                return Ok(Ok(Accepted::Share { seq }));
            }
            // Only deduplicate proving_slots for unproved plain-share candidates; ready ZK certificates submit immediately.
            if plain.is_some() && !j.proving_slots.insert(slot) {
                return Ok(Ok(Accepted::Share { seq }));
            }
            BlockSlotGuard { jobs: &self.jobs, slot, won: false, owns_proving: plain.is_some() }
        };
        if let Some(verdict) = plain {
            if let Ok(tx_guard) = self.prover_tx.lock()
                && let Some(tx) = tx_guard.as_ref()
            {
                let id = header.id();
                let task = PendingBlock { seq, miner, worker, header, coinbase: job.coinbase, now, verdict, slot };
                if tx.try_send(task).is_ok() {
                    std::mem::forget(guard);
                    return Ok(Ok(Accepted::BlockPending { seq, id }));
                }
                return Ok(Ok(Accepted::Share { seq }));
            }
            let Some(backend) = self.plain.as_deref() else {
                return Ok(Ok(Accepted::Share { seq }));
            };
            let _lock = self.hold_lock.as_deref().and_then(|p| acquire_shared_lock(p).ok());
            let cert = match prove_plain_share(backend, &header, &verdict) {
                Ok(c) => c,
                Err(e) => return Ok(Ok(Accepted::BlockRejected { seq, reason: format!("pool prover: {e}") })),
            };
            return self.finish_block(guard, seq, &share, (&header, &cert), job.coinbase);
        }
        self.finish_block(guard, seq, &share, (&header, &cert), job.coinbase)
    }

    fn finish_block(
        &self,
        mut guard: BlockSlotGuard<'_>,
        seq: u64,
        share: &Share,
        (header, cert): (&Header, &Certificate),
        coinbase: Amount,
    ) -> Result<std::result::Result<Accepted, Reject>> {
        match submit_work(&self.cfg.rpc, header, cert) {
            Ok((bid, outcome)) => {
                guard.won = true;
                if outcome == Outcome::Accepted {
                    self.lock()?.refetch = true;
                }
                drop(guard);
                let window = block_work(header.target).checked_mul(U256::from(self.cfg.window_factor)).unwrap_or(U256::MAX);
                self.store.record_block(&bid, header.height, coinbase, seq, share.time, share.miner, window, self.cfg.fee_bps)?;
                Ok(Ok(Accepted::Block { seq, id: bid, outcome }))
            }
            Err(reason) => Ok(Ok(Accepted::BlockRejected { seq, reason })),
        }
    }

    pub fn prove_pending(&self, task: PendingBlock) {
        let mut guard = BlockSlotGuard { jobs: &self.jobs, slot: task.slot, won: false, owns_proving: true };
        let stale = self.lock().map(|j| task.header.height < j.best || j.won_slots.contains(&task.slot)).unwrap_or(false)
            || self.tips.mining_height().is_some_and(|m| m >= task.header.height);
        if stale {
            eprintln!("[pool] skip stale block candidate height {} from {} ({})", task.header.height, task.miner.0, task.worker.as_str());
            return;
        }
        let Some(backend) = self.plain.as_deref() else {
            return;
        };
        let _lock = match self.hold_lock.as_deref() {
            Some(p) => match acquire_shared_lock(p) {
                Ok(g) => Some(g),
                Err(e) => {
                    eprintln!("[pool] hold-lock error: {e}");
                    None
                }
            },
            None => None,
        };
        let t0 = Instant::now();
        let cert = match prove_plain_share(backend, &task.header, &task.verdict) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[pool] async prover failed height {} from {} ({}): {e}", task.header.height, task.miner.0, task.worker.as_str());
                return;
            }
        };
        let secs = t0.elapsed().as_secs_f64();
        let won_already = self.lock().map(|j| j.won_slots.contains(&task.slot)).unwrap_or(false);
        if won_already {
            return;
        }
        match submit_work(&self.cfg.rpc, &task.header, &cert) {
            Ok((bid, outcome)) => {
                guard.won = true;
                if outcome == Outcome::Accepted
                    && let Ok(mut j) = self.lock()
                {
                    j.refetch = true;
                }
                drop(guard);
                let window = block_work(task.header.target).checked_mul(U256::from(self.cfg.window_factor)).unwrap_or(U256::MAX);
                if let Err(e) = self.store.record_block(&bid, task.header.height, task.coinbase, task.seq, task.now, task.miner, window, self.cfg.fee_bps) {
                    eprintln!("[pool] record_block failed for {bid}: {e}");
                }
                eprintln!("[pool] block {bid} from {} ({}) -> {outcome:?} (proved in {secs:.2}s)", task.miner.0, task.worker.as_str());
            }
            Err(reason) => {
                eprintln!("[pool] node rejected block height {} from {} ({}) after {secs:.2}s: {reason}", task.header.height, task.miner.0, task.worker.as_str());
            }
        }
    }

    pub fn settle(&self) -> Result<Vec<BlockRecord>> {
        let info = node_info(&self.cfg.rpc)?;
        let tip = info.mining_height;
        // Settle blocks strictly using finalized mining height so a tip reorg cannot cause
        // irreversible overpayment or permanent loss of miner credits.
        let final_mh = if info.final_height == 0 {
            0
        } else {
            self.cfg
                .rpc
                .call("getblockheader", serde_json::json!([info.final_height]))?
                .get("mining_height")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        };
        let mut done = Vec::new();
        for b in self.store.blocks()? {
            if b.status != BlockStatus::Pending || final_mh < b.height.saturating_add(self.maturity) {
                continue;
            }
            let status = match seat(&self.cfg.rpc, b.height)? {
                Some((id, _)) if id != b.id => BlockStatus::Orphaned,
                Some((_, SeatStatus::Paid)) => BlockStatus::Matured,
                Some((_, SeatStatus::Burned)) => BlockStatus::Burned,
                Some((_, SeatStatus::Pending)) => continue,
                None => BlockStatus::Orphaned,
            };
            self.store.settle(&b.id, status)?;
            done.push(BlockRecord { status, ..b });
        }
        // Clamp SEEN pruning to the oldest job still retained in j.list so lagging job caches never allow share replay.
        let min_active = self.lock()?.list.iter().map(|x| x.header.height).min().unwrap_or(tip);
        let cutoff = tip.saturating_sub(MAX_JOBS as u64 + 1).min(min_active);
        self.store.prune_seen(cutoff)?;
        self.store.prune_recent(bombyx_wallet::http::now().saturating_sub(HASHRATE_WINDOW_SECS))?;
        Ok(done)
    }
}
