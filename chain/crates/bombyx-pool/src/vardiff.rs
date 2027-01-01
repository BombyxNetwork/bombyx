use std::collections::HashMap;

use bombyx_crypto::Address;
use bombyx_wallet::Result;

use crate::pool::MAX_SHARE_SHIFT;
use crate::store::WorkerName;

pub const DEFAULT_VARDIFF_TARGET_SECS: u64 = 20;
pub const DEFAULT_VARDIFF_RETARGET_SHARES: u32 = 4;
pub const DEFAULT_VARDIFF_GRACE_SECS: u64 = 60;
pub const DEFAULT_VARDIFF_MAX_WORKERS: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VardiffConfig {
    pub enabled: bool,
    pub target_secs: u64,
    pub min_shift: u32,
    pub max_shift: u32,
    pub retarget_shares: u32,
    pub grace_secs: u64,
    pub max_workers: usize,
}

impl VardiffConfig {
    pub fn disabled(share_shift: u32) -> Self {
        Self {
            enabled: false,
            target_secs: DEFAULT_VARDIFF_TARGET_SECS,
            min_shift: share_shift,
            max_shift: share_shift,
            retarget_shares: DEFAULT_VARDIFF_RETARGET_SHARES,
            grace_secs: DEFAULT_VARDIFF_GRACE_SECS,
            max_workers: DEFAULT_VARDIFF_MAX_WORKERS,
        }
    }

    pub fn enabled_defaults(share_shift: u32) -> Self {
        Self {
            enabled: true,
            target_secs: DEFAULT_VARDIFF_TARGET_SECS,
            min_shift: 0,
            max_shift: share_shift.saturating_add(4).min(MAX_SHARE_SHIFT),
            retarget_shares: DEFAULT_VARDIFF_RETARGET_SHARES,
            grace_secs: DEFAULT_VARDIFF_GRACE_SECS,
            max_workers: DEFAULT_VARDIFF_MAX_WORKERS,
        }
    }

    pub fn check(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.target_secs == 0 {
            return Err("vardiff target_secs must be ≥ 1".into());
        }
        if self.retarget_shares == 0 {
            return Err("vardiff retarget_shares must be ≥ 1".into());
        }
        if self.min_shift > self.max_shift {
            return Err(format!("vardiff min_shift ({}) must be ≤ max_shift ({})", self.min_shift, self.max_shift));
        }
        if self.max_shift > MAX_SHARE_SHIFT {
            return Err(format!("vardiff max_shift must be ≤ {MAX_SHARE_SHIFT}"));
        }
        if self.max_workers == 0 {
            return Err("vardiff max_workers must be ≥ 1".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct WorkerDiff {
    shift: u32,
    prev_shift: u32,
    changed_at: u64,
    window_start: u64,
    window_shares: u32,
    last_seen: u64,
}

pub struct Vardiff {
    cfg: VardiffConfig,
    /// Workers that have submitted at least one valid share; unauthenticated `/v1/job` polls never evict them.
    verified: HashMap<(Address, WorkerName), WorkerDiff>,
    /// Workers that have polled `/v1/job` but not yet submitted a valid share.
    pending: HashMap<(Address, WorkerName), WorkerDiff>,
}

const MAX_PENDING_PER_MINER: usize = 16;
const MAX_VERIFIED_PER_MINER: usize = 256;

fn evict_oldest(map: &mut HashMap<(Address, WorkerName), WorkerDiff>, cap: usize) {
    if map.len() >= cap
        && let Some(oldest) = map.iter().min_by_key(|(_, v)| v.last_seen).map(|(k, _)| *k)
    {
        map.remove(&oldest);
    }
}

fn evict_oldest_for_miner(map: &mut HashMap<(Address, WorkerName), WorkerDiff>, miner: Address, per_miner_cap: usize) {
    let count = map.keys().filter(|(m, _)| *m == miner).count();
    if count >= per_miner_cap
        && let Some(oldest) = map
            .iter()
            .filter(|((m, _), _)| *m == miner)
            .min_by_key(|(_, v)| v.last_seen)
            .map(|(k, _)| *k)
    {
        map.remove(&oldest);
    }
}

fn ease_if_idle(cfg: VardiffConfig, entry: &mut WorkerDiff, now: u64) -> u32 {
    let idle_cutoff = cfg.target_secs.saturating_mul(3);
    if now >= entry.last_seen.saturating_add(idle_cutoff) && entry.shift < cfg.max_shift {
        entry.prev_shift = entry.shift;
        entry.shift += 1;
        entry.changed_at = now;
        entry.window_start = now;
        entry.window_shares = 0;
        // Advance last_seen only when an ease step occurs; routine polls must not reset idle timers.
        entry.last_seen = now;
    }
    entry.shift
}

impl Vardiff {
    pub fn new(cfg: VardiffConfig) -> Self {
        Self { cfg, verified: HashMap::new(), pending: HashMap::new() }
    }

    pub fn config(&self) -> VardiffConfig {
        self.cfg
    }

    pub fn job_shift(&mut self, miner: Address, worker: WorkerName, base_shift: u32, now: u64) -> u32 {
        if !self.cfg.enabled {
            return base_shift;
        }
        let key = (miner, worker);
        if let Some(entry) = self.verified.get_mut(&key) {
            return ease_if_idle(self.cfg, entry, now);
        }
        if let Some(entry) = self.pending.get_mut(&key) {
            return ease_if_idle(self.cfg, entry, now);
        }
        evict_oldest_for_miner(&mut self.pending, miner, MAX_PENDING_PER_MINER);
        evict_oldest(&mut self.pending, self.cfg.max_workers);
        let init = base_shift.clamp(self.cfg.min_shift, self.cfg.max_shift);
        self.pending.insert(
            key,
            WorkerDiff {
                shift: init,
                prev_shift: init,
                changed_at: now,
                window_start: now,
                window_shares: 0,
                last_seen: now,
            },
        );
        init
    }

    /// Returns `(current_shift, optional_grace_prev_shift)` for share validation.
    /// Workers that never opted in via `job_shift` stay at `base_shift`.
    pub fn accepted_shifts(&self, miner: &Address, worker: &WorkerName, base_shift: u32, now: u64) -> (u32, Option<u32>) {
        if !self.cfg.enabled {
            return (base_shift, None);
        }
        let key = (*miner, *worker);
        let Some(entry) = self.verified.get(&key).or_else(|| self.pending.get(&key)) else {
            return (base_shift, None);
        };
        let grace = if entry.prev_shift > entry.shift && now <= entry.changed_at.saturating_add(self.cfg.grace_secs) {
            Some(entry.prev_shift)
        } else {
            None
        };
        (entry.shift, grace)
    }

    pub fn record_share(&mut self, miner: &Address, worker: &WorkerName, base_shift: u32, now: u64) -> u32 {
        if !self.cfg.enabled {
            return base_shift;
        }
        let key = (*miner, *worker);
        if !self.verified.contains_key(&key) {
            let promoted = self.pending.remove(&key).unwrap_or_else(|| {
                let init = base_shift.clamp(self.cfg.min_shift, self.cfg.max_shift);
                WorkerDiff {
                    shift: init,
                    prev_shift: init,
                    changed_at: now,
                    window_start: now,
                    window_shares: 0,
                    last_seen: now,
                }
            });
            evict_oldest_for_miner(&mut self.verified, *miner, MAX_VERIFIED_PER_MINER);
            evict_oldest(&mut self.verified, self.cfg.max_workers);
            self.verified.insert(key, promoted);
        }
        let Some(entry) = self.verified.get_mut(&key) else {
            return base_shift;
        };
        entry.last_seen = now;
        entry.window_shares = entry.window_shares.saturating_add(1);
        if entry.window_shares >= self.cfg.retarget_shares {
            let elapsed = now.saturating_sub(entry.window_start).max(1);
            let expected = u64::from(self.cfg.retarget_shares).saturating_mul(self.cfg.target_secs);
            if elapsed.saturating_mul(2) < expected && entry.shift > self.cfg.min_shift {
                entry.prev_shift = entry.shift;
                entry.shift -= 1;
                entry.changed_at = now;
            } else if elapsed > expected.saturating_mul(2) && entry.shift < self.cfg.max_shift {
                entry.prev_shift = entry.shift;
                entry.shift += 1;
                entry.changed_at = now;
            }
            entry.window_start = now;
            entry.window_shares = 0;
        }
        entry.shift
    }

    pub fn current_shift(&self, miner: &Address, worker: &WorkerName, base_shift: u32) -> u32 {
        if !self.cfg.enabled {
            return base_shift;
        }
        let key = (*miner, *worker);
        self.verified.get(&key).or_else(|| self.pending.get(&key)).map_or(base_shift, |e| e.shift)
    }
}
