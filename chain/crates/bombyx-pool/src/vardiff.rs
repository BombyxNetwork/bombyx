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
    entries: HashMap<(Address, WorkerName), WorkerDiff>,
}

impl Vardiff {
    pub fn new(cfg: VardiffConfig) -> Self {
        Self { cfg, entries: HashMap::new() }
    }

    pub fn config(&self) -> VardiffConfig {
        self.cfg
    }

    pub fn job_shift(&mut self, miner: Address, worker: WorkerName, base_shift: u32, now: u64) -> u32 {
        if !self.cfg.enabled {
            return base_shift;
        }
        let key = (miner, worker);
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= self.cfg.max_workers
                && let Some(oldest) = self.entries.iter().min_by_key(|(_, v)| v.last_seen).map(|(k, _)| *k)
            {
                self.entries.remove(&oldest);
            }
            let init = base_shift.clamp(self.cfg.min_shift, self.cfg.max_shift);
            self.entries.insert(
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
            return init;
        }
        let Some(entry) = self.entries.get_mut(&key) else {
            return base_shift;
        };
        let idle_cutoff = self.cfg.target_secs.saturating_mul(3);
        if now >= entry.last_seen.saturating_add(idle_cutoff) && entry.shift < self.cfg.max_shift {
            entry.prev_shift = entry.shift;
            entry.shift += 1;
            entry.changed_at = now;
            entry.window_start = now;
            entry.window_shares = 0;
        }
        entry.last_seen = now;
        entry.shift
    }

    /// Returns `(current_shift, optional_grace_prev_shift)` for share validation.
    /// Workers that never opted in via `job_shift` stay at `base_shift`.
    pub fn accepted_shifts(&self, miner: &Address, worker: &WorkerName, base_shift: u32, now: u64) -> (u32, Option<u32>) {
        if !self.cfg.enabled {
            return (base_shift, None);
        }
        let key = (*miner, *worker);
        let Some(entry) = self.entries.get(&key) else {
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
        let Some(entry) = self.entries.get_mut(&key) else {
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
        self.entries.get(&key).map_or(base_shift, |e| e.shift)
    }
}
