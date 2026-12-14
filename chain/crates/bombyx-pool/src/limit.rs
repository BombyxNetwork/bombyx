use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::Instant;

pub const MAX_KEYS: usize = 100_000;

const MILLI: u64 = 1000;

pub struct Limiter<K> {
    rate: u64,
    burst: u64,
    start: Instant,
    buckets: Mutex<HashMap<K, (u64, u64)>>,
}

impl<K: Eq + Hash + Clone> Limiter<K> {
    pub fn new(rate: u64, burst: u64) -> Self {
        Self { rate, burst: burst.max(1), start: Instant::now(), buckets: Mutex::new(HashMap::new()) }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn allow(&self, key: &K) -> bool {
        self.allow_at(key, self.now_ms())
    }

    pub fn allow_at(&self, key: &K, now_ms: u64) -> bool {
        if self.rate == 0 {
            return true;
        }
        let cap = self.burst.saturating_mul(MILLI);
        let refill = |(tokens, last): (u64, u64)| {
            tokens.saturating_add(now_ms.saturating_sub(last).saturating_mul(self.rate)).min(cap)
        };
        let Ok(mut m) = self.buckets.lock() else { return false };
        if !m.contains_key(key) && m.len() >= MAX_KEYS {
            m.retain(|_, b| refill(*b) < cap);
            if m.len() >= MAX_KEYS {
                return false;
            }
        }
        let b = m.entry(key.clone()).or_insert((cap, now_ms));
        let tokens = refill(*b);
        if tokens < MILLI {
            *b = (tokens, now_ms);
            return false;
        }
        *b = (tokens - MILLI, now_ms);
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills_at_rate_and_caps_at_burst() {
        let l = Limiter::new(2, 3);
        assert!((0..3).all(|_| l.allow_at(&1u8, 0)));
        assert!(!l.allow_at(&1u8, 0));
        assert!(!l.allow_at(&1u8, 499));
        assert!(l.allow_at(&1u8, 500));
        assert!(l.allow_at(&2u8, 500), "keys are independent");
        assert!((0..3).all(|_| l.allow_at(&1u8, 1_000_000)));
        assert!(!l.allow_at(&1u8, 1_000_000));
        assert!(Limiter::new(0, 0).allow_at(&1u8, 0), "rate 0 disables limiting");
    }

    #[test]
    fn full_table_evicts_only_full_buckets() {
        let l = Limiter::new(1, 1);
        {
            let mut m = l.buckets.lock().unwrap();
            for k in 0..MAX_KEYS as u64 {
                m.insert(k, (0, 0));
            }
        }
        assert!(!l.allow_at(&u64::MAX, 0), "table full of active keys rejects a new key");
        assert!(l.allow_at(&u64::MAX, 2000), "after refill, full buckets are evicted");
        assert_eq!(l.buckets.lock().unwrap().len(), 1);
    }
}
