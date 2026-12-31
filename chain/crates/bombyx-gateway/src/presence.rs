use std::collections::BTreeMap;
use std::sync::Mutex;

use bombyx_crypto::Address;
use bombyx_primitives::Hash48;

pub const HEARTBEAT_TTL_SECS: u64 = 90;
pub const MAX_PROVIDERS: usize = 4096;
pub const MAX_UNKNOWN_PROVIDERS: usize = 256;
pub const MAX_WORKERS: u32 = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Beat {
    pub workers: u32,
    pub idle: u32,
    pub models: Option<Vec<Hash48>>,
    pub supports_forbid_plain: bool,
    pub last_seen: u64,
    pub known: bool,
}

impl Beat {
    pub fn serves(&self, manifest: &Hash48) -> bool {
        self.models.as_ref().is_none_or(|m| m.contains(manifest))
    }
}

#[derive(Default)]
pub struct Presence(Mutex<BTreeMap<Address, Beat>>);

fn live(b: &Beat, now: u64) -> bool {
    b.last_seen.saturating_add(HEARTBEAT_TTL_SECS) > now
}

impl Presence {
    #[allow(clippy::too_many_arguments)]
    pub fn beat(&self, who: Address, workers: u32, idle: u32, models: Option<Vec<Hash48>>, supports_forbid_plain: bool, known: bool, now: u64) -> Result<(), String> {
        if workers == 0 || workers > MAX_WORKERS || idle > workers {
            return Err(format!("need 1 <= workers <= {MAX_WORKERS} and idle <= workers"));
        }
        let mut m = self.0.lock().map_err(|_| "presence lock poisoned")?;
        if !known && !m.contains_key(&who) {
            let unknown_live = m.values().filter(|b| !b.known && live(b, now)).count();
            if unknown_live >= MAX_UNKNOWN_PROVIDERS {
                m.retain(|_, b| live(b, now));
                if m.values().filter(|b| !b.known).count() >= MAX_UNKNOWN_PROVIDERS {
                    return Err("provider registry is full for unverified providers".into());
                }
            }
        }
        if !m.contains_key(&who) && m.len() >= MAX_PROVIDERS {
            m.retain(|_, b| live(b, now));
            if m.len() >= MAX_PROVIDERS {
                let victim = if known { m.iter().filter(|(_, b)| !b.known).min_by_key(|(_, b)| b.last_seen).map(|(a, _)| *a) } else { None };
                match victim {
                    Some(v) => {
                        m.remove(&v);
                    }
                    None => return Err("provider registry is full".into()),
                }
            }
        }
        m.insert(who, Beat { workers, idle, models, supports_forbid_plain, last_seen: now, known });
        Ok(())
    }

    pub fn live(&self, now: u64) -> Vec<(Address, Beat)> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.iter().filter(|(_, b)| live(b, now)).map(|(a, b)| (*a, b.clone())).collect()
    }

    pub fn serves(&self, who: &Address, manifest: &Hash48, now: u64) -> Option<bool> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.get(who).filter(|b| live(b, now)).map(|b| b.serves(manifest))
    }

    pub fn supports_forbid_plain(&self, who: &Address, now: u64) -> Option<bool> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.get(who).filter(|b| live(b, now)).map(|b| b.supports_forbid_plain)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use bombyx_primitives::Hash32;

    fn a(i: u32) -> Address {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&i.to_be_bytes());
        Address(Hash32(b))
    }

    #[test]
    fn expiry_and_bounds() {
        let p = Presence::default();
        assert!(p.beat(a(1), 0, 0, None, true, false, 100).is_err());
        assert!(p.beat(a(1), 2, 3, None, true, false, 100).is_err());
        assert!(p.beat(a(1), MAX_WORKERS + 1, 0, None, true, false, 100).is_err());
        p.beat(a(1), 4, 1, None, false, false, 100).unwrap();
        assert_eq!(p.supports_forbid_plain(&a(1), 100), Some(false));
        assert_eq!(
            p.live(100 + HEARTBEAT_TTL_SECS - 1),
            vec![(a(1), Beat { workers: 4, idle: 1, models: None, supports_forbid_plain: false, last_seen: 100, known: false })]
        );
        assert!(p.live(100 + HEARTBEAT_TTL_SECS).is_empty());
        assert_eq!(p.supports_forbid_plain(&a(1), 100 + HEARTBEAT_TTL_SECS), None);
        p.beat(a(1), 4, 4, None, true, false, 150).unwrap();
        assert_eq!(p.live(200)[0].1.idle, 4);
        assert_eq!(p.supports_forbid_plain(&a(1), 200), Some(true));
    }

    #[test]
    fn declared_models_limit_what_a_provider_serves() {
        let p = Presence::default();
        let (m2, m4) = (Hash48([2; 48]), Hash48([4; 48]));
        assert_eq!(p.serves(&a(1), &m2, 100), None);
        p.beat(a(1), 1, 1, Some(vec![m2]), true, false, 100).unwrap();
        assert_eq!((p.serves(&a(1), &m2, 100), p.serves(&a(1), &m4, 100)), (Some(true), Some(false)));
        p.beat(a(2), 1, 1, None, true, false, 100).unwrap();
        assert_eq!(p.serves(&a(2), &m4, 100), Some(true));
        assert_eq!(p.serves(&a(1), &m2, 100 + HEARTBEAT_TTL_SECS), None);
    }

    #[test]
    fn full_registry_evicts_expired_then_refuses() {
        let p = Presence::default();
        p.beat(a(0), 1, 1, None, true, true, 0).unwrap();
        p.beat(a(1), 1, 1, None, true, false, 0).unwrap();
        for i in 2..=u32::try_from(MAX_UNKNOWN_PROVIDERS).unwrap() {
            p.beat(a(i), 1, 1, None, true, false, 1).unwrap();
        }
        // Unverified providers are capped at MAX_UNKNOWN_PROVIDERS so free keys cannot fill the registry.
        assert!(p.beat(a(u32::MAX), 1, 1, None, true, false, 10).is_err());
        for i in (u32::try_from(MAX_UNKNOWN_PROVIDERS).unwrap() + 1)..u32::try_from(MAX_PROVIDERS).unwrap() {
            p.beat(a(i), 1, 1, None, true, true, 1).unwrap();
        }
        p.beat(a(0), 1, 0, None, true, true, 10).unwrap();
        p.beat(a(u32::MAX - 1), 1, 1, None, true, true, 10).unwrap();
        let now = p.live(10);
        assert_eq!(now.len(), MAX_PROVIDERS);
        assert!(now.iter().all(|(x, _)| *x != a(1)));
        let q = Presence::default();
        for i in 0..u32::try_from(MAX_PROVIDERS).unwrap() {
            q.beat(a(i), 1, 1, None, true, true, 0).unwrap();
        }
        assert!(q.beat(a(u32::MAX), 1, 1, None, true, true, 10).is_err());
        p.beat(a(u32::MAX), 1, 1, None, true, false, HEARTBEAT_TTL_SECS + 5).unwrap();
        assert_eq!(p.live(HEARTBEAT_TTL_SECS + 5).len(), 3);
    }
}
