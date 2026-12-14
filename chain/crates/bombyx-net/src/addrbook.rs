use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Instant;

use bombyx_tx::codec::{DecodeError, Reader, Writer};

use crate::message::{NetAddr, ip16};

pub const NEW_MAX: usize = 4096;
pub const TRIED_MAX: usize = 1024;
pub const NEW_PER_SOURCE: usize = 512;
pub const MAX_ATTEMPTS: u32 = 10;
const FUTURE_SLACK: u64 = 600;
const FUTURE_PENALTY: u64 = 5 * 86_400;
pub const STALE_SECS: u64 = 30 * 86_400;
const BACKOFF_BASE: u64 = 60;
const BACKOFF_MAX: u64 = 3_600;
pub const PROTECT_BLOCK: usize = 4;
pub const PROTECT_OLDEST: usize = 4;

const FILE_MAGIC: &[u8; 4] = b"BXAB";
const FILE_VERSION: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Group {
    V4([u8; 2]),
    V6([u8; 4]),
    Local(SocketAddr),
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

pub fn is_routable(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_unspecified()
                || v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 198 && (o[1] & 0xfe) == 18))
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_unspecified()
                || v.is_loopback()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
    }
}

pub fn group_of(a: SocketAddr) -> Group {
    let a = canonical(a);
    if !is_routable(a.ip()) {
        return Group::Local(a);
    }
    match a.ip() {
        IpAddr::V4(v) => {
            let o = v.octets();
            Group::V4([o[0], o[1]])
        }
        IpAddr::V6(v) => {
            let o = v.octets();
            Group::V6([o[0], o[1], o[2], o[3]])
        }
    }
}

pub fn source_group(ip: IpAddr) -> Group {
    group_of(SocketAddr::new(ip, 0))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    seen: u64,
    source: IpAddr,
    tried: bool,
    attempts: u32,
    last_try: u64,
    last_ok: u64,
}

#[derive(Debug)]
pub struct AddrBook {
    entries: HashMap<SocketAddr, Entry>,
    new_per_source: HashMap<Group, usize>,
    n_tried: usize,
    allow_private: bool,
    dirty: bool,
}

impl AddrBook {
    pub fn new(allow_private: bool) -> Self {
        Self { entries: HashMap::new(), new_per_source: HashMap::new(), n_tried: 0, allow_private, dirty: false }
    }

    pub fn len_new(&self) -> usize {
        self.entries.len() - self.n_tried
    }

    pub fn len_tried(&self) -> usize {
        self.n_tried
    }

    pub fn contains(&self, a: SocketAddr) -> bool {
        self.entries.contains_key(&canonical(a))
    }

    pub fn is_tried(&self, a: SocketAddr) -> bool {
        self.entries.get(&canonical(a)).is_some_and(|e| e.tried)
    }

    pub fn acceptable(&self, a: SocketAddr) -> bool {
        let ip = a.ip().to_canonical();
        a.port() != 0 && !ip.is_unspecified() && !ip.is_multicast() && (self.allow_private || is_routable(ip))
    }

    fn remove_entry(&mut self, a: &SocketAddr) {
        if let Some(e) = self.entries.remove(a) {
            if e.tried {
                self.n_tried -= 1;
            } else if let Some(n) = self.new_per_source.get_mut(&source_group(e.source)) {
                *n -= 1;
                if *n == 0 {
                    self.new_per_source.remove(&source_group(e.source));
                }
            }
            self.dirty = true;
        }
    }

    fn evict_new_from(&mut self, g: Group) {
        let victim = self
            .entries
            .iter()
            .filter(|(_, e)| !e.tried && source_group(e.source) == g)
            .min_by_key(|(a, e)| (e.seen, **a))
            .map(|(a, _)| *a);
        if let Some(a) = victim {
            self.remove_entry(&a);
        }
    }

    pub fn add(&mut self, a: SocketAddr, seen: u64, source: IpAddr, now: u64) -> bool {
        let a = canonical(a);
        if !self.acceptable(a) {
            return false;
        }
        self.add_unchecked(a, seen, source.to_canonical(), now)
    }

    pub fn add_seed(&mut self, a: SocketAddr, now: u64) -> bool {
        let a = canonical(a);
        let ip = a.ip();
        if a.port() == 0 || ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        self.add_unchecked(a, now, IpAddr::V6(Ipv6Addr::UNSPECIFIED), now)
    }

    fn add_unchecked(&mut self, a: SocketAddr, seen: u64, source: IpAddr, now: u64) -> bool {
        let seen = if seen > now.saturating_add(FUTURE_SLACK) { now.saturating_sub(FUTURE_PENALTY) } else { seen };
        if now.saturating_sub(seen) > STALE_SECS {
            return false;
        }
        if let Some(e) = self.entries.get_mut(&a) {
            if seen > e.seen {
                e.seen = seen;
                self.dirty = true;
            }
            return false;
        }
        let g = source_group(source);
        if self.new_per_source.get(&g).copied().unwrap_or(0) >= NEW_PER_SOURCE {
            self.evict_new_from(g);
        } else if self.len_new() >= NEW_MAX {
            let big = self.new_per_source.iter().max_by_key(|(k, n)| (**n, Reverse(**k))).map(|(k, _)| *k);
            if let Some(big) = big {
                self.evict_new_from(big);
            }
        }
        self.entries.insert(a, Entry { seen, source, tried: false, attempts: 0, last_try: 0, last_ok: 0 });
        *self.new_per_source.entry(g).or_insert(0) += 1;
        self.dirty = true;
        true
    }

    pub fn good(&mut self, a: SocketAddr, now: u64) {
        let a = canonical(a);
        if !self.entries.contains_key(&a) {
            if !self.acceptable(a) {
                return;
            }
            self.add_unchecked(a, now, a.ip(), now);
        }
        let was_tried = self.entries.get(&a).is_some_and(|e| e.tried);
        if !was_tried {
            let src = match self.entries.get(&a) {
                Some(e) => e.source,
                None => return,
            };
            if let Some(n) = self.new_per_source.get_mut(&source_group(src)) {
                *n -= 1;
                if *n == 0 {
                    self.new_per_source.remove(&source_group(src));
                }
            }
            if self.n_tried >= TRIED_MAX {
                let victim = self.entries.iter().filter(|(_, e)| e.tried).min_by_key(|(k, e)| (e.last_ok, **k)).map(|(k, _)| *k);
                if let Some(v) = victim {
                    self.remove_entry(&v);
                }
            }
            self.n_tried += 1;
        }
        if let Some(e) = self.entries.get_mut(&a) {
            e.tried = true;
            e.attempts = 0;
            e.last_ok = now;
            e.seen = now;
        }
        self.dirty = true;
    }

    pub fn attempt(&mut self, a: SocketAddr, now: u64) {
        if let Some(e) = self.entries.get_mut(&canonical(a)) {
            e.last_try = now;
            self.dirty = true;
        }
    }

    pub fn failed(&mut self, a: SocketAddr) {
        let a = canonical(a);
        let drop = match self.entries.get_mut(&a) {
            Some(e) => {
                e.attempts = e.attempts.saturating_add(1);
                e.attempts >= MAX_ATTEMPTS
            }
            None => false,
        };
        if drop {
            self.remove_entry(&a);
        }
        self.dirty = true;
    }

    pub fn remove(&mut self, a: SocketAddr) {
        self.remove_entry(&canonical(a));
    }

    fn cooled(e: &Entry, now: u64) -> bool {
        if e.last_try == 0 {
            return true;
        }
        let wait = BACKOFF_BASE.checked_shl(e.attempts).unwrap_or(BACKOFF_MAX).min(BACKOFF_MAX);
        now >= e.last_try.saturating_add(wait)
    }

    pub fn select(&self, now: u64, rnd: u64, skip: impl Fn(SocketAddr, Group) -> bool) -> Option<SocketAddr> {
        let (mut tried, mut new) = (Vec::new(), Vec::new());
        for (a, e) in &self.entries {
            if Self::cooled(e, now) && !skip(*a, group_of(*a)) {
                if e.tried { tried.push(*a) } else { new.push(*a) }
            }
        }
        tried.sort_unstable();
        new.sort_unstable();
        let pool = match (tried.is_empty(), new.is_empty()) {
            (true, true) => return None,
            (false, true) => tried,
            (true, false) => new,
            (false, false) => if rnd & 1 == 0 { tried } else { new },
        };
        let i = usize::try_from((rnd >> 1) % pool.len() as u64).unwrap_or(0);
        pool.get(i).copied()
    }

    pub fn sample(&self, max: usize, mut rnd: impl FnMut() -> u64) -> Vec<NetAddr> {
        let mut v: Vec<NetAddr> = self
            .entries
            .iter()
            .filter(|(a, _)| self.acceptable(**a))
            .map(|(a, e)| NetAddr { addr: *a, seen: e.seen })
            .collect();
        v.sort_unstable_by_key(|n| n.addr);
        let take = max.min(v.len());
        for i in 0..take {
            let span = (v.len() - i) as u64;
            let j = i + usize::try_from(rnd() % span).unwrap_or(0);
            v.swap(i, j);
        }
        v.truncate(take);
        v
    }

    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(FILE_MAGIC).u8(FILE_VERSION).u32(u32::try_from(self.entries.len()).unwrap_or(0));
        let mut items: Vec<_> = self.entries.iter().collect();
        items.sort_unstable_by_key(|(a, _)| **a);
        for (a, e) in items {
            w.raw(&ip16(a.ip())).u16(a.port()).u64(e.seen).raw(&ip16(e.source));
            w.u8(u8::from(e.tried)).u32(e.attempts).u64(e.last_try).u64(e.last_ok);
        }
        w.into_bytes()
    }

    pub fn decode(buf: &[u8], allow_private: bool, now: u64) -> Result<Self, DecodeError> {
        let mut r = Reader::new(buf);
        if &r.fixed::<4>()? != FILE_MAGIC || r.u8()? != FILE_VERSION {
            return Err(DecodeError::Invalid("address book header"));
        }
        let n = usize::try_from(r.u32()?).map_err(|_| DecodeError::Invalid("address book count"))?;
        if n > NEW_MAX + TRIED_MAX {
            return Err(DecodeError::TooLong { what: "address book", got: n, max: NEW_MAX + TRIED_MAX });
        }
        let mut raw = Vec::with_capacity(n);
        for _ in 0..n {
            let ip = Ipv6Addr::from(r.fixed::<16>()?).to_canonical();
            let a = SocketAddr::new(ip, r.u16()?);
            let seen = r.u64()?;
            let source = Ipv6Addr::from(r.fixed::<16>()?).to_canonical();
            let tried = match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(DecodeError::Invalid("address book tried flag")),
            };
            raw.push((a, Entry { seen, source, tried, attempts: r.u32()?, last_try: r.u64()?, last_ok: r.u64()? }));
        }
        r.finish()?;
        let mut b = Self::new(allow_private);
        raw.sort_by_key(|(_, e)| !e.tried);
        for (a, e) in raw {
            let fresh = if e.source.is_unspecified() { b.add_seed(a, now) } else { b.add(a, e.seen.min(now), e.source, now) };
            if !fresh {
                continue;
            }
            if e.tried && b.n_tried < TRIED_MAX {
                b.good(a, e.last_ok);
            }
            if let Some(x) = b.entries.get_mut(&a) {
                x.seen = e.seen.min(now);
                x.attempts = e.attempts.min(MAX_ATTEMPTS - 1);
                x.last_try = 0;
            }
        }
        b.dirty = false;
        Ok(b)
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, self.encode())?;
        std::fs::rename(tmp, path)
    }

    pub fn load(path: &Path, allow_private: bool, now: u64) -> std::io::Result<Self> {
        match std::fs::read(path) {
            Ok(b) => Self::decode(&b, allow_private, now).map_err(|e| std::io::Error::other(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new(allow_private)),
            Err(e) => Err(e),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EvictCand {
    pub id: u64,
    pub group: Group,
    pub connected_at: Instant,
    pub last_block: Option<Instant>,
}

pub fn select_eviction(cands: &[EvictCand]) -> Option<u64> {
    let mut protected = HashSet::new();
    let mut by_block: Vec<&EvictCand> = cands.iter().filter(|c| c.last_block.is_some()).collect();
    by_block.sort_by_key(|c| (Reverse(c.last_block), c.id));
    protected.extend(by_block.iter().take(PROTECT_BLOCK).map(|c| c.id));
    let mut by_age: Vec<&EvictCand> = cands.iter().filter(|c| !protected.contains(&c.id)).collect();
    by_age.sort_by_key(|c| (c.connected_at, c.id));
    protected.extend(by_age.iter().take(PROTECT_OLDEST).map(|c| c.id));

    let rest: Vec<&EvictCand> = cands.iter().filter(|c| !protected.contains(&c.id)).collect();
    let mut groups: HashMap<Group, Vec<&EvictCand>> = HashMap::new();
    for c in rest {
        groups.entry(c.group).or_default().push(c);
    }
    let youngest = |v: &Vec<&EvictCand>| v.iter().map(|c| (c.connected_at, c.id)).max();
    let worst = groups.values().max_by_key(|v| (v.len(), youngest(v)))?;
    worst.iter().max_by_key(|c| (c.connected_at, c.id)).map(|c| c.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const NOW: u64 = 1_800_000_000;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn routability_and_groups() {
        for s in ["10.1.2.3", "127.0.0.1", "192.168.0.1", "172.16.5.5", "169.254.1.1", "100.64.0.1", "198.18.0.1",
                  "203.0.113.1", "0.1.2.3", "240.0.0.1", "255.255.255.255", "224.0.0.1", "::1", "fe80::1", "fd00::1", "2001:db8::1", "::"] {
            assert!(!is_routable(ip(s)), "{s}");
        }
        for s in ["8.8.8.8", "1.2.3.4", "100.128.0.1", "2a00:1450::1", "::ffff:8.8.4.4"] {
            assert!(is_routable(ip(s)), "{s}");
        }
        assert_eq!(group_of(sa("8.8.1.1:1")), group_of(sa("8.8.200.9:2")));
        assert_ne!(group_of(sa("8.8.1.1:1")), group_of(sa("8.9.1.1:1")));
        assert_eq!(group_of(sa("[::ffff:8.8.1.1]:1")), Group::V4([8, 8]));
        assert_eq!(group_of(sa("[2a00:1450:4001::1]:1")), Group::V6([0x2a, 0, 0x14, 0x50]));
        assert_ne!(group_of(sa("127.0.0.1:1")), group_of(sa("127.0.0.1:2")));
        assert_eq!(source_group(ip("127.0.0.1")), group_of(sa("127.0.0.1:0")));
    }

    #[test]
    fn add_filters_and_clamps() {
        let mut b = AddrBook::new(false);
        let src = ip("9.9.9.9");
        assert!(!b.add(sa("127.0.0.1:1"), NOW, src, NOW), "loopback rejected");
        assert!(!b.add(sa("8.8.8.8:0"), NOW, src, NOW), "port 0 rejected");
        assert!(!b.add(sa("8.8.8.8:1"), NOW - STALE_SECS - 1, src, NOW), "stale rejected");
        assert!(b.add(sa("8.8.8.8:1"), NOW + 10_000, src, NOW));
        assert!(!b.add(sa("8.8.8.8:1"), NOW, src, NOW), "duplicate");
        assert_eq!(b.len_new(), 1);
        let s = b.sample(10, || 0);
        assert_eq!(s[0].seen, NOW);
        let mut p = AddrBook::new(true);
        assert!(p.add(sa("127.0.0.1:1"), NOW, src, NOW), "allow_private accepts loopback");
        assert!(!p.add(sa("0.0.0.0:1"), NOW, src, NOW) && !p.add(sa("224.0.0.1:1"), NOW, src, NOW));
        assert!(b.add_seed(sa("10.0.0.1:18444"), NOW));
        assert_eq!(b.sample(10, || 0).len(), 1);
    }

    #[test]
    fn eclipse_single_source_is_capped() {
        let mut b = AddrBook::new(false);
        let honest: Vec<SocketAddr> = (0..20u16).map(|i| SocketAddr::new(ip(&format!("8.{}.0.1", i)), 18444)).collect();
        for a in &honest {
            b.add(*a, NOW, ip("1.1.1.1"), NOW);
        }
        for i in 0..20_000u32 {
            let a = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::from(0x5000_0000 + i)), 18444);
            b.add(a, NOW, ip("66.66.1.1"), NOW);
        }
        assert_eq!(b.len_new(), 20 + NEW_PER_SOURCE);
        assert!(honest.iter().all(|a| b.contains(*a)));
        for s in 0..60u32 {
            for i in 0..70u32 {
                let a = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::from(0x6000_0000 + s * 1000 + i)), 1);
                b.add(a, NOW, IpAddr::V4(std::net::Ipv4Addr::from(0x7000_0000 + (s << 16))), NOW);
            }
        }
        assert_eq!(b.len_new(), NEW_MAX);
        assert!(honest.iter().all(|a| b.contains(*a)), "smallest source group is not evicted");
    }

    #[test]
    fn tried_lifecycle_and_backoff() {
        let mut b = AddrBook::new(false);
        let a = sa("8.8.8.8:1");
        b.add(a, NOW, ip("1.1.1.1"), NOW);
        assert_eq!(b.select(NOW, 0, |_, _| false), Some(a));
        b.attempt(a, NOW);
        b.failed(a);
        assert_eq!(b.select(NOW + 60, 0, |_, _| false), None, "120 s cooldown after one failure");
        assert_eq!(b.select(NOW + 120, 0, |_, _| false), Some(a));
        b.good(a, NOW + 120);
        assert!(b.is_tried(a));
        assert_eq!((b.len_new(), b.len_tried()), (0, 1));
        assert_eq!(b.select(NOW + 10_000, 0, |_, g| g == Group::V4([8, 8])), None);
        for _ in 0..MAX_ATTEMPTS {
            b.failed(a);
        }
        assert!(!b.contains(a));
        assert_eq!(b.len_tried(), 0);
        b.good(sa("9.9.9.9:2"), NOW);
        assert!(b.is_tried(sa("9.9.9.9:2")));
    }

    #[test]
    fn select_mixes_tried_and_new() {
        let mut b = AddrBook::new(false);
        b.add(sa("8.8.8.8:1"), NOW, ip("1.1.1.1"), NOW);
        b.add(sa("9.9.9.9:1"), NOW, ip("1.1.1.1"), NOW);
        b.good(sa("9.9.9.9:1"), NOW);
        assert_eq!(b.select(NOW + 3_600, 0, |_, _| false), Some(sa("9.9.9.9:1")));
        assert_eq!(b.select(NOW + 3_600, 1, |_, _| false), Some(sa("8.8.8.8:1")));
    }

    #[test]
    fn sample_bounded_and_random() {
        let mut b = AddrBook::new(false);
        for i in 0..50u32 {
            b.add(SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::from(0x0800_0000 + (i << 16))), 1), NOW, ip("1.1.1.1"), NOW);
        }
        let mut x = 7u64;
        let s = b.sample(20, || {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            x >> 11
        });
        assert_eq!(s.len(), 20);
        let uniq: HashSet<_> = s.iter().map(|n| n.addr).collect();
        assert_eq!(uniq.len(), 20);
        assert_eq!(b.sample(1000, || 0).len(), 50);
    }

    #[test]
    fn persistence_roundtrip_and_rejects_garbage() {
        let mut b = AddrBook::new(false);
        b.add(sa("8.8.8.8:1"), NOW - 5, ip("1.1.1.1"), NOW);
        b.add(sa("[2a00::1]:2"), NOW, ip("1.1.1.1"), NOW);
        b.good(sa("9.9.9.9:3"), NOW);
        b.add_seed(sa("10.0.0.1:4"), NOW);
        b.attempt(sa("8.8.8.8:1"), NOW);
        b.failed(sa("8.8.8.8:1"));
        let enc = b.encode();
        let d = AddrBook::decode(&enc, false, NOW).unwrap();
        assert!(d.select(NOW, 1, |_, _| false).is_some(), "cooldown reset after restart");
        assert_eq!((d.len_new(), d.len_tried()), (3, 1));
        assert!(AddrBook::decode(b"XXXX", false, NOW).is_err());
        assert!(AddrBook::decode(&enc[..enc.len() - 1], false, NOW).is_err());
        let mut t = enc.clone();
        t.push(0);
        assert!(AddrBook::decode(&t, false, NOW).is_err());
        let mut big = b"BXAB\x01".to_vec();
        big.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(AddrBook::decode(&big, false, NOW).is_err());
        let mut p = AddrBook::new(true);
        p.add(sa("127.0.0.1:5"), NOW, ip("127.0.0.1"), NOW);
        assert_eq!(AddrBook::decode(&p.encode(), false, NOW).unwrap().len_new(), 0);
    }

    #[test]
    fn eviction_policy() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let c = |id: u64, g: [u8; 2], conn: u64, blk: Option<u64>| EvictCand {
            id,
            group: Group::V4(g),
            connected_at: at(conn),
            last_block: blk.map(at),
        };
        let mut v = vec![
            c(1, [1, 1], 1, None),
            c(2, [1, 2], 2, None),
            c(3, [1, 3], 3, None),
            c(4, [1, 4], 4, None),
            c(5, [9, 9], 50, Some(60)),
            c(6, [6, 6], 10, None),
            c(7, [6, 6], 11, None),
            c(8, [6, 6], 12, None),
            c(9, [7, 7], 20, None),
        ];
        assert_eq!(select_eviction(&v), Some(8));
        v.push(c(10, [6, 6], 30, None));
        assert_eq!(select_eviction(&v), Some(10));
        assert_eq!(select_eviction(&v[..4]), None);
    }
}
