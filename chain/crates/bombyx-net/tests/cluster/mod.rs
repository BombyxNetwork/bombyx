#![allow(dead_code, clippy::unwrap_used)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bombyx_chain::guard::VoteGuard;
use bombyx_chain::testkit;
use bombyx_chain::{Chain, MinedOutcome};
use bombyx_consensus::{ConsensusParams, DevHashWork, MEntry, SignedTBlock, participation_slot};
use bombyx_crypto::{Address, Keypair, SpendPolicy, VoteKeypair};
use bombyx_net::{BlockRef, Config, Info, NodeHandle, Voter, start_with};
use bombyx_primitives::Hash48;

pub struct Link {
    up: AtomicBool,
    delay_ms: AtomicU64,
    conns: Mutex<Vec<TcpStream>>,
}

impl Link {
    fn new() -> Arc<Self> {
        Arc::new(Self { up: AtomicBool::new(true), delay_ms: AtomicU64::new(0), conns: Mutex::new(vec![]) })
    }

    pub fn set_up(&self, up: bool) {
        self.up.store(up, Ordering::SeqCst);
        if !up {
            for s in self.conns.lock().unwrap().drain(..) {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }

    pub fn set_delay(&self, d: Duration) {
        self.delay_ms.store(u64::try_from(d.as_millis()).unwrap_or(u64::MAX), Ordering::SeqCst);
    }
}

fn relay(target: SocketAddr, link: Arc<Link>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for inbound in l.incoming() {
            let Ok(a) = inbound else { continue };
            if !link.up.load(Ordering::SeqCst) {
                continue;
            }
            let Ok(b) = TcpStream::connect(target) else { continue };
            let _ = a.set_nodelay(true);
            let _ = b.set_nodelay(true);
            {
                let mut conns = link.conns.lock().unwrap();
                conns.retain(|s| s.peer_addr().is_ok());
                conns.push(a.try_clone().unwrap());
                conns.push(b.try_clone().unwrap());
            }
            if !link.up.load(Ordering::SeqCst) {
                link.set_up(false);
                continue;
            }
            pipe(a.try_clone().unwrap(), b.try_clone().unwrap(), link.clone());
            pipe(b, a, link.clone());
        }
    });
    addr
}

fn pipe(mut from: TcpStream, mut to: TcpStream, link: Arc<Link>) {
    let (tx, rx) = mpsc::channel::<(Instant, Vec<u8>)>();
    let closer = to.try_clone().unwrap();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match from.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let due = Instant::now() + Duration::from_millis(link.delay_ms.load(Ordering::SeqCst));
                    if tx.send((due, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = from.shutdown(Shutdown::Both);
    });
    std::thread::spawn(move || {
        for (due, bytes) in rx {
            std::thread::sleep(due.saturating_duration_since(Instant::now()));
            if to.write_all(&bytes).is_err() {
                break;
            }
        }
        let _ = closer.shutdown(Shutdown::Both);
    });
}

pub fn params(seats: u64) -> ConsensusParams {
    let mut p = testkit::params();
    p.asert.spacing_secs = 2;
    p.coinbase_maturity = 40;
    p.ledger.epoch_len = 2;
    p.ledger.committee_size = seats;
    p.ledger.final_threshold = 2 * seats / 3 + 1;
    p.ledger.relaxed_threshold = (3 * seats).div_ceil(5);
    p.ledger.relaxed_depth = 24;
    p.ledger.final_depth = 80;
    p
}

pub fn payee() -> Address {
    SpendPolicy::MlDsa65(Keypair::from_seed(&[7; 32]).public_key().clone()).address()
}

pub struct Member {
    pub key: Hash48,
    pub addr: SocketAddr,
    node: Option<NodeHandle>,
    seed: [u8; 32],
    connect: Vec<SocketAddr>,
}

pub struct Cluster {
    pub params: ConsensusParams,
    pub members: Vec<Member>,
    links: HashMap<(usize, usize), Arc<Link>>,
    pub mined_by: HashMap<Hash48, usize>,
    finals: HashMap<u64, (Hash48, usize)>,
    pub conflicts: Vec<String>,
    turn: usize,
    groups: Option<Vec<usize>>,
    pub mine_failed: usize,
    pub slow_relay: usize,
    shares: Vec<u64>,
    credit: Vec<i128>,
    started: Instant,
    pub samples: Vec<Sample>,
    disk: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub at: Duration,
    pub node: usize,
    pub height: u64,
    pub mining: u64,
    pub fin: u64,
}

#[derive(Debug)]
pub struct Recovery {
    pub stalled: bool,
    pub after: Option<Duration>,
    pub mined: Option<u64>,
}

pub fn wait(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timeout waiting for {what}");
}

impl Cluster {
    pub fn start(n: usize, params: ConsensusParams) -> Self {
        Self::start_in(n, params, None)
    }

    pub fn start_on_disk(n: usize, params: ConsensusParams, label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("bombyx-cluster-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self::start_in(n, params, Some(dir))
    }

    fn start_in(n: usize, params: ConsensusParams, disk: Option<PathBuf>) -> Self {
        let mut c = Self {
            params,
            members: vec![],
            links: HashMap::new(),
            mined_by: HashMap::new(),
            finals: HashMap::new(),
            conflicts: vec![],
            turn: 0,
            groups: None,
            mine_failed: 0,
            slow_relay: 0,
            shares: vec![],
            credit: vec![],
            started: Instant::now(),
            samples: vec![],
            disk,
        };
        for _ in 0..n {
            c.spawn();
        }
        let want = n - 1;
        wait("full mesh", 30, || c.live().all(|i| c.node(i).info().unwrap().peers >= want));
        c
    }

    fn spawn(&mut self) -> usize {
        let i = self.members.len();
        let live: Vec<usize> = self.live().collect();
        let connect = live
            .into_iter()
            .map(|j| {
                let link = Link::new();
                self.links.insert((j, i), link.clone());
                relay(self.members[j].addr, link)
            })
            .collect();
        let seed = [u8::try_from(0x40 + i).unwrap(); 32];
        let key = VoteKeypair::from_seed(&seed).public_key().key_id();
        let addr = "127.0.0.1:0".parse().unwrap();
        self.members.push(Member { key, addr, node: None, seed, connect });
        self.launch(i);
        self.shares.push(1);
        self.credit.push(0);
        i
    }

    fn launch(&mut self, i: usize) {
        let m = &self.members[i];
        let kp = VoteKeypair::from_seed(&m.seed);
        let (chain, guard) = match &self.disk {
            Some(dir) => {
                let chain = Chain::open(&dir.join(format!("n{i}.redb")), self.params.clone(), Box::new(DevHashWork)).unwrap();
                let guard = VoteGuard::open(&dir.join(format!("n{i}.guard.redb")), &chain).unwrap();
                (chain, guard)
            }
            None => (
                Chain::open_in_memory(self.params.clone(), Box::new(DevHashWork)).unwrap(),
                VoteGuard::open_in_memory(&testkit::chain_with(self.params.clone())).unwrap(),
            ),
        };
        let verbose = std::env::var_os("NETTEST_VERBOSE").is_some();
        let cfg = Config { listen: Some(m.addr), connect: m.connect.clone(), max_outbound: 0, allow_private: true, verbose, ..Config::default() };
        let node = start_with(chain, cfg, Some(Voter { keys: vec![kp], guard })).unwrap();
        self.members[i].addr = node.local_addr().unwrap();
        self.members[i].node = Some(node);
    }

    pub fn restart(&mut self, i: usize) {
        assert!(self.disk.is_some(), "restart needs a cluster on disk");
        assert!(self.members[i].node.is_none(), "stop the node first");
        self.launch(i);
    }

    pub fn join(&mut self, n: usize) -> Vec<usize> {
        let added: Vec<usize> = (0..n).map(|_| self.spawn()).collect();
        let want = self.live().count() - 1;
        wait("joined nodes connect", 30, || added.iter().all(|&i| self.info(i).peers >= want));
        let h = self.info(self.live().next().unwrap()).height;
        wait("joined nodes sync", 120, || added.iter().all(|&i| self.info(i).height >= h));
        added
    }

    pub fn set_shares(&mut self, shares: &[u64]) {
        self.shares[..shares.len()].copy_from_slice(shares);
        self.credit.iter_mut().for_each(|c| *c = 0);
    }

    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    pub fn node(&self, i: usize) -> &NodeHandle {
        self.members[i].node.as_ref().unwrap()
    }

    pub fn live(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.members.len()).filter(|&i| self.members[i].node.is_some())
    }

    pub fn info(&self, i: usize) -> Info {
        self.node(i).info().unwrap()
    }

    fn link(&self, a: usize, b: usize) -> &Arc<Link> {
        &self.links[&(a.min(b), a.max(b))]
    }

    fn reachable(&self, a: usize, b: usize) -> bool {
        self.groups.as_ref().is_none_or(|g| g[a] == g[b])
    }

    pub fn partition(&mut self, groups: &[&[usize]]) {
        let mut g = vec![usize::MAX; self.members.len()];
        for (k, members) in groups.iter().enumerate() {
            for &i in *members {
                g[i] = k;
            }
        }
        for (&(a, b), link) in &self.links {
            link.set_up(g[a] == g[b] && g[a] != usize::MAX);
        }
        self.groups = Some(g);
    }

    pub fn heal(&mut self) {
        for link in self.links.values() {
            link.set_up(true);
        }
        self.groups = None;
    }

    pub fn set_delay(&self, d: Duration) {
        for link in self.links.values() {
            link.set_delay(d);
        }
    }

    pub fn stop(&mut self, i: usize) {
        if let Some(n) = self.members[i].node.take() {
            n.shutdown();
        }
    }

    pub fn mine_on(&mut self, i: usize) -> Option<MEntry> {
        let n = self.node(i);
        let Ok(t) = n.mined_template(payee()) else {
            self.mine_failed += 1;
            return None;
        };
        let mut header = t.header;
        let cert = DevHashWork::mine(&mut header, 0, u64::MAX).unwrap();
        let e = MEntry { header, coinbase: t.coinbase, vote_pk: t.vote_pk };
        if n.submit_mined(e.clone(), cert).ok() != Some(MinedOutcome::Accepted) {
            self.mine_failed += 1;
            return None;
        }
        self.mined_by.insert(e.id(), i);
        let h = e.header.height;
        let peers: Vec<usize> = self.live().filter(|&j| j != i && self.reachable(i, j)).collect();
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end && !peers.iter().all(|&j| self.node(j).mined_template(payee()).is_ok_and(|t| t.header.height > h)) {
            std::thread::sleep(Duration::from_millis(20));
        }
        if Instant::now() >= end {
            self.slow_relay += 1;
        }
        Some(e)
    }

    pub fn mine_next(&mut self) -> Option<MEntry> {
        let live: Vec<usize> = self.live().filter(|&i| self.shares[i] > 0).collect();
        let total: i128 = live.iter().map(|&i| i128::from(self.shares[i])).sum();
        for &i in &live {
            self.credit[i] += i128::from(self.shares[i]);
        }
        let i = *live.iter().max_by_key(|&&i| (self.credit[i], std::cmp::Reverse(i))).unwrap();
        self.credit[i] -= total;
        self.turn += 1;
        self.mine_on(i)
    }

    pub fn recovery(&self, node: usize, since: Duration, lag: u64) -> Recovery {
        self.recovery_when(node, since, |x| x.fin + lag < x.height)
    }

    pub fn final_mining_lag(&self, node: usize) -> Option<u64> {
        let mine: Vec<&Sample> = self.samples.iter().filter(|x| x.node == node).collect();
        let last = mine.last()?;
        let fin = mine.iter().filter(|y| y.height >= last.fin).map(|y| y.mining).min()?;
        Some(last.mining.saturating_sub(fin))
    }

    fn recovery_when(&self, node: usize, since: Duration, behind: impl Fn(&Sample) -> bool) -> Recovery {
        let s: Vec<&Sample> = self.samples.iter().filter(|x| x.node == node && x.at >= since).collect();
        let Some(stall) = s.iter().position(|x| behind(x)) else { return Recovery { stalled: false, after: None, mined: None } };
        let m0 = s.first().map_or(0, |x| x.mining);
        let back = s[stall..].iter().position(|x| !behind(x)).map(|k| s[stall + k]);
        Recovery { stalled: true, after: back.map(|x| x.at - since), mined: back.map(|x| x.mining - m0) }
    }

    pub fn longest_pause(&self, node: usize, from_height: u64) -> u64 {
        let n = self.node(node);
        let top = n.info().unwrap().height;
        let slot = |h: u64| SignedTBlock::decode(&n.block(BlockRef::Height(h)).unwrap().unwrap().bytes).unwrap().header.slot;
        let mut prev = slot(from_height.max(1));
        let mut worst = 0;
        for h in from_height.max(1) + 1..=top {
            let s = slot(h);
            worst = worst.max(s - prev);
            prev = s;
        }
        worst * self.params.ledger.slot_secs
    }

    pub fn run(&mut self, d: Duration, every: Duration) {
        let end = Instant::now() + d;
        while Instant::now() < end {
            let next = Instant::now() + every;
            self.mine_next();
            while Instant::now() < next {
                self.observe();
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }

    pub fn observe(&mut self) {
        let live: Vec<usize> = self.live().collect();
        let at = self.started.elapsed();
        for i in live {
            let x = self.node(i).info().unwrap();
            self.samples.push(Sample { at, node: i, height: x.height, mining: x.mining_height, fin: x.final_height });
            let n = self.node(i);
            let fh = x.final_height;
            if fh == 0 {
                continue;
            }
            let Some(id) = n.active_id(fh).unwrap() else { continue };
            match self.finals.get(&fh) {
                Some(&(seen, by)) if seen != id => self.conflicts.push(format!("final height {fh}: node {by} has {seen:?}, node {i} has {id:?}")),
                Some(_) => {}
                None => {
                    self.finals.insert(fh, (id, i));
                }
            }
        }
        let mut heights: Vec<(u64, Hash48)> = self.finals.iter().map(|(&h, &(id, _))| (h, id)).collect();
        heights.sort_unstable_by_key(|x| x.0);
        let mut found = vec![];
        for i in self.live() {
            let n = self.node(i);
            let fh = n.info().unwrap().final_height;
            for &(h, id) in heights.iter().rev().filter(|(h, _)| *h <= fh).take(4) {
                if n.active_id(h).unwrap() != Some(id) {
                    found.push(format!("node {i} final {fh} disagrees at height {h}"));
                }
            }
        }
        self.conflicts.extend(found);
    }

    pub fn assert_no_conflicts(&mut self) {
        self.observe();
        assert!(self.conflicts.is_empty(), "conflicting finality: {:?}", self.conflicts);
    }

    pub fn converge(&self, secs: u64) -> Info {
        let mut last = None;
        wait("all live nodes on one tip with one state root", secs, || {
            let infos: Vec<Info> = self.live().map(|i| self.info(i)).collect();
            let same = infos.windows(2).all(|w| w[0].tip == w[1].tip && w[0].state_root == w[1].state_root);
            if same {
                last = infos.into_iter().next();
            }
            same
        });
        last.unwrap()
    }

    pub fn seats(&self, by: usize) -> Vec<(u64, Option<usize>, bool)> {
        let n = self.node(by);
        let mh = n.info().unwrap().mining_height;
        (1..=mh)
            .filter_map(|m| {
                let (id, r) = n.seat(m).unwrap()?;
                let r = r?;
                Some((m, self.mined_by.get(&id).copied(), r.paid))
            })
            .collect()
    }

    pub fn assert_paid(&self, by: usize, honest: &[usize]) -> Vec<(u64, Option<usize>, bool)> {
        let seats = self.seats(by);
        let burned: Vec<u64> = seats.iter().filter(|(_, who, paid)| !paid && who.is_some_and(|w| honest.contains(&w))).map(|(m, ..)| *m).collect();
        for &m in &burned {
            for line in self.explain_seat(by, m) {
                eprintln!("NETTEST burned {m}: {line}");
            }
        }
        assert!(burned.is_empty(), "honest seats burned at mining heights {burned:?}");
        seats
    }

    pub fn explain_seat(&self, by: usize, m: u64) -> Vec<String> {
        let n = self.node(by);
        let lp = self.params.ledger;
        let l = lp.epoch_len;
        let height = n.info().unwrap().height;
        let blocks: Vec<SignedTBlock> = (1..=height).map(|h| SignedTBlock::decode(&n.block(BlockRef::Height(h)).unwrap().unwrap().bytes).unwrap()).collect();
        let mut mids: HashMap<u64, (Hash48, Hash48)> = HashMap::new();
        let mut before = Vec::new();
        let mut mh = 0;
        for b in &blocks {
            before.push(mh);
            for e in &b.mined {
                mids.insert(e.header.height, (e.id(), e.header.vote_key));
                mh = e.header.height;
            }
        }
        let key = mids[&m].1;
        let first_committee = (lp.committee_size - 1).div_ceil(l);
        let voting = |fe: u64| fe.max(first_committee);
        let holds = |j: u64| j * l >= m && j * l < m + lp.committee_size;
        let limit = m + self.params.coinbase_maturity - 4 * l;
        let mut out = vec![];
        let mut k = m.div_ceil(l);
        loop {
            let range: Vec<usize> = (0..blocks.len()).filter(|&i| before[i] / l == k).collect();
            let Some(&end) = range.iter().find(|&&i| blocks[i].mined.last().is_some_and(|e| e.header.height >= (k + 1) * l)) else { break };
            let end_mh = blocks[end].mined.last().unwrap().header.height;
            if end_mh > limit {
                break;
            }
            let range: Vec<usize> = range.into_iter().filter(|&i| i <= end).collect();
            let (first, last) = (blocks[range[0]].header.slot, blocks[end].header.slot);
            let t = participation_slot(&self.params.chain_id, &mids[&((k + 1) * l)].0, first, last);
            let js: Vec<u64> = range.iter().map(|&i| voting(blocks[i].header.final_epochs)).filter(|&j| j <= k).collect();
            if js.iter().any(|&j| holds(j)) {
                let at = range.iter().rev().find(|&&i| blocks[i].header.slot <= t).copied().unwrap();
                let jt = voting(blocks[at].header.final_epochs);
                let window: Vec<(usize, &bombyx_consensus::Vote)> = blocks.iter().enumerate().filter(|(i, _)| (k + 1..=k + 3).contains(&(before[*i] / l))).flat_map(|(i, b)| b.aux.votes.iter().map(move |v| (i, v))).filter(|(_, v)| v.link.target_slot == t).collect();
                let voted = window.iter().any(|(_, v)| v.key == key);
                let mut links: Vec<String> = vec![];
                for (i, v) in &window {
                    let who = self.members.iter().position(|x| x.key == v.key).unwrap_or(99);
                    links.push(format!("[blk{} e{} src{} tgt{:.8} by{}]", i + 1, v.link.epoch, v.link.source_slot, format!("{:?}", v.link.target), who));
                }
                let incl: Vec<u64> = blocks.iter().enumerate().filter(|(i, _)| (k + 1..=k + 3).contains(&(before[*i] / l))).map(|(_, b)| b.header.slot).collect();
                let evidence: Vec<String> = blocks
                    .iter()
                    .flat_map(|b| b.aux.evidence.iter().map(move |e| (b.header.slot, e)))
                    .filter_map(|(at, e)| match e {
                        bombyx_consensus::Evidence::Blocks((h, _), _) if h.slot + 8 >= t && h.slot <= t + 8 => Some(format!("{}@{at}", h.slot)),
                        _ => None,
                    })
                    .collect();
                let leader = self.members.iter().position(|x| x.key == blocks[at].header.leader_key).unwrap_or(99);
                out.push(format!(
                    "epoch {k}: slots {first}..={last} sample {t} voting {js:?} at-sample {jt} seat-in-it {} vote-included {voted} window-slots {incl:?} sample-block slot {} leader {leader} double-proposed-near {:?} block-evidence(slot@included) {evidence:?} links {}",
                    holds(jt),
                    blocks[at].header.slot,
                    self.doubles().into_iter().filter(|s| s + 8 >= t && *s <= t + 8).collect::<Vec<_>>(),
                    links.join(" ")
                ));
            }
            k += 1;
        }
        out
    }

    #[cfg(feature = "faults")]
    fn doubles(&self) -> Vec<u64> {
        self.live().flat_map(|i| self.node(i).faults().twice_slots()).collect()
    }

    #[cfg(not(feature = "faults"))]
    fn doubles(&self) -> Vec<u64> {
        vec![]
    }

    pub fn report(&self, label: &str) {
        eprintln!("NETTEST {label} mining: failed {} slow relay {}", self.mine_failed, self.slow_relay);
        for i in self.live() {
            let x = self.info(i);
            eprintln!("NETTEST {label} node {i}: height {} mining {} final {} peers {} key {:?}", x.height, x.mining_height, x.final_height, x.peers, self.members[i].key);
        }
    }
}
