use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bombyx_chain::votes::VotePool;
use bombyx_chain::{AcceptOutcome, Chain, ChainError, MinedOutcome, Status, UtxoEntry};
use bombyx_consensus::{Certificate, ConsensusParams, MEntry, SignedTBlock, Vote};
use bombyx_crypto::{Address, SpendPolicy};
use bombyx_primitives::{Hash32, Hash48};
use bombyx_tx::{ChainId, Lock, OutPoint, Transaction};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::addrbook::{AddrBook, EvictCand, Group, group_of, select_eviction, source_group};
use crate::mempool::{Checked, Mempool, MempoolError};
use crate::message::{InvItem, InvKind, MAX_ADDR, MAX_GETDATA, MAX_INV, Message, NetAddr, PROTOCOL_VERSION, Version};

#[cfg(feature = "faults")]
mod faults;
mod ledger;
mod produce;
#[cfg(feature = "faults")]
pub use faults::Faults;
pub use produce::{MinedTemplate, Voter};
use crate::peer::{Link, NetError, run_peer};
use crate::transport::random;

pub const MAX_INBOUND: usize = 32;
pub const MAX_OUTBOUND: usize = 8;
const INBOUND_SLACK: usize = 8;
const ADDR_REFILL_SECS: u64 = 10;
const BOOK_SAVE_EVERY: Duration = Duration::from_secs(60);
pub const BLOCKS_IN_FLIGHT: usize = 8;
pub const MINED_IN_FLIGHT: usize = 16;
pub const TX_IN_FLIGHT: usize = 500;
pub const VOTES_IN_FLIGHT: usize = 500;
pub const PROOFS_IN_FLIGHT: usize = 8;
pub const MAX_WANT: usize = 4096;
pub const MAX_REJECTS: usize = 50_000;
const _: () = assert!(crate::peer::OUT_QUEUE >= 2 * (BLOCKS_IN_FLIGHT + MINED_IN_FLIGHT + TX_IN_FLIGHT + VOTES_IN_FLIGHT + PROOFS_IN_FLIGHT));
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
pub const BAN_TIME: Duration = Duration::from_secs(24 * 3600);
const EVENT_QUEUE: usize = 1024;
pub const EVENT_BACKLOG: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeEvent {
    NewTip { id: Hash48, height: u64, mining_height: u64, disconnected: usize },
    NewTx { txid: Hash48, addrs: std::sync::Arc<[Address]> },
}
const RECONNECT: Duration = Duration::from_secs(2);
const TICK: Duration = Duration::from_secs(2);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn rand_u64() -> u64 {
    u64::from_le_bytes(random())
}

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: Option<SocketAddr>,
    pub connect: Vec<SocketAddr>,
    pub seeds: Vec<SocketAddr>,
    pub max_inbound: usize,
    pub max_outbound: usize,
    pub allow_private: bool,
    pub addr_book: Option<PathBuf>,
    pub mempool_bytes: usize,
    pub verbose: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: None,
            connect: vec![],
            seeds: vec![],
            max_inbound: MAX_INBOUND,
            max_outbound: MAX_OUTBOUND,
            allow_private: false,
            addr_book: None,
            mempool_bytes: crate::mempool::DEFAULT_MAX_BYTES,
            verbose: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Metrics {
    pub blocks_accepted: u64,
    pub blocks_rejected: u64,
    pub last_block_accept_us: u64,
    pub reorgs: u64,
    pub reorg_max_depth: u64,
    pub peers_banned: u64,
    pub votes_counted: u64,
    pub votes_cast: u64,
    pub mempool_removed: u64,
}

#[derive(Default)]
pub(crate) struct NetMetrics {
    pub blocks_accepted: AtomicU64,
    pub blocks_rejected: AtomicU64,
    pub last_block_accept_us: AtomicU64,
    pub reorgs: AtomicU64,
    pub reorg_max_depth: AtomicU64,
    pub peers_banned: AtomicU64,
    pub votes_counted: AtomicU64,
    pub votes_cast: AtomicU64,
    pub mempool_removed: AtomicU64,
}

impl NetMetrics {
    pub fn snapshot(&self) -> Metrics {
        Metrics {
            blocks_accepted: self.blocks_accepted.load(Ordering::Relaxed),
            blocks_rejected: self.blocks_rejected.load(Ordering::Relaxed),
            last_block_accept_us: self.last_block_accept_us.load(Ordering::Relaxed),
            reorgs: self.reorgs.load(Ordering::Relaxed),
            reorg_max_depth: self.reorg_max_depth.load(Ordering::Relaxed),
            peers_banned: self.peers_banned.load(Ordering::Relaxed),
            votes_counted: self.votes_counted.load(Ordering::Relaxed),
            votes_cast: self.votes_cast.load(Ordering::Relaxed),
            mempool_removed: self.mempool_removed.load(Ordering::Relaxed),
        }
    }
}

pub(crate) struct Shared {
    pub chain_id: ChainId,
    pub genesis: Hash48,
    pub nonce: u64,
    pub listen_port: u16,
    pub best_height: AtomicU64,
    pub next_peer: AtomicU64,
    pub inbound: AtomicUsize,
    pub inbound_sem: Arc<tokio::sync::Semaphore>,
    pub handshake_sem: Arc<tokio::sync::Semaphore>,
    pub metrics: NetMetrics,
    bans: Mutex<HashMap<IpAddr, Instant>>,
    notify: broadcast::Sender<NodeEvent>,
    #[cfg(feature = "faults")]
    faults: Arc<Faults>,
}

impl Shared {
    pub fn version(&self) -> Version {
        Version {
            protocol: PROTOCOL_VERSION,
            genesis: self.genesis,
            best_height: self.best_height.load(Ordering::Relaxed),
            nonce: self.nonce,
            listen_port: self.listen_port,
        }
    }

    fn bans(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Instant>> {
        self.bans.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn is_banned(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        let mut b = self.bans();
        match b.get(&ip) {
            Some(until) if Instant::now() < *until => true,
            Some(_) => {
                b.remove(&ip);
                false
            }
            None => false,
        }
    }

    fn ban_until(&self, ip: IpAddr, until: Instant) {
        const MAX_BANS: usize = 65_536;
        self.metrics.peers_banned.fetch_add(1, Ordering::Relaxed);
        let mut b = self.bans();
        if b.len() >= MAX_BANS {
            let now = Instant::now();
            b.retain(|_, t| *t > now);
            if b.len() >= MAX_BANS {
                let mut by_exp: Vec<(IpAddr, Instant)> = b.iter().map(|(&k, &v)| (k, v)).collect();
                by_exp.sort_unstable_by_key(|(_, t)| *t);
                for (k, _) in by_exp.into_iter().take(MAX_BANS / 4) {
                    b.remove(&k);
                }
            }
        }
        let e = b.entry(normalize_ip(ip)).or_insert(until);
        *e = (*e).max(until);
    }

    fn sweep_bans(&self) {
        let now = Instant::now();
        self.bans().retain(|_, t| *t > now);
    }

    fn ban(&self, ip: IpAddr) {
        self.ban_until(ip, Instant::now() + BAN_TIME);
    }
}

pub(crate) enum Event {
    Connected {
        peer: u64,
        addr: SocketAddr,
        inbound: bool,
        version: Version,
        link: Link,
    },
    Msg {
        peer: u64,
        msg: Message,
        _permits: (tokio::sync::OwnedSemaphorePermit, tokio::sync::OwnedSemaphorePermit),
    },
    Gone {
        peer: u64,
        why: Option<String>,
    },
    DialDone {
        addr: SocketAddr,
        self_connect: bool,
    },
    Tick,
    Slot(u64),
    VoteDue(u64),
    Local(Local),
}

type Reply<T> = std_mpsc::SyncSender<T>;
pub type UtxoList = Vec<(OutPoint, UtxoEntry)>;

pub(crate) enum Local {
    SubmitMined { entry: Box<MEntry>, cert: Certificate, reply: Reply<Result<MinedOutcome, String>> },
    SubmitTBlock { block: Box<SignedTBlock>, reply: Reply<Result<AcceptOutcome, String>> },
    SubmitVote { vote: Box<Vote>, reply: Reply<bool> },
    MinedTemplate { payee: Address, reply: Reply<Result<MinedTemplate, String>> },
    SubmitTx { tx: Box<Transaction>, reply: Reply<Result<Hash48, String>> },
    Spendable { addr: Address, reply: Reply<Result<Vec<(OutPoint, UtxoEntry)>, String>> },
    Order { id: Hash48, reply: Reply<Result<OrderState, String>> },
    Account { id: Hash32, reply: Reply<Result<Option<bombyx_vm::Account>, String>> },
    Snapshot { reply: Reply<Result<bombyx_chain::StateSnapshot, String>> },
    Receipts { block: Hash48, reply: Reply<Result<Option<Vec<bombyx_chain::ContractReceipt>>, String>> },
    ActiveId { height: u64, reply: Reply<Result<Option<Hash48>, String>> },
    Seat { mining_height: u64, reply: Reply<Result<Option<bombyx_chain::SeatRecord>, String>> },
    Settlement { id: Hash48, reply: Reply<Result<Option<Vec<bombyx_chain::Settlement>>, String>> },
    Block { at: BlockRef, reply: Reply<Result<Option<BlockRaw>, String>> },
    MinedCertBytes { id: Hash48, reply: Reply<Result<Option<u64>, String>> },
    Mempool { reply: Reply<Vec<Hash48>> },
    MempoolTx { txid: Hash48, reply: Reply<Option<Transaction>> },
    TxCheck { tx: Box<Transaction>, reply: Reply<Result<TxCheck, String>> },
    Info { reply: Reply<Info> },
    Peers { reply: Reply<PeersInfo> },
    Tx { txid: Hash48, reply: Reply<Result<Option<ChainTx>, String>> },
    Utxos { addr: Address, timed: bool, reply: Reply<Result<(u64, UtxoList), String>> },
    Policy { addr: Address, reply: Reply<Result<Option<(SpendPolicy, u64)>, String>> },
    AddrTxs { addr: Address, before: Option<(u64, u32)>, limit: usize, reply: Reply<Result<Vec<bombyx_chain::AddrTx>, String>> },
    AddrsUsed { addrs: Vec<Address>, reply: Reply<Result<Vec<bool>, String>> },
    OrdersOf { addr: Address, reply: Reply<Result<(u64, OrderList), String>> },
    BlockFees { id: Hash48, reply: Reply<Result<Option<Vec<bombyx_chain::FeeSample>>, String>> },
    TestTx { tx: Box<Transaction>, reply: Reply<Result<Checked, String>> },
    Ban { ip: IpAddr, until: Instant, reply: Reply<()> },
    Shutdown,
}

pub type OrderList = Vec<(OutPoint, UtxoEntry, bool)>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainTx {
    pub tx: Transaction,
    pub height: u64,
    pub mining_height: u64,
    pub block: Hash48,
    pub index: u32,
    pub finalized: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxCheck {
    Mempool,
    Confirmed { height: u64, finalized: bool },
    Missing,
    Conflicted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockRef {
    Height(u64),
    Id(Hash48),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRaw {
    pub id: Hash48,
    pub height: u64,
    pub mining_height: u64,
    pub active: bool,
    pub finalized: bool,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderState {
    pub height: u64,
    pub escrow: Option<(OutPoint, UtxoEntry)>,
    pub bond: Option<(OutPoint, UtxoEntry)>,
    pub escrow_spent_in_mempool: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub height: u64,
    pub mining_height: u64,
    pub final_height: u64,
    pub synced: bool,
    pub tip: Hash48,
    pub peers: usize,
    pub mempool_txs: usize,
    pub mempool_bytes: usize,
    pub orphans: usize,
    pub state_root: Hash48,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerKind {
    Inbound,
    Static,
    Auto,
}

impl PeerKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Inbound => "in",
            Self::Static => "static",
            Self::Auto => "out",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: u64,
    pub addr: SocketAddr,
    pub kind: PeerKind,
    pub best_height: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeersInfo {
    pub peers: Vec<PeerInfo>,
    pub book_new: usize,
    pub book_tried: usize,
    pub dialing: usize,
}

struct Peer {
    addr: SocketAddr,
    kind: PeerKind,
    listen: Option<SocketAddr>,
    connected_at: Instant,
    last_block: Option<Instant>,
    addr_tokens: u64,
    addr_refill: Instant,
    answered_getaddr: bool,
    link: Link,
    best_height: u64,
    want: VecDeque<Hash48>,
    inflight: HashMap<InvItem, (Instant, bool)>,
    recent_inflight: HashMap<InvItem, Instant>,
    progress: bool,
    last_side: Option<(u64, Hash48)>,
    last_getblocks: Option<Instant>,
    last_rx: Instant,
    vote_tokens: u64,
    vote_refill: Instant,
    evidence_tokens: u64,
    evidence_refill: Instant,
    tx_tokens: u64,
    tx_refill: Instant,
    compact_slot: (u64, u32),
    justified_slot: (u64, u32),
    data_tokens: u64,
    data_refill: Instant,
    stall_strikes: u8,
}

const DATA_TOKENS_MAX: u64 = 32_768;
const DATA_TOKENS_PER_SEC: u64 = 16_384;
const TX_TOKENS_MAX: u64 = 256;
const TX_TOKENS_PER_SEC: u64 = 64;
const INV_STALL_FALLBACK: Duration = Duration::from_secs(5);
const MAX_STALL_STRIKES: u8 = 8;
const MAX_INV_FALLBACKS: usize = 4;
const MAX_INBOUND_PER_IP: usize = 4;
const RECENT_INFLIGHT_CAP: usize = 1_536;
const ORPHAN_GETBLOCKS_COOLDOWN: Duration = Duration::from_secs(1);
const IBD_RETRY_INTERVAL: Duration = Duration::from_secs(5);

impl Peer {
    fn inflight_of(&self, kind: InvKind) -> usize {
        self.inflight.keys().filter(|i| i.kind == kind).count()
    }

    fn take_data_tokens(&mut self, cost: u64) -> bool {
        let elapsed_ms = u64::try_from(self.data_refill.elapsed().as_millis()).unwrap_or(u64::MAX);
        let add = elapsed_ms.saturating_mul(DATA_TOKENS_PER_SEC) / 1000;
        if add > 0 {
            self.data_tokens = self.data_tokens.saturating_add(add).min(DATA_TOKENS_MAX);
            self.data_refill = Instant::now();
        }
        if self.data_tokens < cost {
            return false;
        }
        self.data_tokens -= cost;
        true
    }

    fn take_tx_token(&mut self) -> bool {
        let elapsed_ms = u64::try_from(self.tx_refill.elapsed().as_millis()).unwrap_or(u64::MAX);
        let add = elapsed_ms.saturating_mul(TX_TOKENS_PER_SEC) / 1000;
        if add > 0 {
            self.tx_tokens = self.tx_tokens.saturating_add(add).min(TX_TOKENS_MAX);
            self.tx_refill = Instant::now();
        }
        if self.tx_tokens == 0 {
            return false;
        }
        self.tx_tokens -= 1;
        true
    }
}

fn in_flight_cap(kind: InvKind) -> usize {
    match kind {
        InvKind::Block => BLOCKS_IN_FLIGHT,
        InvKind::Mined => MINED_IN_FLIGHT,
        InvKind::Tx => TX_IN_FLIGHT,
        InvKind::Vote => VOTES_IN_FLIGHT,
        InvKind::FinalProof => PROOFS_IN_FLIGHT,
    }
}

struct Core {
    chain: Chain,
    mempool: Mempool,
    pool: VotePool,
    gossip: ledger::Gossip,
    peers: HashMap<u64, Peer>,
    rejects: HashSet<Hash48>,
    req: HashMap<InvItem, u64>,
    inv_fallbacks: HashMap<InvItem, Vec<u64>>,
    sh: Arc<Shared>,
    verbose: Option<String>,
    book: AddrBook,
    book_path: Option<PathBuf>,
    book_saved: Instant,
    dialing: HashMap<SocketAddr, bool>,
    statics: HashSet<SocketAddr>,
    seeds: Vec<SocketAddr>,
    max_inbound: usize,
    max_outbound: usize,
    rt: tokio::runtime::Handle,
    events: mpsc::Sender<Event>,
    voter: Option<Voter>,
    produce_state: produce::ProduceState,
    durability: ledger::Durability,
    grace_until: Instant,
}

fn cacheable(e: &MempoolError) -> bool {
    // Cache all benign mempool rejections (self.rejects is cleared on every tip change) so a peer
    // cannot trigger repeated uncached ML-DSA / Wasm validation loops on the single-threaded Core.
    e.is_benign()
}

impl Core {
    fn log(&self, s: impl FnOnce() -> String) {
        if let Some(tag) = &self.verbose {
            eprintln!("[net{tag}] {}", s());
        }
    }

    fn run(mut self, mut rx: mpsc::Receiver<Event>) {
        while let Some(ev) = rx.blocking_recv() {
            match ev {
                Event::Connected { peer, addr, inbound, version, link } => self.on_connected(peer, addr, inbound, &version, link),
                Event::DialDone { addr, self_connect } => {
                    if let Some(connected) = self.dialing.remove(&addr) {
                        if self_connect {
                            self.book.remove(addr);
                        } else if !connected {
                            self.book.failed(addr);
                        }
                    }
                }
                Event::Gone { peer, why } => {
                    if self.peers.contains_key(&peer) {
                        self.drop_peer(peer, why.as_deref().unwrap_or("closed"));
                    }
                }
                Event::Msg { peer, msg, _permits } => {
                    drop(_permits);
                    if self.peers.contains_key(&peer) {
                        self.on_message(peer, msg);
                    }
                }
                Event::Tick => self.on_tick(),
                Event::Slot(c) => self.on_slot(c),
                Event::VoteDue(c) => self.on_vote_due(c),
                Event::Local(Local::Shutdown) => {
                    self.save_book();
                    if let Err(e) = self.chain.set_deferred_durability(false) {
                        self.log(|| format!("storage flush: {e}"));
                    }
                    return;
                }
                Event::Local(l) => self.on_local(l),
            }
        }
    }

    fn on_connected(
        &mut self,
        peer: u64,
        addr: SocketAddr,
        inbound: bool,
        version: &Version,
        link: Link,
    ) {
        let t = now();
        let kind = if inbound {
            PeerKind::Inbound
        } else if let Some(c) = self.dialing.get_mut(&addr) {
            *c = true;
            PeerKind::Auto
        } else {
            PeerKind::Static
        };
        let listen = if inbound {
            (version.listen_port != 0).then(|| SocketAddr::new(addr.ip(), version.listen_port))
        } else {
            Some(addr)
        };
        if inbound {
            if let Some(l) = listen {
                self.book.add(l, t, addr.ip(), t);
            }
        } else {
            self.book.good(addr, t);
            self.save_book();
        }
        self.log(|| format!("peer {peer} {addr} connected ({}) height {}", kind.name(), version.best_height));
        let at = Instant::now();
        self.peers.insert(
            peer,
            Peer {
                addr,
                kind,
                listen,
                connected_at: at,
                last_block: None,
                addr_tokens: 1,
                addr_refill: at,
                answered_getaddr: false,
                link,
                best_height: version.best_height,
                want: VecDeque::new(),
                inflight: HashMap::new(),
                recent_inflight: HashMap::new(),
                progress: false,
                last_side: None,
                last_getblocks: None,
                last_rx: at,
                vote_tokens: ledger::VOTE_TOKENS_MAX,
                vote_refill: at,
                evidence_tokens: ledger::EVIDENCE_TOKENS_MAX,
                evidence_refill: at,
                tx_tokens: TX_TOKENS_MAX,
                tx_refill: at,
                compact_slot: (0, 0),
                justified_slot: (0, 0),
                data_tokens: DATA_TOKENS_MAX,
                data_refill: at,
                stall_strikes: 0,
            },
        );
        if inbound && self.evict_inbound() == Some(peer) {
            return;
        }
        if !inbound {
            if let Some(p) = self.peers.get_mut(&peer) {
                p.addr_tokens = MAX_ADDR as u64;
            }
            self.send(peer, &Message::GetAddr);
        }
        self.send(peer, &Message::GetMined);
        self.get_blocks(peer);
    }

    fn evict_inbound(&mut self) -> Option<u64> {
        let cands: Vec<EvictCand> = self
            .peers
            .iter()
            .filter(|(_, p)| p.kind == PeerKind::Inbound && !is_private_ip(p.addr.ip()))
            .map(|(id, p)| EvictCand { id: *id, group: source_group(p.addr.ip()), connected_at: p.connected_at, last_block: p.last_block })
            .collect();
        if cands.len() <= self.max_inbound {
            return None;
        }
        let victim = select_eviction(&cands).or_else(|| cands.iter().max_by_key(|c| (c.connected_at, c.id)).map(|c| c.id))?;
        self.drop_peer(victim, "evicted: inbound slots full");
        Some(victim)
    }

    fn fill_outbound(&mut self) {
        let t = now();
        while self.dialing.len() < self.max_outbound {
            let mut used: HashSet<Group> = self.dialing.keys().map(|a| group_of(*a)).collect();
            used.extend(self.peers.values().filter(|p| p.kind != PeerKind::Inbound).map(|p| group_of(p.addr)));
            let busy: HashSet<SocketAddr> = self.peers.values().flat_map(|p| [Some(p.addr), p.listen]).flatten().collect();
            let (dialing, statics, sh) = (&self.dialing, &self.statics, &self.sh);
            let pick = self.book.select(t, rand_u64(), |a, g| {
                dialing.contains_key(&a) || statics.contains(&a) || busy.contains(&a) || used.contains(&g) || sh.is_banned(a.ip())
            });
            let Some(a) = pick else {
                if self.dialing.is_empty() {
                    for s in self.seeds.clone() {
                        if !self.book.contains(s) {
                            self.book.add_seed(s, t);
                        }
                    }
                }
                return;
            };
            self.book.attempt(a, t);
            self.dialing.insert(a, false);
            self.log(|| format!("dialing {a}"));
            self.rt.spawn(dial(a, self.sh.clone(), self.events.clone()));
        }
    }

    fn save_book(&mut self) {
        self.book_saved = Instant::now();
        if !self.book.take_dirty() {
            return;
        }
        if let Some(p) = &self.book_path
            && let Err(e) = self.book.save(p)
        {
            self.log(|| format!("address book save: {e}"));
        }
    }

    fn on_getaddr(&mut self, id: u64) {
        let Some(p) = self.peers.get_mut(&id) else { return };
        if p.kind != PeerKind::Inbound || p.answered_getaddr {
            return;
        }
        p.answered_getaddr = true;
        let v = self.book.sample(MAX_ADDR, rand_u64);
        if !v.is_empty() {
            self.send(id, &Message::Addr(v));
        }
    }

    fn on_addr(&mut self, id: u64, v: Vec<NetAddr>) {
        let t = now();
        let Some(p) = self.peers.get_mut(&id) else { return };
        let refill = p.addr_refill.elapsed().as_secs() / ADDR_REFILL_SECS;
        if refill > 0 {
            p.addr_tokens = p.addr_tokens.saturating_add(refill).min(MAX_ADDR as u64);
            p.addr_refill += Duration::from_secs(refill * ADDR_REFILL_SECS);
        }
        let n = usize::try_from(p.addr_tokens).unwrap_or(MAX_ADDR).min(v.len());
        p.addr_tokens -= n as u64;
        let src = p.addr.ip();
        for a in &v[..n] {
            self.book.add(a.addr, a.seen, src, t);
        }
    }

    fn send(&mut self, id: u64, m: &Message) -> bool {
        let Some(p) = self.peers.get(&id) else { return false };
        if p.link.enqueue(m.encode()) {
            return true;
        }
        let why = if p.link.is_closed() { "connection closed" } else { "send queue overflow" };
        self.drop_peer(id, why);
        false
    }

    fn drop_peer(&mut self, id: u64, why: &str) {
        self.gossip.pending.drop_peer(id);
        self.gossip.parked.retain(|(_, pid), _| *pid != id);
        if let Some(p) = self.peers.remove(&id) {
            let orphaned: Vec<InvItem> = p.inflight.keys().copied().collect();
            for it in &orphaned {
                self.req.remove(it);
            }
            self.log(|| format!("peer {id} {} disconnected: {why}", p.addr));
            for it in orphaned {
                self.retry_fallback(it, id);
            }
            if p.inflight.keys().any(|i| i.kind == InvKind::Block) {
                let others: Vec<u64> = self.peers.keys().copied().collect();
                for o in others {
                    self.get_blocks(o);
                }
            }
        }
    }

    fn strike_peer(&mut self, id: u64, why: &str) {
        let drop_now = if let Some(p) = self.peers.get_mut(&id) {
            p.stall_strikes = p.stall_strikes.saturating_add(1);
            p.stall_strikes >= MAX_STALL_STRIKES
        } else {
            false
        };
        if drop_now {
            self.drop_peer(id, why);
        }
    }

    fn retry_fallback(&mut self, it: InvItem, avoid: u64) {
        if self.req.contains_key(&it) {
            return;
        }
        let Some(mut fallbacks) = self.inv_fallbacks.remove(&it) else { return };
        fallbacks.retain(|&pid| pid != avoid && self.peers.contains_key(&pid));
        while let Some(next) = fallbacks.pop() {
            let can_req = self.peers.get(&next).is_some_and(|p| p.inflight_of(it.kind) < in_flight_cap(it.kind));
            if !can_req {
                continue;
            }
            if !fallbacks.is_empty() {
                self.inv_fallbacks.insert(it, fallbacks);
            }
            if let Some(p) = self.peers.get_mut(&next) {
                p.inflight.insert(it, (Instant::now(), true));
            }
            self.req.insert(it, next);
            let _ = self.send(next, &Message::GetData(vec![it]));
            return;
        }
    }

    fn ban(&mut self, id: u64, why: &str) {
        let banned_norm = if let Some(p) = self.peers.get(&id) {
            self.sh.ban(p.addr.ip());
            let addr = p.addr;
            self.log(|| format!("ban {addr}: {why}"));
            Some(normalize_ip(addr.ip()))
        } else {
            None
        };
        if let Some(norm) = banned_norm {
            let siblings: Vec<u64> = self
                .peers
                .iter()
                .filter(|(_, p)| normalize_ip(p.addr.ip()) == norm)
                .map(|(pid, _)| *pid)
                .collect();
            for pid in siblings {
                self.drop_peer(pid, why);
            }
        } else {
            self.drop_peer(id, why);
        }
    }

    fn announce(&mut self, item: InvItem, except: Option<u64>) {
        let ids: Vec<u64> = self.peers.keys().copied().filter(|p| Some(*p) != except).collect();
        for p in ids {
            self.send(p, &Message::Inv(vec![item]));
        }
    }

    fn get_blocks(&mut self, id: u64) {
        let side = self.peers.get(&id).and_then(|p| p.last_side).map(|(_, h)| h);
        let loc = match side {
            Some(h) => self.chain.locator_from(&h),
            None => self.chain.locator(),
        };
        match loc {
            Ok(loc) => {
                if let Some(p) = self.peers.get_mut(&id) {
                    p.last_getblocks = Some(Instant::now());
                }
                self.send(id, &Message::GetBlocks(loc));
            }
            Err(e) => self.log(|| format!("locator: {e}")),
        }
    }

    pub(super) fn get_blocks_throttled(&mut self, id: u64) {
        let ok = self
            .peers
            .get(&id)
            .is_some_and(|p| p.last_getblocks.is_none_or(|t| t.elapsed() >= ORPHAN_GETBLOCKS_COOLDOWN));
        if ok {
            self.get_blocks(id);
        }
    }

    fn known_block(&self, h: &Hash48) -> bool {
        matches!(self.chain.tindex(h), Ok(Some(_))) || self.gossip.pending.contains(h) || self.req.contains_key(&InvItem { kind: InvKind::Block, id: *h })
    }

    pub(super) fn pump(&mut self, id: u64) {
        let mut req = Vec::new();
        let mut again = false;
        {
            let Some(p) = self.peers.get(&id) else { return };
            let mut want = p.want.clone();
            let mut n = p.inflight_of(InvKind::Block);
            while n < BLOCKS_IN_FLIGHT && !self.gossip.pending.crowded_for(id) {
                let Some(h) = want.pop_front() else { break };
                if !self.known_block(&h) && !req.iter().any(|i: &InvItem| i.id == h) {
                    req.push(InvItem { kind: InvKind::Block, id: h });
                    n += 1;
                }
            }
            let Some(p) = self.peers.get_mut(&id) else { return };
            p.want = want;
            let t = Instant::now();
            for it in &req {
                p.inflight.insert(*it, (t, true));
            }
            if req.is_empty() && n == 0 && p.want.is_empty() && p.progress {
                p.progress = false;
                again = true;
            }
        }
        for it in &req {
            self.req.insert(*it, id);
        }
        if !req.is_empty() {
            self.send(id, &Message::GetData(req));
        } else if again {
            self.get_blocks(id);
        }
    }

    fn on_tick(&mut self) {
        self.sh.sweep_bans();
        let stale: Vec<u64> = self.peers.iter().filter(|(_, p)| p.inflight.values().any(|(t, _)| t.elapsed() > REQUEST_TIMEOUT)).map(|(k, _)| *k).collect();
        for id in stale {
            self.drop_peer(id, "request timeout");
        }
        // Drive INV_STALL_FALLBACK proactively on tick so a single peer front-running Inv and sitting
        // silent for 58s cannot blackhole blocks, votes, txs, mined blocks, or final proofs until REQUEST_TIMEOUT.
        let mut stalled_items: Vec<(u64, InvItem, bool, bool)> = Vec::new();
        for (&pid, p) in &self.peers {
            let idle = p.last_rx.elapsed() >= INV_STALL_FALLBACK;
            for (&it, &(t, announced)) in &p.inflight {
                if t.elapsed() >= INV_STALL_FALLBACK && self.inv_fallbacks.contains_key(&it) {
                    stalled_items.push((pid, it, announced, idle));
                }
            }
        }
        let mut struck_peers: HashSet<u64> = HashSet::new();
        for (pid, it, announced, idle) in stalled_items {
            if let Some(p) = self.peers.get_mut(&pid)
                && p.inflight.remove(&it).is_some()
                && p.recent_inflight.len() < RECENT_INFLIGHT_CAP
            {
                p.recent_inflight.insert(it, Instant::now());
            }
            if self.req.get(&it) == Some(&pid) {
                self.req.remove(&it);
            }
            // Strike peers that stall announced blocks (which pause IBD/pump) or are idle across other kinds.
            if announced && (idle || it.kind == InvKind::Block) {
                struck_peers.insert(pid);
            }
            self.retry_fallback(it, pid);
        }
        for (&pid, p) in &mut self.peers {
            let before = p.recent_inflight.len();
            p.recent_inflight.retain(|_, t| t.elapsed() <= REQUEST_TIMEOUT);
            if p.recent_inflight.len() < before {
                struck_peers.insert(pid);
            }
        }
        for pid in struck_peers {
            self.strike_peer(pid, "stalled announced item past fallback window");
        }
        // Periodic IBD recovery: if a peer is ahead and idle (or paused on crowded orphans waiting for a gap block),
        // re-request locators from our current tip.
        if !self.synced() {
            let local_h = self.chain.tip().map(|(_, e)| e.ledger_height).unwrap_or(0);
            let retry: Vec<u64> = self
                .peers
                .iter()
                .filter(|(pid, p)| {
                    (p.want.is_empty() || self.gossip.pending.crowded_for(**pid))
                        && p.inflight_of(InvKind::Block) == 0
                        && p.best_height > local_h
                        && p.last_getblocks.is_none_or(|t| t.elapsed() >= IBD_RETRY_INTERVAL)
                })
                .map(|(k, _)| *k)
                .collect();
            for pid in retry {
                self.get_blocks(pid);
            }
        }
        self.tick_gossip();
        #[cfg(feature = "faults")]
        self.release_held_votes();
        self.durability_tick();
        self.fill_outbound();
        if self.book_saved.elapsed() >= BOOK_SAVE_EVERY {
            self.save_book();
        }
    }

    fn on_message(&mut self, id: u64, msg: Message) {
        match msg {
            Message::GetBlocks(loc) => {
                if !self.peers.get_mut(&id).is_some_and(|p| p.take_data_tokens(64)) {
                    return;
                }
                match self.chain.ids_after_locator(&loc, MAX_INV) {
                    Ok(ids) if !ids.is_empty() => {
                        let extra = (ids.len() as u64) / 2;
                        if let Some(p) = self.peers.get_mut(&id) {
                            p.data_tokens = p.data_tokens.saturating_sub(extra);
                        }
                        let items = ids.into_iter().map(|h| InvItem { kind: InvKind::Block, id: h }).collect();
                        self.send(id, &Message::Inv(items));
                    }
                    Ok(_) => {}
                    Err(e) => self.log(|| format!("getblocks: {e}")),
                }
            }
            Message::GetMined => {
                if !self.peers.get_mut(&id).is_some_and(|p| p.take_data_tokens(4)) {
                    return;
                }
                let items: Vec<InvItem> = self.frontier_ids().into_iter().map(|h| InvItem { kind: InvKind::Mined, id: h }).collect();
                if !items.is_empty() {
                    self.send(id, &Message::Inv(items));
                }
            }
            Message::Inv(items) => self.on_inv(id, items),
            Message::GetData(items) => self.on_getdata(id, items),
            Message::NotFound(items) => {
                let mut strike = false;
                for it in &items {
                    if let Some(announced) = self.take_inflight_miss(id, it.kind, &it.id) {
                        // Only strike on NotFound for durable items the peer actually announced;
                        // speculative fallback requests (announced == false) and evictable Tx/Vote never strike.
                        if announced && matches!(it.kind, InvKind::Block | InvKind::Mined | InvKind::FinalProof) {
                            strike = true;
                        }
                        self.retry_fallback(*it, id);
                    }
                }
                if strike {
                    self.strike_peer(id, "withheld announced item (NotFound)");
                }
                self.pump(id);
            }
            Message::Block(bytes) => self.on_block(id, &bytes),
            Message::Tx(bytes) => self.on_tx(id, &bytes),
            Message::Mined(bytes) => self.on_mined_msg(id, &bytes),
            Message::Compact(bytes) => self.on_compact_msg(id, &bytes),
            Message::GetBlockTxn { id: b, txs, votes } => self.on_get_block_txn(id, b, &txs, &votes),
            Message::BlockTxn { id: b, txs, votes } => self.on_block_txn(id, b, txs, votes),
            Message::Vote(bytes) => self.on_vote_msg(id, &bytes),
            Message::FinalProof(bytes) => self.on_final_proof_msg(id, &bytes),
            Message::Evidence(bytes) => self.on_evidence_msg(id, &bytes),
            Message::GetJustified { epoch, block, slot } => self.on_get_justified(id, epoch, block, slot),
            Message::Justified(bytes) => self.on_justified_msg(id, &bytes),
            Message::GetAddr => self.on_getaddr(id),
            Message::Addr(v) => self.on_addr(id, v),
            Message::Version(_) | Message::Verack | Message::Ping(_) | Message::Pong(_) => {}
        }
    }

    fn on_inv(&mut self, id: u64, items: Vec<InvItem>) {
        let synced = self.synced();
        let mut had_block_inv = false;
        let mut want_blocks = Vec::new();
        let mut get = Vec::new();
        let mut reassign = Vec::new();
        let (mut want_room, mut kind_room) = match self.peers.get(&id) {
            Some(p) => (
                MAX_WANT.saturating_sub(p.want.len()),
                [
                    in_flight_cap(InvKind::Mined).saturating_sub(p.inflight_of(InvKind::Mined)),
                    in_flight_cap(InvKind::Tx).saturating_sub(p.inflight_of(InvKind::Tx)),
                    in_flight_cap(InvKind::Vote).saturating_sub(p.inflight_of(InvKind::Vote)),
                    in_flight_cap(InvKind::FinalProof).saturating_sub(p.inflight_of(InvKind::FinalProof)),
                ],
            ),
            None => return,
        };
        let kind_slot = |k: InvKind| match k {
            InvKind::Mined => 0,
            InvKind::Tx => 1,
            InvKind::Vote => 2,
            InvKind::FinalProof => 3,
            InvKind::Block => 0,
        };
        for it in items {
            if it.kind == InvKind::Block {
                had_block_inv = true;
            }
            let mut stalled_owner = None;
            if let Some(&owner) = self.req.get(&it) {
                // If an earlier peer has withheld an announced item for >5s, allow an honest peer to take over;
                // otherwise remember this peer as a fallback in case the current owner returns NotFound or drops.
                let stalled = owner != id
                    && self
                        .peers
                        .get(&owner)
                        .and_then(|p| p.inflight.get(&it))
                        .is_some_and(|(t, _)| t.elapsed() >= INV_STALL_FALLBACK);
                if !stalled {
                    if owner != id {
                        if self.inv_fallbacks.len() >= 4_096 {
                            self.inv_fallbacks.retain(|k, _| self.req.contains_key(k));
                        }
                        let fb = self.inv_fallbacks.entry(it).or_default();
                        if fb.len() < MAX_INV_FALLBACKS && !fb.contains(&id) {
                            fb.push(id);
                        }
                    }
                    continue;
                }
                stalled_owner = Some(owner);
            }
            match it.kind {
                InvKind::Block => {
                    if (!self.known_block(&it.id) || stalled_owner.is_some()) && want_room > 0 {
                        want_room -= 1;
                        want_blocks.push(it.id);
                        if let Some(owner) = stalled_owner {
                            reassign.push((it, owner));
                        }
                    }
                }
                InvKind::Tx => {
                    let s = kind_slot(it.kind);
                    if !self.mempool.contains(&it.id) && !self.rejects.contains(&it.id) && kind_room[s] > 0 {
                        kind_room[s] -= 1;
                        get.push(it);
                        if let Some(owner) = stalled_owner {
                            reassign.push((it, owner));
                        }
                    }
                }
                InvKind::Mined => {
                    let s = kind_slot(it.kind);
                    if !matches!(self.chain.mindex(&it.id), Ok(Some(_))) && kind_room[s] > 0 {
                        kind_room[s] -= 1;
                        get.push(it);
                        if let Some(owner) = stalled_owner {
                            reassign.push((it, owner));
                        }
                    }
                }
                InvKind::Vote => {
                    let s = kind_slot(it.kind);
                    if synced && !self.known_vote(&it.id) && kind_room[s] > 0 {
                        kind_room[s] -= 1;
                        get.push(it);
                        if let Some(owner) = stalled_owner {
                            reassign.push((it, owner));
                        }
                    }
                }
                InvKind::FinalProof => {
                    let s = kind_slot(it.kind);
                    if !self.known_proof(&it.id) && kind_room[s] > 0 {
                        kind_room[s] -= 1;
                        get.push(it);
                        if let Some(owner) = stalled_owner {
                            reassign.push((it, owner));
                        }
                    }
                }
            }
        }
        let mut stalled_owners = HashSet::new();
        let now_inst = Instant::now();
        for (it, owner) in reassign {
            if let Some(op) = self.peers.get_mut(&owner)
                && op.inflight.remove(&it).is_some()
            {
                if op.recent_inflight.len() >= RECENT_INFLIGHT_CAP {
                    op.recent_inflight.retain(|_, t| t.elapsed() <= REQUEST_TIMEOUT);
                }
                if op.recent_inflight.len() < RECENT_INFLIGHT_CAP {
                    op.recent_inflight.insert(it, now_inst);
                }
                if op.last_rx.elapsed() >= INV_STALL_FALLBACK {
                    stalled_owners.insert(owner);
                }
            }
            self.req.remove(&it);
        }
        for owner in stalled_owners {
            self.strike_peer(owner, "stalled announced item");
        }
        let Some(p) = self.peers.get_mut(&id) else { return };
        let stale_side_retry = had_block_inv && want_blocks.is_empty() && p.last_side.take().is_some();
        for h in want_blocks {
            if p.want.len() < MAX_WANT && !p.want.contains(&h) {
                p.want.push_back(h);
            }
        }
        let t = Instant::now();
        let mut req = Vec::new();
        for it in get {
            if p.inflight_of(it.kind) >= in_flight_cap(it.kind) {
                continue;
            }
            p.inflight.insert(it, (t, true));
            req.push(it);
        }
        for it in &req {
            self.req.insert(*it, id);
        }
        for chunk in req.chunks(MAX_GETDATA) {
            if !self.send(id, &Message::GetData(chunk.to_vec())) {
                return;
            }
        }
        if stale_side_retry {
            self.get_blocks(id);
        }
        self.pump(id);
    }

    fn on_getdata(&mut self, id: u64, items: Vec<InvItem>) {
        let mut seen = HashSet::with_capacity(items.len());
        let mut missing = Vec::new();
        for it in items {
            if !seen.insert(it) {
                continue;
            }
            let base_cost = match it.kind {
                InvKind::Block | InvKind::Mined => 2,
                _ => 1,
            };
            if !self.peers.get_mut(&id).is_some_and(|p| p.take_data_tokens(base_cost)) {
                // Never lie with NotFound when rate-limited; stop serving this batch cleanly.
                break;
            }
            let (m, payload_len) = match it.kind {
                InvKind::Block => match self.chain.tindex(&it.id) {
                    Ok(Some(e)) if e.status == Status::Valid => match self.chain.block_bytes(&it.id).ok().flatten() {
                        Some(b) => {
                            let len = b.len();
                            (Some(Message::Block(b)), len)
                        }
                        None => (None, 0),
                    },
                    _ => (None, 0),
                },
                InvKind::Tx => match self.mempool.get(&it.id) {
                    Some(t) => {
                        let b = t.encode();
                        let len = b.len();
                        (Some(Message::Tx(b)), len)
                    }
                    None => (None, 0),
                },
                InvKind::Mined => match self.chain.mined(&it.id).ok().flatten() {
                    Some((e, c)) => {
                        let b = e.encode_mined(&c);
                        let len = b.len();
                        (Some(Message::Mined(b)), len)
                    }
                    None => (None, 0),
                },
                InvKind::Vote => match self.vote_bytes(&it.id) {
                    Some(b) => {
                        let len = b.len();
                        (Some(Message::Vote(b)), len)
                    }
                    None => (None, 0),
                },
                InvKind::FinalProof => match self.proof_bytes(&it.id) {
                    Some(b) => {
                        let len = b.len();
                        (Some(Message::FinalProof(b)), len)
                    }
                    None => (None, 0),
                },
            };
            if payload_len > 4096
                && let Some(p) = self.peers.get_mut(&id)
            {
                // Charge proportional bandwidth/CPU tokens (~1 token per 4 KiB) so large multi-MB blocks
                // cannot starve the single-threaded Core event loop.
                let extra = (payload_len as u64) / 4096;
                p.data_tokens = p.data_tokens.saturating_sub(extra);
            }
            match m {
                Some(m) => {
                    if !self.send(id, &m) {
                        return;
                    }
                }
                None => missing.push(it),
            }
        }
        if !missing.is_empty() {
            self.send(id, &Message::NotFound(missing));
        }
    }

    fn on_block(&mut self, id: u64, bytes: &[u8]) {
        let block = match SignedTBlock::decode(bytes) {
            Ok(b) => b,
            Err(_) => return self.ban(id, "malformed block"),
        };
        let bid = block.id();
        if self.take_inflight(id, InvKind::Block, &bid).is_none() && !self.take_recent_inflight(id, InvKind::Block, &bid) {
            return self.drop_peer(id, "unsolicited block");
        }
        let _ = self.accept_t(block, Some(id));
        self.drain_pending();
        self.pump(id);
    }

    fn on_tx(&mut self, id: u64, bytes: &[u8]) {
        let tx = match Transaction::decode(bytes) {
            Ok(t) => t,
            Err(_) => return self.ban(id, "malformed tx"),
        };
        let tid = tx.txid();
        if self.take_inflight(id, InvKind::Tx, &tid).is_none() && !self.take_recent_inflight(id, InvKind::Tx, &tid) {
            return self.drop_peer(id, "unsolicited tx");
        }
        if !self.peers.get_mut(&id).is_some_and(|p| p.take_tx_token()) {
            return;
        }
        if self.submit_tx(tx, Some(id)).is_ok() {
            let waiting: Vec<(Hash48, u64)> = self.gossip.parked.keys().copied().collect();
            for key in waiting {
                self.try_compact(&key);
            }
        }
    }

    fn pay_addrs(&self, txid: &Hash48) -> std::sync::Arc<[Address]> {
        let Some(tx) = self.mempool.get(txid) else { return std::sync::Arc::from([]) };
        let mut v: Vec<Address> = Vec::new();
        let mut take = |o: &bombyx_tx::TxOut| {
            if let Lock::Pay(a) = o.lock {
                v.push(a);
            }
        };
        tx.outputs().iter().for_each(&mut take);
        if !tx.is_coinbase() {
            for op in tx.spent_outpoints() {
                if let Ok(Some(e)) = self.chain.utxo(&op) {
                    take(&e.out);
                } else if let Some(o) = self.mempool.get(&op.txid).and_then(|p| p.outputs().get(usize::from(op.index))) {
                    take(o);
                }
            }
        }
        v.sort_unstable();
        v.dedup();
        v.into()
    }

    fn block_raw(&self, at: BlockRef) -> Result<Option<BlockRaw>, ChainError> {
        let id = match at {
            BlockRef::Height(h) => self.chain.active_id(h)?,
            BlockRef::Id(id) => Some(id),
        };
        let Some(id) = id else { return Ok(None) };
        let Some(e) = self.chain.tindex(&id)? else { return Ok(None) };
        let Some(bytes) = self.chain.block_bytes(&id)? else { return Ok(None) };
        let height = e.ledger_height;
        let active = self.chain.active_id(height)? == Some(id);
        let finalized = self.finalized(height, active)?;
        Ok(Some(BlockRaw { id, height, mining_height: e.mining_height, active, finalized, bytes }))
    }

    fn finalized(&self, height: u64, active: bool) -> Result<bool, ChainError> {
        Ok(active && height <= self.chain.final_block()?.1.ledger_height)
    }

    fn order_state(&self, id: &Hash48) -> Result<OrderState, ChainError> {
        let height = self.chain.tip()?.1.mining_height;
        let mut escrow = None;
        let mut bond = None;
        for (op, e) in self.chain.utxos_of_order(id)? {
            let slot = if matches!(e.out.lock, Lock::Escrow(_)) { &mut escrow } else { &mut bond };
            if slot.replace((op, e)).is_some() {
                return Err(ChainError::Store(format!("order {id}: duplicate escrow or bond")));
            }
        }
        let escrow_spent_in_mempool = escrow.as_ref().is_some_and(|(op, _)| self.mempool.spends(op));
        Ok(OrderState { height, escrow, bond, escrow_spent_in_mempool })
    }

    fn submit_tx(&mut self, tx: Transaction, from: Option<u64>) -> Result<Hash48, MempoolError> {
        let txid = tx.txid();
        match self.mempool.accept(&self.chain, tx) {
            Ok(id) => {
                self.announce(InvItem { kind: InvKind::Tx, id }, from);
                let addrs = self.pay_addrs(&id);
                let _ = self.sh.notify.send(NodeEvent::NewTx { txid: id, addrs });
                Ok(id)
            }
            Err(e) => {
                if cacheable(&e) {
                    if self.rejects.len() >= MAX_REJECTS {
                        self.rejects.clear();
                    }
                    self.rejects.insert(txid);
                }
                if !e.is_benign()
                    && let Some(f) = from
                {
                    self.ban(f, &format!("invalid tx: {e}"));
                }
                Err(e)
            }
        }
    }

    fn tx_check(&self, tx: &Transaction) -> Result<TxCheck, String> {
        let txid = tx.txid();
        if self.mempool.contains(&txid) {
            return Ok(TxCheck::Mempool);
        }
        if let Some((height, _)) = self.chain.tx_location(&txid).map_err(|e| e.to_string())? {
            let finalized = self.finalized(height, true).map_err(|e| e.to_string())?;
            return Ok(TxCheck::Confirmed { height, finalized });
        }
        for op in tx.spent_outpoints() {
            if self.chain.utxo(&op).map_err(|e| e.to_string())?.is_none() {
                return Ok(TxCheck::Conflicted);
            }
        }
        Ok(TxCheck::Missing)
    }

    fn on_local(&mut self, l: Local) {
        match l {
            Local::SubmitMined { entry, cert, reply } => {
                let _ = reply.send(self.accept_m(*entry, cert, None).map_err(|e| e.to_string()));
            }
            Local::SubmitTBlock { block, reply } => {
                let r = self.accept_t(*block, None);
                self.drain_pending();
                let _ = reply.send(r.map_err(|e| e.to_string()));
            }
            Local::SubmitVote { vote, reply } => {
                let _ = reply.send(self.submit_vote(*vote));
            }
            Local::MinedTemplate { payee, reply } => {
                let _ = reply.send(self.mined_template(payee));
            }
            Local::SubmitTx { tx, reply } => {
                let _ = reply.send(self.submit_tx(*tx, None).map_err(|e| e.to_string()));
            }
            Local::Spendable { addr, reply } => {
                let r = self.chain.tip().and_then(|(_, t)| self.chain.spendable(&addr, t.mining_height)).map(|v| {
                    v.into_iter().filter(|(op, e)| e.out.lock == Lock::Pay(addr) && !self.mempool.spends(op)).collect()
                });
                let _ = reply.send(r.map_err(|e| e.to_string()));
            }
            Local::Seat { mining_height, reply } => {
                let _ = reply.send(self.chain.seat(mining_height).map_err(|e| e.to_string()));
            }
            Local::Settlement { id, reply } => {
                let _ = reply.send(self.chain.settlement(&id).map_err(|e| e.to_string()));
            }
            Local::ActiveId { height, reply } => {
                let _ = reply.send(self.chain.active_id(height).map_err(|e| e.to_string()));
            }
            Local::Block { at, reply } => {
                let _ = reply.send(self.block_raw(at).map_err(|e| e.to_string()));
            }
            Local::MinedCertBytes { id, reply } => {
                let size = self.chain.mined(&id).map(|v| v.map(|(_, cert)| cert.proof.len() as u64));
                let _ = reply.send(size.map_err(|e| e.to_string()));
            }
            Local::Mempool { reply } => {
                let _ = reply.send(self.mempool.txids());
            }
            Local::MempoolTx { txid, reply } => {
                let _ = reply.send(self.mempool.get(&txid).cloned());
            }
            Local::Order { id, reply } => {
                let _ = reply.send(self.order_state(&id).map_err(|e| e.to_string()));
            }
            Local::Account { id, reply } => {
                let _ = reply.send(self.chain.account(&id).map_err(|e| e.to_string()));
            }
            Local::Snapshot { reply } => {
                let _ = reply.send(self.chain.snapshot().map_err(|e| e.to_string()));
            }
            Local::Receipts { block, reply } => {
                let _ = reply.send(self.chain.receipts(&block).map_err(|e| e.to_string()));
            }
            Local::TxCheck { tx, reply } => {
                let _ = reply.send(self.tx_check(&tx));
            }
            Local::Info { reply } => {
                if let (Ok((tip, e)), Ok((_, f)), Ok(state_root)) = (self.chain.tip(), self.chain.final_block(), self.chain.state_root()) {
                    let _ = reply.send(Info {
                        height: e.ledger_height,
                        mining_height: e.mining_height,
                        final_height: f.ledger_height,
                        synced: self.synced(),
                        tip,
                        peers: self.peers.len(),
                        mempool_txs: self.mempool.len(),
                        mempool_bytes: self.mempool.bytes(),
                        orphans: self.gossip.pending.len(),
                        state_root,
                    });
                }
            }
            Local::Peers { reply } => {
                let mut peers: Vec<PeerInfo> = self
                    .peers
                    .iter()
                    .map(|(id, p)| PeerInfo { id: *id, addr: p.addr, kind: p.kind, best_height: p.best_height })
                    .collect();
                peers.sort_by_key(|p| p.id);
                let _ = reply.send(PeersInfo {
                    peers,
                    book_new: self.book.len_new(),
                    book_tried: self.book.len_tried(),
                    dialing: self.dialing.len(),
                });
            }
            Local::Tx { txid, reply } => {
                let _ = reply.send(self.chain_tx(&txid).map_err(|e| e.to_string()));
            }
            Local::Utxos { addr, timed, reply } => {
                let r = self.chain.tip().and_then(|(_, t)| {
                    let mut v = self.chain.utxos_for(&addr)?;
                    if timed {
                        let due = |e: &UtxoEntry| e.out.lock.unlock_height().is_some_and(|u| u <= t.mining_height);
                        v.extend(self.chain.timed_for(&addr)?.into_iter().filter(|(_, e)| due(e)));
                    }
                    Ok((t.ledger_height, v.into_iter().filter(|(op, _)| !self.mempool.spends(op)).collect()))
                });
                let _ = reply.send(r.map_err(|e| e.to_string()));
            }
            Local::Policy { addr, reply } => {
                let _ = reply.send(self.chain.policy(&addr).map_err(|e| e.to_string()));
            }
            Local::AddrTxs { addr, before, limit, reply } => {
                let _ = reply.send(self.chain.addr_txs(&addr, before, limit).map_err(|e| e.to_string()));
            }
            Local::AddrsUsed { addrs, reply } => {
                let _ = reply.send(self.chain.addrs_used(&addrs).map_err(|e| e.to_string()));
            }
            Local::OrdersOf { addr, reply } => {
                let r = self.chain.tip().and_then(|(_, t)| {
                    let v = self.chain.orders_of(&addr)?;
                    Ok((t.mining_height, v.into_iter().map(|(op, e)| (op, e, self.mempool.spends(&op))).collect()))
                });
                let _ = reply.send(r.map_err(|e| e.to_string()));
            }
            Local::BlockFees { id, reply } => {
                let _ = reply.send(self.chain.block_fees(&id).map_err(|e| e.to_string()));
            }
            Local::TestTx { tx, reply } => {
                let _ = reply.send(self.mempool.check(&self.chain, &tx).map_err(|e| e.to_string()));
            }
            Local::Ban { ip, until, reply } => {
                self.sh.ban_until(ip, until);
                let norm = normalize_ip(ip);
                let hit: Vec<u64> = self.peers.iter().filter(|(_, p)| normalize_ip(p.addr.ip()) == norm).map(|(id, _)| *id).collect();
                for id in hit {
                    self.drop_peer(id, "banned by operator");
                }
                let _ = reply.send(());
            }
            Local::Shutdown => {}
        }
    }

    fn chain_tx(&self, txid: &Hash48) -> Result<Option<ChainTx>, ChainError> {
        let Some((height, index)) = self.chain.tx_location(txid)? else { return Ok(None) };
        let Some(block) = self.chain.block_at(height)? else { return Ok(None) };
        let block_id = block.id();
        let mining_height = self.chain.tindex(&block_id)?.ok_or_else(|| ChainError::Store("active block without index".into()))?.mining_height;
        let finalized = self.finalized(height, true)?;
        let tx = usize::try_from(index).ok().and_then(|i| block.tx_at(i)).filter(|t| t.txid() == *txid).cloned();
        Ok(tx.map(|tx| ChainTx { tx, height, mining_height, block: block_id, index, finalized }))
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(a) => IpAddr::V4(a),
        IpAddr::V6(a) => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(a) & !u128::from(u64::MAX))),
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_loopback() || a.is_private(),
        IpAddr::V6(a) => a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00,
    }
}

struct PreIpDrop {
    ip: IpAddr,
    map: Arc<Mutex<HashMap<IpAddr, usize>>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for PreIpDrop {
    fn drop(&mut self) {
        let mut pm = self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(c) = pm.get_mut(&self.ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                pm.remove(&self.ip);
            }
        }
    }
}

async fn accept_loop(l: TcpListener, sh: Arc<Shared>, events: mpsc::Sender<Event>, max_inbound: usize) {
    const MAX_PRE_HANDSHAKE_PER_IP: usize = 2;
    const HS_PER_MIN: u64 = 30;
    const HS_BURST: u64 = 10;
    const HS_BUCKETS_CAP: usize = 65_536;
    const MIN_MS: u128 = 60_000;
    let pre_handshakes = Arc::new(tokio::sync::Semaphore::new((max_inbound + INBOUND_SLACK).max(16)));
    let per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let pre_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let hs_start = Instant::now();
    let mut hs_buckets: HashMap<IpAddr, (u128, u64)> = HashMap::new();
    loop {
        let Ok((s, addr)) = l.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let ip = normalize_ip(addr.ip());
        let private = is_private_ip(addr.ip());
        if sh.is_banned(ip) {
            continue;
        }
        // Keep private/backbone peers (e.g. mine/node -> seed) able to reconnect even if public inbound
        // slots are saturated, and track pre-handshake sockets separately from established inbound slots.
        if !private && sh.inbound.load(Ordering::Relaxed) >= max_inbound + INBOUND_SLACK {
            continue;
        }
        if !private {
            let now_ms = u64::try_from(hs_start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let cap = u128::from(HS_BURST) * MIN_MS;
            let refill = |(tokens, last): (u128, u64)| {
                tokens.saturating_add(u128::from(now_ms.saturating_sub(last)).saturating_mul(u128::from(HS_PER_MIN))).min(cap)
            };
            if !hs_buckets.contains_key(&ip) && hs_buckets.len() >= HS_BUCKETS_CAP {
                hs_buckets.retain(|_, b| refill(*b) < cap);
                if hs_buckets.len() >= HS_BUCKETS_CAP {
                    let drop_keys: Vec<IpAddr> = hs_buckets.keys().take(HS_BUCKETS_CAP / 8).copied().collect();
                    for k in drop_keys {
                        hs_buckets.remove(&k);
                    }
                }
            }
            let entry = hs_buckets.entry(ip).or_insert((cap, now_ms));
            let tokens = refill(*entry);
            if tokens < MIN_MS {
                *entry = (tokens, now_ms);
                continue;
            }
            *entry = (tokens - MIN_MS, now_ms);
        }
        let pre_guard: Option<Box<dyn Send>> = if private {
            None
        } else {
            let Ok(pre_permit) = pre_handshakes.clone().try_acquire_owned() else {
                continue;
            };
            let mut pm = pre_per_ip.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let pcur = pm.get(&ip).copied().unwrap_or(0);
            if pcur >= MAX_PRE_HANDSHAKE_PER_IP {
                continue;
            }
            let mut m = per_ip.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let cur = m.get(&ip).copied().unwrap_or(0);
            if cur >= MAX_INBOUND_PER_IP {
                continue;
            }
            pm.insert(ip, pcur + 1);
            m.insert(ip, cur + 1);
            Some(Box::new(PreIpDrop { ip, map: pre_per_ip.clone(), _permit: pre_permit }))
        };
        let tracked = !private;
        let count_inbound = !private;
        let (sh, events, per_ip) = (sh.clone(), events.clone(), per_ip.clone());
        tokio::spawn(async move {
            let _ = run_peer(s, addr, true, sh.clone(), events, pre_guard, count_inbound).await;
            if tracked {
                let mut m = per_ip.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(c) = m.get_mut(&ip) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        m.remove(&ip);
                    }
                }
            }
        });
    }
}

async fn connector(addr: SocketAddr, sh: Arc<Shared>, events: mpsc::Sender<Event>) {
    loop {
        if !sh.is_banned(addr.ip())
            && let Ok(Ok(s)) = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await
            && let Err(NetError::SelfConnect) = run_peer(s, addr, false, sh.clone(), events.clone(), None, false).await
        {
            return;
        }
        tokio::time::sleep(RECONNECT).await;
    }
}

async fn dial(addr: SocketAddr, sh: Arc<Shared>, events: mpsc::Sender<Event>) {
    let mut self_connect = false;
    if let Ok(Ok(s)) = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
        self_connect = matches!(run_peer(s, addr, false, sh, events.clone(), None, false).await, Err(NetError::SelfConnect));
    }
    let _ = events.send(Event::DialDone { addr, self_connect }).await;
}

async fn slot_clock(events: mpsc::Sender<Event>, genesis: u64, slot_secs: u64) {
    let (g, s) = (u128::from(genesis) * 1000, u128::from(slot_secs) * 1000);
    let now_ms = || SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let mut c = now_ms().saturating_sub(g) / s + 1;
    loop {
        let at = g + c * s;
        let wait = at.saturating_sub(now_ms());
        if wait > 0 {
            tokio::time::sleep(Duration::from_millis(u64::try_from(wait).unwrap_or(u64::MAX))).await;
        }
        let slot = u64::try_from(c).unwrap_or(u64::MAX);
        if events.send(Event::Slot(slot)).await.is_err() {
            return;
        }
        let vote_at = at + s / 2;
        let vote_wait = vote_at.saturating_sub(now_ms());
        if vote_wait > 0 {
            tokio::time::sleep(Duration::from_millis(u64::try_from(vote_wait).unwrap_or(u64::MAX))).await;
        }
        if events.send(Event::VoteDue(slot)).await.is_err() {
            return;
        }
        let cur = now_ms().saturating_sub(g) / s;
        c = (c + 1).max(cur);
    }
}

async fn ticker(events: mpsc::Sender<Event>) {
    let mut t = tokio::time::interval(TICK);
    loop {
        t.tick().await;
        if events.send(Event::Tick).await.is_err() {
            return;
        }
    }
}

pub const NODE_STOPPED: &str = "node stopped";

pub struct NodeHandle {
    events: mpsc::Sender<Event>,
    local_addr: Option<SocketAddr>,
    params: ConsensusParams,
    sh: Arc<Shared>,
    core: Option<JoinHandle<()>>,
    rt: Option<JoinHandle<()>>,
}

pub fn start(chain: Chain, cfg: Config) -> std::io::Result<NodeHandle> {
    start_with(chain, cfg, None)
}

pub fn start_with(chain: Chain, cfg: Config, voter: Option<Voter>) -> std::io::Result<NodeHandle> {
    let io = |e: ChainError| std::io::Error::other(e.to_string());
    let params = chain.params().clone();
    let genesis = chain.active_id(0).map_err(io)?.ok_or_else(|| std::io::Error::other("no genesis"))?;
    let height = chain.tip().map_err(io)?.1.ledger_height;
    let listener = match cfg.listen {
        Some(a) => {
            let l = std::net::TcpListener::bind(a)?;
            l.set_nonblocking(true)?;
            Some(l)
        }
        None => None,
    };
    let local_addr = listener.as_ref().map(std::net::TcpListener::local_addr).transpose()?;
    let sh = Arc::new(Shared {
        chain_id: params.chain_id,
        genesis,
        nonce: u64::from_le_bytes(random()),
        listen_port: local_addr.map_or(0, |a| a.port()),
        best_height: AtomicU64::new(height),
        next_peer: AtomicU64::new(1),
        inbound: AtomicUsize::new(0),
        inbound_sem: Arc::new(tokio::sync::Semaphore::new(crate::peer::INBOUND_GLOBAL_PERMITS)),
        handshake_sem: Arc::new(tokio::sync::Semaphore::new(crate::peer::MAX_CONCURRENT_HANDSHAKES)),
        metrics: NetMetrics::default(),
        bans: Mutex::new(HashMap::new()),
        notify: broadcast::channel(EVENT_BACKLOG).0,
        #[cfg(feature = "faults")]
        faults: Arc::default(),
    });
    let sh_handle = sh.clone();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let rt_handle = rt.handle().clone();
    let t = now();
    let mut book = match &cfg.addr_book {
        Some(p) => AddrBook::load(p, cfg.allow_private, t).unwrap_or_else(|e| {
            eprintln!("[net] address book {}: {e}; starting empty", p.display());
            AddrBook::new(cfg.allow_private)
        }),
        None => AddrBook::new(cfg.allow_private),
    };
    for s in &cfg.seeds {
        book.add_seed(*s, t);
    }
    let (ev_tx, ev_rx) = mpsc::channel(EVENT_QUEUE);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();

    let (sh2, ev2, connect, max_in) = (sh.clone(), ev_tx.clone(), cfg.connect.clone(), cfg.max_inbound);
    let clock = voter.is_some().then_some((params.genesis_timestamp, params.ledger.slot_secs));
    let rt_thread = std::thread::Builder::new().name("bombyx-net".into()).spawn(move || {
        rt.block_on(async move {
            if let Some(l) = listener {
                match TcpListener::from_std(l) {
                    Ok(l) => {
                        tokio::spawn(accept_loop(l, sh2.clone(), ev2.clone(), max_in));
                    }
                    Err(e) => eprintln!("[net] listener: {e}"),
                }
            }
            for a in connect {
                tokio::spawn(connector(a, sh2.clone(), ev2.clone()));
            }
            if let Some((g, s)) = clock {
                tokio::spawn(slot_clock(ev2.clone(), g, s));
            }
            tokio::spawn(ticker(ev2));
            let _ = stop_rx.await;
        });
        rt.shutdown_background();
    })?;

    let mut core = Core {
        chain,
        mempool: Mempool::new(cfg.mempool_bytes),
        pool: VotePool::new(),
        gossip: ledger::Gossip::default(),
        peers: HashMap::new(),
        rejects: HashSet::new(),
        req: HashMap::new(),
        inv_fallbacks: HashMap::new(),
        sh,
        verbose: cfg.verbose.then(|| cfg.listen.map(|a| format!(" {}", a.port())).unwrap_or_default()),
        book,
        book_path: cfg.addr_book.clone(),
        book_saved: Instant::now(),
        dialing: HashMap::new(),
        statics: cfg.connect.iter().copied().collect(),
        seeds: cfg.seeds.clone(),
        max_inbound: cfg.max_inbound,
        max_outbound: cfg.max_outbound,
        rt: rt_handle,
        events: ev_tx.clone(),
        voter,
        produce_state: produce::ProduceState::default(),
        durability: ledger::Durability::default(),
        grace_until: Instant::now() + if cfg.connect.is_empty() && cfg.seeds.is_empty() { Duration::ZERO } else { produce::STARTUP_GRACE },
    };
    core.init_gossip();
    core.restore_votes();
    let core_thread = std::thread::Builder::new().name("bombyx-core".into()).spawn(move || {
        core.run(ev_rx);
        let _ = stop_tx.send(());
    })?;
    Ok(NodeHandle { events: ev_tx, local_addr, params, sh: sh_handle, core: Some(core_thread), rt: Some(rt_thread) })
}

impl NodeHandle {
    #[cfg(feature = "faults")]
    pub fn faults(&self) -> Arc<Faults> {
        self.sh.faults.clone()
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    pub fn params(&self) -> &ConsensusParams {
        &self.params
    }

    pub fn subscribe(&self) -> broadcast::Receiver<NodeEvent> {
        self.sh.notify.subscribe()
    }

    fn request<T>(&self, f: impl FnOnce(Reply<T>) -> Local) -> Result<T, String> {
        let (tx, rx) = std_mpsc::sync_channel(1);
        self.events.blocking_send(Event::Local(f(tx))).map_err(|_| NODE_STOPPED.to_string())?;
        rx.recv().map_err(|_| NODE_STOPPED.to_string())
    }

    pub fn info(&self) -> Result<Info, String> {
        self.request(|reply| Local::Info { reply })
    }

    pub fn peers(&self) -> Result<PeersInfo, String> {
        self.request(|reply| Local::Peers { reply })
    }

    pub fn submit_mined(&self, entry: MEntry, cert: Certificate) -> Result<MinedOutcome, String> {
        self.request(|reply| Local::SubmitMined { entry: Box::new(entry), cert, reply })?
    }

    pub fn submit_tblock(&self, block: SignedTBlock) -> Result<AcceptOutcome, String> {
        self.request(|reply| Local::SubmitTBlock { block: Box::new(block), reply })?
    }

    pub fn mined_template(&self, payee: Address) -> Result<MinedTemplate, String> {
        self.request(|reply| Local::MinedTemplate { payee, reply })?
    }

    pub fn submit_vote(&self, vote: Vote) -> Result<bool, String> {
        self.request(|reply| Local::SubmitVote { vote: Box::new(vote), reply })
    }

    pub fn submit_tx(&self, tx: Transaction) -> Result<Hash48, String> {
        self.request(|reply| Local::SubmitTx { tx: Box::new(tx), reply })?
    }

    pub fn active_id(&self, height: u64) -> Result<Option<Hash48>, String> {
        self.request(|reply| Local::ActiveId { height, reply })?
    }

    pub fn seat(&self, mining_height: u64) -> Result<Option<bombyx_chain::SeatRecord>, String> {
        self.request(|reply| Local::Seat { mining_height, reply })?
    }

    pub fn settlement(&self, id: Hash48) -> Result<Option<Vec<bombyx_chain::Settlement>>, String> {
        self.request(|reply| Local::Settlement { id, reply })?
    }

    pub fn block(&self, at: BlockRef) -> Result<Option<BlockRaw>, String> {
        self.request(|reply| Local::Block { at, reply })?
    }

    pub fn mined_cert_bytes(&self, id: Hash48) -> Result<Option<u64>, String> {
        self.request(|reply| Local::MinedCertBytes { id, reply })?
    }

    pub fn mempool(&self) -> Result<Vec<Hash48>, String> {
        self.request(|reply| Local::Mempool { reply })
    }

    pub fn mempool_tx(&self, txid: Hash48) -> Result<Option<Transaction>, String> {
        self.request(|reply| Local::MempoolTx { txid, reply })
    }

    pub fn tx_check(&self, tx: Transaction) -> Result<TxCheck, String> {
        self.request(|reply| Local::TxCheck { tx: Box::new(tx), reply })?
    }

    pub fn order(&self, id: Hash48) -> Result<OrderState, String> {
        self.request(|reply| Local::Order { id, reply })?
    }

    pub fn account(&self, id: Hash32) -> Result<Option<bombyx_vm::Account>, String> {
        self.request(|reply| Local::Account { id, reply })?
    }

    pub fn snapshot(&self) -> Result<bombyx_chain::StateSnapshot, String> {
        self.request(|reply| Local::Snapshot { reply })?
    }

    pub fn receipts(&self, block: Hash48) -> Result<Option<Vec<bombyx_chain::ContractReceipt>>, String> {
        self.request(|reply| Local::Receipts { block, reply })?
    }

    pub fn spendable(&self, addr: Address) -> Result<Vec<(OutPoint, UtxoEntry)>, String> {
        self.request(|reply| Local::Spendable { addr, reply })?
    }

    pub fn tx(&self, txid: Hash48) -> Result<Option<ChainTx>, String> {
        self.request(|reply| Local::Tx { txid, reply })?
    }

    pub fn utxos(&self, addr: Address, timed: bool) -> Result<(u64, UtxoList), String> {
        self.request(|reply| Local::Utxos { addr, timed, reply })?
    }

    pub fn policy(&self, addr: Address) -> Result<Option<(SpendPolicy, u64)>, String> {
        self.request(|reply| Local::Policy { addr, reply })?
    }

    pub fn addr_txs(&self, addr: Address, before: Option<(u64, u32)>, limit: usize) -> Result<Vec<bombyx_chain::AddrTx>, String> {
        self.request(|reply| Local::AddrTxs { addr, before, limit, reply })?
    }

    pub fn addrs_used(&self, addrs: Vec<Address>) -> Result<Vec<bool>, String> {
        self.request(|reply| Local::AddrsUsed { addrs, reply })?
    }

    pub fn orders_of(&self, addr: Address) -> Result<(u64, OrderList), String> {
        self.request(|reply| Local::OrdersOf { addr, reply })?
    }

    pub fn block_fees(&self, id: Hash48) -> Result<Option<Vec<bombyx_chain::FeeSample>>, String> {
        self.request(|reply| Local::BlockFees { id, reply })?
    }

    pub fn test_tx(&self, tx: Transaction) -> Result<Result<Checked, String>, String> {
        self.request(|reply| Local::TestTx { tx: Box::new(tx), reply })
    }

    pub fn ban(&self, ip: IpAddr, duration: Duration) -> Result<(), String> {
        let until = Instant::now().checked_add(duration).ok_or("ban duration too long")?;
        self.request(|reply| Local::Ban { ip, until, reply })
    }

    pub fn unban(&self, ip: IpAddr) -> bool {
        let mut b = self.sh.bans();
        b.remove(&normalize_ip(ip)).is_some_and(|until| Instant::now() < until)
    }

    pub fn banned(&self) -> Vec<(IpAddr, Duration)> {
        let now = Instant::now();
        let mut v: Vec<_> = self.sh.bans().iter().filter(|(_, u)| **u > now).map(|(ip, u)| (*ip, *u - now)).collect();
        v.sort();
        v
    }

    pub fn metrics(&self) -> Metrics {
        self.sh.metrics.snapshot()
    }

    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        let _ = self.events.blocking_send(Event::Local(Local::Shutdown));
        if let Some(t) = self.core.take() {
            let _ = t.join();
        }
        if let Some(t) = self.rt.take() {
            let _ = t.join();
        }
    }
}

impl Drop for NodeHandle {
    fn drop(&mut self) {
        self.stop();
    }
}
