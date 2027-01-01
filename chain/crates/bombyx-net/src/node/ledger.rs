use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use bombyx_chain::votes::{JustifyOutcome, VOTE_WINDOW_SLOTS, VoteError, VoteOutcome, current_slot};
use bombyx_chain::{AcceptOutcome, ChainError, MinedOutcome};
use bombyx_consensus::{Certificate, CompactTBlock, Evidence, FinalProof, MEntry, Rebuilt, SignedTBlock, Vote, block_vote};
use bombyx_primitives::Hash48;
use bombyx_tx::Transaction;
use bombyx_tx::codec::Reader;

use super::{Core, NodeEvent, now};
use crate::message::{InvItem, InvKind, MAX_INV, Message};

pub const PENDING_MAX: usize = 64;
pub const PENDING_PER_PEER: usize = 16;
pub const PENDING_BYTES_PER_PEER: usize = 16 * 1024 * 1024;
pub const PENDING_TTL: Duration = Duration::from_secs(60);
pub const PENDING_BYTES: usize = 32 * 1024 * 1024;
pub const FRONTIER_MAX: usize = 256;
pub const PARKED_MAX: usize = 32;
pub const PARKED_PER_PEER: usize = 8;
pub const PARKED_PEERS_PER_BLOCK: usize = 4;
pub const PARKED_FALLBACK: Duration = Duration::from_secs(2);
pub const PARKED_TIMEOUT: Duration = Duration::from_secs(10);
pub const COMPACTS_PER_SLOT: u32 = 4;
pub const JUSTIFIED_PER_SLOT: u32 = 4;
pub const ASKED_MAX: usize = 64;
pub const ASK_TIMEOUT: Duration = Duration::from_secs(10);
pub const VOTE_TOKENS_PER_SEC: u64 = 500;
pub const VOTE_TOKENS_MAX: u64 = 4_000;
pub const EVIDENCE_TOKENS_PER_SEC: u64 = 4;
pub const EVIDENCE_TOKENS_MAX: u64 = 16;
pub const SYNC_LAG_SLOTS: u64 = 15;
pub const FRESH_SLOTS: u64 = 15;
pub const GOSSIP_VOTES_MAX: usize = 20_480;
pub const EVIDENCE_SENT_MAX: usize = 256;
pub const FRONTIER_BACK: u64 = 60;
pub const FRONTIER_KEEP: u64 = 720;
pub const PARTICIPATION_EPOCHS: u64 = 3;
pub const SEEN_LEADERS_SLOTS: u64 = 1_800;
pub const M_WAITING_MAX: usize = 500;
pub const FLUSH_BLOCKS: usize = 256;
pub const FLUSH_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

pub(super) struct Durability {
    deferred: bool,
    unflushed: usize,
    flushed_at: Instant,
}

impl Default for Durability {
    fn default() -> Self {
        Self { deferred: false, unflushed: 0, flushed_at: Instant::now() }
    }
}

// Allow a full initial `BLOCKS_IN_FLIGHT` (8) batch of out-of-order orphans from a peer before
// `VOTEPK` is populated at genesis, while still bounding unverified orphans globally.
const MAX_UNVERIFIED_ORPHAN_PER_PEER: usize = 8;
const MAX_UNVERIFIED_ORPHAN_GLOBAL: usize = 24;

#[derive(Default)]
pub(super) struct Pending {
    blocks: HashMap<Hash48, (SignedTBlock, Option<u64>, usize, Instant, bool)>,
    bytes: usize,
}

impl Pending {
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn contains(&self, id: &Hash48) -> bool {
        self.blocks.contains_key(id)
    }

    pub fn crowded_for(&self, peer: u64) -> bool {
        // Throttle only THIS peer's own orphan footprint so an attacker on another connection
        // can never freeze honest peers' block requests or IBD recovery.
        let (mut peer_count, mut peer_bytes) = (0usize, 0usize);
        for v in self.blocks.values() {
            if v.1 == Some(peer) {
                peer_count += 1;
                peer_bytes += v.2;
            }
        }
        peer_count >= PENDING_PER_PEER / 2 || peer_bytes >= PENDING_BYTES_PER_PEER / 2
    }

    pub fn get(&self, id: &Hash48) -> Option<&SignedTBlock> {
        self.blocks.get(id).map(|v| &v.0)
    }

    fn insert(&mut self, b: SignedTBlock, from: Option<u64>, verified: bool) {
        let id = b.id();
        if self.blocks.contains_key(&id) {
            return;
        }
        let size = b.encode().len();
        if !verified {
            if let Some(peer) = from {
                let unverified_peer = self.blocks.values().filter(|v| v.1 == Some(peer) && !v.4).count();
                if unverified_peer >= MAX_UNVERIFIED_ORPHAN_PER_PEER {
                    return;
                }
            }
            let unverified_global = self.blocks.values().filter(|v| !v.4).count();
            if unverified_global >= MAX_UNVERIFIED_ORPHAN_GLOBAL {
                // Evict the oldest unverified orphan from the peer holding the largest unverified footprint
                // so 3 connections from one attacker cannot lock out honest IBD orphans.
                let mut unv_by_peer: HashMap<Option<u64>, usize> = HashMap::new();
                for v in self.blocks.values().filter(|v| !v.4) {
                    *unv_by_peer.entry(v.1).or_insert(0) += 1;
                }
                let victim = self
                    .blocks
                    .iter()
                    .filter(|(_, v)| !v.4)
                    .max_by(|(_, a), (_, b)| {
                        let ac = unv_by_peer.get(&a.1).copied().unwrap_or(0);
                        let bc = unv_by_peer.get(&b.1).copied().unwrap_or(0);
                        ac.cmp(&bc).then_with(|| b.3.cmp(&a.3))
                    })
                    .map(|(k, _)| *k);
                let Some(vid) = victim else { return };
                if let Some(old) = self.blocks.remove(&vid) {
                    self.bytes -= old.2;
                }
            }
        }
        if let Some(peer) = from {
            let (mut peer_count, mut peer_bytes) = (0usize, 0usize);
            for v in self.blocks.values() {
                if v.1 == Some(peer) {
                    peer_count += 1;
                    peer_bytes += v.2;
                }
            }
            if peer_count >= PENDING_PER_PEER || peer_bytes.saturating_add(size) > PENDING_BYTES_PER_PEER {
                return;
            }
        }
        while !self.blocks.is_empty() && (self.blocks.len() >= PENDING_MAX || self.bytes + size > PENDING_BYTES) {
            // Always evict unverified orphans first; among entries of equal trust, evict the oldest entry
            // from the peer with the largest pending footprint (falling back to highest height).
            let mut by_peer: HashMap<Option<u64>, (usize, usize)> = HashMap::new();
            for v in self.blocks.values() {
                let e = by_peer.entry(v.1).or_insert((0, 0));
                e.0 += 1;
                e.1 += v.2;
            }
            let victim = self
                .blocks
                .iter()
                .max_by(|(_, a), (_, b)| {
                    let fa = by_peer[&a.1];
                    let fb = by_peer[&b.1];
                    (!a.4)
                        .cmp(&(!b.4))
                        .then_with(|| fa.cmp(&fb))
                        .then_with(|| a.0.header.ledger_height.cmp(&b.0.header.ledger_height))
                        .then_with(|| b.3.cmp(&a.3))
                })
                .map(|(k, _)| *k);
            let Some(old) = victim else { break };
            if let Some(v) = self.blocks.remove(&old) {
                self.bytes -= v.2;
            }
        }
        self.bytes += size;
        self.blocks.insert(id, (b, from, size, Instant::now(), verified));
    }

    fn take(&mut self, id: &Hash48) -> Option<(SignedTBlock, Option<u64>)> {
        let (b, f, size, _, _) = self.blocks.remove(id)?;
        self.bytes -= size;
        Some((b, f))
    }

    pub(super) fn drop_peer(&mut self, peer: u64) {
        self.blocks.retain(|_, v| {
            if v.1 == Some(peer) {
                self.bytes = self.bytes.saturating_sub(v.2);
                false
            } else {
                true
            }
        });
    }

    fn prune_expired(&mut self) {
        self.blocks.retain(|_, v| {
            if v.3.elapsed() > PENDING_TTL {
                self.bytes = self.bytes.saturating_sub(v.2);
                false
            } else {
                true
            }
        });
    }
}

pub(super) struct Parked {
    compact: CompactTBlock,
    at: Instant,
    asked: bool,
    fallback: bool,
    verified: bool,
    txs: HashMap<Hash48, Transaction>,
    votes: HashMap<Hash48, Vote>,
}

#[derive(Default)]
pub(super) struct Gossip {
    pub pending: Pending,
    pub parked: HashMap<(Hash48, u64), Parked>,
    pub(super) votes: HashMap<Hash48, (Vote, u64)>,
    pub(super) parts: HashMap<(u64, Hash48), Hash48>,
    seen_leaders: HashMap<(Hash48, u64), Hash48>,
    pub frontier: BTreeSet<(u64, Hash48)>,
    m_waiting: HashMap<Hash48, Vec<(Hash48, u64)>>,
    m_waiting_len: usize,
    proofs: HashMap<Hash48, Vec<u8>>,
    proof_best: HashMap<(u64, Hash48), (u64, bool)>,
    evidence_sent: HashSet<(Hash48, Option<u64>)>,
    next_proof_epoch: u64,
    asked: HashMap<(u64, Hash48, u64), (u64, Instant)>,
}

fn decode_vote(b: &[u8]) -> Option<Vote> {
    let mut r = Reader::new(b);
    let v = Vote::read(&mut r).ok()?;
    r.finish().ok()?;
    Some(v)
}

impl Core {
    pub(super) fn init_gossip(&mut self) {
        let mh = self.chain.tip().map(|t| t.1.mining_height).unwrap_or(0);
        if let Ok(v) = self.chain.mined_since(mh.saturating_sub(FRONTIER_BACK)) {
            self.gossip.frontier.extend(v);
        }
        if let Ok(r) = self.pool.root(&self.chain) {
            self.gossip.next_proof_epoch = r.epoch;
        }
    }

    pub(super) fn slot_now(&self) -> u64 {
        current_slot(&self.chain, now())
    }

    pub(super) fn synced(&self) -> bool {
        let Ok((_, e)) = self.chain.tip() else { return false };
        if e.slot.saturating_add(SYNC_LAG_SLOTS) >= self.slot_now() {
            return true;
        }
        if Instant::now() < self.grace_until {
            return false;
        }
        !self.peers.values().any(|p| p.inflight_of(InvKind::Block) > 0 || p.last_block.is_some_and(|t| t.elapsed() < super::produce::PROGRESS_WINDOW))
    }

    pub(super) fn known_vote(&self, id: &Hash48) -> bool {
        self.gossip.votes.contains_key(id)
    }

    pub(super) fn known_proof(&self, id: &Hash48) -> bool {
        self.gossip.proofs.contains_key(id)
    }

    pub(super) fn vote_bytes(&self, id: &Hash48) -> Option<Vec<u8>> {
        self.gossip.votes.get(id).map(|(v, _)| v.encode())
    }

    pub(super) fn proof_bytes(&self, id: &Hash48) -> Option<Vec<u8>> {
        self.gossip.proofs.get(id).cloned()
    }

    pub(super) fn frontier_ids(&self) -> Vec<Hash48> {
        let mh = self.chain.tip().map(|t| t.1.mining_height).unwrap_or(0);
        self.gossip.frontier.iter().filter(|(h, _)| h.saturating_add(FRONTIER_BACK) > mh).take(MAX_INV).map(|(_, id)| *id).collect()
    }

    pub(super) fn push_all(&mut self, m: &Message, except: Option<u64>) {
        let ids: Vec<u64> = self.peers.keys().copied().filter(|p| Some(*p) != except).collect();
        for p in ids {
            self.send(p, m);
        }
    }

    fn request(&mut self, peer: u64, kind: InvKind, ids: &[Hash48]) {
        self.request_inner(peer, kind, ids, true);
    }

    fn request_speculative(&mut self, peer: u64, kind: InvKind, ids: &[Hash48]) {
        self.request_inner(peer, kind, ids, false);
    }

    fn request_inner(&mut self, peer: u64, kind: InvKind, ids: &[Hash48], announced: bool) {
        let t = Instant::now();
        let cap = super::in_flight_cap(kind);
        let mut req = Vec::new();
        for id in ids {
            let it = InvItem { kind, id: *id };
            if self.req.contains_key(&it) {
                continue;
            }
            let Some(p) = self.peers.get_mut(&peer) else { return };
            if p.inflight_of(kind) >= cap {
                break;
            }
            p.inflight.insert(it, (t, announced));
            self.req.insert(it, peer);
            req.push(it);
        }
        for chunk in req.chunks(crate::message::MAX_GETDATA) {
            if !self.send(peer, &Message::GetData(chunk.to_vec())) {
                return;
            }
        }
    }

    fn disconnected_since(&self, old: Hash48) -> usize {
        let mut n = 0;
        let mut id = old;
        while let Ok(Some(e)) = self.chain.tindex(&id) {
            if self.chain.active_id(e.ledger_height).ok().flatten() == Some(id) {
                break;
            }
            n += 1;
            id = e.parent;
        }
        n
    }

    pub(super) fn settle(&mut self, old_tip: Hash48) {
        if let Ok((tip, _)) = self.chain.tip()
            && tip != old_tip
        {
            let d = self.disconnected_since(old_tip);
            self.on_new_tip(old_tip, d);
        }
        self.relay_new_proofs();
        self.relay_evidence();
    }

    pub(super) fn tip_id(&self) -> Hash48 {
        self.chain.tip().map(|t| t.0).unwrap_or(Hash48::ZERO)
    }

    pub(super) fn on_new_tip(&mut self, old_tip: Hash48, disconnected: usize) {
        let mut back = Vec::new();
        let mut id = old_tip;
        for _ in 0..disconnected {
            let Ok(Some(b)) = self.chain.block(&id) else { break };
            id = b.header.parent;
            back.push(b);
        }
        back.reverse();
        let txs: Vec<Transaction> = back.into_iter().flat_map(|b| b.txs).collect();
        let (removed, readded) = self.mempool.resync(&self.chain, txs);
        if removed > 0 {
            self.sh.metrics.mempool_removed.fetch_add(u64::try_from(removed).unwrap_or(u64::MAX), std::sync::atomic::Ordering::Relaxed);
        }
        if disconnected > 0 {
            let depth = u64::try_from(disconnected).unwrap_or(u64::MAX);
            self.sh.metrics.reorgs.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.sh.metrics.reorg_max_depth.fetch_max(depth, std::sync::atomic::Ordering::Relaxed);
        }
        self.rejects.clear();
        if let Ok((tip, e)) = self.chain.tip() {
            self.sh.best_height.store(e.ledger_height, std::sync::atomic::Ordering::Relaxed);
            let final_h = self.chain.final_block().map(|(_, fe)| fe.ledger_height).unwrap_or(0);
            let stale_side_floor = e.ledger_height.saturating_sub(crate::message::MAX_INV as u64 / 2);
            for p in self.peers.values_mut() {
                if p.last_side.is_some_and(|(lh, _)| lh <= final_h || lh < stale_side_floor) {
                    p.last_side = None;
                }
            }
            let keep = e.mining_height.saturating_sub(FRONTIER_KEEP);
            self.gossip.frontier.retain(|(h, _)| *h > keep);
            self.log(|| format!("new tip {tip} height {} (reorg {disconnected}, mempool {}, removed {removed})", e.ledger_height, self.mempool.len()));
            let _ = self.sh.notify.send(NodeEvent::NewTip { id: tip, height: e.ledger_height, mining_height: e.mining_height, disconnected });
        }
        for id in readded {
            self.announce(InvItem { kind: InvKind::Tx, id }, None);
            let addrs = self.pay_addrs(&id);
            let _ = self.sh.notify.send(NodeEvent::NewTx { txid: id, addrs });
        }
        self.collect_parts();
        self.cast_on_tip();
    }

    pub(super) fn relay_own_vote(&mut self, v: Vote) {
        let id = v.id();
        let bytes = v.encode();
        let ts = v.link.target_slot;
        self.gossip.votes.insert(id, (v, ts));
        #[cfg(feature = "faults")]
        if self.hold_vote(&bytes) {
            return;
        }
        self.push_all(&Message::Vote(bytes), None);
    }

    #[cfg(feature = "faults")]
    pub(super) fn mark_leader_seen(&mut self, b: &SignedTBlock) {
        self.gossip.seen_leaders.insert((b.header.leader_key, b.header.slot), b.id());
    }

    fn durability_mode(&mut self) {
        let defer = !self.synced();
        if defer == self.durability.deferred {
            return;
        }
        match self.chain.set_deferred_durability(defer) {
            Ok(()) => {
                self.durability = Durability { deferred: defer, ..Durability::default() };
                self.log(|| format!("storage durability {}", if defer { "deferred while catching up" } else { "immediate" }));
            }
            Err(e) => self.log(|| format!("storage durability: {e}")),
        }
    }

    fn flush_if_due(&mut self, wrote: bool) {
        let d = &mut self.durability;
        if !d.deferred {
            return;
        }
        d.unflushed += usize::from(wrote);
        if d.unflushed == 0 || (d.unflushed < FLUSH_BLOCKS && d.flushed_at.elapsed() < FLUSH_EVERY) {
            return;
        }
        match self.chain.flush() {
            Ok(()) => {
                self.durability.unflushed = 0;
                self.durability.flushed_at = Instant::now();
            }
            Err(e) => self.log(|| format!("storage flush: {e}")),
        }
    }

    pub(super) fn durability_tick(&mut self) {
        self.durability_mode();
        self.flush_if_due(false);
    }

    pub(super) fn accept_t(&mut self, b: SignedTBlock, from: Option<u64>) -> Result<AcceptOutcome, ChainError> {
        self.durability_mode();
        let old = self.tip_id();
        let t = Instant::now();
        let r = self.chain.accept_tblock(&b, now());
        self.flush_if_due(matches!(&r, Ok(o) if !matches!(o, AcceptOutcome::AlreadyKnown)));
        let id = b.id();
        match &r {
            Ok(AcceptOutcome::AlreadyKnown) => {
                self.gossip.parked.retain(|(bid, _), _| *bid != id);
            }
            Ok(o) => {
                self.gossip.parked.retain(|(bid, _), _| *bid != id);
                let elapsed_us = u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX);
                self.sh.metrics.blocks_accepted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.sh.metrics.last_block_accept_us.store(elapsed_us, std::sync::atomic::Ordering::Relaxed);
                self.log(|| format!("tblock {} slot {} {id} txs {} accept {elapsed_us} us -> {o:?}", b.header.ledger_height, b.header.slot, b.txs.len()));
                if let Some(p) = from.and_then(|f| self.peers.get_mut(&f)) {
                    match o {
                        AcceptOutcome::NewTip { .. } => {
                            p.progress = true;
                            p.last_side = None;
                            p.last_block = Some(Instant::now());
                            p.best_height = p.best_height.max(b.header.ledger_height);
                            p.stall_strikes = p.stall_strikes.saturating_sub(1);
                        }
                        AcceptOutcome::SideChain => {
                            if p.last_side.is_none_or(|(lh, _)| b.header.ledger_height > lh) {
                                p.progress = true;
                                p.last_side = Some((b.header.ledger_height, id));
                            }
                            p.best_height = p.best_height.max(b.header.ledger_height);
                            p.stall_strikes = p.stall_strikes.saturating_sub(1);
                        }
                        AcceptOutcome::AlreadyKnown => {}
                    }
                }
                if let Err(e) = self.pool.on_block(&self.chain, &b, now()) {
                    self.log(|| format!("vote pool: {e}"));
                }
                let key = (b.header.leader_key, b.header.slot);
                if matches!(o, AcceptOutcome::NewTip { .. }) {
                    if b.header.slot.saturating_add(FRESH_SLOTS) < self.slot_now() {
                        self.announce(InvItem { kind: InvKind::Block, id }, from);
                    } else if let std::collections::hash_map::Entry::Vacant(v) = self.gossip.seen_leaders.entry(key) {
                        v.insert(id);
                        self.push_all(&Message::Compact(CompactTBlock::of(&b).encode()), from);
                    }
                }
                self.settle(old);
            }
            Err(ChainError::UnknownParent | ChainError::MinedUnknown(_)) => {
                if let Err(e) = b.check_stateless(&self.chain.params().chain_id) {
                    if let Some(f) = from {
                        self.ban(f, &format!("malformed orphan tblock: {e}"));
                    }
                    return r;
                }
                let final_h = self.chain.final_block().map(|(_, e)| e.ledger_height).unwrap_or(0);
                if b.header.ledger_height <= final_h || b.header.slot > self.slot_now().saturating_add(2) {
                    return r;
                }
                let verified = match self.chain.vote_pk(&b.header.leader_key) {
                    Ok(Some(pk)) => {
                        if !b.header.verify_leader(&pk, &b.leader_sig) {
                            if let Some(f) = from {
                                self.ban(f, "invalid leader signature on orphan tblock");
                            }
                            return r;
                        }
                        true
                    }
                    _ => false,
                };
                let missing = self.missing_mined(&b);
                let orphan = matches!(r, Err(ChainError::UnknownParent));
                // Only treat a pending block as `verified` if its leader signature actually verified against
                // a known vote key; unauthenticated MinedUnknown blocks must remain subject to unverified caps.
                self.gossip.pending.insert(b, from, verified);
                if let Some(f) = from {
                    self.request(f, InvKind::Mined, &missing);
                    if orphan {
                        self.get_blocks_throttled(f);
                    }
                }
            }
            Err(ChainError::TimeTooNew | ChainError::NotAfterFinal) => {}
            Err(e @ ChainError::Store(_)) => self.log(|| format!("storage error: {e}")),
            Err(e) => {
                self.sh.metrics.blocks_rejected.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if let Some(f) = from {
                    self.ban(f, &format!("invalid tblock: {e}"));
                }
            }
        }
        r
    }

    fn missing_mined(&self, b: &SignedTBlock) -> Vec<Hash48> {
        b.mined.iter().map(MEntry::id).filter(|m| !matches!(self.chain.mindex(m), Ok(Some(_)))).collect()
    }

    fn refetch_pending_mined(&mut self) {
        let mut asks: Vec<(u64, Hash48)> = Vec::new();
        for (b, from, _, _, _) in self.gossip.pending.blocks.values() {
            let Some(peer) = from.filter(|f| self.peers.contains_key(f)).or_else(|| self.peers.keys().next().copied()) else { return };
            for m in self.missing_mined(b) {
                if !self.req.contains_key(&InvItem { kind: InvKind::Mined, id: m }) {
                    asks.push((peer, m));
                }
            }
        }
        for (peer, m) in asks {
            self.request(peer, InvKind::Mined, &[m]);
        }
    }

    pub(super) fn drain_pending(&mut self) {
        let mut drained = false;
        loop {
            let ready: Vec<Hash48> = self
                .gossip
                .pending
                .blocks
                .iter()
                .filter(|(_, (b, ..))| {
                    matches!(self.chain.tindex(&b.header.parent), Ok(Some(_)))
                        && b.mined.iter().all(|m| matches!(self.chain.mindex(&m.id()), Ok(Some(_))))
                })
                .map(|(id, _)| *id)
                .collect();
            if ready.is_empty() {
                break;
            }
            drained = true;
            for id in ready {
                if let Some((b, f)) = self.gossip.pending.take(&id) {
                    let _ = self.accept_t(b, f);
                }
            }
        }
        if drained {
            let waiting: Vec<u64> = self.peers.iter().filter(|(_, p)| !p.want.is_empty()).map(|(id, _)| *id).collect();
            for pid in waiting {
                self.pump(pid);
            }
        }
    }

    pub(super) fn accept_m(&mut self, e: MEntry, cert: Certificate, from: Option<u64>) -> Result<MinedOutcome, ChainError> {
        self.durability_mode();
        let id = e.id();
        let r = self.chain.accept_mined(&e, &cert, now());
        self.flush_if_due(matches!(r, Ok(MinedOutcome::Accepted)));
        match &r {
            Ok(MinedOutcome::Accepted) => {
                self.log(|| format!("mined {} {id}", e.header.height));
                if let Some(p) = from.and_then(|f| self.peers.get_mut(&f)) {
                    p.stall_strikes = p.stall_strikes.saturating_sub(1);
                }
                self.gossip.frontier.insert((e.header.height, id));
                while self.gossip.frontier.len() > FRONTIER_MAX {
                    self.gossip.frontier.pop_first();
                }
                self.announce(InvItem { kind: InvKind::Mined, id }, from);
                if let Some(children) = self.gossip.m_waiting.remove(&id) {
                    self.gossip.m_waiting_len -= children.len();
                    for (child, peer) in children {
                        self.request(peer, InvKind::Mined, &[child]);
                    }
                }
                self.drain_pending();
                let waiting: Vec<(Hash48, u64)> = self.gossip.parked.keys().copied().collect();
                for key in waiting {
                    self.try_compact(&key);
                }
            }
            Ok(_) => {}
            Err(ChainError::UnknownParent) => {
                if let Some(f) = from {
                    if self.gossip.m_waiting_len >= M_WAITING_MAX {
                        self.gossip.m_waiting.clear();
                        self.gossip.m_waiting_len = 0;
                    }
                    let w = self.gossip.m_waiting.entry(e.header.parent).or_default();
                    if !w.iter().any(|(c, _)| *c == id) {
                        w.push((id, f));
                        self.gossip.m_waiting_len += 1;
                    }
                    if self.synced() {
                        self.request(f, InvKind::Mined, &[e.header.parent]);
                    }
                }
            }
            Err(ChainError::TimeTooNew | ChainError::NotAfterFinal) => {}
            Err(err @ ChainError::Store(_)) => self.log(|| format!("storage error: {err}")),
            Err(ChainError::Block(be)) if be.is_certificate_only() => {
                if let Some(f) = from {
                    self.drop_peer(f, &format!("bad certificate: {be}"));
                }
            }
            Err(err) => {
                if let Some(f) = from {
                    self.ban(f, &format!("invalid mined block: {err}"));
                }
            }
        }
        r
    }

    pub(super) fn on_mined_msg(&mut self, peer: u64, bytes: &[u8]) {
        let Ok((e, cert)) = MEntry::decode_mined(bytes) else {
            return self.ban(peer, "malformed mined block");
        };
        let mid = e.id();
        if self.take_inflight(peer, InvKind::Mined, &mid).is_none() && !self.take_recent_inflight(peer, InvKind::Mined, &mid) {
            return self.drop_peer(peer, "unsolicited mined block");
        }
        let _ = self.accept_m(e, cert, Some(peer));
        self.pump(peer);
    }

    pub(super) fn take_inflight(&mut self, peer: u64, kind: InvKind, id: &Hash48) -> Option<bool> {
        let it = InvItem { kind, id: *id };
        let p = self.peers.get_mut(&peer)?;
        let (_, announced) = p.inflight.remove(&it)?;
        p.last_rx = Instant::now();
        self.req.remove(&it);
        Some(announced)
    }

    pub(super) fn take_inflight_miss(&mut self, peer: u64, kind: InvKind, id: &Hash48) -> Option<bool> {
        let it = InvItem { kind, id: *id };
        let p = self.peers.get_mut(&peer)?;
        let (_, announced) = p.inflight.remove(&it)?;
        self.req.remove(&it);
        Some(announced)
    }

    pub(super) fn take_recent_inflight(&mut self, peer: u64, kind: InvKind, id: &Hash48) -> bool {
        let it = InvItem { kind, id: *id };
        let Some(p) = self.peers.get_mut(&peer) else { return false };
        p.recent_inflight.remove(&it).is_some_and(|t| t.elapsed() <= super::REQUEST_TIMEOUT)
    }

    fn fallback_fetch_block(&mut self, id: Hash48, avoid: u64) {
        if matches!(self.chain.tindex(&id), Ok(Some(_))) || self.gossip.pending.contains(&id) {
            return;
        }
        let other = self
            .peers
            .iter()
            .filter(|(pid, _)| **pid != avoid)
            .max_by_key(|(_, p)| (p.best_height, p.last_block))
            .map(|(pid, _)| *pid);
        if let Some(other) = other {
            self.request_speculative(other, InvKind::Block, &[id]);
        }
    }

    pub(super) fn on_compact_msg(&mut self, peer: u64, bytes: &[u8]) {
        let Ok(c) = CompactTBlock::decode(bytes) else {
            return self.ban(peer, "malformed compact block");
        };
        let id = c.id();
        let key = (id, peer);
        if matches!(self.chain.tindex(&id), Ok(Some(_)))
            || self.gossip.pending.contains(&id)
            || self.gossip.parked.contains_key(&key)
        {
            return;
        }
        let slot_now = self.slot_now();
        let Some(p) = self.peers.get_mut(&peer) else { return };
        if p.compact_slot.0 == slot_now {
            p.compact_slot.1 += 1;
        } else {
            p.compact_slot = (slot_now, 1);
        }
        if p.compact_slot.1 > COMPACTS_PER_SLOT {
            return;
        }
        if self.gossip.parked.keys().filter(|(bid, _)| *bid == id).count() >= PARKED_PEERS_PER_BLOCK {
            return;
        }
        if self.gossip.parked.keys().filter(|(_, pid)| *pid == peer).count() >= PARKED_PER_PEER {
            return;
        }
        // Validate header/leader before inserting into or evicting from the parked cache.
        let verified = match self.chain.relay_check(&c.header, &c.leader_sig, &c.mined, now()) {
            Ok(()) => true,
            Err(ChainError::MinedUnknown(_)) => {
                // Only count as verified if the leader's vote key was already known (and sig checked).
                self.chain.vote_pk(&c.header.leader_key).ok().flatten().is_some()
            }
            Err(ChainError::UnknownParent) => {
                self.get_blocks(peer);
                return;
            }
            Err(ChainError::TimeTooNew | ChainError::InvalidParent | ChainError::NotAfterFinal) => return,
            Err(e @ ChainError::Store(_)) => {
                self.log(|| format!("storage error: {e}"));
                return;
            }
            Err(e) => return self.ban(peer, &format!("bad compact block: {e}")),
        };
        if !verified && self.gossip.parked.iter().any(|((_, pid), v)| *pid == peer && !v.verified) {
            return;
        }
        if self.gossip.parked.len() >= PARKED_MAX {
            let old = self
                .gossip
                .parked
                .iter()
                .filter(|(_, v)| verified || !v.verified)
                .min_by_key(|(_, v)| (v.verified, v.at))
                .map(|(k, _)| *k);
            let Some(old) = old else { return };
            self.gossip.parked.remove(&old);
        }
        let parked = Parked {
            compact: c,
            at: Instant::now(),
            asked: false,
            fallback: false,
            verified,
            txs: HashMap::new(),
            votes: HashMap::new(),
        };
        self.gossip.parked.insert(key, parked);
        self.try_compact(&key);
    }

    pub(super) fn try_compact(&mut self, key: &(Hash48, u64)) {
        let (id, from) = *key;
        if matches!(self.chain.tindex(&id), Ok(Some(_))) || self.gossip.pending.contains(&id) {
            self.gossip.parked.retain(|(bid, _), _| *bid != id);
            return;
        }
        let Some(p) = self.gossip.parked.get(key) else { return };
        let c = p.compact.clone();
        match self.chain.relay_check(&c.header, &c.leader_sig, &c.mined, now()) {
            Ok(()) => {}
            Err(ChainError::MinedUnknown(_)) => {
                let missing: Vec<Hash48> = c.mined.iter().copied().filter(|m| !matches!(self.chain.mindex(m), Ok(Some(_)))).collect();
                self.request(from, InvKind::Mined, &missing);
                return;
            }
            Err(ChainError::UnknownParent) => {
                self.gossip.parked.remove(key);
                self.get_blocks(from);
                return;
            }
            Err(ChainError::TimeTooNew | ChainError::InvalidParent | ChainError::NotAfterFinal) => {
                self.gossip.parked.remove(key);
                return;
            }
            Err(e @ ChainError::Store(_)) => {
                self.gossip.parked.remove(key);
                self.log(|| format!("storage error: {e}"));
                return;
            }
            Err(e) => {
                self.gossip.parked.remove(key);
                return self.ban(from, &format!("bad compact block: {e}"));
            }
        }
        let rebuilt = {
            let Some(p) = self.gossip.parked.get(key) else { return };
            let (mempool, cache, chain) = (&self.mempool, &self.gossip.votes, &self.chain);
            c.rebuild(
                |m| chain.mined(m).ok().flatten().map(|x| x.0),
                |w| p.txs.get(w).cloned().or_else(|| mempool.get_wtx(w)),
                |v| p.votes.get(v).cloned().or_else(|| cache.get(v).map(|x| x.0.clone())),
            )
        };
        match rebuilt {
            Err(e) => {
                self.gossip.parked.remove(key);
                self.ban(from, &format!("compact block does not match header: {e}"));
                if !self.gossip.parked.keys().any(|(bid, _)| *bid == id) {
                    self.fallback_fetch_block(id, from);
                }
            }
            Ok(Rebuilt::Missing(m)) => {
                let Some(p) = self.gossip.parked.get_mut(key) else { return };
                if p.asked || !m.mined.is_empty() {
                    return;
                }
                // Snapshot already-available mempool txs and gossip votes so an eviction during the
                // GetBlockTxn RTT cannot invalidate the peer's response and trigger a false disconnect.
                for w in &c.txs {
                    if !p.txs.contains_key(w)
                        && let Some(t) = self.mempool.get_wtx(w)
                    {
                        p.txs.insert(*w, t);
                    }
                }
                for vid in c.votes.iter().chain(c.final_proof.iter().flat_map(|(_, vs)| vs.iter())) {
                    if !p.votes.contains_key(vid)
                        && let Some((v, _)) = self.gossip.votes.get(vid)
                    {
                        p.votes.insert(*vid, v.clone());
                    }
                }
                p.asked = true;
                self.send(from, &Message::GetBlockTxn { id, txs: m.txs, votes: m.votes });
            }
            Ok(Rebuilt::Block(b)) => {
                self.gossip.parked.retain(|(bid, _), _| *bid != id);
                let _ = self.accept_t(b, Some(from));
            }
        }
    }

    pub(super) fn on_get_block_txn(&mut self, peer: u64, id: Hash48, txs: &[u16], votes: &[u16]) {
        if txs.is_empty() && votes.is_empty() {
            return;
        }
        // Only serve compact-block reconstructions for recent unfinalized blocks or pending orphans,
        // and charge proportional read/decode + response tokens BEFORE deserializing multi-MB blocks.
        let (pending_hit, raw_len) = match self.gossip.pending.get(&id) {
            Some(b) => (Some(b.clone()), b.encode().len()),
            None => {
                let Ok(Some(e)) = self.chain.tindex(&id) else { return };
                let final_h = self.chain.final_block().map(|(_, f)| f.ledger_height).unwrap_or(0);
                if e.ledger_height <= final_h && e.slot.saturating_add(FRESH_SLOTS.saturating_mul(4)) < self.slot_now() {
                    return;
                }
                let Ok(Some(raw)) = self.chain.block_bytes(&id) else { return };
                (None, raw.len())
            }
        };
        let decode_cost = ((raw_len as u64) / 4096).max(64);
        if !self.peers.get_mut(&peer).is_some_and(|p| p.take_data_tokens(decode_cost)) {
            return;
        }
        let block = match pending_hit {
            Some(b) => Some(b),
            None => self.chain.block(&id).ok().flatten(),
        };
        let Some(b) = block else { return };
        let mut out_txs = Vec::with_capacity(txs.len());
        let mut out_bytes = 0usize;
        for i in txs {
            let Some(t) = b.txs.get(usize::from(*i)) else { return self.ban(peer, "getblocktxn index out of range") };
            let enc = t.encode();
            out_bytes = out_bytes.saturating_add(enc.len());
            out_txs.push(enc);
        }
        let mut out_votes = Vec::with_capacity(votes.len());
        for i in votes {
            let Some(v) = block_vote(&b, usize::from(*i)) else { return self.ban(peer, "getblocktxn index out of range") };
            let enc = v.encode();
            out_bytes = out_bytes.saturating_add(enc.len());
            out_votes.push(enc);
        }
        if out_bytes > 4096
            && let Some(p) = self.peers.get_mut(&peer)
        {
            p.data_tokens = p.data_tokens.saturating_sub((out_bytes as u64) / 4096);
        }
        self.send(peer, &Message::BlockTxn { id, txs: out_txs, votes: out_votes });
    }

    pub(super) fn on_block_txn(&mut self, peer: u64, id: Hash48, txs: Vec<Vec<u8>>, votes: Vec<Vec<u8>>) {
        if matches!(self.chain.tindex(&id), Ok(Some(_))) || self.gossip.pending.contains(&id) {
            return;
        }
        let key = (id, peer);
        let Some(p) = self.gossip.parked.get_mut(&key) else {
            return self.drop_peer(peer, "unsolicited blocktxn");
        };
        if !p.asked {
            return self.drop_peer(peer, "unsolicited blocktxn");
        }
        if let Some(peer_state) = self.peers.get_mut(&peer) {
            peer_state.last_rx = Instant::now();
        }
        for raw in &txs {
            let Ok(t) = Transaction::decode(raw) else { return self.ban(peer, "malformed tx in blocktxn") };
            p.txs.insert(t.wtxid(), t);
        }
        for raw in &votes {
            let Some(v) = decode_vote(raw) else { return self.ban(peer, "malformed vote in blocktxn") };
            p.votes.insert(v.id(), v);
        }
        p.asked = false;
        self.try_compact(&key);
        if self.gossip.parked.remove(&key).is_some() {
            self.drop_peer(peer, "blocktxn did not complete the block");
            if !self.gossip.parked.keys().any(|(bid, _)| *bid == id) {
                self.fallback_fetch_block(id, peer);
            }
        }
    }

    pub(super) fn on_vote_msg(&mut self, peer: u64, bytes: &[u8]) {
        let Some(v) = decode_vote(bytes) else { return self.ban(peer, "malformed vote") };
        let id = v.id();
        let _ = self.take_inflight(peer, InvKind::Vote, &id);
        {
            let Some(p) = self.peers.get_mut(&peer) else { return };
            let ms = u64::try_from(p.vote_refill.elapsed().as_millis()).unwrap_or(u64::MAX);
            let refill = ms.saturating_mul(VOTE_TOKENS_PER_SEC) / 1000;
            if refill > 0 {
                p.vote_tokens = p.vote_tokens.saturating_add(refill).min(VOTE_TOKENS_MAX);
                p.vote_refill = Instant::now();
            }
            if p.vote_tokens == 0 {
                return;
            }
            p.vote_tokens -= 1;
        }
        self.on_vote(v, Some(peer));
    }

    pub(super) fn on_vote(&mut self, v: Vote, from: Option<u64>) {
        let id = v.id();
        if !self.synced() {
            return;
        }
        if self.known_vote(&id) {
            return self.on_participation(v, None);
        }
        let c = self.slot_now();
        if v.link.target_slot.saturating_add(VOTE_WINDOW_SLOTS) >= c {
            let old = self.tip_id();
            let r = self.pool.add_vote(&self.chain, v.clone(), now());
            match r {
                Ok(VoteOutcome::Counted) => {
                    self.sh.metrics.votes_counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let ts = v.link.target_slot;
                    if self.gossip.votes.len() >= GOSSIP_VOTES_MAX
                        && let Some(old_id) = self
                            .gossip
                            .votes
                            .iter()
                            .filter(|(_, (_, s))| *s != u64::MAX)
                            .min_by_key(|(_, (_, s))| *s)
                            .map(|(k, _)| *k)
                    {
                        self.gossip.votes.remove(&old_id);
                    }
                    let stored = if self.gossip.votes.len() < GOSSIP_VOTES_MAX {
                        self.gossip.votes.insert(id, (v.clone(), ts));
                        true
                    } else {
                        false
                    };
                    if let Some(f) = from {
                        if stored {
                            self.announce(InvItem { kind: InvKind::Vote, id }, from);
                        }
                        if let Ok(Some((epoch, block, slot))) = self.pool.missing_source(&self.chain, &v.link) {
                            self.ask_justified(f, epoch, block, slot);
                        }
                    }
                    self.on_participation(v, None);
                }
                Ok(VoteOutcome::Pending | VoteOutcome::Duplicate | VoteOutcome::Equivocation) => {}
                Err(VoteError::Signature | VoteError::Link | VoteError::NotMember) => {
                    if let Some(f) = from {
                        self.ban(f, "invalid vote");
                    }
                }
                Err(VoteError::Chain(e)) => self.log(|| format!("vote pool: {e}")),
                Err(VoteError::Epoch | VoteError::Window) => self.on_participation(v, from),
                Err(_) => {}
            }
            self.settle(old);
            return;
        }
        self.on_participation(v, from);
    }

    pub(super) fn on_participation(&mut self, v: Vote, from: Option<u64>) {
        let Ok((_, tip)) = self.chain.tip() else { return };
        let l = self.chain.params().ledger.epoch_len;
        let e_tip = tip.mining_height / l;
        let k = (e_tip.saturating_sub(PARTICIPATION_EPOCHS)..e_tip).find(|k| self.chain.sample_slot(*k).ok().flatten() == Some(v.link.target_slot));
        let Some(k) = k else { return };
        self.register_part(k, v, from);
    }

    fn collect_parts(&mut self) {
        let Ok((_, tip)) = self.chain.tip() else { return };
        let e_tip = tip.mining_height / self.chain.params().ledger.epoch_len;
        let samples: Vec<(u64, u64)> = (e_tip.saturating_sub(PARTICIPATION_EPOCHS)..e_tip).filter_map(|k| self.chain.sample_slot(k).ok().flatten().map(|t| (k, t))).collect();
        let found: Vec<(u64, Vote)> = self
            .gossip
            .votes
            .values()
            .filter_map(|(v, _)| samples.iter().find(|(_, t)| *t == v.link.target_slot).map(|(k, _)| (*k, v)))
            .filter(|(k, v)| !self.gossip.parts.contains_key(&(*k, v.key)))
            .map(|(k, v)| (k, v.clone()))
            .collect();
        for (k, v) in found {
            self.register_part(k, v, None);
        }
    }

    fn register_part(&mut self, k: u64, v: Vote, from: Option<u64>) {
        if self.gossip.parts.contains_key(&(k, v.key)) {
            return;
        }
        if self.chain.participation_counted(k, &v.key).unwrap_or(false) {
            return;
        }
        if v.link.source_slot >= v.link.target_slot {
            if let Some(f) = from {
                self.ban(f, "malformed participation vote");
            }
            return;
        }
        let seats = match self.pool.committee_seats(&self.chain, &v.link.committee, v.link.epoch) {
            Ok(Some(s)) => s,
            Ok(None) => return,
            Err(e) => return self.log(|| format!("participation committee: {e}")),
        };
        if !seats.contains_key(&v.key) {
            if let Some(f) = from {
                self.ban(f, "non-member participation vote");
            }
            return;
        }
        let Ok(Some(pk)) = self.chain.vote_pk(&v.key) else {
            if let Some(f) = from {
                self.ban(f, "unknown participation vote key");
            }
            return;
        };
        if !v.verify(&self.chain.params().chain_id, &pk) {
            if let Some(f) = from {
                self.ban(f, "invalid participation vote");
            }
            return;
        }
        let Ok((tip_id, _)) = self.chain.tip() else { return };
        let Ok(Some(target)) = self.chain.tindex(&v.link.target) else { return };
        if v.link.target_slot < target.slot || !self.chain.is_descendant(&v.link.target, &tip_id).unwrap_or(false) {
            return;
        }
        let lp = self.chain.params().ledger;
        if self.chain.mined_ancestor_at(&v.link.target, v.link.epoch.saturating_mul(lp.epoch_len)).ok().flatten() != Some(v.link.committee) {
            return;
        }
        let id = v.id();
        self.gossip.parts.insert((k, v.key), id);
        self.gossip.votes.insert(id, (v, u64::MAX));
        if from.is_some() {
            self.announce(InvItem { kind: InvKind::Vote, id }, from);
        }
    }

    pub(super) fn on_final_proof_msg(&mut self, peer: u64, bytes: &[u8]) {
        let mut r = Reader::new(bytes);
        let Ok(proof) = FinalProof::read(&mut r) else { return self.ban(peer, "malformed final proof") };
        if r.finish().is_err() {
            return self.ban(peer, "malformed final proof");
        }
        let pid = proof.id();
        if self.take_inflight(peer, InvKind::FinalProof, &pid).is_none() && !self.take_recent_inflight(peer, InvKind::FinalProof, &pid) {
            return self.drop_peer(peer, "unsolicited final proof");
        }
        self.on_final_proof(proof, Some(peer));
    }

    fn proof_weight(&self, proof: &FinalProof) -> Result<Option<u64>, ChainError> {
        if proof.sigs.is_empty() || proof.sigs.windows(2).any(|w| w[0].0.as_bytes() >= w[1].0.as_bytes()) {
            return Ok(Some(0));
        }
        let l = &proof.link;
        let Some(seats) = self.pool.committee_seats(&self.chain, &l.committee, l.epoch)? else { return Ok(None) };
        let mut weight = 0u64;
        for (key, sig) in &proof.sigs {
            let (Some(&w), Some(pk)) = (seats.get(key), self.chain.vote_pk(key)?) else { return Ok(Some(0)) };
            if !(Vote { link: *l, key: *key, sig: sig.clone() }).verify(&self.chain.params().chain_id, &pk) {
                return Ok(Some(0));
            }
            weight += w;
        }
        Ok(Some(weight))
    }

    fn on_final_proof(&mut self, proof: FinalProof, from: Option<u64>) {
        let id = proof.id();
        let l = &proof.link;
        if self.known_proof(&id) || l.source != l.target || l.source_slot.checked_add(1) != Some(l.target_slot) {
            return;
        }
        let lp = self.chain.params().ledger;
        let source = l.source;
        let Ok(Some(src_entry)) = self.chain.tindex(&source) else {
            return;
        };
        if src_entry.status != bombyx_chain::Status::Valid || l.source_slot < src_entry.slot {
            if let Some(f) = from {
                self.ban(f, "final proof for invalid block or slot");
            }
            return;
        }
        // Verify l.committee matches the epoch committee on source's branch and source is the epoch end block.
        let epoch_start = l.epoch.saturating_mul(lp.epoch_len);
        let epoch_end = l.epoch.saturating_add(1).saturating_mul(lp.epoch_len);
        if self.chain.mined_ancestor_at(&source, epoch_start).ok().flatten() != Some(l.committee) {
            if let Some(f) = from {
                self.ban(f, "final proof committee mismatch");
            }
            return;
        }
        let parent_mh = self.chain.tindex(&src_entry.parent).ok().flatten().map(|p| p.mining_height);
        if src_entry.mining_height < epoch_end || parent_mh.is_none_or(|pmh| pmh >= epoch_end) {
            if let Some(f) = from {
                self.ban(f, "final proof does not point at epoch end block");
            }
            return;
        }
        // Check already-finalized & cheap claimed weight BEFORE expensive ML-DSA-44 signature verification
        // to prevent combinatorial subset CPU DoS without ever dropping a stronger final_threshold proof.
        if let Ok((fid, fe)) = self.chain.final_block()
            && fe.mining_height >= epoch_end
            && self.chain.is_descendant(&source, &fid).unwrap_or(false)
        {
            return;
        }
        if proof.sigs.is_empty() || proof.sigs.windows(2).any(|w| w[0].0.as_bytes() >= w[1].0.as_bytes()) {
            if let Some(f) = from {
                self.ban(f, "final proof invalid signature ordering");
            }
            return;
        }
        let Ok(Some(seats)) = self.pool.committee_seats(&self.chain, &l.committee, l.epoch) else {
            return;
        };
        let mut claimed_w = 0u64;
        for (key, _) in &proof.sigs {
            let Some(&w) = seats.get(key) else {
                if let Some(f) = from {
                    self.ban(f, "final proof non-member signer");
                }
                return;
            };
            claimed_w = claimed_w.saturating_add(w);
        }
        if claimed_w < lp.relaxed_threshold {
            if let Some(f) = from {
                self.ban(f, "final proof below threshold");
            }
            return;
        }
        let deep = self.chain.reaches_depth(&source, lp.relaxed_depth).unwrap_or(false);
        if let Some(&(best_w, finalized)) = self.gossip.proof_best.get(&(l.epoch, source))
            && (best_w >= lp.final_threshold || (claimed_w <= best_w && (finalized || !deep)))
        {
            return;
        }
        let weight = match self.proof_weight(&proof) {
            Ok(Some(w)) => w,
            Ok(None) => return,
            Err(e) => return self.log(|| format!("final proof: {e}")),
        };
        if weight < lp.relaxed_threshold {
            if let Some(f) = from {
                self.ban(f, "final proof below threshold or badly signed");
            }
            return;
        }
        if self.gossip.proof_best.len() >= 1_024 {
            self.gossip.proof_best.clear();
        }
        let will_finalize = weight >= lp.final_threshold || deep;
        self.gossip.proof_best.insert((l.epoch, source), (weight, will_finalize));
        let old = self.tip_id();
        let bytes = proof.encode();
        if will_finalize {
            match self.chain.finalize(&source) {
                Ok(_) => {
                    if let Err(e) = self.chain.store_final_proof(&proof) {
                        self.log(|| format!("store final proof: {e}"));
                    }
                }
                Err(ChainError::FinalConflict) => {
                    let _ = self.chain.record_conflict(&bytes);
                    self.log(|| "conflicting final proof received".into());
                }
                Err(e) => self.log(|| format!("finalize: {e}")),
            }
        }
        self.gossip.proofs.insert(id, bytes);
        self.announce(InvItem { kind: InvKind::FinalProof, id }, from);
        self.settle(old);
    }

    fn relay_new_proofs(&mut self) {
        let Ok(root) = self.pool.root(&self.chain) else { return };
        while self.gossip.next_proof_epoch < root.epoch {
            let e = self.gossip.next_proof_epoch;
            self.gossip.next_proof_epoch += 1;
            if let Ok(Some(p)) = self.chain.final_proof(e) {
                let id = p.id();
                if self.gossip.proofs.insert(id, p.encode()).is_none() {
                    self.announce(InvItem { kind: InvKind::FinalProof, id }, None);
                }
            }
        }
    }

    pub(super) fn on_evidence_msg(&mut self, peer: u64, bytes: &[u8]) {
        {
            let Some(p) = self.peers.get_mut(&peer) else { return };
            let ms = u64::try_from(p.evidence_refill.elapsed().as_millis()).unwrap_or(u64::MAX);
            let refill = ms.saturating_mul(EVIDENCE_TOKENS_PER_SEC) / 1000;
            if refill > 0 {
                p.evidence_tokens = p.evidence_tokens.saturating_add(refill).min(EVIDENCE_TOKENS_MAX);
                p.evidence_refill = Instant::now();
            }
            if p.evidence_tokens == 0 {
                return;
            }
            p.evidence_tokens -= 1;
        }
        let mut r = Reader::new(bytes);
        let ev = match Evidence::read(&mut r) {
            Ok(ev) if r.finish().is_ok() && ev.is_canonical() => ev,
            _ => return self.ban(peer, "malformed evidence"),
        };
        let offender = ev.offender();
        if let Evidence::Blocks((h, _), _) = &ev
            && h.slot > self.slot_now().saturating_add(1)
        {
            return;
        }
        let scope = match &ev {
            Evidence::Votes(a, _) => (offender, Some(a.link.epoch)),
            Evidence::Blocks((h, _), _) => (offender, Some(h.slot)),
        };
        if let Evidence::Votes(a, _) = &ev {
            match self.pool.committee_seats(&self.chain, &a.link.committee, a.link.epoch) {
                Ok(Some(s)) if s.contains_key(&a.key) => {}
                Ok(Some(_)) => return self.ban(peer, "non-member vote evidence"),
                _ => return,
            }
        }
        if self.gossip.evidence_sent.contains(&scope) || !self.chain.evidence_useful(&ev).unwrap_or(false) {
            return;
        }
        let Ok(Some(pk)) = self.chain.vote_pk(&offender) else { return };
        if !ev.verify(&self.chain.params().chain_id, &pk) {
            return self.ban(peer, "invalid evidence");
        }
        if let Err(e) = self.pool.add_evidence(ev.clone()) {
            self.log(|| format!("evidence pool: {e}"));
        }
        if self.gossip.evidence_sent.len() >= EVIDENCE_SENT_MAX {
            self.gossip.evidence_sent.clear();
        }
        self.gossip.evidence_sent.insert(scope);
        self.push_all(&Message::Evidence(ev.encode()), Some(peer));
    }

    fn relay_evidence(&mut self) {
        let Ok(all) = self.pool.evidence() else { return };
        for ev in all {
            let scope = match &ev {
                Evidence::Votes(a, _) => (ev.offender(), Some(a.link.epoch)),
                Evidence::Blocks((h, _), _) => (ev.offender(), Some(h.slot)),
            };
            if self.gossip.evidence_sent.len() >= EVIDENCE_SENT_MAX {
                self.gossip.evidence_sent.clear();
            }
            if self.gossip.evidence_sent.insert(scope) {
                self.push_all(&Message::Evidence(ev.encode()), None);
            }
        }
    }

    pub(super) fn submit_vote(&mut self, v: Vote) -> bool {
        let id = v.id();
        if self.known_vote(&id) {
            return false;
        }
        let bytes = v.encode();
        self.on_vote(v, None);
        if !self.known_vote(&id) {
            return false;
        }
        self.push_all(&Message::Vote(bytes), None);
        true
    }

    fn ask_justified(&mut self, peer: u64, epoch: u64, block: Hash48, slot: u64) {
        let key = (epoch, block, slot);
        if self.gossip.asked.get(&key).is_some_and(|(_, at)| at.elapsed() < ASK_TIMEOUT) || self.gossip.asked.len() >= ASKED_MAX {
            return;
        }
        if self.send(peer, &Message::GetJustified { epoch, block, slot }) {
            self.gossip.asked.insert(key, (peer, Instant::now()));
        }
    }

    pub(super) fn on_get_justified(&mut self, peer: u64, epoch: u64, block: Hash48, slot: u64) {
        let c = self.slot_now();
        let Some(p) = self.peers.get_mut(&peer) else { return };
        if p.justified_slot.0 == c {
            p.justified_slot.1 += 1;
        } else {
            p.justified_slot = (c, 1);
        }
        if p.justified_slot.1 > JUSTIFIED_PER_SLOT {
            return;
        }
        if let Ok(Some(proof)) = self.pool.justification(epoch, &block, slot) {
            self.send(peer, &Message::Justified(proof.encode()));
        }
    }

    pub(super) fn on_justified_msg(&mut self, peer: u64, bytes: &[u8]) {
        let mut r = Reader::new(bytes);
        let Ok(proof) = FinalProof::read_justification(&mut r) else { return self.ban(peer, "malformed justification") };
        if r.finish().is_err() {
            return self.ban(peer, "malformed justification");
        }
        let l = proof.link;
        let key = (l.epoch, l.target, l.target_slot);
        if self.gossip.asked.get(&key).is_none_or(|(p, _)| *p != peer) {
            return;
        }
        self.gossip.asked.remove(&key);
        let old = self.tip_id();
        match self.pool.add_justification(&self.chain, proof) {
            Ok(JustifyOutcome::NeedSource { epoch, block, slot }) => self.ask_justified(peer, epoch, block, slot),
            Ok(o) => self.log(|| format!("justification e{} {}@{}: {o:?}", l.epoch, l.target, l.target_slot)),
            Err(VoteError::Signature | VoteError::Link | VoteError::NotMember | VoteError::Threshold) => self.ban(peer, "invalid justification"),
            Err(VoteError::Chain(e)) => self.log(|| format!("vote pool: {e}")),
            Err(_) => {}
        }
        self.settle(old);
    }

    pub(super) fn tick_gossip(&mut self) {
        self.gossip.pending.prune_expired();
        self.gossip.asked.retain(|_, (_, at)| at.elapsed() < ASK_TIMEOUT);
        let old = self.tip_id();
        if let Err(e) = self.pool.tick(&self.chain, now()) {
            self.log(|| format!("vote pool: {e}"));
        }
        self.settle(old);
        self.refetch_pending_mined();
        let c = self.slot_now();
        let floor = c.saturating_sub(VOTE_WINDOW_SLOTS);
        self.gossip.votes.retain(|_, (_, ts)| *ts >= floor);
        if let Ok((_, tip)) = self.chain.tip() {
            let e_tip = tip.mining_height / self.chain.params().ledger.epoch_len;
            let first = e_tip.saturating_sub(PARTICIPATION_EPOCHS);
            let gone: Vec<Hash48> = self.gossip.parts.iter().filter(|((k, _), _)| *k < first).map(|(_, id)| *id).collect();
            self.gossip.parts.retain(|(k, _), _| *k >= first);
            for id in gone {
                self.gossip.votes.remove(&id);
            }
        }
        self.gossip.seen_leaders.retain(|(_, s), _| s.saturating_add(SEEN_LEADERS_SLOTS) >= c);
        let fallback: Vec<(Hash48, u64)> = self
            .gossip
            .parked
            .iter()
            .filter(|(_, p)| p.verified && p.asked && !p.fallback && p.at.elapsed() >= PARKED_FALLBACK)
            .map(|(k, _)| *k)
            .collect();
        for key in fallback {
            if let Some(p) = self.gossip.parked.get_mut(&key) {
                p.fallback = true;
            }
            self.fallback_fetch_block(key.0, key.1);
        }
        let stale: Vec<((Hash48, u64), bool, bool)> = self
            .gossip
            .parked
            .iter()
            .filter(|(_, p)| p.at.elapsed() > PARKED_TIMEOUT)
            .map(|(k, p)| (*k, p.asked, p.verified))
            .collect();
        for (key, asked, verified) in stale {
            self.gossip.parked.remove(&key);
            if asked {
                self.drop_peer(key.1, "compact block timed out");
            }
            if verified && !self.gossip.parked.keys().any(|(bid, _)| *bid == key.0) {
                self.fallback_fetch_block(key.0, key.1);
            }
        }
        if self.gossip.proofs.len() > 64 {
            self.gossip.proofs.clear();
        }
    }
}
