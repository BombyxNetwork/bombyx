use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use bombyx_consensus::{Evidence, FinalProof, Link, SignedTBlock, TBlockHeader, Vote};
use bombyx_crypto::VoteSignature;
use bombyx_primitives::Hash48;

use bombyx_crypto::VoteKeypair;

use crate::guard::VoteGuard;
use crate::{Chain, ChainError};

pub const VOTE_WINDOW_SLOTS: u64 = 30;
pub const HEADER_WINDOW_SLOTS: u64 = 1_800;
const ORPHAN_CAP: usize = 4_096;
const EVIDENCE_CAP: usize = 64;
const COMMITTEE_CACHE_CAP: usize = 16;
const EXTREMES_EPOCHS: u64 = 3;
const JUSTIFICATIONS_PER_EPOCH: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VoteError {
    #[error("target slot outside the voting window")]
    Window,
    #[error("epoch is not being voted on")]
    Epoch,
    #[error("unknown committee")]
    Committee,
    #[error("key is not in the committee")]
    NotMember,
    #[error("invalid signature")]
    Signature,
    #[error("malformed link")]
    Link,
    #[error("justification below threshold")]
    Threshold,
    #[error(transparent)]
    Chain(#[from] ChainError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteOutcome {
    Counted,
    Duplicate,
    Pending,
    Equivocation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JustifyOutcome {
    Known,
    Justified,
    Waiting,
    NeedSource { epoch: u64, block: Hash48, slot: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Root {
    pub epoch: u64,
    pub block: Hash48,
    pub block_slot: u64,
    pub slot: u64,
}

#[derive(Default)]
struct LinkState {
    sigs: HashMap<Hash48, VoteSignature>,
    weight: u64,
    done: bool,
    proof: bool,
}

struct Extremes {
    last: Vote,
    max_source: Vote,
}

#[derive(Default)]
struct State {
    committees: HashMap<(Hash48, u64), Arc<HashMap<Hash48, u64>>>,
    links: HashMap<Link, LinkState>,
    by_slot: HashMap<(u64, Hash48, u64), Vote>,
    by_voter: HashMap<(u64, Hash48), std::collections::BTreeMap<u64, Vote>>,
    extremes: HashMap<(u64, Hash48), Extremes>,
    justified: HashMap<u64, HashMap<Hash48, BTreeSet<u64>>>,
    proofs: HashMap<(u64, Hash48, u64), FinalProof>,
    orphans: VecDeque<Vote>,
    headers: HashMap<(Hash48, u64), (TBlockHeader, VoteSignature)>,
    evidence: Vec<Evidence>,
}

pub struct VotePool {
    state: Mutex<State>,
}

impl Default for VotePool {
    fn default() -> Self {
        Self::new()
    }
}

fn lock(m: &Mutex<State>) -> Result<std::sync::MutexGuard<'_, State>, ChainError> {
    m.lock().map_err(|_| ChainError::Store("vote pool lock poisoned".into()))
}

pub fn current_slot(chain: &Chain, now: u64) -> u64 {
    let p = chain.params();
    now.saturating_sub(p.genesis_timestamp) / p.ledger.slot_secs
}

pub fn evidence_scope(ev: &Evidence) -> (Hash48, Option<u64>) {
    match ev {
        Evidence::Votes(a, _) => (a.key, None),
        Evidence::Blocks((h, _), _) => (h.leader_key, Some(h.slot)),
    }
}

fn evidence_of(a: Vote, b: Vote) -> Evidence {
    if a.encode() < b.encode() { Evidence::Votes(a, b) } else { Evidence::Votes(b, a) }
}

impl VotePool {
    pub fn new() -> Self {
        Self { state: Mutex::new(State::default()) }
    }

    pub fn root(&self, chain: &Chain) -> Result<Root, ChainError> {
        let st = lock(&self.state)?;
        Self::root_in(&st, chain)
    }

    fn root_in(st: &State, chain: &Chain) -> Result<Root, ChainError> {
        let lp = chain.params().ledger;
        let e0 = (lp.committee_size - 1).div_ceil(lp.epoch_len);
        let (_, fin) = chain.final_block()?;
        let epoch = e0.max(fin.mining_height / lp.epoch_len);
        let (block, block_slot) = if epoch == e0 {
            (chain.genesis_id(), 0)
        } else {
            let (id, e) = chain.end_block_of(epoch - 1)?.ok_or_else(|| ChainError::Store("final epoch end block missing".into()))?;
            (id, e.slot)
        };
        let justified = epoch.checked_sub(1).and_then(|j| st.justified.get(&j)).and_then(|m| m.get(&block)).and_then(|s| s.last().copied());
        Ok(Root { epoch, block, block_slot, slot: justified.unwrap_or(block_slot).max(block_slot) })
    }

    pub fn committee_seats(&self, chain: &Chain, committee: &Hash48, epoch: u64) -> Result<Option<Arc<HashMap<Hash48, u64>>>, ChainError> {
        let mut st = lock(&self.state)?;
        Self::seats(&mut st, chain, committee, epoch)
    }

    fn seats(st: &mut State, chain: &Chain, committee: &Hash48, epoch: u64) -> Result<Option<Arc<HashMap<Hash48, u64>>>, ChainError> {
        let key = (*committee, epoch);
        if let Some(s) = st.committees.get(&key) {
            return Ok(Some(s.clone()));
        }
        let Some(seats) = chain.committee_seats(committee, epoch)? else {
            return Ok(None);
        };
        if st.committees.len() >= COMMITTEE_CACHE_CAP {
            st.committees.clear();
        }
        let seats = Arc::new(seats);
        st.committees.insert(key, seats.clone());
        Ok(Some(seats))
    }

    pub fn add_vote(&self, chain: &Chain, vote: Vote, now: u64) -> Result<VoteOutcome, VoteError> {
        let mut st = lock(&self.state)?;
        let out = Self::add_in(&mut st, chain, vote, now)?;
        if out == VoteOutcome::Counted {
            Self::process(&mut st, chain)?;
        }
        Ok(out)
    }

    fn add_in(st: &mut State, chain: &Chain, vote: Vote, now: u64) -> Result<VoteOutcome, VoteError> {
        let l = vote.link;
        let c = current_slot(chain, now);
        if l.target_slot.saturating_add(VOTE_WINDOW_SLOTS) < c || l.target_slot > c.saturating_add(1) {
            return Err(VoteError::Window);
        }
        if l.source_slot >= l.target_slot {
            return Err(VoteError::Link);
        }
        let root = Self::root_in(st, chain)?;
        if l.epoch < root.epoch || l.epoch > root.epoch + 2 {
            return Err(VoteError::Epoch);
        }
        let slot_key = (l.epoch, vote.key, l.target_slot);
        let prior = st.by_slot.get(&slot_key).cloned();
        if prior.as_ref().is_some_and(|p| p.link == l) {
            return Ok(VoteOutcome::Duplicate);
        }
        let seats = Self::seats(st, chain, &l.committee, l.epoch)?.ok_or(VoteError::Committee)?;
        let weight = *seats.get(&vote.key).ok_or(VoteError::NotMember)?;
        let pk = chain.vote_pk(&vote.key)?.ok_or(VoteError::NotMember)?;
        if !vote.verify(&chain.params().chain_id, &pk) {
            return Err(VoteError::Signature);
        }
        let others = st.extremes.get(&(l.epoch, vote.key)).map(|x| [x.last.clone(), x.max_source.clone()]);
        let voter_votes = st.by_voter.get(&(l.epoch, vote.key)).into_iter().flat_map(|m| m.values().cloned());
        if let Some(other) = prior.into_iter().chain(voter_votes).chain(others.into_iter().flatten()).find(|o| o.link.conflicts(&l)) {
            let ev = evidence_of(other, vote);
            if chain.evidence_useful(&ev).unwrap_or(false) {
                Self::push_evidence(st, ev);
            }
            return Ok(VoteOutcome::Equivocation);
        }
        let (Some(source), Some(target)) = (chain.tindex(&l.source)?, chain.tindex(&l.target)?) else {
            if st.orphans.iter().any(|o| o.key == vote.key && o.link == l) {
                return Ok(VoteOutcome::Duplicate);
            }
            if let Some(other) = st.orphans.iter().find(|o| o.key == vote.key && o.link.epoch == l.epoch && o.link.conflicts(&l)).cloned() {
                let ev = evidence_of(other, vote);
                if chain.evidence_useful(&ev).unwrap_or(false) {
                    Self::push_evidence(st, ev);
                }
                return Ok(VoteOutcome::Equivocation);
            }
            if st.orphans.len() >= ORPHAN_CAP {
                st.orphans.pop_front();
            }
            st.orphans.push_back(vote);
            return Ok(VoteOutcome::Pending);
        };
        let lp = chain.params().ledger;
        if l.source_slot < source.slot || l.target_slot < target.slot || !chain.is_descendant(&l.source, &l.target)? {
            return Err(VoteError::Link);
        }
        if chain.mined_ancestor_at(&l.target, l.epoch.saturating_mul(lp.epoch_len))? != Some(l.committee) {
            return Err(VoteError::Committee);
        }
        st.by_slot.insert(slot_key, vote.clone());
        st.by_voter.entry((l.epoch, vote.key)).or_default().insert(l.target_slot, vote.clone());
        match st.extremes.entry((l.epoch, vote.key)) {
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(Extremes { last: vote.clone(), max_source: vote.clone() });
            }
            std::collections::hash_map::Entry::Occupied(mut e) => {
                let x = e.get_mut();
                if l.target_slot > x.last.link.target_slot {
                    x.last = vote.clone();
                }
                if l.source_slot > x.max_source.link.source_slot {
                    x.max_source = vote.clone();
                }
            }
        }
        let ls = st.links.entry(l).or_default();
        if ls.sigs.insert(vote.key, vote.sig).is_none() {
            ls.weight += weight;
        }
        Ok(VoteOutcome::Counted)
    }

    fn push_evidence(st: &mut State, ev: Evidence) {
        const MAX_BLOCK_EVIDENCE_PER_OFFENDER: usize = 4;
        const MAX_VOTE_EVIDENCE_PER_OFFENDER: usize = 2;
        let scope = evidence_scope(&ev);
        if st.evidence.iter().any(|e| evidence_scope(e) == scope) {
            return;
        }
        let offender = ev.offender();
        let is_vote = matches!(ev, Evidence::Votes(..));
        let own_same_kind = st
            .evidence
            .iter()
            .filter(|e| e.offender() == offender && matches!(e, Evidence::Votes(..)) == is_vote)
            .count();
        let cap = if is_vote { MAX_VOTE_EVIDENCE_PER_OFFENDER } else { MAX_BLOCK_EVIDENCE_PER_OFFENDER };
        if own_same_kind >= cap {
            return;
        }
        let own_count = st.evidence.iter().filter(|e| e.offender() == offender).count();
        if st.evidence.len() < EVIDENCE_CAP {
            st.evidence.push(ev);
        } else if is_vote || own_count == 0 {
            // If the pool is full, allow vote-equivocation evidence or a fresh offender to evict
            // a redundant block-equivocation slot from an offender holding >1 entries.
            let mut counts: HashMap<Hash48, usize> = HashMap::new();
            for e in &st.evidence {
                *counts.entry(e.offender()).or_insert(0) += 1;
            }
            let victim = st
                .evidence
                .iter()
                .position(|e| matches!(e, Evidence::Blocks(..)) && counts.get(&e.offender()).copied().unwrap_or(0) > 1)
                .or_else(|| st.evidence.iter().position(|e| counts.get(&e.offender()).copied().unwrap_or(0) > 1));
            if let Some(idx) = victim {
                st.evidence[idx] = ev;
            }
        }
    }

    fn is_end_block(chain: &Chain, epoch: u64, id: &Hash48) -> Result<bool, ChainError> {
        let l = chain.params().ledger.epoch_len;
        let h = epoch.saturating_add(1).saturating_mul(l);
        let Some(e) = chain.tindex(id)? else { return Ok(false) };
        if e.mining_height < h || e.ledger_height == 0 {
            return Ok(false);
        }
        Ok(chain.tindex(&e.parent)?.is_some_and(|p| p.mining_height < h))
    }

    fn proof_of(link: Link, ls: &LinkState) -> FinalProof {
        let mut sigs: Vec<(Hash48, VoteSignature)> = ls.sigs.iter().map(|(k, s)| (*k, s.clone())).collect();
        sigs.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        FinalProof { link, sigs }
    }

    fn process(st: &mut State, chain: &Chain) -> Result<(), ChainError> {
        let lp = chain.params().ledger;
        loop {
            let root = Self::root_in(st, chain)?;
            let mut progressed = false;
            let pending: Vec<Link> = st.links.iter().filter(|(l, s)| !s.done && l.epoch == root.epoch).map(|(l, _)| *l).collect();
            for l in pending {
                let weight = st.links[&l].weight;
                if weight < lp.relaxed_threshold {
                    continue;
                }
                let from_root = l.source == root.block && l.source_slot >= root.block_slot;
                let from_justified = st.justified.get(&l.epoch).and_then(|m| m.get(&l.source)).is_some_and(|s| s.contains(&l.source_slot));
                if !from_root && !from_justified {
                    if weight < lp.final_threshold || !chain.is_descendant(&root.block, &l.source)? {
                        continue;
                    }
                    st.justified.entry(l.epoch).or_default().entry(l.source).or_default().insert(l.source_slot);
                }
                if weight < lp.final_threshold && !chain.reaches_depth(&l.target, lp.relaxed_depth)? {
                    continue;
                }
                if let Some(ls) = st.links.get_mut(&l) {
                    ls.done = true;
                }
                progressed = true;
                st.justified.entry(l.epoch).or_default().entry(l.target).or_default().insert(l.target_slot);
                let proof = Self::proof_of(l, &st.links[&l]);
                Self::keep_justification(st, proof.clone());
                chain.justify(&l.target, l.target_slot)?;
                if l.source_slot + 1 == l.target_slot {
                    match chain.finalize(&l.source) {
                        Ok(_) => {}
                        Err(ChainError::FinalConflict) => {
                            chain.record_conflict(&proof.encode())?;
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                    if l.source == l.target && Self::is_end_block(chain, l.epoch, &l.target)? {
                        chain.store_final_proof(&proof)?;
                    }
                }
                break;
            }
            if !progressed {
                return Ok(());
            }
        }
    }

    pub fn on_block(&self, chain: &Chain, block: &SignedTBlock, now: u64) -> Result<(), ChainError> {
        let mut st = lock(&self.state)?;
        let id = block.id();
        let h = &block.header;
        if let Some(pk) = chain.vote_pk(&h.leader_key)?
            && h.chain_id == chain.params().chain_id
            && h.verify_leader(&pk, &block.leader_sig)
        {
            match st.headers.get(&(h.leader_key, h.slot)) {
                Some((other, sig)) if other.id() != id => {
                    let (a, b) = ((*other, sig.clone()), (*h, block.leader_sig.clone()));
                    let ev = if a.0.id().as_bytes() < b.0.id().as_bytes() { Evidence::Blocks(a, b) } else { Evidence::Blocks(b, a) };
                    Self::push_evidence(&mut st, ev);
                }
                Some(_) => {}
                None => {
                    st.headers.insert((h.leader_key, h.slot), (*h, block.leader_sig.clone()));
                }
            }
        }
        if let Some(proof) = &block.aux.final_proof {
            Self::check_foreign_proof(&mut st, chain, proof)?;
        }
        let waiting: Vec<Vote> = st.orphans.iter().filter(|v| v.link.source == id || v.link.target == id).cloned().collect();
        st.orphans.retain(|v| v.link.source != id && v.link.target != id);
        for v in waiting {
            let _ = Self::add_in(&mut st, chain, v, now);
        }
        Self::process(&mut st, chain)
    }

    fn check_foreign_proof(st: &mut State, chain: &Chain, proof: &FinalProof) -> Result<(), ChainError> {
        let l = &proof.link;
        if l.source != l.target || l.source_slot.checked_add(1) != Some(l.target_slot) {
            return Ok(());
        }
        if proof.sigs.is_empty() || proof.sigs.windows(2).any(|w| w[0].0.as_bytes() >= w[1].0.as_bytes()) {
            return Ok(());
        }
        let lp = chain.params().ledger;
        let (fid, _) = chain.final_block()?;
        let epoch_mh = l.epoch.saturating_mul(lp.epoch_len);
        let (conflicting, valid_committee) = match chain.end_block_of(l.epoch)? {
            Some((ours, _)) if chain.is_descendant(&ours, &fid)? => {
                let ours_ok = chain.mined_ancestor_at(&ours, epoch_mh)? == Some(l.committee);
                let src_ok = chain.mined_ancestor_at(&l.source, epoch_mh)? == Some(l.committee);
                (ours != l.source, ours_ok || src_ok)
            }
            _ => {
                let known = chain.tindex(&l.source)?.is_some();
                let diff = known && !chain.is_descendant(&l.source, &fid)? && !chain.is_descendant(&fid, &l.source)?;
                let src_ok = diff && chain.mined_ancestor_at(&l.source, epoch_mh)? == Some(l.committee);
                (diff, src_ok)
            }
        };
        if !conflicting || !valid_committee {
            return Ok(());
        }
        let Some(seats) = Self::seats(st, chain, &l.committee, l.epoch)? else {
            return Ok(());
        };
        let mut weight = 0u64;
        for (key, sig) in &proof.sigs {
            let (Some(&w), Some(pk)) = (seats.get(key), chain.vote_pk(key)?) else {
                return Ok(());
            };
            if !(Vote { link: *l, key: *key, sig: sig.clone() }).verify(&chain.params().chain_id, &pk) {
                return Ok(());
            }
            weight += w;
        }
        if weight >= lp.relaxed_threshold {
            chain.record_conflict(&proof.encode())?;
        }
        Ok(())
    }

    pub fn tick(&self, chain: &Chain, now: u64) -> Result<(), ChainError> {
        let mut st = lock(&self.state)?;
        let c = current_slot(chain, now);
        let root = Self::root_in(&st, chain)?;
        let floor = c.saturating_sub(VOTE_WINDOW_SLOTS);
        st.links.retain(|l, s| (l.target_slot >= floor || (s.proof && !s.done)) && l.epoch >= root.epoch);
        st.by_slot.retain(|k, _| k.2 >= floor);
        // Retain by_voter across the full EXTREMES_EPOCHS window (bounded per voter) so Casper FFG
        // surround-vote equivocations spanning > VOTE_WINDOW_SLOTS are always caught.
        st.by_voter.retain(|k, m| {
            while m.len() > 1_024 {
                m.pop_first();
            }
            !m.is_empty() && k.0.saturating_add(EXTREMES_EPOCHS) >= root.epoch
        });
        st.extremes.retain(|k, _| k.0.saturating_add(EXTREMES_EPOCHS) >= root.epoch);
        st.justified.retain(|e, _| e.saturating_add(1) >= root.epoch);
        st.proofs.retain(|k, _| k.0.saturating_add(1) >= root.epoch);
        st.orphans.retain(|v| v.link.target_slot >= floor);
        let hfloor = c.saturating_sub(HEADER_WINDOW_SLOTS);
        st.headers.retain(|k, _| k.1 >= hfloor);
        let mut kept = Vec::with_capacity(st.evidence.len());
        for ev in std::mem::take(&mut st.evidence) {
            if chain.evidence_useful(&ev)? {
                kept.push(ev);
            }
        }
        st.evidence = kept;
        Self::process(&mut st, chain)
    }

    pub fn vote_link(&self, chain: &Chain, now: u64) -> Result<Option<Link>, ChainError> {
        self.vote_link_at(chain, current_slot(chain, now))
    }

    pub fn vote_link_at(&self, chain: &Chain, c: u64) -> Result<Option<Link>, ChainError> {
        let st = lock(&self.state)?;
        let lp = chain.params().ledger;
        let root = Self::root_in(&st, chain)?;
        let (tip, tip_e) = chain.tip()?;
        if tip == root.block || tip_e.mining_height < root.epoch.saturating_mul(lp.epoch_len) {
            return Ok(None);
        }
        let Some(committee) = chain.mined_at(root.epoch.saturating_mul(lp.epoch_len))?.map(|x| x.0) else {
            return Ok(None);
        };
        let mut target = match chain.end_block_of(root.epoch)? {
            Some((id, _)) => id,
            None => tip,
        };
        // Under allowed +1s clock skew, tip may already be at slot c + 1; walk back to the latest
        // ancestor with slot <= c so VoteGuard never signs an invalid link with target_slot < target.slot.
        loop {
            let Some(te) = chain.tindex(&target)? else {
                return Ok(None);
            };
            if te.slot <= c {
                if te.mining_height < root.epoch.saturating_mul(lp.epoch_len) {
                    return Ok(None);
                }
                break;
            }
            if te.ledger_height == 0 || target == root.block {
                return Ok(None);
            }
            target = te.parent;
        }
        if target == root.block {
            return Ok(None);
        }
        let (mut source, mut source_slot) = (root.block, root.slot);
        if let Some(m) = st.justified.get(&root.epoch) {
            for (b, slots) in m {
                if let Some(&s) = slots.last()
                    && s > source_slot
                    && chain.is_descendant(b, &target)?
                {
                    (source, source_slot) = (*b, s);
                }
            }
        }
        if c <= source_slot {
            return Ok(None);
        }
        Ok(Some(Link { epoch: root.epoch, committee, source, source_slot, target, target_slot: c }))
    }

    pub fn cast(&self, chain: &Chain, guard: &VoteGuard, keys: &[VoteKeypair], now: u64) -> Result<Vec<Vote>, ChainError> {
        self.cast_at(chain, guard, keys, current_slot(chain, now), now)
    }

    pub fn cast_at(&self, chain: &Chain, guard: &VoteGuard, keys: &[VoteKeypair], slot: u64, now: u64) -> Result<Vec<Vote>, ChainError> {
        let Some(link) = self.vote_link_at(chain, slot)? else {
            return Ok(Vec::new());
        };
        let Some(seats) = Self::seats(&mut *lock(&self.state)?, chain, &link.committee, link.epoch)? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for kp in keys {
            if !seats.contains_key(&kp.public_key().key_id()) {
                continue;
            }
            if let Some(v) = guard.sign(kp, chain, link)? {
                if let Err(VoteError::Chain(e)) = self.add_vote(chain, v.clone(), now) {
                    return Err(e);
                }
                out.push(v);
            }
        }
        Ok(out)
    }

    pub fn participation(chain: &Chain, guard: &VoteGuard, keys: &[VoteKeypair], k: u64) -> Result<Vec<Vote>, ChainError> {
        let Some(t) = chain.sample_slot(k)? else {
            return Ok(Vec::new());
        };
        keys.iter().filter_map(|kp| guard.signed_at(&kp.public_key().key_id(), t).transpose()).collect()
    }

    pub fn add_evidence(&self, ev: Evidence) -> Result<(), ChainError> {
        Self::push_evidence(&mut *lock(&self.state)?, ev);
        Ok(())
    }

    pub fn evidence(&self) -> Result<Vec<Evidence>, ChainError> {
        Ok(lock(&self.state)?.evidence.clone())
    }

    pub fn forget_evidence(&self, ev: &Evidence) -> Result<(), ChainError> {
        let scope = evidence_scope(ev);
        lock(&self.state)?.evidence.retain(|e| evidence_scope(e) != scope);
        Ok(())
    }

    pub fn restore_own_source(&self, chain: &Chain, l: &Link) -> Result<bool, ChainError> {
        let mut st = lock(&self.state)?;
        let root = Self::root_in(&st, chain)?;
        if l.epoch < root.epoch || l.epoch > root.epoch.saturating_add(2) {
            return Ok(false);
        }
        let Some(source) = chain.tindex(&l.source)? else {
            return Ok(false);
        };
        if l.source_slot < source.slot {
            return Ok(false);
        }
        let prev = l.epoch.checked_sub(1).map(|e| chain.end_block_of(e)).transpose()?.flatten();
        let epoch = if prev.is_some_and(|(id, _)| id == l.source) { l.epoch - 1 } else { l.epoch };
        Ok(st.justified.entry(epoch).or_default().entry(l.source).or_default().insert(l.source_slot))
    }

    pub fn is_justified(&self, epoch: u64, block: &Hash48, slot: u64) -> Result<bool, ChainError> {
        Ok(Self::justified_in(&*lock(&self.state)?, epoch, block, slot))
    }

    fn justified_in(st: &State, epoch: u64, block: &Hash48, slot: u64) -> bool {
        st.justified.get(&epoch).and_then(|m| m.get(block)).is_some_and(|s| s.contains(&slot))
    }

    fn keep_justification(st: &mut State, proof: FinalProof) {
        let l = proof.link;
        st.proofs.insert((l.epoch, l.target, l.target_slot), proof);
        let mut same: Vec<(u64, Hash48, u64)> = st.proofs.keys().filter(|k| k.0 == l.epoch).copied().collect();
        if same.len() > JUSTIFICATIONS_PER_EPOCH {
            same.sort_by_key(|k| std::cmp::Reverse(k.2));
            for k in &same[JUSTIFICATIONS_PER_EPOCH..] {
                st.proofs.remove(k);
            }
        }
    }

    pub fn justification(&self, epoch: u64, block: &Hash48, slot: u64) -> Result<Option<FinalProof>, ChainError> {
        Ok(lock(&self.state)?.proofs.get(&(epoch, *block, slot)).cloned())
    }

    fn source_missing(st: &State, chain: &Chain, l: &Link) -> Result<Option<(u64, Hash48, u64)>, ChainError> {
        let root = Self::root_in(st, chain)?;
        if l.epoch != root.epoch {
            return Ok(None);
        }
        if l.source == root.block && l.source_slot >= root.block_slot {
            let prev = root.epoch.saturating_sub(1);
            let missing = root.block != chain.genesis_id() && l.source_slot > root.slot && !Self::justified_in(st, prev, &root.block, l.source_slot);
            return Ok(missing.then_some((prev, root.block, l.source_slot)));
        }
        Ok((!Self::justified_in(st, l.epoch, &l.source, l.source_slot)).then_some((l.epoch, l.source, l.source_slot)))
    }

    pub fn missing_source(&self, chain: &Chain, l: &Link) -> Result<Option<(u64, Hash48, u64)>, ChainError> {
        Self::source_missing(&*lock(&self.state)?, chain, l)
    }

    pub fn add_justification(&self, chain: &Chain, proof: FinalProof) -> Result<JustifyOutcome, VoteError> {
        let mut st = lock(&self.state)?;
        let l = proof.link;
        if l.source_slot >= l.target_slot {
            return Err(VoteError::Link);
        }
        if proof.sigs.is_empty() {
            return Err(VoteError::Threshold);
        }
        let root = Self::root_in(&st, chain)?;
        let for_root = l.epoch.checked_add(1) == Some(root.epoch) && l.target == root.block;
        if !for_root && (l.epoch < root.epoch || l.epoch > root.epoch + 2) {
            return Err(VoteError::Epoch);
        }
        if Self::justified_in(&st, l.epoch, &l.target, l.target_slot) {
            return Ok(JustifyOutcome::Known);
        }
        let (Some(source), Some(target)) = (chain.tindex(&l.source)?, chain.tindex(&l.target)?) else {
            return Err(VoteError::Committee);
        };
        let lp = chain.params().ledger;
        if l.source_slot < source.slot || l.target_slot < target.slot || !chain.is_descendant(&l.source, &l.target)? {
            return Err(VoteError::Link);
        }
        if chain.mined_ancestor_at(&l.target, l.epoch.saturating_mul(lp.epoch_len))? != Some(l.committee) {
            return Err(VoteError::Committee);
        }
        let seats = Self::seats(&mut st, chain, &l.committee, l.epoch)?.ok_or(VoteError::Committee)?;
        let mut seen_keys = std::collections::HashSet::with_capacity(proof.sigs.len());
        let mut weight = 0u64;
        for (key, sig) in &proof.sigs {
            let w = *seats.get(key).ok_or(VoteError::NotMember)?;
            if !seen_keys.insert(*key) {
                return Err(VoteError::Signature);
            }
            let pk = chain.vote_pk(key)?.ok_or(VoteError::NotMember)?;
            if !(Vote { link: l, key: *key, sig: sig.clone() }).verify(&chain.params().chain_id, &pk) {
                return Err(VoteError::Signature);
            }
            weight = weight.saturating_add(w);
        }
        if weight < lp.relaxed_threshold {
            return Err(VoteError::Threshold);
        }
        if for_root {
            if weight < lp.final_threshold && !chain.reaches_depth(&l.target, lp.relaxed_depth)? {
                return Ok(JustifyOutcome::Waiting);
            }
            st.justified.entry(l.epoch).or_default().entry(l.target).or_default().insert(l.target_slot);
            Self::keep_justification(&mut st, proof);
            return Ok(JustifyOutcome::Justified);
        }
        let ls = st.links.entry(l).or_default();
        ls.proof = true;
        for (key, sig) in proof.sigs {
            if let std::collections::hash_map::Entry::Vacant(e) = ls.sigs.entry(key) {
                e.insert(sig);
                ls.weight += seats[&key];
            }
        }
        Self::process(&mut st, chain)?;
        if Self::justified_in(&st, l.epoch, &l.target, l.target_slot) {
            return Ok(JustifyOutcome::Justified);
        }
        if let Some((epoch, block, slot)) = Self::source_missing(&st, chain, &l)? {
            return Ok(JustifyOutcome::NeedSource { epoch, block, slot });
        }
        Ok(JustifyOutcome::Waiting)
    }
}
