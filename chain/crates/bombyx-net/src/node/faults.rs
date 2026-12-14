use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bombyx_chain::ChainError;
use bombyx_chain::TBlockTemplate;
use bombyx_consensus::{Aux, CompactTBlock, Link, Vote};

use super::{Core, now};
use crate::message::Message;

#[derive(Default)]
pub struct Faults {
    silent_leader: AtomicBool,
    double_propose: AtomicBool,
    double_vote: AtomicBool,
    deviant_votes: AtomicBool,
    vote_delay_ms: AtomicU64,
    proposed_twice: AtomicU64,
    twice_slots: Mutex<Vec<u64>>,
    voted_twice: AtomicU64,
    held: Mutex<VecDeque<(Instant, Vec<u8>)>>,
}

impl Faults {
    pub fn set_silent_leader(&self, on: bool) {
        self.silent_leader.store(on, Ordering::SeqCst);
    }

    pub fn set_double_propose(&self, on: bool) {
        self.double_propose.store(on, Ordering::SeqCst);
    }

    pub fn set_double_vote(&self, on: bool) {
        self.double_vote.store(on, Ordering::SeqCst);
    }

    pub fn set_deviant_votes(&self, on: bool) {
        self.deviant_votes.store(on, Ordering::SeqCst);
    }

    pub fn set_vote_delay(&self, d: Duration) {
        self.vote_delay_ms.store(u64::try_from(d.as_millis()).unwrap_or(u64::MAX), Ordering::SeqCst);
    }

    pub fn proposed_twice(&self) -> u64 {
        self.proposed_twice.load(Ordering::SeqCst)
    }

    pub fn twice_slots(&self) -> Vec<u64> {
        self.twice_slots.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn voted_twice(&self) -> u64 {
        self.voted_twice.load(Ordering::SeqCst)
    }

    pub(super) fn silent_leader(&self) -> bool {
        self.silent_leader.load(Ordering::SeqCst)
    }

    fn vote_delay(&self) -> Duration {
        Duration::from_millis(self.vote_delay_ms.load(Ordering::SeqCst))
    }

    fn take_due(&self) -> Vec<Vec<u8>> {
        let Ok(mut q) = self.held.lock() else { return Vec::new() };
        let t = Instant::now();
        let mut out = Vec::new();
        while q.front().is_some_and(|(due, _)| *due <= t) {
            if let Some((_, b)) = q.pop_front() {
                out.push(b);
            }
        }
        out
    }
}

impl Core {
    pub(super) fn hold_vote(&self, bytes: &[u8]) -> bool {
        let d = self.sh.faults.vote_delay();
        if d.is_zero() {
            return false;
        }
        if let Ok(mut q) = self.sh.faults.held.lock() {
            q.push_back((Instant::now() + d, bytes.to_vec()));
        }
        true
    }

    pub(super) fn release_held_votes(&mut self) {
        for b in self.sh.faults.take_due() {
            self.push_all(&Message::Vote(b), None);
        }
    }

    pub(super) fn deviant_cast(&mut self) -> Result<Option<Vec<Vote>>, ChainError> {
        let Some(v) = &self.voter else { return Ok(None) };
        if !self.sh.faults.deviant_votes.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let Some(link) = self.pool.vote_link(&self.chain, now())? else { return Ok(Some(Vec::new())) };
        let Some(target) = self.chain.tindex(&link.target)? else { return Ok(None) };
        let lp = self.chain.params().ledger;
        let parent = target.parent;
        if parent == link.source
            || !self.chain.is_descendant(&link.source, &parent)?
            || self.chain.mined_ancestor_at(&parent, link.epoch.saturating_mul(lp.epoch_len))? != Some(link.committee)
        {
            return Ok(Some(Vec::new()));
        }
        let bent = Link { target: parent, ..link };
        let mut out = Vec::new();
        for kp in &v.keys {
            if let Some(vote) = v.guard.sign(kp, &self.chain, bent)? {
                out.push(vote);
            }
        }
        for vote in &out {
            let _ = self.pool.add_vote(&self.chain, vote.clone(), now());
        }
        Ok(Some(out))
    }

    pub(super) fn double_vote(&mut self, honest: &[Vote]) {
        let Some(v) = &self.voter else { return };
        let Some(first) = honest.first() else { return };
        let l = first.link;
        let link = if l.source != l.target {
            Link { target: l.source, ..l }
        } else if l.source_slot + 1 < l.target_slot {
            Link { source_slot: l.source_slot + 1, ..l }
        } else if l.source_slot > 0 {
            Link { source_slot: l.source_slot - 1, ..l }
        } else {
            return;
        };
        if !self.sh.faults.double_vote.swap(false, Ordering::SeqCst) {
            return;
        }
        let Some(kp) = v.keys.iter().find(|k| k.public_key().key_id() == first.key) else { return };
        let vote = Vote { link, key: first.key, sig: kp.sign_deterministic(&link.vote_msg(&self.chain.params().chain_id)) };
        self.sh.faults.voted_twice.fetch_add(1, Ordering::SeqCst);
        self.push_all(&Message::Vote(vote.encode()), None);
    }

    pub(super) fn double_propose(&mut self, tpl: &TBlockTemplate) -> Result<bool, ChainError> {
        if !self.sh.faults.double_propose.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let Some(other) = self.variant(tpl)? else { return Ok(false) };
        let key = tpl.header.leader_key;
        let Some(kp) = self.voter.as_ref().and_then(|v| v.keys.iter().find(|k| k.public_key().key_id() == key)) else { return Ok(false) };
        let sign = |t: TBlockTemplate| {
            let sig = kp.sign_deterministic(&t.header.id());
            t.sign(sig)
        };
        let (a, b) = (sign(tpl.clone()), sign(other));
        self.sh.faults.proposed_twice.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut s) = self.sh.faults.twice_slots.lock() {
            s.push(tpl.header.slot);
        }
        self.mark_leader_seen(&a);
        let (ca, cb) = (Message::Compact(CompactTBlock::of(&a).encode()), Message::Compact(CompactTBlock::of(&b).encode()));
        self.accept_t(a, None)?;
        if let Err(e) = self.chain.accept_tblock(&b, now()) {
            self.log(|| format!("double proposal: {e}"));
        }
        let mut peers: Vec<u64> = self.peers.keys().copied().collect();
        peers.sort_unstable();
        for (i, p) in peers.into_iter().enumerate() {
            self.send(p, if i % 2 == 0 { &ca } else { &cb });
        }
        Ok(true)
    }

    fn variant(&self, tpl: &TBlockTemplate) -> Result<Option<TBlockTemplate>, ChainError> {
        let h = &tpl.header;
        let rebuild = |mined: Vec<_>, txs: Vec<_>, aux| self.chain.tblock_template(h.leader_key, h.slot, mined, txs, aux).ok();
        if let Some((_, rest)) = tpl.txs.split_last() {
            return Ok(rebuild(tpl.mined.clone(), rest.to_vec(), tpl.aux.clone()));
        }
        if let Some((_, rest)) = tpl.aux.votes.split_last() {
            let aux = Aux { votes: rest.to_vec(), ..tpl.aux.clone() };
            return Ok(rebuild(tpl.mined.clone(), Vec::new(), aux));
        }
        let Some((_, rest)) = tpl.mined.split_last() else { return Ok(None) };
        if !self.chain.leader_keys(&h.parent, h.slot, rest)?.contains(&h.leader_key) {
            return Ok(None);
        }
        let proof = self.chain.final_proof(self.chain.proof_epoch(rest)?)?;
        let aux = self.chain.select_aux(h.slot, rest, Vec::new(), tpl.aux.evidence.clone(), proof)?;
        Ok(rebuild(rest.to_vec(), Vec::new(), aux))
    }
}
