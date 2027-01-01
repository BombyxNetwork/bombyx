use std::time::Duration;

use bombyx_chain::ChainError;
use bombyx_chain::guard::VoteGuard;
use bombyx_chain::votes::VotePool;
use bombyx_consensus::ledger::{MAX_MENTRIES, MAX_TBLOCK_PAYLOAD, pay_bytes};
use bombyx_consensus::{Header, MEntry, Vote};
use bombyx_crypto::{Address, VoteKeypair, VotePublicKey};
use bombyx_primitives::Hash48;
use bombyx_tx::Transaction;

use super::{Core, now};
use crate::message::Message;

pub const PARTICIPATION_RESEND_SLOTS: u64 = 4;
pub const STARTUP_GRACE: Duration = Duration::from_secs(10);
pub const PROGRESS_WINDOW: Duration = Duration::from_secs(4);

pub struct Voter {
    pub keys: Vec<VoteKeypair>,
    pub guard: VoteGuard,
}

#[derive(Clone, Debug)]
pub struct MinedTemplate {
    pub header: Header,
    pub coinbase: Transaction,
    pub vote_pk: VotePublicKey,
}

#[derive(Default)]
pub(super) struct ProduceState {
    voted_slot: u64,
    resent_epoch: u64,
    resent_slot: u64,
}

impl Core {
    pub(super) fn restore_votes(&mut self) {
        let Some(v) = &self.voter else { return };
        for kp in &v.keys {
            let key = kp.public_key().key_id();
            let restored = v.guard.last_vote(&key).and_then(|last| match last {
                Some(vote) => self.pool.restore_own_source(&self.chain, &vote.link).map(|ok| ok.then_some(vote.link)),
                None => Ok(None),
            });
            match restored {
                Ok(Some(l)) => self.log(|| format!("restored own source e{} {}@{}", l.epoch, l.source, l.source_slot)),
                Ok(None) => {}
                Err(e) => self.log(|| format!("restore votes: {e}")),
            }
        }
    }

    pub(super) fn on_slot(&mut self, c: u64) {
        if self.voter.is_none() || !self.synced() {
            return;
        }
        #[cfg(feature = "faults")]
        if self.sh.faults.silent_leader() {
            return;
        }
        if let Err(e) = self.produce(c) {
            self.log(|| format!("produce slot {c}: {e}"));
        }
    }

    pub(super) fn on_vote_due(&mut self, c: u64) {
        let cur = self.slot_now();
        if c <= cur && c.saturating_add(bombyx_chain::votes::VOTE_WINDOW_SLOTS) >= cur {
            self.cast(c);
        }
    }

    pub(super) fn cast_on_tip(&mut self) {
        let c = self.slot_now();
        if self.chain.tip().is_ok_and(|(_, e)| e.slot == c) {
            self.cast(c);
        }
    }

    fn cast(&mut self, c: u64) {
        if self.voter.is_none() || self.produce_state.voted_slot >= c || !self.synced() {
            return;
        }
        self.produce_state.voted_slot = c;
        let old = self.tip_id();
        let votes = match self.cast_votes(c) {
            Ok(v) => v,
            Err(e) => return self.log(|| format!("cast: {e}")),
        };
        self.log(|| {
            let tip = self.chain.tip().map(|(_, e)| e.slot).unwrap_or_default();
            let links: Vec<String> = votes.iter().map(|v| format!("e{} {}->{}", v.link.epoch, v.link.source_slot, v.link.target_slot)).collect();
            let me = self.voter.as_ref().and_then(|v| v.keys.first()).map(|k| k.public_key().key_id());
            let why = if votes.is_empty() {
                let fin = self.chain.final_block().map(|(_, e)| (e.slot, e.mining_height)).ok();
                format!(" root {:?} link {:?} final(slot,mh) {fin:?}", self.pool.root(&self.chain).ok(), self.pool.vote_link(&self.chain, now()).ok().flatten().map(|l| (l.epoch, l.source_slot, l.target_slot)))
            } else {
                String::new()
            };
            format!("cast {me:?} slot {c} tip-slot {tip}: {links:?}{why}")
        });
        #[cfg(feature = "faults")]
        let honest = votes.clone();
        for vote in votes {
            self.sh.metrics.votes_cast.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.relay_own_vote(vote);
        }
        #[cfg(feature = "faults")]
        self.double_vote(&honest);
        self.settle(old);
        self.resend_participation(c);
    }

    fn cast_votes(&mut self, c: u64) -> Result<Vec<Vote>, ChainError> {
        #[cfg(feature = "faults")]
        if let Some(bent) = self.deviant_cast()? {
            return Ok(bent);
        }
        let Some(v) = &self.voter else { return Ok(Vec::new()) };
        self.pool.cast_at(&self.chain, &v.guard, &v.keys, c, now())
    }

    fn resend_participation(&mut self, c: u64) {
        let Some(v) = &self.voter else { return };
        let Ok((_, tip)) = self.chain.tip() else { return };
        let e_tip = tip.mining_height / self.chain.params().ledger.epoch_len;
        let st = &self.produce_state;
        if e_tip == st.resent_epoch && c < st.resent_slot.saturating_add(PARTICIPATION_RESEND_SLOTS) {
            return;
        }
        let mut out = Vec::new();
        for k in e_tip.saturating_sub(super::ledger::PARTICIPATION_EPOCHS)..e_tip {
            match VotePool::participation(&self.chain, &v.guard, &v.keys, k) {
                Ok(votes) => {
                    for vote in votes {
                        if !self.chain.participation_counted(k, &vote.key).unwrap_or(true) {
                            out.push(vote);
                        }
                    }
                }
                Err(e) => self.log(|| format!("participation {k}: {e}")),
            }
        }
        self.produce_state.resent_epoch = e_tip;
        self.produce_state.resent_slot = c;
        self.log(|| format!("resend slot {c} epoch {e_tip}: {:?}", out.iter().map(|v| v.link.target_slot).collect::<Vec<_>>()));
        for vote in out {
            self.on_participation(vote.clone(), None);
            self.push_all(&Message::Vote(vote.encode()), None);
        }
    }

    fn produce(&mut self, c: u64) -> Result<(), ChainError> {
        let Some(v) = &self.voter else { return Ok(()) };
        let (tip, te) = self.chain.tip()?;
        if c <= te.slot {
            return Ok(());
        }
        let lp = self.chain.params().ledger;
        let cands: Vec<Hash48> = self.gossip.frontier.iter().map(|(_, id)| *id).collect();
        let limit = self.chain.params().genesis_timestamp.saturating_add(c.saturating_mul(lp.slot_secs)).saturating_add(lp.max_mined_ahead_secs);
        let path = self.chain.mined_path_before(&tip, &cands, Some(limit))?;
        let last_epoch = (te.mining_height / lp.epoch_len).saturating_add(1);
        let mut mined: Vec<MEntry> = Vec::new();
        for id in path.iter().take(MAX_MENTRIES) {
            let Some((m, _)) = self.chain.mined(id)? else { break };
            if m.header.timestamp > limit || m.header.height / lp.epoch_len > last_epoch {
                break;
            }
            mined.push(m);
        }
        let leaders = self.chain.leader_keys(&tip, c, &mined)?;
        let Some(kp) = leaders.iter().find_map(|k| v.keys.iter().find(|kp| kp.public_key().key_id() == *k)) else {
            return Ok(());
        };

        let eb = te.mining_height / lp.epoch_len;
        let lo = eb.saturating_sub(super::ledger::PARTICIPATION_EPOCHS);
        let mut parts: Vec<(u64, Hash48)> = self
            .gossip
            .parts
            .iter()
            .filter(|((k, key), _)| (lo..eb).contains(k) && !self.chain.participation_counted(*k, key).unwrap_or(true))
            .map(|((k, _), id)| (*k, *id))
            .collect();
        parts.sort();
        let votes: Vec<Vote> = parts.iter().filter_map(|(_, id)| self.gossip.votes.get(id).map(|(v, _)| v.clone())).collect();
        let evidence = self.pool.evidence()?;
        let proof = self.chain.final_proof(self.chain.proof_epoch(&mined)?)?;
        let offered: Vec<(u64, u64)> = votes.iter().map(|v| (v.link.epoch, v.link.target_slot)).collect();
        let mut aux = self.chain.select_aux(c, &mined, votes, evidence, proof)?;
        let (room_bytes, room_gas) = self.chain.window_room(&tip)?;
        // Also bound total encoded block size under MAX_TBLOCK_BYTES, accounting for mined entries & aux.
        let fixed_overhead = 4_096
            + mined.iter().map(|m| m.header.encode().len() + m.coinbase.encode().len() + m.vote_pk.as_bytes().len() + 16).sum::<usize>()
            + aux.evidence.iter().map(|e| e.encode().len()).sum::<usize>()
            + aux.final_proof.as_ref().map_or(0, |p| p.encode().len());
        let max_encoded_pay = bombyx_consensus::ledger::MAX_TBLOCK_BYTES.saturating_sub(fixed_overhead);
        let limit = MAX_TBLOCK_PAYLOAD.min(max_encoded_pay).min(usize::try_from(room_bytes).unwrap_or(usize::MAX));
        while !aux.votes.is_empty() && pay_bytes(&[], &aux.votes) > limit {
            aux.votes.pop();
        }
        self.log(|| {
            let kept: Vec<(u64, u64)> = aux.votes.iter().map(|v| (v.link.epoch, v.link.target_slot)).collect();
            format!("pack slot {c} epoch {eb}: offered {offered:?} kept {kept:?}")
        });
        let cand_mh = mined.last().map_or(te.mining_height, |m| m.header.height);
        let mut raw_txs = self.mempool.select(limit.saturating_sub(pay_bytes(&[], &aux.votes)), room_gas);
        // Single-pass pre-filter for Order txs when mining_height advances, avoiding O(N^2) retries.
        if cand_mh > te.mining_height {
            raw_txs.retain(|tx| {
                if !matches!(tx, Transaction::Order { .. }) {
                    return true;
                }
                let mut cand = tx.clone();
                if self.chain.canonicalize(std::slice::from_mut(&mut cand)).is_err() {
                    return false;
                }
                let spent: Option<Vec<_>> = cand.spent_outpoints().iter().map(|op| self.chain.utxo(op).ok().flatten()).collect();
                spent.is_some_and(|s| self.chain.check_tx_memo(0, &cand, &s, cand_mh, None).is_ok())
            });
        }

        // Retry without offending transactions if a mempool tx became invalid at the candidate block's
        // mining height (e.g. an expiring Order action when new mined blocks advance mh), so one bad
        // mempool tx can never stall block production.
        let tpl = loop {
            let mut txs = raw_txs.clone();
            self.chain.canonicalize(&mut txs)?;
            while !txs.is_empty() && pay_bytes(&txs, &aux.votes) > limit {
                txs.pop();
            }
            match self.chain.tblock_template(kp.public_key().key_id(), c, mined.clone(), txs.clone(), aux.clone()) {
                Ok(tpl) => break tpl,
                Err(e) => {
                    // execute() numbers block transactions as `pos = mined.len() + i`.
                    let bad_pos = match &e {
                        ChainError::MissingInput { tx, .. }
                        | ChainError::Immature { tx }
                        | ChainError::SaltAuthority { tx }
                        | ChainError::Locked { tx }
                        | ChainError::LockedInput { tx, .. }
                        | ChainError::FeeTooLow { tx }
                        | ChainError::Order { tx, .. }
                        | ChainError::AddressMismatch { tx, .. }
                        | ChainError::BadSignature { tx, .. }
                        | ChainError::WitnessForm { tx, .. }
                        | ChainError::InsufficientInputs { tx }
                        | ChainError::DuplicateOutput { tx }
                        | ChainError::BadCode { tx, .. } => Some(*tx),
                        _ => None,
                    };
                    if let Some(pos) = bad_pos
                        && let Some(idx) = pos.checked_sub(mined.len())
                        && idx < raw_txs.len()
                    {
                        self.log(|| format!("produce slot {c}: dropping invalid mempool tx #{idx} (pos {pos}): {e}"));
                        raw_txs.remove(idx);
                        continue;
                    }
                    return Err(e);
                }
            }
        };
        #[cfg(feature = "faults")]
        if self.double_propose(&tpl)? {
            return Ok(());
        }
        let Some(v) = &self.voter else { return Ok(()) };
        let Some(kp) = v.keys.iter().find(|k| k.public_key().key_id() == tpl.header.leader_key) else { return Ok(()) };
        let Some(sig) = v.guard.sign_tblock(kp, &tpl.header)? else {
            return Ok(());
        };
        let block = tpl.sign(sig);
        let evidence = block.aux.evidence.clone();
        self.accept_t(block, None)?;
        for ev in &evidence {
            self.pool.forget_evidence(ev)?;
        }
        Ok(())
    }

    pub(super) fn mined_template(&self, payee: Address) -> Result<MinedTemplate, String> {
        let kp = self.voter.as_ref().and_then(|v| v.keys.first()).ok_or("no vote key loaded")?;
        let run = || -> Result<MinedTemplate, ChainError> {
            let (tip, te) = self.chain.tip()?;
            let cands: Vec<Hash48> = self.gossip.frontier.iter().map(|(_, id)| *id).collect();
            let t_now = now();
            let limit = t_now.saturating_add(self.chain.params().ledger.max_mined_ahead_secs);
            let parent = self.chain.mined_path_before(&tip, &cands, Some(limit))?.last().copied().unwrap_or(te.last_mined);
            let (header, coinbase) = self.chain.mined_template(&tip, &parent, payee, kp.public_key().key_id(), t_now)?;
            Ok(MinedTemplate { header, coinbase, vote_pk: kp.public_key().clone() })
        };
        run().map_err(|e| e.to_string())
    }
}
