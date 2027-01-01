use bombyx_consensus::ledger::{MAX_EVIDENCE, MAX_PARTICIPATION_VOTES, MAX_TBLOCK_PAYLOAD, pay_bytes};
use bombyx_consensus::{Evidence, FinalProof, Vote};
use bombyx_primitives::U256;

use super::finality::{AuxCtx, mblock_header};
use super::*;

impl Chain {
    pub fn mined_path(&self, parent: &Hash48, candidates: &[Hash48]) -> Result<Vec<Hash48>, ChainError> {
        self.mined_path_before(parent, candidates, None)
    }

    pub fn mined_path_before(&self, parent: &Hash48, candidates: &[Hash48], max_timestamp: Option<u64>) -> Result<Vec<Hash48>, ChainError> {
        let txn = self.db.begin_write().map_err(st)?;
        let p = tindex_w(&txn, parent)?.ok_or(ChainError::UnknownParent)?;
        let start = mindex_w(&txn, &p.last_mined)?.ok_or_else(|| st("missing last mined block"))?;
        let mut bad: std::collections::HashSet<Hash48> = std::collections::HashSet::new();
        let mut best: Option<(U256, Hash48, Vec<Hash48>)> = None;
        for c in candidates {
            let Some(e) = mindex_w(&txn, c)? else { continue };
            if e.height <= start.height || e.status != Status::Valid || best.as_ref().is_some_and(|(w, id, _)| (e.chainwork, *c) <= (*w, *id)) {
                continue;
            }
            let mut path = Vec::new();
            let (mut id, mut cur) = (*c, e);
            let good = loop {
                if id == p.last_mined {
                    break true;
                }
                if cur.height <= start.height
                    || bad.contains(&id)
                    || cur.status != Status::Valid
                    || !self.is_ancestor(&txn, &mblock_header(&txn, &id)?.anchor, parent)?
                {
                    break false;
                }
                path.push((id, cur.timestamp, cur.chainwork));
                id = cur.parent;
                cur = mindex_w(&txn, &id)?.ok_or_else(|| st("mined block not indexed"))?;
            };
            if !good {
                bad.extend(path.into_iter().map(|(bid, _, _)| bid));
                continue;
            }
            path.reverse();
            if let Some(max_ts) = max_timestamp
                && let Some(cut) = path.iter().position(|(_, ts, _)| *ts > max_ts)
            {
                path.truncate(cut);
            }
            if let Some(&(tip_id, _, tip_work)) = path.last()
                && best.as_ref().is_none_or(|(w, id, _)| (tip_work, tip_id) > (*w, *id))
            {
                best = Some((tip_work, tip_id, path.into_iter().map(|(bid, _, _)| bid).collect()));
            }
        }
        txn.abort().map_err(st)?;
        Ok(best.map(|b| b.2).unwrap_or_default())
    }

    pub fn leader_keys(&self, parent: &Hash48, slot: u64, mined: &[MEntry]) -> Result<Vec<Hash48>, ChainError> {
        let txn = self.db.begin_write().map_err(st)?;
        let p = tindex_w(&txn, parent)?.ok_or(ChainError::UnknownParent)?;
        let primary = self.primary_seat(&txn, &p, slot)?;
        let mut out: Vec<Hash48> = primary.as_ref().map(|s| s.key).filter(|k| *k != Hash48::ZERO).into_iter().collect();
        if primary.is_none() || slot.saturating_sub(p.slot) >= self.params.ledger.backup_after_slots {
            for s in self.backup_seats(&txn, &p, mined)? {
                if !out.contains(&s.key) {
                    out.push(s.key);
                }
            }
        }
        txn.abort().map_err(st)?;
        Ok(out)
    }

    pub fn window_room(&self, parent: &Hash48) -> Result<(u64, u64), ChainError> {
        let txn = self.db.begin_write().map_err(st)?;
        let p = tindex_w(&txn, parent)?.ok_or(ChainError::UnknownParent)?;
        let (bytes, gas) = self.window_used(&txn, &p)?;
        txn.abort().map_err(st)?;
        Ok((self.params.ledger.window_bytes.saturating_sub(bytes), self.params.max_block_gas.saturating_sub(gas)))
    }

    pub fn select_aux(&self, slot: u64, mined: &[MEntry], votes: Vec<Vote>, evidence: Vec<Evidence>, proof: Option<FinalProof>) -> Result<Aux, ChainError> {
        let txn = self.db.begin_write().map_err(st)?;
        let tip = tip_w(&txn)?;
        let p = tindex_of(&txn, &tip)?;
        let h = TBlockHeader {
            version: bombyx_consensus::TBLOCK_V1,
            chain_id: self.params.chain_id,
            slot,
            ledger_height: p.ledger_height + 1,
            parent: tip,
            mined_root: Hash48::ZERO,
            tx_root: Hash48::ZERO,
            state_root: Hash48::ZERO,
            leader_key: Hash48::ZERO,
            final_epochs: 0,
            aux_root: Hash48::ZERO,
        };
        let mh = mined.last().map_or(p.mining_height, |m| m.header.height);
        let mut aux = Aux::default();
        if let Some(fp) = proof {
            let probe = Aux { final_proof: Some(fp), ..Aux::default() };
            match self.expected_final_epochs(&txn, &h, &probe, &p, mh) {
                Ok(_) => aux.final_proof = probe.final_proof,
                Err(ChainError::FinalProof(_)) => {}
                Err(e) => return Err(e),
            }
        }
        for m in mined {
            txn.open_table(MACTIVE).map_err(st)?.insert(m.header.height, store::encode_mactive(&m.id(), h.ledger_height).as_slice()).map_err(st)?;
        }
        let mut cx = AuxCtx::new(&h, &p, self.params.ledger.epoch_len);
        for v in votes {
            if aux.votes.len() >= MAX_PARTICIPATION_VOTES {
                break;
            }
            aux.votes.push(v);
            if pay_bytes(&[], &aux.votes) > MAX_TBLOCK_PAYLOAD {
                aux.votes.pop();
                break;
            }
            let accepted = {
                let last = aux.votes.last().expect("just pushed");
                self.record_partvote(&txn, &mut cx, last)?.is_ok()
            };
            if !accepted {
                aux.votes.pop();
            }
        }
        for ev in evidence {
            if aux.evidence.len() >= MAX_EVIDENCE {
                break;
            }
            let fresh = self.needs_slash(&txn, &ev, mh)?;
            let void = self.voidable(&txn, &cx, &ev)?;
            if (fresh || void.is_some())
                && !matches!(self.record_evidence(&txn, &ev, slot, mh, void.is_some())?, finality::EvidenceAction::Reject)
            {
                if let Some(key) = void {
                    put(&txn, store::VOIDED, &key, &[])?;
                }
                aux.evidence.push(ev);
            }
        }
        txn.abort().map_err(st)?;
        Ok(aux)
    }

    pub fn proof_epoch(&self, mined: &[MEntry]) -> Result<u64, ChainError> {
        let txn = self.db.begin_write().map_err(st)?;
        let p = tindex_of(&txn, &tip_w(&txn)?)?;
        let mh = mined.last().map_or(p.mining_height, |m| m.header.height);
        let d = p.final_epochs.max(self.depth_epochs(&txn, &p, mh)?);
        txn.abort().map_err(st)?;
        Ok(self.voting_epoch(d))
    }

    pub fn participation_counted(&self, k: u64, key: &Hash48) -> Result<bool, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        Ok(rget(&txn, PARTVOTES, &store::partvote_key(k, key))?.is_some())
    }
}
