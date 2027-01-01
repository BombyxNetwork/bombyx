use std::collections::{BTreeMap, BTreeSet, HashMap};

use bombyx_consensus::{Evidence, FinalProof, Link, Vote, participation_slot, seat_fees_txid};
use bombyx_tx::codec::{Reader, Writer};

use super::*;
use crate::store::{AUXUNDO, EPOCHS, EpochSummary, META_PRUNED, PARTVOTES, SEATFEES, SEATS, SLASHED, VOIDED, decode_seat, encode_seat, partvote_key, slashed_key, voided_key};

pub(super) const PARTICIPATION_LAG: u64 = 3;

pub(super) enum EvidenceAction {
    Reject,
    VoidOnly,
    Slash(Vec<u8>),
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct AuxUndo {
    pub settled: Vec<OutPoint>,
    pub partvotes: Vec<Vec<u8>>,
    pub slashed: Vec<Vec<u8>>,
    pub voided: Vec<Vec<u8>>,
    pub seats: Vec<Hash48>,
}

const AUX_KEY_LEN: usize = 56;

impl AuxUndo {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(u32::try_from(self.settled.len()).expect("aux undo list fits u32"));
        for op in &self.settled {
            w.raw(&outpoint_key(op));
        }
        for list in [&self.partvotes, &self.slashed, &self.voided] {
            w.u32(u32::try_from(list.len()).expect("aux undo list fits u32"));
            for k in list {
                w.raw(k);
            }
        }
        w.u32(u32::try_from(self.seats.len()).expect("aux undo list fits u32"));
        for id in &self.seats {
            w.hash(id);
        }
        w.into_bytes()
    }

    pub fn decode(b: &[u8]) -> Result<Self, ChainError> {
        let mut r = Reader::new(b);
        let n = usize::try_from(r.u32().map_err(st)?).map_err(st)?;
        if n > b.len() / 50 {
            return Err(st("aux undo length"));
        }
        let settled = (0..n).map(|_| Ok(OutPoint { txid: r.hash()?, index: r.u16()? })).collect::<Result<Vec<_>, bombyx_tx::codec::DecodeError>>().map_err(st)?;
        let mut lists = [Vec::new(), Vec::new(), Vec::new()];
        for list in &mut lists {
            let n = usize::try_from(r.u32().map_err(st)?).map_err(st)?;
            if n > b.len() / AUX_KEY_LEN {
                return Err(st("aux undo length"));
            }
            for _ in 0..n {
                list.push(r.fixed::<AUX_KEY_LEN>().map_err(st)?.to_vec());
            }
        }
        let n = usize::try_from(r.u32().map_err(st)?).map_err(st)?;
        if n > b.len() / 48 {
            return Err(st("aux undo length"));
        }
        let seats = (0..n).map(|_| r.hash()).collect::<Result<Vec<_>, _>>().map_err(st)?;
        r.finish().map_err(st)?;
        let [partvotes, slashed, voided] = lists;
        Ok(Self { settled, partvotes, slashed, voided, seats })
    }
}

pub(super) struct Own<'a> {
    pub ledger_height: u64,
    pub summary: Option<&'a EpochSummary>,
}

pub(super) struct AuxCtx {
    pub parent: Hash48,
    pub ledger_height: u64,
    pub epoch: u64,
    pub committees: HashMap<u64, Option<Committee>>,
}

impl AuxCtx {
    pub fn new(h: &TBlockHeader, p: &TIndexEntry, epoch_len: u64) -> Self {
        Self { parent: h.parent, ledger_height: h.ledger_height, epoch: p.mining_height / epoch_len, committees: HashMap::new() }
    }
}

pub(super) struct Committee {
    pub id: Hash48,
    pub seats: HashMap<Hash48, u64>,
}

pub(super) fn mblock_header(txn: &WriteTransaction, id: &Hash48) -> Result<Header, ChainError> {
    let b = get(txn, MBLOCKS, id.as_bytes())?.ok_or_else(|| st("missing mined block"))?;
    Header::read(&mut Reader::new(&b)).map_err(st)
}

fn vote_pk(txn: &WriteTransaction, key: &Hash48) -> Result<Option<VotePublicKey>, ChainError> {
    get(txn, VOTEPK, key.as_bytes())?.map(|b| VotePublicKey::from_bytes(&b).map_err(st)).transpose()
}

impl Chain {
    pub(super) fn first_committee_epoch(&self) -> u64 {
        let lp = self.params.ledger;
        (lp.committee_size - 1).div_ceil(lp.epoch_len)
    }

    pub(super) fn voting_epoch(&self, final_epochs: u64) -> u64 {
        final_epochs.max(self.first_committee_epoch())
    }

    pub(super) fn committee(&self, txn: &WriteTransaction, j: u64) -> Result<Option<Committee>, ChainError> {
        let lp = self.params.ledger;
        let Some(top) = j.checked_mul(lp.epoch_len) else {
            return Ok(None);
        };
        let Some(first) = top.checked_sub(lp.committee_size - 1) else {
            return Ok(None);
        };
        let Some((id, _)) = mactive_w(txn, top)? else {
            return Ok(None);
        };
        let mut seats = HashMap::new();
        for h in first..=top {
            let (mid, _) = mactive_w(txn, h)?.ok_or_else(|| st("mactive gap"))?;
            let vk = mblock_header(txn, &mid)?.vote_key;
            if vk != Hash48::ZERO {
                *seats.entry(vk).or_insert(0u64) += 1;
            }
        }
        Ok(Some(Committee { id, seats }))
    }

    fn end_block_r(&self, txn: &ReadTransaction, k: u64) -> Result<Option<(Hash48, TIndexEntry)>, ChainError> {
        let h = k.checked_add(1).and_then(|x| x.checked_mul(self.params.ledger.epoch_len)).ok_or_else(|| st("epoch overflow"))?;
        let Some((_, lh)) = txn
            .open_table(MACTIVE)
            .map_err(st)?
            .get(h)
            .map_err(st)?
            .map(|g| store::decode_mactive(g.value()).map_err(st))
            .transpose()?
        else {
            return Ok(None);
        };
        let id = txn
            .open_table(ACTIVE)
            .map_err(st)?
            .get(lh)
            .map_err(st)?
            .map(|g| to_hash(g.value()))
            .transpose()?
            .ok_or_else(|| st("active chain gap"))?;
        let raw = rget(txn, TINDEX, id.as_bytes())?.ok_or_else(|| st("tblock not indexed"))?;
        Ok(Some((id, TIndexEntry::decode(&raw).map_err(st)?)))
    }

    pub fn end_block_of(&self, k: u64) -> Result<Option<(Hash48, TIndexEntry)>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        self.end_block_r(&txn, k)
    }

    pub fn committee_seats(&self, committee: &Hash48, epoch: u64) -> Result<Option<HashMap<Hash48, u64>>, ChainError> {
        let lp = self.params.ledger;
        let Some(top) = epoch.checked_mul(lp.epoch_len) else {
            return Ok(None);
        };
        if top < lp.committee_size - 1 {
            return Ok(None);
        }
        let txn = self.db.begin_read().map_err(st)?;
        let mindex = txn.open_table(MINDEX).map_err(st)?;
        let mblocks = txn.open_table(MBLOCKS).map_err(st)?;
        let mut seats = HashMap::new();
        let mut cur = *committee;
        let mut first = true;
        for _ in 0..lp.committee_size {
            let Some(raw) = mindex.get(cur.as_bytes().as_slice()).map_err(st)? else {
                return Ok(None);
            };
            let m = IndexEntry::decode(raw.value()).map_err(st)?;
            if first && m.height != top {
                return Ok(None);
            }
            first = false;
            let hb = mblocks.get(cur.as_bytes().as_slice()).map_err(st)?.ok_or_else(|| st("missing mined block"))?;
            let h = Header::read(&mut Reader::new(hb.value())).map_err(st)?;
            if h.vote_key != Hash48::ZERO {
                *seats.entry(h.vote_key).or_insert(0u64) += 1;
            }
            cur = m.parent;
        }
        Ok(Some(seats))
    }

    pub fn mined_ancestor_at(&self, tblock: &Hash48, height: u64) -> Result<Option<Hash48>, ChainError> {
        let txn = self.db.begin_write().map_err(st)?;
        let Some(e) = tindex_w(&txn, tblock)? else {
            return Ok(None);
        };
        if e.mining_height < height {
            return Ok(None);
        }
        let r = self.mined_ancestor(&txn, &e.last_mined, e.mining_height, height)?;
        txn.abort().map_err(st)?;
        Ok(Some(r))
    }

    pub fn sample_slot(&self, k: u64) -> Result<Option<u64>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        match self.end_block_r(&txn, k)? {
            Some((id, _)) => rget(&txn, EPOCHS, id.as_bytes())?.map(|b| EpochSummary::decode(&b).map(|s| s.sample_slot)).transpose().map_err(st),
            None => Ok(None),
        }
    }

    pub(super) fn end_block(&self, txn: &WriteTransaction, k: u64) -> Result<Option<(Hash48, TIndexEntry)>, ChainError> {
        let h = k.checked_add(1).and_then(|x| x.checked_mul(self.params.ledger.epoch_len)).ok_or_else(|| st("epoch overflow"))?;
        let Some((_, lh)) = mactive_w(txn, h)? else {
            return Ok(None);
        };
        let id = active_w(txn, lh)?.ok_or_else(|| st("active chain gap"))?;
        Ok(Some((id, tindex_of(txn, &id)?)))
    }

    fn summary(&self, txn: &WriteTransaction, k: u64, own: &Own<'_>) -> Result<Option<EpochSummary>, ChainError> {
        let h = k.checked_add(1).and_then(|x| x.checked_mul(self.params.ledger.epoch_len)).ok_or_else(|| st("epoch overflow"))?;
        let Some((_, lh)) = mactive_w(txn, h)? else {
            return Ok(None);
        };
        if lh == own.ledger_height {
            return Ok(own.summary.cloned());
        }
        let id = active_w(txn, lh)?.ok_or_else(|| st("active chain gap"))?;
        let b = get(txn, EPOCHS, id.as_bytes())?.ok_or_else(|| st("missing epoch summary"))?;
        Ok(Some(EpochSummary::decode(&b).map_err(st)?))
    }

    pub(super) fn expected_final_epochs(&self, txn: &WriteTransaction, h: &TBlockHeader, aux: &Aux, p: &TIndexEntry, mining_height: u64) -> Result<u64, ChainError> {
        let d = p.final_epochs.max(self.depth_epochs(txn, p, mining_height)?);
        let Some(proof) = &aux.final_proof else {
            return Ok(d);
        };
        let v = self.voting_epoch(d);
        self.check_final_proof(txn, proof, v, h.slot, p, mining_height)?;
        v.checked_add(1).ok_or_else(|| st("epoch overflow"))
    }

    fn check_final_proof(&self, txn: &WriteTransaction, proof: &FinalProof, v: u64, slot: u64, p: &TIndexEntry, mining_height: u64) -> Result<(), ChainError> {
        let bad = ChainError::FinalProof;
        let l = &proof.link;
        if l.epoch != v {
            return Err(bad("epoch is not the one being voted on"));
        }
        let Some((end_id, end)) = self.end_block(txn, v)? else {
            return Err(bad("epoch has not ended"));
        };
        if end.ledger_height > p.ledger_height {
            return Err(bad("epoch has not ended"));
        }
        let Some(c) = self.committee(txn, v)? else {
            return Err(bad("epoch has no committee"));
        };
        if l.committee != c.id || l.source != end_id || l.target != end_id {
            return Err(bad("link does not point at the epoch end block"));
        }
        if l.source_slot < end.slot || l.target_slot >= slot || l.source_slot.checked_add(1) != Some(l.target_slot) {
            return Err(bad("checkpoint slot out of range"));
        }
        if proof.sigs.is_empty() || proof.sigs.windows(2).any(|w| w[0].0.as_bytes() >= w[1].0.as_bytes()) {
            return Err(bad("invalid proof signature keys"));
        }
        let lp = self.params.ledger;
        let threshold = if mining_height - end.mining_height >= lp.relaxed_depth { lp.relaxed_threshold } else { lp.final_threshold };
        let mut weight = 0u64;
        for (key, sig) in &proof.sigs {
            let seats = *c.seats.get(key).ok_or(bad("signer is not in the committee"))?;
            let pk = vote_pk(txn, key)?.ok_or(bad("missing vote key"))?;
            if !(Vote { link: *l, key: *key, sig: sig.clone() }).verify(&self.params.chain_id, &pk) {
                return Err(bad("invalid signature"));
            }
            weight += seats;
        }
        if weight < threshold {
            return Err(bad("not enough seats"));
        }
        Ok(())
    }

    pub(super) fn record_aux(&self, txn: &WriteTransaction, h: &TBlockHeader, aux: &Aux, p: &TIndexEntry, mining_height: u64, undo: &mut AuxUndo) -> Result<(), ChainError> {
        let mut cx = AuxCtx::new(h, p, self.params.ledger.epoch_len);
        for (i, v) in aux.votes.iter().enumerate() {
            let key = self.record_partvote(txn, &mut cx, v)?.map_err(|reason| ChainError::Participation { vote: i, reason })?;
            undo.partvotes.push(key);
        }
        for (i, ev) in aux.evidence.iter().enumerate() {
            let void_key = self.voidable(txn, &cx, ev)?;
            match self.record_evidence(txn, ev, h.slot, mining_height, void_key.is_some())? {
                EvidenceAction::Reject => return Err(ChainError::Evidence(i)),
                EvidenceAction::Slash(key) => undo.slashed.push(key),
                EvidenceAction::VoidOnly => {}
            }
            if let Some(key) = void_key {
                put(txn, VOIDED, &key, &[])?;
                undo.voided.push(key);
            }
        }
        Ok(())
    }

    fn void_floor(&self, txn: &WriteTransaction, epoch: u64, ledger_height: u64) -> Result<Option<u64>, ChainError> {
        if epoch == 0 {
            return Ok(None);
        }
        let own = Own { ledger_height, summary: None };
        let first = self.summary(txn, epoch.saturating_sub(PARTICIPATION_LAG), &own)?.ok_or_else(|| st("missing epoch summary"))?;
        Ok(Some(first.first_slot))
    }

    pub(super) fn voidable(&self, txn: &WriteTransaction, cx: &AuxCtx, ev: &Evidence) -> Result<Option<Vec<u8>>, ChainError> {
        let Evidence::Blocks((h, _), _) = ev else {
            return Ok(None);
        };
        if self.void_floor(txn, cx.epoch, cx.ledger_height)?.is_none_or(|lo| h.slot < lo) {
            return Ok(None);
        }
        let mut cur = tindex_of(txn, &cx.parent)?;
        while cur.slot > h.slot && cur.ledger_height > 0 {
            cur = tindex_of(txn, &cur.parent)?;
        }
        if cur.slot != h.slot || cur.ledger_height == 0 || mblock_header(txn, &cur.seat)?.vote_key != h.leader_key {
            return Ok(None);
        }
        let key = voided_key(h.slot, &h.leader_key);
        Ok(get(txn, VOIDED, &key)?.is_none().then_some(key))
    }

    fn latest_slash_r(&self, txn: &ReadTransaction, key: &Hash48) -> Result<Option<(u64, Option<u64>)>, ChainError> {
        let t = txn.open_table(SLASHED).map_err(st)?;
        let lo = slashed_key(key, 0);
        let hi = slashed_key(key, u64::MAX);
        let Some(item) = t.range(lo.as_slice()..=hi.as_slice()).map_err(st)?.next_back() else {
            return Ok(None);
        };
        let (k, v) = item.map_err(st)?;
        let bytes: [u8; 8] = k.value().get(48..56).ok_or_else(|| st("slashed key len"))?.try_into().map_err(st)?;
        let mh = u64::from_be_bytes(bytes);
        let slot = v.value().get(9..17).and_then(|s| s.try_into().ok()).map(u64::from_be_bytes);
        Ok(Some((mh, slot)))
    }

    fn latest_slash_w(&self, txn: &WriteTransaction, key: &Hash48) -> Result<Option<(u64, Option<u64>)>, ChainError> {
        let t = txn.open_table(SLASHED).map_err(st)?;
        let lo = slashed_key(key, 0);
        let hi = slashed_key(key, u64::MAX);
        let Some(item) = t.range(lo.as_slice()..=hi.as_slice()).map_err(st)?.next_back() else {
            return Ok(None);
        };
        let (k, v) = item.map_err(st)?;
        let bytes: [u8; 8] = k.value().get(48..56).ok_or_else(|| st("slashed key len"))?.try_into().map_err(st)?;
        let mh = u64::from_be_bytes(bytes);
        let slot = v.value().get(9..17).and_then(|s| s.try_into().ok()).map(u64::from_be_bytes);
        Ok(Some((mh, slot)))
    }

    fn offence_tag(ev: &Evidence) -> [u8; 9] {
        let mut b = [0u8; 9];
        match ev {
            Evidence::Votes(a, _) => {
                b[0] = 1;
                b[1..].copy_from_slice(&a.link.epoch.to_be_bytes());
            }
            Evidence::Blocks((h, _), _) => {
                b[0] = 2;
                b[1..].copy_from_slice(&h.slot.to_be_bytes());
            }
        }
        b
    }

    fn slash_value(ev: &Evidence, block_slot: u64) -> [u8; 17] {
        let mut b = [0u8; 17];
        b[..9].copy_from_slice(&Self::offence_tag(ev));
        b[9..].copy_from_slice(&block_slot.to_be_bytes());
        b
    }

    fn offence_slashed_r(&self, txn: &ReadTransaction, ev: &Evidence) -> Result<bool, ChainError> {
        let key = ev.offender();
        let want = Self::offence_tag(ev);
        let t = txn.open_table(SLASHED).map_err(st)?;
        let lo = slashed_key(&key, 0);
        let hi = slashed_key(&key, u64::MAX);
        for item in t.range(lo.as_slice()..=hi.as_slice()).map_err(st)? {
            let (_, v) = item.map_err(st)?;
            if v.value().get(..9) == Some(want.as_slice()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn offence_slashed_w(&self, txn: &WriteTransaction, ev: &Evidence) -> Result<bool, ChainError> {
        let key = ev.offender();
        let want = Self::offence_tag(ev);
        let t = txn.open_table(SLASHED).map_err(st)?;
        let lo = slashed_key(&key, 0);
        let hi = slashed_key(&key, u64::MAX);
        for item in t.range(lo.as_slice()..=hi.as_slice()).map_err(st)? {
            let (_, v) = item.map_err(st)?;
            if v.value().get(..9) == Some(want.as_slice()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn slot_at_mh_r(&self, txn: &ReadTransaction, mh: u64) -> Result<Option<u64>, ChainError> {
        let mactive = txn.open_table(MACTIVE).map_err(st)?;
        let Some(v) = mactive.get(mh).map_err(st)? else {
            return Ok(None);
        };
        let (_, lh) = store::decode_mactive(v.value()).map_err(st)?;
        let active = txn.open_table(ACTIVE).map_err(st)?;
        let Some(fid) = active.get(lh).map_err(st)? else {
            return Ok(None);
        };
        let id = to_hash(fid.value())?;
        let raw = rget(txn, TINDEX, id.as_bytes())?.ok_or_else(|| st("tblock not indexed"))?;
        Ok(Some(TIndexEntry::decode(&raw).map_err(st)?.slot))
    }

    fn slot_at_mh_w(&self, txn: &WriteTransaction, mh: u64) -> Result<Option<u64>, ChainError> {
        let Some((_, lh)) = mactive_w(txn, mh)? else {
            return Ok(None);
        };
        let Some(id) = active_w(txn, lh)? else {
            return Ok(None);
        };
        Ok(Some(tindex_of(txn, &id)?.slot))
    }

    fn needs_slash_r(&self, txn: &ReadTransaction, ev: &Evidence, tip_mh: u64) -> Result<bool, ChainError> {
        let key = ev.offender();
        if self.offence_slashed_r(txn, ev)? {
            return Ok(false);
        }
        if let Evidence::Blocks((h, _), _) = ev
            && rget(txn, VOIDED, &voided_key(h.slot, &h.leader_key))?.is_some()
        {
            return Ok(false);
        }
        let Some((last_mh, last_slot)) = self.latest_slash_r(txn, &key)? else {
            return Ok(true);
        };
        let newer_offence = match ev {
            Evidence::Votes(a, b) => {
                let epoch_end = a.link.epoch.saturating_add(1).saturating_mul(self.params.ledger.epoch_len);
                let offence_slot = a.link.target_slot.max(b.link.target_slot);
                let slash_slot = match last_slot {
                    Some(s) => Some(s),
                    None => self.slot_at_mh_r(txn, last_mh)?,
                };
                epoch_end > last_mh || slash_slot.is_some_and(|s| offence_slot > s)
            }
            Evidence::Blocks((h, _), _) => {
                let slash_slot = match last_slot {
                    Some(s) => Some(s),
                    None => self.slot_at_mh_r(txn, last_mh)?,
                };
                slash_slot.is_some_and(|s| h.slot > s)
            }
        };
        if !newer_offence {
            return Ok(false);
        }
        let mat = self.params.coinbase_maturity;
        let lo = tip_mh.saturating_sub(mat).saturating_add(1).max(last_mh.saturating_add(1));
        let mactive = txn.open_table(MACTIVE).map_err(st)?;
        for m in lo..=tip_mh {
            let Some(v) = mactive.get(m).map_err(st)? else { continue };
            let mid = to_hash(v.value().get(..48).ok_or_else(|| st("mactive len"))?)?;
            let Some(mb) = rget(txn, MBLOCKS, mid.as_bytes())? else { continue };
            if Header::read(&mut Reader::new(&mb)).map_err(st)?.vote_key == key {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn needs_slash(&self, txn: &WriteTransaction, ev: &Evidence, tip_mh: u64) -> Result<bool, ChainError> {
        let key = ev.offender();
        if self.offence_slashed_w(txn, ev)? {
            return Ok(false);
        }
        if let Evidence::Blocks((h, _), _) = ev
            && get(txn, VOIDED, &voided_key(h.slot, &h.leader_key))?.is_some()
        {
            return Ok(false);
        }
        let Some((last_mh, last_slot)) = self.latest_slash_w(txn, &key)? else {
            return Ok(true);
        };
        let newer_offence = match ev {
            Evidence::Votes(a, b) => {
                let epoch_end = a.link.epoch.saturating_add(1).saturating_mul(self.params.ledger.epoch_len);
                let offence_slot = a.link.target_slot.max(b.link.target_slot);
                let slash_slot = match last_slot {
                    Some(s) => Some(s),
                    None => self.slot_at_mh_w(txn, last_mh)?,
                };
                epoch_end > last_mh || slash_slot.is_some_and(|s| offence_slot > s)
            }
            Evidence::Blocks((h, _), _) => {
                let slash_slot = match last_slot {
                    Some(s) => Some(s),
                    None => self.slot_at_mh_w(txn, last_mh)?,
                };
                slash_slot.is_some_and(|s| h.slot > s)
            }
        };
        if !newer_offence {
            return Ok(false);
        }
        let mat = self.params.coinbase_maturity;
        let lo = tip_mh.saturating_sub(mat).saturating_add(1).max(last_mh.saturating_add(1));
        for m in lo..=tip_mh {
            let Some((mid, _)) = mactive_w(txn, m)? else { continue };
            if mblock_header(txn, &mid)?.vote_key == key {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn voidable_r(&self, txn: &ReadTransaction, tip: &TIndexEntry, h: &TBlockHeader) -> Result<bool, ChainError> {
        if self.void_floor_r(txn, tip.mining_height / self.params.ledger.epoch_len)?.is_none_or(|lo| h.slot < lo) {
            return Ok(false);
        }
        // Mirror consensus `voidable()`: verify `h.leader_key` actually produced the active-chain block at `h.slot`
        // so stale/foreign keys cannot fill `VotePool.evidence` with un-includable non-leader block equivocations.
        let mut cur = *tip;
        while cur.slot > h.slot && cur.ledger_height > 0 {
            let Some(raw) = rget(txn, TINDEX, cur.parent.as_bytes())? else {
                return Ok(false);
            };
            cur = TIndexEntry::decode(&raw).map_err(st)?;
        }
        if cur.slot != h.slot || cur.ledger_height == 0 {
            return Ok(false);
        }
        let Some(mb) = rget(txn, MBLOCKS, cur.seat.as_bytes())? else {
            return Ok(false);
        };
        if Header::read(&mut Reader::new(&mb)).map_err(st)?.vote_key != h.leader_key {
            return Ok(false);
        }
        let key = voided_key(h.slot, &h.leader_key);
        Ok(rget(txn, VOIDED, &key)?.is_none())
    }

    fn void_floor_r(&self, txn: &ReadTransaction, epoch: u64) -> Result<Option<u64>, ChainError> {
        if epoch == 0 {
            return Ok(None);
        }
        let k = epoch.saturating_sub(PARTICIPATION_LAG);
        let Some((id, _)) = self.end_block_r(txn, k)? else {
            return Ok(None);
        };
        let b = rget(txn, EPOCHS, id.as_bytes())?.ok_or_else(|| st("missing epoch summary"))?;
        Ok(Some(EpochSummary::decode(&b).map_err(st)?.first_slot))
    }

    pub fn evidence_useful(&self, ev: &Evidence) -> Result<bool, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let tip_id = {
            let t = txn.open_table(META).map_err(st)?;
            let v = t.get(META_TIP).map_err(st)?.ok_or_else(|| st("meta key missing"))?;
            to_hash(v.value())?
        };
        let raw = rget(&txn, TINDEX, tip_id.as_bytes())?.ok_or_else(|| st("tblock not indexed"))?;
        let tip = TIndexEntry::decode(&raw).map_err(st)?;
        let lp = self.params.ledger;
        let mat = self.params.coinbase_maturity;
        match ev {
            Evidence::Votes(a, b) => {
                let c_mh = a.link.epoch.saturating_mul(lp.epoch_len);
                if c_mh > tip.mining_height {
                    return Ok(false);
                }
                let epoch_end = a.link.epoch.saturating_add(1).saturating_mul(lp.epoch_len);
                if epoch_end.saturating_add(mat) <= tip.mining_height {
                    return Ok(false);
                }
                // Match consensus record_evidence: only active-chain committees can be slashed on-chain,
                // so orphan-committee evidence must never be treated as useful or shadow real evidence.
                let active_comm = txn
                    .open_table(MACTIVE)
                    .map_err(st)?
                    .get(c_mh)
                    .map_err(st)?
                    .map(|v| store::decode_mactive(v.value()).map_err(st).map(|x| x.0))
                    .transpose()?;
                if a.link.committee != b.link.committee || active_comm != Some(a.link.committee) {
                    return Ok(false);
                }
                if !self.committee_seats(&a.link.committee, a.link.epoch)?.is_some_and(|s| s.contains_key(&a.key)) {
                    return Ok(false);
                }
                self.needs_slash_r(&txn, ev, tip.mining_height)
            }
            Evidence::Blocks((h, _), _) => {
                if h.slot > tip.slot.saturating_add(1) {
                    return Ok(false);
                }
                if self.voidable_r(&txn, &tip, h)? {
                    return Ok(true);
                }
                if !self.needs_slash_r(&txn, ev, tip.mining_height)? {
                    return Ok(false);
                }
                let floor_mh = tip.mining_height.saturating_sub(mat);
                if let Some(floor_slot) = self.slot_at_mh_r(&txn, floor_mh)?
                    && h.slot <= floor_slot
                {
                    return Ok(false);
                }
                Ok(true)
            }
        }
    }

    fn sample_voided(&self, txn: &WriteTransaction, slot: u64) -> Result<bool, ChainError> {
        let t = txn.open_table(VOIDED).map_err(st)?;
        let lo = voided_key(slot, &Hash48::ZERO);
        let hi = voided_key(slot, &Hash48([0xff; 48]));
        Ok(t.range(lo.as_slice()..=hi.as_slice()).map_err(st)?.next().is_some())
    }

    pub(super) fn record_partvote(&self, txn: &WriteTransaction, cx: &mut AuxCtx, v: &Vote) -> Result<Result<Vec<u8>, &'static str>, ChainError> {
        let link = &v.link;
        if let std::collections::hash_map::Entry::Vacant(e) = cx.committees.entry(link.epoch) {
            e.insert(self.committee(txn, link.epoch)?);
        }
        let Some(c) = &cx.committees[&link.epoch] else {
            return Ok(Err("epoch has no committee"));
        };
        if c.id != link.committee || !c.seats.contains_key(&v.key) {
            return Ok(Err("key is not in the committee"));
        }
        let Some(pk) = vote_pk(txn, &v.key)? else {
            return Ok(Err("missing vote key"));
        };
        if !v.verify(&self.params.chain_id, &pk) {
            return Ok(Err("invalid signature"));
        }
        let Some(target) = tindex_w(txn, &link.target)? else {
            return Ok(Err("unknown target"));
        };
        if !self.is_ancestor(txn, &link.target, &cx.parent)? || link.target_slot < target.slot {
            return Ok(Err("target is not an ancestor"));
        }
        let own = Own { ledger_height: cx.ledger_height, summary: None };
        let mut counted = None;
        for k in cx.epoch.saturating_sub(PARTICIPATION_LAG)..cx.epoch {
            let s = self.summary(txn, k, &own)?.ok_or_else(|| st("missing epoch summary"))?;
            if (s.first_slot..=s.end_slot).contains(&link.target_slot) {
                counted = Some((k, s));
                break;
            }
        }
        let Some((k, s)) = counted else {
            return Ok(Err("target slot is outside the inclusion window"));
        };
        if link.target_slot != s.sample_slot {
            return Ok(Err("target slot is not the sampled slot"));
        }
        if link.source_slot >= link.target_slot {
            return Ok(Err("malformed link"));
        }
        if !s.voting.contains(&link.epoch) {
            return Ok(Err("epoch was not voted on"));
        }
        let key = partvote_key(k, &v.key);
        if get(txn, PARTVOTES, &key)?.is_some() {
            return Ok(Err("key already counted for this epoch"));
        }
        put(txn, PARTVOTES, &key, &link.encode())?;
        Ok(Ok(key))
    }

    pub(super) fn record_evidence(&self, txn: &WriteTransaction, ev: &Evidence, block_slot: u64, mining_height: u64, is_voidable: bool) -> Result<EvidenceAction, ChainError> {
        let offender = ev.offender();
        let Some(pk) = vote_pk(txn, &offender)? else {
            return Ok(EvidenceAction::Reject);
        };
        if !ev.verify(&self.params.chain_id, &pk) {
            return Ok(EvidenceAction::Reject);
        }
        let lp = self.params.ledger;
        let mat = self.params.coinbase_maturity;
        let mut can_slash = !self.offence_slashed_w(txn, ev)?;
        match ev {
            Evidence::Votes(a, b) => {
                // Reject future-epoch, non-committee, or expired vote equivocation evidence.
                let Some(c) = self.committee(txn, a.link.epoch)? else {
                    return Ok(EvidenceAction::Reject);
                };
                if c.id != a.link.committee || !c.seats.contains_key(&a.key) {
                    return Ok(EvidenceAction::Reject);
                }
                let epoch_end = a.link.epoch.saturating_add(1).saturating_mul(lp.epoch_len);
                if epoch_end.saturating_add(mat) <= mining_height {
                    return Ok(EvidenceAction::Reject);
                }
                if let Some((last_mh, last_slot)) = self.latest_slash_w(txn, &offender)? {
                    let offence_slot = a.link.target_slot.max(b.link.target_slot);
                    let slash_slot = match last_slot {
                        Some(s) => Some(s),
                        None => self.slot_at_mh_w(txn, last_mh)?,
                    };
                    if epoch_end <= last_mh && slash_slot.is_none_or(|s| offence_slot <= s) {
                        return Ok(EvidenceAction::Reject);
                    }
                }
            }
            Evidence::Blocks((hb, _), _) => {
                // Reject same-slot or future-slot block equivocation evidence so slot S is always
                // in the block's parent ancestry before evidence for slot S can be submitted.
                if hb.slot >= block_slot {
                    return Ok(EvidenceAction::Reject);
                }
                if can_slash
                    && let Some((last_mh, last_slot)) = self.latest_slash_w(txn, &offender)?
                {
                    let slash_slot = match last_slot {
                        Some(s) => Some(s),
                        None => self.slot_at_mh_w(txn, last_mh)?,
                    };
                    if slash_slot.is_none_or(|s| hb.slot <= s) {
                        can_slash = false;
                    }
                }
                if can_slash {
                    let floor_mh = mining_height.saturating_sub(mat);
                    if let Some((_, floor_lh)) = mactive_w(txn, floor_mh)?
                        && let Some(floor_id) = active_w(txn, floor_lh)?
                    {
                        let floor_slot = tindex_of(txn, &floor_id)?.slot;
                        if hb.slot <= floor_slot {
                            can_slash = false;
                        }
                    }
                }
            }
        }
        let key = slashed_key(&offender, mining_height);
        if can_slash && get(txn, SLASHED, &key)?.is_none() {
            put(txn, SLASHED, &key, &Self::slash_value(ev, block_slot))?;
            return Ok(EvidenceAction::Slash(key));
        }
        if is_voidable {
            return Ok(EvidenceAction::VoidOnly);
        }
        Ok(EvidenceAction::Reject)
    }

    pub(super) fn epoch_summary(&self, txn: &WriteTransaction, b: &TBlockHeader, p: &TIndexEntry, mining_height: u64) -> Result<Option<EpochSummary>, ChainError> {
        let l = self.params.ledger.epoch_len;
        let k = p.mining_height / l;
        let h = k.checked_add(1).and_then(|x| x.checked_mul(l)).ok_or_else(|| st("epoch overflow"))?;
        if mining_height < h {
            return Ok(None);
        }
        let mut voting = BTreeSet::new();
        let mut note = |fe: u64| {
            let j = self.voting_epoch(fe);
            if j <= k {
                voting.insert(j);
            }
        };
        note(b.final_epochs);
        let mut first_slot = b.slot;
        let mut cur = *p;
        while cur.ledger_height > 0 {
            let par = tindex_of(txn, &cur.parent)?;
            if par.mining_height / l != k {
                break;
            }
            note(cur.final_epochs);
            first_slot = cur.slot;
            cur = par;
        }
        let (seed, _) = mactive_w(txn, h)?.ok_or_else(|| st("mactive gap"))?;
        let counted = match k.checked_sub(PARTICIPATION_LAG) {
            Some(c) => Some((c, self.counted_keys(txn, c)?)),
            None => None,
        };
        Ok(Some(EpochSummary {
            first_slot,
            end_slot: b.slot,
            end_mining_height: mining_height,
            sample_slot: participation_slot(&self.params.chain_id, &seed, first_slot, b.slot),
            voting: voting.into_iter().collect(),
            counted,
        }))
    }

    fn counted_keys(&self, txn: &WriteTransaction, k: u64) -> Result<Vec<Hash48>, ChainError> {
        let mut links: BTreeMap<Vec<u8>, (Link, Vec<Hash48>)> = BTreeMap::new();
        {
            let t = txn.open_table(PARTVOTES).map_err(st)?;
            let lo = partvote_key(k, &Hash48::ZERO);
            let hi = partvote_key(k, &Hash48([0xff; 48]));
            for item in t.range(lo.as_slice()..=hi.as_slice()).map_err(st)? {
                let (key, val) = item.map_err(st)?;
                let voter = to_hash(&key.value()[8..])?;
                let link = Link::read(&mut Reader::new(val.value())).map_err(st)?;
                links.entry(val.value().to_vec()).or_insert_with(|| (link, Vec::new())).1.push(voter);
            }
        }
        let mut committees: HashMap<u64, Option<Committee>> = HashMap::new();
        let mut best = 0u64;
        let mut keys = Vec::new();
        for (link, voters) in links.into_values() {
            if let std::collections::hash_map::Entry::Vacant(e) = committees.entry(link.epoch) {
                e.insert(self.committee(txn, link.epoch)?);
            }
            let c = committees[&link.epoch].as_ref().ok_or_else(|| st("counted vote without committee"))?;
            let w: u64 = voters.iter().map(|v| c.seats.get(v).copied().unwrap_or(0)).sum();
            if w > best {
                best = w;
                keys.clear();
            }
            if w == best {
                keys.extend(voters);
            }
        }
        keys.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        keys.dedup();
        Ok(keys)
    }

    fn compliant(&self, txn: &WriteTransaction, m: u64, key: &Hash48, own: &Own<'_>) -> Result<bool, ChainError> {
        let lp = self.params.ledger;
        let l = lp.epoch_len;
        let limit = m.saturating_add(self.params.coinbase_maturity).saturating_sub((PARTICIPATION_LAG + 1) * l);
        let (mut eligible, mut voted) = (0u64, 0u64);
        let mut k = m.div_ceil(l);
        while let Some(s) = self.summary(txn, k, own)? {
            if s.end_mining_height > limit {
                break;
            }
            if s.voting.iter().any(|&j| j * l >= m && j * l <= m + (lp.committee_size - 1)) && !self.sample_voided(txn, s.sample_slot)? {
                eligible += 1;
                let later = self.summary(txn, k + PARTICIPATION_LAG, own)?.ok_or_else(|| st("missing counted list"))?;
                match later.counted {
                    Some((c, keys)) if c == k => {
                        if keys.binary_search_by(|x| x.as_bytes().cmp(key.as_bytes())).is_ok() {
                            voted += 1;
                        }
                    }
                    _ => return Err(st("counted list does not match its epoch")),
                }
            }
            k += 1;
        }
        Ok(3 * voted >= 2 * eligible)
    }

    fn slashed_since(&self, txn: &WriteTransaction, key: &Hash48, m: u64) -> Result<bool, ChainError> {
        let t = txn.open_table(SLASHED).map_err(st)?;
        let lo = slashed_key(key, m);
        let hi = slashed_key(key, u64::MAX);
        Ok(t.range(lo.as_slice()..=hi.as_slice()).map_err(st)?.next().is_some())
    }

    pub(super) fn settle(&self, txn: &WriteTransaction, p: &TIndexEntry, mining_height: u64, own: &Own<'_>, undo: &mut AuxUndo) -> Result<(), ChainError> {
        let mat = self.params.coinbase_maturity;
        let Some(hi) = mining_height.checked_sub(mat) else {
            return Ok(());
        };
        let lo = (p.mining_height + 1).saturating_sub(mat).max(1);
        for m in lo..=hi {
            let (mid, _) = mactive_w(txn, m)?.ok_or_else(|| st("mactive gap"))?;
            let block = load_mblock(txn, &mid, self.params.max_block_bytes)?;
            let key = block.header.vote_key;
            let paid = !self.slashed_since(txn, &key, m)? && self.compliant(txn, m, &key, own)?;
            let fees = get(txn, SEATFEES, mid.as_bytes())?.map(|b| decode_u64(&b)).transpose()?.unwrap_or(0);
            if txn.open_table(SEATS).map_err(st)?.insert(&mid.as_bytes()[..], encode_seat(paid, fees).as_slice()).map_err(st)?.is_some() {
                return Err(st("seat already settled"));
            }
            undo.seats.push(mid);
            if !paid {
                continue;
            }
            let cb = block.txs.first().ok_or_else(|| st("mined block without coinbase"))?;
            for (op, out) in seat_outputs(cb, &mid, fees)? {
                if get(txn, UTXO, &outpoint_key(&op))?.is_some() {
                    return Err(st("settled output already exists"));
                }
                utxo_put(txn, &op, &UtxoEntry { out, height: m, coinbase: true })?;
                undo.settled.push(op);
            }
        }
        Ok(())
    }

    pub fn settlement(&self, id: &Hash48) -> Result<Option<Vec<Settlement>>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let tindex = |id: &Hash48| rget(&txn, TINDEX, id.as_bytes())?.map(|b| TIndexEntry::decode(&b).map_err(st)).transpose();
        let Some(e) = tindex(id)? else { return Ok(None) };
        let active = txn.open_table(ACTIVE).map_err(st)?.get(e.ledger_height).map_err(st)?.map(|g| to_hash(g.value())).transpose()?;
        if active != Some(*id) {
            return Ok(None);
        }
        let mat = self.params.coinbase_maturity;
        let (Some(hi), Some(p)) = (e.mining_height.checked_sub(mat), e.ledger_height.checked_sub(1).map(|_| e.parent)) else {
            return Ok(Some(Vec::new()));
        };
        let p = tindex(&p)?.ok_or_else(|| st("parent not indexed"))?;
        let lo = (p.mining_height + 1).saturating_sub(mat).max(1);
        let mactive = txn.open_table(MACTIVE).map_err(st)?;
        let mut out = Vec::new();
        for m in lo..=hi {
            let g = mactive.get(m).map_err(st)?.ok_or_else(|| st("mactive gap"))?;
            let (mid, _) = store::decode_mactive(g.value()).map_err(st)?;
            let raw = rget(&txn, SEATS, mid.as_bytes())?.ok_or_else(|| st("settled seat missing"))?;
            let (paid, fees) = decode_seat(&raw).map_err(st)?;
            let raw = rget(&txn, MBLOCKS, mid.as_bytes())?.ok_or_else(|| st("missing mined block"))?;
            let block = Block::decode(&raw, self.params.max_block_bytes).map_err(st)?;
            let cb = block.txs.first().ok_or_else(|| st("mined block without coinbase"))?;
            let reward = cb.outputs().iter().try_fold(0u64, |s, o| s.checked_add(o.value.atoms())).ok_or_else(|| st("reward overflow"))?;
            let outputs = if paid { seat_outputs(cb, &mid, fees)? } else { Vec::new() };
            out.push(Settlement { mining_height: m, mblock_id: mid, paid, reward, fees, outputs });
        }
        Ok(Some(out))
    }

    pub(super) fn add_seat_fees(&self, txn: &WriteTransaction, seat: &Hash48, fees: u64, add: bool) -> Result<(), ChainError> {
        if fees == 0 {
            return Ok(());
        }
        let cur = get(txn, SEATFEES, seat.as_bytes())?.map(|b| decode_u64(&b)).transpose()?.unwrap_or(0);
        let next = if add { cur.checked_add(fees) } else { cur.checked_sub(fees) }.ok_or_else(|| st("seat fee overflow"))?;
        if next == 0 {
            del(txn, SEATFEES, seat.as_bytes())?;
        } else {
            put(txn, SEATFEES, seat.as_bytes(), &next.to_be_bytes())?;
        }
        Ok(())
    }

    pub(super) fn revert_aux(&self, txn: &WriteTransaction, id: &Hash48) -> Result<(), ChainError> {
        let raw = get(txn, AUXUNDO, id.as_bytes())?.ok_or_else(|| st("missing aux undo"))?;
        let undo = AuxUndo::decode(&raw)?;
        for op in &undo.settled {
            utxo_del(txn, op)?.ok_or_else(|| st("disconnect: settled output missing"))?;
        }
        for k in &undo.partvotes {
            del(txn, PARTVOTES, k)?.ok_or_else(|| st("disconnect: participation vote missing"))?;
        }
        for k in &undo.slashed {
            del(txn, SLASHED, k)?.ok_or_else(|| st("disconnect: slashing record missing"))?;
        }
        for k in &undo.voided {
            del(txn, VOIDED, k)?.ok_or_else(|| st("disconnect: void record missing"))?;
        }
        for id in &undo.seats {
            txn.open_table(SEATS).map_err(st)?.remove(&id.as_bytes()[..]).map_err(st)?.ok_or_else(|| st("disconnect: seat record missing"))?;
        }
        del(txn, AUXUNDO, id.as_bytes())?;
        del(txn, EPOCHS, id.as_bytes())?;
        Ok(())
    }

    pub(super) fn vote_final_height(&self, txn: &WriteTransaction, tip: &TIndexEntry) -> Result<u64, ChainError> {
        let Some(k) = tip.final_epochs.checked_sub(1) else {
            return Ok(0);
        };
        Ok(self.end_block(txn, k)?.map_or(0, |(_, e)| e.ledger_height))
    }

    pub(super) fn prune(&self, txn: &WriteTransaction, final_mh: u64) -> Result<(), ChainError> {
        let mat = self.params.coinbase_maturity;
        let l = self.params.ledger.epoch_len;
        let mut h = txn.open_table(META).map_err(st)?.get(META_PRUNED).map_err(st)?.map(|g| decode_u64(g.value())).transpose()?.unwrap_or(1);
        while h.saturating_add(mat) <= final_mh {
            let (mid, _) = mactive_w(txn, h)?.ok_or_else(|| st("mactive gap"))?;
            del(txn, SEATFEES, mid.as_bytes())?;
            if h % l == 0 {
                let k = h / l;
                let lo = partvote_key(k, &Hash48::ZERO);
                let hi = partvote_key(k, &Hash48([0xff; 48]));
                txn.open_table(PARTVOTES).map_err(st)?.retain_in(lo.as_slice()..=hi.as_slice(), |_, _| false).map_err(st)?;
                if let Some((id, e)) = self.end_block(txn, k)? {
                    del(txn, EPOCHS, id.as_bytes())?;
                    let hi = voided_key(e.slot, &Hash48([0xff; 48]));
                    txn.open_table(VOIDED).map_err(st)?.retain_in(..=hi.as_slice(), |_, _| false).map_err(st)?;
                }
            }
            h += 1;
        }
        set_meta(txn, META_PRUNED, &h.to_be_bytes())?;
        // Retain SLASHED entries for an extra epoch_len + 1 past maturity so local finality pruning
        // can never delete an active offence dedup record before record_evidence's maturity floor expires.
        txn.open_table(SLASHED)
            .map_err(st)?
            .retain(|k, _| decode_u64(&k[48..]).map_or(true, |x| x.saturating_add(mat).saturating_add(l).saturating_add(1) > final_mh))
            .map_err(st)?;
        Ok(())
    }
}

pub(super) fn decode_u64(b: &[u8]) -> Result<u64, ChainError> {
    Ok(u64::from_be_bytes(b.try_into().map_err(st)?))
}

fn seat_outputs(cb: &Transaction, mid: &Hash48, fees: u64) -> Result<Vec<(OutPoint, TxOut)>, ChainError> {
    let txid = cb.txid();
    let mut outs = cb
        .outputs()
        .iter()
        .enumerate()
        .map(|(k, o)| Ok((OutPoint { txid, index: u16::try_from(k).map_err(st)? }, o.clone())))
        .collect::<Result<Vec<_>, ChainError>>()?;
    if fees > 0
        && let Some(a) = first_pay(cb)
    {
        outs.push((OutPoint { txid: seat_fees_txid(mid), index: 0 }, TxOut::pay(Amount::from_atoms(fees)?, Address(a))));
    }
    Ok(outs)
}
