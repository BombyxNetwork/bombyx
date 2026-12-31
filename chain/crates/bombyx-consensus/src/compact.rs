use bombyx_crypto::VoteSignature;
use bombyx_primitives::Hash48;
use bombyx_tx::Transaction;
use bombyx_tx::codec::{Reader, Writer};

use crate::ledger::{
    Aux, Evidence, FinalProof, LedgerError, Link, MAX_EVIDENCE, MAX_MENTRIES, MAX_PARTICIPATION_VOTES, MAX_PROOF_SIGS,
    MAX_TBLOCK_BYTES, MAX_TBLOCK_PAYLOAD, MEntry, SignedTBlock, TBlockHeader, Vote, mined_root, read_sig,
};

pub const MAX_COMPACT_TXS: usize = MAX_TBLOCK_PAYLOAD / 64;
pub const MAX_COMPACT_VOTES: usize = MAX_PARTICIPATION_VOTES + MAX_PROOF_SIGS;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CompactTBlock {
    pub header: TBlockHeader,
    pub leader_sig: VoteSignature,
    pub mined: Vec<Hash48>,
    pub txs: Vec<Hash48>,
    pub votes: Vec<Hash48>,
    pub evidence: Vec<Evidence>,
    pub final_proof: Option<(Link, Vec<Hash48>)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Missing {
    pub mined: Vec<Hash48>,
    pub txs: Vec<u16>,
    pub votes: Vec<u16>,
}

impl Missing {
    pub fn is_empty(&self) -> bool {
        self.mined.is_empty() && self.txs.is_empty() && self.votes.is_empty()
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rebuilt {
    Block(SignedTBlock),
    Missing(Missing),
}

fn index(i: usize) -> u16 {
    u16::try_from(i).unwrap_or(u16::MAX)
}

impl CompactTBlock {
    pub fn of(b: &SignedTBlock) -> Self {
        Self {
            header: b.header,
            leader_sig: b.leader_sig.clone(),
            mined: b.mined.iter().map(MEntry::id).collect(),
            txs: b.txs.iter().map(Transaction::wtxid).collect(),
            votes: b.aux.votes.iter().map(Vote::id).collect(),
            evidence: b.aux.evidence.clone(),
            final_proof: b.aux.final_proof.as_ref().map(|p| (p.link, proof_votes(p).map(|v| v.id()).collect())),
        }
    }

    pub fn id(&self) -> Hash48 {
        self.header.id()
    }

    pub fn vote_ids(&self) -> impl Iterator<Item = &Hash48> {
        self.votes.iter().chain(self.final_proof.iter().flat_map(|(_, ids)| ids.iter()))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.header.write(&mut w);
        w.raw(self.leader_sig.as_bytes());
        for ids in [&self.mined, &self.txs, &self.votes] {
            w.count(ids.len());
            for id in ids {
                w.hash(id);
            }
        }
        w.count(self.evidence.len());
        for e in &self.evidence {
            e.write(&mut w);
        }
        match &self.final_proof {
            None => {
                w.u8(0);
            }
            Some((link, ids)) => {
                w.u8(1);
                link.write(&mut w);
                w.count(ids.len());
                for id in ids {
                    w.hash(id);
                }
            }
        }
        w.into_bytes()
    }

    pub fn decode(buf: &[u8]) -> Result<Self, LedgerError> {
        let mut r = Reader::new(buf);
        let header = TBlockHeader::read(&mut r)?;
        let leader_sig = read_sig(&mut r)?;
        let mined = read_ids(&mut r, "mined ids", MAX_MENTRIES)?;
        let txs = read_ids(&mut r, "tx ids", MAX_COMPACT_TXS)?;
        let votes = read_ids(&mut r, "vote ids", MAX_PARTICIPATION_VOTES)?;
        let n = r.count("evidence", MAX_EVIDENCE)?;
        let mut evidence = Vec::with_capacity(n);
        for i in 0..n {
            let e = Evidence::read(&mut r)?;
            if !e.is_canonical() {
                return Err(LedgerError::Evidence(i));
            }
            evidence.push(e);
        }
        let final_proof = match r.u8()? {
            0 => None,
            1 => {
                let link = Link::read(&mut r)?;
                if link.source_slot.checked_add(1) != Some(link.target_slot) {
                    return Err(LedgerError::ProofLink);
                }
                let ids = read_ids(&mut r, "final proof ids", MAX_PROOF_SIGS)?;
                if ids.is_empty() {
                    return Err(LedgerError::ProofKeys);
                }
                let mut uniq = std::collections::HashSet::with_capacity(ids.len());
                if ids.iter().any(|id| !uniq.insert(*id)) {
                    return Err(LedgerError::ProofKeys);
                }
                Some((link, ids))
            }
            f => return Err(LedgerError::Flag(f)),
        };
        r.finish()?;
        Ok(Self { header, leader_sig, mined, txs, votes, evidence, final_proof })
    }

    pub fn rebuild(
        &self,
        mined: impl Fn(&Hash48) -> Option<MEntry>,
        tx: impl Fn(&Hash48) -> Option<Transaction>,
        vote: impl Fn(&Hash48) -> Option<Vote>,
    ) -> Result<Rebuilt, LedgerError> {
        let mut missing = Missing::default();
        let entries: Vec<Option<MEntry>> = self.mined.iter().map(&mined).collect();
        for (id, e) in self.mined.iter().zip(&entries) {
            if e.is_none() {
                missing.mined.push(*id);
            }
        }
        let txs: Vec<Option<Transaction>> = self.txs.iter().map(&tx).collect();
        missing.txs = txs.iter().enumerate().filter(|(_, t)| t.is_none()).map(|(i, _)| index(i)).collect();
        let votes: Vec<Option<Vote>> = self.vote_ids().map(&vote).collect();
        missing.votes = votes.iter().enumerate().filter(|(_, v)| v.is_none()).map(|(i, _)| index(i)).collect();
        if !missing.is_empty() {
            return Ok(Rebuilt::Missing(missing));
        }
        let mined: Vec<MEntry> = entries.into_iter().flatten().collect();
        let txs: Vec<Transaction> = txs.into_iter().flatten().collect();
        for (i, tx) in txs.iter().enumerate() {
            if tx.is_coinbase() {
                return Err(LedgerError::LedgerCoinbase(i));
            }
        }
        let mut votes = votes.into_iter().flatten();
        let participation: Vec<Vote> = votes.by_ref().take(self.votes.len()).collect();
        let final_proof = match &self.final_proof {
            None => None,
            Some((link, _)) => {
                if link.source_slot.checked_add(1) != Some(link.target_slot) {
                    return Err(LedgerError::ProofLink);
                }
                let mut sigs: Vec<(Hash48, VoteSignature)> = Vec::new();
                for v in votes {
                    if v.link != *link {
                        return Err(LedgerError::AuxRoot);
                    }
                    if sigs.last().is_some_and(|(prev, _)| prev.as_bytes() >= v.key.as_bytes()) {
                        return Err(LedgerError::ProofKeys);
                    }
                    sigs.push((v.key, v.sig));
                }
                if sigs.is_empty() || sigs.len() > MAX_PROOF_SIGS {
                    return Err(LedgerError::ProofKeys);
                }
                Some(FinalProof { link: *link, sigs })
            }
        };
        let block = SignedTBlock {
            header: self.header,
            leader_sig: self.leader_sig.clone(),
            mined,
            txs,
            aux: Aux { votes: participation, evidence: self.evidence.clone(), final_proof },
        };
        let payload = block.payload_bytes();
        if payload > MAX_TBLOCK_PAYLOAD {
            return Err(LedgerError::Payload(payload));
        }
        let encoded_len = block.encode().len();
        if encoded_len > MAX_TBLOCK_BYTES {
            return Err(LedgerError::TooLarge(encoded_len));
        }
        if mined_root(&block.mined) != self.header.mined_root {
            return Err(LedgerError::MinedRoot);
        }
        if crate::tx_root(&block.txs) != self.header.tx_root {
            return Err(LedgerError::TxRoot);
        }
        if block.aux.root() != self.header.aux_root {
            return Err(LedgerError::AuxRoot);
        }
        Ok(Rebuilt::Block(block))
    }
}

fn read_ids(r: &mut Reader<'_>, what: &'static str, max: usize) -> Result<Vec<Hash48>, LedgerError> {
    let n = r.count(what, max)?;
    let mut v = Vec::with_capacity(n.min(r.remaining() / bombyx_primitives::HASH_LEN));
    for _ in 0..n {
        v.push(r.hash()?);
    }
    Ok(v)
}

fn proof_votes(p: &FinalProof) -> impl Iterator<Item = Vote> + '_ {
    p.sigs.iter().map(|(key, sig)| Vote { link: p.link, key: *key, sig: sig.clone() })
}

pub fn block_vote(b: &SignedTBlock, i: usize) -> Option<Vote> {
    let n = b.aux.votes.len();
    if i < n {
        return b.aux.votes.get(i).cloned();
    }
    b.aux.final_proof.as_ref().and_then(|p| proof_votes(p).nth(i - n))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use bombyx_crypto::{Address, VoteKeypair};
    use bombyx_primitives::{Amount, Hash32};
    use bombyx_tx::{ChainId, TxOut};

    use super::*;
    use crate::{ConsensusParams, HEADER_V3, Header, TBLOCK_V1};

    fn chain() -> ChainId {
        ChainId::from_network("devnet")
    }

    fn kp(b: u8) -> VoteKeypair {
        VoteKeypair::from_seed(&[b; 32])
    }

    fn vote(k: &VoteKeypair, ss: u64, ts: u64) -> Vote {
        let link = Link { epoch: 3, committee: Hash48([1; 48]), source: Hash48([2; 48]), source_slot: ss, target: Hash48([3; 48]), target_slot: ts };
        Vote { link, key: k.public_key().key_id(), sig: k.sign(&link.vote_msg(&chain())).unwrap() }
    }

    fn tx(b: u8) -> Transaction {
        let kp = bombyx_crypto::Keypair::from_seed(&[b; 32]);
        Transaction::Transfer {
            inputs: vec![bombyx_tx::TxIn {
                prev: bombyx_tx::OutPoint { txid: Hash48([b; 48]), index: 0 },
                witness: bombyx_tx::placeholder_witness(&kp).unwrap(),
            }],
            outputs: vec![TxOut::pay(Amount::from_atoms(5).unwrap(), Address(Hash32([b; 32])))],
        }
    }

    fn mentry(k: &VoteKeypair) -> MEntry {
        let g = crate::genesis_block(&ConsensusParams::devnet()).header;
        let coinbase = Transaction::Coinbase { height: 1, outputs: vec![] };
        let header = Header { version: HEADER_V3, height: 1, parent: g.id(), vote_key: k.public_key().key_id(), ..g };
        MEntry { header, coinbase, vote_pk: k.public_key().clone() }
    }

    fn block() -> SignedTBlock {
        let (a, b, c) = (kp(1), kp(2), kp(3));
        let mut keys = [vote(&b, 9, 10), vote(&c, 9, 10)];
        keys.sort_by(|x, y| x.key.as_bytes().cmp(y.key.as_bytes()));
        let final_proof = FinalProof { link: keys[0].link, sigs: keys.iter().map(|v| (v.key, v.sig.clone())).collect() };
        let ev = {
            let (x, y) = (vote(&a, 4, 6), vote(&a, 5, 6));
            if x.encode() < y.encode() { Evidence::Votes(x, y) } else { Evidence::Votes(y, x) }
        };
        let aux = Aux { votes: vec![vote(&a, 1, 2)], evidence: vec![ev], final_proof: Some(final_proof) };
        let mined = vec![mentry(&a)];
        let txs = vec![tx(7), tx(8)];
        let header = TBlockHeader {
            version: TBLOCK_V1,
            chain_id: chain(),
            slot: 11,
            ledger_height: 5,
            parent: Hash48([4; 48]),
            mined_root: mined_root(&mined),
            tx_root: crate::tx_root(&txs),
            state_root: Hash48([5; 48]),
            leader_key: a.public_key().key_id(),
            final_epochs: 1,
            aux_root: aux.root(),
        };
        SignedTBlock { leader_sig: a.sign(&header.id()).unwrap(), header, mined, txs, aux }
    }

    struct Pool {
        mined: HashMap<Hash48, MEntry>,
        txs: HashMap<Hash48, Transaction>,
        votes: HashMap<Hash48, Vote>,
    }

    fn pool(b: &SignedTBlock) -> Pool {
        let mut votes: HashMap<Hash48, Vote> = b.aux.votes.iter().map(|v| (v.id(), v.clone())).collect();
        for i in 0..3 {
            let v = block_vote(b, i).unwrap();
            votes.insert(v.id(), v);
        }
        Pool {
            mined: b.mined.iter().map(|m| (m.id(), m.clone())).collect(),
            txs: b.txs.iter().map(|t| (t.wtxid(), t.clone())).collect(),
            votes,
        }
    }

    fn rebuild(c: &CompactTBlock, p: &Pool) -> Result<Rebuilt, LedgerError> {
        c.rebuild(|id| p.mined.get(id).cloned(), |id| p.txs.get(id).cloned(), |id| p.votes.get(id).cloned())
    }

    #[test]
    fn roundtrip_and_rebuild() {
        let b = block();
        let c = CompactTBlock::of(&b);
        assert_eq!(c.id(), b.id());
        assert_eq!(c.vote_ids().count(), 3);
        let enc = c.encode();
        assert!(enc.len() < b.encode().len());
        assert_eq!(CompactTBlock::decode(&enc).unwrap(), c);
        assert_eq!(rebuild(&c, &pool(&b)).unwrap(), Rebuilt::Block(b.clone()));
        assert!(block_vote(&b, 3).is_none());
    }

    #[test]
    fn reports_missing_items_by_index() {
        let b = block();
        let c = CompactTBlock::of(&b);
        let mut p = pool(&b);
        p.mined.clear();
        p.txs.remove(&b.txs[1].wtxid());
        p.votes.remove(&block_vote(&b, 2).unwrap().id());
        let Rebuilt::Missing(m) = rebuild(&c, &p).unwrap() else { panic!("expected missing") };
        assert_eq!(m, Missing { mined: vec![b.mined[0].id()], txs: vec![1], votes: vec![2] });
    }

    #[test]
    fn rejects_lists_that_do_not_match_the_header() {
        let b = block();
        let p = pool(&b);
        let mut c = CompactTBlock::of(&b);
        c.txs.swap(0, 1);
        assert_eq!(rebuild(&c, &p), Err(LedgerError::TxRoot));
        let mut c = CompactTBlock::of(&b);
        c.votes.clear();
        assert_eq!(rebuild(&c, &p), Err(LedgerError::AuxRoot));
        let mut c = CompactTBlock::of(&b);
        let fp = c.final_proof.as_mut().unwrap();
        fp.1[0] = b.aux.votes[0].id();
        assert_eq!(rebuild(&c, &p), Err(LedgerError::AuxRoot));
        let mut c = CompactTBlock::of(&b);
        c.mined.clear();
        assert_eq!(rebuild(&c, &p), Err(LedgerError::MinedRoot));
    }

    #[test]
    fn decode_enforces_limits_and_canonical_form() {
        let c = CompactTBlock::of(&block());
        let enc = c.encode();
        let mut long = enc.clone();
        long.push(0);
        assert!(CompactTBlock::decode(&long).is_err());
        assert!(CompactTBlock::decode(&enc[..enc.len() - 1]).is_err());
        let mut many = c.clone();
        many.mined = vec![Hash48::ZERO; MAX_MENTRIES + 1];
        assert!(CompactTBlock::decode(&many.encode()).is_err());
        let mut many = c.clone();
        many.votes = vec![Hash48::ZERO; MAX_PARTICIPATION_VOTES + 1];
        assert!(CompactTBlock::decode(&many.encode()).is_err());
        let mut bad = c.clone();
        bad.final_proof.as_mut().unwrap().0.target_slot += 1;
        assert_eq!(CompactTBlock::decode(&bad.encode()), Err(LedgerError::ProofLink));
        let mut bad = c.clone();
        bad.final_proof.as_mut().unwrap().1.clear();
        assert_eq!(CompactTBlock::decode(&bad.encode()), Err(LedgerError::ProofKeys));
        let mut bad = c.clone();
        let Evidence::Votes(x, y) = bad.evidence[0].clone() else { panic!() };
        bad.evidence[0] = Evidence::Votes(y, x);
        assert_eq!(CompactTBlock::decode(&bad.encode()), Err(LedgerError::Evidence(0)));
        let flag = enc.len() - (1 + 168 + 2 + 2 * 48);
        let mut bad = enc.clone();
        bad[flag] = 2;
        assert_eq!(CompactTBlock::decode(&bad), Err(LedgerError::Flag(2)));
    }

    #[test]
    fn rejects_coinbase_and_duplicate_final_proof_keys() {
        let mut b = block();
        let cb = Transaction::Coinbase { height: 1, outputs: vec![] };
        b.txs = vec![cb.clone()];
        b.header.tx_root = crate::tx_root(&b.txs);
        let c = CompactTBlock::of(&b);
        let mut p = pool(&b);
        p.txs.insert(cb.wtxid(), cb);
        assert_eq!(rebuild(&c, &p), Err(LedgerError::LedgerCoinbase(0)));

        let mut dup = block();
        let fp = dup.aux.final_proof.as_mut().unwrap();
        let first = fp.sigs[0].clone();
        fp.sigs[1] = first;
        dup.header.aux_root = dup.aux.root();
        let c_dup = CompactTBlock::of(&dup);
        let p_dup = pool(&dup);
        assert_eq!(rebuild(&c_dup, &p_dup), Err(LedgerError::ProofKeys));
    }
}
