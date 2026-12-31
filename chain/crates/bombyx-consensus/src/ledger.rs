use std::collections::HashSet;

use bombyx_crypto::{VOTE_PUBLIC_KEY_LEN, VOTE_SIGNATURE_LEN, VotePublicKey, VoteSignature, verify_vote};
use bombyx_primitives::{Hash48, domain, merkle_root, tagged_hash};
use bombyx_tx::codec::{DecodeError, Reader, Writer};
use bombyx_tx::{ChainId, Transaction, TxError};

use crate::header::{HEADER_V3, Header};
use crate::params::ConsensusParams;
use crate::work::{Certificate, MAX_CERTIFICATE_BYTES};

pub const TBLOCK_V1: u32 = 1;
pub const TBLOCK_HEADER_LEN: usize = 4 + 48 + 8 + 8 + 48 + 48 + 48 + 48 + 48 + 8 + 48;
pub const LINK_LEN: usize = 8 + 48 + 48 + 8 + 48 + 8;
pub const VOTE_LEN: usize = LINK_LEN + 48 + VOTE_SIGNATURE_LEN;
pub const MAX_MENTRIES: usize = 8;
pub const MAX_PARTICIPATION_VOTES: usize = 401;
pub const MAX_EVIDENCE: usize = 16;
pub const MAX_PROOF_SIGS: usize = 401;
pub const MAX_TBLOCK_PAYLOAD: usize = 1 << 20;
pub const MAX_TBLOCK_BYTES: usize = 4 << 20;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),
    #[error("tblock too large: {0} bytes")]
    TooLarge(usize),
    #[error("transactions and participation votes take {0} bytes")]
    Payload(usize),
    #[error("tx {index}: {err}")]
    Tx { index: usize, err: TxError },
    #[error("mined entry {index}: {err}")]
    MinedTx { index: usize, err: TxError },
    #[error("mined entry {0}: coinbase missing or height mismatch")]
    MinedCoinbase(usize),
    #[error("mined entry {0}: vote public key does not match vote_key")]
    MinedVoteKey(usize),
    #[error("mined entry {0}: wrong header version or chain id")]
    MinedHeader(usize),
    #[error("coinbase at ledger tx {0}")]
    LedgerCoinbase(usize),
    #[error("duplicate txid in tblock")]
    DuplicateTx,
    #[error("aux flag {0}")]
    Flag(u8),
    #[error("final proof keys empty or not strictly ascending")]
    ProofKeys,
    #[error("final proof link is not s -> s + 1")]
    ProofLink,
    #[error("evidence {0} is not a canonical conflict")]
    Evidence(usize),
    #[error("unsupported tblock version {0}")]
    Version(u32),
    #[error("wrong chain id")]
    ChainId,
    #[error("mined root mismatch")]
    MinedRoot,
    #[error("tx root mismatch")]
    TxRoot,
    #[error("aux root mismatch")]
    AuxRoot,
}

pub(crate) fn read_sig(r: &mut Reader<'_>) -> Result<VoteSignature, DecodeError> {
    VoteSignature::from_bytes(&r.fixed::<VOTE_SIGNATURE_LEN>()?).map_err(|_| DecodeError::Invalid("vote signature"))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TBlockHeader {
    pub version: u32,
    pub chain_id: ChainId,
    pub slot: u64,
    pub ledger_height: u64,
    pub parent: Hash48,
    pub mined_root: Hash48,
    pub tx_root: Hash48,
    pub state_root: Hash48,
    pub leader_key: Hash48,
    pub final_epochs: u64,
    pub aux_root: Hash48,
}

impl TBlockHeader {
    pub(crate) fn write(&self, w: &mut Writer) {
        w.u32(self.version)
            .hash(&self.chain_id.0)
            .u64(self.slot)
            .u64(self.ledger_height)
            .hash(&self.parent)
            .hash(&self.mined_root)
            .hash(&self.tx_root)
            .hash(&self.state_root)
            .hash(&self.leader_key)
            .u64(self.final_epochs)
            .hash(&self.aux_root);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            version: r.u32()?,
            chain_id: ChainId(r.hash()?),
            slot: r.u64()?,
            ledger_height: r.u64()?,
            parent: r.hash()?,
            mined_root: r.hash()?,
            tx_root: r.hash()?,
            state_root: r.hash()?,
            leader_key: r.hash()?,
            final_epochs: r.u64()?,
            aux_root: r.hash()?,
        })
    }

    pub fn id(&self) -> Hash48 {
        tagged_hash(domain::TBLOCK_ID, &self.encode())
    }

    pub fn verify_leader(&self, pk: &VotePublicKey, sig: &VoteSignature) -> bool {
        pk.key_id() == self.leader_key && verify_vote(pk, &self.id(), sig).unwrap_or(false)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Link {
    pub epoch: u64,
    pub committee: Hash48,
    pub source: Hash48,
    pub source_slot: u64,
    pub target: Hash48,
    pub target_slot: u64,
}

impl Link {
    pub(crate) fn write(&self, w: &mut Writer) {
        w.u64(self.epoch)
            .hash(&self.committee)
            .hash(&self.source)
            .u64(self.source_slot)
            .hash(&self.target)
            .u64(self.target_slot);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            epoch: r.u64()?,
            committee: r.hash()?,
            source: r.hash()?,
            source_slot: r.u64()?,
            target: r.hash()?,
            target_slot: r.u64()?,
        })
    }

    pub fn vote_msg(&self, chain_id: &ChainId) -> Hash48 {
        let mut w = Writer::new();
        w.hash(&chain_id.0);
        self.write(&mut w);
        tagged_hash(domain::VOTE, &w.into_bytes())
    }

    fn surrounds(&self, other: &Self) -> bool {
        self.source_slot < other.source_slot && other.target_slot < self.target_slot
    }

    pub fn conflicts(&self, other: &Self) -> bool {
        self.epoch == other.epoch
            && self != other
            && (self.target_slot == other.target_slot || self.surrounds(other) || other.surrounds(self))
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Vote {
    pub link: Link,
    pub key: Hash48,
    pub sig: VoteSignature,
}

impl Vote {
    pub(crate) fn write(&self, w: &mut Writer) {
        self.link.write(w);
        w.hash(&self.key).raw(self.sig.as_bytes());
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self { link: Link::read(r)?, key: r.hash()?, sig: read_sig(r)? })
    }

    pub fn id(&self) -> Hash48 {
        tagged_hash(domain::VOTE_ID, &self.encode())
    }

    pub fn verify(&self, chain_id: &ChainId, pk: &VotePublicKey) -> bool {
        pk.key_id() == self.key && verify_vote(pk, &self.link.vote_msg(chain_id), &self.sig).unwrap_or(false)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FinalProof {
    pub link: Link,
    pub sigs: Vec<(Hash48, VoteSignature)>,
}

impl FinalProof {
    pub(crate) fn write(&self, w: &mut Writer) {
        self.link.write(w);
        w.count(self.sigs.len());
        for (key, sig) in &self.sigs {
            w.hash(key).raw(sig.as_bytes());
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    pub fn id(&self) -> Hash48 {
        tagged_hash(domain::FINAL_PROOF_ID, &self.encode())
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, LedgerError> {
        let p = Self::read_justification(r)?;
        if p.link.source_slot.checked_add(1) != Some(p.link.target_slot) {
            return Err(LedgerError::ProofLink);
        }
        Ok(p)
    }

    pub fn read_justification(r: &mut Reader<'_>) -> Result<Self, LedgerError> {
        let link = Link::read(r)?;
        if link.source_slot >= link.target_slot {
            return Err(LedgerError::ProofLink);
        }
        let n = r.count("final proof signatures", MAX_PROOF_SIGS)?;
        let mut sigs: Vec<(Hash48, VoteSignature)> = Vec::with_capacity(n);
        for _ in 0..n {
            let key = r.hash()?;
            if sigs.last().is_some_and(|(prev, _)| prev.as_bytes() >= key.as_bytes()) {
                return Err(LedgerError::ProofKeys);
            }
            sigs.push((key, read_sig(r)?));
        }
        if sigs.is_empty() {
            return Err(LedgerError::ProofKeys);
        }
        Ok(Self { link, sigs })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Evidence {
    Votes(Vote, Vote),
    Blocks((TBlockHeader, VoteSignature), (TBlockHeader, VoteSignature)),
}

impl Evidence {
    pub(crate) fn write(&self, w: &mut Writer) {
        match self {
            Self::Votes(a, b) => {
                w.u8(0);
                a.write(w);
                b.write(w);
            }
            Self::Blocks((ha, sa), (hb, sb)) => {
                w.u8(1);
                ha.write(w);
                w.raw(sa.as_bytes());
                hb.write(w);
                w.raw(sb.as_bytes());
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    pub fn is_canonical(&self) -> bool {
        match self {
            Self::Votes(a, b) => a.key == b.key && a.link.conflicts(&b.link) && a.encode() < b.encode(),
            Self::Blocks((ha, _), (hb, _)) => {
                ha.chain_id == hb.chain_id
                    && ha.leader_key == hb.leader_key
                    && ha.slot == hb.slot
                    && ha.id().as_bytes() < hb.id().as_bytes()
            }
        }
    }

    pub fn offender(&self) -> Hash48 {
        match self {
            Self::Votes(a, _) => a.key,
            Self::Blocks((h, _), _) => h.leader_key,
        }
    }

    pub fn verify(&self, chain_id: &ChainId, pk: &VotePublicKey) -> bool {
        self.is_canonical()
            && match self {
                Self::Votes(a, b) => a.verify(chain_id, pk) && b.verify(chain_id, pk),
                Self::Blocks((ha, sa), (hb, sb)) => {
                    ha.chain_id == *chain_id && ha.verify_leader(pk, sa) && hb.verify_leader(pk, sb)
                }
            }
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.u8()? {
            0 => Ok(Self::Votes(Vote::read(r)?, Vote::read(r)?)),
            1 => {
                let a = (TBlockHeader::read(r)?, read_sig(r)?);
                Ok(Self::Blocks(a, (TBlockHeader::read(r)?, read_sig(r)?)))
            }
            _ => Err(DecodeError::Invalid("evidence kind")),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Aux {
    pub votes: Vec<Vote>,
    pub evidence: Vec<Evidence>,
    pub final_proof: Option<FinalProof>,
}

impl Aux {
    fn write(&self, w: &mut Writer) {
        w.count(self.votes.len());
        for v in &self.votes {
            v.write(w);
        }
        w.count(self.evidence.len());
        for e in &self.evidence {
            e.write(w);
        }
        match &self.final_proof {
            None => {
                w.u8(0);
            }
            Some(p) => {
                w.u8(1);
                p.write(w);
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    pub fn root(&self) -> Hash48 {
        tagged_hash(domain::TBLOCK_AUX, &self.encode())
    }

    fn read(r: &mut Reader<'_>, payload: &mut usize) -> Result<Self, LedgerError> {
        let start = r.remaining();
        let n = r.count("participation votes", MAX_PARTICIPATION_VOTES)?;
        let mut votes = Vec::with_capacity(n);
        for _ in 0..n {
            votes.push(Vote::read(r)?);
        }
        *payload += start - r.remaining();
        if *payload > MAX_TBLOCK_PAYLOAD {
            return Err(LedgerError::Payload(*payload));
        }
        let n = r.count("evidence", MAX_EVIDENCE)?;
        let mut evidence = Vec::with_capacity(n);
        for i in 0..n {
            let e = Evidence::read(r)?;
            if !e.is_canonical() {
                return Err(LedgerError::Evidence(i));
            }
            evidence.push(e);
        }
        let final_proof = match r.u8()? {
            0 => None,
            1 => Some(FinalProof::read(r)?),
            f => return Err(LedgerError::Flag(f)),
        };
        Ok(Self { votes, evidence, final_proof })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MEntry {
    pub header: Header,
    pub coinbase: Transaction,
    pub vote_pk: VotePublicKey,
}

impl MEntry {
    fn write(&self, w: &mut Writer) {
        w.raw(&self.header.encode()).raw(&self.coinbase.encode()).raw(self.vote_pk.as_bytes());
    }

    fn read(r: &mut Reader<'_>, index: usize) -> Result<Self, LedgerError> {
        let header = Header::read(r)?;
        let coinbase = Transaction::read(r).map_err(|err| LedgerError::MinedTx { index, err })?;
        if !matches!(coinbase, Transaction::Coinbase { height, .. } if height == header.height) {
            return Err(LedgerError::MinedCoinbase(index));
        }
        let vote_pk = VotePublicKey::from_bytes(&r.fixed::<VOTE_PUBLIC_KEY_LEN>()?)
            .map_err(|_| DecodeError::Invalid("vote public key"))?;
        if vote_pk.key_id() != header.vote_key {
            return Err(LedgerError::MinedVoteKey(index));
        }
        Ok(Self { header, coinbase, vote_pk })
    }

    pub fn id(&self) -> Hash48 {
        self.header.id()
    }

    pub fn encode_mined(&self, certificate: &Certificate) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.u16(certificate.version).bytes(&certificate.proof);
        w.into_bytes()
    }

    pub fn decode_mined(buf: &[u8]) -> Result<(Self, Certificate), LedgerError> {
        if buf.len() > MAX_TBLOCK_BYTES {
            return Err(LedgerError::TooLarge(buf.len()));
        }
        let mut r = Reader::new(buf);
        let entry = Self::read(&mut r, 0)?;
        let version = r.u16()?;
        let proof = r.bytes("certificate", MAX_CERTIFICATE_BYTES)?.to_vec();
        r.finish()?;
        Ok((entry, Certificate { version, proof }))
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedTBlock {
    pub header: TBlockHeader,
    pub leader_sig: VoteSignature,
    pub mined: Vec<MEntry>,
    pub txs: Vec<Transaction>,
    pub aux: Aux,
}

pub fn mined_root(mined: &[MEntry]) -> Hash48 {
    merkle_root(&mined.iter().map(MEntry::id).collect::<Vec<_>>())
}

impl SignedTBlock {
    pub fn id(&self) -> Hash48 {
        self.header.id()
    }

    pub fn tx_at(&self, index: usize) -> Option<&Transaction> {
        match index.checked_sub(self.mined.len()) {
            None => self.mined.get(index).map(|m| &m.coinbase),
            Some(i) => self.txs.get(i),
        }
    }

    pub fn all_txs(&self) -> impl Iterator<Item = &Transaction> {
        self.mined.iter().map(|m| &m.coinbase).chain(&self.txs)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.header.write(&mut w);
        w.raw(self.leader_sig.as_bytes()).count(self.mined.len());
        for m in &self.mined {
            m.write(&mut w);
        }
        w.count(self.txs.len());
        for tx in &self.txs {
            w.raw(&tx.encode());
        }
        self.aux.write(&mut w);
        w.into_bytes()
    }

    pub fn decode(buf: &[u8]) -> Result<Self, LedgerError> {
        if buf.len() > MAX_TBLOCK_BYTES {
            return Err(LedgerError::TooLarge(buf.len()));
        }
        let mut r = Reader::new(buf);
        let header = TBlockHeader::read(&mut r)?;
        let leader_sig = read_sig(&mut r)?;
        let n = r.count("mined entries", MAX_MENTRIES)?;
        let mut mined = Vec::with_capacity(n);
        for index in 0..n {
            mined.push(MEntry::read(&mut r, index)?);
        }
        let start = r.remaining();
        let n = r.count("txs", MAX_TBLOCK_PAYLOAD / 64)?;
        let mut txs = Vec::with_capacity(n.min(1024));
        for index in 0..n {
            let tx = Transaction::read(&mut r).map_err(|err| LedgerError::Tx { index, err })?;
            if tx.is_coinbase() {
                return Err(LedgerError::LedgerCoinbase(index));
            }
            if start - r.remaining() > MAX_TBLOCK_PAYLOAD {
                return Err(LedgerError::Payload(start - r.remaining()));
            }
            txs.push(tx);
        }
        let mut payload = start - r.remaining();
        let aux = Aux::read(&mut r, &mut payload)?;
        r.finish()?;
        Ok(Self { header, leader_sig, mined, txs, aux })
    }

    pub fn check_stateless(&self, chain_id: &ChainId) -> Result<(), LedgerError> {
        let h = &self.header;
        if h.version != TBLOCK_V1 {
            return Err(LedgerError::Version(h.version));
        }
        if h.chain_id != *chain_id {
            return Err(LedgerError::ChainId);
        }
        if self.mined.len() > MAX_MENTRIES {
            return Err(LedgerError::MinedHeader(MAX_MENTRIES));
        }
        for (i, m) in self.mined.iter().enumerate() {
            if m.header.version != HEADER_V3 || m.header.chain_id != *chain_id {
                return Err(LedgerError::MinedHeader(i));
            }
            m.coinbase.check_sanity().map_err(|err| LedgerError::MinedTx { index: i, err })?;
        }
        let mut seen = HashSet::with_capacity(self.txs.len());
        for (index, tx) in self.txs.iter().enumerate() {
            if tx.is_coinbase() {
                return Err(LedgerError::LedgerCoinbase(index));
            }
            tx.check_sanity().map_err(|err| LedgerError::Tx { index, err })?;
            if !seen.insert(tx.txid()) {
                return Err(LedgerError::DuplicateTx);
            }
        }
        if self.aux.votes.len() > MAX_PARTICIPATION_VOTES {
            return Err(LedgerError::Payload(self.payload_bytes()));
        }
        if self.aux.evidence.len() > MAX_EVIDENCE {
            return Err(LedgerError::Evidence(MAX_EVIDENCE));
        }
        for (i, ev) in self.aux.evidence.iter().enumerate() {
            if !ev.is_canonical() {
                return Err(LedgerError::Evidence(i));
            }
        }
        if let Some(p) = &self.aux.final_proof {
            if p.link.source_slot.checked_add(1) != Some(p.link.target_slot) {
                return Err(LedgerError::ProofLink);
            }
            if p.sigs.is_empty() || p.sigs.len() > MAX_PROOF_SIGS {
                return Err(LedgerError::ProofKeys);
            }
            if p.sigs.windows(2).any(|w| w[0].0.as_bytes() >= w[1].0.as_bytes()) {
                return Err(LedgerError::ProofKeys);
            }
        }
        if mined_root(&self.mined) != h.mined_root {
            return Err(LedgerError::MinedRoot);
        }
        if crate::tx_root(&self.txs) != h.tx_root {
            return Err(LedgerError::TxRoot);
        }
        if self.aux.root() != h.aux_root {
            return Err(LedgerError::AuxRoot);
        }
        Ok(())
    }
}

pub fn leader_seat(chain_id: &ChainId, epoch: u64, committee: &Hash48, slot: u64, seats: u64) -> u64 {
    let mut b = Vec::with_capacity(48 + 8 + 48 + 8);
    b.extend_from_slice(chain_id.0.as_bytes());
    b.extend_from_slice(&epoch.to_le_bytes());
    b.extend_from_slice(committee.as_bytes());
    b.extend_from_slice(&slot.to_le_bytes());
    let h = tagged_hash(domain::LEADER, &b);
    let mut first = [0u8; 8];
    first.copy_from_slice(&h.as_bytes()[..8]);
    u64::from_le_bytes(first) % seats
}

pub fn participation_slot(chain_id: &ChainId, seed: &Hash48, first_slot: u64, end_slot: u64) -> u64 {
    let mut b = Vec::with_capacity(96);
    b.extend_from_slice(chain_id.0.as_bytes());
    b.extend_from_slice(seed.as_bytes());
    let h = tagged_hash(domain::PARTICIPATION_SLOT, &b);
    let mut first = [0u8; 8];
    first.copy_from_slice(&h.as_bytes()[..8]);
    let span = end_slot.saturating_sub(first_slot).saturating_add(1);
    first_slot + u64::from_le_bytes(first) % span
}

pub fn seat_fees_txid(mblock_id: &Hash48) -> Hash48 {
    tagged_hash(domain::SEAT_FEES, mblock_id.as_bytes())
}

pub fn pay_bytes(txs: &[Transaction], votes: &[Vote]) -> usize {
    let mut w = Writer::new();
    w.count(txs.len());
    for tx in txs {
        w.raw(&tx.encode());
    }
    w.count(votes.len());
    for v in votes {
        v.write(&mut w);
    }
    w.into_bytes().len()
}

impl SignedTBlock {
    pub fn payload_bytes(&self) -> usize {
        pay_bytes(&self.txs, &self.aux.votes)
    }

    pub fn gas(&self) -> Option<u64> {
        self.txs.iter().try_fold(0u64, |acc, t| acc.checked_add(t.block_gas()))
    }
}

pub fn genesis_tblock(params: &ConsensusParams) -> TBlockHeader {
    TBlockHeader {
        version: TBLOCK_V1,
        chain_id: params.chain_id,
        slot: 0,
        ledger_height: 0,
        parent: Hash48::ZERO,
        mined_root: merkle_root(&[crate::genesis_block(params).id()]),
        tx_root: merkle_root(&[]),
        state_root: bombyx_vm::system::genesis_state_root(),
        leader_key: Hash48::ZERO,
        final_epochs: 0,
        aux_root: Aux::default().root(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::HEADER_LEN;
    use bombyx_crypto::{Address, VoteKeypair};
    use bombyx_primitives::{Amount, Hash32};
    use bombyx_tx::tx::MAX_COINBASE_OUTPUTS;
    use bombyx_tx::{OutPoint, TxIn, TxOut, Witness};

    fn chain() -> ChainId {
        ChainId::from_network("devnet")
    }

    fn kp(b: u8) -> VoteKeypair {
        VoteKeypair::from_seed(&[b; 32])
    }

    fn pay(v: u64, b: u8) -> TxOut {
        TxOut::pay(Amount::from_atoms(v).unwrap(), Address(Hash32([b; 32])))
    }

    fn link(epoch: u64, ss: u64, target: u8, ts: u64) -> Link {
        Link { epoch, committee: Hash48([1; 48]), source: Hash48([2; 48]), source_slot: ss, target: Hash48([target; 48]), target_slot: ts }
    }

    fn vote(k: &VoteKeypair, l: Link) -> Vote {
        Vote { link: l, key: k.public_key().key_id(), sig: k.sign(&l.vote_msg(&chain())).unwrap() }
    }

    fn mentry(k: &VoteKeypair, height: u64) -> MEntry {
        let coinbase = Transaction::Coinbase { height, outputs: vec![pay(5_000, 9)] };
        let g = crate::genesis_block(&ConsensusParams::devnet()).header;
        let header = Header {
            height,
            chain_id: chain(),
            tx_root: crate::tx_root(std::slice::from_ref(&coinbase)),
            vote_key: k.public_key().key_id(),
            ..g
        };
        MEntry { header, coinbase, vote_pk: k.public_key().clone() }
    }

    fn transfer(b: u8) -> Transaction {
        let k = bombyx_crypto::Keypair::from_seed(&[b; 32]);
        let policy = bombyx_crypto::SpendPolicy::MlDsa65(k.public_key().clone());
        let sig = bombyx_crypto::Signature::from_bytes(&[0x88; bombyx_crypto::SIGNATURE_LEN]).unwrap();
        Transaction::Transfer {
            inputs: vec![TxIn { prev: OutPoint { txid: Hash48([b; 48]), index: 0 }, witness: Witness::single(policy, sig) }],
            outputs: vec![pay(10, b)],
        }
    }

    fn block(leader: &VoteKeypair, mined: Vec<MEntry>, txs: Vec<Transaction>, aux: Aux) -> SignedTBlock {
        let header = TBlockHeader {
            version: TBLOCK_V1,
            chain_id: chain(),
            slot: 50,
            ledger_height: 9,
            parent: Hash48([3; 48]),
            mined_root: mined_root(&mined),
            tx_root: crate::tx_root(&txs),
            state_root: Hash48([4; 48]),
            leader_key: leader.public_key().key_id(),
            final_epochs: 1,
            aux_root: aux.root(),
        };
        SignedTBlock { header, leader_sig: leader.sign(&header.id()).unwrap(), mined, txs, aux }
    }

    fn sorted_votes(a: Vote, b: Vote) -> Evidence {
        if a.encode() < b.encode() { Evidence::Votes(a, b) } else { Evidence::Votes(b, a) }
    }

    fn full() -> (SignedTBlock, VoteKeypair) {
        let (leader, voter) = (kp(1), kp(2));
        let double = sorted_votes(vote(&voter, link(4, 10, 5, 12)), vote(&voter, link(4, 10, 6, 12)));
        let mut h2 = block(&leader, vec![], vec![], Aux::default());
        h2.header.tx_root = Hash48([7; 48]);
        let h1 = block(&leader, vec![], vec![], Aux::default());
        let (a, b) = ((h1.header, h1.leader_sig), (h2.header, leader.sign(&h2.header.id()).unwrap()));
        let blocks = if a.0.id().as_bytes() < b.0.id().as_bytes() { Evidence::Blocks(a, b) } else { Evidence::Blocks(b, a) };
        let mut keys = [kp(3), kp(4)];
        keys.sort_by_key(|k| k.public_key().key_id().0);
        let fl = link(4, 20, 8, 21);
        let proof = FinalProof { link: fl, sigs: keys.iter().map(|k| (k.public_key().key_id(), k.sign(&fl.vote_msg(&chain())).unwrap())).collect() };
        let aux = Aux { votes: vec![vote(&voter, link(3, 1, 9, 2))], evidence: vec![double, blocks], final_proof: Some(proof) };
        (block(&leader, vec![mentry(&kp(5), 11), mentry(&kp(6), 12)], vec![transfer(1), transfer(2)], aux), leader)
    }

    #[test]
    fn layout() {
        let (b, _) = full();
        assert_eq!((TBLOCK_HEADER_LEN, LINK_LEN, VOTE_LEN), (364, 168, 2_636));
        assert_eq!(b.header.encode().len(), TBLOCK_HEADER_LEN);
        assert_eq!(b.aux.votes[0].encode().len(), VOTE_LEN);
        assert_eq!(b.aux.evidence[0].encode().len(), 1 + 2 * VOTE_LEN);
        assert_eq!(b.aux.evidence[1].encode().len(), 1 + 2 * (TBLOCK_HEADER_LEN + VOTE_SIGNATURE_LEN));
        let max_output = 8 + 512;
        let max_mentry = HEADER_LEN + 12 + MAX_COINBASE_OUTPUTS * max_output + VOTE_PUBLIC_KEY_LEN;
        let worst = TBLOCK_HEADER_LEN + VOTE_SIGNATURE_LEN + 2 + MAX_MENTRIES * max_mentry + MAX_TBLOCK_PAYLOAD
            + 2 + MAX_EVIDENCE * (1 + 2 * (TBLOCK_HEADER_LEN + VOTE_SIGNATURE_LEN))
            + 1 + LINK_LEN + 2 + MAX_PROOF_SIGS * (48 + VOTE_SIGNATURE_LEN);
        assert!(worst < MAX_TBLOCK_BYTES, "{worst}");
    }

    #[test]
    fn roundtrip_and_signatures() {
        let (b, leader) = full();
        let enc = b.encode();
        assert_eq!(SignedTBlock::decode(&enc).unwrap(), b);
        assert_eq!(b.check_stateless(&chain()), Ok(()));
        assert!(b.header.verify_leader(leader.public_key(), &b.leader_sig));
        assert!(!b.header.verify_leader(kp(9).public_key(), &b.leader_sig));
        let voter = kp(2);
        assert!(b.aux.votes[0].verify(&chain(), voter.public_key()));
        assert!(!b.aux.votes[0].verify(&ChainId::from_network("x"), voter.public_key()));
        assert!(b.aux.evidence[0].verify(&chain(), voter.public_key()));
        assert_eq!(b.aux.evidence[0].offender(), voter.public_key().key_id());
        assert!(b.aux.evidence[1].verify(&chain(), leader.public_key()));
        assert!(!b.aux.evidence[1].verify(&chain(), voter.public_key()));
        let p = b.aux.final_proof.as_ref().unwrap();
        for (k, s) in &p.sigs {
            let pk = [kp(3), kp(4)].into_iter().find(|x| x.public_key().key_id() == *k).unwrap();
            assert!(verify_vote(pk.public_key(), &p.link.vote_msg(&chain()), s).unwrap());
        }
        assert!(!b.header.verify_leader(leader.public_key(), &b.aux.votes[0].sig), "a vote signature cannot serve as a block signature");
    }

    #[test]
    fn genesis_shape() {
        let p = ConsensusParams::devnet();
        let g = genesis_tblock(&p);
        assert_eq!((g.slot, g.ledger_height, g.final_epochs, g.parent, g.leader_key), (0, 0, 0, Hash48::ZERO, Hash48::ZERO));
        let m = crate::genesis_block(&p).header;
        assert_eq!((m.anchor, m.vote_key), (Hash48::ZERO, Hash48::ZERO));
        assert_eq!(g.mined_root, merkle_root(&[m.id()]));
    }

    #[test]
    fn conflicts() {
        let cases = [
            (link(1, 10, 5, 12), link(1, 10, 6, 12), true),
            (link(1, 10, 5, 12), link(1, 11, 5, 12), true),
            (link(1, 10, 5, 15), link(1, 11, 5, 14), true),
            (link(1, 11, 5, 14), link(1, 10, 5, 15), true),
            (link(1, 10, 5, 15), link(1, 10, 5, 14), false),
            (link(1, 10, 5, 15), link(1, 11, 5, 15), true),
            (link(1, 10, 5, 12), link(1, 12, 5, 13), false),
            (link(1, 10, 5, 12), link(2, 10, 6, 12), false),
            (link(1, 10, 5, 12), link(1, 10, 5, 12), false),
        ];
        for (a, b, want) in cases {
            assert_eq!(a.conflicts(&b), want, "{a:?} {b:?}");
        }
    }

    fn reencode(b: &SignedTBlock) -> Result<SignedTBlock, LedgerError> {
        SignedTBlock::decode(&b.encode())
    }

    #[test]
    fn canonical_form_rejections() {
        let (b, _) = full();
        let mut e = b.encode();
        e.push(0);
        assert_eq!(SignedTBlock::decode(&e), Err(LedgerError::Decode(DecodeError::Trailing(1))));
        let mut e = b.encode();
        let flag_at = e.len() - (1 + LINK_LEN + 2 + 2 * (48 + VOTE_SIGNATURE_LEN));
        assert_eq!(e[flag_at], 1);
        e[flag_at] = 2;
        assert_eq!(SignedTBlock::decode(&e), Err(LedgerError::Flag(2)));
        assert_eq!(SignedTBlock::decode(&vec![0; MAX_TBLOCK_BYTES + 1]), Err(LedgerError::TooLarge(MAX_TBLOCK_BYTES + 1)));

        let mut x = b.clone();
        x.aux.final_proof.as_mut().unwrap().sigs.reverse();
        assert_eq!(reencode(&x), Err(LedgerError::ProofKeys));
        let mut x = b.clone();
        let s = x.aux.final_proof.as_ref().unwrap().sigs[0].clone();
        x.aux.final_proof.as_mut().unwrap().sigs = vec![s.clone(), s];
        assert_eq!(reencode(&x), Err(LedgerError::ProofKeys));
        x.aux.final_proof.as_mut().unwrap().sigs.clear();
        assert_eq!(reencode(&x), Err(LedgerError::ProofKeys));
        for (ss, ts) in [(20, 22), (20, 20), (u64::MAX, 0)] {
            let mut x = b.clone();
            x.aux.final_proof.as_mut().unwrap().link = link(4, ss, 8, ts);
            assert_eq!(reencode(&x), Err(LedgerError::ProofLink));
        }
        let mut j = b.aux.final_proof.clone().unwrap();
        j.link = link(4, 20, 8, 22);
        let e = j.encode();
        assert_eq!(FinalProof::read_justification(&mut Reader::new(&e)).unwrap(), j);
        assert_eq!(FinalProof::read(&mut Reader::new(&e)), Err(LedgerError::ProofLink));
        j.link = link(4, 20, 8, 20);
        assert_eq!(FinalProof::read_justification(&mut Reader::new(&j.encode())), Err(LedgerError::ProofLink));

        let Evidence::Votes(va, vb) = b.aux.evidence[0].clone() else { unreachable!() };
        let mut x = b.clone();
        x.aux.evidence[0] = Evidence::Votes(vb.clone(), va.clone());
        assert_eq!(reencode(&x), Err(LedgerError::Evidence(0)));
        let mut other = vb.clone();
        other.key = Hash48([0xee; 48]);
        x.aux.evidence[0] = sorted_votes(va.clone(), other);
        assert_eq!(reencode(&x), Err(LedgerError::Evidence(0)));
        x.aux.evidence[0] = sorted_votes(va.clone(), vote(&kp(2), link(5, 10, 6, 12)));
        assert_eq!(reencode(&x), Err(LedgerError::Evidence(0)));
        x.aux.evidence[0] = Evidence::Votes(va.clone(), Vote { sig: vb.sig.clone(), ..va.clone() });
        assert_eq!(reencode(&x), Err(LedgerError::Evidence(0)));
        let Evidence::Blocks(ba, bb) = b.aux.evidence[1].clone() else { unreachable!() };
        let mut x = b.clone();
        x.aux.evidence[1] = Evidence::Blocks(bb.clone(), ba.clone());
        assert_eq!(reencode(&x), Err(LedgerError::Evidence(1)));
        for f in [
            |h: &mut TBlockHeader| h.slot += 1,
            |h: &mut TBlockHeader| h.leader_key = Hash48([0xee; 48]),
            |h: &mut TBlockHeader| h.chain_id = ChainId::from_network("x"),
        ] {
            let (mut p, mut q) = (ba.clone(), bb.clone());
            f(&mut q.0);
            if p.0.id().as_bytes() > q.0.id().as_bytes() {
                std::mem::swap(&mut p, &mut q);
            }
            x.aux.evidence[1] = Evidence::Blocks(p, q);
            assert_eq!(reencode(&x), Err(LedgerError::Evidence(1)));
        }
        x.aux.evidence[1] = Evidence::Blocks(ba.clone(), ba);
        assert_eq!(reencode(&x), Err(LedgerError::Evidence(1)));
        let mut e = b.aux.evidence[0].encode();
        e[0] = 2;
        assert_eq!(Evidence::read(&mut Reader::new(&e)), Err(DecodeError::Invalid("evidence kind")));

        let mut x = b.clone();
        x.mined[0].vote_pk = kp(7).public_key().clone();
        assert_eq!(reencode(&x), Err(LedgerError::MinedVoteKey(0)));
        let mut x = b.clone();
        x.mined[1].coinbase = Transaction::Coinbase { height: 13, outputs: vec![pay(1, 1)] };
        assert_eq!(reencode(&x), Err(LedgerError::MinedCoinbase(1)));
        x.mined[1].coinbase = transfer(3);
        assert_eq!(reencode(&x), Err(LedgerError::MinedCoinbase(1)));
        let mut x = b.clone();
        x.txs.push(Transaction::Coinbase { height: 1, outputs: vec![pay(1, 1)] });
        assert_eq!(reencode(&x), Err(LedgerError::LedgerCoinbase(2)));
    }

    fn declare_count(b: &SignedTBlock, at: usize, n: u16) -> Result<SignedTBlock, LedgerError> {
        let mut e = b.encode()[..at].to_vec();
        e.extend_from_slice(&n.to_le_bytes());
        SignedTBlock::decode(&e)
    }

    #[test]
    fn count_limits() {
        let empty = block(&kp(1), vec![], vec![], Aux::default());
        let after_sig = TBLOCK_HEADER_LEN + VOTE_SIGNATURE_LEN;
        let too_long = |r: Result<SignedTBlock, LedgerError>, what: &str| {
            assert!(matches!(r, Err(LedgerError::Decode(DecodeError::TooLong { what: w, .. })) if w == what), "{what}: {r:?}");
        };
        too_long(declare_count(&empty, after_sig, 9), "mined entries");
        assert_eq!(declare_count(&empty, after_sig, 8), Err(LedgerError::Decode(DecodeError::Eof)));
        too_long(declare_count(&empty, after_sig + 2, u16::try_from(MAX_TBLOCK_PAYLOAD / 64 + 1).unwrap()), "txs");
        too_long(declare_count(&empty, after_sig + 4, 402), "participation votes");
        too_long(declare_count(&empty, after_sig + 6, 17), "evidence");
        let mut e = empty.encode();
        e.pop();
        e.push(1);
        e.extend_from_slice(&link(1, 1, 1, 2).encode());
        e.extend_from_slice(&402u16.to_le_bytes());
        too_long(SignedTBlock::decode(&e), "final proof signatures");
    }

    #[test]
    fn payload_limit_counts_txs_and_votes() {
        let v = vote(&kp(2), link(1, 1, 1, 2));
        let n_votes = 397;
        let filler = |b: u8| {
            let mut t = transfer(b);
            if let Transaction::Transfer { outputs, .. } = &mut t {
                outputs.extend((0..10).map(|i| pay(10, i)));
            }
            t
        };
        let mut txs = vec![];
        let base = 2 + 2 + n_votes * VOTE_LEN;
        while base + txs.iter().map(|t: &Transaction| t.encode().len()).sum::<usize>() <= MAX_TBLOCK_PAYLOAD {
            txs.push(filler(u8::try_from(txs.len() % 256).unwrap()));
        }
        let aux = Aux { votes: vec![v; n_votes], ..Aux::default() };
        let over = block(&kp(1), vec![], txs.clone(), aux.clone());
        assert!(matches!(reencode(&over), Err(LedgerError::Payload(n)) if n > MAX_TBLOCK_PAYLOAD));
        txs.pop();
        let fits = block(&kp(1), vec![], txs, aux);
        assert!(reencode(&fits).is_ok());
    }

    #[test]
    fn stateless_checks() {
        let (b, _) = full();
        let c = chain();
        let mut x = b.clone();
        x.header.version = 2;
        assert_eq!(x.check_stateless(&c), Err(LedgerError::Version(2)));
        assert_eq!(b.check_stateless(&ChainId::from_network("x")), Err(LedgerError::ChainId));
        let mut x = b.clone();
        x.mined[0].header.version = 2;
        assert_eq!(x.check_stateless(&c), Err(LedgerError::MinedHeader(0)));
        let mut x = b.clone();
        x.mined.swap(0, 1);
        assert_eq!(x.check_stateless(&c), Err(LedgerError::MinedRoot));
        let mut x = b.clone();
        x.txs.swap(0, 1);
        assert_eq!(x.check_stateless(&c), Err(LedgerError::TxRoot));
        let mut x = b.clone();
        x.txs.push(x.txs[0].clone());
        x.header.tx_root = crate::tx_root(&x.txs);
        assert_eq!(x.check_stateless(&c), Err(LedgerError::DuplicateTx));
        let mut x = b.clone();
        x.aux.votes.clear();
        assert_eq!(x.check_stateless(&c), Err(LedgerError::AuxRoot));
    }
}
