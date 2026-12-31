use std::sync::OnceLock;

use bombyx_consensus::{Aux, ConsensusParams, DevHashWork, MEntry, SignedTBlock, TBlockHeader, mined_root, tx_root};
use bombyx_crypto::{Address, VoteKeypair};
use bombyx_primitives::Hash48;
use bombyx_tx::Transaction;

use crate::{AcceptOutcome, Chain, ChainError};

pub const NOW: u64 = 4_000_000_000;

pub fn params() -> ConsensusParams {
    let mut p = ConsensusParams::devnet();
    p.coinbase_maturity = 100;
    p.ledger.epoch_len = 2;
    p
}

pub fn committee_params() -> ConsensusParams {
    let mut p = params();
    p.ledger.committee_size = 4;
    p.ledger.final_threshold = 3;
    p.ledger.relaxed_threshold = 2;
    p.ledger.relaxed_depth = 4;
    p
}

pub fn chain_with(p: ConsensusParams) -> Chain {
    Chain::open_in_memory(p, Box::new(DevHashWork)).unwrap()
}

pub fn chain() -> Chain {
    chain_with(params())
}

pub fn voter() -> &'static VoteKeypair {
    static K: OnceLock<VoteKeypair> = OnceLock::new();
    K.get_or_init(|| VoteKeypair::from_seed(&[0xa5; 32]))
}

#[derive(Clone, Copy, Debug)]
pub struct Pos {
    pub id: Hash48,
    pub lh: u64,
    pub slot: u64,
    pub last_m: Hash48,
    pub mh: u64,
    pub state_root: Hash48,
    pub final_epochs: u64,
}

pub fn pos(c: &Chain, id: &Hash48) -> Pos {
    let e = c.tindex(id).unwrap().unwrap();
    let h = c.header(id).unwrap().unwrap();
    Pos { id: *id, lh: e.ledger_height, slot: e.slot, last_m: e.last_mined, mh: e.mining_height, state_root: h.state_root, final_epochs: e.final_epochs }
}

pub fn tip_pos(c: &Chain) -> Pos {
    pos(c, &c.tip().unwrap().0)
}

pub fn mined_time(c: &Chain, height: u64) -> u64 {
    c.params().genesis_timestamp + 120 * height
}

pub fn mine_m_at(c: &Chain, anchor: &Hash48, parent: &Hash48, payee: &Address, delay: u64, k: &VoteKeypair) -> MEntry {
    let h = c.mindex(parent).unwrap().unwrap().height + 1;
    let (mut header, coinbase) = c.mined_template(anchor, parent, *payee, k.public_key().key_id(), mined_time(c, h) + delay).unwrap();
    let cert = DevHashWork::mine(&mut header, 0, u64::MAX).unwrap();
    let e = MEntry { header, coinbase, vote_pk: k.public_key().clone() };
    match c.accept_mined(&e, &cert, NOW) {
        Ok(_) | Err(ChainError::NotAfterFinal) => e,
        Err(err) => panic!("accept_mined failed: {err:?}"),
    }
}

pub fn mine_m(c: &Chain, payee: &Address) -> MEntry {
    let t = tip_pos(c);
    mine_m_at(c, &t.id, &t.last_m, payee, 0, voter())
}

pub fn slot_after(p: &Pos, mined: &[MEntry]) -> u64 {
    let mh = mined.last().map_or(p.mh, |m| m.header.height);
    (p.slot + 1).max(60 * mh)
}

pub fn sign(mut b: SignedTBlock, k: &VoteKeypair) -> SignedTBlock {
    b.header.mined_root = mined_root(&b.mined);
    b.header.tx_root = tx_root(&b.txs);
    b.header.aux_root = b.aux.root();
    b.header.leader_key = k.public_key().key_id();
    b.leader_sig = k.sign_deterministic(&b.header.id());
    b
}

pub fn resign(b: SignedTBlock) -> SignedTBlock {
    sign(b, voter())
}

pub fn next_t(c: &Chain, mined: Vec<MEntry>, mut txs: Vec<Transaction>) -> Result<SignedTBlock, ChainError> {
    c.canonicalize(&mut txs)?;
    let slot = slot_after(&tip_pos(c), &mined);
    let k = voter();
    let t = c.tblock_template(k.public_key().key_id(), slot, mined, txs, Aux::default())?;
    let sig = k.sign_deterministic(&t.header.id());
    Ok(t.sign(sig))
}

pub fn extend(c: &Chain, payee: &Address, txs: Vec<Transaction>) -> SignedTBlock {
    let m = mine_m(c, payee);
    let b = next_t(c, vec![m], txs).unwrap();
    assert!(matches!(c.accept_tblock(&b, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
    b
}

pub fn raw_t(c: &Chain, p: &Pos, slot: u64, mined: Vec<MEntry>, txs: Vec<Transaction>) -> SignedTBlock {
    let lp = c.params().ledger;
    let mh = mined.last().map_or(p.mh, |m| m.header.height);
    let depth = mh.checked_sub(lp.final_depth).map_or(0, |x| x / lp.epoch_len);
    let header = TBlockHeader {
        version: bombyx_consensus::TBLOCK_V1,
        chain_id: c.params().chain_id,
        slot,
        ledger_height: p.lh + 1,
        parent: p.id,
        mined_root: Hash48::ZERO,
        tx_root: Hash48::ZERO,
        state_root: p.state_root,
        leader_key: Hash48::ZERO,
        final_epochs: p.final_epochs.max(depth),
        aux_root: Hash48::ZERO,
    };
    let sig = voter().sign_deterministic(&Hash48::ZERO);
    resign(SignedTBlock { header, leader_sig: sig, mined, txs, aux: Aux::default() })
}

pub fn advance(p: &Pos, b: &SignedTBlock) -> Pos {
    let (last_m, mh) = b.mined.last().map_or((p.last_m, p.mh), |m| (m.id(), m.header.height));
    Pos { id: b.id(), lh: b.header.ledger_height, slot: b.header.slot, last_m, mh, state_root: b.header.state_root, final_epochs: b.header.final_epochs }
}

pub fn side_branch(c: &Chain, fork: &Hash48, n: u64, payee: &Address) -> Vec<SignedTBlock> {
    let mut p = pos(c, fork);
    (0..n)
        .map(|_| {
            let m = mine_m_at(c, &p.id, &p.last_m, payee, 1, voter());
            let slot = slot_after(&p, std::slice::from_ref(&m)) + 1;
            let b = raw_t(c, &p, slot, vec![m], vec![]);
            p = advance(&p, &b);
            b
        })
        .collect()
}
