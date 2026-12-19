use bombyx_consensus::{Aux, Evidence, Link, MEntry, SignedTBlock, Vote};
use bombyx_crypto::{Address, Keypair, SpendPolicy, VoteKeypair};
use bombyx_primitives::Hash48;

use crate::testkit::{NOW, committee_params, mine_m_at, raw_t, side_branch, sign, slot_after, tip_pos};
use crate::votes::{JustifyOutcome, VoteError, VoteOutcome, VotePool};
use crate::{AcceptOutcome, Chain};

struct Net {
    c: Chain,
    keys: Vec<VoteKeypair>,
    pool: VotePool,
}

fn payee(i: usize) -> Address {
    SpendPolicy::MlDsa87(Keypair::from_seed(&[u8::try_from(i).unwrap() + 1; 32]).public_key().clone()).address()
}

impl Net {
    fn new() -> Self {
        let c = Chain::open_in_memory(committee_params(), Box::new(bombyx_consensus::DevHashWork)).unwrap();
        let keys = (0..4u8).map(|i| VoteKeypair::from_seed(&[0x70 + i; 32])).collect();
        Self { c, keys, pool: VotePool::new() }
    }

    fn build(&self) -> SignedTBlock {
        let t = tip_pos(&self.c);
        let i = usize::try_from((t.mh + 1) % 4).unwrap();
        let k = &self.keys[i];
        let m: MEntry = mine_m_at(&self.c, &t.id, &t.last_m, &payee(i), 0, k);
        let slot = slot_after(&t, std::slice::from_ref(&m));
        let tpl = self.c.tblock_template(k.public_key().key_id(), slot, vec![m], vec![], Aux::default()).unwrap();
        let sig = k.sign_deterministic(&tpl.header.id());
        tpl.sign(sig)
    }

    fn until(&self, mh: u64) {
        while tip_pos(&self.c).mh < mh {
            let b = self.build();
            assert!(matches!(self.c.accept_tblock(&b, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
        }
    }

    fn at_mh(&self, mh: u64) -> (Hash48, u64) {
        let (_, lh) = self.c.mined_at(mh).unwrap().unwrap();
        let id = self.c.active_id(lh).unwrap().unwrap();
        (id, self.c.tindex(&id).unwrap().unwrap().slot)
    }

    fn now(&self, slot: u64) -> u64 {
        let p = self.c.params();
        p.genesis_timestamp + p.ledger.slot_secs * slot
    }

    fn vote(&self, i: usize, link: Link) -> Vote {
        let k = &self.keys[i];
        Vote { link, key: k.public_key().key_id(), sig: k.sign_deterministic(&link.vote_msg(&self.c.params().chain_id)) }
    }

    fn cast(&self, signers: &[usize], link: Link) -> Vec<VoteOutcome> {
        let now = self.now(link.target_slot);
        signers.iter().map(|&i| self.pool.add_vote(&self.c, self.vote(i, link), now).unwrap()).collect()
    }

    fn link(&self, source: (Hash48, u64), target: Hash48, target_slot: u64) -> Link {
        Link { epoch: 2, committee: self.c.mined_at(4).unwrap().unwrap().0, source: source.0, source_slot: source.1, target, target_slot }
    }
}

#[test]
fn two_consecutive_justifications_finalize_and_make_a_proof() {
    let n = Net::new();
    n.until(6);
    let (end, end_slot) = n.at_mh(6);
    let g = (n.c.genesis_id(), 0);
    let root = n.pool.root(&n.c).unwrap();
    assert_eq!((root.epoch, root.block, root.slot), (2, g.0, 0));

    let s = end_slot + 1;
    let want = n.link(g, end, s);
    assert_eq!(n.pool.vote_link(&n.c, n.now(s)).unwrap(), Some(want));
    assert_eq!(n.cast(&[0, 1], want), vec![VoteOutcome::Counted; 2]);
    assert!(!n.pool.is_justified(2, &end, s).unwrap());
    assert_eq!(n.cast(&[1], want), vec![VoteOutcome::Duplicate]);
    n.cast(&[2], want);
    assert!(n.pool.is_justified(2, &end, s).unwrap());
    assert_eq!(n.c.final_block().unwrap().0, g.0);

    let next = n.link((end, s), end, s + 1);
    assert_eq!(n.pool.vote_link(&n.c, n.now(s + 1)).unwrap(), Some(next));
    n.cast(&[3, 0, 2], next);
    assert_eq!(n.c.final_block().unwrap().0, end);
    let proof = n.c.final_proof(2).unwrap().unwrap();
    assert_eq!((proof.link, proof.sigs.len()), (next, 3));
    let root = n.pool.root(&n.c).unwrap();
    assert_eq!((root.epoch, root.block, root.slot), (3, end, s + 1));
    assert_eq!(n.pool.vote_link(&n.c, n.now(s + 2)).unwrap(), None);

    let t = tip_pos(&n.c);
    let i = usize::try_from((t.mh + 1) % 4).unwrap();
    let k = &n.keys[i];
    let m = mine_m_at(&n.c, &t.id, &t.last_m, &payee(i), 0, k);
    let slot = slot_after(&t, std::slice::from_ref(&m)).max(s + 2);
    let aux = Aux { final_proof: Some(proof), ..Aux::default() };
    let tpl = n.c.tblock_template(k.public_key().key_id(), slot, vec![m], vec![], aux).unwrap();
    let sig = k.sign_deterministic(&tpl.header.id());
    let blk = tpl.sign(sig);
    assert!(matches!(n.c.accept_tblock(&blk, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
    assert_eq!(blk.header.final_epochs, 3);

    let (end3, _) = n.at_mh(7);
    let l3 = Link { epoch: 3, committee: n.c.mined_at(6).unwrap().unwrap().0, source: end, source_slot: s + 1, target: end3, target_slot: slot + 1 };
    assert_eq!(n.pool.vote_link(&n.c, n.now(slot + 1)).unwrap(), Some(l3));
}

#[test]
fn rejects_bad_votes() {
    let n = Net::new();
    n.until(6);
    let (end, end_slot) = n.at_mh(6);
    let g = (n.c.genesis_id(), 0);
    let s = end_slot + 1;
    let ok = n.link(g, end, s);
    let add = |v: Vote, now: u64| n.pool.add_vote(&n.c, v, now);

    assert_eq!(add(n.vote(0, ok), n.now(s + 31)), Err(VoteError::Window));
    assert_eq!(add(n.vote(0, ok), n.now(s - 2)), Err(VoteError::Window));
    assert_eq!(add(n.vote(0, Link { epoch: 1, ..ok }), n.now(s)), Err(VoteError::Epoch));
    assert_eq!(add(n.vote(0, Link { epoch: 5, ..ok }), n.now(s)), Err(VoteError::Epoch));
    assert_eq!(add(n.vote(0, Link { committee: n.c.mined_at(3).unwrap().unwrap().0, ..ok }), n.now(s)), Err(VoteError::Committee));
    assert_eq!(add(n.vote(0, Link { source_slot: s, ..ok }), n.now(s)), Err(VoteError::Link));
    let outsider = VoteKeypair::from_seed(&[9; 32]);
    let v = Vote { link: ok, key: outsider.public_key().key_id(), sig: outsider.sign_deterministic(&ok.vote_msg(&n.c.params().chain_id)) };
    assert_eq!(add(v, n.now(s)), Err(VoteError::NotMember));
    let mut forged = n.vote(0, ok);
    forged.sig = n.vote(1, ok).sig;
    assert_eq!(add(forged, n.now(s)), Err(VoteError::Signature));
    let (mid, mid_slot) = n.at_mh(5);
    assert_eq!(add(n.vote(0, n.link((end, end_slot), mid, s)), n.now(s)), Err(VoteError::Link));
    assert_eq!(add(n.vote(0, n.link((mid, mid_slot - 1), end, s)), n.now(s)), Err(VoteError::Link));
    let (early, _) = n.at_mh(3);
    assert_eq!(add(n.vote(0, n.link(g, early, s)), n.now(s)), Err(VoteError::Committee));
    assert_eq!(add(n.vote(0, ok), n.now(s)), Ok(VoteOutcome::Counted));
}

#[test]
fn double_and_surround_votes_become_evidence() {
    let n = Net::new();
    n.until(6);
    let (end, end_slot) = n.at_mh(6);
    let (mid, _) = n.at_mh(5);
    let g = (n.c.genesis_id(), 0);
    let s = end_slot + 1;
    let a = n.link(g, end, s);
    assert_eq!(n.cast(&[0, 1, 2], a), vec![VoteOutcome::Counted; 3]);
    assert_eq!(n.cast(&[0], n.link(g, mid, s)), vec![VoteOutcome::Equivocation]);
    let b = n.link((end, s), end, s + 1);
    assert_eq!(n.cast(&[1], b), vec![VoteOutcome::Counted]);
    assert_eq!(n.cast(&[1], n.link(g, end, s + 2)), vec![VoteOutcome::Equivocation]);
    assert_eq!(n.cast(&[1], n.link(g, mid, s + 2)), vec![VoteOutcome::Equivocation]);
    assert_eq!(n.c.final_block().unwrap().0, g.0);

    let ev = n.pool.evidence().unwrap();
    assert_eq!(ev.len(), 2);
    for e in &ev {
        let pk = n.c.vote_pk(&e.offender()).unwrap().unwrap();
        assert!(e.verify(&n.c.params().chain_id, &pk));
    }
    let offenders: Vec<_> = ev.iter().map(Evidence::offender).collect();
    assert_eq!(offenders, vec![n.keys[0].public_key().key_id(), n.keys[1].public_key().key_id()]);
    n.pool.forget_evidence(&ev[0]).unwrap();
    assert_eq!(n.pool.evidence().unwrap().len(), 1);
}

#[test]
fn votes_for_unknown_blocks_wait_for_the_block() {
    let n = Net::new();
    n.until(6);
    let (end, end_slot) = n.at_mh(6);
    let g = (n.c.genesis_id(), 0);
    let s = end_slot + 1;
    n.cast(&[0, 1, 2], n.link(g, end, s));
    let b = n.build();
    let s2 = b.header.slot;
    let l_unknown = n.link((end, s), b.id(), s2);
    assert_eq!(n.cast(&[0, 1, 2], l_unknown), vec![VoteOutcome::Pending; 3]);
    assert!(matches!(n.c.accept_tblock(&b, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
    n.pool.on_block(&n.c, &b, n.now(s2)).unwrap();
    assert!(n.pool.is_justified(2, &b.id(), s2).unwrap());
}

#[test]
fn relaxed_threshold_waits_for_depth() {
    let n = Net::new();
    n.until(6);
    let (end, end_slot) = n.at_mh(6);
    let g = (n.c.genesis_id(), 0);
    let s = end_slot + 1;
    n.cast(&[0, 1], n.link(g, end, s));
    assert!(!n.pool.is_justified(2, &end, s).unwrap());
    n.until(9);
    let b = n.c.block(&n.c.tip().unwrap().0).unwrap().unwrap();
    n.pool.on_block(&n.c, &b, n.now(s)).unwrap();
    assert!(!n.pool.is_justified(2, &end, s).unwrap());
    n.until(10);
    let b = n.c.block(&n.c.tip().unwrap().0).unwrap().unwrap();
    n.pool.on_block(&n.c, &b, n.now(s)).unwrap();
    assert!(n.pool.is_justified(2, &end, s).unwrap());
}

#[test]
fn late_justification_still_leads_fork_choice() {
    let n = Net::new();
    n.until(12);
    let (fork, _) = n.at_mh(5);
    let side = side_branch(&n.c, &fork, 5, &payee(9));
    let accept = |b: &SignedTBlock| assert_eq!(n.c.accept_tblock(b, NOW).unwrap(), AcceptOutcome::SideChain);
    accept(&side[0]);
    let g = (n.c.genesis_id(), 0);
    let target = side[0].id();
    n.cast(&[0, 1], n.link(g, target, side[0].header.slot));
    assert!(!n.pool.is_justified(2, &target, side[0].header.slot).unwrap());
    side[1..].iter().for_each(accept);
    let main_tip = n.c.tip().unwrap().0;
    let late = n.now(side[0].header.slot + 100);
    n.pool.on_block(&n.c, &side[4], late).unwrap();
    assert!(n.pool.is_justified(2, &target, side[0].header.slot).unwrap());
    assert_ne!(n.c.tip().unwrap().0, main_tip);
    assert_eq!(n.c.tip().unwrap().0, side[4].id());
}

#[test]
fn leader_double_signing_becomes_evidence() {
    let n = Net::new();
    n.until(6);
    let a = n.build();
    let i = usize::try_from(a.mined[0].header.height % 4).unwrap();
    let mut b = a.clone();
    b.header.final_epochs = 1;
    let b = sign(b, &n.keys[i]);
    n.pool.on_block(&n.c, &a, n.now(a.header.slot)).unwrap();
    n.pool.on_block(&n.c, &a, n.now(a.header.slot)).unwrap();
    assert!(n.pool.evidence().unwrap().is_empty());
    n.pool.on_block(&n.c, &b, n.now(a.header.slot)).unwrap();
    let ev = n.pool.evidence().unwrap();
    assert_eq!(ev.len(), 1);
    assert!(matches!(ev[0], Evidence::Blocks(..)));
    assert!(ev[0].verify(&n.c.params().chain_id, n.keys[i].public_key()));
}

#[test]
fn conflicting_final_proof_raises_alarm() {
    let n = Net::new();
    n.until(6);
    let (end, end_slot) = n.at_mh(6);
    let g = (n.c.genesis_id(), 0);
    let s = end_slot + 1;
    n.cast(&[0, 1, 2], n.link(g, end, s));
    n.cast(&[0, 1, 2], n.link((end, s), end, s + 1));
    assert_eq!(n.c.final_block().unwrap().0, end);
    assert_eq!(n.c.conflict().unwrap(), None);

    let fork = crate::testkit::pos(&n.c, &n.at_mh(5).0);
    let m = mine_m_at(&n.c, &fork.id, &fork.last_m, &payee(3), 1, &n.keys[2]);
    let x = raw_t(&n.c, &fork, slot_after(&fork, std::slice::from_ref(&m)) + 1, vec![m], vec![]);
    let link = n.link((x.id(), x.header.slot), x.id(), x.header.slot + 1);
    let mut sigs: Vec<_> = [0, 1, 2].iter().map(|&i| (n.keys[i].public_key().key_id(), n.vote(i, link).sig)).collect();
    sigs.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut carrier = x.clone();
    carrier.aux.final_proof = Some(bombyx_consensus::FinalProof { link, sigs: sigs[..1].to_vec() });
    n.pool.on_block(&n.c, &carrier, n.now(s + 2)).unwrap();
    assert_eq!(n.c.conflict().unwrap(), None);
    let proof = bombyx_consensus::FinalProof { link, sigs };
    carrier.aux.final_proof = Some(proof.clone());
    n.pool.on_block(&n.c, &carrier, n.now(s + 2)).unwrap();
    assert_eq!(n.c.conflict().unwrap(), Some(proof.encode()));
    n.c.clear_conflict().unwrap();
    assert_eq!(n.c.conflict().unwrap(), None);
}

#[test]
fn justification_proofs_carry_certifications_between_nodes() {
    let n = Net::new();
    n.until(6);
    let (end, end_slot) = n.at_mh(6);
    let g = (n.c.genesis_id(), 0);
    let s = end_slot + 1;
    let first = n.link(g, end, s);
    let second = n.link((end, s), end, s + 2);
    n.cast(&[0, 1, 2], first);
    n.cast(&[0, 1, 3], second);
    assert!(n.pool.is_justified(2, &end, s + 2).unwrap());
    let p1 = n.pool.justification(2, &end, s).unwrap().unwrap();
    let p2 = n.pool.justification(2, &end, s + 2).unwrap().unwrap();
    assert_eq!((p1.link, p1.sigs.len(), p2.link), (first, 3, second));

    let late = n.now(s + 100);
    let other = VotePool::new();
    assert_eq!(other.missing_source(&n.c, &second).unwrap(), Some((2, end, s)));
    let mut relaxed = p2.clone();
    relaxed.sigs.truncate(2);
    assert_eq!(other.add_justification(&n.c, relaxed).unwrap(), JustifyOutcome::NeedSource { epoch: 2, block: end, slot: s });
    other.tick(&n.c, late).unwrap();
    assert_eq!(other.add_justification(&n.c, p1.clone()).unwrap(), JustifyOutcome::Justified);
    assert!(!other.is_justified(2, &end, s + 2).unwrap());
    assert_eq!(other.add_justification(&n.c, p2.clone()).unwrap(), JustifyOutcome::Justified);
    assert_eq!(other.missing_source(&n.c, &second).unwrap(), None);
    assert_eq!(other.add_justification(&n.c, p2.clone()).unwrap(), JustifyOutcome::Known);
    assert_eq!(other.justification(2, &end, s + 2).unwrap().map(|p| p.sigs.len()), Some(3));

    let fresh = VotePool::new();
    let mut thin = p1.clone();
    thin.sigs.truncate(1);
    assert_eq!(fresh.add_justification(&n.c, thin), Err(VoteError::Threshold));
    let mut forged = p1.clone();
    forged.sigs[0].1 = p2.sigs[0].1.clone();
    assert_eq!(fresh.add_justification(&n.c, forged), Err(VoteError::Signature));
    let mut stranger = p1.clone();
    stranger.sigs[0].0 = Hash48([0xee; 48]);
    assert_eq!(fresh.add_justification(&n.c, stranger), Err(VoteError::NotMember));
    assert!(!fresh.is_justified(2, &end, s).unwrap());
}

#[test]
fn root_justified_slot_comes_with_a_proof() {
    let n = Net::new();
    n.until(6);
    let (end, end_slot) = n.at_mh(6);
    let g = (n.c.genesis_id(), 0);
    let s = end_slot + 1;
    n.cast(&[0, 1, 2], n.link(g, end, s));
    let fin = n.link((end, s), end, s + 1);
    n.cast(&[3, 0, 2], fin);
    assert_eq!(n.c.final_block().unwrap().0, end);
    let proof = n.pool.justification(2, &end, s + 1).unwrap().unwrap();

    let other = VotePool::new();
    let root = other.root(&n.c).unwrap();
    assert_eq!((root.epoch, root.block, root.slot), (3, end, end_slot));
    n.until(7);
    let (end3, _) = n.at_mh(7);
    let l3 = Link { epoch: 3, committee: n.c.mined_at(6).unwrap().unwrap().0, source: end, source_slot: s + 1, target: end3, target_slot: s + 5 };
    assert_eq!(other.missing_source(&n.c, &l3).unwrap(), Some((2, end, s + 1)));
    assert_eq!(n.pool.missing_source(&n.c, &l3).unwrap(), None);
    let mut thin = proof.clone();
    thin.sigs.truncate(1);
    assert_eq!(other.add_justification(&n.c, thin), Err(VoteError::Threshold));
    assert_eq!(other.add_justification(&n.c, proof.clone()).unwrap(), JustifyOutcome::Justified);
    assert_eq!(other.root(&n.c).unwrap().slot, s + 1);
    assert_eq!(other.missing_source(&n.c, &l3).unwrap(), None);
    assert_eq!(other.add_justification(&n.c, proof).unwrap(), JustifyOutcome::Known);
}

#[test]
fn own_last_vote_restores_its_source_after_restart() {
    let n = Net::new();
    n.until(6);
    let (end, end_slot) = n.at_mh(6);
    let g = (n.c.genesis_id(), 0);
    let s = end_slot + 1;
    n.cast(&[0, 1, 2], n.link(g, end, s));
    n.cast(&[3, 0, 2], n.link((end, s), end, s + 1));
    n.until(7);
    let (end3, end3_slot) = n.at_mh(7);
    let committee = n.c.mined_at(6).unwrap().unwrap().0;
    let from_root = Link { epoch: 3, committee, source: end, source_slot: s + 1, target: end3, target_slot: end3_slot + 1 };
    let fresh = VotePool::new();
    assert_eq!(fresh.root(&n.c).unwrap().slot, end_slot);
    assert!(fresh.restore_own_source(&n.c, &from_root).unwrap());
    assert_eq!(fresh.root(&n.c).unwrap().slot, s + 1);
    assert_eq!(fresh.missing_source(&n.c, &from_root).unwrap(), None);
    assert!(!fresh.restore_own_source(&n.c, &from_root).unwrap());

    let inner = Link { epoch: 3, committee, source: end3, source_slot: end3_slot + 1, target: end3, target_slot: end3_slot + 4 };
    assert!(fresh.restore_own_source(&n.c, &inner).unwrap());
    assert!(fresh.is_justified(3, &end3, end3_slot + 1).unwrap());
    assert_eq!(fresh.vote_link(&n.c, n.now(end3_slot + 20)).unwrap().map(|l| (l.source, l.source_slot)), Some((end3, end3_slot + 1)));

    let stale = Link { epoch: 2, ..inner };
    assert!(!fresh.restore_own_source(&n.c, &stale).unwrap());
    let unknown = Link { source: Hash48([9; 48]), ..inner };
    assert!(!fresh.restore_own_source(&n.c, &unknown).unwrap());
}

#[test]
fn full_threshold_certifies_an_unknown_source() {
    let n = Net::new();
    n.until(6);
    let (end, end_slot) = n.at_mh(6);
    let s = end_slot + 40;
    let l = n.link((end, s), end, s + 1);
    n.cast(&[0, 1], l);
    assert!(!n.pool.is_justified(2, &end, s).unwrap());
    n.until(10);
    let b = n.c.block(&n.c.tip().unwrap().0).unwrap().unwrap();
    n.pool.on_block(&n.c, &b, n.now(s + 1)).unwrap();
    assert!(!n.pool.is_justified(2, &end, s + 1).unwrap());
    assert_eq!(n.c.final_block().unwrap().0, n.c.genesis_id());
    n.cast(&[2], l);
    assert!(n.pool.is_justified(2, &end, s).unwrap());
    assert!(n.pool.is_justified(2, &end, s + 1).unwrap());
    assert_eq!(n.c.final_block().unwrap().0, end);
}

#[test]
fn full_threshold_does_not_certify_a_source_off_the_root() {
    let n = Net::new();
    n.until(8);
    let side = side_branch(&n.c, &n.at_mh(5).0, 2, &payee(9));
    for b in &side {
        n.c.accept_tblock(b, NOW).unwrap();
    }
    let (end, end_slot) = n.at_mh(6);
    let s = end_slot + 1;
    n.cast(&[0, 1, 2], n.link((n.c.genesis_id(), 0), end, s));
    n.cast(&[0, 1, 2], n.link((end, s), end, s + 1));
    assert_eq!(n.c.final_block().unwrap().0, end);
    let x = side[1].id();
    let t = side[1].header.slot + 5;
    let l = Link { epoch: 3, committee: side[0].mined[0].id(), source: x, source_slot: t, target: x, target_slot: t + 1 };
    assert_eq!(n.cast(&[3, 0, 1], l), vec![VoteOutcome::Counted; 3]);
    assert!(!n.pool.is_justified(3, &x, t).unwrap());
    assert!(!n.pool.is_justified(3, &x, t + 1).unwrap());
    assert_eq!(n.c.final_block().unwrap().0, end);
    assert_eq!(n.c.conflict().unwrap(), None);
}
