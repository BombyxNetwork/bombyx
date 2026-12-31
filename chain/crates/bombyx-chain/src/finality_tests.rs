use bombyx_consensus::{Aux, Evidence, FinalProof, Link, MEntry, SignedTBlock, Vote, participation_slot};
use bombyx_crypto::{Address, VoteKeypair};
use bombyx_primitives::Hash48;
use bombyx_tx::OutPoint;

use crate::testkit::{NOW, committee_params, mine_m_at, slot_after, tip_pos};
use crate::{AcceptOutcome, Chain, ChainError};

struct Net {
    c: Chain,
    keys: Vec<VoteKeypair>,
}

fn payee(i: usize) -> Address {
    bombyx_crypto::SpendPolicy::MlDsa65(bombyx_crypto::Keypair::from_seed(&[u8::try_from(i).unwrap() + 1; 32]).public_key().clone()).address()
}

impl Net {
    fn new(maturity: u64) -> Self {
        let mut p = committee_params();
        p.coinbase_maturity = maturity;
        let c = Chain::open_in_memory(p, Box::new(bombyx_consensus::DevHashWork)).unwrap();
        let keys = (0..4u8).map(|i| VoteKeypair::from_seed(&[0x70 + i; 32])).collect();
        Self { c, keys }
    }

    fn key_of(&self, height: u64) -> usize {
        usize::try_from(height % 4).unwrap()
    }

    fn build(&self, aux: Aux) -> Result<SignedTBlock, ChainError> {
        let t = tip_pos(&self.c);
        let i = self.key_of(t.mh + 1);
        let k = &self.keys[i];
        let m: MEntry = mine_m_at(&self.c, &t.id, &t.last_m, &payee(i), 0, k);
        let slot = slot_after(&t, std::slice::from_ref(&m));
        let tpl = self.c.tblock_template(k.public_key().key_id(), slot, vec![m], vec![], aux)?;
        let sig = k.sign_deterministic(&tpl.header.id());
        Ok(tpl.sign(sig))
    }

    fn step(&self, aux: Aux) -> Result<SignedTBlock, ChainError> {
        let b = self.build(aux)?;
        assert!(matches!(self.c.accept_tblock(&b, NOW)?, AcceptOutcome::NewTip { .. }));
        Ok(b)
    }

    fn until(&self, mh: u64) {
        while tip_pos(&self.c).mh < mh {
            self.step(Aux::default()).unwrap();
        }
    }

    fn block_at_mh(&self, mh: u64) -> (Hash48, u64) {
        let (_, lh) = self.c.mined_at(mh).unwrap().unwrap();
        let id = self.c.active_id(lh).unwrap().unwrap();
        (id, self.c.tindex(&id).unwrap().unwrap().slot)
    }

    fn committee_id(&self, j: u64) -> Hash48 {
        self.c.mined_at(2 * j).unwrap().unwrap().0
    }

    fn vote(&self, i: usize, link: Link) -> Vote {
        let k = &self.keys[i];
        Vote { link, key: k.public_key().key_id(), sig: k.sign_deterministic(&link.vote_msg(&self.c.params().chain_id)) }
    }

    fn proof(&self, epoch: u64, signers: &[usize]) -> FinalProof {
        let (end, slot) = self.block_at_mh(2 * (epoch + 1));
        let link = Link { epoch, committee: self.committee_id(epoch), source: end, source_slot: slot, target: end, target_slot: slot + 1 };
        let mut sigs: Vec<_> = signers.iter().map(|&i| (self.keys[i].public_key().key_id(), self.vote(i, link).sig)).collect();
        sigs.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        FinalProof { link, sigs }
    }

    fn sample_link(&self, k: u64) -> Link {
        let (first, first_slot) = self.block_at_mh(2 * k + 1);
        let (_, end_slot) = self.block_at_mh(2 * k + 2);
        let seed = self.c.mined_at(2 * (k + 1)).unwrap().unwrap().0;
        let t = participation_slot(&self.c.params().chain_id, &seed, first_slot, end_slot);
        Link { epoch: 2, committee: self.committee_id(2), source: first, source_slot: first_slot.saturating_sub(1), target: first, target_slot: t }
    }

    fn settled(&self, m: u64) -> bool {
        let mid = self.c.mined_at(m).unwrap().unwrap().0;
        let cb = self.c.mined(&mid).unwrap().unwrap().0.coinbase;
        let paid = self.c.utxo(&OutPoint { txid: cb.txid(), index: 0 }).unwrap().is_some();
        let (id, seat) = self.c.seat(m).unwrap().unwrap();
        let seat = seat.unwrap();
        assert_eq!((id, seat.paid), (mid, paid));
        let tip = self.c.tip().unwrap().1.ledger_height;
        let s = (1..=tip)
            .rev()
            .flat_map(|h| self.c.settlement(&self.c.active_id(h).unwrap().unwrap()).unwrap().unwrap())
            .find(|s| s.mining_height == m)
            .unwrap();
        assert_eq!((s.mblock_id, s.paid, s.fees), (mid, paid, seat.fees));
        assert_eq!(s.reward, cb.outputs().iter().map(|o| o.value.atoms()).sum::<u64>());
        let fee_out = usize::from(paid && seat.fees > 0);
        assert_eq!(s.outputs.len(), if paid { cb.outputs().len() + fee_out } else { 0 });
        for (op, o) in &s.outputs {
            assert_eq!(self.c.utxo(op).unwrap().map(|e| e.out), Some(o.clone()));
        }
        paid
    }
}

fn with_proof(p: FinalProof) -> Aux {
    Aux { final_proof: Some(p), ..Aux::default() }
}

#[test]
fn final_proof_advances_final_epochs() {
    let n = Net::new(100);
    n.until(6);
    assert_eq!(n.build(with_proof(n.proof(2, &[0, 1]))), Err(ChainError::FinalProof("not enough seats")));
    assert_eq!(n.build(with_proof(n.proof(1, &[0, 1, 2]))), Err(ChainError::FinalProof("epoch is not the one being voted on")));
    let mut p = n.proof(2, &[0, 1, 2]);
    p.link.target_slot += 1;
    p.link.source_slot += 1;
    assert_eq!(n.build(with_proof(p)), Err(ChainError::FinalProof("invalid signature")));
    let mut p = n.proof(2, &[0, 1, 2]);
    p.sigs[0].1 = n.vote(3, p.link).sig;
    assert_eq!(n.build(with_proof(p)), Err(ChainError::FinalProof("invalid signature")));
    let mut p = n.proof(2, &[0, 1, 2]);
    p.link.source = n.block_at_mh(5).0;
    assert_eq!(n.build(with_proof(p)), Err(ChainError::FinalProof("link does not point at the epoch end block")));

    let b = n.step(with_proof(n.proof(2, &[0, 1, 2]))).unwrap();
    assert_eq!(b.header.final_epochs, 3);
    assert_eq!(n.c.final_block().unwrap().0, n.block_at_mh(6).0);
    assert_eq!(n.build(with_proof(n.proof(2, &[0, 1, 2]))), Err(ChainError::FinalProof("epoch is not the one being voted on")));
    let mut p = n.proof(2, &[0, 1, 2]);
    p.link.epoch = 3;
    assert_eq!(n.build(with_proof(p)), Err(ChainError::FinalProof("epoch has not ended")));

    n.until(8);
    let mut forged = n.build(Aux::default()).unwrap();
    forged.header.final_epochs = 4;
    let forged = crate::testkit::sign(forged, &n.keys[n.key_of(9)]);
    assert_eq!(n.c.accept_tblock(&forged, NOW), Err(ChainError::FinalEpochs { got: 4, expected: 3 }));

    n.until(10);
    assert_eq!(n.build(with_proof(n.proof(3, &[0, 1]))), Err(ChainError::FinalProof("not enough seats")));
    n.until(11);
    let p3 = n.proof(3, &[0, 1]);
    let b = n.step(with_proof(p3.clone())).unwrap();
    assert_eq!(b.header.final_epochs, 4);
    assert_eq!(n.c.final_block().unwrap().0, n.block_at_mh(8).0);
    assert_eq!(n.c.final_proof(3).unwrap(), Some(p3));
    assert_eq!(n.c.final_proof(2).unwrap(), Some(n.proof(2, &[0, 1, 2])));
    assert_eq!(n.c.store_final_proof(&n.proof(3, &[0, 1, 2])), Ok(false));
    assert_eq!(n.c.store_final_proof(&n.proof(4, &[0, 1, 2])), Ok(false));
    assert_eq!(n.c.final_proof(4).unwrap(), None);
}

#[test]
fn participation_decides_settlement() {
    let n = Net::new(30);
    let voters = |k: u64| -> Vec<usize> {
        let mut v = vec![1];
        if k <= 7 {
            v.push(2);
        }
        if k <= 9 {
            v.push(0);
        }
        v
    };
    n.until(6);
    let mut k = 2;
    while tip_pos(&n.c).mh < 40 {
        let t = tip_pos(&n.c);
        let votes = if t.mh.is_multiple_of(2) && t.mh >= 6 && k <= 13 {
            let link = n.sample_link(k);
            let v: Vec<Vote> = voters(k).into_iter().map(|i| n.vote(i, link)).collect();
            k += 1;
            v
        } else {
            vec![]
        };
        n.step(Aux { votes, ..Aux::default() }).unwrap();
    }
    assert!(n.settled(1), "key 1 voted every epoch");
    assert!(!n.settled(2), "key 2 voted in 6 of 10 epochs");
    assert!(!n.settled(3), "key 3 never voted");
    assert!(n.settled(4), "key 0 voted in 8 of 11 epochs");
    for m in 5..=10 {
        assert!(n.settled(m), "seat {m} was never eligible");
    }
    assert_eq!(n.c.seat(11).unwrap(), Some((n.c.mined_at(11).unwrap().unwrap().0, None)));
    assert_eq!(n.c.seat(41).unwrap(), None);
}

#[test]
fn participation_vote_rules() {
    let n = Net::new(100);
    n.until(6);
    let link = n.sample_link(2);
    let one = |votes: Vec<Vote>| n.build(Aux { votes, ..Aux::default() }).map(|_| ());
    let err = |vote, reason| Err(ChainError::Participation { vote, reason });
    assert_eq!(one(vec![n.vote(0, link), n.vote(0, link)]), err(1, "key already counted for this epoch"));
    let mut off = link;
    off.target_slot = if link.target_slot > link.source_slot + 1 { link.source_slot + 1 } else { link.source_slot + 2 };
    assert_eq!(one(vec![n.vote(0, off)]), err(0, "target slot is not the sampled slot"));
    let mut wrong = link;
    wrong.committee = Hash48::ZERO;
    assert_eq!(one(vec![n.vote(0, wrong)]), err(0, "key is not in the committee"));
    let outsider = VoteKeypair::from_seed(&[0x11; 32]);
    let v = Vote { link, key: outsider.public_key().key_id(), sig: outsider.sign_deterministic(&link.vote_msg(&n.c.params().chain_id)) };
    assert_eq!(one(vec![v]), err(0, "key is not in the committee"));
    let mut forged = n.vote(0, link);
    forged.sig = n.vote(1, link).sig;
    assert_eq!(one(vec![forged]), err(0, "invalid signature"));

    n.step(Aux { votes: vec![n.vote(0, link)], ..Aux::default() }).unwrap();
    assert_eq!(one(vec![n.vote(0, link)]), err(0, "key already counted for this epoch"));
    n.until(13);
    assert_eq!(one(vec![n.vote(1, link)]), err(0, "target slot is outside the inclusion window"));
}

#[test]
fn evidence_forfeits_unsettled_seats() {
    let n = Net::new(30);
    n.until(10);
    let a = n.sample_link(2);
    let mut b = a;
    b.target = n.block_at_mh(4).0;
    let (x, y) = (n.vote(1, a), n.vote(1, b));
    let ev = if x.encode() < y.encode() { Evidence::Votes(x, y) } else { Evidence::Votes(y, x) };
    let with = |e: Vec<Evidence>| Aux { evidence: e, ..Aux::default() };
    assert_eq!(n.build(with(vec![ev.clone(), ev.clone()])).map(|_| ()), Err(ChainError::Evidence(1)));
    let mut bad = ev.clone();
    if let Evidence::Votes(_, v) = &mut bad {
        v.sig = n.vote(2, v.link).sig;
    }
    assert_eq!(n.build(with(vec![bad])).map(|_| ()), Err(ChainError::Evidence(0)));
    n.step(with(vec![ev.clone()])).unwrap();
    // Replaying an already-slashed offence at a later mining height must be rejected.
    assert_eq!(n.build(with(vec![ev])).map(|_| ()), Err(ChainError::Evidence(0)));
    // Future-epoch vote equivocation evidence must be rejected (no committee exists yet).
    let mut future_a = a;
    future_a.epoch = 999;
    let mut future_b = b;
    future_b.epoch = 999;
    let (fx, fy) = (n.vote(1, future_a), n.vote(1, future_b));
    let future_ev = if fx.encode() < fy.encode() { Evidence::Votes(fx, fy) } else { Evidence::Votes(fy, fx) };
    assert_eq!(n.build(with(vec![future_ev])).map(|_| ()), Err(ChainError::Evidence(0)));
    n.until(40);
    assert!(!n.settled(5));
    assert!(!n.settled(9));
    assert!(n.settled(6));
    assert!(n.settled(10));
}

#[test]
fn reorg_reverts_votes_evidence_and_settlement() {
    let n = Net::new(30);
    n.until(34);
    let fork = tip_pos(&n.c);
    let link = n.sample_link(14);
    let a = n.sample_link(2);
    let mut b = a;
    b.target = n.block_at_mh(4).0;
    let (x, y) = (n.vote(1, a), n.vote(1, b));
    let ev = if x.encode() < y.encode() { Evidence::Votes(x, y) } else { Evidence::Votes(y, x) };
    let aux = Aux { votes: vec![n.vote(0, link)], evidence: vec![ev.clone()], final_proof: None };
    n.step(aux.clone()).unwrap();
    assert!(!n.settled(5), "evidence in the same block forfeits seat 5 (key 1)");
    let old = n.c.tip().unwrap().0;
    assert!(!n.c.settlement(&old).unwrap().unwrap().is_empty());

    let mut p = fork;
    let k = &n.keys[n.key_of(35)];
    let mut side = Vec::new();
    for i in 0..2 {
        let m = mine_m_at(&n.c, &p.id, &p.last_m, &payee(9), 1, k);
        let slot = slot_after(&p, std::slice::from_ref(&m)) + 1;
        let mut blk = crate::testkit::raw_t(&n.c, &p, slot, vec![m], vec![]);
        if i == 0 {
            blk.aux = aux.clone();
        }
        let blk = crate::testkit::sign(blk, k);
        p = crate::testkit::advance(&p, &blk);
        side.push(blk);
    }
    for s in &side {
        n.c.accept_tblock(s, NOW).unwrap();
    }
    assert_eq!(n.c.tip().unwrap().0, side[1].id());
    assert_eq!(n.c.settlement(&old).unwrap(), None);
    assert_eq!(n.c.settlement(&Hash48([7; 48])).unwrap(), None);
    assert!(!n.settled(5));
    assert!(n.settled(6));
}

#[test]
fn select_aux_keeps_only_includable_items() {
    let n = Net::new(100);
    n.until(6);
    let link = n.sample_link(2);
    let mut off = link;
    off.target_slot = if link.target_slot > link.source_slot { link.source_slot } else { link.source_slot + 1 };
    let mut forged = n.vote(3, link);
    forged.sig = n.vote(1, link).sig;
    let outsider = VoteKeypair::from_seed(&[0x11; 32]);
    let stranger = Vote { link, key: outsider.public_key().key_id(), sig: outsider.sign_deterministic(&link.vote_msg(&n.c.params().chain_id)) };
    let votes = vec![n.vote(0, link), n.vote(0, link), n.vote(1, off), stranger, forged, n.vote(2, link)];

    let a = n.sample_link(2);
    let mut b = a;
    b.target = n.block_at_mh(4).0;
    let (x, y) = (n.vote(1, a), n.vote(1, b));
    let ev = if x.encode() < y.encode() { Evidence::Votes(x, y) } else { Evidence::Votes(y, x) };
    let mut bad = ev.clone();
    if let Evidence::Votes(_, v) = &mut bad {
        v.sig = n.vote(2, v.link).sig;
    }
    let evidence = vec![bad, ev.clone(), ev.clone()];

    let slot = tip_pos(&n.c).slot + 2;
    let weak = n.c.select_aux(slot, &[], votes.clone(), evidence.clone(), Some(n.proof(2, &[0, 1]))).unwrap();
    assert_eq!(weak.final_proof, None);
    let aux = n.c.select_aux(slot, &[], votes.clone(), evidence.clone(), Some(n.proof(2, &[0, 1, 2]))).unwrap();
    assert_eq!(aux.votes, vec![n.vote(0, link), n.vote(2, link)]);
    assert_eq!(aux.evidence, vec![ev]);
    assert_eq!(aux.final_proof, Some(n.proof(2, &[0, 1, 2])));

    let parent = tip_pos(&n.c).id;
    let before = n.c.window_room(&parent).unwrap();
    assert_eq!(before.1, n.c.params().max_block_gas);
    let blk = n.step(aux).unwrap();
    assert_eq!(blk.header.final_epochs, 3);
    let after = n.c.window_room(&blk.header.id()).unwrap();
    assert_eq!(before.0 - after.0, u64::try_from(blk.payload_bytes()).unwrap());

    let again = n.c.select_aux(tip_pos(&n.c).slot + 2, &[], votes, evidence, Some(n.proof(2, &[0, 1, 2]))).unwrap();
    assert_eq!(again, Aux::default());
}

fn ordered(a: SignedTBlock, b: SignedTBlock) -> Evidence {
    let (a, b) = ((a.header, a.leader_sig), (b.header, b.leader_sig));
    if a.0.id().as_bytes() < b.0.id().as_bytes() { Evidence::Blocks(a, b) } else { Evidence::Blocks(b, a) }
}

impl Net {
    fn step_sampling_first(&self, k: u64) {
        let t = tip_pos(&self.c);
        let i = self.key_of(t.mh + 1);
        let key = &self.keys[i];
        let first_slot = self.block_at_mh(2 * k + 1).1;
        for d in 0..1000u16 {
            let mut seed = [0x33; 32];
            seed[..2].copy_from_slice(&d.to_be_bytes());
            let to = bombyx_crypto::SpendPolicy::MlDsa65(bombyx_crypto::Keypair::from_seed(&seed).public_key().clone()).address();
            let m = mine_m_at(&self.c, &t.id, &t.last_m, &to, 0, key);
            let slot = slot_after(&t, std::slice::from_ref(&m));
            if participation_slot(&self.c.params().chain_id, &m.id(), first_slot, slot) != first_slot {
                continue;
            }
            let tpl = self.c.tblock_template(key.public_key().key_id(), slot, vec![m], vec![], Aux::default()).unwrap();
            let sig = key.sign_deterministic(&tpl.header.id());
            assert!(matches!(self.c.accept_tblock(&tpl.sign(sig), NOW).unwrap(), AcceptOutcome::NewTip { .. }));
            return;
        }
        panic!("no timestamp samples the first slot");
    }

    fn double_signed(&self, mh: u64, signer: usize) -> Evidence {
        let (id, _) = self.block_at_mh(mh);
        let blk = self.c.block(&id).unwrap().unwrap();
        let mut other = blk.clone();
        other.header.final_epochs += 1;
        ordered(crate::testkit::sign(blk, &self.keys[signer]), crate::testkit::sign(other, &self.keys[signer]))
    }
}

fn void_run(evidence: Option<(usize, u64)>, reorg: bool) -> Net {
    let n = Net::new(30);
    n.until(6);
    let mut k = 2;
    while tip_pos(&n.c).mh < 40 {
        let t = tip_pos(&n.c);
        if t.mh == 17 {
            n.step_sampling_first(8);
            continue;
        }
        let mut aux = Aux::default();
        if t.mh.is_multiple_of(2) && t.mh >= 6 && k <= 13 {
            let link = n.sample_link(k);
            aux.votes = [0, 1, 2].into_iter().filter(|&i| i != 2 || k <= 7).map(|i| n.vote(i, link)).collect();
            k += 1;
        }
        let Some((signer, at)) = evidence.filter(|e| e.1 == t.mh) else {
            n.step(aux).unwrap();
            continue;
        };
        assert_eq!(n.c.sample_slot(8).unwrap(), Some(n.block_at_mh(17).1));
        aux.evidence = vec![n.double_signed(17, signer)];
        let fork = tip_pos(&n.c);
        n.step(aux).unwrap();
        if reorg {
            let key = &n.keys[n.key_of(at + 1)];
            let mut p = fork;
            let mut side = Vec::new();
            for _ in 0..2 {
                let m = mine_m_at(&n.c, &p.id, &p.last_m, &payee(9), 1, key);
                let slot = slot_after(&p, std::slice::from_ref(&m)) + 1;
                let blk = crate::testkit::sign(crate::testkit::raw_t(&n.c, &p, slot, vec![m], vec![]), key);
                p = crate::testkit::advance(&p, &blk);
                side.push(blk);
            }
            for s in &side {
                n.c.accept_tblock(s, NOW).unwrap();
            }
            assert_eq!(n.c.tip().unwrap().0, side[1].id());
        }
    }
    n
}

#[test]
fn double_signed_sample_slot_voids_the_epoch() {
    let base = void_run(None, false);
    assert!(!base.settled(2), "key 2 voted in 6 of 10 epochs");
    assert!(base.settled(1));

    let voided = void_run(Some((1, 19)), false);
    assert!(voided.settled(2), "epoch 8 no longer counts: 6 of 9");
    assert!(!voided.settled(1), "the double signer forfeits its seats");
    assert!(voided.settled(4));

    let forged = void_run(Some((0, 19)), false);
    assert!(!forged.settled(2), "headers signed by a key that did not lead the slot void nothing");
    assert!(!forged.settled(4));

    let late = void_run(Some((1, 25)), false);
    assert!(!late.settled(2), "evidence after the inclusion window voids nothing");
    assert!(!late.settled(1));

    let reorged = void_run(Some((1, 19)), true);
    assert!(!reorged.settled(2), "disconnecting the block restores the epoch");
    assert!(reorged.settled(1));
}

#[test]
fn select_aux_takes_repeat_evidence_only_when_it_voids() {
    let n = Net::new(30);
    n.until(17);
    let t = tip_pos(&n.c);
    assert_eq!(t.mh, 17);
    n.step_sampling_first(8);
    let a = n.sample_link(2);
    let mut b = a;
    b.target = n.block_at_mh(4).0;
    let (x, y) = (n.vote(1, a), n.vote(1, b));
    let first = if x.encode() < y.encode() { Evidence::Votes(x, y) } else { Evidence::Votes(y, x) };
    n.step(Aux { evidence: vec![first], ..Aux::default() }).unwrap();
    n.step(Aux::default()).unwrap();

    let voids = n.double_signed(17, 1);
    let idle = n.double_signed(15, 1);
    assert!(n.c.evidence_useful(&voids).unwrap());
    assert!(n.c.evidence_useful(&idle).unwrap(), "inside the window it may still become a sampled slot");
    let slot = tip_pos(&n.c).slot + 2;
    let aux = n.c.select_aux(slot, &[], vec![], vec![idle.clone(), voids.clone(), voids.clone()], None).unwrap();
    assert_eq!(aux.evidence, vec![voids.clone()]);
    n.step(aux).unwrap();
    let again = n.c.select_aux(tip_pos(&n.c).slot + 2, &[], vec![], vec![voids.clone(), idle.clone()], None).unwrap();
    assert!(again.evidence.is_empty());

    n.until(26);
    assert!(!n.c.evidence_useful(&voids).unwrap());
    assert!(n.c.evidence_useful(&n.double_signed(25, 0)).unwrap(), "a first offence always counts");
}

#[test]
fn future_slot_block_evidence_is_rejected() {
    let n = Net::new(30);
    n.until(10);
    let (id, _) = n.block_at_mh(10);
    let blk = n.c.block(&id).unwrap().unwrap();
    let mut h1 = blk.clone();
    h1.header.slot = tip_pos(&n.c).slot + 10_000;
    let mut h2 = h1.clone();
    h2.header.final_epochs += 1;
    let future_ev = ordered(crate::testkit::sign(h1, &n.keys[1]), crate::testkit::sign(h2, &n.keys[1]));
    assert!(!n.c.evidence_useful(&future_ev).unwrap());
    assert_eq!(
        n.build(Aux { evidence: vec![future_ev], ..Aux::default() }).map(|_| ()),
        Err(ChainError::Evidence(0))
    );
}

#[test]
fn fresh_post_slash_equivocation_forfeits_newly_mined_seat() {
    let n = Net::new(30);
    n.until(10);
    // Slash key 1 via an early vote equivocation at mh 10.
    let a = n.sample_link(2);
    let mut b = a;
    b.target = n.block_at_mh(4).0;
    let (x, y) = (n.vote(1, a), n.vote(1, b));
    let first = if x.encode() < y.encode() { Evidence::Votes(x, y) } else { Evidence::Votes(y, x) };
    n.step(Aux { evidence: vec![first], ..Aux::default() }).unwrap();

    // Advance so key 1 mines a brand-new seat AFTER being slashed (seat at mh = 13: key_of(13) == 1).
    n.until(14);
    assert_eq!(n.key_of(13), 1);

    // Key 1 commits a fresh equivocation AFTER seat 13 was mined.
    let fresh = n.double_signed(13, 1);
    assert!(n.c.evidence_useful(&fresh).unwrap(), "fresh equivocation after a new seat must be useful");
    let slot = tip_pos(&n.c).slot + 2;
    let aux = n.c.select_aux(slot, &[], vec![], vec![fresh.clone()], None).unwrap();
    assert_eq!(aux.evidence, vec![fresh]);
    n.step(aux).unwrap();

    // Advance past settlement of seat 13 (13 + 30 = 43) and verify seat 13 is forfeited!
    n.until(44);
    assert!(!n.settled(13), "seat mined after an earlier slash must still be forfeited by fresh equivocation");
}

#[test]
fn in_epoch_vote_evidence_replay_and_historical_partvote_rejected() {
    let n = Net::new(30);
    // Advance into epoch 5 (mh = 10, epoch_len = 2, epoch 5 spans mh 10..=11, epoch_end = 12).
    n.until(10);
    let committee_5 = n.committee_id(5);
    let (tip_id, tip_e) = n.c.tip().unwrap();
    let l1 = Link { epoch: 5, committee: committee_5, source: tip_id, source_slot: tip_e.slot, target: tip_id, target_slot: tip_e.slot + 1 };
    let mut l2 = l1;
    l2.target = n.block_at_mh(4).0;
    let (v1, v2) = (n.vote(1, l1), n.vote(1, l2));
    let ev = if v1.encode() < v2.encode() { Evidence::Votes(v1, v2) } else { Evidence::Votes(v2, v1) };
    // First inclusion inside epoch 5 (at mh = 11 < epoch_end = 12) succeeds.
    n.step(Aux { evidence: vec![ev.clone()], ..Aux::default() }).unwrap();
    assert_eq!(n.c.tip().unwrap().1.mining_height, 11);
    // Replaying the EXACT same in-epoch vote evidence at mh = 12 (still within epoch_end = 12) must fail!
    assert_eq!(n.build(Aux { evidence: vec![ev], ..Aux::default() }).map(|_| ()), Err(ChainError::Evidence(0)));

    // Advance final_epochs to 3 via epoch 2 final proof so subsequent epoch summaries only vote on epoch 3,
    // NOT historical epoch 2; then verify historical epoch 2 participation hijack is rejected.
    n.step(Aux { final_proof: Some(n.proof(2, &[0, 1, 2])), ..Aux::default() }).unwrap();
    n.until(16);
    let mut stale_link = n.sample_link(6);
    stale_link.epoch = 2;
    stale_link.committee = n.committee_id(2);
    assert_eq!(
        n.build(Aux { votes: vec![n.vote(0, stale_link)], ..Aux::default() }).map(|_| ()),
        Err(ChainError::Participation { vote: 0, reason: "epoch was not voted on" })
    );
}

#[test]
fn voidable_replay_does_not_retroactively_slash_honest_blocks() {
    // Epoch 0 equivocation is slashed at mh=1 (without VOIDED because epoch==0), then the same key mines
    // an honest seat later and the SAME evidence is replayed in epoch 1..3 to void the slot:
    // voiding must NOT insert a new SLASHED record that forfeits honest post-slash blocks.
    let n = Net::new(30);
    n.until(1);
    let offender = n.key_of(1);
    let ev = n.double_signed(1, offender);
    assert_eq!(ev.offender(), n.keys[offender].public_key().key_id());
    // Slash inside epoch 0 (mh=1, epoch_len=2 => epoch 0, void_floor=None).
    n.step(Aux { evidence: vec![ev.clone()], ..Aux::default() }).unwrap();
    // Advance so the offender mines a fresh honest seat AFTER the slash and we are in epoch >= 2.
    let honest_mh = (3..12).find(|&m| n.key_of(m) == offender).unwrap();
    n.until(honest_mh + 1);
    // Replay the exact same epoch-0 evidence now that epoch >= 1 (voidable): succeeds to void slot,
    // but MUST NOT retroactively slash honest_mh.
    n.step(Aux { evidence: vec![ev], ..Aux::default() }).unwrap();
    // Advance past settlement of honest_mh (honest_mh + 30) and confirm honest seat is PAID.
    n.until(honest_mh + 31);
    assert!(n.settled(honest_mh), "void-only replay of an already-slashed offence must not retroactively slash honest seats");
}

#[test]
fn switch_to_best_on_invalid_side_root_terminates() {
    let n = Net::new(30);
    n.until(4);
    let (parent_id, parent_e) = n.c.tip().unwrap();
    // Build an execution-invalid side-chain tblock (wrong state_root) at the same height as a valid block.
    let mut bad = n.build(Aux::default()).unwrap();
    bad.header.state_root = Hash48([0xee; 48]);
    let seat_k = n.keys.iter().find(|k| k.public_key().key_id() == bad.header.leader_key).unwrap();
    let bad = crate::testkit::sign(bad, seat_k);
    // Advance main tip first so `bad` enters as an unexecuted side-chain block.
    n.step(Aux::default()).unwrap();
    n.step(Aux::default()).unwrap();
    assert_eq!(n.c.accept_tblock(&bad, NOW).unwrap(), crate::AcceptOutcome::SideChain);
    // Justifying or finalizing the invalid side-chain root must mark it invalid and return cleanly (no infinite loop).
    assert_eq!(n.c.justify(&bad.id(), parent_e.slot + 20).unwrap(), None);
    assert_eq!(n.c.finalize(&bad.id()), Err(ChainError::FinalConflict));
    assert_eq!(n.c.tindex(&parent_id).unwrap().unwrap().status, crate::Status::Valid);
}
