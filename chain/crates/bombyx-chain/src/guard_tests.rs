use bombyx_consensus::Link;
use bombyx_crypto::VoteKeypair;
use bombyx_primitives::Hash48;

use crate::guard::VoteGuard;
use crate::testkit::{NOW, chain_with, committee_params, extend, tip_pos};
use crate::votes::VotePool;
use crate::{AcceptOutcome, Chain};

fn link(epoch: u64, source_slot: u64, target_slot: u64) -> Link {
    Link { epoch, committee: Hash48([1; 48]), source: Hash48([2; 48]), source_slot, target: Hash48([3; 48]), target_slot }
}

fn temp(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("bombyx-guard-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn signs_only_monotone_links() {
    let c = chain_with(committee_params());
    let g = VoteGuard::open_in_memory(&c).unwrap();
    assert_eq!(g.min_epoch(), 1);
    let k = VoteKeypair::from_seed(&[1; 32]);
    let a = g.sign(&k, &c, link(2, 0, 10)).unwrap().unwrap();
    assert!(a.verify(&c.params().chain_id, k.public_key()));
    assert_eq!(g.sign(&k, &c, link(2, 0, 10)).unwrap(), Some(a.clone()));
    assert_eq!(g.sign(&k, &c, Link { target: Hash48([4; 48]), ..link(2, 0, 10) }).unwrap(), None);
    assert_eq!(g.sign(&k, &c, link(2, 0, 9)).unwrap(), None);
    assert_eq!(g.sign(&k, &c, link(2, 1, 1)).unwrap(), None);
    assert!(g.sign(&k, &c, link(2, 5, 12)).unwrap().is_some());
    assert_eq!(g.sign(&k, &c, link(2, 3, 13)).unwrap(), None);
    assert!(g.sign(&k, &c, link(2, 5, 13)).unwrap().is_some());
    assert!(g.sign(&k, &c, link(3, 0, 11)).unwrap().is_some());
    assert_eq!(g.sign(&k, &c, link(0, 0, 50)).unwrap(), None);
    let other = VoteKeypair::from_seed(&[2; 32]);
    assert!(g.sign(&other, &c, link(2, 0, 10)).unwrap().is_some());
    assert_eq!(g.signed_at(&k.public_key().key_id(), 10).unwrap(), Some(a));
    assert_eq!(g.signed_at(&k.public_key().key_id(), 11).unwrap().unwrap().link, link(3, 0, 11));
    assert_eq!(g.signed_at(&k.public_key().key_id(), 14).unwrap(), None);
}

#[test]
fn records_survive_restart_and_old_signatures_expire() {
    let c = chain_with(committee_params());
    let k = VoteKeypair::from_seed(&[1; 32]);
    let path = temp("restart");
    {
        let g = VoteGuard::open(&path, &c).unwrap();
        assert!(g.sign(&k, &c, link(2, 4, 10)).unwrap().is_some());
    }
    for _ in 0..6 {
        extend(&c, &crate::testkit::voter().public_key().key_id().as_bytes()[..32].try_into().map(|b| bombyx_crypto::Address(bombyx_primitives::Hash32(b))).unwrap(), vec![]);
    }
    let g = VoteGuard::open(&path, &c).unwrap();
    assert_eq!(g.min_epoch(), 1);
    assert_eq!(g.sign(&k, &c, link(2, 4, 10)).unwrap().map(|v| v.link), Some(link(2, 4, 10)));
    assert_eq!(g.sign(&k, &c, link(2, 0, 11)).unwrap(), None);
    let far = 10 + crate::guard::RETAIN_SECS / c.params().ledger.slot_secs + 1;
    assert!(g.sign(&k, &c, link(2, 4, far)).unwrap().is_some());
    assert_eq!(g.signed_at(&k.public_key().key_id(), 10).unwrap(), None);
    drop(g);
    std::fs::remove_file(&path).unwrap();

    let fresh = VoteGuard::open_in_memory(&c).unwrap();
    assert_eq!(fresh.min_epoch(), tip_pos(&c).mh / c.params().ledger.epoch_len + 1);
    assert_eq!(fresh.sign(&k, &c, link(3, 0, 10)).unwrap(), None);
    assert!(fresh.sign(&k, &c, link(4, 0, 10)).unwrap().is_some());
}

struct Net {
    c: Chain,
    keys: Vec<VoteKeypair>,
}

impl Net {
    fn new() -> Self {
        let c = Chain::open_in_memory(committee_params(), Box::new(bombyx_consensus::DevHashWork)).unwrap();
        Self { c, keys: (0..4u8).map(|i| VoteKeypair::from_seed(&[0x70 + i; 32])).collect() }
    }

    fn until(&self, mh: u64) {
        while tip_pos(&self.c).mh < mh {
            let t = tip_pos(&self.c);
            let i = usize::try_from((t.mh + 1) % 4).unwrap();
            let k = &self.keys[i];
            let payee = bombyx_crypto::SpendPolicy::MlDsa65(bombyx_crypto::Keypair::from_seed(&[7; 32]).public_key().clone()).address();
            let m = crate::testkit::mine_m_at(&self.c, &t.id, &t.last_m, &payee, 0, k);
            let slot = crate::testkit::slot_after(&t, std::slice::from_ref(&m));
            let tpl = self.c.tblock_template(k.public_key().key_id(), slot, vec![m], vec![], bombyx_consensus::Aux::default()).unwrap();
            let sig = k.sign_deterministic(&tpl.header.id());
            assert!(matches!(self.c.accept_tblock(&tpl.sign(sig), NOW).unwrap(), AcceptOutcome::NewTip { .. }));
        }
    }

    fn now(&self, slot: u64) -> u64 {
        self.c.params().genesis_timestamp + self.c.params().ledger.slot_secs * slot
    }
}

#[test]
fn own_votes_finalize_and_feed_participation() {
    let n = Net::new();
    let guard = VoteGuard::open_in_memory(&n.c).unwrap();
    let pool = VotePool::new();
    n.until(6);
    let end_slot = tip_pos(&n.c).slot;
    let end = tip_pos(&n.c).id;
    let s = end_slot + 1;
    let first = pool.cast(&n.c, &guard, &n.keys, n.now(s)).unwrap();
    assert_eq!(first.len(), 4);
    assert!(pool.cast(&n.c, &guard, &n.keys, n.now(s)).unwrap().is_empty());
    assert!(pool.is_justified(2, &end, s).unwrap());
    assert_eq!(pool.cast(&n.c, &guard, &n.keys[..1], n.now(s + 1)).unwrap().len(), 1);
    assert_eq!(n.c.final_block().unwrap().0, n.c.genesis_id());
    assert_eq!(pool.cast(&n.c, &guard, &n.keys[1..], n.now(s + 1)).unwrap().len(), 3);
    assert_eq!(n.c.final_block().unwrap().0, end);
    assert_eq!(n.c.final_proof(2).unwrap().unwrap().sigs.len(), 3);
    assert!(pool.cast(&n.c, &guard, &n.keys, n.now(s + 2)).unwrap().is_empty());

    let t = n.c.sample_slot(2).unwrap().unwrap();
    let (_, lh5) = n.c.mined_at(5).unwrap().unwrap();
    let first_slot = n.c.tindex(&n.c.active_id(lh5).unwrap().unwrap()).unwrap().unwrap().slot;
    assert!((first_slot..=end_slot).contains(&t));
    assert!(VotePool::participation(&n.c, &guard, &n.keys, 2).unwrap().is_empty());
    let l = Link { epoch: 3, committee: Hash48([1; 48]), source: end, source_slot: t - 1, target: end, target_slot: t };
    let fresh = VoteGuard::open_in_memory(&chain_with(committee_params())).unwrap();
    let v = fresh.sign(&n.keys[2], &n.c, l).unwrap().unwrap();
    assert_eq!(VotePool::participation(&n.c, &fresh, &n.keys, 2).unwrap(), vec![v]);
    assert!(VotePool::participation(&n.c, &fresh, &n.keys, 3).unwrap().is_empty());
}
