use bombyx_consensus::{TBLOCK_V1, TBlockHeader};
use bombyx_crypto::{Address, VoteKeypair};
use bombyx_primitives::Hash48;

use crate::guard::VoteGuard;
use crate::testkit::{chain, chain_with, committee_params, extend, mine_m_at, tip_pos, voter};

fn payee() -> Address {
    Address(bombyx_primitives::Hash32([7; 32]))
}

#[test]
fn mined_path_follows_heaviest_includable_branch() {
    let c = chain();
    for _ in 0..3 {
        extend(&c, &payee(), vec![]);
    }
    let t = tip_pos(&c);
    let m1 = mine_m_at(&c, &t.id, &t.last_m, &payee(), 0, voter()).id();
    let side = mine_m_at(&c, &t.id, &t.last_m, &payee(), 1, voter()).id();
    let m2 = mine_m_at(&c, &t.id, &m1, &payee(), 0, voter()).id();
    let stray = mine_m_at(&c, &Hash48([9; 48]), &m2, &payee(), 0, voter()).id();

    assert_eq!(c.mined_path(&t.id, &[side, m1, m2, stray]).unwrap(), vec![m1, m2]);
    assert_eq!(c.mined_path(&t.id, &[side]).unwrap(), vec![side]);
    assert_eq!(c.mined_path(&t.id, &[stray]).unwrap(), Vec::<Hash48>::new());
    assert_eq!(c.mined_path(&t.id, &[t.last_m]).unwrap(), Vec::<Hash48>::new());
    let older = c.tindex(&t.id).unwrap().unwrap().parent;
    assert_eq!(c.mined_path(&older, &[m1, m2]).unwrap(), Vec::<Hash48>::new());

    // Future-timestamped mined hijack on a frontier must be ignored by mined_path_before,
    // preserving both timely sibling branches and timely prefixes beneath a future child.
    let timely_ts = c.mindex(&m1).unwrap().unwrap().timestamp;
    let future_root = mine_m_at(&c, &t.id, &t.last_m, &payee(), 3_600, voter()).id();
    let future_child = mine_m_at(&c, &t.id, &m1, &payee(), 3_600, voter()).id();
    assert_eq!(c.mined_path_before(&t.id, &[future_root], Some(timely_ts + 10)).unwrap(), Vec::<Hash48>::new());
    assert_eq!(c.mined_path_before(&t.id, &[future_root, m1], Some(timely_ts + 10)).unwrap(), vec![m1]);
    assert_eq!(c.mined_path_before(&t.id, &[future_child], Some(timely_ts + 10)).unwrap(), vec![m1]);
}

#[test]
fn leader_keys_without_committee_are_backups() {
    let c = chain();
    extend(&c, &payee(), vec![]);
    let t = tip_pos(&c);
    let other = VoteKeypair::from_seed(&[0x31; 32]);
    let m = mine_m_at(&c, &t.id, &t.last_m, &payee(), 0, &other);
    let me = voter().public_key().key_id();
    assert_eq!(c.leader_keys(&t.id, t.slot + 1, std::slice::from_ref(&m)).unwrap(), vec![other.public_key().key_id(), me]);
    assert_eq!(c.leader_keys(&t.id, t.slot + 1, &[]).unwrap(), vec![me]);
}

#[test]
fn leader_keys_with_committee_gate_backups() {
    let c = chain_with(committee_params());
    for _ in 0..6 {
        extend(&c, &payee(), vec![]);
    }
    let t = tip_pos(&c);
    let other = VoteKeypair::from_seed(&[0x32; 32]);
    let m = mine_m_at(&c, &t.id, &t.last_m, &payee(), 0, &other);
    let me = voter().public_key().key_id();
    let gap = c.params().ledger.backup_after_slots;
    assert_eq!(c.leader_keys(&t.id, t.slot + 1, std::slice::from_ref(&m)).unwrap(), vec![me]);
    assert_eq!(c.leader_keys(&t.id, t.slot + gap, std::slice::from_ref(&m)).unwrap(), vec![me, other.public_key().key_id()]);
}

fn header(slot: u64, leader: Hash48, root: u8) -> TBlockHeader {
    TBlockHeader {
        version: TBLOCK_V1,
        chain_id: bombyx_tx::ChainId::from_network("guard-test"),
        slot,
        ledger_height: 1,
        parent: Hash48::ZERO,
        mined_root: Hash48::ZERO,
        tx_root: Hash48::ZERO,
        state_root: Hash48([root; 48]),
        leader_key: leader,
        final_epochs: 0,
        aux_root: Hash48::ZERO,
    }
}

#[test]
fn guard_signs_one_tblock_per_slot() {
    let c = chain();
    let path = std::env::temp_dir().join(format!("bombyx-guard-tblock-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let k = voter();
    let me = k.public_key().key_id();
    {
        let g = VoteGuard::open(&path, &c).unwrap();
        assert!(VoteGuard::open(&path, &c).is_err());
        let sig = g.sign_tblock(k, &header(10, me, 1)).unwrap().unwrap();
        assert!(header(10, me, 1).verify_leader(k.public_key(), &sig));
        assert_eq!(g.sign_tblock(k, &header(10, me, 1)).unwrap(), Some(sig));
        assert_eq!(g.sign_tblock(k, &header(10, me, 2)).unwrap(), None);
        assert_eq!(g.sign_tblock(k, &header(9, me, 3)).unwrap(), None);
        assert_eq!(g.sign_tblock(k, &header(11, Hash48([1; 48]), 1)).unwrap(), None);
        assert!(g.sign_tblock(k, &header(11, me, 4)).unwrap().is_some());
    }
    let g = VoteGuard::open(&path, &c).unwrap();
    assert_eq!(g.sign_tblock(k, &header(11, me, 5)).unwrap(), None);
    assert!(g.sign_tblock(k, &header(12, me, 5)).unwrap().is_some());
    drop(g);
    let _ = std::fs::remove_file(&path);
}
