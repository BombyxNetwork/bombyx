#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};

use bombyx_chain::guard::VoteGuard;
use bombyx_chain::testkit;
use bombyx_chain::{Chain, MinedOutcome};
use bombyx_consensus::{ConsensusParams, DevHashWork, MEntry};
use bombyx_crypto::{Address, Keypair, SpendPolicy, VoteKeypair};
use bombyx_net::{Config, NodeHandle, Voter, start_with};

fn payee() -> Address {
    SpendPolicy::MlDsa65(Keypair::from_seed(&[7; 32]).public_key().clone()).address()
}

fn voter(p: &ConsensusParams, seed: u8) -> Voter {
    let fresh = testkit::chain_with(p.clone());
    Voter { keys: vec![VoteKeypair::from_seed(&[seed; 32])], guard: VoteGuard::open_in_memory(&fresh).unwrap() }
}

fn node(chain: Chain, connect: Vec<std::net::SocketAddr>, v: Option<Voter>) -> NodeHandle {
    start_with(chain, Config { listen: Some("127.0.0.1:0".parse().unwrap()), connect, allow_private: true, verbose: true, ..Config::default() }, v).unwrap()
}

fn wait(what: &str, secs: u64, f: impl Fn() -> bool) {
    for _ in 0..secs * 20 {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timeout waiting for {what}");
}

fn mine(n: &NodeHandle) -> MEntry {
    let t = n.mined_template(payee()).unwrap();
    let mut header = t.header;
    let cert = DevHashWork::mine(&mut header, 0, u64::MAX).unwrap();
    let e = MEntry { header, coinbase: t.coinbase, vote_pk: t.vote_pk };
    assert_eq!(n.submit_mined(e.clone(), cert).unwrap(), MinedOutcome::Accepted);
    e
}

fn tip_header(n: &NodeHandle) -> bombyx_consensus::TBlockHeader {
    let id = n.info().unwrap().tip;
    let b = n.block(bombyx_net::BlockRef::Id(id)).unwrap().unwrap();
    bombyx_consensus::TBlockHeader::read(&mut bombyx_tx::codec::Reader::new(&b.bytes)).unwrap()
}

#[test]
fn fresh_network_starts_from_genesis() {
    let p = testkit::params();
    let a = node(testkit::chain(), vec![], Some(voter(&p, 0x41)));
    let b = node(testkit::chain(), vec![a.local_addr().unwrap()], None);
    wait("connect", 30, || b.info().unwrap().peers >= 1);
    assert!(b.mined_template(payee()).is_err(), "no vote key loaded");
    let m = mine(&a);
    wait("first ledger block", 30, || a.info().unwrap().mining_height == 1 && b.info().unwrap().mining_height == 1);
    let key = VoteKeypair::from_seed(&[0x41; 32]).public_key().key_id();
    assert_eq!(m.header.vote_key, key);
    let h0 = a.info().unwrap().height;
    wait("leader keeps producing", 30, || b.info().unwrap().height >= h0 + 2);
    assert_eq!(tip_header(&b).leader_key, key);
}

#[test]
fn backup_leader_keeps_ledger_moving() {
    let p = testkit::committee_params();
    let c = testkit::chain_with(p.clone());
    for _ in 0..6 {
        testkit::extend(&c, &payee(), vec![]);
    }
    let a = node(c, vec![], Some(voter(&p, 0x42)));
    let h0 = a.info().unwrap().height;
    mine(&a);
    wait("backup block with own mined entry", 30, || a.info().unwrap().height == h0 + 1);
    let first = tip_header(&a);
    let t = Instant::now();
    wait("second backup block", 60, || a.info().unwrap().height == h0 + 2);
    let second = tip_header(&a);
    assert!(second.slot - first.slot >= p.ledger.backup_after_slots, "primary seats are offline, so backups wait {} slots", p.ledger.backup_after_slots);
    eprintln!("NETTEST backup gap {} slots in {:.1}s", second.slot - first.slot, t.elapsed().as_secs_f64());
}

#[test]
fn committee_votes_finalize_and_proof_lands_in_block() {
    let p = testkit::committee_params();
    let c = testkit::chain_with(p.clone());
    for _ in 0..6 {
        testkit::extend(&c, &payee(), vec![]);
    }
    let end2 = c.end_block_of(2).unwrap().unwrap().1.ledger_height;
    let a = node(c, vec![], Some(voter(&p, 0xa5)));
    wait("vote finality reaches the epoch 2 end block", 60, || a.info().unwrap().final_height >= end2);
    wait("final proof included", 60, || tip_header(&a).final_epochs >= 3);
}

#[test]
fn node_joining_mid_epoch_follows_vote_finality() {
    let p = testkit::committee_params();
    let c = testkit::chain_with(p.clone());
    for _ in 0..7 {
        testkit::extend(&c, &payee(), vec![]);
    }
    let a = node(c, vec![], Some(voter(&p, 0xa5)));
    let h0 = a.info().unwrap().height;
    wait("finality inside epoch 3", 90, || a.info().unwrap().final_height >= h0 + 8);
    let b = node(testkit::chain_with(p), vec![a.local_addr().unwrap()], None);
    let h1 = a.info().unwrap().height;
    wait("the late node finalizes new blocks", 30, || b.info().unwrap().final_height > h1);
    assert_eq!(a.info().unwrap().mining_height, 7);
}

#[test]
#[ignore]
fn sync_throughput() {
    let p = testkit::params();
    let c = testkit::chain_with(p.clone());
    let n = 400;
    for _ in 0..n {
        testkit::extend(&c, &payee(), vec![]);
    }
    let a = node(c, vec![], None);
    let t = Instant::now();
    let dir = std::env::temp_dir().join(format!("bombyx-sync-{}", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    let disk = Chain::open(&dir, p, Box::new(bombyx_consensus::DevHashWork)).unwrap();
    let b = node(disk, vec![a.local_addr().unwrap()], None);
    wait("sync", 600, || b.info().unwrap().height >= n);
    eprintln!("NETTEST synced {n} blocks to disk in {:.2}s", t.elapsed().as_secs_f64());
    drop(b);
    let _ = std::fs::remove_file(&dir);
}

#[test]
fn vote_larger_than_window_room_does_not_stall_the_ledger() {
    let mut p = testkit::committee_params();
    p.ledger.window_bytes = 2_000;
    let a = node(testkit::chain_with(p.clone()), vec![], Some(voter(&p, 0xb7)));
    mine(&a);
    let mut last = 0;
    for _ in 0..60 {
        let i = a.info().unwrap();
        if i.height >= 12 {
            break;
        }
        if i.height != last {
            last = i.height;
            if i.height.is_multiple_of(3) {
                mine(&a);
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(a.info().unwrap().height >= 12, "ledger stalled at height {}", a.info().unwrap().height);
}
