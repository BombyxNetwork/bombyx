#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bombyx_chain::guard::VoteGuard;
use bombyx_chain::testkit::{self, advance, mine_m_at, raw_t, sign, slot_after, tip_pos};
use bombyx_chain::{AcceptOutcome, Chain, MinedOutcome};
use bombyx_consensus::{ConsensusParams, DevHashWork, MEntry};
use bombyx_crypto::{Address, Keypair, SpendPolicy, VoteKeypair};
use bombyx_net::{Config, NodeHandle, Voter, start, start_with};

fn unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn payee(seed: u8) -> Address {
    SpendPolicy::MlDsa65(Keypair::from_seed(&[seed; 32]).public_key().clone()).address()
}

fn wait(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    for _ in 0..secs * 20 {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timeout waiting for {what}");
}

fn node(chain: Chain, connect: Vec<SocketAddr>, voter: Option<Voter>) -> NodeHandle {
    let cfg = Config {
        listen: Some("127.0.0.1:0".parse().unwrap()),
        connect,
        allow_private: true,
        verbose: true,
        ..Config::default()
    };
    match voter {
        Some(v) => start_with(chain, cfg, Some(v)).unwrap(),
        None => start(chain, cfg).unwrap(),
    }
}

fn mine_on(n: &NodeHandle, addr: Address) -> MEntry {
    let t = n.mined_template(addr).unwrap();
    let mut header = t.header;
    let cert = DevHashWork::mine(&mut header, 0, u64::MAX).unwrap();
    let e = MEntry { header, coinbase: t.coinbase, vote_pk: t.vote_pk };
    assert_eq!(n.submit_mined(e.clone(), cert).unwrap(), MinedOutcome::Accepted);
    e
}

/// Rapid burst of garbage and stalled raw TCP connections must not starve ML-KEM
/// handshakes or prevent an honest peer from connecting and syncing.
#[test]
fn p2p_handshake_garbage_flood_does_not_starve_honest_peer() {
    let p = ConsensusParams { genesis_timestamp: unix() - 20_000, ..testkit::params() };
    let c = testkit::chain_with(p.clone());
    for _ in 0..5 {
        testkit::extend(&c, &payee(9), vec![]);
    }
    let a = node(c, vec![], None);
    let target = a.local_addr().unwrap();

    // Open 24 abusive raw TCP connections: half send truncated/garbage ML-KEM bytes and drop,
    // half send partial bytes and stall without completing the handshake.
    let mut stalled = Vec::new();
    for i in 0..24u8 {
        if let Ok(mut s) = TcpStream::connect(target) {
            let _ = s.set_nodelay(true);
            if i % 2 == 0 {
                let _ = s.write_all(&[i ^ 0x5a; 37]);
            } else {
                let _ = s.write_all(&[i ^ 0xa5; 12]);
                stalled.push(s);
            }
        }
    }

    // Honest peer connects right behind the flood and must sync cleanly.
    let b = node(testkit::chain_with(p), vec![target], None);
    wait("honest peer connects and syncs through handshake flood", 20, || {
        let bi = b.info().unwrap();
        let ai = a.info().unwrap();
        bi.peers >= 1 && bi.height == 5 && bi.tip == ai.tip
    });
    drop(stalled);
}

/// A mined block stamped far in the future (within max_future_secs, beyond max_mined_ahead_secs)
/// must not hijack `mined_template` or stall honest block production.
#[test]
fn future_timestamp_mined_hijack_ignored_during_production() {
    let now = unix();
    let p = ConsensusParams { genesis_timestamp: now - 10_000, ..testkit::params() };
    let c = testkit::chain_with(p.clone());
    let vk = VoteKeypair::from_seed(&[0x41; 32]);
    let guard = VoteGuard::open_in_memory(&c).unwrap();
    let a = node(c, vec![], Some(Voter { keys: vec![vk], guard }));

    // Mine 1 timely block so the producer enters the committee and reaches mining_height == 1.
    let m1 = mine_on(&a, payee(1));
    wait("first timely mined block included", 25, || a.info().unwrap().mining_height == 1);

    // Craft a mined block extending m1 with a timestamp 1 hour in the future (valid under
    // max_future_secs = 7200, but far past max_mined_ahead_secs).
    let future_tpl = a.mined_template(payee(2)).unwrap();
    assert_eq!(future_tpl.header.parent, m1.id());
    let mut future_header = future_tpl.header;
    future_header.timestamp = now + 3_600;
    let future_cert = DevHashWork::mine(&mut future_header, 0, u64::MAX).unwrap();
    let future_entry = MEntry { header: future_header, coinbase: future_tpl.coinbase, vote_pk: future_tpl.vote_pk };
    let outcome = a.submit_mined(future_entry.clone(), future_cert).unwrap();
    assert_eq!(outcome, MinedOutcome::Accepted, "future-timestamped block within max_future_secs is stored in frontier");

    // Honest template must ignore the future-timestamped hijack and keep building on m1.
    let honest_tpl = a.mined_template(payee(3)).unwrap();
    assert_eq!(honest_tpl.header.parent, m1.id(), "mined_template must not build on future-timestamped hijack");
    assert_ne!(honest_tpl.header.parent, future_entry.id());

    // Mining a timely block on top of m1 must still advance mining_height to 2 cleanly.
    let _m2 = mine_on(&a, payee(3));
    wait("producer advances past future-timestamped hijack", 25, || a.info().unwrap().mining_height == 2);
}

/// An attacker flooding empty side tblocks (> MAX_EMPTY_SIDE_PER_KEY) must not prevent
/// a victim node from syncing and reorging to a deeper (> 64 empty + mined) honest branch over P2P.
#[test]
fn side_block_flood_and_deep_honest_reorg_over_network() {
    let p = ConsensusParams { genesis_timestamp: unix() - 40_000, ..testkit::committee_params() };
    let seed_chain = testkit::chain_with(p.clone());
    let prod_a = VoteKeypair::from_seed(&[0xE1; 32]);
    let prod_b = VoteKeypair::from_seed(&[0xE2; 32]);
    let attacker = VoteKeypair::from_seed(&[0xE3; 32]);
    let prod_d = VoteKeypair::from_seed(&[0xE4; 32]);
    let keys = [&prod_a, &prod_b, &attacker, &prod_d];

    // Establish 4-seat committee over 8 mined blocks.
    let mut common_mined = Vec::new();
    let mut common_tblocks = Vec::new();
    for h in 0..8usize {
        let pos = tip_pos(&seed_chain);
        let k = keys[h % 4];
        let m = mine_m_at(&seed_chain, &pos.id, &pos.last_m, &payee(10), 0, k);
        let cert = seed_chain.mined(&m.id()).unwrap().unwrap().1;
        let s = slot_after(&pos, std::slice::from_ref(&m));
        let b = sign(raw_t(&seed_chain, &pos, s, vec![m.clone()], vec![]), k);
        assert!(matches!(seed_chain.accept_tblock(&b, testkit::NOW).unwrap(), AcceptOutcome::NewTip { .. }));
        common_mined.push((m, cert));
        common_tblocks.push(b);
    }
    let fork_pos = tip_pos(&seed_chain);

    // Clone helper to replay the common prefix cleanly.
    let replay_prefix = || {
        let c = testkit::chain_with(p.clone());
        for (m, cert) in &common_mined {
            c.accept_mined(m, cert, testkit::NOW).unwrap();
        }
        for b in &common_tblocks {
            assert!(matches!(c.accept_tblock(b, testkit::NOW).unwrap(), AcceptOutcome::NewTip { .. }));
        }
        c
    };

    // Victim active branch: 1 mined + 6 empty blocks from prod_a.
    let victim_chain = replay_prefix();
    let m_a = mine_m_at(&victim_chain, &fork_pos.id, &fork_pos.last_m, &payee(11), 0, &prod_a);
    let s_a = slot_after(&fork_pos, std::slice::from_ref(&m_a));
    let b_a0 = sign(raw_t(&victim_chain, &fork_pos, s_a, vec![m_a], vec![]), &prod_a);
    assert!(matches!(victim_chain.accept_tblock(&b_a0, testkit::NOW).unwrap(), AcceptOutcome::NewTip { .. }));
    let mut pos_a = advance(&fork_pos, &b_a0);
    let key_a = prod_a.public_key().key_id();
    for _ in 0..6 {
        let mut s = pos_a.slot + 1;
        while !victim_chain.leader_keys(&pos_a.id, s, &[]).unwrap().contains(&key_a) {
            s += 1;
        }
        let b = sign(raw_t(&victim_chain, &pos_a, s, vec![], vec![]), &prod_a);
        assert!(matches!(victim_chain.accept_tblock(&b, testkit::NOW).unwrap(), AcceptOutcome::NewTip { .. }));
        pos_a = advance(&pos_a, &b);
    }

    // Honest competing branch (> 64 empty blocks + 2 mined blocks, overtaking active work).
    let honest_chain = replay_prefix();
    let mut pos_b = fork_pos;
    let key_b = prod_b.public_key().key_id();
    for _ in 0..70 {
        let mut s = pos_b.slot + 1;
        while !honest_chain.leader_keys(&pos_b.id, s, &[]).unwrap().contains(&key_b) {
            s += 1;
        }
        let b = sign(raw_t(&honest_chain, &pos_b, s, vec![], vec![]), &prod_b);
        assert!(matches!(honest_chain.accept_tblock(&b, testkit::NOW).unwrap(), AcceptOutcome::NewTip { .. }));
        pos_b = advance(&pos_b, &b);
    }
    for step in 0..2u64 {
        let m = mine_m_at(&honest_chain, &pos_b.id, &pos_b.last_m, &payee(12), 10 + step, &prod_b);
        let s = slot_after(&pos_b, std::slice::from_ref(&m)) + p.ledger.backup_after_slots;
        let b = sign(raw_t(&honest_chain, &pos_b, s, vec![m], vec![]), &prod_b);
        assert!(matches!(honest_chain.accept_tblock(&b, testkit::NOW).unwrap(), AcceptOutcome::NewTip { .. }));
        pos_b = advance(&pos_b, &b);
    }
    let honest_tip = honest_chain.tip().unwrap().0;

    // Build 75 attacker empty side blocks fanning out off fork_pos (> MAX_EMPTY_SIDE_PER_KEY = 64).
    let atk_key = attacker.public_key().key_id();
    let mut atk_blocks = Vec::with_capacity(75);
    let mut s_atk = fork_pos.slot + 1;
    while atk_blocks.len() < 75 {
        if victim_chain.leader_keys(&fork_pos.id, s_atk, &[]).unwrap().contains(&atk_key) {
            atk_blocks.push(sign(raw_t(&victim_chain, &fork_pos, s_atk, vec![], vec![]), &attacker));
        }
        s_atk += 1;
    }

    let victim = node(victim_chain, vec![], None);
    for b in atk_blocks {
        let _ = victim.submit_tblock(b);
    }
    assert_ne!(victim.info().unwrap().tip, honest_tip);

    // Connect honest peer over P2P: victim must reorg cleanly to the 72-block honest branch.
    let honest_peer = node(honest_chain, vec![victim.local_addr().unwrap()], None);
    wait("victim reorgs to deeper honest branch over P2P despite side-block flood", 30, || {
        victim.info().unwrap().tip == honest_tip && honest_peer.info().unwrap().peers >= 1
    });
}
