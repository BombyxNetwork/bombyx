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

#[test]
fn expiring_order_tx_in_mempool_does_not_stall_block_production() {
    use bombyx_primitives::{ATOMS_PER_BOMX, Amount, Hash48};
    use bombyx_tx::order::{avail_msg, batch_msg, deliver_msg, order_id};
    use bombyx_tx::{
        BatchAuth, BondLock, EscrowLock, Lock, OrderAction, OrderTerms, OutPoint, Pending, Transaction, TxOut, authorize,
        build_signed_transfer,
    };

    let p = testkit::params();
    let c = testkit::chain_with(p.clone());
    let cust = Keypair::from_seed(&[21; 32]);
    let prov = Keypair::from_seed(&[22; 32]);
    let gw = Keypair::from_seed(&[23; 32]);
    let arb = Keypair::from_seed(&[24; 32]);
    let addr_of = |k: &Keypair| SpendPolicy::MlDsa65(k.public_key().clone()).address();
    let bomx = |n: u64| Amount::from_atoms(n * ATOMS_PER_BOMX).unwrap();

    // Fund customer and provider, then mature their coinbases.
    testkit::extend(&c, &addr_of(&cust), vec![]);
    testkit::extend(&c, &addr_of(&prov), vec![]);
    for _ in 0..p.coinbase_maturity + 1 {
        testkit::extend(&c, &payee(), vec![]);
    }
    let mh = c.tip().unwrap().1.mining_height;
    let (cop, cout) = c.spendable(&addr_of(&cust), mh).unwrap().into_iter().map(|(op, e)| (op, e.out)).next().unwrap();
    let (pop, pout) = c.spendable(&addr_of(&prov), mh).unwrap().into_iter().map(|(op, e)| (op, e.out)).next().unwrap();
    let terms = OrderTerms {
        customer: addr_of(&cust),
        provider: addr_of(&prov),
        gateway: addr_of(&gw),
        arbitrator: addr_of(&arb),
        budget: bomx(5),
        bond_required: bomx(2),
        dispute_deposit: bomx(1),
        max_penalty: bomx(1),
        challenge_blocks: 5,
        review_blocks: 3,
        arb_blocks: 4,
    };
    let oid = order_id(&terms, &cop);
    let esc = EscrowLock {
        order_id: oid,
        terms,
        settled: Amount::ZERO,
        seq: 0,
        penalty: Amount::ZERO,
        closing: None,
        pending: None,
    };
    let chain_id = c.params().chain_id;
    let open = build_signed_transfer(
        &chain_id,
        &[(cop, cout.clone(), &cust), (pop, pout.clone(), &prov)],
        vec![
            TxOut { value: terms.budget, lock: Lock::escrow(esc) },
            TxOut { value: bomx(2), lock: Lock::Bond(BondLock { provider: terms.provider, order: Some(oid) }) },
            TxOut::pay(cout.value.checked_sub(bomx(5)).unwrap(), addr_of(&cust)),
            TxOut::pay(pout.value.checked_sub(bomx(2)).unwrap(), addr_of(&prov)),
        ],
    )
    .unwrap();
    let escrow_in = OutPoint { txid: open.txid(), index: 0 };
    testkit::extend(&c, &payee(), vec![open]);

    let mh0 = c.tip().unwrap().1.mining_height;
    let a = node(c, vec![], Some(voter(&p, 0x43)));
    // Submit a 0-fee Deliver order tx valid at mh0, expired at mh0 + 1, together with a new mined block at mh0 + 1.
    let (seq, price, input, result) = (1, bomx(1), Hash48([1; 48]), Hash48([0xEE; 48]));
    let batch = BatchAuth {
        seq,
        cumulative: price,
        price,
        deliver_by: mh0,
        input_commitment: input,
        auth: authorize(&cust, &batch_msg(&chain_id, &oid, seq, price, price, mh0, &input)).unwrap(),
    };
    let gateway = authorize(&gw, &avail_msg(&chain_id, &oid, seq, &result)).unwrap();
    let provider = authorize(&prov, &deliver_msg(&chain_id, &oid, seq, price, price, mh0, &input, &result, None)).unwrap();
    let pending = Pending {
        seq,
        cumulative: price,
        price,
        input_commitment: input,
        result_commitment: result,
        review_deadline: mh0 + bombyx_orders::ANCHOR_WINDOW_BLOCKS + 3,
        arb_deadline: None,
    };
    let deliver = Transaction::Order {
        escrow_in,
        bond_in: None,
        action: OrderAction::Deliver { batch, result_commitment: result, gateway, provider, receipt: None, anchor: mh0 },
        funding: vec![],
        outputs: vec![TxOut { value: terms.budget, lock: Lock::escrow(EscrowLock { pending: Some(pending), ..esc }) }],
    };
    a.submit_tx(deliver).unwrap();
    assert_eq!(a.info().unwrap().mempool_txs, 1);

    // Queue a mined block advancing mining_height to mh0 + 1; the producer must drop the expired Deliver tx
    // instead of stalling block production.
    mine(&a);
    wait("producer advances mining_height and drops expired order tx", 30, || {
        let info = a.info().unwrap();
        info.mining_height == mh0 + 1 && info.mempool_txs == 0
    });
}
