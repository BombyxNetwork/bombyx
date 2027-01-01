use bombyx_consensus::{Aux, DevHashWork, MEntry, SignedTBlock, WorkError, seat_fees_txid};
use bombyx_crypto::{Address, Keypair, SpendPolicy, VoteKeypair};
use bombyx_primitives::{Amount, Hash32, Hash48, block_reward};
use bombyx_tx::{OutPoint, Transaction, TxOut, build_signed_transfer};

use crate::testkit::{NOW, Pos, advance, chain, chain_with, committee_params, extend, mine_m, mine_m_at, mined_time, next_t, params, pos, raw_t, resign, side_branch, slot_after, tip_pos, voter};
use crate::{AcceptOutcome, Chain, ChainError, MinedOutcome, Status};

fn kp(i: u8) -> Keypair {
    Keypair::from_seed(&[i; 32])
}

fn addr(k: &Keypair) -> Address {
    SpendPolicy::MlDsa65(k.public_key().clone()).address()
}

fn amt(a: u64) -> Amount {
    Amount::from_atoms(a).unwrap()
}

fn mh(c: &Chain) -> u64 {
    c.tip().unwrap().1.mining_height
}

fn template_and_injected(c: &Chain, payee: &Address, tx: Transaction) -> (ChainError, SignedTBlock) {
    let m = mine_m(c, payee);
    let err = next_t(c, vec![m.clone()], vec![tx.clone()]).unwrap_err();
    let mut b = next_t(c, vec![m], vec![]).unwrap();
    b.txs.push(tx);
    (err, resign(b))
}

fn balance(c: &Chain, a: &Address) -> u64 {
    c.utxos_for(a).unwrap().iter().map(|(_, e)| e.out.value.atoms()).sum()
}

fn pay(c: &Chain, from: &Keypair, to: &Address, amount: u64, fee: u64) -> Transaction {
    let (op, e) = c.spendable(&addr(from), mh(c) + 1).unwrap()[0].clone();
    let spent = e.out.clone();
    let change = e.out.value.atoms() - amount - fee;
    build_signed_transfer(&c.params().chain_id, &[(op, spent, from)], vec![TxOut::pay(amt(amount), *to), TxOut::pay(amt(change), addr(from))]).unwrap()
}

fn relay(from: &Chain, to: &Chain, b: &SignedTBlock) -> Result<AcceptOutcome, ChainError> {
    for m in &b.mined {
        let (e, cert) = from.mined(&m.id()).unwrap().unwrap();
        to.accept_mined(&e, &cert, NOW).unwrap();
    }
    to.accept_tblock(b, NOW)
}

fn funded(c: &Chain, a: &Keypair, m: &Keypair) {
    extend(c, &addr(a), vec![]);
    for _ in 0..100 {
        extend(c, &addr(m), vec![]);
    }
}

#[test]
fn mine_mature_transfer_and_double_spend() {
    let c = chain();
    let (a, b, m) = (kp(1), kp(2), kp(3));
    funded(&c, &a, &m);
    assert_eq!(mh(&c), 101);
    assert_eq!(c.tip().unwrap().1.ledger_height, 101);
    assert_eq!(balance(&c, &addr(&a)), block_reward(1).atoms());

    let tx = pay(&c, &a, &addr(&b), 300_000_000, 10_000);
    let blk = extend(&c, &addr(&m), vec![tx.clone()]);
    assert_eq!(balance(&c, &addr(&b)), 300_000_000);
    assert_eq!(balance(&c, &addr(&a)), block_reward(1).atoms() - 300_000_000 - 10_000);
    assert_eq!(c.tindex(&blk.id()).unwrap().unwrap().fees, 10_000);
    assert_eq!(c.tx_location(&tx.txid()).unwrap(), Some((102, 1)));
    assert_eq!(c.tx_location(&blk.mined[0].coinbase.txid()).unwrap(), Some((102, 0)));

    let (_, again) = template_and_injected(&c, &addr(&m), tx);
    assert!(matches!(c.accept_tblock(&again, NOW), Err(ChainError::MissingInput { tx: 1, .. })));
    assert_eq!(mh(&c), 102);
}

#[test]
fn coinbase_output_appears_only_at_settlement() {
    let c = chain();
    let (a, m) = (kp(1), kp(3));
    let first = extend(&c, &addr(&a), vec![]);
    for _ in 0..98 {
        extend(&c, &addr(&m), vec![]);
    }
    let cb = &first.mined[0].coinbase;
    let op = OutPoint { txid: cb.txid(), index: 0 };
    assert!(c.utxo(&op).unwrap().is_none());
    let tx = build_signed_transfer(&c.params().chain_id, &[(op, cb.outputs()[0].clone(), &a)], vec![TxOut::pay(amt(1), addr(&a))]).unwrap();
    let (err, b) = template_and_injected(&c, &addr(&m), tx.clone());
    assert_eq!(err, ChainError::MissingInput { tx: 1, input: op });
    assert_eq!(c.accept_tblock(&b, NOW), Err(ChainError::MissingInput { tx: 1, input: op }));
    extend(&c, &addr(&m), vec![]);
    assert_eq!(mh(&c), 100);
    assert!(c.utxo(&op).unwrap().is_none());
    extend(&c, &addr(&m), vec![tx]);
    assert!(c.utxo(&op).unwrap().is_none());
    assert_eq!(balance(&c, &addr(&a)), 1);
}

#[test]
fn signature_from_wrong_key_rejected() {
    let c = chain();
    let (a, eve, m) = (kp(1), kp(9), kp(3));
    funded(&c, &a, &m);
    let (op, e) = c.utxos_for(&addr(&a)).unwrap()[0].clone();
    let tx = build_signed_transfer(&c.params().chain_id, &[(op, e.out.clone(), &eve)], vec![TxOut::pay(amt(1), addr(&eve))]).unwrap();
    let (err, b) = template_and_injected(&c, &addr(&m), tx);
    assert_eq!(err, ChainError::AddressMismatch { tx: 1, input: 0 });
    assert_eq!(c.accept_tblock(&b, NOW), Err(ChainError::AddressMismatch { tx: 1, input: 0 }));

    let other = bombyx_tx::ChainId::from_network("other");
    let tx = build_signed_transfer(&other, &[(op, e.out, &a)], vec![TxOut::pay(amt(1), addr(&a))]).unwrap();
    let (err, b) = template_and_injected(&c, &addr(&m), tx);
    assert_eq!(err, ChainError::BadSignature { tx: 1, input: 0 });
    assert_eq!(c.accept_tblock(&b, NOW), Err(ChainError::BadSignature { tx: 1, input: 0 }));
}

fn m_template(c: &Chain, payee: &Address) -> (bombyx_consensus::Header, Transaction) {
    let t = tip_pos(c);
    c.mined_template(&t.id, &t.last_m, *payee, voter().public_key().key_id(), mined_time(c, t.mh + 1)).unwrap()
}

fn m_entry(mut header: bombyx_consensus::Header, coinbase: Transaction) -> (MEntry, bombyx_consensus::Certificate) {
    header.tx_root = bombyx_consensus::tx_root(std::slice::from_ref(&coinbase));
    let cert = DevHashWork::mine(&mut header, 0, u64::MAX).unwrap();
    (MEntry { header, coinbase, vote_pk: voter().public_key().clone() }, cert)
}

#[test]
fn mined_coinbase_must_equal_reward() {
    let c = chain();
    let m = addr(&kp(3));
    for delta in [1i64, -1] {
        let (h, _) = m_template(&c, &m);
        let v = block_reward(1).atoms().checked_add_signed(delta).unwrap();
        let (e, cert) = m_entry(h, Transaction::Coinbase { height: 1, outputs: vec![TxOut::pay(amt(v), m)] });
        assert_eq!(c.accept_mined(&e, &cert, NOW), Err(ChainError::CoinbaseAmount));
        assert!(c.mindex(&e.id()).unwrap().is_none());
    }
    let (h, cb) = m_template(&c, &m);
    let (e, cert) = m_entry(h, cb);
    assert_eq!(c.accept_mined(&e, &cert, NOW), Ok(MinedOutcome::Accepted));
    assert_eq!(c.accept_mined(&e, &cert, NOW), Ok(MinedOutcome::AlreadyKnown));
    let (got, got_cert) = c.mined(&e.id()).unwrap().unwrap();
    assert_eq!((got, got_cert), (e.clone(), cert));
    assert_eq!(c.vote_pk(&e.header.vote_key).unwrap().as_ref(), Some(&e.vote_pk));
    assert_eq!(mh(&c), 0, "accepting a mined block does not move the ledger");
}

#[test]
fn mined_header_context_rules() {
    let c = chain();
    let m = addr(&kp(3));
    let p = c.params().clone();
    let (mut h, cb) = m_template(&c, &m);
    h.target >>= 1;
    let (e, cert) = m_entry(h, cb.clone());
    assert_eq!(c.accept_mined(&e, &cert, NOW), Err(ChainError::Target));

    let (mut h, _) = m_template(&c, &m);
    h.timestamp = p.genesis_timestamp;
    let (e, cert) = m_entry(h, cb.clone());
    assert_eq!(c.accept_mined(&e, &cert, NOW), Err(ChainError::TimeTooOld));

    let (h, _) = m_template(&c, &m);
    let (e, cert) = m_entry(h, cb.clone());
    assert_eq!(c.accept_mined(&e, &cert, p.genesis_timestamp - 3 * 3600), Err(ChainError::TimeTooNew));

    let (mut h, _) = m_template(&c, &m);
    h.parent = Hash48([1; 48]);
    let (e, cert) = m_entry(h, cb.clone());
    assert_eq!(c.accept_mined(&e, &cert, NOW), Err(ChainError::UnknownParent));

    let (mut h, _) = m_template(&c, &m);
    h.state_root = Hash48([2; 48]);
    let (e, cert) = m_entry(h, cb.clone());
    assert_eq!(c.accept_mined(&e, &cert, NOW), Err(ChainError::StateRoot));

    let (h, _) = m_template(&c, &m);
    let (mut e, cert) = m_entry(h, cb);
    e.vote_pk = VoteKeypair::from_seed(&[9; 32]).public_key().clone();
    assert_eq!(c.accept_mined(&e, &cert, NOW), Err(ChainError::MinedContent(0)));
}

#[test]
fn bad_certificate_does_not_poison_block_id() {
    let c = chain();
    let (h, cb) = m_template(&c, &addr(&kp(3)));
    let (e, good) = m_entry(h, cb);
    let mut bad = good.clone();
    bad.proof[0] ^= 1;
    let err = c.accept_mined(&e, &bad, NOW).unwrap_err();
    assert_eq!(err, ChainError::Block(bombyx_consensus::BlockError::Work(WorkError::Statement)));
    assert_eq!(c.accept_mined(&e, &good, NOW), Ok(MinedOutcome::Accepted));
}

struct CountingWork(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl bombyx_consensus::WorkVerifier for CountingWork {
    fn verify_bound(&self, header: &bombyx_consensus::Header, cert: &bombyx_consensus::Certificate, bound: bombyx_primitives::Target) -> Result<(), WorkError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        DevHashWork.verify_bound(header, cert, bound)
    }
}

#[test]
fn repeated_bad_block_is_verified_once() {
    let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = Chain::open_in_memory(params(), Box::new(CountingWork(n.clone()))).unwrap();
    let (h, cb) = m_template(&c, &addr(&kp(3)));
    let (e, good) = m_entry(h, cb);
    let mut bad = good.clone();
    bad.proof[0] ^= 1;
    let first = c.accept_mined(&e, &bad, NOW).unwrap_err();
    for _ in 0..100 {
        assert_eq!(c.accept_mined(&e, &bad, NOW), Err(first.clone()));
    }
    assert_eq!(n.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(c.accept_mined(&e, &good, NOW), Ok(MinedOutcome::Accepted));
    assert_eq!(n.load(std::sync::atomic::Ordering::Relaxed), 2);
}

#[test]
fn reorg_to_heavier_branch_restores_utxos() {
    let c = chain();
    let (a, b, m) = (kp(1), kp(2), kp(3));
    funded(&c, &a, &m);
    let fork = c.tip().unwrap().0;
    let tx = pay(&c, &a, &addr(&b), 500_000_000, 0);
    let main1 = extend(&c, &addr(&m), vec![tx]);
    assert_eq!(balance(&c, &addr(&b)), 500_000_000);

    let side = side_branch(&c, &fork, 2, &addr(&kp(4)));
    assert_eq!(c.accept_tblock(&side[0], NOW), Ok(AcceptOutcome::SideChain));
    assert_eq!(c.accept_tblock(&side[1], NOW), Ok(AcceptOutcome::NewTip { disconnected: 1 }));

    assert_eq!(balance(&c, &addr(&b)), 0);
    assert_eq!(balance(&c, &addr(&a)), block_reward(1).atoms());
    assert_eq!(balance(&c, &addr(&kp(4))), 0);
    assert_eq!(c.tip().unwrap().0, side[1].id());
    assert_eq!(c.block_at(102).unwrap().unwrap().id(), side[0].id());
    assert_eq!(c.mined_at(102).unwrap().unwrap().0, side[0].mined[0].id());
    assert!(c.tindex(&main1.id()).unwrap().is_some());
}

#[test]
fn invalid_heavier_branch_keeps_old_tip() {
    let c = chain();
    extend(&c, &addr(&kp(3)), vec![]);
    let tip_before = c.tip().unwrap().0;
    let g = pos(&c, &c.genesis_id());
    let payee = addr(&kp(5));
    let m1 = mine_m_at(&c, &g.id, &g.last_m, &payee, 1, voter());
    let mut s1 = raw_t(&c, &g, slot_after(&g, std::slice::from_ref(&m1)) + 1, vec![m1], vec![]);
    s1.header.state_root = Hash48([7; 48]);
    let s1 = resign(s1);
    assert_eq!(c.accept_tblock(&s1, NOW), Ok(AcceptOutcome::SideChain));
    let p1 = Pos { state_root: g.state_root, ..advance(&g, &s1) };
    let m2 = mine_m_at(&c, &p1.id, &p1.last_m, &payee, 1, voter());
    let s2 = raw_t(&c, &p1, slot_after(&p1, std::slice::from_ref(&m2)) + 1, vec![m2], vec![]);
    assert_eq!(c.accept_tblock(&s2, NOW), Err(ChainError::StateRoot));
    assert_eq!(c.tip().unwrap().0, tip_before);
    assert_eq!(balance(&c, &payee), 0);
    assert_eq!(c.tindex(&s1.id()).unwrap().unwrap().status, Status::Invalid);
    assert_eq!(c.tindex(&s2.id()).unwrap().unwrap().status, Status::Invalid);
    assert_eq!(c.accept_tblock(&s2, NOW), Err(ChainError::KnownInvalid));
}

#[test]
fn failure_between_store_and_activate_leaves_no_trace() {
    let c = chain();
    extend(&c, &addr(&kp(3)), vec![]);
    extend(&c, &addr(&kp(3)), vec![]);
    let tip_before = c.tip().unwrap().0;
    let side = side_branch(&c, &c.genesis_id(), 3, &addr(&kp(6)));
    assert_eq!(c.accept_tblock(&side[0], NOW), Ok(AcceptOutcome::SideChain));
    assert_eq!(c.accept_tblock(&side[1], NOW), Ok(AcceptOutcome::SideChain));
    c.fail_before_activate.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(c.accept_tblock(&side[2], NOW), Err(ChainError::Store(_))));
    assert_eq!(c.tip().unwrap().0, tip_before);
    assert!(c.tindex(&side[2].id()).unwrap().is_none());
    c.fail_before_activate.store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(c.accept_tblock(&side[2], NOW), Ok(AcceptOutcome::NewTip { disconnected: 2 }));
    assert_eq!(c.tip().unwrap().0, side[2].id());
}

#[test]
fn heavier_valid_prefix_is_already_active() {
    let c = chain();
    extend(&c, &addr(&kp(3)), vec![]);
    let side = side_branch(&c, &c.genesis_id(), 2, &addr(&kp(7)));
    assert_eq!(c.accept_tblock(&side[0], NOW), Ok(AcceptOutcome::SideChain));
    assert_eq!(c.accept_tblock(&side[1], NOW), Ok(AcceptOutcome::NewTip { disconnected: 1 }));
    let mut bad = next_t(&c, vec![mine_m(&c, &addr(&kp(7)))], vec![]).unwrap();
    bad.header.state_root = Hash48([3; 48]);
    let bad = resign(bad);
    assert_eq!(c.accept_tblock(&bad, NOW), Err(ChainError::StateRoot));
    assert_eq!(c.tip().unwrap().0, side[1].id());
    assert_eq!(c.tindex(&side[1].id()).unwrap().unwrap().status, Status::Valid);
}

fn temp_path(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("bombyx-chain-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn persists_across_reopen() {
    let path = temp_path("reopen");
    let m = kp(3);
    let (tip, fin) = {
        let c = Chain::open(&path, params(), Box::new(DevHashWork)).unwrap();
        extend(&c, &addr(&m), vec![]);
        extend(&c, &addr(&m), vec![]);
        (c.tip().unwrap(), c.final_block().unwrap())
    };
    let c = Chain::open(&path, params(), Box::new(DevHashWork)).unwrap();
    assert_eq!(c.tip().unwrap(), tip);
    assert_eq!(c.final_block().unwrap(), fin);
    assert_eq!(c.mined_at(2).unwrap().map(|x| x.1), Some(2));
    let next = extend(&c, &addr(&m), vec![]);
    assert!(c.tindex(&next.id()).unwrap().unwrap().seq > tip.1.seq);
    drop(c);
    let mut other = params();
    other.chain_id = bombyx_tx::ChainId::from_network("other");
    assert!(Chain::open(&path, other, Box::new(DevHashWork)).is_err());
    let _ = std::fs::remove_file(&path);
}

const CRASH_CHILD: &str = "BOMBYX_DEFERRED_CRASH_DB";

#[test]
fn deferred_durability_survives_crash_and_flushes_on_exit() {
    let m = kp(3);
    if let Some(path) = std::env::var_os(CRASH_CHILD) {
        let c = Chain::open(std::path::Path::new(&path), params(), Box::new(DevHashWork)).unwrap();
        c.set_deferred_durability(true).unwrap();
        for _ in 0..5 {
            extend(&c, &addr(&m), vec![]);
        }
        std::process::abort();
    }
    let path = temp_path("deferred");
    let durable = {
        let c = Chain::open(&path, params(), Box::new(DevHashWork)).unwrap();
        extend(&c, &addr(&m), vec![]);
        c.set_deferred_durability(true).unwrap();
        extend(&c, &addr(&m), vec![]);
        c.flush().unwrap();
        c.tip().unwrap()
    };
    let st = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::deferred_durability_survives_crash_and_flushes_on_exit", "--test-threads=1"])
        .env(CRASH_CHILD, &path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(!st.success(), "child must crash");
    let c = Chain::open(&path, params(), Box::new(DevHashWork)).unwrap();
    let (tip, e) = c.tip().unwrap();
    assert!((durable.1.ledger_height..=durable.1.ledger_height + 5).contains(&e.ledger_height));
    assert_eq!(c.active_id(durable.1.ledger_height).unwrap(), Some(durable.0), "flushed blocks survive a crash");
    assert_eq!(c.active_id(e.ledger_height).unwrap(), Some(tip));
    assert_eq!(mh(&c), e.mining_height);
    assert_index_consistent(&c);
    eprintln!("crash kept ledger height {} (flushed {})", e.ledger_height, durable.1.ledger_height);
    c.set_deferred_durability(true).unwrap();
    let next = extend(&c, &addr(&m), vec![]);
    c.set_deferred_durability(false).unwrap();
    drop(c);
    let c = Chain::open(&path, params(), Box::new(DevHashWork)).unwrap();
    assert_eq!(c.tip().unwrap().0, next.id(), "leaving deferred mode flushes");
    extend(&c, &addr(&m), vec![]);
    assert_index_consistent(&c);
    drop(c);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn locator_and_ids_after() {
    let c = chain();
    let a = addr(&kp(1));
    let mut ids = vec![c.tip().unwrap().0];
    for _ in 0..40 {
        ids.push(extend(&c, &a, vec![]).id());
    }
    let loc = c.locator().unwrap();
    assert_eq!(&loc[..10], &ids.iter().rev().take(10).copied().collect::<Vec<_>>()[..]);
    assert_eq!(*loc.last().unwrap(), ids[0]);
    assert!(loc.len() < 20 && loc.len() <= crate::LOCATOR_MAX);
    for w in loc.windows(2) {
        assert!(c.tindex(&w[0]).unwrap().unwrap().ledger_height > c.tindex(&w[1]).unwrap().unwrap().ledger_height);
    }
    assert_eq!(c.ids_after_locator(&[ids[25]], 500).unwrap(), ids[26..].to_vec());
    assert_eq!(c.ids_after_locator(&[ids[25]], 3).unwrap(), ids[26..29].to_vec());
    assert_eq!(c.ids_after_locator(&[Hash48([9; 48]), ids[38]], 500).unwrap(), ids[39..].to_vec());
    assert_eq!(c.ids_after_locator(&[Hash48([9; 48])], 500).unwrap(), ids[1..].to_vec());
    assert!(c.ids_after_locator(&[ids[40]], 500).unwrap().is_empty());
    assert_eq!(c.block(&ids[7]).unwrap().unwrap().id(), ids[7]);
    assert_eq!(c.block_bytes(&ids[7]).unwrap().unwrap(), c.block(&ids[7]).unwrap().unwrap().encode());
    assert!(c.block(&Hash48([9; 48])).unwrap().is_none());
    assert!(c.block(&ids[0]).unwrap().is_none());
    assert_eq!(c.header(&ids[0]).unwrap().unwrap().id(), ids[0]);
}

#[test]
fn state_root_must_match() {
    let c = chain();
    let good = extend(&c, &addr(&kp(3)), vec![]);
    assert_eq!(good.header.state_root, bombyx_vm::system::genesis_state_root());
    assert_eq!(c.state_root().unwrap(), bombyx_vm::system::genesis_state_root());
    let mut t = next_t(&c, vec![mine_m(&c, &addr(&kp(3)))], vec![]).unwrap();
    t.header.state_root = Hash48([7; 48]);
    let bad = resign(t);
    assert_eq!(c.accept_tblock(&bad, NOW), Err(ChainError::StateRoot));
    assert_eq!(c.accept_tblock(&bad, NOW), Err(ChainError::KnownInvalid));
    assert_eq!(c.tip().unwrap().0, good.id());
    assert_eq!(c.account(&Hash32([7; 32])).unwrap(), None);
}


fn shallow(depth: u64) -> Chain {
    let mut p = params();
    p.ledger.final_depth = depth;
    chain_with(p)
}

fn t_signed(c: &Chain, mined: Vec<MEntry>, mut txs: Vec<Transaction>, slot: u64, k: &VoteKeypair) -> SignedTBlock {
    c.canonicalize(&mut txs).unwrap();
    let t = c.tblock_template(k.public_key().key_id(), slot, mined, txs, Aux::default()).unwrap();
    let sig = k.sign_deterministic(&t.header.id());
    t.sign(sig)
}

#[test]
fn final_block_advances_by_depth_and_drops_undo() {
    let c = shallow(3);
    let m = addr(&kp(3));
    let mut blocks = vec![];
    for k in 1..=10u64 {
        let b = extend(&c, &m, vec![]);
        assert_eq!(b.header.final_epochs, k.saturating_sub(3) / 2, "mining height {k}");
        blocks.push(b);
    }
    let (fid, f) = c.final_block().unwrap();
    assert_eq!((fid, f.ledger_height), (blocks[6].id(), 7));
    assert_eq!(c.undo_counts(), (3, 3));
    assert_eq!(c.block_fees(&blocks[6].id()).unwrap(), Some(vec![]));
    assert_eq!(c.block_fees(&blocks[7].id()).unwrap(), Some(vec![]));
}

#[test]
fn block_fees_kept_for_a_window_after_final() {
    let c = shallow(3);
    let m = addr(&kp(3));
    for _ in 0..crate::FEE_SAMPLE_BLOCKS + 8 {
        extend(&c, &m, vec![]);
    }
    let f = c.final_block().unwrap().1.ledger_height;
    let edge = f - crate::FEE_SAMPLE_BLOCKS;
    assert!(c.block_fees(&c.active_id(1).unwrap().unwrap()).unwrap().is_none());
    assert!(c.block_fees(&c.active_id(edge).unwrap().unwrap()).unwrap().is_none());
    assert_eq!(c.block_fees(&c.active_id(edge + 1).unwrap().unwrap()).unwrap(), Some(vec![]));
}

#[test]
fn final_epochs_must_match_depth() {
    let c = shallow(3);
    let m = addr(&kp(3));
    for _ in 0..6 {
        extend(&c, &m, vec![]);
    }
    for delta in [1i64, -1] {
        let mut b = next_t(&c, vec![mine_m(&c, &m)], vec![]).unwrap();
        assert_eq!(b.header.final_epochs, 2);
        b.header.final_epochs = b.header.final_epochs.checked_add_signed(delta).unwrap();
        let b = resign(b);
        let got = b.header.final_epochs;
        assert_eq!(c.accept_tblock(&b, NOW), Err(ChainError::FinalEpochs { got, expected: 2 }));
    }
    extend(&c, &m, vec![]);
}

#[test]
fn reorg_cannot_cross_the_final_block() {
    let mut p = params();
    p.ledger.final_depth = 3;
    p.coinbase_maturity = 9;
    let c = chain_with(p);
    let m = addr(&kp(3));
    for _ in 0..10 {
        extend(&c, &m, vec![]);
    }
    let root = c.state_root().unwrap();
    let below = c.active_id(6).unwrap().unwrap();
    let side = side_branch(&c, &below, 1, &addr(&kp(4)));
    assert_eq!(c.accept_tblock(&side[0], NOW), Err(ChainError::NotAfterFinal));
    assert!(c.tindex(&side[0].id()).unwrap().is_none());

    // A mined side block whose parent is genesis (or below final_mining_height) is rejected before storage.
    let gen_m = c.mined_at(0).unwrap().unwrap().0;
    let gen_t = c.active_id(0).unwrap().unwrap();
    let (mut gh, gcb) = c.mined_template(&gen_t, &gen_m, addr(&kp(4)), voter().public_key().key_id(), mined_time(&c, 1)).unwrap();
    let gcert = DevHashWork::mine(&mut gh, 0, u64::MAX).unwrap();
    let gside = MEntry { header: gh, coinbase: gcb, vote_pk: voter().public_key().clone() };
    assert_eq!(c.accept_mined(&gside, &gcert, NOW), Err(ChainError::NotAfterFinal));
    assert!(c.mined(&gside.id()).unwrap().is_none());

    // Even before finality activates (final_height == 0), a genesis-parent mined block behind final_depth is rejected,
    // while a legitimate pre-finality fork within final_depth (e.g. lag 70 < 100) is still accepted.
    let mut pre_p = params();
    pre_p.ledger.epoch_len = 50;
    pre_p.ledger.final_depth = 100;
    pre_p.coinbase_maturity = 400;
    let pre = chain_with(pre_p);
    for _ in 0..70 {
        extend(&pre, &m, vec![]);
    }
    assert_eq!(pre.final_block().unwrap().1.mining_height, 0);
    let pgen_m = pre.mined_at(0).unwrap().unwrap().0;
    let pgen_t = pre.active_id(0).unwrap().unwrap();
    let (mut ph_ok, pcb_ok) = pre.mined_template(&pgen_t, &pgen_m, addr(&kp(4)), voter().public_key().key_id(), mined_time(&pre, 1) + 1).unwrap();
    let pcert_ok = DevHashWork::mine(&mut ph_ok, 0, u64::MAX).unwrap();
    let pside_ok = MEntry { header: ph_ok, coinbase: pcb_ok, vote_pk: voter().public_key().clone() };
    assert_eq!(pre.accept_mined(&pside_ok, &pcert_ok, NOW), Ok(MinedOutcome::Accepted));

    // Advance past final_depth (height 102 -> final_block advances past genesis): genesis-parent is now rejected.
    for _ in 70..102 {
        extend(&pre, &m, vec![]);
    }
    assert!(pre.final_block().unwrap().1.mining_height > 0);
    let (mut ph, pcb) = pre.mined_template(&pgen_t, &pgen_m, addr(&kp(4)), voter().public_key().key_id(), mined_time(&pre, 1) + 2).unwrap();
    let pcert = DevHashWork::mine(&mut ph, 0, u64::MAX).unwrap();
    let pside = MEntry { header: ph, coinbase: pcb, vote_pk: voter().public_key().clone() };
    assert_eq!(pre.accept_mined(&pside, &pcert, NOW), Err(ChainError::NotAfterFinal));
    assert!(pre.mined(&pside.id()).unwrap().is_none());

    let at = c.active_id(7).unwrap().unwrap();
    let side = side_branch(&c, &at, 4, &addr(&kp(4)));
    for b in &side[..3] {
        assert_eq!(c.accept_tblock(b, NOW), Ok(AcceptOutcome::SideChain));
    }
    assert_eq!(c.accept_tblock(&side[3], NOW), Ok(AcceptOutcome::NewTip { disconnected: 3 }));
    assert_eq!(c.state_root().unwrap(), root);
    assert_eq!(balance(&c, &m), (1..=2).map(|h| block_reward(h).atoms()).sum::<u64>());
    assert_eq!(balance(&c, &addr(&kp(4))), 0);
    assert_eq!(c.final_block().unwrap().0, side[0].id());
}

#[test]
fn several_mined_entries_in_one_tblock() {
    let c = chain();
    let a = addr(&kp(1));
    extend(&c, &a, vec![]);
    let t = tip_pos(&c);
    let m2 = mine_m(&c, &a);
    let m3 = mine_m_at(&c, &t.id, &m2.id(), &a, 0, voter());
    let b = next_t(&c, vec![m2.clone(), m3.clone()], vec![]).unwrap();
    assert_eq!(c.accept_tblock(&b, NOW), Ok(AcceptOutcome::NewTip { disconnected: 0 }));
    let tip = c.tip().unwrap().1;
    assert_eq!((tip.ledger_height, tip.mining_height, tip.last_mined), (2, 3, m3.id()));
    assert_eq!(c.mined_at(2).unwrap(), Some((m2.id(), 2)));
    assert_eq!(c.mined_at(3).unwrap(), Some((m3.id(), 2)));
    assert_eq!(c.tx_location(&m2.coinbase.txid()).unwrap(), Some((2, 0)));
    assert_eq!(c.tx_location(&m3.coinbase.txid()).unwrap(), Some((2, 1)));
    assert!(c.utxo(&OutPoint { txid: m3.coinbase.txid(), index: 0 }).unwrap().is_none());

    let side = side_branch(&c, &c.active_id(1).unwrap().unwrap(), 3, &addr(&kp(4)));
    for s in &side {
        c.accept_tblock(s, NOW).unwrap();
    }
    assert_eq!(c.tip().unwrap().0, side[2].id());
    assert_eq!(c.mined_at(2).unwrap(), Some((side[0].mined[0].id(), 2)));
    assert_eq!(c.mined_at(4).unwrap(), Some((side[2].mined[0].id(), 4)));
    assert_eq!(balance(&c, &a), 0);
    assert_index_consistent(&c);
}

#[test]
fn mined_entries_must_extend_the_ledger() {
    let c = chain();
    let a = addr(&kp(1));
    for _ in 0..3 {
        extend(&c, &a, vec![]);
    }
    let t = tip_pos(&c);
    let (mut h, cb) = c.mined_template(&t.id, &t.last_m, a, voter().public_key().key_id(), mined_time(&c, t.mh + 1)).unwrap();
    let cert = DevHashWork::mine(&mut h, 0, u64::MAX).unwrap();
    let unknown = MEntry { header: h, coinbase: cb, vote_pk: voter().public_key().clone() };
    assert_eq!(c.accept_tblock(&next_t(&c, vec![unknown.clone()], vec![]).unwrap(), NOW), Err(ChainError::MinedUnknown(0)));
    c.accept_mined(&unknown, &cert, NOW).unwrap();

    let child = mine_m_at(&c, &t.id, &unknown.id(), &a, 0, voter());
    let b = resign(SignedTBlock { mined: vec![child.clone()], ..next_t(&c, vec![unknown.clone()], vec![]).unwrap() });
    assert_eq!(c.accept_tblock(&b, NOW), Err(ChainError::MinedLink(0)));

    let early = raw_t(&c, &t, t.slot + 1, vec![unknown.clone()], vec![]);
    assert_eq!(c.accept_tblock(&early, NOW), Err(ChainError::MinedTime(0)));

    let side = side_branch(&c, &c.active_id(2).unwrap().unwrap(), 1, &addr(&kp(4)));
    c.accept_tblock(&side[0], NOW).unwrap();
    let stray = mine_m_at(&c, &side[0].id(), &t.last_m, &a, 2, voter());
    assert_eq!(c.accept_tblock(&next_t(&c, vec![stray], vec![]).unwrap(), NOW), Err(ChainError::Anchor(0)));
    let nowhere = mine_m_at(&c, &Hash48([5; 48]), &t.last_m, &a, 3, voter());
    assert_eq!(c.accept_tblock(&next_t(&c, vec![nowhere], vec![]).unwrap(), NOW), Err(ChainError::Anchor(0)));

    let mut forged = unknown.clone();
    forged.vote_pk = VoteKeypair::from_seed(&[9; 32]).public_key().clone();
    let b = resign(SignedTBlock { mined: vec![forged], ..next_t(&c, vec![unknown.clone()], vec![]).unwrap() });
    assert_eq!(c.accept_tblock(&b, NOW), Err(ChainError::MinedContent(0)));

    let ok = next_t(&c, vec![unknown, child], vec![]).unwrap();
    assert_eq!(c.accept_tblock(&ok, NOW), Ok(AcceptOutcome::NewTip { disconnected: 0 }));
}

#[test]
fn slot_rules() {
    let c = chain();
    let a = addr(&kp(1));
    extend(&c, &a, vec![]);
    let t = tip_pos(&c);
    let same = raw_t(&c, &t, t.slot, vec![], vec![]);
    assert_eq!(c.accept_tblock(&same, NOW), Err(ChainError::Slot));
    let b = raw_t(&c, &t, t.slot + 1, vec![], vec![]);
    let time = c.params().genesis_timestamp + 2 * (t.slot + 1);
    assert_eq!(c.accept_tblock(&b, time - 2), Err(ChainError::TimeTooNew));
    assert_eq!(c.accept_tblock(&b, time - 1), Ok(AcceptOutcome::NewTip { disconnected: 0 }));
    assert_eq!(c.tip().unwrap().1.mining_height, 1);
}

#[test]
fn leader_follows_the_committee() {
    let c = chain_with(committee_params());
    let a = addr(&kp(1));
    let other = VoteKeypair::from_seed(&[0x5a; 32]);
    for h in 1..=8u64 {
        let t = tip_pos(&c);
        let k = if h % 2 == 0 { voter() } else { &other };
        let m = mine_m_at(&c, &t.id, &t.last_m, &a, 0, k);
        let b = t_signed(&c, vec![m.clone()], vec![], slot_after(&t, std::slice::from_ref(&m)), k);
        c.accept_tblock(&b, NOW).unwrap();
    }
    let t = tip_pos(&c);
    let lp = c.params().ledger;
    let committee = c.mined_at(8).unwrap().unwrap().0;
    let mut seen = [false; 2];
    for slot in t.slot + 1..t.slot + 9 {
        let seat = bombyx_consensus::leader_seat(&c.params().chain_id, 4, &committee, slot, lp.committee_size);
        let even = (5 + seat).is_multiple_of(2);
        let (leader, wrong) = if even { (voter(), &other) } else { (&other, voter()) };
        seen[usize::from(even)] = true;
        let l = c.leaders(&t.id, slot).unwrap();
        assert_eq!(l, crate::Leaders { primary: Some(leader.public_key().key_id()), backup_allowed: false });
        assert_eq!(c.accept_tblock(&t_signed(&c, vec![], vec![], slot, wrong), NOW), Err(ChainError::Leader));
        let mut bad = t_signed(&c, vec![], vec![], slot, leader);
        let mut raw = *bad.leader_sig.as_bytes();
        raw[5] ^= 1;
        bad.leader_sig = bombyx_crypto::VoteSignature::from_bytes(&raw).unwrap();
        assert_eq!(c.accept_tblock(&bad, NOW), Err(ChainError::LeaderSig));
    }
    assert_eq!(seen, [true, true]);
    let slot = t.slot + lp.backup_after_slots;
    assert!(c.leaders(&t.id, slot).unwrap().backup_allowed);
    let fresh = VoteKeypair::from_seed(&[0x33; 32]);
    assert_eq!(c.accept_tblock(&t_signed(&c, vec![], vec![], slot, &fresh), NOW), Err(ChainError::Leader));
    let m = mine_m_at(&c, &t.id, &t.last_m, &addr(&kp(6)), 0, &fresh);
    let b = t_signed(&c, vec![m.clone()], vec![], slot_after(&t, &[]).max(60 * 9), &fresh);
    assert_eq!(c.accept_tblock(&b, NOW), Ok(AcceptOutcome::NewTip { disconnected: 0 }));
    assert_eq!(c.tindex(&b.id()).unwrap().unwrap().seat, m.id());
}

#[test]
fn rolling_window_limits_bytes() {
    let mut p = params();
    p.ledger.window_blocks = 3;
    p.ledger.window_bytes = 10_000;
    let c = chain_with(p);
    let (a, b, m) = (kp(1), kp(2), kp(3));
    funded(&c, &a, &m);
    let t1 = pay(&c, &a, &addr(&b), 1_000_000, 10_000);
    extend(&c, &addr(&m), vec![t1]);
    let t2 = pay(&c, &a, &addr(&b), 1_000_000, 10_000);
    extend(&c, &addr(&m), vec![t2]);
    let t3 = pay(&c, &a, &addr(&b), 1_000_000, 10_000);
    let blk = next_t(&c, vec![mine_m(&c, &addr(&m))], vec![t3.clone()]).unwrap();
    assert_eq!(c.accept_tblock(&blk, NOW), Err(ChainError::Window));
    extend(&c, &addr(&m), vec![]);
    extend(&c, &addr(&m), vec![t3]);
}

#[test]
fn fees_settle_with_the_leader_seat() {
    let c = chain();
    let (a, b, m) = (kp(1), kp(2), kp(3));
    funded(&c, &a, &m);
    let y = addr(&kp(6));
    let backup = VoteKeypair::from_seed(&[0x44; 32]);
    extend(&c, &addr(&m), vec![]);
    let t1 = pay(&c, &a, &addr(&b), 1_000_000, 7_000);
    let b103 = extend(&c, &addr(&m), vec![t1]);
    let s103 = b103.mined[0].id();
    assert_eq!(c.tindex(&b103.id()).unwrap().unwrap().seat, s103);
    assert_eq!(c.seat_fees(&s103).unwrap(), 7_000);
    let t2 = pay(&c, &a, &addr(&b), 1_000_000, 5_000);
    let t = tip_pos(&c);
    let my = mine_m_at(&c, &t.id, &t.last_m, &y, 0, &backup);
    let b104 = t_signed(&c, vec![my.clone()], vec![t2], slot_after(&t, std::slice::from_ref(&my)), &backup);
    assert_eq!(c.accept_tblock(&b104, NOW), Ok(AcceptOutcome::NewTip { disconnected: 0 }));
    let s104 = my.id();
    assert_eq!(c.seat_fees(&s104).unwrap(), 5_000);
    assert!(c.utxo(&OutPoint { txid: my.coinbase.txid(), index: 0 }).unwrap().is_none());
    while mh(&c) < 202 {
        extend(&c, &addr(&m), vec![]);
    }
    let fork = c.tip().unwrap().0;
    let f103 = OutPoint { txid: seat_fees_txid(&s103), index: 0 };
    let f104 = OutPoint { txid: seat_fees_txid(&s104), index: 0 };
    assert!(c.utxo(&f103).unwrap().is_none());
    extend(&c, &addr(&m), vec![]);
    let e = c.utxo(&f103).unwrap().unwrap();
    assert_eq!((e.out, e.height, e.coinbase), (TxOut::pay(amt(7_000), addr(&m)), 103, true));
    assert!(c.spendable(&addr(&m), 203).unwrap().iter().any(|(op, _)| *op == f103));
    assert!(c.utxo(&f104).unwrap().is_none());
    extend(&c, &addr(&m), vec![]);
    assert_eq!(c.utxo(&f104).unwrap().unwrap().out, TxOut::pay(amt(5_000), y));
    assert_eq!(c.utxo(&OutPoint { txid: my.coinbase.txid(), index: 0 }).unwrap().unwrap().out, my.coinbase.outputs()[0]);
    assert_eq!(c.tx_location(&f104.txid).unwrap(), None);
    assert_index_consistent(&c);

    let side = side_branch(&c, &fork, 3, &addr(&kp(4)));
    for s in &side {
        c.accept_tblock(s, NOW).unwrap();
    }
    assert_eq!(c.tip().unwrap().0, side[2].id());
    assert_eq!(c.utxo(&f103).unwrap().unwrap().out, TxOut::pay(amt(7_000), addr(&m)));
    assert_eq!(c.utxo(&f104).unwrap().unwrap().out, TxOut::pay(amt(5_000), y));
    assert_eq!(c.seat_fees(&s104).unwrap(), 5_000);
    assert_index_consistent(&c);
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

fn assert_index_consistent(c: &Chain) {
    let (live, rebuilt) = (c.index_snapshot(false), c.index_snapshot(true));
    assert_eq!(live.0, rebuilt.0, "lockidx differs from rebuild");
    assert_eq!(live.1, rebuilt.1, "txloc differs from rebuild");
    assert_eq!(live.2, rebuilt.2, "addrtx differs from rebuild");
    for i in 1..=6 {
        let a = addr(&kp(i));
        let mut scan = c.utxos_where(|e| e.out.lock == bombyx_tx::Lock::Pay(a)).unwrap();
        scan.sort_by_key(|(op, _)| crate::store::outpoint_key(op));
        assert_eq!(c.utxos_for(&a).unwrap(), scan);
        let mut bonds = c.utxos_where(|e| matches!(&e.out.lock, bombyx_tx::Lock::Bond(b) if b.provider == a)).unwrap();
        bonds.sort_by_key(|(op, _)| crate::store::outpoint_key(op));
        assert_eq!(c.bonds_of(&a).unwrap(), bonds);
        let hist = c.addr_txs(&a, None, usize::MAX).unwrap();
        assert_eq!(hist, brute_addr_txs(c, &a));
        assert_eq!(c.addrs_used(&[a]).unwrap(), vec![!hist.is_empty()]);
        if hist.len() > 3 {
            let cur = (hist[2].height, hist[2].index);
            assert_eq!(c.addr_txs(&a, Some(cur), 4).unwrap(), hist[3..hist.len().min(7)].to_vec());
        }
    }
    assert_eq!(c.addrs_used(&[addr(&kp(99))]).unwrap(), vec![false]);
}

fn brute_addr_txs(c: &Chain, a: &Address) -> Vec<crate::AddrTx> {
    let pay_to = |o: &TxOut| o.lock == bombyx_tx::Lock::Pay(*a);
    let (_, tip_e) = c.tip().unwrap();
    let tip = tip_e.ledger_height;
    let mut fee_outs = std::collections::HashMap::new();
    for h in 1..=tip_e.mining_height {
        let mid = c.mined_at(h).unwrap().unwrap().0;
        let cb = c.mined(&mid).unwrap().unwrap().0.coinbase;
        if let Some(o) = cb.outputs().iter().find(|o| matches!(o.lock, bombyx_tx::Lock::Pay(_))) {
            fee_outs.insert(seat_fees_txid(&mid), vec![o.clone()]);
        }
    }
    let mut out = Vec::new();
    for h in 1..=tip {
        let blk = c.block_at(h).unwrap().unwrap();
        let all: Vec<&Transaction> = blk.mined.iter().map(|m| &m.coinbase).chain(&blk.txs).collect();
        for (i, tx) in all.iter().enumerate() {
            let recv = tx.outputs().iter().any(pay_to);
            let spend = !tx.is_coinbase()
                && tx.spent_outpoints().iter().any(|op| {
                    let prev = match fee_outs.get(&op.txid) {
                        Some(outs) => outs.clone(),
                        None => c.tx_by_id(&op.txid).unwrap().unwrap().0.outputs().to_vec(),
                    };
                    pay_to(&prev[usize::from(op.index)])
                });
            if recv || spend {
                out.push(crate::AddrTx { height: h, index: u32::try_from(i).unwrap(), txid: tx.txid() });
            }
        }
    }
    out.reverse();
    out
}

fn random_tx(c: &Chain, rng: &mut Rng, from: &Keypair) -> Option<Transaction> {
    let mut coins = c.spendable(&addr(from), mh(c) + 1).unwrap();
    coins.retain(|(_, e)| e.out.value.atoms() >= 100_000);
    if coins.is_empty() {
        return None;
    }
    let (op, e) = coins[usize::try_from(rng.below(coins.len() as u64)).unwrap()].clone();
    let to = addr(&kp(u8::try_from(1 + rng.below(6)).unwrap()));
    let total = e.out.value.atoms();
    let (x, y) = (total / 4, total / 8);
    let bond = TxOut { value: amt(y), lock: bombyx_tx::Lock::Bond(bombyx_tx::BondLock { provider: to, order: None }) };
    let outs = if rng.below(3) == 0 {
        vec![TxOut::pay(amt(total - y - 1_000), to), bond]
    } else {
        vec![TxOut::pay(amt(x), to), bond, TxOut::pay(amt(total - x - y - 1_000), addr(from))]
    };
    Some(build_signed_transfer(&c.params().chain_id, &[(op, e.out, from)], outs).unwrap())
}

#[test]
fn indexes_match_rebuild_across_random_reorgs() {
    let (na, nb) = (chain(), chain());
    let miner = kp(1);
    for _ in 0..101 {
        let b = extend(&na, &addr(&miner), vec![]);
        relay(&na, &nb, &b).unwrap();
    }
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut reorgs = 0;
    for _round in 0..120 {
        let mut produced: [Vec<SignedTBlock>; 2] = [vec![], vec![]];
        for (side, c) in [&na, &nb].into_iter().enumerate() {
            for _ in 0..rng.below(3) {
                let txs = random_tx(c, &mut rng, &miner).into_iter().collect();
                produced[side].push(extend(c, &addr(&kp(u8::try_from(1 + rng.below(6)).unwrap())), txs));
            }
        }
        for (side, (from, to)) in [(&na, &nb), (&nb, &na)].into_iter().enumerate() {
            for b in &produced[side] {
                if let Ok(AcceptOutcome::NewTip { disconnected }) = relay(from, to, b)
                    && disconnected > 0
                {
                    reorgs += 1;
                }
            }
        }
        assert_index_consistent(&na);
        assert_index_consistent(&nb);
        let tip = na.tip().unwrap().1.ledger_height;
        let blk = na.block_at(tip).unwrap().unwrap();
        let all: Vec<&Transaction> = blk.mined.iter().map(|m| &m.coinbase).chain(&blk.txs).collect();
        for (i, tx) in all.into_iter().enumerate() {
            assert_eq!(na.tx_location(&tx.txid()).unwrap(), Some((tip, u32::try_from(i).unwrap())));
            assert_eq!(na.tx_by_id(&tx.txid()).unwrap(), Some((tx.clone(), tip)));
        }
    }
    assert!(reorgs >= 15, "too few reorgs: {reorgs}");
}

#[test]
fn reorged_out_tx_leaves_txloc() {
    let c = chain();
    let (a, b, m) = (kp(1), kp(2), kp(3));
    funded(&c, &a, &m);
    let fork = c.tip().unwrap().0;
    let tx = pay(&c, &a, &addr(&b), 500_000_000, 0);
    extend(&c, &addr(&m), vec![tx.clone()]);
    assert_eq!(c.tx_location(&tx.txid()).unwrap(), Some((102, 1)));
    for blk in side_branch(&c, &fork, 2, &addr(&kp(4))) {
        c.accept_tblock(&blk, NOW).unwrap();
    }
    assert_eq!(c.tx_location(&tx.txid()).unwrap(), None);
    assert_eq!(c.tx_by_id(&tx.txid()).unwrap(), None);
    assert!(c.utxos_for(&addr(&b)).unwrap().is_empty());
    assert_index_consistent(&c);
}

#[test]
fn spent_out_address_stays_used() {
    let c = chain();
    let (a, b, m) = (kp(1), kp(2), kp(3));
    let cb = extend(&c, &addr(&a), vec![]).mined[0].coinbase.clone();
    for _ in 0..100 {
        extend(&c, &addr(&m), vec![]);
    }
    let coin = cb.outputs()[0].clone();
    let op = OutPoint { txid: cb.txid(), index: 0 };
    let all = coin.value.atoms() - 1_000;
    let tx = build_signed_transfer(&c.params().chain_id, &[(op, coin, &a)], vec![TxOut::pay(amt(all), addr(&b))]).unwrap();
    extend(&c, &addr(&m), vec![tx.clone()]);
    assert!(c.utxos_for(&addr(&a)).unwrap().is_empty());
    assert_eq!(c.addrs_used(&[addr(&a), addr(&b), addr(&kp(7))]).unwrap(), vec![true, true, false]);
    let h = c.addr_txs(&addr(&a), None, 10).unwrap();
    assert_eq!(h.iter().map(|x| (x.height, x.txid)).collect::<Vec<_>>(), vec![(102, tx.txid()), (1, cb.txid())]);
    assert_index_consistent(&c);
}

#[test]
fn old_database_without_indexes_is_rebuilt_on_open() {
    let path = temp_path("idx");
    let (a, b, m) = (kp(1), kp(2), kp(3));
    let before = {
        let c = Chain::open(&path, params(), Box::new(DevHashWork)).unwrap();
        funded(&c, &a, &m);
        let tx = pay(&c, &a, &addr(&b), 500_000_000, 1_000);
        extend(&c, &addr(&m), vec![tx]);
        extend(&c, &addr(&m), vec![]);
        let snap = c.index_snapshot(false);
        c.drop_indexes();
        assert!(c.index_snapshot(false).0.is_empty());
        snap
    };
    let c = Chain::open(&path, params(), Box::new(DevHashWork)).unwrap();
    assert_eq!(c.index_snapshot(false), before);
    assert_eq!(balance(&c, &addr(&b)), 500_000_000);
    drop(c);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn old_format_database_is_refused() {
    let path = temp_path("fmt");
    {
        let c = Chain::open(&path, params(), Box::new(DevHashWork)).unwrap();
        extend(&c, &addr(&kp(1)), vec![]);
        c.remove_meta(crate::store::META_FORMAT);
    }
    let Err(e) = Chain::open(&path, params(), Box::new(DevHashWork)) else { panic!("old format accepted") };
    assert!(e.to_string().contains("old format"), "{e}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn block_fees_encoding_vector() {
    use crate::store::{FeeSample, decode_block_fees, encode_block_fees};
    let v = [FeeSample { byte_fee: 10_000, size: 4_721 }, FeeSample { byte_fee: u64::MAX, size: 1 }];
    let b = encode_block_fees(&v);
    #[rustfmt::skip]
    let want: Vec<u8> = vec![
        2, 0, 0, 0,
        0x10, 0x27, 0, 0, 0, 0, 0, 0, 0x71, 0x12, 0, 0,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0,
    ];
    assert_eq!(b, want);
    assert_eq!(decode_block_fees(&b).unwrap(), v);
    assert_eq!(encode_block_fees(&[]), vec![0, 0, 0, 0]);
    assert!(decode_block_fees(&b[..b.len() - 1]).is_err());
    assert!(decode_block_fees(&[b.as_slice(), &[0]].concat()).is_err());
    assert!(decode_block_fees(&[0xff, 0xff, 0xff, 0xff]).is_err());
}

#[test]
fn seat_record_encoding_vector() {
    use crate::store::{decode_seat, encode_seat};
    let b = encode_seat(true, 0x0102_0304_0506_0708);
    assert_eq!(b, [1, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(decode_seat(&b).unwrap(), (true, 0x0102_0304_0506_0708));
    assert_eq!(decode_seat(&encode_seat(false, 0)).unwrap(), (false, 0));
    assert!(decode_seat(&[2, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    assert!(decode_seat(&b[..8]).is_err());
}

#[test]
fn block_fees_follow_best_chain_and_finality() {
    use crate::store::FeeSample;
    let c = shallow(100);
    let (a, b, m) = (kp(1), kp(2), kp(3));
    funded(&c, &a, &m);
    let fork = c.tip().unwrap().0;
    let tx = pay(&c, &a, &addr(&b), 500_000_000, 12_345);
    let size = u32::try_from(tx.encode().len()).unwrap();
    let blk = extend(&c, &addr(&m), vec![tx]);
    assert_eq!(c.block_fees(&blk.id()).unwrap(), Some(vec![FeeSample { byte_fee: 12_345, size }]));
    assert_eq!(c.block_fees(&fork).unwrap(), Some(vec![]));
    for s in side_branch(&c, &fork, 2, &addr(&kp(4))) {
        c.accept_tblock(&s, NOW).unwrap();
    }
    assert_eq!(c.block_fees(&blk.id()).unwrap(), None);
    let h1 = c.active_id(1).unwrap().unwrap();
    assert_eq!(c.block_fees(&h1).unwrap(), Some(vec![]));
    let tip = c.tip().unwrap().0;
    assert_eq!(c.block_fees(&tip).unwrap(), Some(vec![]));
}

#[test]
fn sig_memo_binds_witness_and_spent_outputs() {
    use crate::SigMemo;
    let c = chain();
    let (a, b, m) = (kp(1), kp(2), kp(3));
    extend(&c, &addr(&a), vec![]);
    for _ in 0..100 {
        extend(&c, &addr(&m), vec![]);
    }
    let h = mh(&c) + 1;
    let tx = pay(&c, &a, &addr(&b), 500_000_000, 20_000);
    let spent: Vec<_> = tx.spent_outpoints().iter().map(|op| c.utxo(op).unwrap().unwrap()).collect();
    let (fee, memo) = c.check_tx_memo(0, &tx, &spent, h, None).unwrap();
    assert_eq!(fee, c.check_tx(0, &tx, &spent, h).unwrap());
    assert_eq!(memo.wtxid, tx.wtxid());
    assert_eq!(memo.sighashes, vec![bombyx_tx::sighash(&c.params().chain_id, &tx, &[spent[0].out.clone()], 0).unwrap()]);
    assert_eq!(c.check_tx_memo(0, &tx, &spent, h, Some(&memo)).unwrap(), (fee, memo.clone()));

    let mut bad = tx.clone();
    let sig = &mut bad.signed_inputs_mut()[0].witness.sigs[0].1;
    let mut raw = *sig.as_bytes();
    raw[10] ^= 1;
    *sig = bombyx_crypto::Signature::from_bytes(&raw).unwrap();
    assert_eq!(bad.txid(), tx.txid());
    let bad_sig = Err(ChainError::BadSignature { tx: 0, input: 0 });
    assert_eq!(c.check_tx_memo(0, &bad, &spent, h, Some(&memo)).map(|r| r.0), bad_sig);
    assert_eq!(c.check_tx(0, &bad, &spent, h), bad_sig);

    let forged = SigMemo { wtxid: bad.wtxid(), sighashes: memo.sighashes.clone() };
    assert_eq!(c.check_tx_memo(0, &bad, &spent, h, Some(&forged)).unwrap().0, fee);
    let mut other = spent.clone();
    other[0].out.value = amt(other[0].out.value.atoms() - 1);
    assert_eq!(c.check_tx_memo(0, &bad, &other, h, Some(&forged)).map(|r| r.0), bad_sig);
    let mut young = spent.clone();
    young[0].height = h - 1;
    assert_eq!(c.check_tx_memo(0, &tx, &young, h, Some(&memo)).map(|r| r.0), Err(ChainError::Immature { tx: 0 }));
}

#[test]
fn threshold_multisig_receive_and_spend() {
    use bombyx_crypto::{Signature, Threshold};
    use bombyx_tx::{TxIn, cosign, placeholder_threshold_witness};
    let c = chain();
    let a = kp(1);
    let ks = [kp(11), kp(12), kp(13)];
    let t = Threshold::new(2, ks.iter().map(|k| k.public_key().clone()).collect()).unwrap();
    let ms = SpendPolicy::Threshold(t.clone());
    extend(&c, &addr(&a), vec![]);
    for _ in 0..100 {
        extend(&c, &addr(&kp(3)), vec![]);
    }
    let fund = pay(&c, &a, &ms.address(), 700_000_000, 30_000);
    let fund_op = OutPoint { txid: fund.txid(), index: 0 };
    extend(&c, &addr(&kp(3)), vec![fund]);
    assert_eq!(balance(&c, &ms.address()), 700_000_000);

    let chain_id = c.params().chain_id;
    let spent = vec![c.utxo(&fund_op).unwrap().unwrap().out];
    let unsigned = Transaction::Transfer {
        inputs: vec![TxIn { prev: fund_op, witness: placeholder_threshold_witness(&t).unwrap() }],
        outputs: vec![TxOut::pay(amt(699_900_000), addr(&a))],
    };
    let with = |sigs: Vec<(u8, Signature)>| {
        let mut tx = unsigned.clone();
        tx.signed_inputs_mut()[0].witness.sigs = sigs;
        tx
    };
    let mut sigs: Vec<_> = [&ks[1], &ks[2]].iter().map(|k| cosign(&chain_id, &unsigned, &spent, 0, k).unwrap()).collect();
    sigs.sort_by_key(|s| s.0);
    let h = mh(&c) + 1;
    let entries: Vec<_> = vec![c.utxo(&fund_op).unwrap().unwrap()];
    let bad_sig = Err(ChainError::BadSignature { tx: 0, input: 0 });

    assert_eq!(c.check_tx(0, &with(sigs[..1].to_vec()), &entries, h), bad_sig);
    assert_eq!(c.check_tx(0, &with(vec![sigs[1].clone(), sigs[0].clone()]), &entries, h), bad_sig);
    assert_eq!(c.check_tx(0, &with(vec![sigs[0].clone(), sigs[0].clone()]), &entries, h), bad_sig);
    let outsider = cosign(&chain_id, &unsigned, &spent, 0, &ks[0]).unwrap();
    assert_eq!(c.check_tx(0, &with(vec![(sigs[0].0, outsider.1), sigs[1].clone()]), &entries, h), bad_sig);
    let mut other = with(sigs.clone());
    other.signed_inputs_mut()[0].witness.policy = Some(SpendPolicy::Threshold(Threshold::new(3, t.keys().to_vec()).unwrap()));
    assert_eq!(c.check_tx(0, &other, &entries, h), Err(ChainError::AddressMismatch { tx: 0, input: 0 }));

    let good = with(sigs);
    assert_eq!(Transaction::decode(&good.encode()).unwrap(), good);
    extend(&c, &addr(&kp(3)), vec![good]);
    assert_eq!(balance(&c, &ms.address()), 0);
}

#[test]
fn relay_check_covers_leader_signature_and_inputs() {
    let c = chain();
    let a = addr(&kp(1));
    extend(&c, &a, vec![]);
    let m = mine_m(&c, &a);
    let b = next_t(&c, vec![m.clone()], vec![]).unwrap();
    let ids = [m.id()];
    assert_eq!(c.relay_check(&b.header, &b.leader_sig, &ids, NOW), Ok(()));
    let other = VoteKeypair::from_seed(&[0x33; 32]);
    let forged = other.sign_deterministic(&b.header.id());
    assert_eq!(c.relay_check(&b.header, &forged, &ids, NOW), Err(ChainError::LeaderSig));
    let mut h = b.header;
    h.leader_key = other.public_key().key_id();
    assert_eq!(c.relay_check(&h, &other.sign_deterministic(&h.id()), &ids, NOW), Err(ChainError::Leader));
    assert_eq!(c.relay_check(&b.header, &b.leader_sig, &[Hash48([9; 48])], NOW), Err(ChainError::MinedUnknown(0)));
    let mut h = b.header;
    h.parent = Hash48([8; 48]);
    assert_eq!(c.relay_check(&h, &b.leader_sig, &ids, NOW), Err(ChainError::UnknownParent));
    assert_eq!(c.relay_check(&b.header, &b.leader_sig, &ids, 0), Err(ChainError::TimeTooNew));
    let mut h = b.header;
    h.slot = tip_pos(&c).slot;
    assert_eq!(c.relay_check(&h, &b.leader_sig, &ids, NOW), Err(ChainError::Slot));
    assert_eq!(c.mined_since(mh(&c)).unwrap(), vec![(m.header.height, m.id())]);
    assert!(matches!(c.accept_tblock(&b, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
    assert!(c.mined_since(mh(&c)).unwrap().is_empty());
}

#[test]
fn mined_entries_cross_at_most_one_epoch_boundary() {
    let c = chain();
    assert_eq!(c.params().ledger.epoch_len, 2);
    let t = tip_pos(&c);
    let payee = addr(&kp(3));
    let mut parent = t.last_m;
    let mined: Vec<MEntry> = (0..4)
        .map(|_| {
            let m = mine_m_at(&c, &t.id, &parent, &payee, 0, voter());
            parent = m.id();
            m
        })
        .collect();
    let slot = slot_after(&t, &mined);
    let over = raw_t(&c, &t, slot, mined.clone(), vec![]);
    assert_eq!(c.accept_tblock(&over, NOW), Err(ChainError::MinedEpochs(3)));
    let ok = next_t(&c, mined[..3].to_vec(), vec![]).unwrap();
    assert!(matches!(c.accept_tblock(&ok, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
    let rest = next_t(&c, mined[3..].to_vec(), vec![]).unwrap();
    assert!(matches!(c.accept_tblock(&rest, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
}

fn injected(c: &Chain, payee: &Address, txs: Vec<Transaction>) -> Result<AcceptOutcome, ChainError> {
    let mut b = next_t(c, vec![mine_m(c, payee)], vec![]).unwrap();
    b.txs = txs;
    c.accept_tblock(&resign(b), NOW)
}

fn as_reference(mut tx: Transaction) -> Transaction {
    for i in tx.signed_inputs_mut() {
        i.witness = i.witness.to_reference();
    }
    tx
}

fn spend_all(c: &Chain, from: &Keypair, to: &Address, fee: u64) -> Transaction {
    let coins = c.spendable(&addr(from), mh(c) + 1).unwrap();
    let total: u64 = coins.iter().map(|(_, e)| e.out.value.atoms()).sum();
    let spends: Vec<_> = coins.into_iter().map(|(op, e)| (op, e.out, from)).collect();
    build_signed_transfer(&c.params().chain_id, &spends, vec![TxOut::pay(amt(total - fee), *to)]).unwrap()
}

#[test]
fn policy_registers_on_first_spend_and_reverts_on_reorg() {
    let c = chain();
    let (a, b, m) = (kp(1), kp(2), kp(3));
    funded(&c, &a, &m);
    let policy = SpendPolicy::MlDsa65(a.public_key().clone());
    assert_eq!(c.policy(&addr(&a)).unwrap(), None);

    let t1 = pay(&c, &a, &addr(&b), 1_000_000, 10_000);
    assert_eq!(injected(&c, &addr(&m), vec![as_reference(t1.clone())]), Err(ChainError::WitnessForm { tx: 1, input: 0 }));
    let fork = c.tip().unwrap().0;
    let blk = extend(&c, &addr(&m), vec![t1.clone()]);
    assert_eq!(blk.txs, vec![t1]);
    assert_eq!(c.policy(&addr(&a)).unwrap(), Some((policy.clone(), blk.header.ledger_height)));

    let t2 = pay(&c, &a, &addr(&b), 1_000_000, 10_000);
    assert_eq!(injected(&c, &addr(&m), vec![t2.clone()]), Err(ChainError::WitnessForm { tx: 1, input: 0 }));
    let r2 = as_reference(t2.clone());
    assert_eq!(r2.txid(), t2.txid());
    assert_eq!(t2.encode().len() - r2.encode().len(), a.public_key().as_bytes().len());
    let blk2 = extend(&c, &addr(&m), vec![t2]);
    assert_eq!(blk2.txs, vec![r2]);
    assert_eq!(c.policy(&addr(&a)).unwrap(), Some((policy, blk.header.ledger_height)));

    let side = side_branch(&c, &fork, 3, &addr(&kp(4)));
    assert_eq!(c.accept_tblock(&side[0], NOW), Ok(AcceptOutcome::SideChain));
    assert_eq!(c.accept_tblock(&side[1], NOW), Ok(AcceptOutcome::SideChain));
    assert_eq!(c.accept_tblock(&side[2], NOW), Ok(AcceptOutcome::NewTip { disconnected: 2 }));
    assert_eq!(c.policy(&addr(&a)).unwrap(), None);
    let again = pay(&c, &a, &addr(&b), 1_000_000, 10_000);
    assert_eq!(extend(&c, &addr(&m), vec![again.clone()]).txs, vec![again]);
    assert!(c.policy(&addr(&a)).unwrap().is_some());
}

#[test]
fn later_inputs_in_the_same_tx_and_block_reference_the_registration() {
    let c = chain();
    let (a, b, m) = (kp(1), kp(2), kp(3));
    extend(&c, &addr(&a), vec![]);
    funded(&c, &a, &m);
    let both = spend_all(&c, &a, &addr(&b), 20_000);
    assert_eq!(both.signed_inputs().len(), 2);
    assert_eq!(injected(&c, &addr(&m), vec![both.clone()]), Err(ChainError::WitnessForm { tx: 1, input: 1 }));
    assert_eq!(injected(&c, &addr(&m), vec![as_reference(both.clone())]), Err(ChainError::WitnessForm { tx: 1, input: 0 }));
    let blk = extend(&c, &addr(&m), vec![both.clone()]);
    let w: Vec<bool> = blk.txs[0].signed_inputs().iter().map(|i| i.witness.is_reference()).collect();
    assert_eq!(w, [false, true]);
    assert_eq!(blk.txs[0].txid(), both.txid());

    let x = pay(&c, &b, &addr(&b), 5_000_000, 10_000);
    let coin = (OutPoint { txid: x.txid(), index: 0 }, x.outputs()[0].clone(), &b);
    let y = build_signed_transfer(&c.params().chain_id, &[coin], vec![TxOut::pay(amt(4_990_000), addr(&a))]).unwrap();
    assert_eq!(injected(&c, &addr(&m), vec![x.clone(), y.clone()]), Err(ChainError::WitnessForm { tx: 2, input: 0 }));
    let blk = extend(&c, &addr(&m), vec![x.clone(), y]);
    assert_eq!(blk.txs[0], x);
    assert!(blk.txs[1].signed_inputs()[0].witness.is_reference());
    assert_eq!(c.policy(&addr(&b)).unwrap().map(|(_, h)| h), Some(blk.header.ledger_height));
}

#[test]
fn genesis_allocation_and_timed_outputs() {
    use bombyx_tx::{Lock, TimedLock};
    let (a, b, m) = (kp(1), kp(2), kp(3));
    let timed = TxOut { value: amt(2_000_000_000), lock: Lock::Timed(TimedLock { address: addr(&b), unlock: 5 }) };
    let p = bombyx_consensus::ConsensusParams { genesis_allocation: vec![TxOut::pay(amt(1_000_000_000), addr(&a)), timed.clone()], ..params() };
    let c = chain_with(p.clone());
    assert_ne!(c.genesis_id(), chain().genesis_id());
    let g = bombyx_consensus::genesis_block(&p).txs.swap_remove(0);
    assert_eq!(c.tx_by_id(&g.txid()).unwrap(), Some((g.clone(), 0)));
    assert_eq!(balance(&c, &addr(&a)), 1_000_000_000);
    assert_eq!(c.spendable(&addr(&b), 1).unwrap(), vec![]);
    let locked = c.timed_for(&addr(&b)).unwrap();
    assert_eq!(locked, vec![(OutPoint { txid: g.txid(), index: 1 }, crate::UtxoEntry { out: timed.clone(), height: 0, coinbase: false })]);

    let early = pay(&c, &a, &addr(&m), 100_000_000, 10_000);
    extend(&c, &addr(&m), vec![early]);
    assert_eq!(balance(&c, &addr(&m)), 100_000_000);

    let op = locked[0].0;
    let spend = |c: &Chain| {
        build_signed_transfer(&c.params().chain_id, &[(op, timed.clone(), &b)], vec![TxOut::pay(amt(1_999_990_000), addr(&a))]).unwrap()
    };
    let relock = build_signed_transfer(
        &c.params().chain_id,
        &[c.spendable(&addr(&a), mh(&c) + 1).unwrap()[0].clone()].map(|(op, e)| (op, e.out, &a)),
        vec![TxOut { value: amt(899_980_000), lock: Lock::Timed(TimedLock { address: addr(&m), unlock: 1_000 }) }],
    )
    .unwrap();
    extend(&c, &addr(&m), vec![relock.clone()]);
    assert_eq!(c.timed_for(&addr(&m)).unwrap().len(), 1);
    while mh(&c) < 3 {
        extend(&c, &addr(&m), vec![]);
    }
    let (err, injected) = template_and_injected(&c, &addr(&m), spend(&c));
    assert_eq!(err, ChainError::Locked { tx: 1 });
    assert_eq!(c.accept_tblock(&injected, NOW).unwrap_err(), ChainError::Locked { tx: 1 });
    extend(&c, &addr(&m), vec![]);
    assert_eq!(mh(&c), 4);
    extend(&c, &addr(&m), vec![spend(&c)]);
    assert_eq!(c.timed_for(&addr(&b)).unwrap(), vec![]);
    assert_eq!(c.utxo(&op).unwrap(), None);

    let (before, ..) = c.index_snapshot(false);
    let (after, ..) = c.index_snapshot(true);
    assert_eq!(before, after);
    assert_eq!(c.index_snapshot(false), c.index_snapshot(true));
}

#[test]
fn coinbase_may_carry_timed_outputs_only_at_genesis() {
    use bombyx_tx::{Lock, TimedLock, TxError};
    let out = TxOut { value: amt(5), lock: Lock::Timed(TimedLock { address: addr(&kp(1)), unlock: 9 }) };
    assert!(Transaction::Coinbase { height: 0, outputs: vec![out.clone()] }.check_sanity().is_ok());
    assert_eq!(Transaction::Coinbase { height: 1, outputs: vec![out] }.check_sanity(), Err(TxError::CoinbaseLock));
}

#[test]
fn vesting_splits_monthly_after_cliff() {
    use bombyx_consensus::{VESTING_MONTH, vesting};
    use bombyx_tx::{Lock, TimedLock};
    let a = addr(&kp(1));
    let v = vesting(amt(1_000), a, 7, 3).unwrap();
    let got: Vec<_> = v.iter().map(|o| (o.value.atoms(), o.lock.clone())).collect();
    let t = |k: u64| Lock::Timed(TimedLock { address: a, unlock: 7 + k * VESTING_MONTH });
    assert_eq!(got, vec![(333, t(1)), (333, t(2)), (334, t(3))]);
    assert_eq!(VESTING_MONTH, 21_900);
    assert_eq!(vesting(amt(2), a, 0, 3), None);
    assert_eq!(vesting(amt(2), a, 0, 0), None);
}

#[test]
fn attacker_side_block_flood_does_not_block_honest_reorg() {
    use crate::testkit::sign;
    let p = committee_params();
    let c = chain_with(p.clone());
    let attacker = bombyx_crypto::VoteKeypair::from_seed(&[0xD1; 32]);
    let honest = bombyx_crypto::VoteKeypair::from_seed(&[0xD2; 32]);

    // Build initial chain of 6 mined blocks where attacker holds height 4 (1 of 4 committee seats at epoch 3: heights 3..=6).
    for h in 1..=6u64 {
        let pos = tip_pos(&c);
        let k = if h == 4 { &attacker } else { &honest };
        let m = mine_m_at(&c, &pos.id, &pos.last_m, &addr(&kp(2)), 0, k);
        let s = slot_after(&pos, std::slice::from_ref(&m));
        let b = sign(raw_t(&c, &pos, s, vec![m], vec![]), k);
        c.accept_tblock(&b, NOW).unwrap();
    }
    let fork_pos = tip_pos(&c);
    // Advance active tip by 2 honest mined blocks (height += 2).
    for _ in 0..2 {
        let pos = tip_pos(&c);
        let m = mine_m_at(&c, &pos.id, &pos.last_m, &addr(&kp(2)), 0, &honest);
        let s = slot_after(&pos, std::slice::from_ref(&m));
        let b = sign(raw_t(&c, &pos, s, vec![m], vec![]), &honest);
        c.accept_tblock(&b, NOW).unwrap();
    }
    let before_tip = c.tip().unwrap();

    // Attacker floods empty side blocks on its committee primary slots:
    // 1) Non-linear branching spam (siblings off the same parent) hits MAX_EMPTY_SIDE_PER_KEY = 64.
    // 2) Linear stale-work empty run (entry.work < tip.work) hits max_stale_work_run (360 on devnet).
    let attacker_key = attacker.public_key().key_id();
    let mut next_slot = fork_pos.slot;
    let mut branch_capped = false;
    for _ in 0..70 {
        next_slot += 1;
        while !c.leader_keys(&fork_pos.id, next_slot, &[]).unwrap().contains(&attacker_key) {
            next_slot += 1;
        }
        let sb = sign(raw_t(&c, &fork_pos, next_slot, vec![], vec![]), &attacker);
        match c.accept_tblock(&sb, NOW) {
            Ok(AcceptOutcome::SideChain) => {}
            Err(ChainError::NotAfterFinal) => {
                branch_capped = true;
                break;
            }
            other => panic!("unexpected attacker branching side block outcome: {other:?}"),
        }
    }
    assert!(branch_capped, "attacker branching spam must hit its per-key 64-block cap");

    // Linear stale-work empty run also hits its bounded cap (360 on devnet).
    // Start linear chain from the first accepted side block off fork_pos.
    let first_slot = {
        let mut s = fork_pos.slot + 1;
        while !c.leader_keys(&fork_pos.id, s, &[]).unwrap().contains(&attacker_key) {
            s += 1;
        }
        s
    };
    let mut attacker_cur = advance(&fork_pos, &sign(raw_t(&c, &fork_pos, first_slot, vec![], vec![]), &attacker));
    let mut linear_capped = false;
    for _ in 0..400 {
        let mut s = attacker_cur.slot + 1;
        while !c.leader_keys(&attacker_cur.id, s, &[]).unwrap().contains(&attacker_key) {
            s += 1;
        }
        let sb = sign(raw_t(&c, &attacker_cur, s, vec![], vec![]), &attacker);
        match c.accept_tblock(&sb, NOW) {
            Ok(AcceptOutcome::SideChain) => {
                attacker_cur = advance(&attacker_cur, &sb);
            }
            Err(ChainError::NotAfterFinal) => {
                linear_capped = true;
                break;
            }
            other => panic!("unexpected attacker linear side block outcome: {other:?}"),
        }
    }
    assert!(linear_capped, "attacker linear stale-work empty run must hit its bounded cap");

    // Honest leader builds a competing 3-mined-block branch from the exact same fork point;
    // the first two blocks are lower-ranked (SideChain), and the third must trigger a clean reorg.
    let mut hpos = fork_pos;
    for step in 0..3 {
        let m = mine_m_at(&c, &hpos.id, &hpos.last_m, &addr(&kp(3)), 10 + step, &honest);
        let s = slot_after(&hpos, std::slice::from_ref(&m)) + p.ledger.backup_after_slots;
        let hb = sign(raw_t(&c, &hpos, s, vec![m], vec![]), &honest);
        let out = c.accept_tblock(&hb, NOW).expect("honest competing branch must never be blocked by attacker's side cap");
        hpos = advance(&hpos, &hb);
        if step == 2 {
            assert!(matches!(out, AcceptOutcome::NewTip { disconnected } if disconnected == 2), "got {out:?}");
        }
    }
    let after_tip = c.tip().unwrap();
    assert_eq!(after_tip.0, hpos.id);
    assert!(after_tip.1.mining_height > before_tip.1.mining_height);
}

#[test]
fn deep_single_producer_fork_reorgs_past_side_cap() {
    use crate::testkit::sign;
    for depth in [80u64, 120u64] {
        let p = committee_params();
        let c = chain_with(p.clone());
        let prod_a = bombyx_crypto::VoteKeypair::from_seed(&[0xE1; 32]);
        let prod_b = bombyx_crypto::VoteKeypair::from_seed(&[0xE2; 32]);

        // Seed a 4-seat committee where both prod_a and prod_b hold seats (finality stays at genesis).
        for h in 1..=6u64 {
            let pos = tip_pos(&c);
            let k = if h % 2 == 0 { &prod_a } else { &prod_b };
            let m = mine_m_at(&c, &pos.id, &pos.last_m, &addr(&kp(2)), 0, k);
            let s = slot_after(&pos, std::slice::from_ref(&m));
            let b = sign(raw_t(&c, &pos, s, vec![m], vec![]), k);
            c.accept_tblock(&b, NOW).unwrap();
        }
        let fork_pos = tip_pos(&c);

        // Build active branch A of `depth` empty-mined tblocks by prod_a.
        let key_a = prod_a.public_key().key_id();
        let mut pos_a = fork_pos;
        for _ in 0..depth {
            let mut next_slot = pos_a.slot + 1;
            while !c.leader_keys(&pos_a.id, next_slot, &[]).unwrap().contains(&key_a) {
                next_slot += 1;
            }
            let b = sign(raw_t(&c, &pos_a, next_slot, vec![], vec![]), &prod_a);
            assert!(matches!(c.accept_tblock(&b, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
            pos_a = advance(&pos_a, &b);
        }
        assert_eq!(c.tip().unwrap().1.ledger_height, fork_pos.lh + depth);

        // Build competing single-producer branch B of `depth + 1` empty-mined tblocks by prod_b
        // (well past MAX_EMPTY_SIDE_PER_KEY = 64); every block must be accepted and the last must reorg cleanly.
        let key_b = prod_b.public_key().key_id();
        let mut pos_b = fork_pos;
        for i in 0..=depth {
            let mut next_slot = pos_b.slot + 1;
            while !c.leader_keys(&pos_b.id, next_slot, &[]).unwrap().contains(&key_b) {
                next_slot += 1;
            }
            let b = sign(raw_t(&c, &pos_b, next_slot, vec![], vec![]), &prod_b);
            let out = c
                .accept_tblock(&b, NOW)
                .unwrap_or_else(|e| panic!("depth={depth} step={i} rejected: {e}"));
            pos_b = advance(&pos_b, &b);
            if i < depth {
                assert_eq!(out, AcceptOutcome::SideChain, "depth={depth} step={i}");
            } else {
                assert_eq!(out, AcceptOutcome::NewTip { disconnected: depth as usize }, "depth={depth}");
            }
        }
        assert_eq!(c.tip().unwrap().0, pos_b.id);
        assert_eq!(c.tip().unwrap().1.ledger_height, fork_pos.lh + depth + 1);
    }
}

#[test]
fn deep_fork_side_caps_locator_and_mined_difficulty_liveness() {
    use crate::testkit::sign;
    let p = committee_params();
    let c = chain_with(p.clone());
    let prod_a = bombyx_crypto::VoteKeypair::from_seed(&[0xF1; 32]);
    let prod_b = bombyx_crypto::VoteKeypair::from_seed(&[0xF2; 32]);

    for h in 1..=6u64 {
        let pos = tip_pos(&c);
        let k = if h % 2 == 0 { &prod_a } else { &prod_b };
        let m = mine_m_at(&c, &pos.id, &pos.last_m, &addr(&kp(2)), 0, k);
        let s = slot_after(&pos, std::slice::from_ref(&m));
        let b = sign(raw_t(&c, &pos, s, vec![m], vec![]), k);
        c.accept_tblock(&b, NOW).unwrap();
    }
    let fork_pos = tip_pos(&c);

    // Active branch A advances 1 mined block + 10 empty blocks.
    let m_a = mine_m_at(&c, &fork_pos.id, &fork_pos.last_m, &addr(&kp(2)), 0, &prod_a);
    let s_a = slot_after(&fork_pos, std::slice::from_ref(&m_a));
    let b_a0 = sign(raw_t(&c, &fork_pos, s_a, vec![m_a], vec![]), &prod_a);
    c.accept_tblock(&b_a0, NOW).unwrap();
    let key_a = prod_a.public_key().key_id();
    let mut pos_a = advance(&fork_pos, &b_a0);
    for _ in 0..10 {
        let mut s = pos_a.slot + 1;
        while !c.leader_keys(&pos_a.id, s, &[]).unwrap().contains(&key_a) {
            s += 1;
        }
        let b = sign(raw_t(&c, &pos_a, s, vec![], vec![]), &prod_a);
        c.accept_tblock(&b, NOW).unwrap();
        pos_a = advance(&pos_a, &b);
    }

    // Earlier unrelated short side fork F1 from prod_b (high ledger_height) must NOT poison later fork F2.
    let key_b = prod_b.public_key().key_id();
    let mut pos_f1 = pos_a;
    for _ in 0..5 {
        let mut s = pos_f1.slot + 1;
        while !c.leader_keys(&pos_f1.id, s, &[]).unwrap().contains(&key_b) {
            s += 1;
        }
        let b = sign(raw_t(&c, &pos_f1, s, vec![], vec![]), &prod_b);
        c.accept_tblock(&b, NOW).unwrap();
        pos_f1 = advance(&pos_f1, &b);
    }
    // Wait: F1 extends pos_a so it becomes tip; advance prod_a past F1 so F1 is an active chain and build F2 off fork_pos.
    let mut pos_f2 = fork_pos;
    // Competing honest branch F2 starts at lower work with 80 empty blocks (> MAX_EMPTY_SIDE_PER_KEY=64),
    // then mines 2 blocks to overtake active work and reorg cleanly.
    for _ in 0..80 {
        let mut s = pos_f2.slot + 1;
        while !c.leader_keys(&pos_f2.id, s, &[]).unwrap().contains(&key_b) {
            s += 1;
        }
        let b = sign(raw_t(&c, &pos_f2, s, vec![], vec![]), &prod_b);
        assert_eq!(c.accept_tblock(&b, NOW).unwrap(), AcceptOutcome::SideChain);
        pos_f2 = advance(&pos_f2, &b);
    }

    // Chain::locator_from on a deep SideChain tip must start at that side tip and step back to fork_pos and genesis.
    let loc = c.locator_from(&pos_f2.id).unwrap();
    assert_eq!(loc.first(), Some(&pos_f2.id));
    assert!(loc.contains(&c.active_id(0).unwrap().unwrap()));

    // Now F2 mines 2 blocks and cleanly overtakes active branch.
    for step in 0..2 {
        let m = mine_m_at(&c, &pos_f2.id, &pos_f2.last_m, &addr(&kp(3)), 20 + step, &prod_b);
        let s = slot_after(&pos_f2, std::slice::from_ref(&m)) + p.ledger.backup_after_slots;
        let b = sign(raw_t(&c, &pos_f2, s, vec![m], vec![]), &prod_b);
        let out = c.accept_tblock(&b, NOW).unwrap();
        pos_f2 = advance(&pos_f2, &b);
        if step == 1 {
            assert!(matches!(out, AcceptOutcome::NewTip { .. }), "expected reorg, got {out:?}");
        }
    }
    assert_eq!(c.tip().unwrap().0, pos_f2.id);

    // Mined-block difficulty guard: a single-step >64x ASERT collapse via huge timestamp jump on a side parent
    // must be rejected (DoS protection), while a normal-timestamp fork block off the same parent is accepted.
    let mut dp = params();
    dp.asert.half_life_secs = 60;
    dp.genesis_target = bombyx_primitives::round_to_compact(dp.asert.pow_limit >> 10);
    dp.max_future_secs = 10_000;
    let dc = chain_with(dp);
    for _ in 0..5 {
        extend(&dc, &addr(&kp(2)), vec![]);
    }
    let fork_m = dc.mined_at(2).unwrap().unwrap().0;
    let fork_t = dc.active_id(2).unwrap().unwrap();
    let base_ts = mined_time(&dc, 3);
    // Normal timestamp fork block is accepted.
    let (mut ok_h, ok_cb) = dc.mined_template(&fork_t, &fork_m, addr(&kp(4)), voter().public_key().key_id(), base_ts + 5).unwrap();
    let ok_cert = DevHashWork::mine(&mut ok_h, 0, u64::MAX).unwrap();
    let ok_m = MEntry { header: ok_h, coinbase: ok_cb, vote_pk: voter().public_key().clone() };
    assert_eq!(dc.accept_mined(&ok_m, &ok_cert, NOW), Ok(MinedOutcome::Accepted));
    // Extreme >64x single-step ASERT collapse (+700s with 60s half_life = >1000x easier than parent) is rejected.
    // next_target_for uses parent.timestamp, so we first accept one block with +700s timestamp and then its child
    // sees >64x collapsed target compared to parent -> rejected by the 64x parent-vs-child guard.
    let (mut jump_h, jump_cb) = dc.mined_template(&fork_t, &fork_m, addr(&kp(4)), voter().public_key().key_id(), base_ts + 700).unwrap();
    let jump_cert = DevHashWork::mine(&mut jump_h, 0, u64::MAX).unwrap();
    let jump_m = MEntry { header: jump_h, coinbase: jump_cb, vote_pk: voter().public_key().clone() };
    assert_eq!(dc.accept_mined(&jump_m, &jump_cert, NOW), Ok(MinedOutcome::Accepted));
    let (mut col_h, col_cb) = dc.mined_template(&fork_t, &jump_m.id(), addr(&kp(4)), voter().public_key().key_id(), base_ts + 705).unwrap();
    let col_cert = DevHashWork::mine(&mut col_h, 0, u64::MAX).unwrap();
    let col_m = MEntry { header: col_h, coinbase: col_cb, vote_pk: voter().public_key().clone() };
    assert_eq!(dc.accept_mined(&col_m, &col_cert, NOW), Err(ChainError::NotAfterFinal));
}

#[test]
fn side_tblock_nonempty_reuse_and_mined_vote_key_rotation_are_bounded() {
    use crate::testkit::sign;
    let mut p = committee_params();
    p.ledger.final_depth = 3;
    p.coinbase_maturity = 20;
    let c = chain_with(p.clone());
    let prod = bombyx_crypto::VoteKeypair::from_seed(&[0xC3; 32]);

    for _ in 1..=6u64 {
        let pos = tip_pos(&c);
        let m = mine_m_at(&c, &pos.id, &pos.last_m, &addr(&kp(2)), 0, &prod);
        let s = slot_after(&pos, std::slice::from_ref(&m));
        let b = sign(raw_t(&c, &pos, s, vec![m], vec![]), &prod);
        c.accept_tblock(&b, NOW).unwrap();
    }
    let fork_pos = tip_pos(&c);
    // Advance tip by 2 mined blocks; remember the first mined block M to try reusing it in side blocks.
    let m1 = mine_m_at(&c, &fork_pos.id, &fork_pos.last_m, &addr(&kp(2)), 0, &prod);
    let s1 = slot_after(&fork_pos, std::slice::from_ref(&m1));
    let b1 = sign(raw_t(&c, &fork_pos, s1, vec![m1.clone()], vec![]), &prod);
    c.accept_tblock(&b1, NOW).unwrap();
    let p2 = tip_pos(&c);
    let m2 = mine_m_at(&c, &p2.id, &p2.last_m, &addr(&kp(2)), 0, &prod);
    let s2 = slot_after(&p2, std::slice::from_ref(&m2));
    let b2 = sign(raw_t(&c, &p2, s2, vec![m2], vec![]), &prod);
    c.accept_tblock(&b2, NOW).unwrap();

    // Non-empty side block reuse of honest mined block M1 off fork_pos must cap at 2 per (parent, leader_key).
    let mut accepted_nonempty = 0usize;
    let mut rejected_nonempty = false;
    let mut first_side_id = None;
    for i in 1..=5u64 {
        let s = s1 + p.ledger.backup_after_slots + i;
        let sb = sign(raw_t(&c, &fork_pos, s, vec![m1.clone()], vec![]), &prod);
        match c.accept_tblock(&sb, NOW) {
            Ok(AcceptOutcome::SideChain) => {
                if first_side_id.is_none() {
                    first_side_id = Some(sb.id());
                }
                accepted_nonempty += 1;
            }
            Err(ChainError::NotAfterFinal) => {
                rejected_nonempty = true;
                break;
            }
            other => panic!("unexpected non-empty side outcome: {other:?}"),
        }
    }
    assert_eq!(accepted_nonempty, 2);
    assert!(rejected_nonempty, "reusing honest mined block M in side tblocks must cap at 2");

    // Advancing finality past fork_pos + 2 must prune orphaned side block payloads from BLOCKS.
    for _ in 0..6 {
        let pos = tip_pos(&c);
        let m = mine_m_at(&c, &pos.id, &pos.last_m, &addr(&kp(2)), 0, &prod);
        let s = slot_after(&pos, std::slice::from_ref(&m));
        let b = sign(raw_t(&c, &pos, s, vec![m], vec![]), &prod);
        c.accept_tblock(&b, NOW).unwrap();
    }
    assert!(c.block(&first_side_id.unwrap()).unwrap().is_none(), "move_final must prune orphaned side block payloads");

    // Mined side-block vote_key rotation off an unfinalized parent must hit MAX_MINED_PER_PARENT_GLOBAL = 32.
    let anchor_pos = tip_pos(&c);
    let mut parent_pos = tip_pos(&c);
    let m_tip = mine_m_at(&c, &parent_pos.id, &parent_pos.last_m, &addr(&kp(2)), 0, &prod);
    let s_tip = slot_after(&parent_pos, std::slice::from_ref(&m_tip));
    let b_tip = sign(raw_t(&c, &parent_pos, s_tip, vec![m_tip], vec![]), &prod);
    c.accept_tblock(&b_tip, NOW).unwrap();
    parent_pos = anchor_pos;
    let mut accepted_mined = 0usize;
    let mut capped_mined = false;
    for i in 1..=40u8 {
        let fresh = bombyx_crypto::VoteKeypair::from_seed(&[i.wrapping_add(0x40); 32]);
        let (mut mh, cb) = c
            .mined_template(
                &parent_pos.id,
                &parent_pos.last_m,
                addr(&kp(4)),
                fresh.public_key().key_id(),
                mined_time(&c, parent_pos.mh + 1) + u64::from(i),
            )
            .unwrap();
        let cert = DevHashWork::mine(&mut mh, 0, u64::MAX).unwrap();
        let me = MEntry { header: mh, coinbase: cb, vote_pk: fresh.public_key().clone() };
        match c.accept_mined(&me, &cert, NOW) {
            Ok(MinedOutcome::Accepted) => accepted_mined += 1,
            Err(ChainError::NotAfterFinal) => {
                capped_mined = true;
                break;
            }
            other => panic!("unexpected accept_mined outcome: {other:?}"),
        }
    }
    assert_eq!(accepted_mined, 32);
    assert!(capped_mined, "rotating vote_key must still hit MAX_MINED_PER_PARENT_GLOBAL");
}
