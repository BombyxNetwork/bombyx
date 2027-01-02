use std::sync::Arc;

use bombyx_chain::Chain;
use bombyx_chain::guard::VoteGuard;
use bombyx_chain::testkit;
use bombyx_consensus::{Certificate, ConsensusParams, DevHashWork, Header, MEntry};
use bombyx_crypto::{Address, Keypair, VoteKeypair};
use bombyx_net::NodeHandle;
use bombyx_primitives::{Amount, Hash48, U256, block_reward, block_work, meets_target};
use bombyx_prover::{Outcome, ShareReply, encode_share, pool_info, pool_job, pool_share};
use bombyx_wallet::address_of;
use bombyx_wallet::rpc::Rpc;
use bombyx_wallet::http::{Client, http};

use crate::api::App;
use crate::ledger::pplns;
use crate::pool::{Accepted, Config, Job, MAX_SHARE_BODY, Pool, Reject, share_target};
use crate::store::{BlockStatus, Store};

const SHIFT: u32 = 4;
const FEE_BPS: u64 = 100;
const MAT: u64 = 10;
const FINAL_DEPTH: u64 = 3;

struct Net {
    node: Arc<NodeHandle>,
    pool: Pool,
    owner: Address,
}

fn node() -> (Arc<NodeHandle>, Rpc) {
    let mut p = ConsensusParams { coinbase_maturity: MAT, ..testkit::params() };
    p.ledger.final_depth = FINAL_DEPTH;
    let c = Chain::open_in_memory(p, Box::new(DevHashWork)).unwrap();
    let voter = bombyx_net::Voter { keys: vec![VoteKeypair::from_seed(&[0x5a; 32])], guard: VoteGuard::open_in_memory(&c).unwrap() };
    let n = Arc::new(bombyx_net::start_with(c, bombyx_net::Config::default(), Some(voter)).unwrap());
    let rpc = bombyxd::rpc::spawn_loopback(Arc::new(bombyxd::Service::new(n.clone()))).unwrap();
    (n, rpc)
}

fn net(tag: &str) -> Net {
    let (node, rpc) = node();
    let owner = address_of(&pool_key());
    let dir = std::env::temp_dir().join(format!("bombyx-pool-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config {
        rpc,
        address: owner,
        share_shift: SHIFT,
        fee_bps: FEE_BPS,
        window_factor: 2,
        vardiff: crate::vardiff::VardiffConfig::disabled(SHIFT),
    };
    let pool = Pool::new(cfg, Store::open(&dir.join("pool.redb")).unwrap(), Box::new(DevHashWork), MAT).unwrap();
    Net { node, pool, owner }
}

fn pool_key() -> Keypair {
    Keypair::from_seed(&[0x77; 32])
}

fn miner(i: u8) -> Address {
    address_of(&Keypair::from_seed(&[i; 32]))
}

fn is_block(h: &Header) -> bool {
    let mut v = [0u8; 32];
    v.copy_from_slice(&h.statement_commitment.as_bytes()[..32]);
    meets_target(&v, h.target)
}

fn find(job: &Job, start: &mut u64, want_block: bool) -> (Header, Certificate) {
    loop {
        let mut h = job.header;
        let c = DevHashWork::mine_bound(&mut h, job.share_target, *start, u64::MAX).unwrap();
        *start = u64::from_le_bytes(c.proof.as_slice().try_into().unwrap()) + 1;
        if is_block(&h) == want_block {
            return (h, c);
        }
    }
}

fn wait_mined(n: &NodeHandle, height: u64) {
    let t0 = std::time::Instant::now();
    while n.info().unwrap().mining_height < height {
        assert!(t0.elapsed() < std::time::Duration::from_secs(60), "ledger did not reach mining height {height}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn external_block(n: &NodeHandle, payee: Address) {
    let t = n.mined_template(payee).unwrap();
    let mut header = t.header;
    let cert = DevHashWork::mine(&mut header, 0, u64::MAX).unwrap();
    n.submit_mined(MEntry { header, coinbase: t.coinbase, vote_pk: t.vote_pk }, cert).unwrap();
    wait_mined(n, header.height);
}

fn wait_included(n: &NodeHandle, txid: bombyx_primitives::Hash48) -> u64 {
    let t0 = std::time::Instant::now();
    loop {
        if let Some(t) = n.tx(txid).unwrap() {
            return t.mining_height;
        }
        assert!(t0.elapsed() < std::time::Duration::from_secs(60), "transaction {txid} was not included");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn mine_to(n: &NodeHandle, mining_height: u64) {
    while n.info().unwrap().mining_height < mining_height {
        external_block(n, miner(9));
    }
}

fn after_tip_check() {
    std::thread::sleep(crate::pool::TIP_CHECK + std::time::Duration::from_millis(20));
}

#[test]
fn share_target_rounding() {
    let t = bombyx_primitives::round_to_compact(U256::one() << 200);
    assert_eq!(share_target(t, 8), t << 8);
    assert_eq!(share_target(t, 0), t);
    let big = share_target(U256::MAX >> 4, 64);
    assert!(big >= U256::MAX >> 4 && bombyx_primitives::round_to_compact(big) == big);
}

#[test]
fn pplns_credits_match_window_and_conserve() {
    let t = net("pplns");
    let job = t.pool.job(1000).unwrap();
    assert_eq!(job.share_target, share_target(job.header.target, SHIFT));
    assert_eq!(job.header.height, 1);
    let mut start = 0;
    for (m, k) in [(1u8, 3), (2, 2), (3, 1)] {
        for _ in 0..k {
            let (h, c) = find(&job, &mut start, false);
            let r = t.pool.submit_share(miner(m), Default::default(), &encode_share(&h, &c), 1000).unwrap().unwrap();
            assert!(matches!(r, Accepted::Share { .. }));
        }
    }
    let (h, c) = find(&job, &mut start, true);
    let r = t.pool.submit_share(miner(3), Default::default(), &encode_share(&h, &c), 1000).unwrap().unwrap();
    let Accepted::Block { seq, id, outcome } = r else { panic!("{r:?}") };
    assert_eq!((seq, outcome), (6, Outcome::Accepted));
    wait_mined(&t.node, 1);
    assert_eq!(t.node.seat(1).unwrap(), Some((id, None)));

    let next = t.pool.job(1000).unwrap();
    assert_eq!((next.header.height, next.header.parent), (2, id));
    let (ho, co) = find(&job, &mut start, false);
    assert_eq!(t.pool.submit_share(miner(1), Default::default(), &encode_share(&ho, &co), 1003).unwrap(), Err(Reject::Stale));

    let coinbase = block_reward(1);
    let blocks = t.pool.store.blocks().unwrap();
    assert_eq!(blocks.len(), 1);
    let b = blocks[0];
    assert_eq!((b.height, b.coinbase, b.finder, b.status), (1, coinbase, miner(3), BlockStatus::Pending));
    let w = block_work(job.share_target);
    let expect = pplns(
        [3u8, 3, 2, 2, 1, 1, 1].iter().map(|&m| (miner(m), w)),
        block_work(job.header.target) * 2,
        coinbase,
        FEE_BPS,
    )
    .unwrap();
    let mut got = t.pool.store.credits(&id).unwrap();
    got.sort();
    assert_eq!(got, expect.credits);
    assert_eq!(b.pool, expect.pool);
    let paid: u64 = got.iter().map(|c| c.1.atoms()).sum();
    assert_eq!(paid + b.pool.atoms(), coinbase.atoms(), "conserved to the atom");
    let dist = coinbase.atoms() - coinbase.atoms() / 100;
    let c1 = got.iter().find(|c| c.0 == miner(1)).unwrap().1.atoms();
    assert_eq!(c1, dist * 3 / 7);
    assert_eq!(t.node.spendable(t.owner).unwrap().len(), 0, "coinbase not yet mature");

    let s = t.pool.store.miner(&miner(3)).unwrap();
    assert_eq!((s.shares, s.work, s.matured), (2, w * 2, Amount::ZERO));
    assert_eq!(s.pending, got.iter().find(|c| c.0 == miner(3)).unwrap().1);

    for _ in 0..MAT + FINAL_DEPTH - 1 {
        external_block(&t.node, miner(9));
    }
    assert!(t.pool.settle().unwrap().is_empty());
    external_block(&t.node, miner(9));
    let done = t.pool.settle().unwrap();
    assert_eq!((done.len(), done[0].status), (1, BlockStatus::Matured));
    let s = t.pool.store.miner(&miner(3)).unwrap();
    assert_eq!((s.pending, s.matured.atoms() > 0), (Amount::ZERO, true));
    assert!(t.pool.settle().unwrap().is_empty(), "decided only once");
    assert_eq!(t.node.spendable(t.owner).unwrap().len(), 1);
}

#[test]
fn rejects_duplicate_tampered_invalid_and_oversized() {
    let t = net("reject");
    let job = t.pool.job(1000).unwrap();
    let mut start = 0;
    let (h, c) = find(&job, &mut start, false);
    let body = encode_share(&h, &c);
    assert!(t.pool.submit_share(miner(1), Default::default(), &body, 1000).unwrap().is_ok());
    assert_eq!(t.pool.submit_share(miner(1), Default::default(), &body, 1000).unwrap(), Err(Reject::Duplicate));
    assert_eq!(t.pool.submit_share(miner(2), Default::default(), &body, 1000).unwrap(), Err(Reject::Duplicate));
    let mut h2 = h;
    h2.timestamp += 1;
    let r = t.pool.submit_share(miner(1), Default::default(), &encode_share(&h2, &c), 1000).unwrap();
    assert_eq!(r, Err(Reject::Invalid("unknown job".into())));
    let mut h3 = h;
    h3.statement_commitment = Hash48([1; 48]);
    assert!(matches!(t.pool.submit_share(miner(1), Default::default(), &encode_share(&h3, &c), 1000).unwrap(), Err(Reject::Invalid(_))));
    let mut hl = job.header;
    let loose = job.share_target << 8;
    let mut s = 0;
    let cl = loop {
        let c = DevHashWork::mine_bound(&mut hl, loose, s, u64::MAX).unwrap();
        let mut v = [0u8; 32];
        v.copy_from_slice(&hl.statement_commitment.as_bytes()[..32]);
        if !meets_target(&v, job.share_target) {
            break c;
        }
        s = u64::from_le_bytes(c.proof.as_slice().try_into().unwrap()) + 1;
    };
    let r = t.pool.submit_share(miner(1), Default::default(), &encode_share(&hl, &cl), 1000).unwrap();
    assert!(matches!(r, Err(Reject::Invalid(ref m)) if m.contains("share")), "{r:?}");
    assert!(matches!(t.pool.submit_share(miner(1), Default::default(), &body[..249], 1000).unwrap(), Err(Reject::Invalid(_))));
    assert!(matches!(t.pool.submit_share(miner(1), Default::default(), &vec![0; MAX_SHARE_BODY + 1], 1000).unwrap(), Err(Reject::Invalid(_))));
    assert_eq!(t.pool.store.share_count().unwrap(), 1);
}

#[test]
fn stale_jobs_and_orphaned_block() {
    let t = net("stale");
    let old = t.pool.job(1000).unwrap();
    let mut start = 0;
    let (hs, cs) = find(&old, &mut start, false);
    let (hb, cb) = find(&old, &mut start, true);
    external_block(&t.node, miner(9));
    after_tip_check();
    let new = t.pool.job(1001).unwrap();
    assert_ne!(new.id(), old.id());
    assert_eq!(new.header.height, 2);
    assert!(matches!(t.pool.submit_share(miner(1), Default::default(), &encode_share(&hs, &cs), 1003).unwrap(), Ok(Accepted::Share { .. })));
    let r = t.pool.submit_share(miner(1), Default::default(), &encode_share(&hb, &cb), 1003).unwrap().unwrap();
    let Accepted::Block { id, outcome, .. } = r else { panic!("{r:?}") };
    assert_eq!(outcome, Outcome::Accepted);
    let (hs2, cs2) = find(&old, &mut start, false);
    assert_eq!(t.pool.submit_share(miner(1), Default::default(), &encode_share(&hs2, &cs2), 1004).unwrap(), Err(Reject::Stale));
    external_block(&t.node, miner(9));
    after_tip_check();
    t.pool.job(1010).unwrap();
    let (hs3, cs3) = find(&new, &mut start, false);
    assert!(t.pool.submit_share(miner(1), Default::default(), &encode_share(&hs3, &cs3), 1010).unwrap().is_ok(), "same height as the new tip: accepted within grace");
    let (hs4, cs4) = find(&old, &mut start, false);
    assert_eq!(t.pool.submit_share(miner(1), Default::default(), &encode_share(&hs4, &cs4), 1010).unwrap(), Err(Reject::Stale));
    for _ in 0..MAT + FINAL_DEPTH {
        external_block(&t.node, miner(9));
    }
    let done = t.pool.settle().unwrap();
    assert_eq!((done.len(), done[0].id, done[0].status), (1, id, BlockStatus::Orphaned));
    let s = t.pool.store.miner(&miner(1)).unwrap();
    assert_eq!((s.pending, s.matured), (Amount::ZERO, Amount::ZERO));
    assert!(s.orphaned.atoms() > 0);
}

#[test]
fn http_signed_shares_and_theft() {
    let t = net("http");
    let owner = t.owner;
    let app = App::new(t.pool);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = l.local_addr().unwrap();
    rt.spawn(crate::api::serve(l, app.clone(), Arc::new(pool_key())));

    let i = pool_info(addr).unwrap();
    assert_eq!(i.pool, owner);
    let client = |k: u8| Client { addr: addr.into(), chain: i.chain, service: i.pool, signer: Keypair::from_seed(&[k; 32]).into() };
    let (tpl, st) = pool_job(addr).unwrap();
    assert_eq!(st, share_target(tpl.header.target, SHIFT));
    let job = Job { header: tpl.header, share_target: st, coinbase: Amount::ZERO, issued: 0 };
    let mut start = 0;
    let (h, c) = find(&job, &mut start, false);
    assert!(matches!(pool_share(&client(1), "rig-1", &h, &c).unwrap(), ShareReply::Share { .. }));
    let e = pool_share(&client(2), "", &h, &c).unwrap_err();
    assert!(e.contains("409") && e.contains("duplicate"), "{e}");
    let (h2, c2) = find(&job, &mut start, false);
    assert_eq!(http(addr, "POST", "/v1/share", &[], &encode_share(&h2, &c2)).unwrap().status, 401);
    let wrong = Client { service: Address(bombyx_primitives::Hash32([7; 32])), ..client(1) };
    let e = pool_share(&wrong, "", &h2, &c2).unwrap_err();
    assert!(e.contains("service identity"), "{e}");
    assert!(http(bombyx_wallet::http::Endpoint::Plain(addr), "GET", "/v1/info", &[], b"").is_err());
    assert_eq!(http(addr, "POST", "/v1/share", &[], &vec![0; MAX_SHARE_BODY + 1]).unwrap().status, 413);
    {
        use bombyx_wallet::http::{HDR_AUTH, HDR_NONCE, HDR_TIME};
        let body = encode_share(&h2, &c2);
        let (time, nonce) = (bombyx_wallet::http::now(), 42u64);
        let r = bombyx_wallet::service::Request { method: "POST", path: "/v1/share?worker=alice", body: &body, time, nonce };
        let auth = bombyx_wallet::service::sign_request(&i.chain, &i.pool, &Keypair::from_seed(&[1; 32]), &r).unwrap();
        let hdrs = [(HDR_TIME, time.to_string()), (HDR_NONCE, nonce.to_string()), (HDR_AUTH, hex::encode(auth.to_bytes()))];
        assert_eq!(http(addr, "POST", "/v1/share?worker=mallory", &hdrs, &body).unwrap().status, 401);
        let e = pool_share(&client(1), "bad%20name", &h2, &c2).unwrap_err();
        assert!(e.contains("400") && e.contains("worker"), "{e}");
    }
    let (hb, cb) = find(&job, &mut start, true);
    let r = pool_share(&client(1), "rig-2", &hb, &cb).unwrap();
    assert!(matches!(r, ShareReply::Block { outcome: Outcome::Accepted, .. }), "{r:?}");
    let get = |p: &str| http(addr, "GET", p, &[], b"").unwrap().json().unwrap();
    let v = get(&format!("/v1/miner/{}", miner(1).0));
    assert_eq!(v["shares"], 2);
    assert!(v["pending_atoms"].as_str().unwrap().parse::<u64>().unwrap() > 0);
    let names: Vec<&str> = v["hashrate"]["workers"].as_array().unwrap().iter().map(|w| w["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["rig-1", "rig-2"]);
    assert_eq!(v["hashrate"]["shares"], 2);
    assert!(v["hashrate"]["rate"].as_str().unwrap().starts_with("0x"));
    let v = get("/v1/blocks");
    assert_eq!(v["blocks"].as_array().unwrap().len(), 1);
    assert_eq!(v["blocks"][0]["status"], "pending");
    assert!(v["next_before"].is_null());
    assert_eq!(http(addr, "GET", "/v1/blocks?limit=0", &[], b"").unwrap().status, 400);
    let v = get("/v1/stats");
    assert_eq!((v["shares"].as_u64(), v["blocks"]["pending"].as_u64(), v["hashrate"]["miners"].as_u64()), (Some(2), Some(1), Some(1)));
    assert_eq!(get("/v1/payouts")["payouts"], serde_json::json!([]));
    assert_eq!(get("/v1/info")["pool_address"], owner.to_text(bombyx_crypto::NetClass::Dev));
}

#[test]
fn rate_limits_and_public_router() {
    let t = net("limit");
    let app = App::with_limits(t.pool, crate::api::Limits { rate: 1, burst: 1 });
    let rt = tokio::runtime::Runtime::new().unwrap();
    let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = l.local_addr().unwrap();
    let svc = crate::api::router(app.clone()).into_make_service_with_connect_info::<std::net::SocketAddr>();
    rt.spawn(async move { axum::serve(l, svc).await });
    let pl = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let paddr = pl.local_addr().unwrap();
    rt.spawn(async move { axum::serve(pl, crate::api::public_router(app)).await });
    let ep = bombyx_wallet::http::Endpoint::Plain(addr);
    let i = pool_info(ep).unwrap();
    let client = |k: u8| Client { addr: ep, chain: i.chain, service: i.pool, signer: Keypair::from_seed(&[k; 32]).into() };
    let (tpl, st) = pool_job(ep).unwrap();
    let job = Job { header: tpl.header, share_target: st, coinbase: Amount::ZERO, issued: 0 };
    let mut start = 0;
    let mut share = |k: u8| {
        let (h, c) = find(&job, &mut start, false);
        pool_share(&client(k), "", &h, &c)
    };
    assert!(share(1).is_ok());
    let e = share(1).unwrap_err();
    assert!(e.contains("429") && e.contains("miner"), "{e}");
    assert!(share(2).is_ok());
    assert!(share(3).is_ok());
    let e = share(4).unwrap_err();
    assert!(e.contains("429") && e.contains("IP"), "{e}");

    let pep = bombyx_wallet::http::Endpoint::Plain(paddr);
    assert_eq!(http(pep, "GET", "/v1/info", &[], b"").unwrap().json().unwrap()["pool"], i.pool.0.to_string());
    assert_eq!(http(pep, "GET", "/v1/stats", &[], b"").unwrap().status, 200);
    assert_eq!(http(pep, "GET", "/v1/job", &[], b"").unwrap().status, 404);
    assert_eq!(http(pep, "POST", "/v1/share", &[], b"x").unwrap().status, 404);
    assert_eq!(http(pep, "POST", "/v1/info", &[], b"").unwrap().status, 405);
}

use crate::payout::{PayoutConfig, Step, step};
use crate::store::{Payout, PayoutStatus, PayoutUpdate};
use bombyx_tx::Transaction;
use bombyx_wallet::account::{build_payment, build_payment_many};

fn balance(n: &NodeHandle, a: Address) -> u64 {
    n.spendable(a).unwrap().iter().map(|(_, e)| e.out.value.atoms()).sum()
}

fn pc(min: u64, max_outputs: usize) -> PayoutConfig {
    PayoutConfig { min_payout: Amount::from_atoms(min).unwrap(), max_outputs }
}

fn funded(t: &Net) -> Vec<(Address, Amount)> {
    let job = t.pool.job(1000).unwrap();
    let mut start = 0;
    for (m, k) in [(1u8, 3), (2, 2), (3, 1)] {
        for _ in 0..k {
            let (h, c) = find(&job, &mut start, false);
            t.pool.submit_share(miner(m), Default::default(), &encode_share(&h, &c), 1000).unwrap().unwrap();
        }
    }
    let (h, c) = find(&job, &mut start, true);
    let Accepted::Block { id, .. } = t.pool.submit_share(miner(3), Default::default(), &encode_share(&h, &c), 1000).unwrap().unwrap() else { panic!() };
    wait_mined(&t.node, 1);
    for _ in 0..MAT + FINAL_DEPTH {
        external_block(&t.node, miner(9));
    }
    assert_eq!(t.pool.settle().unwrap()[0].status, BlockStatus::Matured);
    let mut credits = t.pool.store.credits(&id).unwrap();
    credits.sort();
    assert_eq!(t.pool.store.owed().unwrap(), credits, "owed = matured credits");
    credits
}

fn record_only(t: &Net, key: &Keypair, pays: &[(Address, Amount)]) -> (u64, Transaction) {
    let coins: Vec<_> = t.node.spendable(t.owner).unwrap().into_iter().map(|(op, e)| (op, e.out, key)).collect();
    let (tx, fee) = build_payment_many(&t.pool.chain, &coins, &std::collections::HashSet::new(), pays, None, t.owner).unwrap();
    let mut p = Payout {
        id: 0,
        status: PayoutStatus::Prepared,
        created: 1,
        scan_from: 0,
        fee,
        txid: tx.txid(),
        seen_height: 0,
        conflict_since: 0,
        entries: pays.to_vec(),
        raw: tx.encode(),
    };
    (t.pool.store.create_payout(&mut p).unwrap(), tx)
}

#[test]
fn payout_lifecycle_pays_exact_amounts_once() {
    let t = net("payout");
    let credits = funded(&t);
    let key = pool_key();
    let hot = balance(&t.node, t.owner);
    let cfg = pc(1, 50);
    let total: u64 = credits.iter().map(|c| c.1.atoms()).sum();

    let r = step(&t.pool, &key, &cfg, 5).unwrap();
    let Step::Created { id, status, total: tot, fee, outputs } = r else { panic!("{r:?}") };
    assert_eq!((id, status, tot.atoms(), outputs), (0, PayoutStatus::Broadcast, total, 3));
    let p = t.pool.store.open_payouts().unwrap().remove(0);
    let Transaction::Transfer { outputs: outs, .. } = Transaction::decode(&p.raw).unwrap() else { panic!() };
    let mut want = credits.clone();
    want.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    for (o, (a, x)) in outs.iter().zip(&want) {
        assert_eq!(*o, bombyx_tx::TxOut::pay(*x, *a));
    }
    assert_eq!(outs.last().unwrap().value.atoms(), hot - total - fee.atoms());
    assert_eq!(step(&t.pool, &key, &cfg, 6).unwrap(), Step::Advanced { id, status: PayoutStatus::Broadcast });
    assert!(t.pool.store.owed().unwrap().is_empty());
    let s = t.pool.store.miner(&miner(1)).unwrap();
    assert_eq!((s.in_flight, s.paid, s.owed), (credits[credits.iter().position(|c| c.0 == miner(1)).unwrap()].1, Amount::ZERO, Amount::ZERO));
    let m = wait_included(&t.node, p.txid);
    let h = t.node.tx(p.txid).unwrap().unwrap().height;
    assert_eq!(step(&t.pool, &key, &cfg, 7).unwrap(), Step::Advanced { id, status: PayoutStatus::Broadcast });
    assert_eq!(t.pool.store.open_payouts().unwrap().remove(0).seen_height, h);
    mine_to(&t.node, m + FINAL_DEPTH - 1);
    assert_eq!(step(&t.pool, &key, &cfg, 8).unwrap(), Step::Advanced { id, status: PayoutStatus::Broadcast });
    external_block(&t.node, miner(9));
    assert_eq!(step(&t.pool, &key, &cfg, 9).unwrap(), Step::Advanced { id, status: PayoutStatus::Confirmed });
    for (a, x) in &credits {
        assert_eq!(balance(&t.node, *a), x.atoms());
        let s = t.pool.store.miner(a).unwrap();
        assert_eq!((s.paid, s.in_flight, s.owed), (*x, Amount::ZERO, Amount::ZERO));
    }
    assert_eq!(balance(&t.node, t.owner), hot - total - fee.atoms());
    assert_eq!(step(&t.pool, &key, &cfg, 10).unwrap(), Step::Idle);
    assert_eq!(t.pool.store.payouts().unwrap().len(), 1);
}

#[test]
fn crash_after_record_rebroadcasts_same_tx() {
    let t = net("payout-crash");
    let credits = funded(&t);
    let key = pool_key();
    let cfg = pc(1, 50);
    let (id, tx) = record_only(&t, &key, &credits);
    assert_eq!(step(&t.pool, &key, &cfg, 5).unwrap(), Step::Advanced { id, status: PayoutStatus::Broadcast });
    assert_eq!(t.node.info().unwrap().mempool_txs, 1);
    let m = wait_included(&t.node, tx.txid());
    mine_to(&t.node, m + FINAL_DEPTH);
    assert_eq!(step(&t.pool, &key, &cfg, 6).unwrap(), Step::Advanced { id, status: PayoutStatus::Confirmed });
    assert_eq!(t.pool.store.payouts().unwrap()[0].txid, tx.txid());
    for (a, x) in &credits {
        let coins = t.node.spendable(*a).unwrap();
        assert_eq!((coins.len(), coins[0].1.out.value), (1, *x), "paid only once");
    }
    assert_eq!(step(&t.pool, &key, &cfg, 7).unwrap(), Step::Idle);
}

#[test]
fn conflicting_spend_drops_then_insolvent_then_repays() {
    let t = net("payout-conflict");
    let credits = funded(&t);
    let key = pool_key();
    let cfg = pc(1, 50);
    let hot = balance(&t.node, t.owner);
    let total: u64 = credits.iter().map(|c| c.1.atoms()).sum();
    let (id, _) = record_only(&t, &key, &credits);
    let coins: Vec<_> = t.node.spendable(t.owner).unwrap().into_iter().map(|(op, e)| (op, e.out, &key)).collect();
    let drain = Amount::from_atoms(hot - total / 2).unwrap();
    let (spend, _) = build_payment(&t.pool.chain, &coins, &std::collections::HashSet::new(), miner(8), drain, None, t.owner).unwrap();
    t.node.submit_tx(spend).unwrap();
    external_block(&t.node, miner(9));
    let since = t.node.info().unwrap().height;
    assert_eq!(step(&t.pool, &key, &cfg, 5).unwrap(), Step::Advanced { id, status: PayoutStatus::Prepared });
    assert_eq!(t.pool.store.open_payouts().unwrap().remove(0).conflict_since, since);
    assert!(t.pool.store.owed().unwrap().is_empty());
    for _ in 0..2 {
        external_block(&t.node, miner(9));
        assert_eq!(step(&t.pool, &key, &cfg, 6).unwrap(), Step::Advanced { id, status: PayoutStatus::Prepared });
    }
    external_block(&t.node, miner(9));
    assert_eq!(step(&t.pool, &key, &cfg, 7).unwrap(), Step::Advanced { id, status: PayoutStatus::Dropped });
    assert_eq!(t.pool.store.owed().unwrap(), credits, "voided amount returns to owed");
    let r = step(&t.pool, &key, &cfg, 8).unwrap();
    let Step::Insolvent { balance: b, need } = r else { panic!("{r:?}") };
    assert_eq!(b.atoms(), balance(&t.node, t.owner));
    assert_eq!(need.atoms(), total, "balance below owed: need = all owed");
    assert_eq!(t.pool.store.payouts().unwrap().len(), 1);
    let m9 = Keypair::from_seed(&[9; 32]);
    let c9: Vec<_> = t.node.spendable(miner(9)).unwrap().into_iter().map(|(op, e)| (op, e.out, &m9)).collect();
    let (topup, _) = build_payment(&t.pool.chain, &c9, &std::collections::HashSet::new(), t.owner, Amount::from_atoms(total).unwrap(), None, miner(9)).unwrap();
    t.node.submit_tx(topup).unwrap();
    external_block(&t.node, miner(9));
    let r = step(&t.pool, &key, &cfg, 9).unwrap();
    assert!(matches!(r, Step::Created { id: 1, status: PayoutStatus::Broadcast, outputs: 3, .. }), "{r:?}");
    let m = wait_included(&t.node, t.pool.store.open_payouts().unwrap().remove(0).txid);
    mine_to(&t.node, m + FINAL_DEPTH);
    assert_eq!(step(&t.pool, &key, &cfg, 10).unwrap(), Step::Advanced { id: 1, status: PayoutStatus::Confirmed });
    for (a, x) in &credits {
        assert_eq!(balance(&t.node, *a), x.atoms());
    }
}

#[test]
fn rejected_rebroadcast_never_releases_uncertain_payments() {
    let t = net("payout-abort");
    let credits = funded(&t);
    let key = pool_key();
    let cfg = pc(1, 50);
    let wrong = Keypair::from_seed(&[0x55; 32]);
    let (id, _) = record_only(&t, &wrong, &credits);
    assert!(t.pool.store.update_payout(id, PayoutUpdate { status: PayoutStatus::Aborted, seen_height: 0, conflict_since: 0 }).is_err());
    assert_eq!(step(&t.pool, &key, &cfg, 5).unwrap(), Step::Advanced { id, status: PayoutStatus::Prepared });
    assert!(t.pool.store.owed().unwrap().is_empty());
    t.pool.store.update_payout(id, PayoutUpdate { status: PayoutStatus::Broadcast, seen_height: 0, conflict_since: 0 }).unwrap();
    assert_eq!(step(&t.pool, &key, &cfg, 6).unwrap(), Step::Advanced { id, status: PayoutStatus::Broadcast });
    assert!(t.pool.store.owed().unwrap().is_empty());
    let e = t.pool.store.update_payout(id, PayoutUpdate { status: PayoutStatus::Aborted, seen_height: 0, conflict_since: 0 }).unwrap_err();
    assert!(e.contains("cannot be aborted"), "{e}");
}

#[test]
fn store_guards_and_thresholds() {
    let t = net("payout-guards");
    let credits = funded(&t);
    let key = pool_key();
    let one = Amount::from_atoms(1).unwrap();
    let mk = |entries: Vec<(Address, Amount)>| Payout {
        id: 0,
        status: PayoutStatus::Prepared,
        created: 0,
        scan_from: 0,
        fee: one,
        txid: Hash48::ZERO,
        seen_height: 0,
        conflict_since: 0,
        entries,
        raw: vec![1],
    };
    let (a, x) = credits[0];
    assert!(t.pool.store.create_payout(&mut mk(vec![(a, x.checked_add(one).unwrap())])).is_err());
    assert!(t.pool.store.create_payout(&mut mk(vec![(a, one), (a, one)])).is_err());
    assert!(t.pool.store.create_payout(&mut mk(vec![(a, Amount::ZERO)])).is_err());
    assert!(t.pool.store.create_payout(&mut mk(vec![(credits[1].0, one), (miner(7), one)])).is_err());
    assert_eq!(t.pool.store.owed().unwrap(), credits);
    assert!(t.pool.store.open_payouts().unwrap().is_empty());
    let mut sorted = credits.clone();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let r = step(&t.pool, &key, &pc(sorted[0].1.atoms(), 50), 5).unwrap();
    assert!(matches!(r, Step::Created { outputs: 1, .. }), "{r:?}");
    assert_eq!(t.pool.store.open_payouts().unwrap().remove(0).entries, vec![sorted[0]]);
    let mut overlap = t.pool.store.open_payouts().unwrap().remove(0);
    overlap.status = PayoutStatus::Prepared;
    overlap.entries = vec![(sorted[1].0, one)];
    assert!(t.pool.store.create_payout(&mut overlap).unwrap_err().contains("already reserved"));
    let m = wait_included(&t.node, t.pool.store.open_payouts().unwrap().remove(0).txid);
    let waiting = crate::payout::available(&t.pool.store, &t.pool.cfg.rpc, t.owner).unwrap();
    assert!(waiting.coins.is_empty() && waiting.pending_change > Amount::ZERO);
    assert!(matches!(step(&t.pool, &key, &pc(1, 1), 5).unwrap(), Step::Advanced { status: PayoutStatus::Broadcast, .. }));
    assert_eq!(t.pool.store.payouts().unwrap().len(), 1);
    mine_to(&t.node, m + FINAL_DEPTH);
    assert!(matches!(step(&t.pool, &key, &pc(1, 1), 6).unwrap(), Step::Advanced { status: PayoutStatus::Confirmed, .. }));
    let r = step(&t.pool, &key, &pc(1, 1), 7).unwrap();
    assert!(matches!(r, Step::Created { outputs: 1, .. }), "{r:?}");
    assert_eq!(t.pool.store.open_payouts().unwrap().remove(0).entries, vec![sorted[1]]);
    assert!(PayoutConfig { max_outputs: 0, ..pc(1, 1) }.check().is_err());
    assert!(pc(0, 1).check().is_err());
    assert!(pc(1, crate::store::MAX_PAYOUT_ENTRIES).check().is_ok());
    assert!(pc(1, crate::store::MAX_PAYOUT_ENTRIES + 1).check().is_err());
}

#[test]
fn old_schema_is_rejected() {
    use redb::TableDefinition;
    let dir = std::env::temp_dir().join(format!("bombyx-pool-schema-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pool.redb");
    let s = Store::open(&path).unwrap();
    s.record_share(&[1; 96], &crate::store::Share { miner: miner(1), work: U256::one(), time: 0, height: 1, worker: Default::default() }).unwrap();
    drop(s);
    let set = |v: Option<u64>| {
        let db = redb::Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut t = txn.open_table(TableDefinition::<&str, u64>::new("meta")).unwrap();
            match v {
                Some(v) => drop(t.insert("schema", v).unwrap()),
                None => drop(t.remove("schema").unwrap()),
            }
        }
        txn.commit().unwrap();
    };
    for (v, want) in [(None, "schema 1 is not supported"), (Some(3), "schema 3 is not supported"), (Some(6), "newer than supported")] {
        set(v);
        let e = Store::open(&path).err().unwrap();
        assert!(e.contains(want), "{e}");
    }
    set(Some(4));
    assert_eq!(Store::open(&path).unwrap().share_count().unwrap(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn worker_names_and_hashrate() {
    use crate::store::{HASHRATE_MIN_SPAN_SECS, HASHRATE_WINDOW_SECS, Share, Store, WorkerName};
    assert!(WorkerName::parse("rig-01.a_b").is_ok());
    assert!(WorkerName::parse("").is_ok());
    assert!(WorkerName::parse("bad name").is_err());
    assert!(WorkerName::parse(&"x".repeat(33)).is_err());
    let dir = std::env::temp_dir().join(format!("bombyx-pool-hr-{}", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    let s = Store::open(&dir).unwrap();
    let (a, b) = (WorkerName::parse("a").unwrap(), WorkerName::parse("b").unwrap());
    let w = U256::from(1_000_000u64);
    let now = 10_000u64;
    for (i, (wk, t)) in [(a, now - 600), (a, now - 300), (a, now - 1), (b, now - 10), (a, now - HASHRATE_WINDOW_SECS - 1)].into_iter().enumerate() {
        let mut d = [0u8; 96];
        d[0] = u8::try_from(i).unwrap();
        s.record_share(&d, &Share { miner: miner(1), work: w, time: t, height: 1, worker: wk }).unwrap();
    }
    let h = s.hashrate(&miner(1), now).unwrap();
    assert_eq!((h.shares, h.work), (4, w * U256::from(4u64)));
    assert_eq!(h.rate, w * U256::from(4u64) / U256::from(600u64));
    assert_eq!(h.workers.len(), 2);
    assert_eq!((h.workers[0].worker, h.workers[0].shares, h.workers[0].rate), (a, 3, w * U256::from(3u64) / U256::from(600u64)));
    assert_eq!((h.workers[1].worker, h.workers[1].rate), (b, w / U256::from(HASHRATE_MIN_SPAN_SECS)));
    assert_eq!(h.workers[0].last_share, now - 1);
    assert_eq!(s.hashrate(&miner(2), now).unwrap(), crate::store::Hashrate { window_secs: HASHRATE_WINDOW_SECS, ..Default::default() });
    assert_eq!(s.prune_recent(now - 300).unwrap(), 2);
    assert_eq!(s.hashrate(&miner(1), now).unwrap().shares, 3);
    assert_eq!(s.share_count().unwrap(), 5);
    drop(s);
    assert_eq!(Store::open(&dir).unwrap().share_count().unwrap(), 5);
    std::fs::remove_file(&dir).unwrap();
}

#[test]
fn direct_credit_counts_as_matured() {
    let dir = std::env::temp_dir().join(format!("bombyx-pool-credit-{}", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    let s = crate::store::Store::open(&dir).unwrap();
    s.credit(&miner(5), Amount::from_atoms(1234).unwrap()).unwrap();
    let st = s.miner(&miner(5)).unwrap();
    assert_eq!((st.matured.atoms(), st.owed.atoms(), st.paid.atoms(), st.in_flight.atoms()), (1234, 1234, 0, 0));
    std::fs::remove_file(&dir).unwrap();
}

mod plain {
    use std::sync::atomic::{AtomicU32, Ordering};

    use bombyx_pouw::plain::{DIGEST_LEN, LEAF_LEN, Opening, PlainShare, PlainShareBackend, SHARE_PLAIN, leaf_indices, sibling_count, tile_indices, total_leaves};
    use bombyx_pouw::{CERT_POUW_V2_PQ, PUBLIC_DATA_LEN, PouwHeader, statement_commitment};
    use bombyx_primitives::compact_to_target;

    use super::*;

    struct Mock(Arc<AtomicU32>);

    fn pd_of(share: &PlainShare) -> [u8; PUBLIC_DATA_LEN] {
        let mut pd = [0u8; PUBLIC_DATA_LEN];
        pd[0..4].copy_from_slice(&share.k.to_le_bytes());
        pd[4..6].copy_from_slice(&share.rank.to_le_bytes());
        pd[116..148].copy_from_slice(&share.a.leaves[0][..32]);
        pd
    }

    impl PlainShareBackend for Mock {
        fn evaluate(&self, _: &PouwHeader, s: &PlainShare) -> Result<[u8; PUBLIC_DATA_LEN], &'static str> {
            Ok(pd_of(s))
        }
        fn meets(&self, _: &PouwHeader, pd: &[u8; PUBLIC_DATA_LEN], nbits: u32) -> bool {
            U256::from_little_endian(&pd[116..148]) <= compact_to_target(nbits).unwrap()
        }
        fn prove(&self, _: &PouwHeader, s: &PlainShare) -> Result<([u8; PUBLIC_DATA_LEN], Vec<u8>), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok((pd_of(s), vec![0x5A; 64]))
        }
    }

    fn opening(offset: u32, dim: u32, k: u32, first: [u8; 32]) -> Opening {
        let lv = leaf_indices(&tile_indices(offset), k);
        let mut leaves = vec![[0u8; LEAF_LEN]; lv.len()];
        leaves[0][..32].copy_from_slice(&first);
        Opening { leaves, siblings: vec![[7u8; DIGEST_LEN]; sibling_count(&lv, total_leaves(dim, k))] }
    }

    fn body(job: &Job, jackpot: U256, commit: bool) -> Vec<u8> {
        let share = PlainShare {
            m: 256,
            n: 512,
            k: 1536,
            rank: 64,
            t_rows: 16,
            t_cols: 32,
            a: opening(16, 256, 1536, jackpot.to_little_endian()),
            bt: opening(32, 512, 1536, [0; 32]),
        };
        let mut h = job.header;
        if commit {
            h.statement_commitment = statement_commitment(CERT_POUW_V2_PQ, &pd_of(&share));
        }
        encode_share(&h, &Certificate { version: SHARE_PLAIN, proof: share.encode() })
    }

    #[test]
    fn plain_shares_verify_dedup_and_pool_proves_blocks() {
        let Net { node: _node, pool, .. } = net("plain");
        let job = pool.job(1000).unwrap();
        let share_jackpot = job.share_target >> 1;
        assert!(share_jackpot > job.header.target, "a share-tier jackpot cannot also be a block");
        let r = pool.submit_share(miner(1), Default::default(), &body(&job, share_jackpot, true), 1000).unwrap();
        assert_eq!(r, Err(Reject::Invalid("plain shares not accepted by this pool".into())));

        let proved = Arc::new(AtomicU32::new(0));
        let pool = pool.with_plain(Box::new(Mock(proved.clone())));
        let b = body(&job, share_jackpot, true);
        assert!(matches!(pool.submit_share(miner(1), Default::default(), &b, 1000).unwrap(), Ok(Accepted::Share { .. })));
        assert_eq!(pool.submit_share(miner(2), Default::default(), &b, 1000).unwrap(), Err(Reject::Duplicate));
        let r = pool.submit_share(miner(1), Default::default(), &body(&job, share_jackpot - 1, false), 1000).unwrap();
        assert!(matches!(r, Err(Reject::Invalid(ref m)) if m.contains("statement")), "{r:?}");
        let r = pool.submit_share(miner(1), Default::default(), &body(&job, job.share_target + 1, true), 1000).unwrap();
        assert!(matches!(r, Err(Reject::Invalid(ref m)) if m.starts_with("share")), "{r:?}");
        let mut short = body(&job, share_jackpot - 2, true);
        short.truncate(short.len() - DIGEST_LEN);
        assert!(matches!(pool.submit_share(miner(1), Default::default(), &short, 1000).unwrap(), Err(Reject::Invalid(ref m)) if m.contains("malformed")));
        assert_eq!(proved.load(Ordering::SeqCst), 0);
        let r = pool.submit_share(miner(1), Default::default(), &body(&job, job.header.target, true), 1000).unwrap();
        assert!(matches!(r, Ok(Accepted::BlockRejected { .. })), "{r:?}");
        assert_eq!(proved.load(Ordering::SeqCst), 1);
        assert_eq!(pool.store.share_count().unwrap(), 2);
    }
}

#[test]
fn independent_payouts_survive_restart_and_rebroadcast() {
    let t = net("parallel");
    let key = pool_key();
    for _ in 0..MAT + 3 {
        external_block(&t.node, t.owner);
    }
    let cfg = pc(1, 1);
    for i in 1..=2 {
        t.pool.store.credit(&miner(i), Amount::from_atoms(100000).unwrap()).unwrap();
        let r = step(&t.pool, &key, &cfg, u64::from(i)).unwrap();
        assert!(matches!(r, Step::Created { status: PayoutStatus::Broadcast, .. }), "{r:?}");
    }
    let open = t.pool.store.open_payouts().unwrap();
    assert_eq!(open.len(), 2);
    let funds = crate::payout::available(&t.pool.store, &t.pool.cfg.rpc, t.owner).unwrap();
    let change = open.iter().map(|p| p.transaction().unwrap().outputs()[1].value)
        .try_fold(Amount::ZERO, |a, x| a.checked_add(x)).unwrap();
    assert_eq!(funds.pending_change, change);
    assert!(funds.coins.iter().all(|(op, _)| open.iter().all(|p| p.txid != op.txid)));
    let first = open[0].transaction().unwrap();
    let second = open[1].transaction().unwrap();
    assert!(first.signed_inputs().iter().all(|a| second.signed_inputs().iter().all(|b| a.prev != b.prev)));
    assert!(t.pool.store.owed().unwrap().is_empty());
    let rpc = t.pool.cfg.rpc.clone();
    let chain = t.pool.chain;
    let owner = t.owner;
    drop(t.pool);
    let path = std::env::temp_dir().join(format!("bombyx-pool-parallel-{}/pool.redb", std::process::id()));
    let store = Store::open(&path).unwrap();
    let w = crate::payout::HotWallet { rpc, chain: &chain, address: owner, key: &key };
    crate::payout::step_store(&store, &w, &cfg, 99).unwrap();
    assert_eq!(store.payouts().unwrap(), open);
    assert_eq!(t.node.info().unwrap().mempool_txs, 2);
    let h = wait_included(&t.node, second.txid());
    mine_to(&t.node, h + FINAL_DEPTH);
    crate::payout::step_store(&store, &w, &cfg, 100).unwrap();
    assert!(store.open_payouts().unwrap().is_empty());
    for i in 1..=2 {
        assert_eq!(balance(&t.node, miner(i)), 100000);
    }
}

#[test]
fn migrated_broadcast_missing_from_pool_reuses_signed_transaction() {
    let t = net("migrate");
    let credits = funded(&t);
    let key = pool_key();
    let (id, tx) = record_only(&t, &key, &credits);
    t.pool.store.update_payout(id, PayoutUpdate { status: PayoutStatus::Broadcast, seen_height: 0, conflict_since: 0 }).unwrap();
    let rpc = t.pool.cfg.rpc.clone();
    let chain = t.pool.chain;
    let owner = t.owner;
    drop(t.pool);
    let path = std::env::temp_dir().join(format!("bombyx-pool-migrate-{}/pool.redb", std::process::id()));
    {
        let db = redb::Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut meta = txn.open_table(redb::TableDefinition::<&str, u64>::new("meta")).unwrap();
            meta.insert("schema", 4).unwrap();
            meta.insert("open_payout", id).unwrap();
        }
        txn.delete_table(redb::TableDefinition::<u64, ()>::new("open_payouts")).unwrap();
        txn.commit().unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(store.open_payouts().unwrap()[0].transaction().unwrap().txid(), tx.txid());
    assert_eq!(t.node.info().unwrap().mempool_txs, 0);
    let w = crate::payout::HotWallet { rpc, chain: &chain, address: owner, key: &key };
    for i in 1..=2 {
        crate::payout::step_store(&store, &w, &pc(1, 50), i).unwrap();
        assert_eq!(store.payouts().unwrap().len(), 1);
        assert_eq!(t.node.info().unwrap().mempool_txs, 1);
    }
    wait_included(&t.node, tx.txid());
}

#[test]
fn rejected_new_payout_keeps_balances_owed() {
    let t = net("preflight");
    let credits = funded(&t);
    let wrong = Keypair::from_seed(&[0x55; 32]);
    let e = step(&t.pool, &wrong, &pc(1, 50), 5).unwrap_err();
    assert!(e.contains("transaction rejected"), "{e}");
    assert!(t.pool.store.payouts().unwrap().is_empty());
    assert_eq!(t.pool.store.owed().unwrap(), credits);
    assert!(matches!(step(&t.pool, &pool_key(), &pc(1, 50), 6).unwrap(), Step::Created { status: PayoutStatus::Broadcast, .. }));
}

fn bomx(x: u64) -> Amount {
    Amount::from_atoms(x * bombyx_primitives::ATOMS_PER_BOMX).unwrap()
}

fn coins(n: usize, each: Amount, owner: Address) -> Vec<(bombyx_tx::OutPoint, bombyx_tx::TxOut)> {
    (0..n)
        .map(|i| {
            let mut id = [0u8; 48];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            (bombyx_tx::OutPoint { txid: Hash48(id), index: 0 }, bombyx_tx::TxOut::pay(each, owner))
        })
        .collect()
}

#[test]
fn oversized_payout_is_paid_in_batches_under_the_size_limit() {
    let key = pool_key();
    let owner = address_of(&key);
    let chain = bombyx_tx::ChainId::from_network("bombyx-devnet");
    let due = vec![(miner(1), bomx(5_000)), (miner(2), bomx(5))];
    let crate::payout::Batch { tx, fee, pays } = crate::payout::build_batch(&chain, &key, &std::collections::HashSet::new(), owner, coins(1_000, bomx(10), owner), &due, bomx(1)).unwrap().unwrap();
    let size = tx.encode().len();
    assert!(size <= bombyx_tx::tx::MAX_TX_BYTES, "{size}");
    let Transaction::Transfer { inputs, outputs } = &tx else { panic!() };
    assert!(inputs.len() < 1_000);
    assert!(inputs[1..].iter().all(|i| i.witness.is_reference()));
    assert_eq!(pays.len(), 1);
    let (a, x) = pays[0];
    assert!(a == miner(1) && x < bomx(5_000) && x > bomx(2_000), "{x}");
    assert_eq!(outputs[0], bombyx_tx::TxOut::pay(x, a));
    let spent = bomx(10).atoms() * inputs.len() as u64;
    let change = outputs.get(1).map_or(0, |o| o.value.atoms());
    assert_eq!(spent, x.atoms() + fee.atoms() + change);
    assert!(Transaction::decode(&tx.encode()).is_ok());
}

#[test]
fn small_payout_pays_everyone_in_full() {
    let key = pool_key();
    let owner = address_of(&key);
    let chain = bombyx_tx::ChainId::from_network("bombyx-devnet");
    let due = vec![(miner(1), bomx(50)), (miner(2), bomx(30))];
    let crate::payout::Batch { tx, pays, .. } = crate::payout::build_batch(&chain, &key, &std::collections::HashSet::new(), owner, coins(3, bomx(100), owner), &due, bomx(1)).unwrap().unwrap();
    assert_eq!(pays, due);
    let Transaction::Transfer { inputs, .. } = &tx else { panic!() };
    assert_eq!(inputs.len(), 1);
    assert_eq!(crate::payout::build_batch(&chain, &key, &std::collections::HashSet::new(), owner, coins(1, bomx(1), owner), &due, bomx(1)).unwrap(), None);
    assert_eq!(crate::payout::build_batch(&chain, &key, &std::collections::HashSet::new(), owner, Vec::new(), &due, bomx(1)).unwrap(), None);
}

#[test]
fn public_mining_routes_cors_validation_plain_share_and_rate_limit() {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use bombyx_pouw::plain::{Opening, PlainShare, PlainShareBackend, SHARE_PLAIN, leaf_indices, sibling_count, tile_indices, total_leaves};
    use bombyx_pouw::{CERT_POUW_V2_PQ, PUBLIC_DATA_LEN, PouwHeader, statement_commitment};

    fn fake_pd(share: &PlainShare) -> [u8; PUBLIC_DATA_LEN] {
        let mut pd = [0u8; PUBLIC_DATA_LEN];
        pd[0..4].copy_from_slice(&share.k.to_le_bytes());
        pd[4..6].copy_from_slice(&share.rank.to_le_bytes());
        pd[148..152].copy_from_slice(&share.m.to_le_bytes());
        pd[152..156].copy_from_slice(&share.n.to_le_bytes());
        pd[156..160].copy_from_slice(&share.t_rows.to_le_bytes());
        pd[160..164].copy_from_slice(&share.t_cols.to_le_bytes());
        pd
    }

    struct FakePlain;
    impl PlainShareBackend for FakePlain {
        fn evaluate(&self, _header: &PouwHeader, share: &PlainShare) -> Result<[u8; PUBLIC_DATA_LEN], &'static str> {
            Ok(fake_pd(share))
        }

        fn meets(&self, header: &PouwHeader, _public_data: &[u8; PUBLIC_DATA_LEN], bound_nbits: u32) -> bool {
            bound_nbits != header.nbits
        }

        fn prove(&self, _header: &PouwHeader, share: &PlainShare) -> Result<([u8; PUBLIC_DATA_LEN], Vec<u8>), String> {
            Ok((fake_pd(share), vec![0u8; 64]))
        }
    }

    fn send_http(addr: SocketAddr, method: &str, path: &str, extra_headers: &[(&str, &str)], body: &[u8]) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
        let status: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, head.to_lowercase(), resp_body.to_string())
    }

    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut t = net("webmine");
    t.pool = t.pool.with_plain(Box::new(FakePlain));
    let m1 = miner(11);
    let m1_text = m1.to_text(t.pool.net);
    let app = App::with_web_limits(t.pool, crate::api::Limits::default(), crate::api::WebLimits { rate: 1, burst: 2 });

    let (ro_addr, wm_addr) = rt.block_on(async {
        let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let r1 = crate::api::public_router(app.clone());
        tokio::spawn(async move {
            axum::serve(l1, r1.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let r2 = crate::api::public_mining_router(app.clone());
        tokio::spawn(async move {
            axum::serve(l2, r2.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
        (a1, a2)
    });

    assert_eq!(send_http(ro_addr, "GET", "/v1/job", &[], b"").0, 404);

    let (st, head, _) = send_http(wm_addr, "OPTIONS", "/v1/web-share", &[], b"");
    assert_eq!(st, 204);
    assert!(head.contains("access-control-allow-origin: *"), "{head}");

    let (st, _, job_body) = send_http(wm_addr, "GET", "/v1/job", &[], b"");
    assert_eq!(st, 200);
    let job_json: serde_json::Value = serde_json::from_str(&job_body).unwrap();
    let header_raw = hex::decode(job_json["header_hex"].as_str().unwrap()).unwrap();
    let mut r = bombyx_tx::codec::Reader::new(&header_raw);
    let mut hdr = Header::read(&mut r).unwrap();

    let a_leaves = leaf_indices(&tile_indices(0), 1024);
    let na = a_leaves.len();
    let sa = sibling_count(&a_leaves, total_leaves(128, 1024));
    let (nb, sb) = (na, sa);
    let share = PlainShare {
        m: 128,
        n: 128,
        k: 1024,
        rank: 64,
        t_rows: 0,
        t_cols: 0,
        a: Opening { leaves: vec![[0u8; 1024]; na], siblings: vec![[0u8; 32]; sa] },
        bt: Opening { leaves: vec![[0u8; 1024]; nb], siblings: vec![[0u8; 32]; sb] },
    };
    let pd = fake_pd(&share);
    hdr.statement_commitment = statement_commitment(CERT_POUW_V2_PQ, &pd);

    let cert = Certificate { version: SHARE_PLAIN, proof: share.encode() };
    let body = encode_share(&hdr, &cert);

    let non_plain = encode_share(&hdr, &Certificate { version: CERT_POUW_V2_PQ, proof: vec![1, 2, 3] });
    let path = format!("/v1/web-share?address={m1_text}&worker=browser-1");
    assert_eq!(send_http(wm_addr, "POST", &path, &[("X-Bombyx-IP", "203.0.113.10")], &non_plain).0, 400);

    let (st, _, ok_body) = send_http(wm_addr, "POST", &path, &[("X-Bombyx-IP", "203.0.113.10")], &body);
    assert_eq!(st, 200, "{ok_body}");
    let ok_json: serde_json::Value = serde_json::from_str(&ok_body).unwrap();
    assert_eq!(ok_json["result"], "share");

    assert_eq!(send_http(wm_addr, "POST", &path, &[("X-Bombyx-IP", "203.0.113.10")], &body).0, 429);
    assert_eq!(send_http(wm_addr, "POST", &path, &[("X-Bombyx-IP", "203.0.113.11")], &body).0, 409);

    let (st, _, m_body) = send_http(wm_addr, "GET", &format!("/v1/miner/{m1_text}"), &[], b"");
    assert_eq!(st, 200);
    let m_json: serde_json::Value = serde_json::from_str(&m_body).unwrap();
    assert_eq!(m_json["shares"], 1);
    assert_eq!(m_json["hashrate"]["workers"][0]["name"], "browser-1");
}

#[test]
fn vardiff_retargets_fast_slow_enforces_grace_work_and_keeps_legacy_compat() {
    use crate::store::WorkerName;
    use crate::vardiff::{Vardiff, VardiffConfig};

    let m_fast = miner(21);
    let m_slow = miner(22);
    let m_legacy = miner(23);
    let w_fast = WorkerName::parse("gpu-1").unwrap();
    let w_slow = WorkerName::parse("phone-1").unwrap();
    let w_legacy = WorkerName::parse("legacy-1").unwrap();

    let cfg = VardiffConfig {
        enabled: true,
        target_secs: 20,
        min_shift: 4,
        max_shift: 12,
        retarget_shares: 4,
        grace_secs: 60,
        max_workers: 2,
    };
    cfg.check().unwrap();
    let mut vd = Vardiff::new(cfg);

    // Legacy worker never calling job_shift stays at base_shift = 8.
    assert_eq!(vd.accepted_shifts(&m_legacy, &w_legacy, 8, 1000), (8, None));
    assert_eq!(vd.record_share(&m_legacy, &w_legacy, 8, 1001), 8);

    // Fast worker opts in at shift 8 and submits 4 shares in 10s (< expected 80s / 2) -> tightens to 7.
    assert_eq!(vd.job_shift(m_fast, w_fast, 8, 1000), 8);
    assert_eq!(vd.record_share(&m_fast, &w_fast, 8, 1002), 8);
    assert_eq!(vd.record_share(&m_fast, &w_fast, 8, 1004), 8);
    assert_eq!(vd.record_share(&m_fast, &w_fast, 8, 1006), 8);
    assert_eq!(vd.record_share(&m_fast, &w_fast, 8, 1010), 7);

    // Within 60s grace window, old easier shift 8 is accepted with grace (and only prev_shift work credited by Pool).
    assert_eq!(vd.accepted_shifts(&m_fast, &w_fast, 8, 1050), (7, Some(8)));
    // After grace window expires, only tightened shift 7 is accepted.
    assert_eq!(vd.accepted_shifts(&m_fast, &w_fast, 8, 1071), (7, None));

    // Slow worker opts in at 8, idle > 3 * target_secs (60s) -> relaxes to 9.
    assert_eq!(vd.job_shift(m_slow, w_slow, 8, 1000), 8);
    assert_eq!(vd.job_shift(m_slow, w_slow, 8, 1065), 9);
    // Easier shift does NOT need a grace window for harder prev_shift.
    assert_eq!(vd.accepted_shifts(&m_slow, &w_slow, 8, 1066), (9, None));

    // Slow shares taking 200s (> 2 * 80s) relax again to 10.
    assert_eq!(vd.record_share(&m_slow, &w_slow, 8, 1110), 9);
    assert_eq!(vd.record_share(&m_slow, &w_slow, 8, 1160), 9);
    assert_eq!(vd.record_share(&m_slow, &w_slow, 8, 1210), 9);
    assert_eq!(vd.record_share(&m_slow, &w_slow, 8, 1265), 10);

    // Unauthenticated job_shift polls from new workers go into the pending table and MUST NOT evict verified workers.
    let m_third = miner(24);
    let w_third = WorkerName::parse("web-3").unwrap();
    for i in 0..8u8 {
        let m_flood = miner(40 + i);
        assert_eq!(vd.job_shift(m_flood, w_third, 8, 1300 + u64::from(i)), 8);
    }
    assert_eq!(vd.accepted_shifts(&m_fast, &w_fast, 8, 1310), (7, None));
    assert_eq!(vd.accepted_shifts(&m_slow, &w_slow, 8, 1310), (10, None));

    // Bounded capacity (max_workers = 2): once a 3rd worker submits a valid share, it promotes into verified and evicts the oldest verified worker (m_fast @ 1010).
    assert_eq!(vd.job_shift(m_third, w_third, 8, 1320), 8);
    assert_eq!(vd.record_share(&m_third, &w_third, 8, 1321), 8);
    assert_eq!(vd.accepted_shifts(&m_fast, &w_fast, 8, 1322), (8, None));
    assert_eq!(vd.accepted_shifts(&m_slow, &w_slow, 8, 1322), (10, None));
}

#[test]
fn vardiff_pool_integration_credits_exact_matched_target_work() {
    use crate::pool::share_target;
    use crate::store::WorkerName;
    use crate::vardiff::VardiffConfig;

    let (node, rpc) = node();
    let owner = address_of(&pool_key());
    let dir = std::env::temp_dir().join(format!("bombyx-pool-vd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let vd = VardiffConfig {
        enabled: true,
        target_secs: 20,
        min_shift: 0,
        max_shift: 12,
        retarget_shares: 2,
        grace_secs: 60,
        max_workers: 64,
    };
    let cfg = Config { rpc, address: owner, share_shift: SHIFT, fee_bps: FEE_BPS, window_factor: 2, vardiff: vd };
    let pool = Pool::new(cfg, Store::open(&dir.join("pool.redb")).unwrap(), Box::new(DevHashWork), MAT).unwrap();
    let _keep = node;

    let m = miner(31);
    let w = WorkerName::parse("fast-rig").unwrap();
    let (j0, s0) = pool.job_for(Some((m, w)), 2000).unwrap();
    assert_eq!(s0, SHIFT);
    assert_eq!(j0.share_target, share_target(j0.header.target, SHIFT));

    // Submit 2 fast shares (2s apart < 40s / 2) -> shift tightens from SHIFT to SHIFT - 1.
    let mut nonce = 0u64;
    for i in 0..2u64 {
        let (h, c) = find(&j0, &mut nonce, false);
        let body = encode_share(&h, &c);
        let r = pool.submit_share(m, w, &body, 2000 + i + 1).unwrap().unwrap();
        assert!(matches!(r, Accepted::Share { .. }));
    }
    assert_eq!(pool.worker_shift(&m, &w), SHIFT - 1);
    let (j1, s1) = pool.job_for(Some((m, w)), 2005).unwrap();
    assert_eq!(s1, SHIFT - 1);
    assert_eq!(j1.share_target, share_target(j1.header.target, SHIFT - 1));
    assert!(j1.share_target < j0.share_target);

    // Find a share that meets old easier j0.share_target but NOT harder j1.share_target:
    // within 60s grace window it MUST be accepted and credited ONLY block_work(j0.share_target).
    let work_before = pool.store.miner(&m).unwrap().work;
    let grace_share = loop {
        let (h, c) = find(&j0, &mut nonce, false);
        let mut v = [0u8; 32];
        v.copy_from_slice(&h.statement_commitment.as_bytes()[..32]);
        if !meets_target(&v, j1.share_target) {
            break encode_share(&h, &c);
        }
    };
    let r = pool.submit_share(m, w, &grace_share, 2010).unwrap().unwrap();
    assert!(matches!(r, Accepted::Share { .. }));
    let work_after = pool.store.miner(&m).unwrap().work;
    assert_eq!(work_after - work_before, bombyx_primitives::block_work(j0.share_target));

    // After grace window expires (2002 + 60 < 2070), another old-target-only share MUST be rejected.
    let expired_share = loop {
        let (h, c) = find(&j0, &mut nonce, false);
        let mut v = [0u8; 32];
        v.copy_from_slice(&h.statement_commitment.as_bytes()[..32]);
        if !meets_target(&v, j1.share_target) {
            break encode_share(&h, &c);
        }
    };
    let rej = pool.submit_share(m, w, &expired_share, 2070).unwrap();
    assert!(matches!(rej, Err(Reject::Invalid(_))), "expected reject after grace, got {rej:?}");
}

#[test]
fn same_height_competing_blocks_are_proved_and_recorded_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use bombyx_pouw::plain::{Opening, PlainShare, PlainShareBackend, SHARE_PLAIN, leaf_indices, sibling_count, tile_indices, total_leaves};
    use bombyx_pouw::{CERT_POUW_V2_PQ, PUBLIC_DATA_LEN, PouwHeader, statement_commitment};

    // 1. Sequential duplicate block-meeting shares on the same (height, parent):
    //    both shares are credited, only ONE block is submitted and recorded as Pending.
    let t = net("dedup-slot");
    let m1 = miner(41);
    let j = t.pool.job(1000).unwrap();
    let mut nonce = 0u64;
    let (h1, c1) = find(&j, &mut nonce, true);
    let (h2, c2) = find(&j, &mut nonce, true);
    assert_eq!(h1.height, h2.height);
    assert_eq!(h1.parent, h2.parent);
    assert_ne!(h1.statement_commitment, h2.statement_commitment);

    let r1 = t.pool.submit_share(m1, Default::default(), &encode_share(&h1, &c1), 1001).unwrap().unwrap();
    assert!(matches!(r1, Accepted::Block { .. }), "first winning share should submit block: {r1:?}");
    let r2 = t.pool.submit_share(m1, Default::default(), &encode_share(&h2, &c2), 1002).unwrap().unwrap();
    assert!(matches!(r2, Accepted::Share { .. }), "second winning share at same (height,parent) must downgrade to Share: {r2:?}");
    assert_eq!(t.pool.store.blocks().unwrap().len(), 1);
    assert_eq!(t.pool.store.miner(&m1).unwrap().shares, 2);

    // 2. Concurrent plain-share race on the same (height, parent): prove() must execute only ONCE.
    let prove_calls = Arc::new(AtomicUsize::new(0));
    struct SlowBlockPlain(Arc<AtomicUsize>);
    impl PlainShareBackend for SlowBlockPlain {
        fn evaluate(&self, _header: &PouwHeader, share: &PlainShare) -> Result<[u8; PUBLIC_DATA_LEN], &'static str> {
            let mut pd = [0u8; PUBLIC_DATA_LEN];
            pd[0..4].copy_from_slice(&share.k.to_le_bytes());
            pd[4..6].copy_from_slice(&share.rank.to_le_bytes());
            pd[148..152].copy_from_slice(&share.m.to_le_bytes());
            pd[152..156].copy_from_slice(&share.n.to_le_bytes());
            pd[156..160].copy_from_slice(&share.t_rows.to_le_bytes());
            pd[160..164].copy_from_slice(&share.t_cols.to_le_bytes());
            Ok(pd)
        }
        fn meets(&self, _header: &PouwHeader, _public_data: &[u8; PUBLIC_DATA_LEN], _bound_nbits: u32) -> bool {
            true
        }
        fn prove(&self, header: &PouwHeader, share: &PlainShare) -> Result<([u8; PUBLIC_DATA_LEN], Vec<u8>), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(120));
            Ok((self.evaluate(header, share).unwrap(), vec![0u8; 32]))
        }
    }

    let mut t2 = net("dedup-race");
    t2.pool = t2.pool.with_plain(Box::new(SlowBlockPlain(prove_calls.clone())));
    let pool = Arc::new(t2.pool);
    let jp = pool.job(2000).unwrap();
    let mk_plain = |m: u32| {
        let a_leaves = leaf_indices(&tile_indices(0), 1024);
        let na = a_leaves.len();
        let sa = sibling_count(&a_leaves, total_leaves(m, 1024));
        let b_leaves = leaf_indices(&tile_indices(0), 1024);
        let nb = b_leaves.len();
        let sb = sibling_count(&b_leaves, total_leaves(128, 1024));
        let share = PlainShare {
            m,
            n: 128,
            k: 1024,
            rank: 64,
            t_rows: 0,
            t_cols: 0,
            a: Opening { leaves: vec![[0u8; 1024]; na], siblings: vec![[0u8; 32]; sa] },
            bt: Opening { leaves: vec![[0u8; 1024]; nb], siblings: vec![[0u8; 32]; sb] },
        };
        let mut pd = [0u8; PUBLIC_DATA_LEN];
        pd[0..4].copy_from_slice(&share.k.to_le_bytes());
        pd[4..6].copy_from_slice(&share.rank.to_le_bytes());
        pd[148..152].copy_from_slice(&share.m.to_le_bytes());
        pd[152..156].copy_from_slice(&share.n.to_le_bytes());
        pd[156..160].copy_from_slice(&share.t_rows.to_le_bytes());
        pd[160..164].copy_from_slice(&share.t_cols.to_le_bytes());
        let mut h = jp.header;
        h.statement_commitment = statement_commitment(CERT_POUW_V2_PQ, &pd);
        encode_share(&h, &Certificate { version: SHARE_PLAIN, proof: share.encode() })
    };
    let b1 = mk_plain(128);
    let b2 = mk_plain(256);
    let p1 = pool.clone();
    let p2 = pool.clone();
    let th1 = std::thread::spawn(move || p1.submit_share(m1, Default::default(), &b1, 2001).unwrap().unwrap());
    std::thread::sleep(std::time::Duration::from_millis(20));
    let th2 = std::thread::spawn(move || p2.submit_share(m1, Default::default(), &b2, 2001).unwrap().unwrap());
    let _ = th1.join().unwrap();
    let r_second = th2.join().unwrap();
    assert!(matches!(r_second, Accepted::Share { .. }), "racing second plain share must not prove concurrently: {r_second:?}");
    assert_eq!(prove_calls.load(Ordering::SeqCst), 1, "prove() must run strictly once per (height, parent)");
}

#[test]
fn async_plain_share_returns_immediately_holds_lock_and_records_block() {
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use bombyx_pouw::plain::{Opening, PlainShare, PlainShareBackend, SHARE_PLAIN, leaf_indices, sibling_count, tile_indices, total_leaves};
    use bombyx_pouw::{CERT_POUW_V2_PQ, PUBLIC_DATA_LEN, PouwHeader, statement_commitment};

    fn send_http(addr: SocketAddr, method: &str, path: &str, body: &[u8]) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        let req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
        let status: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, resp_body.to_string())
    }

    let prove_calls = Arc::new(AtomicUsize::new(0));
    let lock_blocked = Arc::new(AtomicBool::new(false));
    let tmp = std::env::temp_dir().join(format!("bombyx-pool-hold-{}.lock", std::process::id()));
    let _ = std::fs::remove_file(&tmp);

    struct LockedSlowPlain {
        calls: Arc<AtomicUsize>,
        lock_path: std::path::PathBuf,
        blocked: Arc<AtomicBool>,
    }
    impl PlainShareBackend for LockedSlowPlain {
        fn evaluate(&self, _header: &PouwHeader, share: &PlainShare) -> Result<[u8; PUBLIC_DATA_LEN], &'static str> {
            let mut pd = [0u8; PUBLIC_DATA_LEN];
            pd[0..4].copy_from_slice(&share.k.to_le_bytes());
            pd[4..6].copy_from_slice(&share.rank.to_le_bytes());
            pd[148..152].copy_from_slice(&share.m.to_le_bytes());
            pd[152..156].copy_from_slice(&share.n.to_le_bytes());
            pd[156..160].copy_from_slice(&share.t_rows.to_le_bytes());
            pd[160..164].copy_from_slice(&share.t_cols.to_le_bytes());
            Ok(pd)
        }
        fn meets(&self, _header: &PouwHeader, _public_data: &[u8; PUBLIC_DATA_LEN], _bound_nbits: u32) -> bool {
            true
        }
        fn prove(&self, header: &PouwHeader, share: &PlainShare) -> Result<([u8; PUBLIC_DATA_LEN], Vec<u8>), String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let probe = OpenOptions::new().create(true).append(true).open(&self.lock_path).unwrap();
            if probe.try_lock().is_err() {
                self.blocked.store(true, Ordering::SeqCst);
            } else {
                let _ = probe.unlock();
            }
            std::thread::sleep(std::time::Duration::from_millis(120));
            Ok((self.evaluate(header, share).unwrap(), vec![0u8; 32]))
        }
    }

    struct AcceptCert5;
    impl bombyx_consensus::WorkVerifier for AcceptCert5 {
        fn verify_bound(&self, _: &Header, c: &Certificate, _: U256) -> std::result::Result<(), bombyx_consensus::WorkError> {
            if c.version == CERT_POUW_V2_PQ { Ok(()) } else { Err(bombyx_consensus::WorkError::Malformed) }
        }
    }

    let mut p = ConsensusParams { coinbase_maturity: MAT, ..testkit::params() };
    p.ledger.final_depth = FINAL_DEPTH;
    let c = Chain::open_in_memory(p, Box::new(AcceptCert5)).unwrap();
    let voter = bombyx_net::Voter { keys: vec![VoteKeypair::from_seed(&[0x5a; 32])], guard: VoteGuard::open_in_memory(&c).unwrap() };
    let _node = Arc::new(bombyx_net::start_with(c, bombyx_net::Config::default(), Some(voter)).unwrap());
    let rpc = bombyxd::rpc::spawn_loopback(Arc::new(bombyxd::Service::new(_node.clone()))).unwrap();
    let owner = address_of(&pool_key());
    let dir = std::env::temp_dir().join(format!("bombyx-pool-async-plain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config { rpc, address: owner, share_shift: SHIFT, fee_bps: FEE_BPS, window_factor: 2, vardiff: crate::vardiff::VardiffConfig::disabled(SHIFT) };
    let pool = Pool::new(cfg, Store::open(&dir.join("pool.redb")).unwrap(), Box::new(AcceptCert5), MAT)
        .unwrap()
        .with_plain(Box::new(LockedSlowPlain {
            calls: prove_calls.clone(),
            lock_path: tmp.clone(),
            blocked: lock_blocked.clone(),
        }))
        .with_hold_lock(tmp.clone());
    let rx = pool.enable_async_plain();
    let app = App::with_web_limits(pool, crate::api::Limits { rate: 100, burst: 100 }, crate::api::WebLimits { rate: 100, burst: 100 });
    let app_p = app.clone();
    let prover_thread = std::thread::spawn(move || {
        for task in rx {
            app_p.pool.prove_pending(task);
        }
    });

    let rt = tokio::runtime::Runtime::new().unwrap();
    let wm_addr = rt.block_on(async {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        let r = crate::api::public_mining_router(app.clone());
        tokio::spawn(async move {
            axum::serve(l, r.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
        a
    });
    let m1 = miner(51);
    let m1_text = m1.to_text(app.pool.net);
    let jp = app.pool.job(3000).unwrap();
    let mk_plain = |m: u32| {
        let a_leaves = leaf_indices(&tile_indices(0), 1024);
        let na = a_leaves.len();
        let sa = sibling_count(&a_leaves, total_leaves(m, 1024));
        let b_leaves = leaf_indices(&tile_indices(0), 1024);
        let nb = b_leaves.len();
        let sb = sibling_count(&b_leaves, total_leaves(128, 1024));
        let share = PlainShare {
            m,
            n: 128,
            k: 1024,
            rank: 64,
            t_rows: 0,
            t_cols: 0,
            a: Opening { leaves: vec![[0u8; 1024]; na], siblings: vec![[0u8; 32]; sa] },
            bt: Opening { leaves: vec![[0u8; 1024]; nb], siblings: vec![[0u8; 32]; sb] },
        };
        let mut pd = [0u8; PUBLIC_DATA_LEN];
        pd[0..4].copy_from_slice(&share.k.to_le_bytes());
        pd[4..6].copy_from_slice(&share.rank.to_le_bytes());
        pd[148..152].copy_from_slice(&share.m.to_le_bytes());
        pd[152..156].copy_from_slice(&share.n.to_le_bytes());
        pd[156..160].copy_from_slice(&share.t_rows.to_le_bytes());
        pd[160..164].copy_from_slice(&share.t_cols.to_le_bytes());
        let mut h = jp.header;
        h.statement_commitment = statement_commitment(CERT_POUW_V2_PQ, &pd);
        encode_share(&h, &Certificate { version: SHARE_PLAIN, proof: share.encode() })
    };

    let path = format!("/v1/web-share?address={m1_text}&worker=web-async");
    let t0 = std::time::Instant::now();
    let (st, body) = send_http(wm_addr, "POST", &path, &mk_plain(128));
    let elapsed = t0.elapsed();
    assert_eq!(st, 200);
    assert!(elapsed < std::time::Duration::from_millis(100), "web-share blocked for {elapsed:?}");
    let reply: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(reply["result"], "share");
    assert_eq!(reply["proving_block"], true);
    assert!(reply["block_id"].as_str().is_some_and(|s| s.len() == 96));

    let (st2, body2) = send_http(wm_addr, "POST", &path, &mk_plain(256));
    assert_eq!(st2, 200);
    let reply2: serde_json::Value = serde_json::from_str(&body2).unwrap();
    assert_eq!(reply2["result"], "share");
    assert!(reply2.get("proving_block").is_none());

    app.pool.stop_async_plain();
    prover_thread.join().unwrap();
    drop(rt);

    assert_eq!(prove_calls.load(Ordering::SeqCst), 1);
    assert!(lock_blocked.load(Ordering::SeqCst), "hold_lock should hold shared lock during prove()");
    let probe = OpenOptions::new().create(true).append(true).open(&tmp).unwrap();
    assert!(probe.try_lock().is_ok(), "hold_lock should release lock after prove()");
    let _ = probe.unlock();
    let _ = std::fs::remove_file(&tmp);

    let blocks = app.pool.store.blocks().unwrap();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].finder, m1);
    assert_eq!(app.pool.store.miner(&m1).unwrap().shares, 2);
}

#[test]
fn job_endpoint_rate_limits_per_ip() {
    let (_node, rpc) = node();
    let owner = address_of(&pool_key());
    let dir = std::env::temp_dir().join(format!("bombyx-pool-job-rl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config {
        rpc,
        address: owner,
        share_shift: SHIFT,
        fee_bps: FEE_BPS,
        window_factor: 2,
        vardiff: crate::vardiff::VardiffConfig::enabled_defaults(SHIFT),
    };
    let pool = Pool::new(cfg, Store::open(&dir.join("pool.redb")).unwrap(), Box::new(DevHashWork), MAT).unwrap();
    let app = App::new(pool);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (native_addr, public_addr) = rt.block_on(async {
        let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let r1 = crate::api::router(app.clone());
        tokio::spawn(async move {
            axum::serve(l1, r1.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
        });
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let r2 = crate::api::public_mining_router(app.clone());
        tokio::spawn(async move {
            axum::serve(l2, r2.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
        });
        (a1, a2)
    });
    let m1 = miner(71).to_text(app.pool.net);
    // Honest extreme: 80 native rigs behind one NAT IP polling /v1/job in a burst must all succeed under default Limits.
    for i in 0..80 {
        let r = bombyx_wallet::http::http(
            bombyx_wallet::http::Endpoint::Plain(native_addr),
            "GET",
            &format!("/v1/job?address={m1}&worker=rig-{i}"),
            &[],
            b"",
        )
        .unwrap();
        assert_eq!(r.status, 200, "native NAT burst rig-{i} should not be throttled");
    }
    // Attack: public mining /v1/job still rate-limits flooding from one IP (burst 60 -> 429 within 80).
    let mut got_429 = false;
    for i in 0..80 {
        let r = bombyx_wallet::http::http(
            bombyx_wallet::http::Endpoint::Plain(public_addr),
            "GET",
            &format!("/v1/job?address={m1}&worker=flood-{i}"),
            &[],
            b"",
        )
        .unwrap();
        if r.status == 429 {
            got_429 = true;
            break;
        }
        assert_eq!(r.status, 200);
    }
    assert!(got_429, "public GET /v1/job must rate-limit flooding from one IP");
    drop(rt);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn web_shares_do_not_shift_native_vardiff() {
    use crate::store::WorkerName;
    use crate::vardiff::VardiffConfig;
    use bombyx_pouw::plain::{Opening, PlainShare, PlainShareBackend, SHARE_PLAIN, leaf_indices, sibling_count, tile_indices, total_leaves};
    use bombyx_pouw::{CERT_POUW_V2_PQ, PUBLIC_DATA_LEN, PouwHeader, statement_commitment};

    fn easy_pd(share: &PlainShare) -> [u8; PUBLIC_DATA_LEN] {
        let mut pd = [0u8; PUBLIC_DATA_LEN];
        pd[0..4].copy_from_slice(&share.k.to_le_bytes());
        pd[4..6].copy_from_slice(&share.rank.to_le_bytes());
        pd[148..152].copy_from_slice(&share.m.to_le_bytes());
        pd[152..156].copy_from_slice(&share.n.to_le_bytes());
        pd[156..160].copy_from_slice(&share.t_rows.to_le_bytes());
        pd[160..164].copy_from_slice(&share.t_cols.to_le_bytes());
        pd[100] = share.a.leaves.first().map_or(0, |l| l[0]);
        pd
    }
    struct EasyPlain;
    impl PlainShareBackend for EasyPlain {
        fn evaluate(&self, _header: &PouwHeader, share: &PlainShare) -> Result<[u8; PUBLIC_DATA_LEN], &'static str> {
            Ok(easy_pd(share))
        }
        fn meets(&self, header: &PouwHeader, _pd: &[u8; PUBLIC_DATA_LEN], bound_nbits: u32) -> bool {
            bound_nbits != header.nbits
        }
        fn prove(&self, _header: &PouwHeader, _share: &PlainShare) -> Result<([u8; PUBLIC_DATA_LEN], Vec<u8>), String> {
            unreachable!()
        }
    }

    let (node, rpc) = node();
    let owner = address_of(&pool_key());
    let dir = std::env::temp_dir().join(format!("bombyx-pool-webvd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let vd = VardiffConfig {
        enabled: true,
        target_secs: 20,
        min_shift: 0,
        max_shift: 12,
        retarget_shares: 2,
        grace_secs: 60,
        max_workers: 64,
    };
    let cfg = Config { rpc, address: owner, share_shift: SHIFT, fee_bps: FEE_BPS, window_factor: 2, vardiff: vd };
    let pool = Pool::new(cfg, Store::open(&dir.join("pool.redb")).unwrap(), Box::new(DevHashWork), MAT)
        .unwrap()
        .with_plain(Box::new(EasyPlain));
    let _keep = node;

    let m = miner(81);
    let w = WorkerName::parse("same-worker").unwrap();
    let (j0, s0) = pool.job_for(Some((m, w)), 3000).unwrap();
    assert_eq!(s0, SHIFT);

    // Tighten native vardiff via 2 fast native shares.
    let mut nonce = 0u64;
    for i in 0..2u64 {
        let (h, c) = find(&j0, &mut nonce, false);
        assert!(pool.submit_share(m, w, &encode_share(&h, &c), 3001 + i).unwrap().is_ok());
    }
    let tightened = pool.worker_shift(&m, &w);
    assert_eq!(tightened, SHIFT - 1);

    // Slow web shares from the same (miner, worker) must NOT relax native vardiff.
    let a_leaves = leaf_indices(&tile_indices(0), 1024);
    let na = a_leaves.len();
    let sa = sibling_count(&a_leaves, total_leaves(128, 1024));
    for i in 0..2u8 {
        let mut share = PlainShare {
            m: 128,
            n: 128,
            k: 1024,
            rank: 64,
            t_rows: 0,
            t_cols: 0,
            a: Opening { leaves: vec![[0u8; 1024]; na], siblings: vec![[0u8; 32]; sa] },
            bt: Opening { leaves: vec![[0u8; 1024]; na], siblings: vec![[0u8; 32]; sa] },
        };
        share.a.leaves[0][0] = i + 1;
        let pd = easy_pd(&share);
        let mut hdr = j0.header;
        hdr.statement_commitment = statement_commitment(CERT_POUW_V2_PQ, &pd);
        let body = encode_share(&hdr, &Certificate { version: SHARE_PLAIN, proof: share.encode() });
        let res = pool.submit_web_share(m, w, &body, 3200 + u64::from(i) * 200).unwrap();
        assert!(res.is_ok(), "web share {i} failed: {res:?}");
    }
    assert_eq!(pool.worker_shift(&m, &w), tightened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn eased_vardiff_does_not_inflate_credit_and_readonly_job_does_not_mutate() {
    use crate::store::WorkerName;
    use crate::vardiff::VardiffConfig;

    let (node, rpc) = node();
    let dir = std::env::temp_dir().join(format!("bombyx-pool-noinflate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let owner = address_of(&pool_key());
    let vd = VardiffConfig {
        enabled: true,
        target_secs: 10,
        min_shift: 0,
        max_shift: SHIFT + 4,
        retarget_shares: 2,
        grace_secs: 60,
        max_workers: 64,
    };
    let cfg = Config { rpc, address: owner, share_shift: SHIFT, fee_bps: FEE_BPS, window_factor: 2, vardiff: vd };
    let pool = Pool::new(cfg, Store::open(&dir.join("pool.redb")).unwrap(), Box::new(DevHashWork), MAT).unwrap();
    let _keep = node;

    let m = miner(92);
    let w = WorkerName::parse("eased-rig").unwrap();
    // Ease worker shift from SHIFT to SHIFT + 2 via idle intervals.
    let _ = pool.job_for(Some((m, w)), 1000).unwrap();
    let _ = pool.job_for(Some((m, w)), 1040).unwrap();
    let (eased_job, eased_shift) = pool.job_for(Some((m, w)), 1080).unwrap();
    assert_eq!(eased_shift, SHIFT + 2);

    // Readonly poll on an idle worker MUST NOT ease it further.
    let (_, ro_shift) = pool.job_for_readonly(Some((m, w)), 2000).unwrap();
    assert_eq!(ro_shift, SHIFT + 2);

    // Submit a share that satisfies the HARDER base_target (SHIFT) while assigned SHIFT + 2:
    // credit MUST equal block_work(cur_target), NOT block_work(base_target) (no 1.94x inflation).
    let (base_job, _) = pool.job_for(None, 1085).unwrap();
    let mut nonce = 0u64;
    let (h, c) = find(&base_job, &mut nonce, false);
    let work_before = pool.store.miner(&m).unwrap().work;
    let r = pool.submit_share(m, w, &encode_share(&h, &c), 1085).unwrap().unwrap();
    assert!(matches!(r, Accepted::Share { .. }));
    let credited = pool.store.miner(&m).unwrap().work - work_before;
    assert_eq!(credited, bombyx_primitives::block_work(eased_job.share_target));
    assert!(credited < bombyx_primitives::block_work(base_job.share_target));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn authenticated_job_registers_worker_and_small_surplus_payout_succeeds() {
    use bombyx_primitives::Amount;
    use bombyx_tx::{OutPoint, TxOut};
    use bombyx_wallet::http::Endpoint;

    let (node, rpc) = node();
    let dir = std::env::temp_dir().join(format!("bombyx-pool-authjob-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let owner = address_of(&pool_key());
    let vd = crate::vardiff::VardiffConfig::enabled_defaults(SHIFT);
    let cfg = Config { rpc, address: owner, share_shift: SHIFT, fee_bps: FEE_BPS, window_factor: 2, vardiff: vd };
    let pool = Pool::new(cfg, Store::open(&dir.join("pool.redb")).unwrap(), Box::new(DevHashWork), MAT).unwrap();
    let chain = pool.chain;
    let app = App::new(pool);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let addr = rt.block_on(async {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        let r = crate::api::router(app.clone());
        tokio::spawn(async move {
            axum::serve(l, r.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
        });
        a
    });

    // Authenticated GET /v1/job via bombyx_prover::pool_job_auth registers the worker for vardiff;
    // unsigned GET /v1/job remains read-only and never mutates vardiff.
    let mk = Keypair::from_seed(&[95u8; 32]);
    let ma = address_of(&mk);
    let client = Client { addr: Endpoint::Plain(addr), chain, service: owner, signer: mk.into() };
    let _ = bombyx_prover::pool_job_auth(&client, "slow-cpu").unwrap();
    // Worker is now registered (pending), so a subsequent idle call eases its shift.
    let (_, eased) = app.pool.job_for(Some((ma, crate::store::WorkerName::parse("slow-cpu").unwrap())), bombyx_wallet::http::now() + 600).unwrap();
    assert!(eased > SHIFT, "authenticated /v1/job must register slow miner for vardiff easing, got {eased}");

    // Unauthenticated GET /v1/job for another worker must NOT register or ease it.
    let mk2 = Keypair::from_seed(&[96u8; 32]);
    let ma2 = address_of(&mk2);
    let r2 = bombyx_wallet::http::http(
        Endpoint::Plain(addr),
        "GET",
        &format!("/v1/job?address={}&worker=unauth-rig", ma2.to_text(app.pool.net)),
        &[],
        b"",
    )
    .unwrap();
    assert_eq!(r2.status, 200);
    let (_, ro_shift) = app.pool.job_for_readonly(Some((ma2, crate::store::WorkerName::parse("unauth-rig").unwrap())), bombyx_wallet::http::now() + 600).unwrap();
    assert_eq!(ro_shift, SHIFT, "unauthenticated /v1/job must stay read-only");

    // Small-surplus payout (e.g. 0.02 BOMX surplus over owed amount, far below worst-case 1 MiB fee reserve)
    // combined with 1,000 x 1-atom attacker dust UTXOs must ignore the dust and still build a compact payout batch.
    let pk = pool_key();
    let pool_addr = address_of(&pk);
    let reg = std::collections::HashSet::from([pool_addr]);
    let owed = Amount::from_atoms(100_000_000).unwrap(); // 1.00 BOMX
    let coin_val = Amount::from_atoms(102_000_000).unwrap(); // only 0.02 BOMX surplus
    let mut coins = vec![(OutPoint { txid: bombyx_primitives::Hash48([0x44; 48]), index: 0 }, TxOut::pay(coin_val, pool_addr))];
    for i in 0..1_000u32 {
        let mut h = [0x55u8; 48];
        h[..4].copy_from_slice(&i.to_le_bytes());
        coins.push((OutPoint { txid: bombyx_primitives::Hash48(h), index: 0 }, TxOut::pay(Amount::from_atoms(1).unwrap(), pool_addr)));
    }
    let batch = crate::payout::build_batch(&chain, &pk, &reg, pool_addr, coins, &[(ma, owed)], Amount::from_atoms(1_000_000).unwrap())
        .unwrap()
        .expect("dust-sprayed small-surplus hot wallet must still build a compact payout batch");
    assert_eq!(batch.pays, vec![(ma, owed)]);
    assert_eq!(batch.tx.signed_inputs().len(), 1, "must select only the 1 economic UTXO and ignore 1000 dust UTXOs");
    assert!(batch.fee.atoms() < 2_000_000);

    // Per-miner vardiff pending cap: 1 free key polling 32 distinct workers must NOT evict another honest miner's worker.
    let honest_m = miner(97);
    let honest_w = crate::store::WorkerName::parse("honest-slow").unwrap();
    let _ = app.pool.job_for(Some((honest_m, honest_w)), 1000).unwrap();
    let spam_m = miner(98);
    for i in 0..32 {
        let sw = crate::store::WorkerName::parse(&format!("spam-{i}")).unwrap();
        let _ = app.pool.job_for(Some((spam_m, sw)), 1001 + i).unwrap();
    }
    let (_, honest_eased) = app.pool.job_for(Some((honest_m, honest_w)), 1600).unwrap();
    assert!(honest_eased > SHIFT, "honest slow miner must remain in pending and ease despite attacker worker spam");

    // Unfunded zero-PoW keys spamming authenticated GET /v1/job and invalid POST /v1/share must
    // NOT consume any global ReplayGuard slots (only valid PoW POST /v1/share commits a slot).
    for seed in 120u8..160u8 {
        let free_k = Keypair::from_seed(&[seed; 32]);
        let free_c = Client { addr: Endpoint::Plain(addr), chain, service: owner, signer: free_k.into() };
        let _ = bombyx_prover::pool_job_auth(&free_c, "free-rig").unwrap();
        let bad = free_c.call("POST", "/v1/share?worker=free-rig", b"not-a-valid-share").unwrap();
        assert_eq!(bad.status, 400);
    }
    assert_eq!(app.replay_len(), 0, "authenticated GET /v1/job and invalid POST /v1/share must not populate ReplayGuard");

    // Valid PoW share from an honest miner still succeeds (never 503) and records 1 replay slot.
    let (honest_job, _) = app.pool.job_for(None, bombyx_wallet::http::now()).unwrap();
    let mut nonce = 0u64;
    let (h, c) = find(&honest_job, &mut nonce, false);
    let ok_share = client.call("POST", "/v1/share?worker=slow-cpu", &encode_share(&h, &c)).unwrap();
    assert_eq!(ok_share.status, 200);
    assert_eq!(app.replay_len(), 1, "valid PoW share must commit exactly 1 ReplayGuard entry");

    // Unknown random miner lookup hits the O(1) short-circuit and returns zero stats cleanly.
    let ghost = miner(201);
    let r_ghost = bombyx_wallet::http::http(
        Endpoint::Plain(addr),
        "GET",
        &format!("/v1/miner/{}", ghost.to_text(app.pool.net)),
        &[],
        b"",
    )
    .unwrap();
    assert_eq!(r_ghost.status, 200);
    let gv = r_ghost.json().unwrap();
    assert_eq!(gv["shares"], 0);
    assert_eq!(gv["owed_atoms"], "0");
    assert_eq!(gv["hashrate"]["workers"].as_array().unwrap().len(), 0);

    // Public stats & blocks caching returns consistent 200 payloads across repeated hits.
    let s1 = bombyx_wallet::http::http(Endpoint::Plain(addr), "GET", "/v1/stats", &[], b"").unwrap();
    let s2 = bombyx_wallet::http::http(Endpoint::Plain(addr), "GET", "/v1/stats", &[], b"").unwrap();
    assert_eq!((s1.status, s2.status), (200, 200));
    assert_eq!(s1.body, s2.body);
    let b1 = bombyx_wallet::http::http(Endpoint::Plain(addr), "GET", "/v1/blocks", &[], b"").unwrap();
    let b2 = bombyx_wallet::http::http(Endpoint::Plain(addr), "GET", "/v1/blocks", &[], b"").unwrap();
    assert_eq!((b1.status, b2.status), (200, 200));
    assert_eq!(b1.body, b2.body);

    // Malformed query param on POST /v1/share is rejected with 400 before buffering body.
    let bad_q = client.call("POST", "/v1/share?unknown=1", b"payload").unwrap();
    assert_eq!(bad_q.status, 400);

    drop(rt);
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}
