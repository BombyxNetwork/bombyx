#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bombyx_chain::testkit::{self, NOW, voter};
use bombyx_chain::votes::{VotePool, current_slot};
use bombyx_chain::{AcceptOutcome, Chain, MinedOutcome};
use bombyx_consensus::{Aux, Certificate, CompactTBlock, ConsensusParams, DevHashWork, MEntry, SignedTBlock, Vote};
use bombyx_crypto::{Address, Keypair, SpendPolicy, VoteKeypair};
use bombyx_net::message::{InvItem, InvKind, MAX_FRAME, Message, PROTOCOL_VERSION, Version};
use bombyx_net::transport::{CT_LEN, CipherState, Initiator, Session};
use bombyx_net::{BlockRef, Config, NodeHandle, start};
use bombyx_primitives::{ATOMS_PER_BOMX, Amount, Hash48};
use bombyx_tx::{Transaction, TxOut, build_signed_transfer};

fn unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn kp(i: u8) -> Keypair {
    Keypair::from_seed(&[i; 32])
}

fn addr(k: &Keypair) -> Address {
    SpendPolicy::MlDsa65(k.public_key().clone()).address()
}

fn genesis() -> u64 {
    static G: OnceLock<u64> = OnceLock::new();
    *G.get_or_init(|| unix() - 20_000)
}

fn params() -> ConsensusParams {
    ConsensusParams { genesis_timestamp: genesis(), ..testkit::params() }
}

fn empty() -> Chain {
    testkit::chain_with(params())
}

type Mined = (MEntry, Certificate);

struct Src {
    c: Chain,
}

impl Src {
    fn new(p: ConsensusParams) -> Self {
        Self { c: testkit::chain_with(p) }
    }

    fn certs(&self, b: &SignedTBlock) -> Vec<Mined> {
        b.mined.iter().map(|m| self.c.mined(&m.id()).unwrap().unwrap()).collect()
    }

    fn replay_to(&self, lh: u64) -> Chain {
        let c = testkit::chain_with(self.c.params().clone());
        for h in 1..=lh {
            let b = self.c.block_at(h).unwrap().unwrap();
            for (e, cert) in self.certs(&b) {
                c.accept_mined(&e, &cert, NOW).unwrap();
            }
            assert!(matches!(c.accept_tblock(&b, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
        }
        c
    }

    fn replay(&self) -> Chain {
        self.replay_to(self.c.tip().unwrap().1.ledger_height)
    }

    fn extend(&self, payee: &Address, txs: Vec<Transaction>) -> (Vec<Mined>, SignedTBlock) {
        let b = testkit::extend(&self.c, payee, txs);
        (self.certs(&b), b)
    }

    fn empty_t(&self) -> SignedTBlock {
        let b = testkit::next_t(&self.c, vec![], vec![]).unwrap();
        assert!(matches!(self.c.accept_tblock(&b, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
        b
    }

    fn at_slot(&self, slot: u64, mined: Vec<MEntry>, txs: Vec<Transaction>, k: &VoteKeypair) -> SignedTBlock {
        let t = self.c.tblock_template(k.public_key().key_id(), slot, mined, txs, Aux::default()).unwrap();
        let sig = k.sign_deterministic(&t.header.id());
        t.sign(sig)
    }

    fn fresh_slot(&self) -> u64 {
        let tip = self.c.tip().unwrap().1.slot;
        loop {
            let s = current_slot(&self.c, unix());
            if s > tip {
                return s;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn fresh(&self, mine: bool, txs: Vec<Transaction>) -> (Vec<Mined>, SignedTBlock) {
        let mined = if mine { vec![testkit::mine_m(&self.c, &addr(&kp(9)))] } else { vec![] };
        let b = self.at_slot(self.fresh_slot(), mined, txs, voter());
        assert!(matches!(self.c.accept_tblock(&b, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
        (self.certs(&b), b)
    }
}

fn premined() -> &'static Src {
    static S: OnceLock<Src> = OnceLock::new();
    S.get_or_init(|| {
        let s = Src::new(params());
        for h in 1..=102u64 {
            let payee = if h == 1 { addr(&kp(1)) } else { addr(&kp(9)) };
            testkit::extend(&s.c, &payee, vec![]);
        }
        s
    })
}

fn premined_src() -> Src {
    Src { c: premined().replay() }
}

fn node(c: Chain, connect: Vec<SocketAddr>) -> NodeHandle {
    start(c, Config { listen: Some("127.0.0.1:0".parse().unwrap()), connect, verbose: true, ..Config::default() }).unwrap()
}

fn wait(what: &str, f: impl Fn() -> bool) {
    for _ in 0..600 {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timeout waiting for {what}");
}

fn submit(n: &NodeHandle, (ms, b): &(Vec<Mined>, SignedTBlock)) {
    for (e, cert) in ms {
        assert_eq!(n.submit_mined(e.clone(), cert.clone()).unwrap(), MinedOutcome::Accepted);
    }
    assert!(matches!(n.submit_tblock(b.clone()).unwrap(), AcceptOutcome::NewTip { .. }));
}

fn pay_via(n: &NodeHandle, from: &Keypair, to: &Address) -> Transaction {
    let (op, e) = n.spendable(addr(from)).unwrap().into_iter().max_by_key(|(_, e)| e.out.value).unwrap();
    let fee = 20_000;
    let change = e.out.value.atoms() - ATOMS_PER_BOMX - fee;
    build_signed_transfer(
        &n.params().chain_id,
        &[(op, e.out.clone(), from)],
        vec![TxOut::pay(Amount::from_atoms(ATOMS_PER_BOMX).unwrap(), *to), TxOut::pay(Amount::from_atoms(change).unwrap(), addr(from))],
    )
    .unwrap()
}

#[test]
fn three_nodes_sync_relay_compact_and_tx() {
    let src = premined_src();
    let a = node(src.replay(), vec![]);
    let b = node(empty(), vec![a.local_addr().unwrap()]);
    let c = node(empty(), vec![b.local_addr().unwrap()]);
    let t = std::time::Instant::now();
    wait("initial sync", || c.info().unwrap().height == 102);
    eprintln!("NETTEST sync 102 tblocks over 2 hops: {:.2}s", t.elapsed().as_secs_f64());
    assert_eq!(c.info().unwrap().tip, a.info().unwrap().tip);
    assert_eq!(c.info().unwrap().mining_height, 102);

    let t = std::time::Instant::now();
    let blk = src.fresh(true, vec![]);
    submit(&a, &blk);
    wait("compact relay", || c.info().unwrap().tip == blk.1.id());
    eprintln!("NETTEST compact tblock with new mblock 2 hops: {:.0}ms", t.elapsed().as_secs_f64() * 1e3);
    assert!(c.info().unwrap().synced);

    let tx = pay_via(&c, &kp(1), &addr(&kp(2)));
    let txid = c.submit_tx(tx.clone()).unwrap();
    assert!(c.submit_tx(tx.clone()).unwrap_err().contains("already"));
    wait("tx relay", || a.info().unwrap().mempool_txs == 1 && b.info().unwrap().mempool_txs == 1);
    let blk = src.fresh(false, vec![tx]);
    assert!(blk.1.txs.iter().any(|t| t.txid() == txid));
    submit(&a, &blk);
    wait("tx block relay", || c.info().unwrap().tip == blk.1.id());
    wait("mempools drained", || [&a, &b, &c].iter().all(|n| n.info().unwrap().mempool_txs == 0));
    assert_eq!(c.spendable(addr(&kp(2))).unwrap().len(), 1);
}

#[test]
fn reorg_returns_tx_to_mempool_and_relays_it() {
    let xs = premined_src();
    let x = node(xs.replay(), vec![]);
    let fork = xs.c.tip().unwrap().0;
    let tx = pay_via(&x, &kp(1), &addr(&kp(2)));
    let txid = x.submit_tx(tx.clone()).unwrap();
    assert_eq!(x.mempool().unwrap(), vec![txid]);
    assert_eq!(x.mempool_tx(txid).unwrap(), Some(tx.clone()));
    assert_eq!(x.mempool_tx(Hash48::ZERO).unwrap(), None);
    let xb = xs.extend(&addr(&kp(9)), vec![tx]);
    submit(&x, &xb);
    assert_eq!(x.info().unwrap().mempool_txs, 0);
    let h = xb.1.header.ledger_height;
    let by_h = x.block(BlockRef::Height(h)).unwrap().unwrap();
    assert_eq!((by_h.id, by_h.height, by_h.active), (xb.1.id(), h, true));
    assert_eq!(SignedTBlock::decode(&by_h.bytes).unwrap(), xb.1);
    assert_eq!(x.block(BlockRef::Id(xb.1.id())).unwrap(), Some(by_h));
    assert_eq!(x.block(BlockRef::Height(h + 1)).unwrap(), None);
    assert_eq!(x.block(BlockRef::Id(Hash48::ZERO)).unwrap(), None);

    let ys = premined_src();
    for b in testkit::side_branch(&ys.c, &fork, 3, &addr(&kp(8))) {
        ys.c.accept_tblock(&b, NOW).unwrap();
    }
    let ytip = ys.c.tip().unwrap().0;
    assert_eq!(ys.c.tip().unwrap().1.ledger_height, h + 2);
    let y = node(ys.replay(), vec![x.local_addr().unwrap()]);
    wait("reorg on x", || x.info().unwrap().tip == ytip);
    assert!(!x.block(BlockRef::Id(xb.1.id())).unwrap().unwrap().active);
    let now = x.block(BlockRef::Height(h)).unwrap().unwrap();
    assert!(now.active && now.id != xb.1.id());
    wait("tx back in x mempool", || x.info().unwrap().mempool_txs == 1);
    wait("tx relayed to y", || y.info().unwrap().mempool_txs == 1);
    let yb = ys.extend(&addr(&kp(8)), vec![x.mempool_tx(txid).unwrap().unwrap()]);
    submit(&y, &yb);
    wait("x follows", || x.info().unwrap().tip == yb.1.id() && x.info().unwrap().mempool_txs == 0);
}

#[test]
fn different_network_never_connects() {
    let a = node(empty(), vec![]);
    let p = node(Chain::open_in_memory(ConsensusParams::devnet_pouw(), Box::new(DevHashWork)).unwrap(), vec![a.local_addr().unwrap()]);
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(a.info().unwrap().peers, 0);
    assert_eq!(p.info().unwrap().peers, 0);
}

struct Raw {
    s: TcpStream,
    sess: Session,
}

impl Raw {
    fn connect(to: SocketAddr, chain: &ConsensusParams, genesis: Hash48) -> std::io::Result<Self> {
        let mut s = TcpStream::connect(to)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        let i = Initiator::new([42; 64]);
        s.write_all(i.message())?;
        let mut ct = [0u8; CT_LEN];
        s.read_exact(&mut ct)?;
        let sess = i.finish(&chain.chain_id, &ct);
        let mut r = Self { s, sess };
        r.send(&Message::Version(Version { protocol: PROTOCOL_VERSION, genesis, best_height: 0, nonce: 1, listen_port: 0 }))?;
        assert!(matches!(r.recv()?, Message::Version(_)));
        r.send(&Message::Verack)?;
        assert_eq!(r.recv()?, Message::Verack);
        Ok(r)
    }

    fn to(n: &NodeHandle) -> Self {
        Self::connect(n.local_addr().unwrap(), n.params(), n.active_id(0).unwrap().unwrap()).unwrap()
    }

    fn send(&mut self, m: &Message) -> std::io::Result<()> {
        let f = self.sess.send.seal(&m.encode()).unwrap();
        self.s.write_all(&f)
    }

    fn recv(&mut self) -> std::io::Result<Message> {
        let mut enc = [0u8; 3];
        self.s.read_exact(&mut enc)?;
        let need = self.sess.recv.frame_len(&enc, MAX_FRAME).unwrap();
        let mut body = vec![0u8; need];
        self.s.read_exact(&mut body)?;
        let plain = CipherState::open(&mut self.sess.recv, &enc, body).unwrap();
        Ok(Message::decode(&plain).unwrap())
    }

    fn recv_until(&mut self, f: impl Fn(&Message) -> bool) -> std::io::Result<Message> {
        loop {
            let m = self.recv()?;
            if f(&m) {
                return Ok(m);
            }
        }
    }

    fn wait_getdata(&mut self, kind: InvKind, id: Hash48) -> std::io::Result<()> {
        self.recv_until(|m| matches!(m, Message::GetData(v) if v.contains(&InvItem { kind, id }))).map(|_| ())
    }

    fn push_block(&mut self, b: &SignedTBlock) -> std::io::Result<()> {
        self.send(&Message::Inv(vec![InvItem { kind: InvKind::Block, id: b.id() }]))?;
        self.wait_getdata(InvKind::Block, b.id())?;
        self.send(&Message::Block(b.encode()))
    }

    fn push_mined(&mut self, (e, cert): &Mined) -> std::io::Result<()> {
        self.send(&Message::Inv(vec![InvItem { kind: InvKind::Mined, id: e.id() }]))?;
        self.serve_mined(&(e.clone(), cert.clone()))
    }

    fn serve_mined(&mut self, (e, cert): &Mined) -> std::io::Result<()> {
        self.wait_getdata(InvKind::Mined, e.id())?;
        self.send(&Message::Mined(e.encode_mined(cert)))
    }

    fn closed(&mut self) -> bool {
        loop {
            if self.recv().is_err() {
                return true;
            }
        }
    }
}

#[test]
fn misbehaving_peer_disconnect_and_ban() {
    let src = Src::new(params());
    let n = node(empty(), vec![]);
    let to = n.local_addr().unwrap();
    let p = params();
    let genesis = n.active_id(0).unwrap().unwrap();
    let (ms, good) = src.extend(&addr(&kp(1)), vec![]);

    let mut r = Raw::to(&n);
    let f = r.sess.send.seal(&vec![0u8; MAX_FRAME + 1]).unwrap();
    r.s.write_all(&f[..3]).unwrap();
    assert!(r.closed());

    let mut r = Raw::to(&n);
    r.send(&Message::Block(good.encode())).unwrap();
    assert!(r.closed());

    let mut r = Raw::to(&n);
    r.send(&Message::Mined(ms[0].0.encode_mined(&ms[0].1))).unwrap();
    assert!(r.closed());

    let mut r = Raw::to(&n);
    let mut bad = ms[0].clone();
    let last = bad.1.proof.len() - 1;
    bad.1.proof[last] ^= 1;
    r.push_mined(&bad).unwrap();
    assert!(r.closed());
    let mut r = Raw::connect(to, &p, genesis).expect("not banned after certificate-only error");
    r.push_mined(&ms[0]).unwrap();
    r.push_block(&good).unwrap();
    wait("good block accepted", || n.info().unwrap().tip == good.id());

    let next = src.empty_t();
    let mut forged = next.clone();
    forged.leader_sig = VoteKeypair::from_seed(&[3; 32]).sign_deterministic(&forged.header.id());
    r.push_block(&forged).unwrap();
    assert!(r.closed());
    std::thread::sleep(Duration::from_millis(200));
    assert!(Raw::connect(to, &p, genesis).is_err(), "banned peer must not complete handshake");
    assert_eq!(n.info().unwrap().tip, good.id());
}

#[test]
fn compact_block_fetches_mined_and_missing_tx_from_sender() {
    let src = premined_src();
    let n = node(src.replay(), vec![]);
    let to = n.local_addr().unwrap();
    let tx = pay_via(&n, &kp(1), &addr(&kp(2)));
    let (ms, b) = src.fresh(true, vec![tx]);
    let mut r = Raw::to(&n);
    r.send(&Message::Compact(CompactTBlock::of(&b).encode())).unwrap();
    r.serve_mined(&ms[0]).unwrap();
    let m = r.recv_until(|m| matches!(m, Message::GetBlockTxn { .. })).unwrap();
    assert_eq!(m, Message::GetBlockTxn { id: b.id(), txs: vec![0], votes: vec![] });
    r.send(&Message::BlockTxn { id: b.id(), txs: vec![b.txs[0].encode()], votes: vec![] }).unwrap();
    wait("compact block rebuilt", || n.info().unwrap().tip == b.id());
    assert_eq!(n.info().unwrap().mempool_txs, 0);

    let (_, b2) = src.fresh(false, vec![]);
    let mut c = CompactTBlock::of(&b2);
    c.leader_sig = VoteKeypair::from_seed(&[3; 32]).sign_deterministic(&c.header.id());
    r.send(&Message::Compact(c.encode())).unwrap();
    assert!(r.closed());
    std::thread::sleep(Duration::from_millis(200));
    assert!(Raw::connect(to, n.params(), n.active_id(0).unwrap().unwrap()).is_err());
    assert_eq!(n.info().unwrap().tip, b.id());
}

#[test]
fn long_sync_spans_multiple_inv_batches() {
    let src = Src::new(params());
    src.extend(&addr(&kp(9)), vec![]);
    for _ in 0..1200 {
        src.empty_t();
    }
    let tip = src.c.tip().unwrap().0;
    let a = node(src.replay(), vec![]);
    let b = node(empty(), vec![a.local_addr().unwrap()]);
    let t = std::time::Instant::now();
    wait("1201-block sync", || b.info().unwrap().tip == tip);
    eprintln!("NETTEST sync 1201 tblocks (3 inv batches): {:.2}s", t.elapsed().as_secs_f64());
    assert_eq!(b.info().unwrap().orphans, 0);
}

#[test]
fn pending_blocks_connect_when_parent_and_mined_arrive() {
    let src = Src::new(params());
    src.extend(&addr(&kp(9)), vec![]);
    let n = node(src.replay(), vec![]);
    let (ms, b1) = src.extend(&addr(&kp(9)), vec![]);
    let (b2, b3) = (src.empty_t(), src.empty_t());
    let mut r = Raw::to(&n);
    r.push_block(&b3).unwrap();
    r.push_block(&b2).unwrap();
    wait("two pending", || n.info().unwrap().orphans == 2);
    assert_eq!(n.info().unwrap().height, 1);
    r.push_block(&b1).unwrap();
    r.serve_mined(&ms[0]).unwrap();
    wait("pending connected", || n.info().unwrap().tip == b3.id());
    assert_eq!(n.info().unwrap().orphans, 0);
    assert_eq!(n.info().unwrap().mining_height, 2);
}

#[test]
fn withheld_block_is_refetched_from_honest_peer() {
    let src = Src::new(params());
    src.extend(&addr(&kp(9)), vec![]);
    let blocks: Vec<SignedTBlock> = (0..5).map(|_| src.empty_t()).collect();
    let tip = src.c.tip().unwrap().0;
    let n = node(src.replay_to(1), vec![]);
    let mut r = Raw::to(&n);
    r.send(&Message::Inv(vec![InvItem { kind: InvKind::Block, id: blocks[0].id() }])).unwrap();
    r.wait_getdata(InvKind::Block, blocks[0].id()).unwrap();
    let a = node(src.replay(), vec![n.local_addr().unwrap()]);
    wait("pending from honest peer", || n.info().unwrap().orphans == 4);
    assert_eq!(n.info().unwrap().height, 1);
    drop(r);
    wait("recovered after withholder left", || n.info().unwrap().tip == tip);
    assert_eq!(a.info().unwrap().tip, tip);
}

#[test]
fn votes_and_double_sign_evidence_relay() {
    let p = ConsensusParams { genesis_timestamp: unix() - 2_000, ..testkit::committee_params() };
    let src = Src::new(p);
    while src.c.tip().unwrap().1.mining_height < 6 {
        src.extend(&addr(&kp(9)), vec![]);
    }
    src.fresh(false, vec![]);
    let a = node(src.replay(), vec![]);
    let b = node(src.replay(), vec![a.local_addr().unwrap()]);
    let c = node(src.replay(), vec![b.local_addr().unwrap()]);
    let mut r = Raw::to(&c);
    wait("line connected", || b.info().unwrap().peers == 2 && c.info().unwrap().peers == 2);
    assert!(c.info().unwrap().synced);

    let link = VotePool::new().vote_link(&src.c, unix()).unwrap().unwrap();
    let k = voter();
    let v = Vote { link, key: k.public_key().key_id(), sig: k.sign_deterministic(&link.vote_msg(&src.c.params().chain_id)) };
    assert!(a.submit_vote(v.clone()).unwrap());
    assert!(!a.submit_vote(v.clone()).unwrap());
    let want = InvItem { kind: InvKind::Vote, id: v.id() };
    r.recv_until(|m| matches!(m, Message::Inv(items) if items.contains(&want))).unwrap();
    r.send(&Message::GetData(vec![want])).unwrap();
    assert_eq!(r.recv_until(|m| matches!(m, Message::Vote(_))).unwrap(), Message::Vote(v.encode()));

    let slot = src.fresh_slot();
    let x = src.at_slot(slot, vec![], vec![], k);
    let mut y = x.clone();
    y.header.final_epochs += 1;
    let y = testkit::sign(y, k);
    assert_ne!(x.id(), y.id());
    a.submit_tblock(x).unwrap();
    let _ = a.submit_tblock(y);
    let ev = r.recv_until(|m| matches!(m, Message::Evidence(_))).unwrap();
    let Message::Evidence(bytes) = ev else { unreachable!() };
    let mut rd = bombyx_tx::codec::Reader::new(&bytes);
    let ev = bombyx_consensus::Evidence::read(&mut rd).unwrap();
    assert_eq!(ev.offender(), k.public_key().key_id());
}

#[test]
fn operator_ban_disconnects_and_unban_allows_reconnect() {
    let a = node(empty(), vec![]);
    let b = node(empty(), vec![a.local_addr().unwrap()]);
    wait("connect", || a.info().unwrap().peers == 1 && b.info().unwrap().peers == 1);
    a.ban("::ffff:127.0.0.1".parse().unwrap(), Duration::from_secs(60)).unwrap();
    assert_eq!(a.info().unwrap().peers, 0, "existing connection dropped synchronously");
    let banned = a.banned();
    assert_eq!(banned.len(), 1);
    assert_eq!(banned[0].0, "127.0.0.1".parse::<std::net::IpAddr>().unwrap());
    assert!(banned[0].1 > Duration::from_secs(55));
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(a.info().unwrap().peers, 0);
    a.ban("127.0.0.1".parse().unwrap(), Duration::from_secs(3600)).unwrap();
    a.ban("127.0.0.1".parse().unwrap(), Duration::from_secs(1)).unwrap();
    assert!(a.banned()[0].1 > Duration::from_secs(3500));
    assert!(a.unban("127.0.0.1".parse().unwrap()));
    assert!(!a.unban("127.0.0.1".parse().unwrap()));
    wait("reconnect after unban", || a.info().unwrap().peers == 1);
}

#[test]
fn non_member_participation_vote_bans_peer() {
    let p = ConsensusParams { genesis_timestamp: unix() - 2_000, ..testkit::committee_params() };
    let epoch_len = p.ledger.epoch_len;
    let committee_epoch = (p.ledger.committee_size - 1).div_ceil(epoch_len);
    let src = Src::new(p);
    while src.c.tip().unwrap().1.mining_height < (committee_epoch + 1) * epoch_len + 1 {
        src.extend(&addr(&kp(9)), vec![]);
    }
    src.fresh(false, vec![]);
    let sample_epoch = committee_epoch;
    let sample_slot = src.c.sample_slot(sample_epoch).unwrap().expect("sampled participation slot");
    let (committee, _) = src.c.mined_at(committee_epoch * epoch_len).unwrap().expect("committee");
    assert!(src.c.committee_seats(&committee, committee_epoch).unwrap().is_some());
    let (tip_id, _) = src.c.tip().unwrap();
    let n = node(src.replay(), vec![]);
    let mut r = Raw::to(&n);
    wait("connected", || n.info().unwrap().peers == 1);
    assert!(n.info().unwrap().synced);

    // Non-member key (not in committee) sends a vote targeting the sampled participation slot.
    let stranger = bombyx_crypto::VoteKeypair::from_seed(&[0xAB; 32]);
    let link = bombyx_consensus::Link {
        epoch: committee_epoch,
        committee,
        source: tip_id,
        source_slot: sample_slot.saturating_sub(1),
        target: tip_id,
        target_slot: sample_slot,
    };
    let v = Vote {
        link,
        key: stranger.public_key().key_id(),
        sig: stranger.sign_deterministic(&link.vote_msg(&src.c.params().chain_id)),
    };
    r.send(&Message::Vote(v.encode())).unwrap();
    wait("non-member peer banned", || !n.banned().is_empty());
    assert_eq!(n.info().unwrap().peers, 0);
}

#[test]
fn non_member_vote_evidence_bans_peer() {
    let p = ConsensusParams { genesis_timestamp: unix() - 2_000, ..testkit::committee_params() };
    let epoch_len = p.ledger.epoch_len;
    let src = Src::new(p);
    // Mine block 1 with a distinct vote key so it is known in VOTEPK, then mine enough blocks with voter()
    // so that epoch 3's committee (heights 3..=6) excludes the distinct key.
    let outsider = bombyx_crypto::VoteKeypair::from_seed(&[0xCD; 32]);
    let tip0 = testkit::tip_pos(&src.c);
    let m1 = testkit::mine_m_at(&src.c, &tip0.id, &tip0.last_m, &addr(&kp(9)), 0, &outsider);
    let slot1 = testkit::slot_after(&tip0, std::slice::from_ref(&m1));
    let b1 = src.at_slot(slot1, vec![m1], vec![], &outsider);
    src.c.accept_tblock(&b1, NOW).unwrap();
    let committee_epoch = 3u64;
    while src.c.tip().unwrap().1.mining_height < committee_epoch * epoch_len {
        src.extend(&addr(&kp(9)), vec![]);
    }
    src.fresh(false, vec![]);
    let (committee, _) = src.c.mined_at(committee_epoch * epoch_len).unwrap().expect("committee");
    let seats = src.c.committee_seats(&committee, committee_epoch).unwrap().expect("committee seats");
    assert!(!seats.contains_key(&outsider.public_key().key_id()));
    assert!(src.c.vote_pk(&outsider.public_key().key_id()).unwrap().is_some());

    let (tip_id, _) = src.c.tip().unwrap();
    let n = node(src.replay(), vec![]);
    let mut r = Raw::to(&n);
    wait("connected", || n.info().unwrap().peers == 1);

    let l1 = bombyx_consensus::Link { epoch: committee_epoch, committee, source: tip_id, source_slot: 1, target: tip_id, target_slot: 2 };
    let l2 = bombyx_consensus::Link { epoch: committee_epoch, committee, source: tip_id, source_slot: 1, target: Hash48([0x42; 48]), target_slot: 2 };
    let v1 = Vote { link: l1, key: outsider.public_key().key_id(), sig: outsider.sign_deterministic(&l1.vote_msg(&src.c.params().chain_id)) };
    let v2 = Vote { link: l2, key: outsider.public_key().key_id(), sig: outsider.sign_deterministic(&l2.vote_msg(&src.c.params().chain_id)) };
    let ev = if v1.encode() < v2.encode() { bombyx_consensus::Evidence::Votes(v1, v2) } else { bombyx_consensus::Evidence::Votes(v2, v1) };
    r.send(&Message::Evidence(ev.encode())).unwrap();
    wait("non-member evidence peer banned", || !n.banned().is_empty());
    assert_eq!(n.info().unwrap().peers, 0);
}

#[test]
fn fake_compact_block_does_not_block_honest_compact() {
    let p = ConsensusParams { genesis_timestamp: unix() - 2_000, ..params() };
    let src = Src::new(p);
    src.extend(&addr(&kp(9)), vec![]);
    let n = node(src.replay(), vec![]);
    let mut evil = Raw::to(&n);
    let mut honest = Raw::to(&n);
    wait("two peers connected", || n.info().unwrap().peers == 2);

    // Produce a fresh honest block.
    let b = src.empty_t();
    let id = b.id();
    let honest_compact = bombyx_consensus::CompactTBlock::of(&b);

    // Attacker sends a fake compact copy first with one made-up tx id, stalling GetBlockTxn.
    let mut fake = honest_compact.clone();
    fake.txs.push(Hash48([0xFE; 48]));
    evil.send(&Message::Compact(fake.encode())).unwrap();
    evil.recv_until(|m| matches!(m, Message::GetBlockTxn { id: got, .. } if *got == id)).unwrap();

    // Honest peer sends the real compact block immediately after; victim must accept it without waiting for evil's timeout.
    honest.send(&Message::Compact(honest_compact.encode())).unwrap();
    wait("victim accepted honest compact despite evil parked copy", || n.info().unwrap().tip == id);
}

#[test]
fn stale_compact_not_after_final_does_not_ban_honest_peer() {
    let mut p = params();
    p.genesis_timestamp = unix() - 4_000;
    p.ledger.final_depth = 3;
    p.coinbase_maturity = 9;
    let src = Src::new(p);
    for _ in 0..8 {
        src.extend(&addr(&kp(9)), vec![]);
    }
    let below_final = src.c.active_id(3).unwrap().unwrap();
    let stale_side = bombyx_chain::testkit::side_branch(&src.c, &below_final, 1, &addr(&kp(8)));
    let stale_compact = bombyx_consensus::CompactTBlock::of(&stale_side[0]);

    let n = node(src.replay(), vec![]);
    let mut honest = Raw::to(&n);
    wait("honest peer connected", || n.info().unwrap().peers == 1);

    // Sending a compact block anchored behind final (e.g. during a finality race) must be
    // silently discarded and MUST NOT ban or disconnect the honest peer.
    honest.send(&Message::Compact(stale_compact.encode())).unwrap();
    let next = src.empty_t();
    let next_id = next.id();
    honest.send(&Message::Compact(bombyx_consensus::CompactTBlock::of(&next).encode())).unwrap();
    wait("honest peer stays connected and delivers next block", || n.info().unwrap().tip == next_id);
    assert!(n.banned().is_empty(), "stale NotAfterFinal compact must not ban peer");
    assert_eq!(n.info().unwrap().peers, 1);
}

#[test]
fn unverified_orphan_flood_does_not_stall_honest_peer_sync() {
    let p = ConsensusParams { genesis_timestamp: unix() - 2_000, ..params() };
    let src = Src::new(p.clone());
    src.extend(&addr(&kp(9)), vec![]);
    let n = node(src.replay(), vec![]);
    let mut attacker = Raw::to(&n);
    let mut honest = Raw::to(&n);
    wait("two peers connected", || n.info().unwrap().peers == 2);

    // Attacker floods 16 unverified orphan TBlocks (random unknown leader_key and unknown parent).
    // Because unverified orphans are strictly capped and crowded_for is per-peer, honest peer sync is unaffected.
    let tip_slot = src.c.tip().unwrap().1.slot;
    let tip_lh = src.c.tip().unwrap().1.ledger_height;
    let mut fake_items = Vec::new();
    let mut fake_blocks = std::collections::HashMap::new();
    for i in 0..16u8 {
        let mut h = src.c.header(&src.c.tip().unwrap().0).unwrap().unwrap();
        h.parent = Hash48([i.wrapping_add(0x90); 48]);
        h.ledger_height = tip_lh + 1;
        h.slot = tip_slot + 1;
        h.leader_key = Hash48([i.wrapping_add(0xA0); 48]);
        h.mined_root = bombyx_consensus::mined_root(&[]);
        h.tx_root = bombyx_consensus::tx_root(&[]);
        h.aux_root = bombyx_consensus::Aux::default().root();
        let b = bombyx_consensus::SignedTBlock {
            header: h,
            leader_sig: bombyx_crypto::VoteKeypair::from_seed(&[i.wrapping_add(0xB0); 32]).sign_deterministic(&h.id()),
            mined: vec![],
            txs: vec![],
            aux: bombyx_consensus::Aux::default(),
        };
        let id = b.id();
        fake_items.push(InvItem { kind: InvKind::Block, id });
        fake_blocks.insert(id, b.encode());
    }
    attacker.send(&Message::Inv(fake_items)).unwrap();
    let req = attacker.recv_until(|m| matches!(m, Message::GetData(_))).unwrap();
    if let Message::GetData(items) = req {
        for it in items {
            if let Some(raw) = fake_blocks.get(&it.id) {
                attacker.send(&Message::Block(raw.clone())).unwrap();
            }
        }
    }

    // Honest peer announces and delivers a real next block immediately -> victim accepts it without stalling.
    let next = src.empty_t();
    let next_id = next.id();
    honest.send(&Message::Inv(vec![InvItem { kind: InvKind::Block, id: next_id }])).unwrap();
    honest
        .recv_until(|m| matches!(m, Message::GetData(items) if items.iter().any(|it| it.id == next_id)))
        .unwrap();
    honest.send(&Message::Block(next.encode())).unwrap();
    wait("honest peer syncs cleanly despite attacker orphan flood", || n.info().unwrap().tip == next_id);
}
