#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use bombyx_chain::guard::VoteGuard;
use bombyx_chain::{Chain, MinedOutcome, testkit};
use bombyx_consensus::{Certificate, ConsensusParams, DevHashWork, Header, MEntry, WorkVerifier};
use bombyx_crypto::{Address, Keypair, VoteKeypair};
use bombyx_net::{NodeHandle, Voter};
use bombyx_primitives::{Amount, Hash48};
use bombyx_tx::{Transaction, TxOut, build_signed_transfer};
use bombyx_wallet::address_of;
use bombyx_wallet::rpc::Rpc;

use crate::produce::Offline;
use crate::{Engine, Network, Result, Service};

pub const PREMINED: u64 = 160;
pub const REWARD: u64 = 10 * bombyx_primitives::ATOMS_PER_BOMX;
const FAUCET_FEE: u64 = 200_000;

pub struct DevEngine;

impl Engine for DevEngine {
    fn params(&self, _: Network) -> Result<ConsensusParams> {
        Ok(params())
    }
    fn verifier(&self) -> Box<dyn WorkVerifier> {
        Box::new(DevHashWork)
    }
    fn seal(&self, header: &mut Header) -> Result<Certificate> {
        DevHashWork::mine(header, 0, u64::MAX).ok_or_else(|| "nonce space exhausted".to_string())
    }
}

pub fn params() -> ConsensusParams {
    static G: OnceLock<u64> = OnceLock::new();
    let g = *G.get_or_init(|| crate::now() - 4 * PREMINED * crate::produce::BACKFILL_SPACING);
    ConsensusParams { genesis_timestamp: g, ..testkit::params() }
}

pub fn vote_key() -> VoteKeypair {
    VoteKeypair::from_seed(&[0x5a; 32])
}

pub fn faucet() -> Keypair {
    Keypair::from_seed(&[0xfa; 32])
}

pub fn voter(c: &Chain) -> Voter {
    Voter { keys: vec![vote_key()], guard: VoteGuard::open_in_memory(c).unwrap() }
}

pub fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!("bombyxd-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn premined_file() -> &'static PathBuf {
    static F: OnceLock<PathBuf> = OnceLock::new();
    F.get_or_init(|| {
        let f = temp_dir("premined").join("chain.redb");
        let c = Chain::open(&f, params(), Box::new(DevHashWork)).unwrap();
        let o = Offline { chain: &c, eng: &DevEngine, voter: voter(&c) };
        for _ in 0..PREMINED {
            o.mine(address_of(&faucet())).unwrap();
        }
        f
    })
}

pub fn premined_chain(dir: &std::path::Path) -> Chain {
    let f = dir.join("chain.redb");
    std::fs::copy(premined_file(), &f).unwrap();
    Chain::open(&f, params(), Box::new(DevHashWork)).unwrap()
}

pub fn wait(what: &str, secs: u64, f: impl Fn() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < Duration::from_secs(secs), "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub struct TestNode {
    pub n: Arc<NodeHandle>,
    pub rpc: Rpc,
    pub dir: PathBuf,
}

impl TestNode {
    pub fn new(tag: &str, funded: &[(Address, Amount)]) -> Self {
        let dir = temp_dir(tag);
        let c = premined_chain(&dir);
        let v = voter(&c);
        let n = Arc::new(bombyx_net::start_with(c, bombyx_net::Config::default(), Some(v)).unwrap());
        let rpc = crate::rpc::spawn_loopback(Arc::new(Service::new(n.clone()))).unwrap();
        let t = Self { n, rpc, dir };
        if !funded.is_empty() {
            let tx = t.pay_from_faucet(funded);
            t.confirm(&tx);
        }
        t
    }

    pub fn pay_from_faucet(&self, outs: &[(Address, Amount)]) -> Transaction {
        self.send_from_faucet(outs.iter().map(|(a, x)| TxOut::pay(*x, *a)).collect())
    }

    pub fn send_from_faucet(&self, mut v: Vec<TxOut>) -> Transaction {
        let f = faucet();
        let me = address_of(&f);
        let mut need = Amount::from_atoms(FAUCET_FEE).unwrap();
        for o in &v {
            need = need.checked_add(o.value).unwrap();
        }
        let mut coins = self.n.spendable(me).unwrap();
        coins.sort_by_key(|(_, e)| std::cmp::Reverse(e.out.value));
        let (mut picked, mut have) = (Vec::new(), Amount::ZERO);
        for (op, e) in coins {
            if have >= need {
                break;
            }
            have = have.checked_add(e.out.value).unwrap();
            picked.push((op, e.out, &f));
        }
        assert!(have >= need, "faucet has {have}, needs {need}");
        v.push(TxOut::pay(have.checked_sub(need).unwrap(), me));
        let tx = build_signed_transfer(&self.n.params().chain_id, &picked, v).unwrap();
        self.n.submit_tx(tx.clone()).unwrap();
        tx
    }

    pub fn fund(&self, a: Address) -> Hash48 {
        let tx = self.pay_from_faucet(&[(a, Amount::from_atoms(REWARD).unwrap())]);
        self.confirm(&tx)
    }

    pub fn confirm(&self, tx: &Transaction) -> Hash48 {
        let id = tx.txid();
        wait("transaction in a ledger block", 30, || self.n.tx(id).unwrap().is_some());
        self.n.tx(id).unwrap().unwrap().block
    }

    pub fn mine_m(&self, payee: Address) -> MEntry {
        let t = self.n.mined_template(payee).unwrap();
        let mut header = t.header;
        let cert = DevHashWork::mine(&mut header, 0, u64::MAX).unwrap();
        let e = MEntry { header, coinbase: t.coinbase, vote_pk: t.vote_pk };
        assert_eq!(self.n.submit_mined(e.clone(), cert).unwrap(), MinedOutcome::Accepted);
        let h = e.header.height;
        wait("mined block in the ledger", 30, || self.n.info().unwrap().mining_height >= h);
        e
    }
}

impl Drop for TestNode {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
