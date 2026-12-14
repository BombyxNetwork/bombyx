#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use bombyx_chain::Chain;
use bombyx_chain::guard::VoteGuard;
use bombyx_chain::testkit;
use bombyx_consensus::{Certificate, DevHashWork, Header};
use bombyx_crypto::{Keypair, VoteKeypair};
use bombyx_primitives::Target;
use bombyx_prover::{Outcome, Result, Sealer, Turn, get_template, run_work, solo, submit_work};
use bombyx_wallet::address_of;

struct DevSealer;

impl Sealer for DevSealer {
    fn seal(&self, header: &mut Header, bound: Target) -> Result<Certificate> {
        Ok(DevHashWork::mine_bound(header, bound, 0, u64::MAX).unwrap())
    }
}

fn node() -> (Arc<bombyx_net::NodeHandle>, bombyx_wallet::rpc::Rpc) {
    let c = Chain::open_in_memory(testkit::params(), Box::new(DevHashWork)).unwrap();
    let voter = bombyx_net::Voter { keys: vec![VoteKeypair::from_seed(&[0x5a; 32])], guard: VoteGuard::open_in_memory(&c).unwrap() };
    let n = Arc::new(bombyx_net::start_with(c, bombyx_net::Config::default(), Some(voter)).unwrap());
    let rpc = bombyxd::rpc::spawn_loopback(Arc::new(bombyxd::Service::new(n.clone()))).unwrap();
    (n, rpc)
}

#[test]
fn prover_mines_blocks_that_the_ledger_includes() {
    let (n, rpc) = node();
    let a = address_of(&Keypair::from_seed(&[1; 32]));
    let work = solo(rpc.clone(), &a.0.to_string()).unwrap();
    assert_eq!(run_work(&*work, Some(3), 0, &DevSealer, false, None).unwrap(), 3);
    let t0 = std::time::Instant::now();
    while n.info().unwrap().mining_height < 3 {
        assert!(t0.elapsed() < std::time::Duration::from_secs(30), "ledger did not include the mined blocks");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let t = get_template(&rpc, &a.0.to_string()).unwrap();
    assert_eq!(t.header.anchor, n.info().unwrap().tip);
    let mut h = t.header;
    let b = h.target;
    let cert = DevSealer.seal(&mut h, b).unwrap();
    let (id, o) = submit_work(&rpc, &h, &cert).unwrap();
    assert_eq!((id, o), (h.id(), Outcome::Accepted));
    assert_eq!(submit_work(&rpc, &h, &cert).unwrap().1, Outcome::AlreadyKnown);

    let mut t = get_template(&rpc, &a.0.to_string()).unwrap().header;
    t.tx_root.0[0] ^= 1;
    let b = t.target;
    let cert = DevSealer.seal(&mut t, b).unwrap();
    assert!(submit_work(&rpc, &t, &cert).unwrap_err().contains("unknown or expired template"));
}

#[test]
fn turn_waits_while_a_worker_holds_the_lock() {
    let dir = std::env::temp_dir().join(format!("bombyx-turn-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mining.lock");
    let turn = Turn::open(&path).unwrap();
    let poll = std::time::Duration::from_millis(10);
    assert!(turn.wait(poll).unwrap() < std::time::Duration::from_millis(100));
    let held = std::fs::File::open(&path).unwrap();
    held.lock_shared().unwrap();
    let other = std::fs::File::open(&path).unwrap();
    other.lock_shared().unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        drop(held);
        std::thread::sleep(std::time::Duration::from_millis(300));
        drop(other);
    });
    let waited = turn.wait(poll).unwrap();
    release.join().unwrap();
    assert!(waited >= std::time::Duration::from_millis(550), "{waited:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}
