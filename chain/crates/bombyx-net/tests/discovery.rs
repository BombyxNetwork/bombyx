#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use bombyx_chain::testkit;
use bombyx_chain::{AcceptOutcome, Chain, MinedOutcome};
use bombyx_crypto::{Address, Keypair, SpendPolicy};
use bombyx_net::{Config, NodeHandle, start};

fn chain() -> Chain {
    testkit::chain()
}

fn node(seeds: Vec<SocketAddr>, book: Option<PathBuf>, listen: &str) -> NodeHandle {
    start(
        chain(),
        Config {
            listen: Some(listen.parse().unwrap()),
            seeds,
            allow_private: true,
            addr_book: book,
            verbose: true,
            ..Config::default()
        },
    )
    .unwrap()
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

fn payee() -> Address {
    SpendPolicy::MlDsa87(Keypair::from_seed(&[7; 32]).public_key().clone()).address()
}

#[test]
fn five_nodes_from_one_seed_form_mesh() {
    let seed = node(vec![], None, "127.0.0.1:0");
    let s = seed.local_addr().unwrap();
    let others: Vec<NodeHandle> = (0..4).map(|_| node(vec![s], None, "127.0.0.1:0")).collect();
    let all: Vec<&NodeHandle> = std::iter::once(&seed).chain(others.iter()).collect();
    let t = std::time::Instant::now();
    wait("full mesh", 60, || {
        all.iter().all(|n| n.peers().unwrap().peers.len() >= 4)
    });
    eprintln!("NETTEST mesh of 5 from one seed: {:.2}s", t.elapsed().as_secs_f64());
    for n in &all {
        let p = n.peers().unwrap();
        eprintln!("NETTEST peers {} book new {} tried {}", p.peers.len(), p.book_new, p.book_tried);
    }
    for n in &others {
        assert!(n.peers().unwrap().book_new + n.peers().unwrap().book_tried >= 2);
    }
    let src = testkit::chain();
    let blk = testkit::extend(&src, &payee(), vec![]);
    let (e, cert) = src.mined(&blk.mined[0].id()).unwrap().unwrap();
    assert_eq!(others[3].submit_mined(e, cert).unwrap(), MinedOutcome::Accepted);
    assert!(matches!(others[3].submit_tblock(blk.clone()).unwrap(), AcceptOutcome::NewTip { .. }));
    wait("block relay", 30, || all.iter().all(|n| n.info().unwrap().tip == blk.id()));
}

#[test]
fn restart_reconnects_from_address_book() {
    let dir = std::env::temp_dir().join(format!("bombyx-addrbook-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let book = dir.join("peers.dat");
    let _ = std::fs::remove_file(&book);

    let a = node(vec![], None, "127.0.0.1:0");
    let sa = a.local_addr().unwrap();
    let b = node(vec![sa], Some(book.clone()), "127.0.0.1:0");
    wait("b connects to seed", 30, || b.peers().unwrap().book_tried >= 1 && b.info().unwrap().peers >= 1);
    b.shutdown();
    assert!(book.exists());

    let b2 = node(vec![], Some(book.clone()), "127.0.0.1:0");
    assert!(b2.peers().unwrap().book_tried >= 1, "tried entries restored from file");
    wait("b2 reconnects from book", 30, || b2.peers().unwrap().peers.iter().any(|p| p.addr == sa));
    drop(b2);
    let _ = std::fs::remove_dir_all(&dir);
}
