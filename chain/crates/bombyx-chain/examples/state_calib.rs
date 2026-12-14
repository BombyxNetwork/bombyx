#![allow(clippy::unwrap_used, clippy::print_stdout, clippy::cast_precision_loss, clippy::float_arithmetic)]

use std::time::Instant;

use bombyx_chain::state::{self, StateChanges};
use bombyx_primitives::{Hash32, tagged_hash32};
use bombyx_vm::Account;
use redb::Database;

const BIG: u32 = 3_000;
const SMALL: u32 = 200_000;

fn id(i: u32) -> Hash32 {
    tagged_hash32(b"calib", &i.to_le_bytes())
}

fn acct(len: usize, salt: u8) -> Account {
    Account { owner: Hash32([1; 32]), balance: 10_000_000_000, data: vec![salt; len], executable: false }
}

fn main() {
    let dir = std::env::args().nth(1).expect("data dir");
    let path = std::path::Path::new(&dir).join("calib.redb");
    let _ = std::fs::remove_file(&path);
    let db = Database::create(&path).unwrap();

    let t = Instant::now();
    for chunk in (0..SMALL).collect::<Vec<_>>().chunks(20_000) {
        let txn = db.begin_write().unwrap();
        let ch: StateChanges = chunk.iter().map(|i| (id(*i), Some(acct(100, 0)))).collect();
        state::apply(&txn, &ch).unwrap();
        txn.commit().unwrap();
    }
    for chunk in (SMALL..SMALL + BIG).collect::<Vec<_>>().chunks(500) {
        let txn = db.begin_write().unwrap();
        let ch: StateChanges = chunk.iter().map(|i| (id(*i), Some(acct(65_536, 0)))).collect();
        state::apply(&txn, &ch).unwrap();
        txn.commit().unwrap();
    }
    println!("populate {SMALL} small + {BIG} × 64 KiB: {:.1} s", t.elapsed().as_secs_f64());

    let txn = db.begin_write().unwrap();
    for (name, base, n, k) in [("load 64 KiB", SMALL, BIG, 2_000u32), ("load 100 B", 0, SMALL, 20_000), ("load missing", SMALL + BIG, 1_000_000, 20_000)] {
        let t = Instant::now();
        for j in 0..k {
            let i = base + (j.wrapping_mul(2_654_435_761) % n);
            std::hint::black_box(state::account(&txn, &id(i)).unwrap());
        }
        println!("{name:<28} {:>8.2} µs/op", t.elapsed().as_nanos() as f64 / f64::from(k) / 1e3);
    }
    drop(txn);

    for (name, base, n, len, k) in [
        ("apply 64 KiB accounts", SMALL, BIG, 65_536usize, 500u32),
        ("apply 100 B accounts", 0, SMALL, 100, 5_000),
        ("create new 100 B accounts", 10_000_000, u32::MAX - 10_000_000, 100, 5_000),
    ] {
        for salt in [1u8, 2] {
            let txn = db.begin_write().unwrap();
            let ch: StateChanges = (0..k).map(|j| (id(base + (j.wrapping_mul(2_654_435_761) % n)), Some(acct(len, salt)))).collect();
            let t = Instant::now();
            state::apply(&txn, &ch).unwrap();
            let ta = t.elapsed();
            txn.commit().unwrap();
            let tc = t.elapsed();
            println!(
                "{name:<28} {:>8.2} µs/account (apply), {:>8.2} µs/account (with commit), {} accounts",
                ta.as_nanos() as f64 / ch.len() as f64 / 1e3,
                tc.as_nanos() as f64 / ch.len() as f64 / 1e3,
                ch.len()
            );
        }
    }
    let _ = std::fs::remove_file(&path);
}
