#![allow(clippy::unwrap_used, clippy::print_stdout, clippy::cast_precision_loss, clippy::float_arithmetic)]

use bombyx_chain::state::{self, StateChanges};
use bombyx_primitives::{Hash32, tagged_hash32};
use bombyx_vm::Account;
use redb::{CompactionMode, Database};

const N: u32 = 100_000;

fn main() {
    let dir = std::env::args().nth(1).expect("data dir");
    let mut rows = vec![];
    for len in [0usize, 100, 1_024, 4_096] {
        let path = std::path::Path::new(&dir).join(format!("size-{len}.redb"));
        let _ = std::fs::remove_file(&path);
        let mut db = Database::create(&path).unwrap();
        for chunk in (0..N).collect::<Vec<_>>().chunks(10_000) {
            let txn = db.begin_write().unwrap();
            let ch: StateChanges = chunk
                .iter()
                .map(|i| {
                    let data = tagged_hash32(b"size-data", &i.to_le_bytes()).as_bytes().repeat(len / 48 + 1)[..len].to_vec();
                    (tagged_hash32(b"size", &i.to_le_bytes()), Some(Account { owner: Hash32([1; 32]), balance: 1, data, executable: false }))
                })
                .collect();
            state::apply(&txn, &ch).unwrap();
            txn.commit().unwrap();
        }
        let live = std::fs::metadata(&path).unwrap().len();
        while db.compact(CompactionMode::Balanced).unwrap() {}
        drop(db);
        println!("len {len:>5}: uncompressed {:>8.1} B/account", live as f64 / f64::from(N));
        let bytes = std::fs::metadata(&path).unwrap().len();
        let per = bytes as f64 / f64::from(N);
        println!("len {len:>5}: {:>8.1} MiB, {per:>8.1} B/account, over data {:>6.1} B", bytes as f64 / 1_048_576.0, per - len as f64);
        rows.push((len, per));
        let _ = std::fs::remove_file(&path);
    }
    let (l0, p0) = rows[0];
    for (len, per) in &rows[1..] {
        println!("marginal {l0}→{len}: {:.3} B/data byte", (per - p0) / (len - l0) as f64);
    }
}
