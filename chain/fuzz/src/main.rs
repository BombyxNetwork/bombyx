use std::time::Instant;

use bombyx_fuzz::seeds;
use bombyx_fuzz::targets::{self, Stats};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn idx(&mut self, n: usize) -> usize {
        (self.next() as usize) % n
    }
}

fn mutate(buf: &mut Vec<u8>, corpus: &[Vec<u8>], rng: &mut Rng, max_len: usize) {
    let ops = 1 + (rng.next() % 4) as usize;
    for _ in 0..ops {
        match rng.next() % 8 {
            0 if !buf.is_empty() => {
                let i = rng.idx(buf.len());
                buf[i] ^= 1u8 << (rng.next() & 7);
            }
            1 if !buf.is_empty() => {
                let i = rng.idx(buf.len());
                buf[i] = rng.next() as u8;
            }
            2 if !buf.is_empty() => {
                let i = rng.idx(buf.len());
                let interesting = [0u8, 1, 0x7f, 0x80, 0xfe, 0xff];
                buf[i] = interesting[rng.idx(interesting.len())];
            }
            3 if !buf.is_empty() => {
                let i = rng.idx(buf.len());
                let n = (1 + rng.idx(16)).min(buf.len() - i);
                buf.drain(i..i + n);
            }
            4 if buf.len() < max_len => {
                let i = rng.idx(buf.len() + 1);
                let n = (1 + rng.idx(16)).min(max_len - buf.len());
                let fill = rng.next() as u8;
                buf.splice(i..i, std::iter::repeat_n(fill, n));
            }
            5 if !buf.is_empty() && buf.len() < max_len => {
                let src = rng.idx(buf.len());
                let len = (1 + rng.idx(32)).min(buf.len() - src).min(max_len - buf.len());
                let chunk = buf[src..src + len].to_vec();
                let dst = rng.idx(buf.len() + 1);
                buf.splice(dst..dst, chunk);
            }
            6 if !corpus.is_empty() => {
                let other = &corpus[rng.idx(corpus.len())];
                if !other.is_empty() {
                    let cut1 = if buf.is_empty() { 0 } else { rng.idx(buf.len()) };
                    let cut2 = rng.idx(other.len());
                    buf.truncate(cut1);
                    let take = (other.len() - cut2).min(max_len.saturating_sub(buf.len()));
                    buf.extend_from_slice(&other[cut2..cut2 + take]);
                }
            }
            _ => {
                let n = rng.idx(256.min(max_len));
                buf.clear();
                for _ in 0..n {
                    buf.push(rng.next() as u8);
                }
            }
        }
    }
}

fn run_target(name: &str, seeds: Vec<Vec<u8>>, iters: u64, seed: u64, max_len: usize, f: fn(&[u8], &mut Stats)) {
    let t0 = Instant::now();
    let mut stats = Stats::default();
    let mut rng = Rng(seed ^ 0x9e37_79b9_7f4a_7c15);
    for s in &seeds {
        f(s, &mut stats);
    }
    let mut buf = Vec::with_capacity(max_len);
    for _ in 0..iters {
        let base = &seeds[rng.idx(seeds.len())];
        buf.clear();
        buf.extend_from_slice(base);
        mutate(&mut buf, &seeds, &mut rng, max_len);
        f(&buf, &mut stats);
    }
    let secs = t0.elapsed().as_secs_f64();
    let rate = (iters as f64) / secs.max(1e-6);
    println!("| {name} | {iters} | {} | {:.2} s | {:.0}/s | PASS |", stats.decoded_ok, secs, rate);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut target = "all".to_string();
    let mut iters = 100_000u64;
    let mut seed = 0x2026_1228u64;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--target" if i + 1 < args.len() => {
                target = args[i + 1].clone();
                i += 2;
            }
            "--iters" if i + 1 < args.len() => {
                iters = args[i + 1].parse().expect("iters");
                i += 2;
            }
            "--seed" if i + 1 < args.len() => {
                seed = args[i + 1].parse().expect("seed");
                i += 2;
            }
            _ => i += 1,
        }
    }
    println!("| Target | Iterations | Valid decodes | Elapsed | Rate | Result |");
    println!("|---|---:|---:|---:|---:|---|");
    let run_all = target == "all";
    if run_all || target == "tx" {
        run_target("tx", seeds::tx_seeds(), iters, seed + 1, 65_536, targets::fuzz_tx);
    }
    if run_all || target == "block" {
        run_target("block", seeds::block_seeds(), iters, seed + 2, 65_536, targets::fuzz_block);
    }
    if run_all || target == "p2p" {
        run_target("p2p", seeds::p2p_seeds(), iters, seed + 3, 65_536, targets::fuzz_p2p);
    }
    if run_all || target == "vm" {
        run_target("vm", seeds::vm_seeds(), iters, seed + 4, 65_536, targets::fuzz_vm);
    }
    if run_all || target == "rpc" {
        let rpc_iters = if run_all { (iters / 4).max(10_000) } else { iters };
        run_target("rpc", seeds::rpc_seeds(), rpc_iters, seed + 5, 16_384, targets::fuzz_rpc);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_seed_corpora_decode_and_roundtrip_cleanly() {
        let mut s = Stats::default();
        for b in seeds::tx_seeds() {
            targets::fuzz_tx(&b, &mut s);
        }
        assert!(s.decoded_ok >= 2);
        let mut s = Stats::default();
        for b in seeds::block_seeds() {
            targets::fuzz_block(&b, &mut s);
        }
        assert!(s.decoded_ok >= 5);
        let mut s = Stats::default();
        for b in seeds::p2p_seeds() {
            targets::fuzz_p2p(&b, &mut s);
        }
        assert!(s.decoded_ok >= 14);
        let mut s = Stats::default();
        for b in seeds::vm_seeds() {
            targets::fuzz_vm(&b, &mut s);
        }
        assert!(s.decoded_ok >= 3);
        let mut s = Stats::default();
        for b in seeds::rpc_seeds() {
            targets::fuzz_rpc(&b, &mut s);
        }
        assert!(s.decoded_ok >= 10);
    }

    #[test]
    fn quick_smoke_fuzz_all_targets() {
        run_target("tx", seeds::tx_seeds(), 2_000, 1, 4_096, targets::fuzz_tx);
        run_target("block", seeds::block_seeds(), 2_000, 2, 4_096, targets::fuzz_block);
        run_target("p2p", seeds::p2p_seeds(), 2_000, 3, 4_096, targets::fuzz_p2p);
        run_target("vm", seeds::vm_seeds(), 2_000, 4, 4_096, targets::fuzz_vm);
        run_target("rpc", seeds::rpc_seeds(), 1_000, 5, 4_096, targets::fuzz_rpc);
    }
}
