#![allow(clippy::unwrap_used)]

mod cluster;

use std::sync::Mutex;
use std::time::{Duration, Instant};

use bombyx_consensus::ConsensusParams;
use cluster::{Cluster, params, wait};

const SEATS: u64 = 16;
fn every() -> Duration {
    Duration::from_millis(std::env::var("NETTEST_EVERY_MS").ok().and_then(|s| s.parse().ok()).unwrap_or(1500))
}
const LAG: u64 = 10;

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn blocks(n: u64) -> Duration {
    every() * u32::try_from(n).unwrap()
}

fn cluster(shares: &[u64]) -> Cluster {
    cluster_with(shares, params(SEATS))
}

fn cluster_with(shares: &[u64], p: ConsensusParams) -> Cluster {
    let seats = p.ledger.committee_size;
    let mut c = Cluster::start(shares.len(), p);
    c.set_shares(shares);
    let ok = run_until(&mut c, blocks(3 * seats + 60), |c| {
        let x = c.info(0);
        x.final_height > 0 && x.final_height + LAG >= x.height && x.mining_height > 2 * seats
    });
    let x = c.info(0);
    assert!(ok, "warm-up reaches steady finality: height {} final {} mining {}", x.height, x.final_height, x.mining_height);
    c
}

fn run_until(c: &mut Cluster, budget: Duration, done: impl FnMut(&Cluster) -> bool) -> bool {
    run_until_at(c, budget, every(), done)
}

fn slow() -> Duration {
    every().max(Duration::from_secs(3))
}

fn recover(c: &mut Cluster, n: u64, done: impl FnMut(&Cluster) -> bool) -> bool {
    run_until_at(c, slow() * u32::try_from(n).unwrap(), slow(), done)
}

fn run_until_at(c: &mut Cluster, budget: Duration, interval: Duration, mut done: impl FnMut(&Cluster) -> bool) -> bool {
    let end = Instant::now() + budget;
    while Instant::now() < end {
        c.run(Duration::from_secs(3), interval);
        if done(c) {
            return true;
        }
    }
    false
}

fn caught_up(c: &Cluster, i: usize) -> bool {
    let x = c.info(i);
    x.final_height + LAG >= x.height
}

struct Event {
    at: Duration,
    height: u64,
    mining: u64,
}

fn mark(c: &mut Cluster, watch: usize) -> Event {
    c.observe();
    let x = c.info(watch);
    Event { at: c.elapsed(), height: x.height, mining: x.mining_height }
}

fn row(c: &Cluster, name: &str, watch: usize, ev: &Event, burned: &str) {
    let r = c.recovery(watch, ev.at, LAG);
    let rec = match (r.stalled, r.after, r.mined) {
        (false, ..) => "not-stalled".to_string(),
        (true, Some(t), Some(m)) => format!("{:.0}s/{m}M", t.as_secs_f64()),
        _ => "never".to_string(),
    };
    let x = c.info(watch);
    eprintln!(
        "NETTEST row {name} conflicts={} pause_s={} recovery={rec} mined_since={} final_lag={} burned={burned} mine_failed={} slow_relay={}",
        c.conflicts.len(),
        c.longest_pause(watch, ev.height),
        x.mining_height - ev.mining,
        x.height - x.final_height,
        c.mine_failed,
        c.slow_relay
    );
}

fn burned_by(c: &Cluster, by: usize, who: &[usize]) -> usize {
    c.seats(by).iter().filter(|(_, w, paid)| !paid && w.is_some_and(|w| who.contains(&w))).count()
}

fn settle(c: &mut Cluster) {
    let target = c.info(c.live().next().unwrap()).mining_height + c.params.coinbase_maturity;
    let ok = run_until(c, blocks(c.params.coinbase_maturity + 60), |c| c.info(c.live().next().unwrap()).mining_height >= target);
    assert!(ok, "seats mined before settling reach maturity");
}

fn leave(name: &str, shares: &[u64], leavers: &[usize], budget: u64) {
    let _g = serial();
    let mut c = cluster(shares);
    let watch = (0..shares.len()).find(|i| !leavers.contains(i)).unwrap();
    let ev = mark(&mut c, watch);
    for &i in leavers {
        c.stop(i);
    }
    let ok = recover(&mut c, budget, |c| c.recovery(watch, ev.at, LAG).after.is_some());
    settle(&mut c);
    let stay: Vec<usize> = c.live().collect();
    row(&c, name, watch, &ev, &format!("honest:{}", burned_by(&c, watch, &stay)));
    c.assert_no_conflicts();
    assert!(ok, "{name}: finality recovers within {budget:?}");
    assert!(c.longest_pause(watch, ev.height) <= 34, "{name}: the ledger never pauses past the backup leader");
    c.converge(30);
    c.assert_paid(watch, &stay);
}

#[test]
#[ignore = "long scenario; run with --ignored"]
fn leave_37() {
    leave("leave-37", &[5, 5, 6], &[2], SEATS + 60);
}

#[test]
#[ignore = "long scenario; run with --ignored"]
fn leave_50() {
    leave("leave-50", &[4, 4, 4, 4], &[2, 3], 3 * 80);
}

#[test]
#[ignore = "long scenario; run with --ignored"]
fn leave_100_new_miners_take_over() {
    let _g = serial();
    let mut c = cluster(&[1, 1]);
    let fresh = c.join(2);
    c.set_shares(&[1, 1, 1, 1]);
    c.run(Duration::from_secs(6), every());
    let ev = mark(&mut c, fresh[0]);
    c.stop(0);
    c.stop(1);
    let watch = fresh[0];
    let ok = recover(&mut c, 4 * 80, |c| c.recovery(watch, ev.at, LAG).after.is_some());
    settle(&mut c);
    row(&c, "leave-100", watch, &ev, &format!("new:{}", burned_by(&c, watch, &fresh)));
    c.assert_no_conflicts();
    assert!(ok, "finality recovers with an entirely new committee");
    c.converge(30);
    c.assert_paid(watch, &fresh);
}

fn stall(name: &str, deviant: bool) {
    let _g = serial();
    let mut c = cluster(&[5, 5, 6]);
    let ev = mark(&mut c, 0);
    let f = c.node(2).faults();
    if deviant {
        f.set_deviant_votes(true);
    } else {
        f.set_vote_delay(Duration::from_secs(86_400));
    }
    let relaxed = c.params.ledger.relaxed_depth + LAG;
    let ok = recover(&mut c, SEATS + 60, |c| c.info(0).final_height > ev.height + LAG && c.final_mining_lag(0).is_some_and(|l| l <= relaxed));
    settle(&mut c);
    let staller = burned_by(&c, 0, &[2]);
    row(&c, name, 0, &ev, &format!("honest:{} staller:{staller}", burned_by(&c, 0, &[0, 1])));
    c.assert_no_conflicts();
    if !ok {
        for x in c.samples.iter().filter(|x| x.node == 0 && x.at >= ev.at) {
            eprintln!("NETTEST sample {name} t={:?} h={} m={} fin={}", x.at, x.height, x.mining, x.fin);
        }
    }
    assert!(ok, "{name}: finality recovers");
    c.converge(30);
    c.assert_paid(0, &[0, 1]);
    assert!(staller > 0, "{name}: the staller keeps every seat");
}

#[test]
#[ignore = "long scenario; run with --ignored"]
fn no_vote_37() {
    stall("no-vote-37", false);
}

#[test]
#[ignore = "long scenario; run with --ignored"]
fn stall_deviant_37() {
    stall("stall-deviant-37", true);
}

#[test]
#[ignore = "long scenario; run with --ignored"]
fn missing_votes_catch_up() {
    let _g = serial();
    let mut c = cluster(&[1, 1, 1, 1]);
    let ev = mark(&mut c, 0);
    for i in [2, 3] {
        c.node(i).faults().set_vote_delay(Duration::from_secs(86_400));
    }
    c.run(blocks(20), every());
    let mid = c.info(0).height;
    let ids: Vec<_> = (ev.height..=mid).map(|h| c.node(0).active_id(h).unwrap()).collect();
    for i in [2, 3] {
        c.node(i).faults().set_vote_delay(Duration::ZERO);
    }
    let ok = recover(&mut c, 60, |c| caught_up(c, 0));
    let kept = (ev.height..=mid).zip(&ids).all(|(h, id)| c.node(0).active_id(h).unwrap() == *id);
    row(&c, "catch-up", 0, &ev, &format!("ledger_kept:{kept}"));
    c.assert_no_conflicts();
    assert!(ok, "finality catches up with the tip");
    assert!(kept, "blocks made while votes were missing stay in the ledger");
    c.converge(30);
}

#[derive(Clone, Copy)]
enum Burns {
    None,
    LosingSidePreSplit,
}

fn real_ratio() -> ConsensusParams {
    let mut p = params(64);
    p.ledger.epoch_len = 4;
    p.coinbase_maturity = 80;
    p.ledger.relaxed_depth = 10;
    p.ledger.final_depth = 116;
    p
}

fn split(name: &str, shares: [u64; 4], p: ConsensusParams, mined: u64, expect: Option<Burns>) {
    let _g = serial();
    let mut c = cluster_with(&shares, p);
    let ev = mark(&mut c, 0);
    c.partition(&[&[0, 1][..], &[2, 3]]);
    c.run(blocks(mined), every());
    let (a, b) = (c.info(0), c.info(2));
    let healed_mining = a.mining_height.max(b.mining_height);
    eprintln!("NETTEST split {name}: A final {} tip {} | B final {} tip {}", a.final_height, a.height, b.final_height, b.height);
    c.heal();
    wait("partition heals", 30, || c.live().all(|i| c.info(i).peers >= 3));
    c.run(Duration::from_secs(30), every());
    c.observe();
    let converged = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.converge(60))).is_ok();
    let safe = c.conflicts.is_empty();
    if safe {
        settle(&mut c);
    }
    let burned = if safe { burned_by(&c, 0, &[0, 1, 2, 3]).to_string() } else { "n/a".into() };
    row(&c, name, 0, &ev, &format!("honest:{burned} converged:{converged}"));
    let Some(expect) = expect else { return };
    c.assert_no_conflicts();
    assert!(converged, "{name}: every node ends on one tip and state root");
    c.converge(30);
    match expect {
        Burns::None => {
            c.assert_paid(0, &[0, 1, 2, 3]);
        }
        Burns::LosingSidePreSplit => {
            let seats = c.seats(0);
            let a_won = c.node(0).active_id(a.height).unwrap() == Some(a.tip);
            let losers: &[usize] = if a_won { &[2, 3] } else { &[0, 1] };
            let stray: Vec<u64> = seats
                .iter()
                .filter(|(m, w, paid)| !paid && (*m > healed_mining || !w.is_some_and(|w| losers.contains(&w))))
                .map(|(m, ..)| *m)
                .collect();
            for &m in &stray {
                for line in c.explain_seat(0, m) {
                    eprintln!("NETTEST burned {m}: {line}");
                }
            }
            assert!(stray.is_empty(), "{name}: only the losing side's pre-split seats may burn, also burned {stray:?}");
        }
    }
}

const S50: [u64; 4] = [4, 4, 4, 4];
const S60: [u64; 4] = [5, 5, 3, 3];
const S70: [u64; 4] = [6, 5, 3, 2];

macro_rules! splits {
    ($($f:ident: $name:literal, $shares:expr, $params:expr, $mined:expr, $expect:expr;)*) => {
        $(
            #[test]
            #[ignore = "long scenario; run with --ignored"]
            fn $f() {
                split($name, $shares, $params, $mined, $expect);
            }
        )*
    };
}

splits! {
    split_50_short: "split-50-short", S50, params(SEATS), 2, Some(Burns::None);
    split_60_short: "split-60-short", S60, params(SEATS), 2, Some(Burns::None);
    split_70_short: "split-70-short", S70, params(SEATS), 2, Some(Burns::None);
    split_50_relaxed: "split-50-relaxed", S50, real_ratio(), 15, Some(Burns::None);
    split_60_relaxed: "split-60-relaxed", S60, real_ratio(), 15, Some(Burns::None);
    split_70_relaxed: "split-70-relaxed", S70, real_ratio(), 15, Some(Burns::None);
    split_50_deep: "split-50-deep", S50, params(SEATS), 66, Some(Burns::LosingSidePreSplit);
    split_60_deep: "split-60-deep", S60, params(SEATS), 66, Some(Burns::LosingSidePreSplit);
    split_70_deep: "split-70-deep", S70, params(SEATS), 66, Some(Burns::LosingSidePreSplit);
    split_50_past_final: "split-50-past-final", S50, params(SEATS), 100, None;
    split_60_past_final: "split-60-past-final", S60, params(SEATS), 100, None;
    split_70_past_final: "split-70-past-final", S70, params(SEATS), 100, None;
}
