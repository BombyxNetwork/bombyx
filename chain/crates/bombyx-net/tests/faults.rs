#![allow(clippy::unwrap_used)]

mod cluster;

use std::sync::Mutex;
use std::time::Duration;

use cluster::{Cluster, params};

const SEATS: u64 = 16;
const EVERY: Duration = Duration::from_millis(1500);
const EVIL: usize = 3;
const HONEST: [usize; 3] = [0, 1, 2];

static SERIAL: Mutex<()> = Mutex::new(());

fn finish(c: &mut Cluster, label: &str, lag: u64) -> Vec<(u64, Option<usize>, bool)> {
    let want = c.params.coinbase_maturity + 12;
    for _ in 0..40 {
        if c.info(0).mining_height >= want {
            break;
        }
        c.run(Duration::from_secs(3), EVERY);
    }
    c.report(label);
    c.assert_no_conflicts();
    let tip = c.converge(30);
    assert!(tip.final_height + lag >= tip.height, "finality within {lag} blocks of the tip: final {} tip {}", tip.final_height, tip.height);
    for i in HONEST {
        assert!(c.node(i).banned().is_empty(), "node {i} banned a peer: {:?}", c.node(i).banned());
    }
    let seats = c.assert_paid(0, &HONEST);
    assert!(seats.len() >= 10, "seats settled: {}", seats.len());
    seats
}

fn evil_burned(seats: &[(u64, Option<usize>, bool)]) -> usize {
    seats.iter().filter(|(_, by, paid)| *by == Some(EVIL) && !paid).count()
}

#[test]
fn silent_leader_does_not_stall_finality() {
    let _g = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut c = Cluster::start(4, params(SEATS));
    c.node(EVIL).faults().set_silent_leader(true);
    c.run(Duration::from_secs(120), EVERY);
    finish(&mut c, "silent", 10);
}

#[test]
fn double_proposal_is_proven_and_slashed() {
    let _g = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut c = Cluster::start(4, params(SEATS));
    let f = c.node(EVIL).faults();
    f.set_double_propose(true);
    c.run(Duration::from_secs(100), EVERY);
    assert!(f.proposed_twice() > 0, "the leader proposed twice");
    let seats = finish(&mut c, "double-propose", 10);
    assert!(evil_burned(&seats) > 0, "double proposer keeps every seat: {seats:?}");
}

#[test]
fn late_votes_do_not_overturn_the_chain() {
    let _g = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut c = Cluster::start(4, params(SEATS));
    c.run(Duration::from_secs(20), EVERY);
    let before = c.info(0).final_height;
    c.node(EVIL).faults().set_vote_delay(Duration::from_secs(70));
    c.run(Duration::from_secs(80), EVERY);
    let lag = c.params.ledger.relaxed_depth + 10;
    finish(&mut c, "late-votes", lag);
    assert!(c.info(0).final_height > before + 10, "finality advances while votes are withheld");
}

#[test]
fn slightly_late_voter_keeps_its_seats() {
    let _g = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut c = Cluster::start(4, params(SEATS));
    let f = c.node(EVIL).faults();
    f.set_vote_delay(Duration::from_millis(2500));
    f.set_silent_leader(true);
    c.run(Duration::from_secs(100), EVERY);
    let want = c.params.coinbase_maturity + 12;
    let held = |c: &Cluster| c.seats(0).iter().filter(|(_, by, _)| *by == Some(EVIL)).count();
    for _ in 0..80 {
        if c.info(0).mining_height >= want && held(&c) >= 2 {
            break;
        }
        c.run(Duration::from_secs(3), EVERY);
    }
    c.report("late-by-a-slot");
    c.assert_no_conflicts();
    c.converge(30);
    let seats = c.assert_paid(0, &[0, 1, 2, 3]);
    assert!(seats.iter().filter(|(_, by, _)| *by == Some(EVIL)).count() >= 2, "the late voter holds settled seats: {seats:?}");
}

#[test]
fn double_vote_is_proven_and_slashed() {
    let _g = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut c = Cluster::start(4, params(SEATS));
    let f = c.node(EVIL).faults();
    c.run(Duration::from_secs(20), EVERY);
    f.set_double_vote(true);
    for _ in 0..20 {
        if f.voted_twice() > 0 {
            break;
        }
        c.run(Duration::from_secs(3), EVERY);
    }
    assert!(f.voted_twice() > 0, "the voter signed a conflicting vote");
    c.run(Duration::from_secs(80), EVERY);
    let seats = finish(&mut c, "double-vote", 10);
    assert!(evil_burned(&seats) > 0, "double voter keeps every seat: {seats:?}");
}

#[test]
fn useless_votes_burn_only_the_staller() {
    let _g = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut c = Cluster::start(4, params(SEATS));
    c.node(EVIL).faults().set_deviant_votes(true);
    c.run(Duration::from_secs(100), EVERY);
    let seats = finish(&mut c, "deviant", 10);
    assert!(evil_burned(&seats) > 0, "useless voter keeps every seat: {seats:?}");
}
