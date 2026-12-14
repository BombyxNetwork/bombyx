#![allow(clippy::unwrap_used)]

mod cluster;

use std::time::Duration;

use cluster::{Cluster, params, wait};

const SEATS: u64 = 16;
const EVERY: Duration = Duration::from_millis(1500);

#[test]
fn healthy_cluster_finalizes_and_pays_every_seat() {
    let mut c = Cluster::start(4, params(SEATS));
    c.run(Duration::from_secs(100), EVERY);
    c.report("healthy");
    c.assert_no_conflicts();
    let tip = c.converge(30);
    assert!(tip.final_height + 10 >= tip.height, "finality keeps up with the tip: final {} tip {}", tip.final_height, tip.height);
    let seats = c.assert_paid(0, &[0, 1, 2, 3]);
    assert!(seats.len() >= 10, "seats settled: {}", seats.len());
    for i in 0..4 {
        assert!(seats.iter().filter(|(_, by, _)| *by == Some(i)).count() * 6 >= seats.len(), "node {i} holds a fair share of seats");
    }
}

#[test]
fn restarted_voters_resume_mid_epoch() {
    let mut p = params(SEATS);
    p.ledger.epoch_len = 8;
    let len = p.ledger.epoch_len;
    let slow = Duration::from_secs(3);
    let mut c = Cluster::start_on_disk(4, p, "restart");
    c.run(Duration::from_secs(90), slow);
    while c.info(0).mining_height % len < len / 2 {
        c.run(slow, slow);
    }
    let before = c.info(0);
    assert!(before.final_height + 10 >= before.height, "finality before the restart: final {} tip {}", before.final_height, before.height);
    c.stop(2);
    c.stop(3);
    c.run(Duration::from_secs(6), slow);
    c.restart(2);
    c.restart(3);
    wait("restarted nodes reconnect", 30, || (2..4).all(|i| c.info(i).peers >= 3));
    let back = c.info(0).height;
    c.run(Duration::from_secs(60), slow);
    c.report("restart");
    c.assert_no_conflicts();
    let tip = c.converge(30);
    assert!(tip.final_height > back, "finality resumes after the restart: final {} restart height {back} tip {}", tip.final_height, tip.height);
}

#[test]
fn minority_partition_rejoins_majority_without_conflict() {
    let mut c = Cluster::start(4, params(SEATS));
    c.run(Duration::from_secs(40), EVERY);
    let before = c.info(0).final_height;
    assert!(before > 0, "finality before the split");
    c.partition(&[&[0, 1, 2][..], &[3]]);
    c.run(Duration::from_secs(20), EVERY);
    c.report("split");
    let (major, minor) = (c.info(0), c.info(3));
    assert!(major.final_height > before, "majority keeps finalizing: {before} -> {}", major.final_height);
    assert!(minor.final_height < major.final_height, "minority cannot finalize alone");
    assert_ne!(major.tip, minor.tip);
    c.assert_no_conflicts();
    c.heal();
    wait("minority reconnects", 30, || c.info(3).peers >= 3);
    c.run(Duration::from_secs(15), EVERY);
    c.report("healed");
    c.assert_no_conflicts();
    let tip = c.converge(30);
    assert!(tip.final_height > major.final_height, "finality resumes after the merge");
}
