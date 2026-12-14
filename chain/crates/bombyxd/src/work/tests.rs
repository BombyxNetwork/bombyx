use std::sync::Arc;

use bombyx_chain::{Chain, MinedOutcome};
use bombyx_consensus::{Certificate, DevHashWork, HEADER_LEN, Header, MAX_CERTIFICATE_BYTES};
use bombyx_crypto::Address;
use bombyx_primitives::{Hash32, Hash48};

use super::{TEMPLATE_CACHE, parse_work};
use crate::Service;
use crate::testnode::{params, vote_key, voter, wait};

fn svc_with(vote: bool) -> Service {
    let c = Chain::open_in_memory(params(), Box::new(DevHashWork)).unwrap();
    let v = vote.then(|| voter(&c));
    Service::new(Arc::new(bombyx_net::start_with(c, bombyx_net::Config::default(), v).unwrap()))
}

fn svc() -> Service {
    svc_with(true)
}

fn payee(i: u8) -> Address {
    Address(Hash32([i; 32]))
}

fn seal(h: &Header) -> (Header, Certificate) {
    let mut h = *h;
    let c = DevHashWork::mine(&mut h, 0, u64::MAX).unwrap();
    (h, c)
}

#[test]
fn issue_seal_submit() {
    let s = svc();
    let t = s.templates.issue(&s.node, payee(1)).unwrap();
    let tip = s.node.info().unwrap().tip;
    assert_eq!(t.header.statement_commitment, Hash48::ZERO);
    assert_eq!((t.header.anchor, t.header.vote_key, t.header.height), (tip, vote_key().public_key().key_id(), 1));
    assert_eq!(t.vote_pk, *vote_key().public_key());
    let (h, c) = seal(&t.header);
    let (id, o) = s.templates.submit(&s.node, &h, c.clone()).unwrap();
    assert_eq!(o, MinedOutcome::Accepted);
    assert_eq!(s.templates.submit(&s.node, &h, c).unwrap().1, MinedOutcome::AlreadyKnown);
    assert_eq!(s.templates.issue(&s.node, payee(1)).unwrap().header.parent, id);
    wait("mined block in the ledger", 30, || s.node.info().unwrap().mining_height == 1);
}

#[test]
fn no_vote_key_no_template() {
    let s = svc_with(false);
    assert!(s.templates.issue(&s.node, payee(1)).unwrap_err().contains("no vote key"));
}

#[test]
fn tampered_header_is_unknown() {
    let s = svc();
    let t = s.templates.issue(&s.node, payee(1)).unwrap();
    let (h, c) = seal(&t.header);
    for f in [
        |h: &mut Header| h.timestamp += 1,
        |h: &mut Header| h.target >>= 1,
        |h: &mut Header| h.tx_root = Hash48([7; 48]),
        |h: &mut Header| h.parent = Hash48([7; 48]),
        |h: &mut Header| h.anchor = Hash48([7; 48]),
        |h: &mut Header| h.vote_key = Hash48([7; 48]),
        |h: &mut Header| h.height += 1,
        |h: &mut Header| h.kernel_profile_id ^= 1,
        |h: &mut Header| h.version += 1,
    ] {
        let mut t = h;
        f(&mut t);
        let e = s.templates.submit(&s.node, &t, c.clone()).unwrap_err();
        assert!(e.contains("unknown or expired template"), "{e}");
    }
    assert_eq!(s.templates.issue(&s.node, payee(1)).unwrap().header.height, 1);
}

#[test]
fn bad_certificate_rejected_and_template_still_usable() {
    let s = svc();
    let t = s.templates.issue(&s.node, payee(1)).unwrap();
    let (h, c) = seal(&t.header);
    let mut wrong = h;
    wrong.statement_commitment = Hash48([1; 48]);
    assert!(s.templates.submit(&s.node, &wrong, c.clone()).is_err());
    let bad = Certificate { version: 0x0003, proof: c.proof.clone() };
    assert!(s.templates.submit(&s.node, &h, bad).is_err());
    assert_eq!(s.templates.submit(&s.node, &h, c).unwrap().1, MinedOutcome::Accepted);
}

#[test]
fn cache_evicts_oldest() {
    let s = svc();
    let first = s.templates.issue(&s.node, payee(0)).unwrap();
    s.templates.issue(&s.node, payee(0)).unwrap();
    for i in 1..TEMPLATE_CACHE {
        s.templates.issue(&s.node, payee(u8::try_from(i).unwrap())).unwrap();
    }
    let (h, _) = seal(&first.header);
    assert!(s.templates.complete(&h).is_ok());
    s.templates.issue(&s.node, payee(200)).unwrap();
    assert!(s.templates.complete(&h).unwrap_err().contains("unknown or expired template"));
}

#[test]
fn stale_template_still_accepted() {
    let s = svc();
    let old = s.templates.issue(&s.node, payee(1)).unwrap();
    let new = s.templates.issue(&s.node, payee(2)).unwrap();
    assert_eq!(old.header.parent, new.header.parent);
    let (h, c) = seal(&new.header);
    assert_eq!(s.templates.submit(&s.node, &h, c).unwrap().1, MinedOutcome::Accepted);
    let (h, c) = seal(&old.header);
    assert_eq!(s.templates.submit(&s.node, &h, c).unwrap().1, MinedOutcome::Accepted);
}

#[test]
fn parse_work_limits() {
    let h = hex::encode([0u8; HEADER_LEN]);
    assert!(parse_work(&h[2..], 1, "00").unwrap_err().contains("header must be"));
    assert!(parse_work(&format!("{h}00"), 1, "00").unwrap_err().contains("header must be"));
    assert!(parse_work(&h, 1, &"00".repeat(MAX_CERTIFICATE_BYTES)).is_ok());
    assert!(parse_work(&h, 1, &"00".repeat(MAX_CERTIFICATE_BYTES + 1)).unwrap_err().contains("exceeds"));
    assert!(parse_work(&"zz".repeat(HEADER_LEN), 1, "00").unwrap_err().contains("header hex"));
    assert!(parse_work(&h, 1, "0").unwrap_err().contains("certificate hex"));
}
