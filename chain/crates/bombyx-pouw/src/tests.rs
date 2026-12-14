use std::sync::Mutex;

use bombyx_consensus::{Certificate, Header, WorkError, WorkVerifier};
use bombyx_primitives::{Hash48, U256, compact_to_target, round_to_compact};

use super::*;

type Call = (PouwHeader, u32, Vec<u8>, Vec<u8>);
type Mutate = fn(&mut [u8; PUBLIC_DATA_LEN]);

struct Mock {
    result: Result<(), BackendError>,
    seen: Mutex<Vec<Call>>,
}

impl Mock {
    fn new(result: Result<(), BackendError>) -> Self {
        Self { result, seen: Mutex::new(vec![]) }
    }
}

impl PouwV2Backend for &Mock {
    fn verify(&self, h: &PouwHeader, bound_nbits: u32, pd: &[u8], zk: &[u8]) -> Result<(), BackendError> {
        self.seen.lock().unwrap().push((*h, bound_nbits, pd.to_vec(), zk.to_vec()));
        self.result
    }
}

fn public_data() -> [u8; PUBLIC_DATA_LEN] {
    let mut b = [0u8; PUBLIC_DATA_LEN];
    b[0..4].copy_from_slice(&4096u32.to_le_bytes());
    b[4..6].copy_from_slice(&128u16.to_le_bytes());
    b[8..14].copy_from_slice(&[0, 1, 7, 1, 0, 0]);
    b[14..20].copy_from_slice(&[0, 1, 7, 1, 0, 0]);
    b[52..84].fill(0xA1);
    b[84..116].fill(0xB2);
    b[116..148].fill(0xC3);
    b[148..152].copy_from_slice(&256u32.to_le_bytes());
    b[152..156].copy_from_slice(&512u32.to_le_bytes());
    b[156..160].copy_from_slice(&16u32.to_le_bytes());
    b[160..164].copy_from_slice(&32u32.to_le_bytes());
    b
}

fn header() -> Header {
    Header {
        version: bombyx_consensus::HEADER_V3,
        chain_id: bombyx_tx::ChainId::from_network("pouw-test"),
        height: 7,
        parent: Hash48([1; 48]),
        anchor: Hash48([4; 48]),
        tx_root: Hash48([2; 48]),
        state_root: Hash48([3; 48]),
        vote_key: Hash48([5; 48]),
        timestamp: 1_800_000_000,
        target: round_to_compact(U256::one() << 230),
        kernel_profile_id: KERNEL_POUW_V2_PQ_DEVNET,
        statement_commitment: Hash48::ZERO,
    }
}

fn signed_pair() -> (Header, Certificate) {
    let pd = public_data();
    let cert = encode_certificate(&pd, &[0x5A; 1000]);
    let mut h = header();
    h.statement_commitment = statement_commitment(CERT_POUW_V2_PQ, &pd);
    (h, cert)
}

#[test]
fn public_data_layout_vector() {
    let pd = PublicData::parse(&public_data()).unwrap();
    assert_eq!((pd.common_dim, pd.rank, pd.mma_type), (4096, 128, 0));
    assert_eq!((pd.hash_a[0], pd.hash_b[31], pd.hash_jackpot[0]), (0xA1, 0xB2, 0xC3));
    assert_eq!((pd.m, pd.n, pd.t_rows, pd.t_cols), (256, 512, 16, 32));
    assert_eq!(PublicData::parse(&[0u8; 163]), Err(WorkError::PublicData("length")));
}

#[test]
fn header_mapping_binds_challenge_and_target() {
    let h = header();
    let p = pouw_header(&h);
    let c = h.challenge();
    assert_eq!(&p.prev_block[..], &c.as_bytes()[..32]);
    assert_eq!(&p.merkle_root[..16], &c.as_bytes()[32..]);
    assert_eq!(p.merkle_root[16..], [0u8; 16]);
    assert_eq!((p.version, p.timestamp), (0, 0));
    assert_eq!(compact_to_target(p.nbits), Some(h.target), "target is exactly representable and round-trips");
    for f in [
        |h: &mut Header| h.height += 1,
        |h: &mut Header| h.parent.0[0] ^= 1,
        |h: &mut Header| h.tx_root.0[47] ^= 1,
        |h: &mut Header| h.state_root.0[47] ^= 1,
        |h: &mut Header| h.anchor.0[0] ^= 1,
        |h: &mut Header| h.vote_key.0[47] ^= 1,
        |h: &mut Header| h.timestamp += 1,
        |h: &mut Header| h.kernel_profile_id += 1,
        |h: &mut Header| h.chain_id.0.0[0] ^= 1,
    ] {
        let mut h2 = h;
        f(&mut h2);
        assert_ne!(pouw_header(&h2), p);
    }
}

#[test]
fn header_v3_challenge_vector() {
    assert_eq!(
        header().challenge().to_string(),
        "9acee4010fcc187c897cb84fa38e58fadffdc98c1426012f84fcc3c8342134d3af4165ec70ae0878239537a868b5c1cb"
    );
}

#[test]
fn statement_commitment_vector() {
    let pd = public_data();
    let s = statement_commitment(CERT_POUW_V2_PQ, &pd);
    assert_eq!(s.to_string(), "49c8b3030b1f3d49078acb068615e42a34e52749eafa0722acda0a2c012a160993105164db42570acc7cbd8396dcbe0c");
    assert_eq!(
        statement_commitment(CERT_POUW_V2_PQ_M21_RETIRED, &pd).to_string(),
        "ab0bd31e9544ed025772ba4eaefee743b1202a40dcdcb124931526d6c34ebf4df539a34fdca6107351979fc64da3ae8b"
    );
    assert_eq!(
        statement_commitment(CERT_POUW_V2_PQ_M3B_RETIRED, &pd).to_string(),
        "c0a16761c88dd788419870356bbf764d53525cabcc86043059e49a47e5c51510cbe781e439a21987c1e726e86ad72796"
    );
    assert_eq!(
        statement_commitment(CERT_POUW_V2_RETIRED, &pd).to_string(),
        "1116b7fd053bbaad73d89691acbe9c77f56bed3d029733124d903f7ce0fa2240c925beb4527e8814cdeb96b7ab4378ec"
    );
}

#[test]
fn version_and_size_constants() {
    assert_eq!(
        (CERT_POUW_V2_RETIRED, CERT_POUW_V2_PQ_M3B_RETIRED, CERT_POUW_V2_PQ_M21_RETIRED, CERT_POUW_V2_PQ),
        (0x0002, 0x0003, 0x0004, 0x0005)
    );
    assert_eq!(MIN_RANK, 64);
    assert_eq!(MAX_ZK_PROOF_BYTES, 237_404);
    assert_eq!(PUBLIC_DATA_LEN + MAX_ZK_PROOF_BYTES, bombyx_consensus::MAX_CERTIFICATE_BYTES);
    let max = Certificate { version: CERT_POUW_V2_PQ, proof: vec![0; PUBLIC_DATA_LEN + MAX_ZK_PROOF_BYTES] };
    assert_eq!(split_certificate(&max).map(|(a, b)| (a.len(), b.len())), Ok((PUBLIC_DATA_LEN, MAX_ZK_PROOF_BYTES)));
    let real = Certificate { version: CERT_POUW_V2_PQ, proof: vec![0; PUBLIC_DATA_LEN + 230_712] };
    assert!(split_certificate(&real).is_ok());
}

#[test]
fn valid_certificate_reaches_backend_with_mapped_header() {
    let (h, cert) = signed_pair();
    let mock = Mock::new(Ok(()));
    PouwV2Work::new(&mock).verify(&h, &cert).unwrap();
    let seen = mock.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, pouw_header(&h));
    assert_eq!(seen[0].1, pouw_header(&h).nbits, "consensus check: jackpot bound = block target");
    assert_eq!(seen[0].2, public_data().to_vec());
    assert_eq!(seen[0].3, vec![0x5A; 1000]);
}

#[test]
fn share_passes_share_nbits_but_keeps_block_header() {
    let (h, cert) = signed_pair();
    let mock = Mock::new(Ok(()));
    let w = PouwV2Work::new(&mock);
    let share = round_to_compact(h.target << 8);
    w.verify_share(&h, &cert, share).unwrap();
    w.verify_share(&h, &cert, h.target).unwrap();
    let seen = mock.seen.lock().unwrap();
    assert_eq!(seen[0].0, pouw_header(&h), "proof header (which determines job_key) still uses the block target");
    assert_eq!(compact_to_target(seen[0].1), Some(share));
    assert_eq!(seen[1].1, pouw_header(&h).nbits);
    drop(seen);
    for bad in [h.target >> 1, U256::zero(), share + U256::one()] {
        assert_eq!(w.verify_share(&h, &cert, bad), Err(WorkError::ShareTarget));
    }
    assert_eq!(mock.seen.lock().unwrap().len(), 2);
}

#[test]
fn error_classification() {
    let (h, cert) = signed_pair();
    let ok = Mock::new(Ok(()));
    let w = PouwV2Work::new(&ok);

    for v in [CERT_POUW_V2_RETIRED, CERT_POUW_V2_PQ_M3B_RETIRED, CERT_POUW_V2_PQ_M21_RETIRED, CERT_POUW_V2_PQ + 1] {
        let mut c = cert.clone();
        c.version = v;
        assert_eq!(w.verify(&h, &c), Err(WorkError::Version(v)));
    }
    let short = Certificate { version: CERT_POUW_V2_PQ, proof: vec![0; PUBLIC_DATA_LEN] };
    assert_eq!(w.verify(&h, &short), Err(WorkError::Malformed));
    let long = Certificate { version: CERT_POUW_V2_PQ, proof: vec![0; PUBLIC_DATA_LEN + MAX_ZK_PROOF_BYTES + 1] };
    assert_eq!(w.verify(&h, &long), Err(WorkError::Malformed));
    let mut c = cert.clone();
    c.proof[0] ^= 1;
    assert_eq!(w.verify(&h, &c), Err(WorkError::Statement));
    for e in [WorkError::Version(2), WorkError::Malformed, WorkError::Statement, WorkError::Proof] {
        assert!(e.is_certificate_only(), "{e:?}");
    }
    let mut c = cert.clone();
    *c.proof.last_mut().unwrap() ^= 1;
    w.verify(&h, &c).unwrap();
    assert_eq!(ok.seen.lock().unwrap().len(), 1, "none of the earlier errors reached the backend");

    for (r, want) in [
        (BackendError::Proof, WorkError::Proof),
        (BackendError::Target, WorkError::Target),
        (BackendError::PublicData, WorkError::PublicData("rejected by verifier")),
    ] {
        let m = Mock::new(Err(r));
        assert_eq!(PouwV2Work::new(&m).verify(&h, &cert), Err(want.clone()));
        assert_eq!(want.is_certificate_only(), r == BackendError::Proof);
    }
}

#[test]
fn profile_rules_are_block_level() {
    let ok = Mock::new(Ok(()));
    let w = PouwV2Work::new(&ok);
    let cases: [(Mutate, &str); 3] = [
        (|b| b[6] = 1, "mma type must be int7"),
        (|b| b[20] = 1, "moe not allowed"),
        (|b| b[4..6].copy_from_slice(&32u16.to_le_bytes()), "rank below minimum"),
    ];
    for (f, msg) in cases {
        let mut pd = public_data();
        f(&mut pd);
        let cert = encode_certificate(&pd, &[1; 10]);
        let mut h = header();
        h.statement_commitment = statement_commitment(CERT_POUW_V2_PQ, &pd);
        let e = w.verify(&h, &cert).unwrap_err();
        assert_eq!(e, WorkError::PublicData(msg));
        assert!(!e.is_certificate_only());
    }
    assert!(ok.seen.lock().unwrap().is_empty());
}
