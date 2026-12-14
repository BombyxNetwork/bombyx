use std::sync::Mutex;

use bombyx_consensus::{Header, WorkError};
use bombyx_primitives::{Hash48, U256, compact_to_target, round_to_compact};
use sha2::{Digest, Sha384};

use crate::plain::*;
use crate::{CERT_POUW_V2_PQ, KERNEL_POUW_V2_PQ_DEVNET, PUBLIC_DATA_LEN, PouwHeader, statement_commitment};

fn det_opening(tag: u8, offset: u32, dim: u32, k: u32) -> Opening {
    let leaves = leaf_indices(&tile_indices(offset), k);
    let sib = sibling_count(&leaves, total_leaves(dim, k));
    Opening {
        leaves: (0..leaves.len())
            .map(|j| std::array::from_fn(|i| (usize::from(tag) + j * 7 + i) as u8))
            .collect(),
        siblings: (0..sib).map(|j| [(0xC0 + usize::from(tag) + j) as u8; DIGEST_LEN]).collect(),
    }
}

fn det_share(m: u32, n: u32, k: u32, rank: u16, t_rows: u32, t_cols: u32) -> PlainShare {
    PlainShare { m, n, k, rank, t_rows, t_cols, a: det_opening(0xA0, t_rows, m, k), bt: det_opening(0xB0, t_cols, n, k) }
}

#[test]
fn shape_table_vector() {
    let table: [(u32, u32, u32, usize, usize); 7] = [
        (128, 1024, 0, 8, 12),
        (128, 2048, 0, 16, 12),
        (256, 1536, 16, 12, 20),
        (512, 1536, 32, 12, 16),
        (4096, 4096, 2452, 32, 17),
        (151_936, 1024, 151_808, 8, 16),
        (1 << 24, 16384, (1 << 24) - 128, 128, 29),
    ];
    for (dim, k, off, nl, ns) in table {
        let lv = leaf_indices(&tile_indices(off), k);
        assert_eq!((lv.len(), sibling_count(&lv, total_leaves(dim, k))), (nl, ns), "({dim}, {k}, {off})");
    }
}

#[test]
fn sibling_count_small_trees() {
    assert_eq!(sibling_count(&[0], 4), 2);
    assert_eq!(sibling_count(&[0, 1], 4), 1);
    assert_eq!(sibling_count(&[0, 3], 4), 2);
    assert_eq!(sibling_count(&[4], 5), 1);
    assert_eq!(sibling_count(&[0, 1, 2, 3], 4), 0);
    assert_eq!(sibling_count(&[2], 3), 1);
}

#[test]
fn encoding_vector() {
    let s = det_share(256, 512, 1536, 64, 16, 32);
    let b = s.encode();
    assert_eq!(b.len(), 25_750);
    assert_eq!(
        hex(&Sha384::digest(&b)),
        "17b627829d3f3809d49fae4b24c9a3b098f077b9e5d16e14dd3539ffff841920f6025d7f3979c75f9952915bd1b0b5f5"
    );
    assert_eq!(PlainShare::decode(&b).unwrap(), s);
    assert_eq!(SHARE_PLAIN, 0x8005);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn decode_rejects_length_mismatch() {
    let b = det_share(256, 512, 1536, 64, 16, 32).encode();
    let mut long = b.clone();
    long.push(0);
    assert!(PlainShare::decode(&long).is_err());
    assert!(PlainShare::decode(&b[..b.len() - 1]).is_err());
    assert!(PlainShare::decode(&b[..b.len() - 32]).is_err());
    assert!(PlainShare::decode(&b[..PLAIN_FIXED_LEN - 1]).is_err());
    assert!(PlainShare::decode(&vec![0u8; MAX_PLAIN_SHARE_BYTES + 1]).is_err());
}

#[test]
fn decode_rejects_bad_shapes() {
    let ok = det_share(256, 512, 1536, 64, 16, 32);
    assert!(PlainShare::decode(&ok.encode()).is_ok());
    let cases: [(&str, PlainShare); 11] = [
        ("k < 1024", PlainShare { k: 960, ..ok.clone() }),
        ("k % 64", PlainShare { k: 1056, ..ok.clone() }),
        ("k > max", PlainShare { k: MAX_PLAIN_K + 64, ..ok.clone() }),
        ("rank 32", PlainShare { rank: 32, ..ok.clone() }),
        ("rank 96", PlainShare { rank: 96, ..ok.clone() }),
        ("rank 128 needs k ≥ 2048", PlainShare { rank: 128, ..ok.clone() }),
        ("offset bit 0", PlainShare { t_rows: 17, ..ok.clone() }),
        ("offset bit 3", PlainShare { t_cols: 40, ..ok.clone() }),
        ("offset bit 6", PlainShare { t_rows: 64, ..ok.clone() }),
        ("tile beyond m", PlainShare { m: 16 + 73, ..ok.clone() }),
        ("dim > max", PlainShare { n: MAX_PLAIN_DIM + 1, ..ok.clone() }),
    ];
    for (what, s) in cases {
        let s = PlainShare { a: det_opening(0xA0, s.t_rows, s.m, s.k), bt: det_opening(0xB0, s.t_cols, s.n, s.k), ..s };
        assert!(PlainShare::decode(&s.encode()).is_err(), "{what}");
    }
    for s in [
        PlainShare { m: 16 + 74, ..ok.clone() },
        PlainShare { k: 1024, ..ok.clone() },
        PlainShare { k: MAX_PLAIN_K, ..ok.clone() },
        PlainShare { rank: 128, k: 2048, ..ok.clone() },
    ] {
        let s = PlainShare { a: det_opening(0xA0, s.t_rows, s.m, s.k), bt: det_opening(0xB0, s.t_cols, s.n, s.k), ..s };
        assert_eq!(PlainShare::decode(&s.encode()).as_ref(), Ok(&s));
    }
}

#[test]
fn max_size_bound_holds() {
    let s = det_share(MAX_PLAIN_DIM, MAX_PLAIN_DIM, MAX_PLAIN_K - 64, 64, MAX_PLAIN_DIM - 128 - 128, MAX_PLAIN_DIM - 128);
    let b = s.encode();
    assert!(b.len() <= MAX_PLAIN_SHARE_BYTES, "{} > {}", b.len(), MAX_PLAIN_SHARE_BYTES);
    assert_eq!(PlainShare::decode(&b).unwrap(), s);
}

struct Mock {
    public_data: Result<[u8; PUBLIC_DATA_LEN], &'static str>,
    proved: Mutex<u32>,
    prove_pd: Option<[u8; PUBLIC_DATA_LEN]>,
}

impl PlainShareBackend for Mock {
    fn evaluate(&self, _: &PouwHeader, _: &PlainShare) -> Result<[u8; PUBLIC_DATA_LEN], &'static str> {
        self.public_data
    }
    fn meets(&self, _: &PouwHeader, pd: &[u8; PUBLIC_DATA_LEN], bound_nbits: u32) -> bool {
        U256::from_little_endian(&pd[116..148]) <= compact_to_target(bound_nbits).unwrap()
    }
    fn prove(&self, _: &PouwHeader, _: &PlainShare) -> Result<([u8; PUBLIC_DATA_LEN], Vec<u8>), String> {
        *self.proved.lock().unwrap() += 1;
        Ok((self.prove_pd.or(self.public_data.ok()).unwrap(), vec![0x5A; 100]))
    }
}

fn pd_with_jackpot(j: U256) -> [u8; PUBLIC_DATA_LEN] {
    let mut b = [0u8; PUBLIC_DATA_LEN];
    b[0..4].copy_from_slice(&1536u32.to_le_bytes());
    b[4..6].copy_from_slice(&64u16.to_le_bytes());
    b[116..148].copy_from_slice(&j.to_little_endian());
    b
}

fn header_for(pd: &[u8; PUBLIC_DATA_LEN]) -> Header {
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
        target: round_to_compact(U256::one() << 200),
        kernel_profile_id: KERNEL_POUW_V2_PQ_DEVNET,
        statement_commitment: statement_commitment(CERT_POUW_V2_PQ, pd),
    }
}

fn mock(pd: [u8; PUBLIC_DATA_LEN]) -> Mock {
    Mock { public_data: Ok(pd), proved: Mutex::new(0), prove_pd: None }
}

#[test]
fn verify_share_and_block() {
    let bytes = det_share(256, 512, 1536, 64, 16, 32).encode();
    let share_target = round_to_compact(U256::one() << 220);
    let pd = pd_with_jackpot(U256::one() << 210);
    let (h, m) = (header_for(&pd), mock(pd));
    let v = verify_plain_share(&m, &h, &bytes, share_target).unwrap();
    assert!(!v.is_block);
    assert_eq!(v.public_data, pd);
    let pd = pd_with_jackpot(U256::one() << 190);
    let (h, m) = (header_for(&pd), mock(pd));
    let v = verify_plain_share(&m, &h, &bytes, share_target).unwrap();
    assert!(v.is_block);
    let cert = prove_plain_share(&m, &h, &v).unwrap();
    assert_eq!((cert.version, &cert.proof[..PUBLIC_DATA_LEN], cert.proof.len()), (CERT_POUW_V2_PQ, &pd[..], PUBLIC_DATA_LEN + 100));
    assert_eq!(*m.proved.lock().unwrap(), 1);
    let pd = pd_with_jackpot(U256::one() << 230);
    let (h, m) = (header_for(&pd), mock(pd));
    assert_eq!(verify_plain_share(&m, &h, &bytes, share_target), Err(WorkError::Target));
}

#[test]
fn verify_rejections() {
    let bytes = det_share(256, 512, 1536, 64, 16, 32).encode();
    let share_target = round_to_compact(U256::one() << 220);
    let pd = pd_with_jackpot(U256::one() << 210);
    let h = header_for(&pd);
    let mut other = h;
    other.statement_commitment = Hash48::ZERO;
    assert_eq!(verify_plain_share(&mock(pd), &other, &bytes, share_target), Err(WorkError::Statement));
    assert_eq!(verify_plain_share(&mock(pd), &h, &bytes[1..], share_target), Err(WorkError::Malformed));
    let bad = Mock { public_data: Err("merkle"), proved: Mutex::new(0), prove_pd: None };
    assert_eq!(verify_plain_share(&bad, &h, &bytes, share_target), Err(WorkError::PublicData("merkle")));
    let mut low = pd;
    low[4..6].copy_from_slice(&32u16.to_le_bytes());
    assert_eq!(verify_plain_share(&mock(low), &header_for(&low), &bytes, share_target), Err(WorkError::PublicData("rank below minimum")));
    assert_eq!(verify_plain_share(&mock(pd), &h, &bytes, round_to_compact(U256::one() << 190)), Err(WorkError::ShareTarget));
    let pd = pd_with_jackpot(U256::one() << 190);
    let m = Mock { public_data: Ok(pd), proved: Mutex::new(0), prove_pd: Some(pd_with_jackpot(U256::one() << 191)) };
    let v = verify_plain_share(&m, &header_for(&pd), &bytes, share_target).unwrap();
    assert!(prove_plain_share(&m, &header_for(&pd), &v).is_err());
}
