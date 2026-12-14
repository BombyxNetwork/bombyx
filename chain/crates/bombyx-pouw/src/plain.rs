use bombyx_consensus::{Certificate, Header, WorkError, check_share_target};
use bombyx_primitives::{Target, target_to_compact};

use crate::{CERT_POUW_V2_PQ, PUBLIC_DATA_LEN, PouwHeader, PublicData, check_profile, encode_certificate, pouw_header, statement_commitment};

pub const SHARE_PLAIN: u16 = 0x8000 | CERT_POUW_V2_PQ;
pub const TILE_PATTERN: [u32; 8] = [0, 1, 8, 9, 64, 65, 72, 73];
pub const TILE_OFFSET_MASK: u32 = 0x49;
pub const LEAF_LEN: usize = 1024;
pub const DIGEST_LEN: usize = 32;
pub const MAX_PLAIN_K: u32 = 16384;
pub const MIN_PLAIN_K: u32 = 1024;
pub const MAX_PLAIN_DIM: u32 = 1 << 24;
pub const PLAIN_FIXED_LEN: usize = 22;

const MAX_LEAVES: usize = TILE_PATTERN.len() * (MAX_PLAIN_K as usize / LEAF_LEN + 1);
const MAX_DEPTH: usize = 28;
pub const MAX_PLAIN_SHARE_BYTES: usize = PLAIN_FIXED_LEN + 2 * (MAX_LEAVES * LEAF_LEN + MAX_LEAVES * MAX_DEPTH * DIGEST_LEN);

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Opening {
    pub leaves: Vec<[u8; LEAF_LEN]>,
    pub siblings: Vec<[u8; DIGEST_LEN]>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PlainShare {
    pub m: u32,
    pub n: u32,
    pub k: u32,
    pub rank: u16,
    pub t_rows: u32,
    pub t_cols: u32,
    pub a: Opening,
    pub bt: Opening,
}

pub fn tile_indices(offset: u32) -> [u64; 8] {
    TILE_PATTERN.map(|d| u64::from(offset) + u64::from(d))
}

pub fn total_leaves(dim: u32, k: u32) -> u64 {
    (u64::from(dim) * u64::from(k)).div_ceil(LEAF_LEN as u64)
}

pub fn leaf_indices(rows: &[u64], k: u32) -> Vec<u64> {
    let k = u64::from(k);
    let leaf = LEAF_LEN as u64;
    let mut v: Vec<u64> = rows.iter().flat_map(|&r| (r * k / leaf)..=(((r + 1) * k - 1) / leaf)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

pub fn sibling_count(leaves: &[u64], total: u64) -> usize {
    let mut set: Vec<u64> = leaves.to_vec();
    let mut len = total;
    let mut count = 0;
    while len > 1 && !set.is_empty() {
        for (pos, &i) in set.iter().enumerate() {
            if i % 2 == 1 {
                if pos == 0 || set[pos - 1] != i - 1 {
                    count += 1;
                }
            } else if set.get(pos + 1) != Some(&(i + 1)) && i + 1 < len {
                count += 1;
            }
        }
        set = set.iter().map(|&i| i / 2).collect();
        set.dedup();
        len = len.div_ceil(2);
    }
    count
}

fn check_shape(m: u32, n: u32, k: u32, rank: u16, t_rows: u32, t_cols: u32) -> Result<(), &'static str> {
    if !(MIN_PLAIN_K..=MAX_PLAIN_K).contains(&k) || !k.is_multiple_of(64) {
        return Err("k out of range");
    }
    if rank != 64 && rank != 128 {
        return Err("rank must be 64 or 128");
    }
    let r = u32::from(rank);
    if k < 16 * r || k > 4 * r * r {
        return Err("k out of range for rank");
    }
    if m > MAX_PLAIN_DIM || n > MAX_PLAIN_DIM {
        return Err("dimension too large");
    }
    let last = TILE_PATTERN[7];
    for (t, dim) in [(t_rows, m), (t_cols, n)] {
        if t & TILE_OFFSET_MASK != 0 {
            return Err("tile offset not aligned to pattern");
        }
        if u64::from(t) + u64::from(last) >= u64::from(dim) {
            return Err("tile outside matrix");
        }
    }
    Ok(())
}

fn opening_shape(offset: u32, dim: u32, k: u32) -> (usize, usize) {
    let leaves = leaf_indices(&tile_indices(offset), k);
    let sib = sibling_count(&leaves, total_leaves(dim, k));
    (leaves.len(), sib)
}

impl PlainShare {
    pub fn a_rows(&self) -> [u64; 8] {
        tile_indices(self.t_rows)
    }
    pub fn bt_rows(&self) -> [u64; 8] {
        tile_indices(self.t_cols)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            PLAIN_FIXED_LEN + (self.a.leaves.len() + self.bt.leaves.len()) * LEAF_LEN + (self.a.siblings.len() + self.bt.siblings.len()) * DIGEST_LEN,
        );
        out.extend_from_slice(&self.m.to_le_bytes());
        out.extend_from_slice(&self.n.to_le_bytes());
        out.extend_from_slice(&self.k.to_le_bytes());
        out.extend_from_slice(&self.rank.to_le_bytes());
        out.extend_from_slice(&self.t_rows.to_le_bytes());
        out.extend_from_slice(&self.t_cols.to_le_bytes());
        for o in [&self.a, &self.bt] {
            o.leaves.iter().for_each(|l| out.extend_from_slice(l));
            o.siblings.iter().for_each(|s| out.extend_from_slice(s));
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, &'static str> {
        if b.len() < PLAIN_FIXED_LEN || b.len() > MAX_PLAIN_SHARE_BYTES {
            return Err("plain share length");
        }
        let u32_at = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let (m, n, k) = (u32_at(0), u32_at(4), u32_at(8));
        let rank = u16::from_le_bytes([b[12], b[13]]);
        let (t_rows, t_cols) = (u32_at(14), u32_at(18));
        check_shape(m, n, k, rank, t_rows, t_cols)?;
        let (na, sa) = opening_shape(t_rows, m, k);
        let (nb, sb) = opening_shape(t_cols, n, k);
        let need = PLAIN_FIXED_LEN + (na + nb) * LEAF_LEN + (sa + sb) * DIGEST_LEN;
        if b.len() != need {
            return Err("plain share length does not match shape");
        }
        let mut at = PLAIN_FIXED_LEN;
        let mut take = |leaves: usize, sibs: usize| {
            let o = Opening {
                leaves: b[at..at + leaves * LEAF_LEN].chunks_exact(LEAF_LEN).map(|c| c.try_into().unwrap_or([0; LEAF_LEN])).collect(),
                siblings: b[at + leaves * LEAF_LEN..at + leaves * LEAF_LEN + sibs * DIGEST_LEN]
                    .chunks_exact(DIGEST_LEN)
                    .map(|c| c.try_into().unwrap_or([0; DIGEST_LEN]))
                    .collect(),
            };
            at += leaves * LEAF_LEN + sibs * DIGEST_LEN;
            o
        };
        let a = take(na, sa);
        let bt = take(nb, sb);
        Ok(Self { m, n, k, rank, t_rows, t_cols, a, bt })
    }
}

pub trait PlainShareBackend: Send + Sync {
    fn evaluate(&self, header: &PouwHeader, share: &PlainShare) -> Result<[u8; PUBLIC_DATA_LEN], &'static str>;
    fn meets(&self, header: &PouwHeader, public_data: &[u8; PUBLIC_DATA_LEN], bound_nbits: u32) -> bool;
    fn prove(&self, header: &PouwHeader, share: &PlainShare) -> Result<([u8; PUBLIC_DATA_LEN], Vec<u8>), String>;
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PlainVerdict {
    pub share: PlainShare,
    pub public_data: [u8; PUBLIC_DATA_LEN],
    pub is_block: bool,
}

pub fn verify_plain_share<B: PlainShareBackend + ?Sized>(
    backend: &B,
    header: &Header,
    bytes: &[u8],
    share_target: Target,
) -> Result<PlainVerdict, WorkError> {
    check_share_target(header.target, share_target)?;
    let share = PlainShare::decode(bytes).map_err(|_| WorkError::Malformed)?;
    let ph = pouw_header(header);
    let public_data = backend.evaluate(&ph, &share).map_err(WorkError::PublicData)?;
    check_profile(&PublicData::parse(&public_data)?)?;
    if statement_commitment(CERT_POUW_V2_PQ, &public_data) != header.statement_commitment {
        return Err(WorkError::Statement);
    }
    if !backend.meets(&ph, &public_data, target_to_compact(share_target)) {
        return Err(WorkError::Target);
    }
    let is_block = backend.meets(&ph, &public_data, target_to_compact(header.target));
    Ok(PlainVerdict { share, public_data, is_block })
}

pub fn prove_plain_share<B: PlainShareBackend + ?Sized>(backend: &B, header: &Header, v: &PlainVerdict) -> Result<Certificate, String> {
    let (pd, zk) = backend.prove(&pouw_header(header), &v.share)?;
    if pd != v.public_data {
        return Err("prover public data differs from plain evaluation".into());
    }
    Ok(encode_certificate(&pd, &zk))
}
