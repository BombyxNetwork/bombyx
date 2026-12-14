#![cfg_attr(test, allow(clippy::unwrap_used, clippy::cast_possible_truncation))]

#[cfg(feature = "mainnet")]
compile_error!("PoUW v2 PQ profile is limited to devnet/testnet: FRI conjecture review, quantum assessment of Poseidon algebraic attacks, and x86 re-benchmarking are pending");

pub use bombyx_consensus::KERNEL_POUW_V2_PQ_DEVNET;
use bombyx_consensus::MAX_CERTIFICATE_BYTES;
use bombyx_consensus::{Certificate, Header, WorkError, WorkVerifier};
use bombyx_primitives::{Hash48, TaggedHasher, Target, domain, target_to_compact};

pub const CERT_POUW_V2_RETIRED: u16 = 0x0002;
pub const CERT_POUW_V2_PQ_M3B_RETIRED: u16 = 0x0003;
pub const CERT_POUW_V2_PQ_M21_RETIRED: u16 = 0x0004;
pub const CERT_POUW_V2_PQ: u16 = 0x0005;
pub const PUBLIC_DATA_LEN: usize = 164;
pub const MAX_ZK_PROOF_BYTES: usize = MAX_CERTIFICATE_BYTES - PUBLIC_DATA_LEN;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PouwHeader {
    pub version: u32,
    pub prev_block: [u8; 32],
    pub merkle_root: [u8; 32],
    pub timestamp: u32,
    pub nbits: u32,
}

pub fn pouw_header(header: &Header) -> PouwHeader {
    let c = header.challenge();
    let c = c.as_bytes();
    let mut prev_block = [0u8; 32];
    prev_block.copy_from_slice(&c[..32]);
    let mut merkle_root = [0u8; 32];
    merkle_root[..16].copy_from_slice(&c[32..48]);
    PouwHeader { version: 0, prev_block, merkle_root, timestamp: 0, nbits: target_to_compact(header.target) }
}

pub fn statement_commitment(version: u16, public_data: &[u8]) -> Hash48 {
    let mut h = TaggedHasher::new(domain::POUW_STATEMENT);
    h.update(&version.to_le_bytes()).update(public_data);
    h.finalize()
}

pub fn encode_certificate(public_data: &[u8; PUBLIC_DATA_LEN], zk_proof: &[u8]) -> Certificate {
    let mut proof = Vec::with_capacity(PUBLIC_DATA_LEN + zk_proof.len());
    proof.extend_from_slice(public_data);
    proof.extend_from_slice(zk_proof);
    Certificate { version: CERT_POUW_V2_PQ, proof }
}

pub fn split_certificate(cert: &Certificate) -> Result<(&[u8], &[u8]), WorkError> {
    if cert.version != CERT_POUW_V2_PQ {
        return Err(WorkError::Version(cert.version));
    }
    if cert.proof.len() <= PUBLIC_DATA_LEN || cert.proof.len() - PUBLIC_DATA_LEN > MAX_ZK_PROOF_BYTES {
        return Err(WorkError::Malformed);
    }
    Ok(cert.proof.split_at(PUBLIC_DATA_LEN))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PublicData {
    pub common_dim: u32,
    pub rank: u16,
    pub mma_type: u16,
    pub rows_pattern: [u8; 6],
    pub cols_pattern: [u8; 6],
    pub moe: [u8; 32],
    pub hash_a: [u8; 32],
    pub hash_b: [u8; 32],
    pub hash_jackpot: [u8; 32],
    pub m: u32,
    pub n: u32,
    pub t_rows: u32,
    pub t_cols: u32,
}

impl PublicData {
    pub fn parse(b: &[u8]) -> Result<Self, WorkError> {
        let b: &[u8; PUBLIC_DATA_LEN] = b.try_into().map_err(|_| WorkError::PublicData("length"))?;
        let arr = |at: usize| -> [u8; 32] { b[at..at + 32].try_into().unwrap_or([0; 32]) };
        let six = |at: usize| -> [u8; 6] { b[at..at + 6].try_into().unwrap_or([0; 6]) };
        let u32_at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap_or([0; 4]));
        let u16_at = |at: usize| u16::from_le_bytes(b[at..at + 2].try_into().unwrap_or([0; 2]));
        Ok(Self {
            common_dim: u32_at(0),
            rank: u16_at(4),
            mma_type: u16_at(6),
            rows_pattern: six(8),
            cols_pattern: six(14),
            moe: arr(20),
            hash_a: arr(52),
            hash_b: arr(84),
            hash_jackpot: arr(116),
            m: u32_at(148),
            n: u32_at(152),
            t_rows: u32_at(156),
            t_cols: u32_at(160),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BackendError {
    PublicData,
    Target,
    Proof,
}

pub trait PouwV2Backend: Send + Sync {
    fn verify(&self, header: &PouwHeader, bound_nbits: u32, public_data: &[u8], zk_proof: &[u8]) -> Result<(), BackendError>;
}

pub struct PouwV2Work<B> {
    backend: B,
}

impl<B: PouwV2Backend> PouwV2Work<B> {
    pub fn new(backend: B) -> Self {
        Self { backend }
    }
}

impl<B: PouwV2Backend> WorkVerifier for PouwV2Work<B> {
    fn verify_bound(&self, header: &Header, cert: &Certificate, bound: Target) -> Result<(), WorkError> {
        let (public_data, zk_proof) = split_certificate(cert)?;
        if statement_commitment(cert.version, public_data) != header.statement_commitment {
            return Err(WorkError::Statement);
        }
        let pd = PublicData::parse(public_data)?;
        check_profile(&pd)?;
        self.backend.verify(&pouw_header(header), target_to_compact(bound), public_data, zk_proof).map_err(|e| match e {
            BackendError::PublicData => WorkError::PublicData("rejected by verifier"),
            BackendError::Target => WorkError::Target,
            BackendError::Proof => WorkError::Proof,
        })
    }
}

pub fn check_profile(pd: &PublicData) -> Result<(), WorkError> {
    if pd.mma_type != 0 {
        return Err(WorkError::PublicData("mma type must be int7"));
    }
    if pd.moe != [0u8; 32] {
        return Err(WorkError::PublicData("moe not allowed"));
    }
    if pd.rank < MIN_RANK {
        return Err(WorkError::PublicData("rank below minimum"));
    }
    Ok(())
}

pub const MIN_RANK: u16 = 64;

pub mod plain;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod plain_tests;
