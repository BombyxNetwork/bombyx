use bombyx_primitives::{Hash48, TaggedHasher, Target, domain, round_to_compact};
#[cfg(feature = "dev-work")]
use bombyx_primitives::meets_target;

use crate::header::Header;

pub const MAX_CERTIFICATE_BYTES: usize = 232 * 1024;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Certificate {
    pub version: u16,
    pub proof: Vec<u8>,
}

impl Certificate {
    pub fn hash(&self) -> Hash48 {
        let mut h = TaggedHasher::new(domain::CERTIFICATE);
        h.update(&self.version.to_le_bytes()).update(&self.proof);
        h.finalize()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkError {
    #[error("unsupported certificate version {0}")]
    Version(u16),
    #[error("malformed certificate")]
    Malformed,
    #[error("statement commitment does not match certificate")]
    Statement,
    #[error("committed public data invalid: {0}")]
    PublicData(&'static str),
    #[error("work does not meet target")]
    Target,
    #[error("proof does not verify")]
    Proof,
    #[error("invalid share target")]
    ShareTarget,
}

impl WorkError {
    pub fn is_certificate_only(&self) -> bool {
        matches!(self, Self::Version(_) | Self::Malformed | Self::Statement | Self::Proof)
    }
}

pub trait WorkVerifier: Send + Sync {
    fn verify_bound(&self, header: &Header, cert: &Certificate, bound: Target) -> Result<(), WorkError>;

    fn verify(&self, header: &Header, cert: &Certificate) -> Result<(), WorkError> {
        self.verify_bound(header, cert, header.target)
    }

    fn verify_share(&self, header: &Header, cert: &Certificate, share_target: Target) -> Result<(), WorkError> {
        check_share_target(header.target, share_target)?;
        self.verify_bound(header, cert, share_target)
    }
}

pub fn check_share_target(block_target: Target, share_target: Target) -> Result<(), WorkError> {
    if share_target.is_zero() || share_target < block_target || round_to_compact(share_target) != share_target {
        return Err(WorkError::ShareTarget);
    }
    Ok(())
}

#[cfg(feature = "dev-work")]
pub struct DevHashWork;

#[cfg(feature = "dev-work")]
impl DevHashWork {
    pub const CERT_VERSION: u16 = 0xDE00;

    pub fn statement(challenge: &Hash48, nonce: u64) -> Hash48 {
        let mut h = TaggedHasher::new(domain::DEV_WORK);
        h.update(challenge.as_bytes()).update(&nonce.to_le_bytes());
        h.finalize()
    }

    fn work_value(statement: &Hash48) -> [u8; 32] {
        let mut v = [0u8; 32];
        v.copy_from_slice(&statement.as_bytes()[..32]);
        v
    }

    pub fn mine(header: &mut Header, start_nonce: u64, max_tries: u64) -> Option<Certificate> {
        let bound = header.target;
        Self::mine_bound(header, bound, start_nonce, max_tries)
    }

    pub fn mine_bound(header: &mut Header, bound: Target, start_nonce: u64, max_tries: u64) -> Option<Certificate> {
        let challenge = header.challenge();
        (start_nonce..start_nonce.saturating_add(max_tries)).find_map(|nonce| {
            let st = Self::statement(&challenge, nonce);
            meets_target(&Self::work_value(&st), bound).then(|| {
                header.statement_commitment = st;
                Certificate { version: Self::CERT_VERSION, proof: nonce.to_le_bytes().to_vec() }
            })
        })
    }
}

#[cfg(feature = "dev-work")]
impl WorkVerifier for DevHashWork {
    fn verify_bound(&self, header: &Header, cert: &Certificate, bound: Target) -> Result<(), WorkError> {
        if cert.version != Self::CERT_VERSION {
            return Err(WorkError::Version(cert.version));
        }
        let nonce = u64::from_le_bytes(cert.proof.as_slice().try_into().map_err(|_| WorkError::Malformed)?);
        let st = Self::statement(&header.challenge(), nonce);
        if st != header.statement_commitment {
            return Err(WorkError::Statement);
        }
        if !meets_target(&Self::work_value(&st), bound) {
            return Err(WorkError::Target);
        }
        Ok(())
    }
}
