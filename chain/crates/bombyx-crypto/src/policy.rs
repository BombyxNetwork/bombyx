use bombyx_primitives::{Hash32, Hash48, TaggedHasher, domain, tagged_hash32};

use crate::mldsa::{self, MlDsaError, PUBLIC_KEY_LEN, PublicKey, Signature};

pub const POLICY_V1: u8 = 0x01;
pub const ALG_ML_DSA_87: u8 = 0x01;
pub const POLICY_V1_LEN: usize = 2 + PUBLIC_KEY_LEN;
pub const POLICY_V2: u8 = 0x02;
pub const MAX_KEYS: usize = 7;
pub const MAX_POLICY_LEN: usize = 4 + MAX_KEYS * PUBLIC_KEY_LEN;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Address(pub Hash32);

impl From<Address> for [u8; 32] {
    fn from(a: Address) -> Self {
        a.0.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("empty policy")]
    Empty,
    #[error("unknown policy version {0}")]
    UnknownVersion(u8),
    #[error("unknown signature algorithm {0}")]
    UnknownAlgorithm(u8),
    #[error("policy length {got}, expected {expected}")]
    Length { got: usize, expected: usize },
    #[error("threshold policy: {0}")]
    Threshold(&'static str),
    #[error("spend witness: {0}")]
    Witness(&'static str),
    #[error("off-chain authorizations accept single-key policies only")]
    NotSingleKey,
    #[error(transparent)]
    Key(#[from] MlDsaError),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Threshold {
    m: u8,
    keys: Vec<PublicKey>,
}

impl Threshold {
    pub fn new(m: u8, mut keys: Vec<PublicKey>) -> Result<Self, PolicyError> {
        keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        Self::checked(m, keys)
    }

    fn checked(m: u8, keys: Vec<PublicKey>) -> Result<Self, PolicyError> {
        if !(2..=MAX_KEYS).contains(&keys.len()) {
            return Err(PolicyError::Threshold("n must be 2..=7"));
        }
        if m == 0 || usize::from(m) > keys.len() {
            return Err(PolicyError::Threshold("m must be 1..=n"));
        }
        if keys.windows(2).any(|w| w[0].as_bytes() >= w[1].as_bytes()) {
            return Err(PolicyError::Threshold("keys must be strictly increasing (no duplicates)"));
        }
        Ok(Self { m, keys })
    }

    pub fn m(&self) -> u8 {
        self.m
    }

    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SpendPolicy {
    MlDsa87(PublicKey),
    Threshold(Threshold),
}

pub fn multisig_commitment(pk: &PublicKey) -> Hash48 {
    let mut h = TaggedHasher::new(domain::MULTISIG_COMMIT);
    h.update(&[ALG_ML_DSA_87]).update(pk.as_bytes());
    h.finalize()
}

impl SpendPolicy {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::MlDsa87(pk) => {
                let mut v = Vec::with_capacity(POLICY_V1_LEN);
                v.push(POLICY_V1);
                v.push(ALG_ML_DSA_87);
                v.extend_from_slice(pk.as_bytes());
                v
            }
            Self::Threshold(t) => {
                let mut v = Vec::with_capacity(4 + t.keys.len() * PUBLIC_KEY_LEN);
                #[allow(clippy::cast_possible_truncation)]
                v.extend_from_slice(&[POLICY_V2, t.m, t.keys.len() as u8, ALG_ML_DSA_87]);
                for k in &t.keys {
                    v.extend_from_slice(k.as_bytes());
                }
                v
            }
        }
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, PolicyError> {
        let (&ver, rest) = b.split_first().ok_or(PolicyError::Empty)?;
        match ver {
            POLICY_V1 => Self::v1(b, rest),
            POLICY_V2 => Self::v2(b),
            _ => Err(PolicyError::UnknownVersion(ver)),
        }
    }

    fn v2(b: &[u8]) -> Result<Self, PolicyError> {
        let &[_, m, n, alg, ..] = b else {
            return Err(PolicyError::Length { got: b.len(), expected: 4 });
        };
        if alg != ALG_ML_DSA_87 {
            return Err(PolicyError::UnknownAlgorithm(alg));
        }
        let n = usize::from(n);
        if !(2..=MAX_KEYS).contains(&n) {
            return Err(PolicyError::Threshold("n must be 2..=7"));
        }
        let expected = 4 + n * PUBLIC_KEY_LEN;
        if b.len() != expected {
            return Err(PolicyError::Length { got: b.len(), expected });
        }
        let keys = b[4..].chunks_exact(PUBLIC_KEY_LEN).map(PublicKey::from_bytes).collect::<Result<Vec<_>, _>>()?;
        Ok(Self::Threshold(Threshold::checked(m, keys)?))
    }

    fn v1(b: &[u8], rest: &[u8]) -> Result<Self, PolicyError> {
        let (&alg, key) = rest.split_first().ok_or(PolicyError::Empty)?;
        if alg != ALG_ML_DSA_87 {
            return Err(PolicyError::UnknownAlgorithm(alg));
        }
        if b.len() != POLICY_V1_LEN {
            return Err(PolicyError::Length { got: b.len(), expected: POLICY_V1_LEN });
        }
        Ok(Self::MlDsa87(PublicKey::from_bytes(key)?))
    }

    pub fn address(&self) -> Address {
        Address(tagged_hash32(domain::ADDRESS, &self.to_bytes()))
    }

    pub fn is_single_key(&self) -> bool {
        matches!(self, Self::MlDsa87(_))
    }

    pub fn authorizes(&self, msg: &Hash48, sig: &Signature) -> Result<bool, PolicyError> {
        match self {
            Self::MlDsa87(pk) => Ok(mldsa::verify(pk, msg, sig)?),
            Self::Threshold(_) => Err(PolicyError::NotSingleKey),
        }
    }

    pub fn authorizes_spend(&self, sighash: &Hash48, sigs: &[(u8, Signature)]) -> Result<bool, PolicyError> {
        match self {
            Self::MlDsa87(pk) => match sigs {
                [(0, sig)] => Ok(mldsa::verify(pk, sighash, sig)?),
                _ => Err(PolicyError::Witness("single-key policy takes exactly one signature at index 0")),
            },
            Self::Threshold(t) => {
                if sigs.len() != usize::from(t.m) {
                    return Err(PolicyError::Witness("signature count must equal m"));
                }
                if sigs.windows(2).any(|w| w[0].0 >= w[1].0) {
                    return Err(PolicyError::Witness("key indices must be strictly increasing"));
                }
                for (i, sig) in sigs {
                    let pk = t.keys.get(usize::from(*i)).ok_or(PolicyError::Witness("key index out of range"))?;
                    if !mldsa::verify(pk, sighash, sig)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
        }
    }
}
