use bombyx_primitives::Hash48;
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature as MlSig, SigningKey, VerifyingKey};

pub const PUBLIC_KEY_LEN: usize = 2_592;
pub const SIGNATURE_LEN: usize = 4_627;
pub const SEED_LEN: usize = 32;

pub const CONTEXT: &[u8] = b"bombyx/v1/ml-dsa-87";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MlDsaError {
    #[error("public key must be {PUBLIC_KEY_LEN} bytes, got {0}")]
    PublicKeyLength(usize),
    #[error("signature must be {SIGNATURE_LEN} bytes, got {0}")]
    SignatureLength(usize),
    #[error("signature encoding is malformed or non-canonical")]
    SignatureEncoding,
    #[error("public key encoding is non-canonical")]
    PublicKeyEncoding,
    #[error("signing failed")]
    SigningFailed,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(Box<[u8; PUBLIC_KEY_LEN]>);

impl PublicKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self, MlDsaError> {
        let arr: [u8; PUBLIC_KEY_LEN] =
            b.try_into().map_err(|_| MlDsaError::PublicKeyLength(b.len()))?;
        let enc = EncodedVerifyingKey::<MlDsa87>::try_from(&arr[..])
            .map_err(|_| MlDsaError::PublicKeyLength(b.len()))?;
        if VerifyingKey::<MlDsa87>::decode(&enc).encode().as_slice() != arr.as_slice() {
            return Err(MlDsaError::PublicKeyEncoding);
        }
        Ok(Self(Box::new(arr)))
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PublicKey(")?;
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "…)")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Box<[u8; SIGNATURE_LEN]>);

impl Signature {
    pub fn from_bytes(b: &[u8]) -> Result<Self, MlDsaError> {
        let arr: [u8; SIGNATURE_LEN] =
            b.try_into().map_err(|_| MlDsaError::SignatureLength(b.len()))?;
        Ok(Self(Box::new(arr)))
    }

    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Signature({} bytes)", SIGNATURE_LEN)
    }
}

pub struct Keypair {
    sk: SigningKey<MlDsa87>,
    pk: PublicKey,
}

impl Keypair {
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let sk = SigningKey::<MlDsa87>::from_seed(&(*seed).into());
        let enc = sk.expanded_key().verifying_key().encode();
        let mut arr = [0u8; PUBLIC_KEY_LEN];
        arr.copy_from_slice(enc.as_slice());
        Self { sk, pk: PublicKey(Box::new(arr)) }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    pub fn sign(&self, msg: &Hash48) -> Result<Signature, MlDsaError> {
        let mut rnd = [0u8; 32];
        getrandom::fill(&mut rnd).map_err(|_| MlDsaError::SigningFailed)?;
        Ok(self.sign_with_rnd(msg, &rnd))
    }

    pub fn sign_deterministic(&self, msg: &Hash48) -> Result<Signature, MlDsaError> {
        Ok(self.sign_with_rnd(msg, &[0u8; 32]))
    }

    fn sign_with_rnd(&self, msg: &Hash48, rnd: &[u8; 32]) -> Signature {
        const _: () = assert!(CONTEXT.len() <= 255);
        #[allow(clippy::cast_possible_truncation)]
        let ctx_len = [CONTEXT.len() as u8];
        let sig = self
            .sk
            .expanded_key()
            .sign_internal(&[&[0u8], &ctx_len, CONTEXT, msg.as_bytes()], &(*rnd).into());
        let mut arr = [0u8; SIGNATURE_LEN];
        arr.copy_from_slice(sig.encode().as_slice());
        Signature(Box::new(arr))
    }
}

pub fn verify(pk: &PublicKey, msg: &Hash48, sig: &Signature) -> Result<bool, MlDsaError> {
    verify_raw(pk, msg.as_bytes(), CONTEXT, sig)
}

pub(crate) fn verify_raw(pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool, MlDsaError> {
    let decoded = MlSig::<MlDsa87>::try_from(&sig.0[..]).map_err(|_| MlDsaError::SignatureEncoding)?;
    if decoded.encode().as_slice() != sig.0.as_slice() {
        return Err(MlDsaError::SignatureEncoding);
    }
    let enc = EncodedVerifyingKey::<MlDsa87>::try_from(&pk.0[..])
        .map_err(|_| MlDsaError::PublicKeyLength(pk.0.len()))?;
    let vk = VerifyingKey::<MlDsa87>::decode(&enc);
    Ok(vk.verify_with_context(msg, ctx, &decoded))
}
