use bombyx_primitives::{Hash48, domain, tagged_hash};
use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature as MlSig, SigningKey, VerifyingKey};

use crate::mldsa::MlDsaError;

pub const VOTE_PUBLIC_KEY_LEN: usize = 1_312;
pub const VOTE_SIGNATURE_LEN: usize = 2_420;
pub const VOTE_CONTEXT: &[u8] = b"bombyx/v1/ml-dsa-44";

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct VotePublicKey(Box<[u8; VOTE_PUBLIC_KEY_LEN]>);

impl VotePublicKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self, MlDsaError> {
        let arr: [u8; VOTE_PUBLIC_KEY_LEN] =
            b.try_into().map_err(|_| MlDsaError::PublicKeyLength(b.len()))?;
        let enc = EncodedVerifyingKey::<MlDsa44>::try_from(&arr[..])
            .map_err(|_| MlDsaError::PublicKeyLength(b.len()))?;
        if VerifyingKey::<MlDsa44>::decode(&enc).encode().as_slice() != arr.as_slice() {
            return Err(MlDsaError::PublicKeyEncoding);
        }
        Ok(Self(Box::new(arr)))
    }

    pub fn as_bytes(&self) -> &[u8; VOTE_PUBLIC_KEY_LEN] {
        &self.0
    }

    pub fn key_id(&self) -> Hash48 {
        tagged_hash(domain::VOTE_KEY, self.0.as_slice())
    }
}

impl core::fmt::Debug for VotePublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "VotePublicKey(")?;
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "…)")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct VoteSignature(Box<[u8; VOTE_SIGNATURE_LEN]>);

impl VoteSignature {
    pub fn from_bytes(b: &[u8]) -> Result<Self, MlDsaError> {
        let arr: [u8; VOTE_SIGNATURE_LEN] =
            b.try_into().map_err(|_| MlDsaError::SignatureLength(b.len()))?;
        Ok(Self(Box::new(arr)))
    }

    pub fn as_bytes(&self) -> &[u8; VOTE_SIGNATURE_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for VoteSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "VoteSignature({VOTE_SIGNATURE_LEN} bytes)")
    }
}

pub struct VoteKeypair {
    sk: SigningKey<MlDsa44>,
    pk: VotePublicKey,
}

impl VoteKeypair {
    pub fn from_seed(seed: &[u8; crate::SEED_LEN]) -> Self {
        let sk = SigningKey::<MlDsa44>::from_seed(&(*seed).into());
        let enc = sk.expanded_key().verifying_key().encode();
        let mut arr = [0u8; VOTE_PUBLIC_KEY_LEN];
        arr.copy_from_slice(enc.as_slice());
        Self { sk, pk: VotePublicKey(Box::new(arr)) }
    }

    pub fn public_key(&self) -> &VotePublicKey {
        &self.pk
    }

    pub fn sign(&self, msg: &Hash48) -> Result<VoteSignature, MlDsaError> {
        let mut rnd = [0u8; 32];
        getrandom::fill(&mut rnd).map_err(|_| MlDsaError::SigningFailed)?;
        Ok(self.sign_with_rnd(msg, &rnd))
    }

    pub fn sign_deterministic(&self, msg: &Hash48) -> VoteSignature {
        self.sign_with_rnd(msg, &[0u8; 32])
    }

    fn sign_with_rnd(&self, msg: &Hash48, rnd: &[u8; 32]) -> VoteSignature {
        const _: () = assert!(VOTE_CONTEXT.len() <= 255);
        #[allow(clippy::cast_possible_truncation)]
        let ctx_len = [VOTE_CONTEXT.len() as u8];
        let sig = self
            .sk
            .expanded_key()
            .sign_internal(&[&[0u8], &ctx_len, VOTE_CONTEXT, msg.as_bytes()], &(*rnd).into());
        let mut arr = [0u8; VOTE_SIGNATURE_LEN];
        arr.copy_from_slice(sig.encode().as_slice());
        VoteSignature(Box::new(arr))
    }
}

pub fn verify_vote(pk: &VotePublicKey, msg: &Hash48, sig: &VoteSignature) -> Result<bool, MlDsaError> {
    let decoded = MlSig::<MlDsa44>::try_from(&sig.0[..]).map_err(|_| MlDsaError::SignatureEncoding)?;
    if decoded.encode().as_slice() != sig.0.as_slice() {
        return Err(MlDsaError::SignatureEncoding);
    }
    let enc = EncodedVerifyingKey::<MlDsa44>::try_from(&pk.0[..])
        .map_err(|_| MlDsaError::PublicKeyLength(pk.0.len()))?;
    Ok(VerifyingKey::<MlDsa44>::decode(&enc).verify_with_context(msg.as_bytes(), VOTE_CONTEXT, &decoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(s: &[u8]) -> Hash48 {
        tagged_hash(domain::VOTE, s)
    }

    #[test]
    fn sizes_and_roundtrip() {
        let k = VoteKeypair::from_seed(&[7; 32]);
        let m = msg(b"v");
        let s = k.sign(&m).unwrap();
        assert_eq!(s.as_bytes().len(), VOTE_SIGNATURE_LEN);
        assert_eq!(VotePublicKey::from_bytes(k.public_key().as_bytes()).unwrap(), *k.public_key());
        assert!(verify_vote(k.public_key(), &m, &s).unwrap());
        assert!(!verify_vote(k.public_key(), &msg(b"w"), &s).unwrap());
        let other = VoteKeypair::from_seed(&[8; 32]);
        assert!(!verify_vote(other.public_key(), &m, &s).unwrap());
        assert_ne!(k.sign(&m).unwrap(), s);
    }

    #[test]
    fn rejects_bad_lengths_and_encodings() {
        assert_eq!(VotePublicKey::from_bytes(&[0; 10]), Err(MlDsaError::PublicKeyLength(10)));
        assert_eq!(VoteSignature::from_bytes(&[0; crate::SIGNATURE_LEN]), Err(MlDsaError::SignatureLength(crate::SIGNATURE_LEN)));
        let k = VoteKeypair::from_seed(&[7; 32]);
        let m = msg(b"v");
        let mut b = *k.sign_deterministic(&m).as_bytes();
        b[VOTE_SIGNATURE_LEN - 1] = 0xff;
        let bad = VoteSignature::from_bytes(&b).unwrap();
        assert_eq!(verify_vote(k.public_key(), &m, &bad), Err(MlDsaError::SignatureEncoding));
    }

    #[test]
    fn canonical_vector() {
        let k = VoteKeypair::from_seed(&[7; 32]);
        let s = k.sign_deterministic(&tagged_hash(domain::VOTE, b"vector"));
        assert_eq!(k.public_key().key_id().to_string(), "8793474834b88dac4ff575179275a13b881a98ceba1d7b8f36ccefc057964615138cc74883a211b9d9833783d5fca621");
        assert_eq!(tagged_hash(domain::VOTE, s.as_bytes()).to_string(), "8481d3335931d4c45cda569efc32090826b973f1269c05fbbce4705d7d7414508a557f4aa5641de9fe30d96de9a46b6c");
    }

    #[test]
    fn context_separates_from_spend_keys() {
        let k = VoteKeypair::from_seed(&[7; 32]);
        let m = msg(b"v");
        let lib = SigningKey::<MlDsa44>::from_seed(&[7u8; 32].into());
        let s = lib.expanded_key().sign_deterministic(m.as_bytes(), crate::mldsa::CONTEXT).unwrap();
        let foreign = VoteSignature::from_bytes(s.encode().as_slice()).unwrap();
        assert!(!verify_vote(k.public_key(), &m, &foreign).unwrap());
        let ours = lib.expanded_key().sign_deterministic(m.as_bytes(), VOTE_CONTEXT).unwrap();
        assert_eq!(ours.encode().as_slice(), k.sign_deterministic(&m).as_bytes());
    }
}

