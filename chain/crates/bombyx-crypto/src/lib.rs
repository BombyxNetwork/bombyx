#![cfg_attr(test, allow(clippy::unwrap_used, clippy::cast_possible_truncation))]

pub mod addr_text;
pub mod mldsa;
pub mod policy;
pub mod vote;

#[cfg(test)]
mod acvp_tests;
#[cfg(test)]
mod threshold_tests;

pub use addr_text::NetClass;
pub use mldsa::{Keypair, MlDsaError, PUBLIC_KEY_LEN, PublicKey, SEED_LEN, SIGNATURE_LEN, Signature};
pub use vote::{VOTE_PUBLIC_KEY_LEN, VOTE_SIGNATURE_LEN, VoteKeypair, VotePublicKey, VoteSignature, verify_vote};
pub use policy::{Address, MAX_KEYS, PolicyError, SpendPolicy, Threshold, multisig_commitment};

#[cfg(test)]
mod tests {
    use super::*;
    use bombyx_primitives::{domain, tagged_hash};

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; SEED_LEN])
    }

    fn msg(s: &[u8]) -> bombyx_primitives::Hash48 {
        tagged_hash(domain::SIGHASH, s)
    }

    #[test]
    fn sizes_match_fips204() {
        let k = kp(1);
        assert_eq!(k.public_key().as_bytes().len(), 1_952);
        assert_eq!(k.sign(&msg(b"m")).unwrap().as_bytes().len(), 3_309);
    }

    #[test]
    fn sign_verify_and_reject() {
        let (a, b) = (kp(1), kp(2));
        let m = msg(b"hello");
        let sig = a.sign(&m).unwrap();
        assert_eq!(mldsa::verify(a.public_key(), &m, &sig), Ok(true));
        assert_eq!(mldsa::verify(b.public_key(), &m, &sig), Ok(false));
        assert_eq!(mldsa::verify(a.public_key(), &msg(b"other"), &sig), Ok(false));
    }

    #[test]
    fn deterministic_keys_and_signatures() {
        assert_eq!(kp(9).public_key(), kp(9).public_key());
        let m = msg(b"x");
        assert_eq!(kp(9).sign_deterministic(&m).unwrap(), kp(9).sign_deterministic(&m).unwrap());
    }

    #[test]
    fn hedged_signatures_differ_and_verify() {
        let k = kp(9);
        let m = msg(b"x");
        let (s1, s2) = (k.sign(&m).unwrap(), k.sign(&m).unwrap());
        assert_ne!(s1, s2);
        assert_ne!(s1, k.sign_deterministic(&m).unwrap());
        assert_eq!(mldsa::verify(k.public_key(), &m, &s1), Ok(true));
        assert_eq!(mldsa::verify(k.public_key(), &m, &s2), Ok(true));
    }

    #[test]
    fn hedged_matches_fips204_external_form() {
        use ml_dsa::{MlDsa65, SigningKey};
        let seed = [11u8; SEED_LEN];
        let m = msg(b"fips204");
        let lib = SigningKey::<MlDsa65>::from_seed(&seed.into())
            .expanded_key()
            .sign_deterministic(m.as_bytes(), mldsa::CONTEXT)
            .unwrap();
        let ours = Keypair::from_seed(&seed).sign_deterministic(&m).unwrap();
        assert_eq!(ours.as_bytes().as_slice(), lib.encode().as_slice());
    }

    #[test]
    fn bit_flips_never_verify() {
        let k = kp(3);
        let m = msg(b"flip");
        let sig = k.sign(&m).unwrap();
        for pos in [0usize, 63, 64, 1000, 3000, SIGNATURE_LEN - 1] {
            let mut raw = *sig.as_bytes();
            raw[pos] ^= 0x01;
            let s2 = Signature::from_bytes(&raw).unwrap();
            assert_ne!(mldsa::verify(k.public_key(), &m, &s2), Ok(true), "pos {pos}");
        }
    }

    #[test]
    fn malformed_hint_rejected_as_encoding_error() {
        let k = kp(4);
        let m = msg(b"hint");
        let mut raw = *k.sign(&m).unwrap().as_bytes();
        raw[SIGNATURE_LEN - 1] = 255;
        let s2 = Signature::from_bytes(&raw).unwrap();
        assert_eq!(mldsa::verify(k.public_key(), &m, &s2), Err(MlDsaError::SignatureEncoding));
    }

    #[test]
    fn length_checks() {
        assert!(matches!(PublicKey::from_bytes(&[0u8; 1951]), Err(MlDsaError::PublicKeyLength(1951))));
        assert!(matches!(Signature::from_bytes(&[0u8; 3310]), Err(MlDsaError::SignatureLength(3310))));
    }

    #[test]
    fn policy_roundtrip_and_strictness() {
        let p = SpendPolicy::MlDsa65(kp(5).public_key().clone());
        let bytes = p.to_bytes();
        assert_eq!(bytes.len(), policy::POLICY_V1_LEN);
        assert_eq!(SpendPolicy::from_bytes(&bytes).unwrap(), p);

        let mut bad = bytes.clone();
        bad[0] = 3;
        assert_eq!(SpendPolicy::from_bytes(&bad), Err(PolicyError::UnknownVersion(3)));
        let mut bad = bytes.clone();
        bad[1] = 0x02;
        assert_eq!(SpendPolicy::from_bytes(&bad), Err(PolicyError::UnknownAlgorithm(2)));
        bad[1] = 0x01;
        assert_eq!(SpendPolicy::from_bytes(&bad), Err(PolicyError::UnknownAlgorithm(1)));
        assert_eq!(bytes[1], policy::ALG_ML_DSA_65);
        assert_eq!(policy::ALG_ML_DSA_65, 3);
        let mut long = bytes.clone();
        long.push(0);
        assert!(matches!(SpendPolicy::from_bytes(&long), Err(PolicyError::Length { .. })));
        assert_eq!(SpendPolicy::from_bytes(&[]), Err(PolicyError::Empty));
    }

    #[test]
    fn addresses_distinct_and_bound_to_policy() {
        let a = SpendPolicy::MlDsa65(kp(6).public_key().clone()).address();
        let b = SpendPolicy::MlDsa65(kp(7).public_key().clone()).address();
        assert_ne!(a, b);
        assert_ne!(a.0, bombyx_primitives::tagged_hash32(domain::ADDRESS, kp(6).public_key().as_bytes()));
    }

    #[test]
    fn policy_authorizes() {
        let k = kp(8);
        let p = SpendPolicy::MlDsa65(k.public_key().clone());
        let m = msg(b"spend");
        assert_eq!(p.authorizes(&m, &k.sign(&m).unwrap()), Ok(true));
        assert_eq!(p.authorizes(&msg(b"x"), &k.sign(&m).unwrap()), Ok(false));
    }
}
