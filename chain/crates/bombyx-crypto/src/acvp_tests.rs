use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa65, SigningKey};

use crate::mldsa::{self, MlDsaError};
use crate::{Keypair, PublicKey, SEED_LEN, Signature};

fn field(name: &str) -> Vec<u8> {
    let line = include_str!("acvp_mldsa65.txt")
        .lines()
        .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(' ')))
        .unwrap_or_else(|| panic!("missing {name}"));
    hex::decode(line).unwrap()
}

#[test]
#[allow(deprecated)]
fn acvp_keygen() {
    let seed: [u8; SEED_LEN] = field("keygen.seed").try_into().unwrap();
    assert_eq!(Keypair::from_seed(&seed).public_key().as_bytes().as_slice(), field("keygen.pk"));
    let sk = SigningKey::<MlDsa65>::from_seed(&seed.into()).expanded_key().to_expanded();
    assert_eq!(sk.as_slice(), field("keygen.sk"));
}

#[test]
#[allow(deprecated)]
fn acvp_siggen_deterministic_external_pure() {
    let sk_bytes = ExpandedSigningKeyBytes::<MlDsa65>::try_from(field("siggen.sk").as_slice()).unwrap();
    let esk = ExpandedSigningKey::<MlDsa65>::from_expanded(&sk_bytes);
    let (msg, ctx, want) = (field("siggen.message"), field("siggen.context"), field("siggen.signature"));
    assert_eq!(esk.verifying_key().encode().as_slice(), field("siggen.pk"));
    assert_eq!(esk.sign_deterministic(&msg, &ctx).unwrap().encode().as_slice(), want);

    let pk = PublicKey::from_bytes(&field("siggen.pk")).unwrap();
    let sig = Signature::from_bytes(&want).unwrap();
    assert_eq!(mldsa::verify_raw(&pk, &msg, &ctx, &sig), Ok(true));
    assert_eq!(mldsa::verify_raw(&pk, &msg, mldsa::CONTEXT, &sig), Ok(false));
}

#[test]
fn acvp_sigver_rejects() {
    let case = |tc: u32| {
        let f = |n: &str| field(&format!("sigver{tc}.{n}"));
        let pk = PublicKey::from_bytes(&f("pk")).unwrap();
        let sig = Signature::from_bytes(&f("signature")).unwrap();
        mldsa::verify_raw(&pk, &f("message"), &f("context"), &sig)
    };
    assert_eq!(case(33), Ok(false));
    assert!(matches!(case(35), Ok(false) | Err(MlDsaError::SignatureEncoding)), "{:?}", case(35));
}
