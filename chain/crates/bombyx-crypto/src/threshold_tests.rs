use bombyx_primitives::{Hash48, domain, tagged_hash};

use crate::policy::{MAX_POLICY_LEN, POLICY_V1_LEN, POLICY_V2};
use crate::{Keypair, PolicyError, PublicKey, SEED_LEN, Signature, SpendPolicy, Threshold, PUBLIC_KEY_LEN};

fn kp(i: u8) -> Keypair {
    Keypair::from_seed(&[i; SEED_LEN])
}
fn pk(i: u8) -> PublicKey {
    kp(i).public_key().clone()
}
fn m() -> Hash48 {
    tagged_hash(domain::SIGHASH, b"multisig spend")
}
fn two_of_three() -> (SpendPolicy, Vec<Keypair>) {
    let t = Threshold::new(2, vec![pk(1), pk(2), pk(3)]).unwrap();
    let ks = t.keys().iter().map(|k| (1..=3).map(kp).find(|x| x.public_key() == k).unwrap()).collect();
    (SpendPolicy::Threshold(t), ks)
}
fn sig(k: &Keypair) -> Signature {
    k.sign(&m()).unwrap()
}

#[test]
fn encoding_roundtrip_layout_and_address_space() {
    let (p, _) = two_of_three();
    let b = p.to_bytes();
    assert_eq!(b.len(), 4 + 3 * PUBLIC_KEY_LEN);
    assert_eq!(&b[..4], &[POLICY_V2, 2, 3, 3]);
    assert_eq!(SpendPolicy::from_bytes(&b).unwrap(), p);
    let q = SpendPolicy::Threshold(Threshold::new(2, vec![pk(3), pk(1), pk(2)]).unwrap());
    assert_eq!(p.address(), q.address());
    let r = SpendPolicy::Threshold(Threshold::new(3, vec![pk(1), pk(2), pk(3)]).unwrap());
    assert_ne!(p.address(), r.address());
    assert_ne!(p.address(), SpendPolicy::MlDsa65(pk(1)).address());
    let seven = SpendPolicy::Threshold(Threshold::new(7, (1..=7).map(pk).collect()).unwrap());
    assert_eq!(seven.to_bytes().len(), MAX_POLICY_LEN);
}

#[test]
fn constructor_and_decoder_reject_bad_parameters() {
    let th = |m, ks: Vec<u8>| Threshold::new(m, ks.into_iter().map(pk).collect());
    assert!(matches!(th(1, vec![1]), Err(PolicyError::Threshold(_))), "n = 1");
    assert!(matches!(th(1, (1..=8).collect()), Err(PolicyError::Threshold(_))), "n = 8");
    assert!(matches!(th(0, vec![1, 2]), Err(PolicyError::Threshold(_))), "m = 0");
    assert!(matches!(th(3, vec![1, 2]), Err(PolicyError::Threshold(_))), "m > n");
    assert!(matches!(th(1, vec![1, 1]), Err(PolicyError::Threshold(_))), "duplicate key");

    let (p, _) = two_of_three();
    let good = p.to_bytes();
    let dec = |b: &[u8]| SpendPolicy::from_bytes(b);
    let mut swapped = good[..4].to_vec();
    swapped.extend_from_slice(&good[4 + PUBLIC_KEY_LEN..4 + 2 * PUBLIC_KEY_LEN]);
    swapped.extend_from_slice(&good[4..4 + PUBLIC_KEY_LEN]);
    swapped.extend_from_slice(&good[4 + 2 * PUBLIC_KEY_LEN..]);
    assert!(matches!(dec(&swapped), Err(PolicyError::Threshold(_))), "unsorted");
    let mut dup = good.clone();
    dup.copy_within(4..4 + PUBLIC_KEY_LEN, 4 + PUBLIC_KEY_LEN);
    assert!(matches!(dec(&dup), Err(PolicyError::Threshold(_))), "duplicate");
    for (at, v, what) in [(1usize, 0u8, "m = 0"), (1, 4, "m > n"), (2, 1, "n = 1"), (2, 8, "n = 8")] {
        let mut b = good.clone();
        b[at] = v;
        assert!(dec(&b).is_err(), "{what}");
    }
    let mut b = good.clone();
    b[3] = 2;
    assert_eq!(dec(&b), Err(PolicyError::UnknownAlgorithm(2)));
    assert!(matches!(dec(&good[..good.len() - 1]), Err(PolicyError::Length { .. })));
    let mut long = good.clone();
    long.push(0);
    assert!(matches!(dec(&long), Err(PolicyError::Length { .. })));
    assert!(matches!(dec(&[POLICY_V2, 2, 3]), Err(PolicyError::Length { .. })));
    let mut b = good.clone();
    b[2] = 2;
    assert!(matches!(dec(&b), Err(PolicyError::Length { .. })));
    assert!(good.len() > POLICY_V1_LEN, "v2 policy cannot fit a v1-sized field");
}

#[test]
fn m_of_n_spend_rules() {
    let (p, k) = two_of_three();
    let ok = |s: &[(u8, Signature)]| p.authorizes_spend(&m(), s);
    assert_eq!(ok(&[(0, sig(&k[0])), (1, sig(&k[1]))]), Ok(true));
    assert_eq!(ok(&[(0, sig(&k[0])), (2, sig(&k[2]))]), Ok(true));
    assert_eq!(ok(&[(1, sig(&k[1])), (2, sig(&k[2]))]), Ok(true));
    assert!(matches!(ok(&[(0, sig(&k[0]))]), Err(PolicyError::Witness(_))));
    assert!(matches!(ok(&[(0, sig(&k[0])), (1, sig(&k[1])), (2, sig(&k[2]))]), Err(PolicyError::Witness(_))));
    assert!(matches!(ok(&[]), Err(PolicyError::Witness(_))));
    assert!(matches!(ok(&[(0, sig(&k[0])), (0, sig(&k[0]))]), Err(PolicyError::Witness(_))));
    assert!(matches!(ok(&[(1, sig(&k[1])), (0, sig(&k[0]))]), Err(PolicyError::Witness(_))));
    assert!(matches!(ok(&[(0, sig(&k[0])), (3, sig(&k[2]))]), Err(PolicyError::Witness(_))));
    assert_eq!(ok(&[(0, sig(&k[1])), (1, sig(&k[0]))]), Ok(false));
    assert_eq!(ok(&[(0, sig(&k[0])), (1, sig(&kp(9)))]), Ok(false));
    let other = k[1].sign(&tagged_hash(domain::SIGHASH, b"other")).unwrap();
    assert_eq!(ok(&[(0, sig(&k[0])), (1, other)]), Ok(false));
}

#[test]
fn single_key_spend_and_authorization_scope() {
    let k = kp(5);
    let p = SpendPolicy::MlDsa65(k.public_key().clone());
    assert_eq!(p.authorizes_spend(&m(), &[(0, sig(&k))]), Ok(true));
    assert!(matches!(p.authorizes_spend(&m(), &[(1, sig(&k))]), Err(PolicyError::Witness(_))));
    assert!(matches!(p.authorizes_spend(&m(), &[(0, sig(&k)), (0, sig(&k))]), Err(PolicyError::Witness(_))));
    assert!(p.is_single_key());
    let (t, ks) = two_of_three();
    assert!(!t.is_single_key());
    assert_eq!(t.authorizes(&m(), &sig(&ks[0])), Err(PolicyError::NotSingleKey));
}
