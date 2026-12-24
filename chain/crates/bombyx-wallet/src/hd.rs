use bombyx_crypto::{Keypair, SEED_LEN, VoteKeypair};
use bombyx_primitives::{TaggedHasher, domain};
use zeroize::{Zeroize, Zeroizing};

use crate::Result;

pub const ENTROPY_LEN: usize = 32;
pub const MNEMONIC_WORDS: usize = 24;
pub const BIP39_SEED_LEN: usize = 64;

pub const ALG_ML_DSA_65: u16 = 0x0003;
pub const ALG_ML_DSA_44: u16 = 0x0002;

pub use bombyx_crypto::NetClass;

pub fn new_entropy() -> Result<Zeroizing<[u8; ENTROPY_LEN]>> {
    let mut e = Zeroizing::new([0u8; ENTROPY_LEN]);
    getrandom::fill(e.as_mut()).map_err(|e| format!("system rng: {e}"))?;
    Ok(e)
}

pub fn mnemonic_of(entropy: &[u8; ENTROPY_LEN]) -> Zeroizing<String> {
    #[allow(clippy::expect_used)]
    let m = bip39::Mnemonic::from_entropy(entropy).expect("32-byte entropy is valid BIP39");
    Zeroizing::new(m.to_string())
}

pub fn parse_mnemonic(words: &str) -> Result<Zeroizing<[u8; ENTROPY_LEN]>> {
    let joined = Zeroizing::new(words.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase());
    let n = joined.split(' ').filter(|w| !w.is_empty()).count();
    if n != MNEMONIC_WORDS {
        return Err(format!("mnemonic must be {MNEMONIC_WORDS} words, got {n}"));
    }
    let m = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &joined)
        .map_err(|e| format!("invalid mnemonic: {e}"))?;
    let (bytes, len) = m.to_entropy_array();
    let mut out = Zeroizing::new([0u8; ENTROPY_LEN]);
    if len != ENTROPY_LEN {
        return Err(format!("mnemonic entropy must be {ENTROPY_LEN} bytes"));
    }
    out.copy_from_slice(&bytes[..ENTROPY_LEN]);
    let mut bytes = bytes;
    bytes.zeroize();
    Ok(out)
}

pub struct MasterSeed(Zeroizing<[u8; BIP39_SEED_LEN]>);

impl MasterSeed {
    pub fn from_entropy(entropy: &[u8; ENTROPY_LEN], passphrase: &str) -> Self {
        #[allow(clippy::expect_used)]
        let m = bip39::Mnemonic::from_entropy(entropy).expect("32-byte entropy is valid BIP39");
        Self(Zeroizing::new(m.to_seed(passphrase)))
    }

    pub fn from_bytes(b: &[u8; BIP39_SEED_LEN]) -> Self {
        Self(Zeroizing::new(*b))
    }

    pub fn as_bytes(&self) -> &[u8; BIP39_SEED_LEN] {
        &self.0
    }

    pub fn key_seed(&self, net: NetClass, account: u32, index: u32) -> Zeroizing<[u8; SEED_LEN]> {
        self.seed_for(ALG_ML_DSA_65, net, account, index)
    }

    pub fn vote_seed(&self, net: NetClass, account: u32, index: u32) -> Zeroizing<[u8; SEED_LEN]> {
        self.seed_for(ALG_ML_DSA_44, net, account, index)
    }

    pub fn vote_keypair(&self, net: NetClass, account: u32, index: u32) -> VoteKeypair {
        VoteKeypair::from_seed(&self.vote_seed(net, account, index))
    }

    fn seed_for(&self, alg: u16, net: NetClass, account: u32, index: u32) -> Zeroizing<[u8; SEED_LEN]> {
        let mut h = TaggedHasher::new(domain::WALLET_KEY);
        h.update(self.0.as_ref())
            .update(&alg.to_le_bytes())
            .update(&net.code().to_le_bytes())
            .update(&account.to_le_bytes())
            .update(&index.to_le_bytes());
        let mut d = h.finalize();
        let mut out = Zeroizing::new([0u8; SEED_LEN]);
        out.copy_from_slice(&d.0[..SEED_LEN]);
        d.0.zeroize();
        out
    }

    pub fn keypair(&self, net: NetClass, account: u32, index: u32) -> Keypair {
        Keypair::from_seed(&self.key_seed(net, account, index))
    }

    pub fn dev() -> Self {
        Self::from_entropy(&bombyx_primitives::tagged_hash32(DEV_DOMAIN, b"devnet").0, "")
    }
}

pub const DEV_DOMAIN: &[u8] = b"bombyx/reel/v1/accounts";
pub const DEV_ACCOUNTS: u32 = 10;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::address_of;

    #[test]
    fn bip39_official_vectors() {
        let cases: [([u8; 32], &str, &str); 2] = [
            (
                [0u8; 32],
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
                "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8",
            ),
            (
                [0x7f; 32],
                "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
                "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a4021b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87",
            ),
        ];
        for (e, words, seed) in cases {
            assert_eq!(mnemonic_of(&e).as_str(), words);
            assert_eq!(*parse_mnemonic(words).unwrap(), e);
            assert_eq!(hex::encode(MasterSeed::from_entropy(&e, "TREZOR").as_bytes()), seed);
        }
    }

    #[test]
    fn mnemonic_parsing_is_strict() {
        let good = mnemonic_of(&[0x7f; 32]);
        let messy = format!("  {}\n", good.to_uppercase().replace(' ', "   "));
        assert_eq!(*parse_mnemonic(&messy).unwrap(), [0x7f; 32]);
        let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(parse_mnemonic(twelve).unwrap_err().contains("24 words"));
        let bad = good.replacen("title", "abandon", 1);
        assert!(parse_mnemonic(&bad).unwrap_err().contains("invalid"));
        let bad = good.replacen("legal", "bombyx", 1);
        assert!(parse_mnemonic(&bad).is_err());
    }

    #[test]
    fn net_class_mapping() {
        assert_eq!(NetClass::of("bombyx-devnet").unwrap(), NetClass::Dev);
        assert_eq!(NetClass::of("bombyx-devnet-pouw").unwrap(), NetClass::Dev);
        assert_eq!(NetClass::of("bombyx-testnet").unwrap(), NetClass::Test);
        assert_eq!(NetClass::of("bombyx-mainnet").unwrap(), NetClass::Main);
        assert!(NetClass::of("bombyx-devnetx").is_err());
        assert!(NetClass::of("other").is_err());
        for c in [NetClass::Main, NetClass::Test, NetClass::Dev] {
            assert_eq!(NetClass::from_code(c.code()).unwrap(), c);
        }
        assert!(NetClass::from_code(3).is_err());
    }

    #[test]
    fn derivation_vector() {
        let s = MasterSeed::from_entropy(&[0x7f; 32], "TREZOR");
        let ks = |n, a, i| hex::encode(*s.key_seed(n, a, i));
        assert_eq!(ks(NetClass::Dev, 0, 0), "02bcf8191459040ac2c8d83c687f1f14c4bcc6ceef36a0f5fb26e5a379175840");
        assert_eq!(ks(NetClass::Dev, 0, 1), "15d0ad9f7bbc43f0b45a2f1115cfad8fc740818fe92445dcad99195a7da2a122");
        assert_eq!(ks(NetClass::Dev, 1, 0), "d98f4be1246bc1707fde515a276c35a64c27598b7bc38f342551cc4aac6d4fcb");
        assert_eq!(ks(NetClass::Main, 0, 0), "29b1d49d67a98ae2278716cadff9f41d15597abc81d49dcbe85f5936df59ec06");
        assert_eq!(address_of(&s.keypair(NetClass::Dev, 0, 0)).0.to_string(), "fe30d1281bfc73c8da37880a4f3b2db7b8b68291e40bd98c3da52cebd6cc1029");
        let vs = |n, a, i| hex::encode(*s.vote_seed(n, a, i));
        assert_eq!(vs(NetClass::Dev, 0, 0), "df42de452c3a0d452f6ac414d7cdfd46f08a5cf6fddb66b41c796f5e9a38fd28");
        assert_eq!(vs(NetClass::Dev, 0, 1), "5485aa083e64d1865371b402fd546f1c19ba75715676a01b7a73bfff881a81fb");
        assert_eq!(vs(NetClass::Main, 0, 0), "a41a16533e254d0a1bba663c5cb26ce4e511bf470c04c035c0cf0f26d31812f3");
        assert_eq!(s.vote_keypair(NetClass::Dev, 0, 0).public_key().key_id().to_string(), "6dc3840c24cc5615163eee2855a9cdfeeee95cd45b07435a5cce31624b4b42b4f06144ec1d6cde347b727531279c003e");
    }

    #[test]
    fn derivation_separates_every_path_component() {
        let s = MasterSeed::from_entropy(&[1; 32], "");
        let base = *s.key_seed(NetClass::Dev, 0, 0);
        assert_ne!(base, *s.key_seed(NetClass::Test, 0, 0));
        assert_ne!(base, *s.key_seed(NetClass::Dev, 1, 0));
        assert_ne!(base, *s.key_seed(NetClass::Dev, 0, 1));
        assert_ne!(base, *MasterSeed::from_entropy(&[1; 32], "p").key_seed(NetClass::Dev, 0, 0));
        assert_ne!(*s.key_seed(NetClass::Dev, 1, 2), *s.key_seed(NetClass::Dev, 2, 1));
        assert_ne!(base, *s.vote_seed(NetClass::Dev, 0, 0));
    }
}
