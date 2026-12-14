use std::path::Path;

use bombyx_crypto::{NetClass, SEED_LEN, VoteKeypair};
use bombyx_primitives::Hash48;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::Result;
use crate::hd::MasterSeed;
use crate::keystore::{KdfParams, Sealed, hex_fixed, json_net, json_obj, json_str, json_text, load_text, replace_file};

pub const FORMAT: &str = "bombyx-vote-keystore";
pub const VERSION: u64 = 1;
const AAD_TAG: &[u8] = b"bombyx-vote-keystore/v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteKeystore {
    pub net: NetClass,
    pub kdf: KdfParams,
    pub vote_key: Hash48,
    sealed: Sealed,
}

impl VoteKeystore {
    pub fn derive(seed: &MasterSeed, net: NetClass, account: u32, index: u32, password: &str, kdf: KdfParams) -> Result<Self> {
        Self::create(net, &seed.vote_seed(net, account, index), password, kdf)
    }

    pub fn create(net: NetClass, vote_seed: &[u8; SEED_LEN], password: &str, kdf: KdfParams) -> Result<Self> {
        let vote_key = VoteKeypair::from_seed(vote_seed).public_key().key_id();
        let sealed = Sealed::seal(AAD_TAG, vote_key.as_bytes(), net, kdf, password, vote_seed)?;
        Ok(Self { net, kdf, vote_key, sealed })
    }

    pub fn unlock(&self, password: &str) -> Result<VoteKeypair> {
        Ok(VoteKeypair::from_seed(&*self.open_seed(password)?))
    }

    pub fn rekey(&self, old: &str, new: &str, kdf: KdfParams) -> Result<Self> {
        Self::create(self.net, &*self.open_seed(old)?, new, kdf)
    }

    fn open_seed(&self, password: &str) -> Result<Zeroizing<[u8; SEED_LEN]>> {
        let buf = self.sealed.open(AAD_TAG, self.vote_key.as_bytes(), self.net, self.kdf, password)?;
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        if buf.len() != SEED_LEN {
            return Err("vote keystore: bad seed length".into());
        }
        seed.copy_from_slice(&buf);
        if VoteKeypair::from_seed(&seed).public_key().key_id() != self.vote_key {
            return Err("vote keystore: key does not match vote_key".into());
        }
        Ok(seed)
    }

    pub fn to_json(&self) -> String {
        let (kdf, cipher) = self.sealed.json(self.kdf);
        json_text(&json!({
            "format": FORMAT,
            "version": VERSION,
            "net": self.net.name(),
            "vote_key": hex::encode(self.vote_key.as_bytes()),
            "kdf": kdf,
            "cipher": cipher,
        }))
    }

    pub fn from_json(s: &str) -> Result<Self> {
        let v: Value = serde_json::from_str(s).map_err(|e| format!("vote keystore json: {e}"))?;
        let top = json_obj(&v, &["format", "version", "net", "vote_key", "kdf", "cipher"])?;
        if json_str(&top, "format")? != FORMAT || top["version"].as_u64() != Some(VERSION) {
            return Err("not a bombyx-vote-keystore v1 file".into());
        }
        let net = json_net(&top)?;
        let vote_key = Hash48(hex_fixed(&json_str(&top, "vote_key")?, "vote_key")?);
        let (kdf, sealed) = Sealed::parse(&top, SEED_LEN)?;
        Ok(Self { net, kdf, vote_key, sealed })
    }

    pub fn load(p: &Path) -> Result<Self> {
        Self::from_json(&load_text(p)?)
    }

    pub fn save_new(&self, p: &Path) -> Result<()> {
        crate::write_secret(p, &self.to_json())
    }

    pub fn save_replace(&self, p: &Path) -> Result<()> {
        replace_file(p, &self.to_json())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::keystore::{KDF_MIN, Keystore};

    const PW: &str = "vote password";

    fn seed() -> MasterSeed {
        MasterSeed::from_entropy(&[0x7f; 32], "TREZOR")
    }

    fn vks() -> VoteKeystore {
        VoteKeystore::derive(&seed(), NetClass::Dev, 0, 0, PW, KDF_MIN).unwrap()
    }

    #[test]
    fn roundtrip_matches_wallet_derivation() {
        let k = vks();
        let k2 = VoteKeystore::from_json(&k.to_json()).unwrap();
        assert_eq!(k, k2);
        let kp = k2.unlock(PW).unwrap();
        let direct = seed().vote_keypair(NetClass::Dev, 0, 0);
        assert_eq!(kp.public_key(), direct.public_key());
        assert_eq!(k.vote_key, direct.public_key().key_id());
        assert_ne!(VoteKeystore::derive(&seed(), NetClass::Dev, 0, 1, PW, KDF_MIN).unwrap().vote_key, k.vote_key);
        assert_ne!(vks().to_json(), k.to_json());
    }

    #[test]
    fn wrong_password_and_tamper_rejected() {
        let k = vks();
        assert!(k.unlock("wrong").is_err());
        let mut t = k.clone();
        t.sealed.ct[3] ^= 1;
        assert!(t.unlock(PW).is_err());
        let mut t = k.clone();
        t.vote_key.0[0] ^= 1;
        assert!(t.unlock(PW).is_err());
        let mut t = k.clone();
        t.net = NetClass::Main;
        assert!(t.unlock(PW).is_err());
        let mut t = k.clone();
        t.kdf.t = 2;
        assert!(t.unlock(PW).is_err());
        let mut t = k.clone();
        t.sealed.salt[0] ^= 1;
        assert!(t.unlock(PW).is_err());
        assert!(VoteKeystore::create(NetClass::Dev, &[1; 32], "", KDF_MIN).is_err());
    }

    #[test]
    fn strict_json_and_no_cross_loading() {
        let k = vks();
        let j: Value = serde_json::from_str(&k.to_json()).unwrap();
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v = j.clone();
            f(&mut v);
            VoteKeystore::from_json(&v.to_string())
        };
        assert!(with(&|_| {}).is_ok());
        assert!(with(&|v| v["extra"] = json!(1)).is_err());
        assert!(with(&|v| { v.as_object_mut().unwrap().remove("vote_key"); }).is_err());
        assert!(with(&|v| v["vote_key"] = json!("00")).is_err());
        assert!(with(&|v| v["kdf"]["m_kib"] = json!(1024)).unwrap_err().contains("out of range"));
        assert!(with(&|v| v["cipher"]["ct"] = json!("00".repeat(64))).is_err());
        assert!(with(&|v| v["format"] = json!("bombyx-keystore")).is_err());
        let wallet = Keystore::create(NetClass::Dev, &[0x7f; 32], "TREZOR", PW, KDF_MIN).unwrap();
        assert!(VoteKeystore::from_json(&wallet.to_json()).is_err());
        assert!(Keystore::from_json(&k.to_json()).is_err());
    }

    #[test]
    fn rekey_keeps_key() {
        let k = vks();
        let k2 = k.rekey(PW, "new", KDF_MIN).unwrap();
        assert_eq!(k2.vote_key, k.vote_key);
        assert!(k2.unlock(PW).is_err());
        assert_eq!(k2.unlock("new").unwrap().public_key().key_id(), k.vote_key);
        assert!(k.rekey("bad", "x", KDF_MIN).is_err());
    }

    #[test]
    fn files_are_private() {
        let dir = std::env::temp_dir().join(format!("bombyx-vks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("vote.json");
        let k = vks();
        k.save_new(&p).unwrap();
        assert!(k.save_new(&p).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let k2 = k.rekey(PW, "n2", KDF_MIN).unwrap();
        k2.save_replace(&p).unwrap();
        assert_eq!(VoteKeystore::load(&p).unwrap(), k2);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
