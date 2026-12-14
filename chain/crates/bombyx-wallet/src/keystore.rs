use std::path::Path;

use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::Result;
use crate::hd::{BIP39_SEED_LEN, ENTROPY_LEN, MasterSeed, NetClass};

pub const FORMAT: &str = "bombyx-keystore";
pub const VERSION: u64 = 1;
const AAD_TAG: &[u8] = b"bombyx-keystore/v1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const PLAIN_LEN: usize = ENTROPY_LEN + BIP39_SEED_LEN;
const TAG_LEN: usize = 16;
const MAX_FILE_BYTES: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

pub const KDF_DEFAULT: KdfParams = KdfParams { m_kib: 256 * 1024, t: 3, p: 1 };
pub const KDF_MIN: KdfParams = KdfParams { m_kib: 64 * 1024, t: 1, p: 1 };
pub const KDF_MAX: KdfParams = KdfParams { m_kib: 4 * 1024 * 1024, t: 16, p: 16 };

impl KdfParams {
    fn check(&self) -> Result<()> {
        let ok = |v: u32, lo: u32, hi: u32| (lo..=hi).contains(&v);
        if ok(self.m_kib, KDF_MIN.m_kib, KDF_MAX.m_kib) && ok(self.t, KDF_MIN.t, KDF_MAX.t) && ok(self.p, KDF_MIN.p, KDF_MAX.p) {
            Ok(())
        } else {
            Err(format!("keystore kdf params out of range: {self:?}"))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sealed {
    pub(crate) salt: [u8; SALT_LEN],
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) ct: Vec<u8>,
}

pub(crate) type JsonObj = serde_json::Map<String, Value>;

impl Sealed {
    pub(crate) fn seal(aad_tag: &[u8], bound: &[u8], net: NetClass, kdf: KdfParams, password: &str, plain: &[u8]) -> Result<Self> {
        if password.is_empty() {
            return Err("keystore password must not be empty".into());
        }
        let salt = random::<SALT_LEN>()?;
        let nonce = random::<NONCE_LEN>()?;
        let key = derive_key(password, &salt, kdf)?;
        let mut ct = plain.to_vec();
        let tag = XChaCha20Poly1305::new(&(*key).into())
            .encrypt_inout_detached(&nonce.into(), &aad(aad_tag, bound, net, kdf, &salt), (&mut ct[..]).into())
            .map_err(|_| "encryption failed".to_string())?;
        ct.extend_from_slice(&tag);
        Ok(Self { salt, nonce, ct })
    }

    pub(crate) fn open(&self, aad_tag: &[u8], bound: &[u8], net: NetClass, kdf: KdfParams, password: &str) -> Result<Zeroizing<Vec<u8>>> {
        let n = self.ct.len().checked_sub(TAG_LEN).ok_or("keystore ciphertext too short")?;
        let key = derive_key(password, &self.salt, kdf)?;
        let mut buf = Zeroizing::new(self.ct[..n].to_vec());
        let tag = Tag::try_from(&self.ct[n..]).map_err(|_| "keystore tag".to_string())?;
        XChaCha20Poly1305::new(&(*key).into())
            .decrypt_inout_detached(&self.nonce.into(), &aad(aad_tag, bound, net, kdf, &self.salt), (&mut buf[..]).into(), &tag)
            .map_err(|_| "wrong password or corrupted keystore".to_string())?;
        Ok(buf)
    }

    pub(crate) fn json(&self, kdf: KdfParams) -> (Value, Value) {
        (
            json!({ "alg": "argon2id", "v": 19, "m_kib": kdf.m_kib, "t": kdf.t, "p": kdf.p, "salt": hex::encode(self.salt) }),
            json!({ "alg": "xchacha20poly1305", "nonce": hex::encode(self.nonce), "ct": hex::encode(&self.ct) }),
        )
    }

    pub(crate) fn parse(top: &JsonObj, plain_len: usize) -> Result<(KdfParams, Self)> {
        let k = json_obj(&top["kdf"], &["alg", "v", "m_kib", "t", "p", "salt"])?;
        if json_str(&k, "alg")? != "argon2id" || k["v"].as_u64() != Some(19) {
            return Err("keystore: kdf must be argon2id v19".into());
        }
        let kdf = KdfParams { m_kib: json_u32(&k, "m_kib")?, t: json_u32(&k, "t")?, p: json_u32(&k, "p")? };
        kdf.check()?;
        let c = json_obj(&top["cipher"], &["alg", "nonce", "ct"])?;
        if json_str(&c, "alg")? != "xchacha20poly1305" {
            return Err("keystore: cipher must be xchacha20poly1305".into());
        }
        let ct = hex::decode(json_str(&c, "ct")?).map_err(|e| format!("keystore ct: {e}"))?;
        if ct.len() != plain_len + TAG_LEN {
            return Err(format!("keystore ct: must be {} bytes", plain_len + TAG_LEN));
        }
        Ok((kdf, Self { salt: hex_fixed(&json_str(&k, "salt")?, "salt")?, nonce: hex_fixed(&json_str(&c, "nonce")?, "nonce")?, ct }))
    }
}

pub(crate) fn json_obj(v: &Value, keys: &[&str]) -> Result<JsonObj> {
    let o = v.as_object().ok_or("keystore: expected object")?;
    if o.len() != keys.len() || !keys.iter().all(|k| o.contains_key(*k)) {
        return Err(format!("keystore: fields must be exactly {keys:?}"));
    }
    Ok(o.clone())
}

pub(crate) fn json_str(o: &JsonObj, k: &str) -> Result<String> {
    o[k].as_str().map(str::to_owned).ok_or(format!("keystore: {k} must be a string"))
}

pub(crate) fn json_u32(o: &JsonObj, k: &str) -> Result<u32> {
    o[k].as_u64().and_then(|x| u32::try_from(x).ok()).ok_or(format!("keystore: {k} must be u32"))
}

pub(crate) fn hex_fixed<const N: usize>(s: &str, what: &str) -> Result<[u8; N]> {
    let b = hex::decode(s).map_err(|e| format!("keystore {what}: {e}"))?;
    b.try_into().map_err(|_| format!("keystore {what}: must be {N} bytes"))
}

pub(crate) fn json_net(o: &JsonObj) -> Result<NetClass> {
    match json_str(o, "net")?.as_str() {
        "main" => Ok(NetClass::Main),
        "test" => Ok(NetClass::Test),
        "dev" => Ok(NetClass::Dev),
        n => Err(format!("keystore: unknown net {n:?}")),
    }
}

pub(crate) fn json_text(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).unwrap_or_default();
    s.push('\n');
    s
}

pub(crate) fn load_text(p: &Path) -> Result<String> {
    let len = std::fs::metadata(p).map_err(|e| format!("read {}: {e}", p.display()))?.len();
    if len > MAX_FILE_BYTES {
        return Err(format!("{} is too large for a keystore", p.display()));
    }
    crate::read_file(p)
}

pub(crate) fn replace_file(p: &Path, text: &str) -> Result<()> {
    let tmp = p.with_extension(format!("tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    crate::write_secret(&tmp, text)?;
    std::fs::File::open(&tmp).and_then(|f| f.sync_all()).map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, p).map_err(|e| format!("replace {}: {e}", p.display()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keystore {
    pub net: NetClass,
    pub kdf: KdfParams,
    sealed: Sealed,
    pub next_index: u32,
}

pub struct Unlocked {
    pub entropy: Zeroizing<[u8; ENTROPY_LEN]>,
    pub seed: MasterSeed,
}

fn derive_key(password: &str, salt: &[u8; SALT_LEN], kdf: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    kdf.check()?;
    let params = argon2::Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|e| format!("argon2 params: {e}"))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut k = Zeroizing::new([0u8; 32]);
    a.hash_password_into(password.as_bytes(), salt, k.as_mut()).map_err(|e| format!("argon2: {e}"))?;
    Ok(k)
}

fn aad(tag: &[u8], bound: &[u8], net: NetClass, kdf: KdfParams, salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let mut a = tag.to_vec();
    for v in [net.code(), kdf.m_kib, kdf.t, kdf.p] {
        a.extend_from_slice(&v.to_le_bytes());
    }
    a.extend_from_slice(salt);
    a.extend_from_slice(bound);
    a
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| format!("system rng: {e}"))?;
    Ok(b)
}

impl Keystore {
    pub fn create(net: NetClass, entropy: &[u8; ENTROPY_LEN], bip39_passphrase: &str, password: &str, kdf: KdfParams) -> Result<Self> {
        let seed = MasterSeed::from_entropy(entropy, bip39_passphrase);
        Self::seal(net, entropy, &seed, password, kdf, 0)
    }

    fn seal(net: NetClass, entropy: &[u8; ENTROPY_LEN], seed: &MasterSeed, password: &str, kdf: KdfParams, next_index: u32) -> Result<Self> {
        let mut buf = Zeroizing::new([0u8; PLAIN_LEN]);
        buf[..ENTROPY_LEN].copy_from_slice(entropy);
        buf[ENTROPY_LEN..].copy_from_slice(seed.as_bytes());
        let sealed = Sealed::seal(AAD_TAG, &[], net, kdf, password, buf.as_ref())?;
        Ok(Self { net, kdf, sealed, next_index })
    }

    pub fn unlock(&self, password: &str) -> Result<Unlocked> {
        let buf = self.sealed.open(AAD_TAG, &[], self.net, self.kdf, password)?;
        let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
        entropy.copy_from_slice(&buf[..ENTROPY_LEN]);
        let mut s = Zeroizing::new([0u8; BIP39_SEED_LEN]);
        s.copy_from_slice(&buf[ENTROPY_LEN..]);
        Ok(Unlocked { entropy, seed: MasterSeed::from_bytes(&s) })
    }

    pub fn rekey(&self, old: &str, new: &str, kdf: KdfParams) -> Result<Self> {
        let u = self.unlock(old)?;
        Self::seal(self.net, &u.entropy, &u.seed, new, kdf, self.next_index)
    }

    pub fn to_json(&self) -> String {
        let (kdf, cipher) = self.sealed.json(self.kdf);
        json_text(&json!({
            "format": FORMAT,
            "version": VERSION,
            "net": self.net.name(),
            "kdf": kdf,
            "cipher": cipher,
            "next_index": self.next_index,
        }))
    }

    pub fn from_json(s: &str) -> Result<Self> {
        let v: Value = serde_json::from_str(s).map_err(|e| format!("keystore json: {e}"))?;
        let top = json_obj(&v, &["format", "version", "net", "kdf", "cipher", "next_index"])?;
        if json_str(&top, "format")? != FORMAT || top["version"].as_u64() != Some(VERSION) {
            return Err("not a bombyx-keystore v1 file".into());
        }
        let net = json_net(&top)?;
        let (kdf, sealed) = Sealed::parse(&top, PLAIN_LEN)?;
        Ok(Self { net, kdf, sealed, next_index: json_u32(&top, "next_index")? })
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

pub fn looks_like_keystore(s: &str) -> bool {
    s.trim_start().starts_with('{')
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const PW: &str = "correct horse battery staple";

    fn ks() -> Keystore {
        Keystore::create(NetClass::Dev, &[0x7f; 32], "TREZOR", PW, KDF_MIN).unwrap()
    }

    #[test]
    fn roundtrip_unlock_and_derive() {
        let k = ks();
        let k2 = Keystore::from_json(&k.to_json()).unwrap();
        assert_eq!(k, k2);
        let u = k2.unlock(PW).unwrap();
        assert_eq!(*u.entropy, [0x7f; 32]);
        assert_eq!(u.seed.as_bytes(), MasterSeed::from_entropy(&[0x7f; 32], "TREZOR").as_bytes());
        assert_ne!(ks().to_json(), k.to_json());
    }

    #[test]
    fn wrong_password_and_tamper_rejected() {
        let k = ks();
        assert!(k.unlock("wrong").is_err());
        let mut t = k.clone();
        t.sealed.ct[5] ^= 1;
        assert!(t.unlock(PW).is_err());
        let mut t = k.clone();
        t.sealed.ct[PLAIN_LEN] ^= 1;
        assert!(t.unlock(PW).is_err());
        let mut t = k.clone();
        t.sealed.nonce[0] ^= 1;
        assert!(t.unlock(PW).is_err());
        let mut t = k.clone();
        t.sealed.salt[0] ^= 1;
        assert!(t.unlock(PW).is_err());
        let mut t = k.clone();
        t.net = NetClass::Main;
        assert!(t.unlock(PW).is_err());
        let mut t = k.clone();
        t.kdf.t = 2;
        assert!(t.unlock(PW).is_err());
        let mut t = k.clone();
        t.next_index = 7;
        assert!(t.unlock(PW).is_ok());
    }

    #[test]
    fn kdf_bounds_and_strict_json() {
        let k = ks();
        let j: Value = serde_json::from_str(&k.to_json()).unwrap();
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v = j.clone();
            f(&mut v);
            Keystore::from_json(&v.to_string())
        };
        assert!(with(&|_| {}).is_ok());
        assert!(with(&|v| v["kdf"]["m_kib"] = json!(1024)).unwrap_err().contains("out of range"));
        assert!(with(&|v| v["kdf"]["m_kib"] = json!(u32::MAX)).unwrap_err().contains("out of range"));
        assert!(with(&|v| v["kdf"]["t"] = json!(0)).is_err());
        assert!(with(&|v| v["kdf"]["p"] = json!(64)).is_err());
        assert!(with(&|v| v["kdf"]["m_kib"] = json!(1u64 << 33)).is_err());
        assert!(with(&|v| v["extra"] = json!(1)).is_err());
        assert!(with(&|v| { v.as_object_mut().unwrap().remove("next_index"); }).is_err());
        assert!(with(&|v| v["kdf"]["alg"] = json!("scrypt")).is_err());
        assert!(with(&|v| v["cipher"]["alg"] = json!("aes-gcm")).is_err());
        assert!(with(&|v| v["version"] = json!(2)).is_err());
        assert!(with(&|v| v["net"] = json!("x")).is_err());
        assert!(with(&|v| v["cipher"]["nonce"] = json!("00")).is_err());
        assert!(with(&|v| v["kdf"]["salt"] = json!("zz")).is_err());
        assert!(Keystore::create(NetClass::Dev, &[1; 32], "", "", KDF_MIN).is_err());
        assert!(looks_like_keystore(&k.to_json()));
        assert!(!looks_like_keystore("00ff"));
    }

    #[test]
    fn rekey_keeps_secret_and_index() {
        let mut k = ks();
        k.next_index = 5;
        let k2 = k.rekey(PW, "new password", KDF_MIN).unwrap();
        assert!(k2.unlock(PW).is_err());
        let u = k2.unlock("new password").unwrap();
        assert_eq!(*u.entropy, [0x7f; 32]);
        assert_eq!(k2.next_index, 5);
        assert!(k.rekey("bad", "x", KDF_MIN).is_err());
    }

    #[test]
    fn files_are_private_and_replace_is_atomic() {
        let dir = std::env::temp_dir().join(format!("bombyx-ks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("w.json");
        let k = ks();
        k.save_new(&p).unwrap();
        assert!(k.save_new(&p).is_err(), "must not overwrite");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let mut k2 = Keystore::load(&p).unwrap();
        k2.next_index = 3;
        k2.save_replace(&p).unwrap();
        assert_eq!(Keystore::load(&p).unwrap().next_index, 3);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temp files left");
        std::fs::write(&p, vec![b' '; 5000]).unwrap();
        assert!(Keystore::load(&p).unwrap_err().contains("too large"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
