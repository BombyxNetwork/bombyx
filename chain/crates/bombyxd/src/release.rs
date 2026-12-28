use std::path::{Path, PathBuf};

use bombyx_crypto::mldsa::{PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN, Signature, verify as mldsa_verify};
use bombyx_primitives::{Hash48, tagged_hash};
use bombyx_wallet::load_key;
use clap::Subcommand;

use crate::Result;

pub const RELEASE_DOMAIN: &[u8] = b"bombyx/v1/release-manifest";

#[derive(Subcommand)]
pub enum ReleaseCmd {
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        deterministic: bool,
        #[arg(long)]
        force: bool,
    },
    Verify {
        #[arg(long)]
        pubkey: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        sig: PathBuf,
    },
}

pub fn release_digest(bytes: &[u8]) -> Hash48 {
    tagged_hash(RELEASE_DOMAIN, bytes)
}

fn parse_pubkey(arg: &str) -> Result<PublicKey> {
    let trimmed = arg.trim();
    let hex_str = if trimmed.len() == PUBLIC_KEY_LEN * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        trimmed.to_string()
    } else {
        std::fs::read_to_string(trimmed)
            .map_err(|e| format!("read pubkey {trimmed}: {e}"))?
            .trim()
            .to_string()
    };
    let raw = hex::decode(&hex_str).map_err(|e| format!("decode pubkey hex: {e}"))?;
    PublicKey::from_bytes(&raw).map_err(|e| format!("invalid pubkey: {e}"))
}

fn parse_signature(path: &Path) -> Result<Signature> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read signature {}: {e}", path.display()))?;
    let raw = hex::decode(text.trim()).map_err(|e| format!("decode signature hex: {e}"))?;
    if raw.len() != SIGNATURE_LEN {
        return Err(format!("signature must be {SIGNATURE_LEN} bytes, got {}", raw.len()));
    }
    Signature::from_bytes(&raw).map_err(|e| format!("invalid signature: {e}"))
}

pub fn sign_file(key_path: &Path, file: &Path, out: &Path, deterministic: bool, force: bool) -> Result<Hash48> {
    if out.exists() && !force {
        return Err(format!("{} already exists; pass --force to overwrite", out.display()));
    }
    let kp = load_key(key_path)?;
    let bytes = std::fs::read(file).map_err(|e| format!("read {}: {e}", file.display()))?;
    let digest = release_digest(&bytes);
    let sig = if deterministic {
        kp.sign_deterministic(&digest)
    } else {
        kp.sign(&digest)
    }
    .map_err(|e| format!("sign failed: {e}"))?;
    std::fs::write(out, format!("{}\n", hex::encode(sig.as_bytes())))
        .map_err(|e| format!("write {}: {e}", out.display()))?;
    Ok(digest)
}

pub fn verify_file(pubkey_arg: &str, file: &Path, sig_path: &Path) -> Result<Hash48> {
    let pk = parse_pubkey(pubkey_arg)?;
    let sig = parse_signature(sig_path)?;
    let bytes = std::fs::read(file).map_err(|e| format!("read {}: {e}", file.display()))?;
    let digest = release_digest(&bytes);
    match mldsa_verify(&pk, &digest, &sig) {
        Ok(true) => Ok(digest),
        Ok(false) => Err("signature verification failed".into()),
        Err(e) => Err(format!("signature verification error: {e}")),
    }
}

pub fn run(cmd: ReleaseCmd) -> Result<()> {
    match cmd {
        ReleaseCmd::Pubkey { key } => {
            let kp = load_key(&key)?;
            println!("{}", hex::encode(kp.public_key().as_bytes()));
            Ok(())
        }
        ReleaseCmd::Sign { key, file, out, deterministic, force } => {
            let digest = sign_file(&key, &file, &out, deterministic, force)?;
            println!("signed {} ({digest}) -> {}", file.display(), out.display());
            Ok(())
        }
        ReleaseCmd::Verify { pubkey, file, sig } => {
            let digest = verify_file(&pubkey, &file, &sig)?;
            println!("OK {digest}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bombyx_crypto::{Keypair, SEED_LEN};
    use bombyx_wallet::write_secret;

    fn temp_dir(name: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        let _ = getrandom::fill(&mut rnd);
        let dir = std::env::temp_dir().join(format!("bombyx-release-{name}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn sign_and_verify_roundtrip_inline_and_file_pubkey() {
        let dir = temp_dir("roundtrip");
        let seed = [0x42u8; SEED_LEN];
        let key_path = dir.join("release.key");
        write_secret(&key_path, &hex::encode(seed)).expect("write key");
        let pk_hex = hex::encode(Keypair::from_seed(&seed).public_key().as_bytes());
        let pk_path = dir.join("RELEASE_PUBKEY.hex");
        std::fs::write(&pk_path, format!("{pk_hex}\n")).expect("write pk");
        let manifest = dir.join("SHA256SUMS");
        std::fs::write(&manifest, b"deadbeef  bombyxd-0.6.0-x86_64-unknown-linux-gnu.tar.gz\n").expect("write manifest");
        let sig_path = dir.join("SHA256SUMS.sig");

        let d1 = sign_file(&key_path, &manifest, &sig_path, false, false).expect("sign");
        assert!(sign_file(&key_path, &manifest, &sig_path, false, false).is_err());

        let d2 = verify_file(&pk_hex, &manifest, &sig_path).expect("verify inline");
        let d3 = verify_file(pk_path.to_str().expect("utf8"), &manifest, &sig_path).expect("verify file");
        assert_eq!(d1, d2);
        assert_eq!(d1, d3);

        let sig_det1 = dir.join("det1.sig");
        let sig_det2 = dir.join("det2.sig");
        sign_file(&key_path, &manifest, &sig_det1, true, false).expect("det1");
        sign_file(&key_path, &manifest, &sig_det2, true, false).expect("det2");
        assert_eq!(std::fs::read(&sig_det1).expect("r1"), std::fs::read(&sig_det2).expect("r2"));
        verify_file(&pk_hex, &manifest, &sig_det1).expect("verify det");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_manifest_wrong_key_and_corrupt_sig_rejected() {
        let dir = temp_dir("reject");
        let seed1 = [0x11u8; SEED_LEN];
        let seed2 = [0x22u8; SEED_LEN];
        let key_path = dir.join("k1.key");
        write_secret(&key_path, &hex::encode(seed1)).expect("write key");
        let pk1 = hex::encode(Keypair::from_seed(&seed1).public_key().as_bytes());
        let pk2 = hex::encode(Keypair::from_seed(&seed2).public_key().as_bytes());
        let manifest = dir.join("SHA256SUMS");
        std::fs::write(&manifest, b"aaaa  a.tar.gz\n").expect("write");
        let sig_path = dir.join("SHA256SUMS.sig");
        sign_file(&key_path, &manifest, &sig_path, true, false).expect("sign");

        assert!(verify_file(&pk2, &manifest, &sig_path).is_err());

        std::fs::write(&manifest, b"aaab  a.tar.gz\n").expect("tamper");
        assert!(verify_file(&pk1, &manifest, &sig_path).is_err());
        std::fs::write(&manifest, b"aaaa  a.tar.gz\n").expect("restore");

        let mut raw = hex::decode(std::fs::read_to_string(&sig_path).expect("r").trim()).expect("hex");
        raw[10] ^= 0x01;
        let bad_sig = dir.join("bad.sig");
        std::fs::write(&bad_sig, hex::encode(&raw)).expect("w");
        assert!(verify_file(&pk1, &manifest, &bad_sig).is_err());

        let short_sig = dir.join("short.sig");
        std::fs::write(&short_sig, "deadbeef").expect("w");
        assert!(verify_file(&pk1, &manifest, &short_sig).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
