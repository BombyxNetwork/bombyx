use std::path::{Path, PathBuf};

use bombyx_wallet::Result;
use sha2::{Digest, Sha256};

pub const KEY_PREFIX: &str = "bx-";
const MAX_LABEL: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub hash: [u8; 32],
    pub created: u64,
    pub label: String,
}

fn path(dir: &Path) -> PathBuf {
    dir.join("api-keys")
}

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub fn load(dir: &Path) -> Result<Vec<KeyEntry>> {
    let text = match std::fs::read_to_string(path(dir)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read api-keys: {e}")),
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let mut it = l.splitn(3, ' ');
            let (h, c, label) = (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""));
            let hash = hex::decode(h).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or("api-keys: bad hash")?;
            Ok(KeyEntry { hash, created: c.parse().map_err(|_| "api-keys: bad time")?, label: label.to_string() })
        })
        .collect()
}

fn store(dir: &Path, keys: &[KeyEntry]) -> Result<()> {
    use std::io::Write;
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let text: String = keys.iter().map(|k| format!("{} {} {}\n", hex::encode(k.hash), k.created, k.label)).collect();
    let tmp = path(dir).with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(text.as_bytes()).and_then(|()| f.sync_all()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path(dir)).map_err(|e| format!("write api-keys: {e}"))
}

pub fn create(dir: &Path, label: &str, now: u64) -> Result<String> {
    if label.is_empty() || label.len() > MAX_LABEL || !label.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("label must be 1..={MAX_LABEL} printable ASCII characters without spaces"));
    }
    let mut keys = load(dir)?;
    if keys.iter().any(|k| k.label == label) {
        return Err(format!("a key labelled {label:?} already exists"));
    }
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| format!("random: {e}"))?;
    let token = format!("{KEY_PREFIX}{}", hex::encode(raw));
    keys.push(KeyEntry { hash: digest(&token), created: now, label: label.to_string() });
    store(dir, &keys)?;
    Ok(token)
}

pub fn revoke(dir: &Path, label: &str) -> Result<bool> {
    let mut keys = load(dir)?;
    let n = keys.len();
    keys.retain(|k| k.label != label);
    if keys.len() == n {
        return Ok(false);
    }
    store(dir, &keys)?;
    Ok(true)
}

pub fn check(keys: &[KeyEntry], token: &str) -> bool {
    let d = digest(token);
    let mut ok = false;
    for k in keys {
        let diff = k.hash.iter().zip(d.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b));
        ok |= diff == 0;
    }
    ok
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn create_check_revoke() {
        let dir = std::env::temp_dir().join(format!("bombyx-client-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = create(&dir, "app", 1).unwrap();
        let b = create(&dir, "cli", 2).unwrap();
        assert!(a.starts_with(KEY_PREFIX) && a.len() == 3 + 64);
        assert!(create(&dir, "app", 3).unwrap_err().contains("already"));
        assert!(create(&dir, "has space", 3).is_err());
        let ks = load(&dir).unwrap();
        assert!(check(&ks, &a) && check(&ks, &b) && !check(&ks, "bx-00") && !check(&ks, ""));
        assert!(!std::fs::read_to_string(dir.join("api-keys")).unwrap().contains(&a[3..]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join("api-keys")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(revoke(&dir, "app").unwrap());
        assert!(!revoke(&dir, "app").unwrap());
        let ks = load(&dir).unwrap();
        assert!(!check(&ks, &a) && check(&ks, &b));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
