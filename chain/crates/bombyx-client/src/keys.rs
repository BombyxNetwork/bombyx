use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use bombyx_wallet::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const KEY_PREFIX: &str = "bx-";
const MAX_LABEL: usize = 64;

static SPEND_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_spend: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
}

impl KeyScope {
    pub fn is_unrestricted(&self) -> bool {
        self.expires_at.is_none() && self.max_spend.is_none() && self.models.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub hash: [u8; 32],
    pub created: u64,
    pub label: String,
    pub scope: KeyScope,
}

fn path(dir: &Path) -> PathBuf {
    dir.join("api-keys")
}

fn spend_path(dir: &Path) -> PathBuf {
    dir.join("api-key-spend.json")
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
            let mut it = l.splitn(4, ' ');
            let (h, c, label, extra) = (
                it.next().unwrap_or(""),
                it.next().unwrap_or(""),
                it.next().unwrap_or(""),
                it.next().unwrap_or(""),
            );
            let hash = hex::decode(h).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or("api-keys: bad hash")?;
            let scope = if extra.trim().is_empty() {
                KeyScope::default()
            } else {
                serde_json::from_str(extra.trim()).map_err(|e| format!("api-keys: bad scope: {e}"))?
            };
            Ok(KeyEntry { hash, created: c.parse().map_err(|_| "api-keys: bad time")?, label: label.to_string(), scope })
        })
        .collect()
}

fn write_private(target: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(p) = target.parent() {
        std::fs::create_dir_all(p).map_err(|e| format!("create {}: {e}", p.display()))?;
    }
    let tmp = target.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(bytes).and_then(|()| f.sync_all()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, target).map_err(|e| format!("write {}: {e}", target.display()))
}

fn store(dir: &Path, keys: &[KeyEntry]) -> Result<()> {
    let mut text = String::new();
    for k in keys {
        if k.scope.is_unrestricted() {
            text.push_str(&format!("{} {} {}\n", hex::encode(k.hash), k.created, k.label));
        } else {
            let scope_json = serde_json::to_string(&k.scope).map_err(|e| e.to_string())?;
            text.push_str(&format!("{} {} {} {}\n", hex::encode(k.hash), k.created, k.label, scope_json));
        }
    }
    write_private(&path(dir), text.as_bytes())
}

pub fn create(dir: &Path, label: &str, now: u64) -> Result<String> {
    create_scoped(dir, label, now, KeyScope::default())
}

pub fn create_scoped(dir: &Path, label: &str, now: u64, scope: KeyScope) -> Result<String> {
    if label.is_empty() || label.len() > MAX_LABEL || !label.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("label must be 1..={MAX_LABEL} printable ASCII characters without spaces"));
    }
    if scope.expires_at.is_some_and(|exp| exp <= now) {
        return Err("expires_at must be in the future".into());
    }
    let mut keys = load(dir)?;
    if keys.iter().any(|k| k.label == label) {
        return Err(format!("a key labelled {label:?} already exists"));
    }
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| format!("random: {e}"))?;
    let token = format!("{KEY_PREFIX}{}", hex::encode(raw));
    keys.push(KeyEntry { hash: digest(&token), created: now, label: label.to_string(), scope });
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

pub fn authenticate(keys: &[KeyEntry], token: &str, now: u64) -> Option<KeyEntry> {
    let d = digest(token);
    let mut matched: Option<KeyEntry> = None;
    for k in keys {
        let diff = k.hash.iter().zip(d.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff == 0 {
            matched = Some(k.clone());
        }
    }
    matched.filter(|k| k.scope.expires_at.is_none_or(|exp| now < exp))
}

pub fn check(keys: &[KeyEntry], token: &str) -> bool {
    authenticate(keys, token, 0).is_some()
}

pub fn check_model(key: &KeyEntry, model: &str) -> Result<()> {
    if !key.scope.models.is_empty() && !key.scope.models.iter().any(|m| m == model) {
        return Err(format!("scope denied: API key {:?} is not authorized for model {:?}", key.label, model));
    }
    Ok(())
}

pub fn reserve_spend(dir: &Path, key: &KeyEntry, model: &str, quote_atoms: u64) -> Result<()> {
    check_model(key, model)?;
    let Some(cap) = key.scope.max_spend else {
        return Ok(());
    };
    let _g = SPEND_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let p = spend_path(dir);
    let mut map: BTreeMap<String, u64> = match std::fs::read_to_string(&p) {
        Ok(t) => serde_json::from_str(&t).map_err(|e| format!("read api-key-spend: {e}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
        Err(e) => return Err(format!("read api-key-spend: {e}")),
    };
    let k = hex::encode(key.hash);
    let used = map.get(&k).copied().unwrap_or(0);
    let next = used.checked_add(quote_atoms).ok_or_else(|| "scope denied: API key spend overflow".to_string())?;
    if next > cap {
        return Err(format!("scope denied: API key {:?} spend limit exceeded ({used} + {quote_atoms} > {cap} atoms)", key.label));
    }
    map.insert(k, next);
    let bytes = serde_json::to_vec(&map).map_err(|e| e.to_string())?;
    write_private(&p, &bytes)
}

pub fn release_spend(dir: &Path, key: &KeyEntry, quote_atoms: u64) -> Result<()> {
    if key.scope.max_spend.is_none() || quote_atoms == 0 {
        return Ok(());
    }
    let _g = SPEND_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let p = spend_path(dir);
    let mut map: BTreeMap<String, u64> = match std::fs::read_to_string(&p) {
        Ok(t) => serde_json::from_str(&t).map_err(|e| format!("read api-key-spend: {e}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read api-key-spend: {e}")),
    };
    let k = hex::encode(key.hash);
    if let Some(used) = map.get_mut(&k) {
        *used = used.saturating_sub(quote_atoms);
    }
    let bytes = serde_json::to_vec(&map).map_err(|e| e.to_string())?;
    write_private(&p, &bytes)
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

    #[test]
    fn scoped_session_key_enforces_expiry_models_and_spend() {
        let dir = std::env::temp_dir().join(format!("bombyx-client-scoped-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let scope = KeyScope { expires_at: Some(200), max_spend: Some(1_000), models: vec!["qwen3.5-2b".into()] };
        let tok = create_scoped(&dir, "chat-sess", 100, scope).unwrap();
        let ks = load(&dir).unwrap();
        let k = authenticate(&ks, &tok, 150).unwrap();
        assert!(authenticate(&ks, &tok, 200).is_none(), "expired key must fail auth");
        assert!(reserve_spend(&dir, &k, "qwen3.5-4b", 100).unwrap_err().contains("not authorized for model"));
        reserve_spend(&dir, &k, "qwen3.5-2b", 600).unwrap();
        reserve_spend(&dir, &k, "qwen3.5-2b", 400).unwrap();
        assert!(reserve_spend(&dir, &k, "qwen3.5-2b", 1).unwrap_err().contains("spend limit exceeded"));
        release_spend(&dir, &k, 400).unwrap();
        reserve_spend(&dir, &k, "qwen3.5-2b", 400).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
