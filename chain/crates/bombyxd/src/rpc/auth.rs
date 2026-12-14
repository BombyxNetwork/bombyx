use std::path::{Path, PathBuf};

use base64::Engine as _;
use zeroize::Zeroizing;

use crate::Result;

pub const COOKIE_USER: &str = "__cookie__";

pub struct Credentials {
    expected: Zeroizing<Vec<u8>>,
    cookie: Option<PathBuf>,
}

impl Credentials {
    pub fn new(user: &str, password: &str) -> Result<Self> {
        if user.is_empty() || user.contains(':') || user == COOKIE_USER {
            return Err(format!("rpc user must be non-empty, without ':', and not {COOKIE_USER}"));
        }
        if password.is_empty() {
            return Err("rpc password must be non-empty".into());
        }
        Ok(Self::raw(user, password, None))
    }

    fn raw(user: &str, password: &str, cookie: Option<PathBuf>) -> Self {
        let mut v = Vec::with_capacity(user.len() + 1 + password.len());
        v.extend_from_slice(user.as_bytes());
        v.push(b':');
        v.extend_from_slice(password.as_bytes());
        Self { expected: Zeroizing::new(v), cookie }
    }

    pub fn from_password_file(user: &str, path: &Path) -> Result<Self> {
        let s = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("rpc password file {}: {e}", path.display()))?);
        let line = s.lines().next().unwrap_or("");
        Self::new(user, line)
    }

    pub fn cookie(path: &Path) -> Result<Self> {
        let mut r = Zeroizing::new([0u8; 32]);
        getrandom::fill(r.as_mut()).map_err(|e| format!("rpc cookie random: {e}"))?;
        let secret = Zeroizing::new(hex::encode(r.as_ref()));
        let body = Zeroizing::new(format!("{COOKIE_USER}:{}", secret.as_str()));
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("rpc cookie {}: {e}", path.display())),
        }
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(path).map_err(|e| format!("rpc cookie {}: {e}", path.display()))?;
        std::io::Write::write_all(&mut f, body.as_bytes()).map_err(|e| format!("rpc cookie {}: {e}", path.display()))?;
        Ok(Self::raw(COOKIE_USER, &secret, Some(path.to_path_buf())))
    }

    pub fn cookie_path(&self) -> Option<&Path> {
        self.cookie.as_deref()
    }

    pub fn remove_cookie(&self) {
        if let Some(p) = &self.cookie {
            let _ = std::fs::remove_file(p);
        }
    }

    pub fn check(&self, header: Option<&[u8]>) -> bool {
        let Some(v) = header.and_then(|h| h.strip_prefix(b"Basic ")) else {
            return false;
        };
        let Ok(got) = base64::engine::general_purpose::STANDARD.decode(v) else {
            return false;
        };
        let got = Zeroizing::new(got);
        ct_eq(&got, &self.expected)
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn basic(s: &str) -> Vec<u8> {
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(s)).into_bytes()
    }

    #[test]
    fn basic_auth_checks() {
        let c = Credentials::new("alice", "pw:with:colons").unwrap();
        assert!(c.check(Some(&basic("alice:pw:with:colons"))));
        for bad in ["alice:pw", "bob:pw:with:colons", "alice:pw:with:colonsX", ""] {
            assert!(!c.check(Some(&basic(bad))), "{bad}");
        }
        assert!(!c.check(None));
        assert!(!c.check(Some(b"Bearer abc")));
        assert!(!c.check(Some(b"Basic !!!")));
        assert!(Credentials::new("", "x").is_err());
        assert!(Credentials::new("a:b", "x").is_err());
        assert!(Credentials::new(COOKIE_USER, "x").is_err());
        assert!(Credentials::new("a", "").is_err());
    }

    #[test]
    fn cookie_file_is_private_and_matches() {
        let p = std::env::temp_dir().join(format!("bombyxd-cookie-{}", std::process::id()));
        let c = Credentials::cookie(&p).unwrap();
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(body.starts_with("__cookie__:") && body.len() == 11 + 64);
        assert!(c.check(Some(&basic(&body))));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let c2 = Credentials::cookie(&p).unwrap();
        assert!(!c2.check(Some(&basic(&body))));
        c2.remove_cookie();
        assert!(!p.exists());
    }
}
