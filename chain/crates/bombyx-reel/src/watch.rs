//! Lightweight zero-dependency test watcher (`reel watch`, Foundry `forge test --watch` equivalent).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime};

use bombyx_wallet::Result;

use crate::config::Settings;
use crate::contract;

const SKIP_DIRS: &[&str] = &["target", ".git", ".reel", "node_modules"];

/// Captures `(relative_path -> modified_time)` for all `.rs` and `.toml` source files under `root`.
pub fn snapshot_mtimes(root: &Path) -> BTreeMap<PathBuf, SystemTime> {
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, SystemTime>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && !SKIP_DIRS.contains(&name)
            {
                walk(root, &path, out);
            }
        } else if ft.is_file()
            && let Some(ext) = path.extension().and_then(|e| e.to_str())
            && matches!(ext, "rs" | "toml")
            && let Ok(meta) = entry.metadata()
            && let Ok(mtime) = meta.modified()
        {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            out.insert(rel, mtime);
        }
    }
}

fn run_once(s: &Settings, verbosity: u8, match_test: Option<&str>, args: &[String]) {
    if let Err(e) = contract::build(&s.root) {
        eprintln!("[watch] build failed: {e}");
        return;
    }
    let mut cargo_args = Vec::new();
    if let Some(m) = match_test {
        cargo_args.push(m.to_string());
    }
    let has_nocapture = args.iter().any(|a| a == "--nocapture");
    cargo_args.extend(args.iter().cloned());
    if verbosity > 0 && !has_nocapture {
        cargo_args.push("--nocapture".to_string());
    }
    let mut cmd = contract::test_command(&s.root, &cargo_args);
    if verbosity > 0 {
        cmd.env("REEL_TRACE", verbosity.min(4).to_string());
    }
    match cmd
        .stdout(Stdio::from(std::io::stderr()))
        .stderr(Stdio::inherit())
        .status()
    {
        Ok(st) if st.success() => eprintln!("[watch] tests passed. Waiting for changes..."),
        Ok(_) => eprintln!("[watch] tests failed. Waiting for changes..."),
        Err(e) => eprintln!("[watch] failed to run cargo test: {e}"),
    }
}

pub fn run(s: &Settings, verbosity: u8, match_test: Option<&str>, poll_ms: u64, args: &[String]) -> Result<()> {
    let poll = Duration::from_millis(poll_ms.clamp(200, 10_000));
    let mut prev = snapshot_mtimes(&s.root);
    eprintln!("[watch] watching {} ({} source files)...", s.root.display(), prev.len());
    run_once(s, verbosity, match_test, args);
    loop {
        std::thread::sleep(poll);
        let cur = snapshot_mtimes(&s.root);
        if cur != prev {
            eprintln!("\n[watch] change detected, re-running tests...");
            prev = cur;
            run_once(s, verbosity, match_test, args);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_mtimes_tracks_sources_and_skips_target() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("target/debug")).unwrap();
        fs::write(dir.path().join("Cargo.toml"), "[package]").unwrap();
        fs::write(dir.path().join("src/lib.rs"), "pub fn a() {}").unwrap();
        fs::write(dir.path().join("target/debug/junk.rs"), "// ignored").unwrap();

        let snap = snapshot_mtimes(dir.path());
        assert!(snap.contains_key(Path::new("Cargo.toml")));
        assert!(snap.contains_key(Path::new("src/lib.rs")));
        assert!(!snap.contains_key(Path::new("target/debug/junk.rs")));
    }
}
