use std::path::{Path, PathBuf};
use std::process::Command;

use crate::Result;

pub struct Artifact {
    pub path: PathBuf,
    pub bytes: usize,
    pub deposit: u64,
}

pub(super) const BUILD_ERROR: &str =
    "cargo build failed (target installed? `rustup target add wasm32v1-none`)";

pub fn test_command(dir: &Path, args: &[String]) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.arg("test")
        .args(args)
        .current_dir(dir)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR");
    cmd
}

pub(super) fn build_command(dir: &Path) -> Result<(Command, PathBuf)> {
    let dir = std::path::absolute(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut cmd = Command::new("cargo");
    cmd.args([
        "build",
        "--release",
        "--target",
        "wasm32v1-none",
        "--target-dir",
    ])
    .arg(dir.join("target"))
    .current_dir(&dir)
    .env_remove("RUSTFLAGS");
    Ok((cmd, dir.join("target/wasm32v1-none/release")))
}

pub fn build(dir: &Path) -> Result<Vec<Artifact>> {
    let (mut cmd, out) = build_command(dir)?;
    let output = cmd.output().map_err(|e| format!("run cargo: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{BUILD_ERROR}\n{}",
            String::from_utf8_lossy(&output.stderr).trim_end()
        ));
    }
    let mut errors = Vec::new();
    validate_build(&out, |artifact, error| {
        if let Some(reason) = error {
            errors.push(format!("{}: {reason}", artifact.path.display()));
        }
    })
    .map_err(|e| {
        if errors.is_empty() {
            e
        } else {
            format!("{e}\n{}", errors.join("\n"))
        }
    })
}

pub(super) fn validate_build(
    out: &Path,
    mut report: impl FnMut(&Artifact, Option<&str>),
) -> Result<Vec<Artifact>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(out)
        .map_err(|e| format!("{}: {e}", out.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "wasm"))
        .collect();
    files.sort();
    let mut modules = Vec::new();
    let mut bad = 0;
    for path in files {
        let code = std::fs::read(&path).map_err(|e| e.to_string())?;
        let module = Artifact {
            path,
            bytes: code.len(),
            deposit: bombyx_vm::deploy_deposit(code.len()),
        };
        match bombyx_vm::validate_code(&code) {
            Ok(()) => {
                report(&module, None);
                modules.push(module);
            }
            Err(e) => {
                bad += 1;
                report(&module, Some(&e.to_string()));
            }
        }
    }
    if bad > 0 {
        return Err(format!("{bad} module(s) rejected by validate_code"));
    }
    Ok(modules)
}

const TPL_CARGO: &str = include_str!("../../templates/contract/Cargo.toml.in");
const TPL_LIB: &str = include_str!("../../templates/contract/lib.rs.in");
const TPL_TEST: &str = include_str!("../../templates/contract/sandbox.rs.in");
const TPL_GITIGNORE: &str = include_str!("../../templates/contract/gitignore.in");

fn valid_package_name(n: &str) -> bool {
    n.len() <= 64
        && n.starts_with(|c: char| c.is_ascii_lowercase())
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn render(tpl: &str, vars: &[(&str, &str)]) -> String {
    vars.iter().fold(tpl.to_string(), |s, (k, v)| {
        s.replace(&format!("{{{{{k}}}}}"), v)
    })
}

fn package_name(dir: &Path) -> Result<&str> {
    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if !valid_package_name(name) {
        return Err(format!(
            "{}: directory name must be a package name ([a-z][a-z0-9_-]*, at most 64 bytes)",
            dir.display()
        ));
    }
    Ok(name)
}

pub fn new_project(dir: &Path, chain_dir: Option<PathBuf>) -> Result<String> {
    let name = package_name(dir)?;
    let Some(chain_dir) = chain_dir else {
        let git = concat!(
            "git = \"https://github.com/BombyxNetwork/bombyx\", tag = \"v",
            env!("CARGO_PKG_VERSION"),
            "\""
        );
        return write_project(dir, name, git, git);
    };
    let path_of = |rel: &str| -> Result<String> {
        let p = chain_dir.join(rel);
        let p = p
            .canonicalize()
            .map_err(|e| format!("{}: {e} (pass --chain-dir <bombyx>/chain)", p.display()))?;
        if !p.join("Cargo.toml").is_file() {
            return Err(format!(
                "{}: no Cargo.toml (pass --chain-dir <bombyx>/chain)",
                p.display()
            ));
        }
        let s = p
            .to_str()
            .filter(|s| !s.chars().any(|c| c == '"' || c == '\\' || c.is_control()));
        Ok(
            s.ok_or_else(|| format!("{}: unsupported characters in path", p.display()))?
                .to_string(),
        )
    };
    let (sdk, test) = (
        path_of("contracts/bombyx-contract")?,
        path_of("crates/bombyx-contract-test")?,
    );
    write_project(
        dir,
        name,
        &format!("path = \"{sdk}\""),
        &format!("path = \"{test}\""),
    )
}

fn write_project(dir: &Path, name: &str, sdk: &str, test: &str) -> Result<String> {
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::create_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let vars = [("name", name), ("sdk", sdk), ("test", test)];
    for (rel, tpl) in [
        ("Cargo.toml", TPL_CARGO),
        ("src/lib.rs", TPL_LIB),
        ("tests/sandbox.rs", TPL_TEST),
        (".gitignore", TPL_GITIGNORE),
    ] {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        std::fs::write(&p, render(tpl, &vars)).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(name.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn source() -> Option<PathBuf> {
        Some(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../..")))
    }

    #[test]
    fn new_project_writes_template_and_refuses_existing() {
        for (n, ok) in [
            ("counter", true),
            ("my-token_2", true),
            ("Counter", false),
            ("2x", false),
            ("a b", false),
            ("", false),
        ] {
            assert_eq!(valid_package_name(n), ok, "{n:?}");
        }
        assert!(!valid_package_name(&"a".repeat(65)));
        assert_eq!(
            render(
                "x {{name}} {{sdk}} {{name}} {{other}}",
                &[("name", "c"), ("sdk", "/p")]
            ),
            "x c /p c {{other}}"
        );

        let root =
            std::env::temp_dir().join(format!("bombyxd-contract-new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("nested/my-counter");
        new_project(&dir, source()).unwrap();
        let cargo = std::fs::read_to_string(dir.join("Cargo.toml")).unwrap();
        assert!(cargo.contains("name = \"my-counter\""));
        assert!(!cargo.contains("{{"), "all variables substituted");
        let sdk = PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contracts/bombyx-contract"
        ))
        .canonicalize()
        .unwrap();
        assert!(cargo.contains(&format!(
            "bombyx-contract = {{ path = \"{}\" }}",
            sdk.display()
        )));
        for f in ["src/lib.rs", "tests/sandbox.rs", ".gitignore"] {
            assert!(dir.join(f).is_file(), "{f}");
        }
        std::fs::write(dir.join("src/lib.rs"), "mine").unwrap();
        assert!(new_project(&dir, None).is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("src/lib.rs")).unwrap(),
            "mine"
        );
        assert!(
            new_project(&root.join("other"), Some(root.clone()))
                .unwrap_err()
                .to_string()
                .contains("--chain-dir")
        );
        assert!(!root.join("other").exists());
        assert!(new_project(&root.join("Bad"), None).is_err());
        new_project(&root.join("tagged"), None).unwrap();
        let cargo = std::fs::read_to_string(root.join("tagged/Cargo.toml")).unwrap();
        let git = format!(
            "{{ git = \"https://github.com/BombyxNetwork/bombyx\", tag = \"v{}\" }}",
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(cargo.matches(&git).count(), 2);
        assert!(!cargo.contains("path = \""));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn build_accepts_relative_dir() {
        let rel = PathBuf::from(format!(
            "../../target/contract-build-rel-{}/relcheck",
            std::process::id()
        ));
        let root = rel.parent().unwrap().to_path_buf();
        let _ = std::fs::remove_dir_all(&root);
        new_project(&rel, source()).unwrap();
        let artifacts = build(&rel).unwrap();
        assert_eq!(artifacts.len(), 1);
        let artifact = &artifacts[0];
        assert_eq!(artifact.path.file_name().unwrap(), "relcheck.wasm");
        let full = super::super::deploy_code(&artifact.path, true).unwrap();
        assert_eq!(full.code.len(), artifact.bytes);
        assert_eq!(full.stripped, 0);
        assert_eq!(artifact.deposit, bombyx_vm::deploy_deposit(artifact.bytes));
        let stripped = super::super::deploy_code(&artifact.path, false).unwrap();
        assert!(stripped.stripped > 0);
        assert_eq!(stripped.stripped + stripped.code.len(), artifact.bytes);
        assert!(
            rel.join("target/wasm32v1-none/release/relcheck.wasm")
                .is_file()
        );
        assert!(!rel.join(&rel).exists(), "no artifacts under dir/dir");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
