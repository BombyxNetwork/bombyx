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

fn contract_packages(dir: &Path) -> Result<Vec<String>> {
    let output = Command::new("cargo")
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(dir)
        .env_remove("RUSTFLAGS")
        .output()
        .map_err(|e| format!("run cargo: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{BUILD_ERROR}\n{}",
            String::from_utf8_lossy(&output.stderr).trim_end()
        ));
    }
    let meta: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|e| format!("cargo metadata: {e}"))?;
    let members = meta
        .get("workspace_default_members")
        .or_else(|| meta.get("workspace_members"))
        .and_then(|m| m.as_array())
        .ok_or("cargo metadata: no workspace members")?;
    let packages = meta["packages"].as_array().ok_or("cargo metadata: no packages")?;
    Ok(packages
        .iter()
        .filter(|p| members.contains(&p["id"]))
        .filter(|p| {
            p["targets"].as_array().is_some_and(|ts| {
                ts.iter().any(|t| {
                    t["kind"]
                        .as_array()
                        .is_some_and(|k| k.iter().any(|k| k == "cdylib"))
                })
            })
        })
        .filter_map(|p| p["name"].as_str().map(str::to_string))
        .collect())
}

pub(super) fn build_commands(dir: &Path) -> Result<(Vec<(String, Command)>, PathBuf)> {
    let dir = std::path::absolute(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let commands = contract_packages(&dir)?
        .into_iter()
        .map(|package| {
            let mut cmd = Command::new("cargo");
            cmd.args(["rustc", "--release", "--target", "wasm32v1-none", "--target-dir"])
                .arg(dir.join("target"))
                .args(["-p", &package, "--lib", "--crate-type", "cdylib"])
                .current_dir(&dir)
                .env_remove("RUSTFLAGS");
            (package, cmd)
        })
        .collect();
    Ok((commands, dir.join("target/wasm32v1-none/release")))
}

fn run_streaming(cmd: &mut Command) -> Result<(bool, String)> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let mut child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("run cargo: {e}"))?;
    let mut captured = String::new();
    if let Some(stderr) = child.stderr.take() {
        for line in BufReader::new(stderr).lines() {
            let line = line.map_err(|e| format!("read cargo stderr: {e}"))?;
            eprintln!("{line}");
            if captured.len() < 16_384 {
                if !captured.is_empty() {
                    captured.push('\n');
                }
                captured.push_str(&line);
            }
        }
    }
    let status = child.wait().map_err(|e| format!("wait cargo: {e}"))?;
    Ok((status.success(), captured))
}

pub fn build(dir: &Path) -> Result<Vec<Artifact>> {
    let (commands, out) = build_commands(dir)?;
    let mut packages = Vec::with_capacity(commands.len());
    for (package, mut cmd) in commands {
        let (ok, stderr) = run_streaming(&mut cmd)?;
        if !ok {
            return Err(format!("{BUILD_ERROR}\n{}", stderr.trim_end()));
        }
        packages.push(package);
    }
    let mut errors = Vec::new();
    validate_build_packages(&out, &packages, |artifact, error| {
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

pub(super) fn validate_build_packages(
    out: &Path,
    packages: &[String],
    mut report: impl FnMut(&Artifact, Option<&str>),
) -> Result<Vec<Artifact>> {
    let mut files: Vec<PathBuf> = if packages.is_empty() {
        std::fs::read_dir(out)
            .map_err(|e| format!("{}: {e}", out.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "wasm"))
            .collect()
    } else {
        packages
            .iter()
            .map(|p| out.join(format!("{}.wasm", p.replace('-', "_"))))
            .collect()
    };
    files.sort();
    let mut modules = Vec::new();
    let mut bad = 0;
    for path in files {
        let code = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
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

fn package_name(dir: &Path) -> Result<String> {
    let abs = std::path::absolute(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let name = abs.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if !valid_package_name(name) {
        return Err(format!(
            "{}: directory name must be a package name ([a-z][a-z0-9_-]*, at most 64 bytes)",
            dir.display()
        ));
    }
    Ok(name.to_string())
}

pub fn new_project(dir: &Path, chain_dir: Option<PathBuf>) -> Result<String> {
    let name = package_name(dir)?;
    let Some(chain_dir) = chain_dir else {
        let version = concat!("version = \"", env!("CARGO_PKG_VERSION"), "\"");
        return write_project(dir, &name, version, version);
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
        &name,
        &format!("path = \"{sdk}\""),
        &format!("path = \"{test}\""),
    )
}

fn write_project(dir: &Path, name: &str, sdk: &str, test: &str) -> Result<String> {
    if dir.exists() {
        if !dir.is_dir() {
            return Err(format!("{}: exists and is not a directory", dir.display()));
        }
        if std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .next()
            .is_some()
        {
            return Err(format!(
                "{}: directory already exists and is not empty",
                dir.display()
            ));
        }
    } else {
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        std::fs::create_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let krate = name.replace('-', "_");
    let vars = [("name", name), ("crate", &krate), ("sdk", sdk), ("test", test)];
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
        new_project(&root.join("released"), None).unwrap();
        let cargo = std::fs::read_to_string(root.join("released/Cargo.toml")).unwrap();
        let version = format!("{{ version = \"{}\" }}", env!("CARGO_PKG_VERSION"));
        assert_eq!(cargo.matches(&version).count(), 2);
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
