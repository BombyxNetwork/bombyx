use bombyx_primitives::Hash32;
use bombyx_wallet::{Result, parse_id};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub project: Project,
    #[serde(default)]
    pub networks: BTreeMap<String, Network>,
    #[serde(default)]
    pub accounts: BTreeMap<String, Alias>,
    #[serde(default)]
    pub programs: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub name: String,
    #[serde(default = "local")]
    pub default_network: String,
}

fn local() -> String {
    "local".into()
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub rpc: Option<String>,
    pub chain: Option<String>,
    pub key: Option<String>,
    pub explorer: Option<String>,
    #[serde(default)]
    pub programs: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alias {
    pub program: String,
    pub seeds: Vec<String>,
}

pub struct Settings {
    pub root: PathBuf,
    pub cwd: PathBuf,
    pub has_project: bool,
    pub key_from_cli: bool,
    pub name: String,
    pub network: String,
    pub rpc: String,
    pub chain: String,
    pub key: String,
    pub explorer: Option<String>,
    pub accounts: BTreeMap<String, Alias>,
    pub programs: BTreeMap<String, Hash32>,
}

pub fn name(s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 128
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("expected a name containing letters, digits, '_' or '-'".into());
    }
    Ok(())
}

pub fn parse<T: serde::de::DeserializeOwned>(path: &Path, text: &str) -> Result<T> {
    toml::from_str(text).map_err(|e| {
        let field = e
            .span()
            .and_then(|range| text.get(..range.start))
            .and_then(|s| s.lines().last())
            .and_then(|l| l.split_once('='))
            .map_or("", |(k, _)| k.trim());
        format!("{} {field}: {}", path.display(), e.message())
    })
}

fn defaults(network: &str) -> Network {
    let (rpc, chain, key, explorer) = match network {
        "local" => ("http://127.0.0.1:18545", "devnet", "dev:0", None),
        "devnet" => (
            "https://rpc.devnet.bombyx.network",
            "devnet-pouw",
            "wallet.json:0",
            Some("https://explorer.devnet.bombyx.network".into()),
        ),
        "testnet" => (
            "https://rpc.testnet.bombyx.network",
            "testnet",
            "wallet.json:0",
            Some("https://explorer.testnet.bombyx.network".into()),
        ),
        _ => return Network::default(),
    };
    Network {
        rpc: Some(rpc.into()),
        chain: Some(chain.into()),
        key: Some(key.into()),
        explorer,
        ..Network::default()
    }
}

fn valid_chain(chain: &str) -> bool {
    matches!(chain, "devnet" | "devnet-pouw" | "testnet")
}

impl Settings {
    pub fn load(
        start: &Path,
        network: Option<&str>,
        rpc: Option<&str>,
        chain: Option<&str>,
        key: Option<&str>,
    ) -> Result<Self> {
        let root = start
            .ancestors()
            .find(|d| d.join("reel.toml").is_file())
            .ok_or("reel.toml not found. Run reel init <dir> and enter the project.")?;
        let path = root.join("reel.toml");
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::resolve(root, start, true, parse(&path, &text)?, network, rpc, chain, key)
    }

    pub fn load_or_standalone(
        start: &Path,
        network: Option<&str>,
        rpc: Option<&str>,
        chain: Option<&str>,
        key: Option<&str>,
    ) -> Result<Self> {
        if start.ancestors().any(|d| d.join("reel.toml").is_file()) {
            return Self::load(start, network, rpc, chain, key);
        }
        let default_network = match network {
            Some(n) => n.to_string(),
            None if rpc.is_some_and(|u| crate::node::loopback(u).is_none()) => "devnet".into(),
            None => "local".into(),
        };
        let cfg = Config {
            project: Project {
                name: "standalone".into(),
                default_network,
            },
            networks: BTreeMap::new(),
            accounts: BTreeMap::new(),
            programs: BTreeMap::new(),
        };
        Self::resolve(start, start, false, cfg, network, rpc, chain, key)
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve(
        root: &Path,
        cwd: &Path,
        has_project: bool,
        mut cfg: Config,
        network: Option<&str>,
        rpc: Option<&str>,
        chain_override: Option<&str>,
        key: Option<&str>,
    ) -> Result<Self> {
        name(&cfg.project.name).map_err(|e| format!("reel.toml project.name: {e}"))?;
        for (n, v) in &cfg.networks {
            name(n).map_err(|e| format!("reel.toml networks: {e}"))?;
            if let Some(chain) = &v.chain
                && !valid_chain(chain)
            {
                return Err(format!(
                    "reel.toml networks.{n}.chain: use devnet, devnet-pouw or testnet"
                ));
            }
            if let Some(key) = &v.key {
                validate_key(key).map_err(|e| format!("reel.toml networks.{n}.key: {e}"))?;
            }
        }
        for (n, a) in &cfg.accounts {
            name(n).map_err(|e| format!("reel.toml accounts: {e}"))?;
            if a.program.is_empty() || a.seeds.is_empty() {
                return Err(format!("reel.toml accounts.{n}: provide program and seeds"));
            }
        }
        let network = network.unwrap_or(&cfg.project.default_network);
        name(network).map_err(|e| format!("reel.toml network: {e}"))?;
        let mut base = defaults(network);
        if base.rpc.is_none() && !cfg.networks.contains_key(network) {
            return Err(format!(
                "reel.toml: no network named {network}. Add [networks.{network}]."
            ));
        }
        let v = cfg.networks.remove(network).unwrap_or_default();
        let mut programs = BTreeMap::new();
        let scoped = format!("networks.{network}.programs");
        for (table, list) in [("programs", cfg.programs), (scoped.as_str(), v.programs)] {
            for (n, id) in list {
                name(&n).map_err(|e| format!("reel.toml {table}: {e}"))?;
                let id = parse_id(&id).map_err(|_| {
                    format!("reel.toml {table}.{n}: expected a 64-digit program ID")
                })?;
                programs.insert(n, id);
            }
        }
        let missing = |k: &str| format!("reel.toml: missing networks.{network}.{k}");
        let rpc = rpc
            .map(str::to_owned)
            .or(v.rpc)
            .or(base.rpc.take())
            .ok_or_else(|| missing("rpc"))?;
        if !(rpc.starts_with("https://") || rpc.starts_with("http://")) {
            return Err(format!(
                "reel.toml networks.{network}.rpc: expected an HTTP(S) URL"
            ));
        }
        bombyx_wallet::rpc::RpcArgs {
            rpc: Some(rpc.clone()),
            ..Default::default()
        }
        .require()
        .map_err(|e| format!("reel.toml networks.{network}.rpc: {e}"))?;
        let chain = chain_override
            .map(str::to_owned)
            .or(v.chain)
            .or(base.chain)
            .ok_or_else(|| missing("chain"))?;
        if !valid_chain(&chain) {
            return Err("Unsupported --chain: use devnet, devnet-pouw or testnet".into());
        }
        let key_from_cli = key.is_some();
        let key = key
            .map(str::to_owned)
            .or(v.key)
            .or(base.key)
            .ok_or_else(|| missing("key"))?;
        validate_key(&key)?;
        Ok(Self {
            root: root.into(),
            cwd: cwd.into(),
            has_project,
            key_from_cli,
            name: cfg.project.name,
            network: network.into(),
            rpc,
            chain,
            key,
            explorer: v.explorer.or(base.explorer),
            accounts: cfg.accounts,
            programs,
        })
    }

    pub fn cli_path(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.cwd.join(path)
        }
    }

    pub fn key_path(&self, spec: &str, from_cli: bool) -> PathBuf {
        let p = Path::new(spec);
        if p.is_absolute() {
            p.to_path_buf()
        } else if from_cli {
            self.cwd.join(p)
        } else {
            self.root.join(p)
        }
    }

    pub fn wasm(&self, name: &str) -> PathBuf {
        self.root
            .join("target/wasm32v1-none/release")
            .join(format!("{}.wasm", name.replace('-', "_")))
    }
}

fn validate_key(k: &str) -> Result<()> {
    if let Some(i) = k.strip_prefix("dev:") {
        if i.len() != 1 || !i.as_bytes()[0].is_ascii_digit() {
            return Err("use dev:0 through dev:9".into());
        }
    } else if k.trim().is_empty()
        || k.contains("://")
        || (k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()))
        || k.split_whitespace().count() >= 12
    {
        return Err("use a key file path, wallet.json:index or dev:0 through dev:9".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config(text: &str) -> Result<Settings> {
        Settings::resolve(
            Path::new("."),
            Path::new("."),
            true,
            parse(Path::new("reel.toml"), text)?,
            None,
            None,
            None,
            None,
        )
    }
    #[test]
    fn strict_config_and_secrets() {
        for (text, field) in [
            ("[project]", "name"),
            ("[project]\nname=123", "name"),
            ("[project]\nname='x'\nextra=true", "extra"),
            (
                "[project]\nname='x'\n[networks.local]\nchain='bad'",
                "chain",
            ),
            ("[project]\nname='x'\n[accounts.p]\nprogram='x'", "seeds"),
        ] {
            let e = config(text).err().expect("rejected");
            assert!(e.contains("reel.toml") && e.contains(field), "{e}");
        }
        for field in ["private_key", "password", "mnemonic", "seed"] {
            let e = config(&format!(
                "[project]\nname='x'\n[networks.local]\n{field}='hidden'"
            ))
            .err()
            .expect("rejected");
            assert!(e.contains(field) && !e.contains("hidden"), "{e}");
        }
    }
    #[test]
    fn programs_per_network() -> Result<()> {
        let a = "11".repeat(32);
        let b = "22".repeat(32);
        let text = format!(
            "[project]\nname='x'\n[programs]\ntoken='{a}'\nnft='{a}'\n[networks.devnet.programs]\ntoken='{b}'"
        );
        let local = config(&text)?;
        assert_eq!(local.programs["token"].to_string(), a);
        let devnet = Settings::resolve(
            Path::new("."),
            Path::new("."),
            true,
            parse(Path::new("reel.toml"), &text)?,
            Some("devnet"),
            None,
            None,
            None,
        )?;
        assert_eq!(devnet.programs["token"].to_string(), b);
        assert_eq!(devnet.programs["nft"].to_string(), a);
        for (bad, field) in [
            ("[programs]\ntoken='xyz'", "programs.token"),
            ("[programs]\n'a b'='00'", "programs"),
            ("[networks.local.programs]\ntoken='12'", "networks.local.programs.token"),
        ] {
            let e = config(&format!("[project]\nname='x'\n{bad}")).err().expect("rejected");
            assert!(e.contains(field), "{e}");
        }
        Ok(())
    }
    #[test]
    fn precedence() -> Result<()> {
        let text = "[project]\nname='x'\n[networks.local]\nrpc='http://localhost:1234'\nkey='k'";
        let c = config(text)?;
        assert_eq!(
            (&*c.rpc, &*c.chain, &*c.key),
            ("http://localhost:1234", "devnet", "k")
        );
        let c = Settings::resolve(
            Path::new("."),
            Path::new("."),
            true,
            parse(Path::new("reel.toml"), text)?,
            Some("devnet"),
            Some("http://localhost:3456"),
            None,
            Some("w:2"),
        )?;
        assert_eq!(
            (&*c.rpc, &*c.chain, &*c.key),
            ("http://localhost:3456", "devnet-pouw", "w:2")
        );
        Ok(())
    }
}
