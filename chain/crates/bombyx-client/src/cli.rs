use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bombyx_consensus::ConsensusParams;
use bombyx_gateway::cli::Conn;
use bombyx_gateway::client::Endpoint;
use bombyx_wallet::account::key_source;
use bombyx_wallet::rpc::{RpcArgs, node_net};
use bombyx_wallet::signer::{WalletLink, read_token};
use bombyx_wallet::{Result, parse_bomx, parse_user_address};
use clap::{Parser, Subcommand};

use crate::bridge::{Bridge, Config, OrderPolicy};
use crate::keys;

#[derive(Parser)]
#[command(name = "bombyx-client", version, about = "Bombyx client bridge: a local OpenAI Batch compatible API")]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Run the bridge (loopback addresses only)
    Serve(Box<ServeArgs>),
    #[command(subcommand)]
    Keys(KeysCmd),
}

#[derive(clap::Args)]
pub struct ServeArgs {
    /// Data directory (database, evidence files, API keys)
    #[arg(long)]
    pub data: PathBuf,
    /// Customer key (a keystore is unlocked once, at startup)
    #[arg(long, required_unless_present = "wallet", conflicts_with = "wallet")]
    pub key: Option<PathBuf>,
    /// Use signatures from `bombyxd wallet serve` (loopback `host:port`) instead of `--key`: the private key never enters this process,
    /// and signatures beyond the pairing limit wait for the wallet user's approval
    #[arg(long, requires = "wallet_token_file")]
    pub wallet: Option<SocketAddr>,
    /// File holding the bridge token given when pairing with the wallet
    #[arg(long)]
    pub wallet_token_file: Option<PathBuf>,
    /// Gateway endpoint: `host:port` (encrypted channel) or `plain://host:port`
    #[arg(long)]
    pub gateway: Endpoint,
    #[arg(long, default_value = "bombyx-devnet")]
    pub network: String,
    #[command(flatten)]
    pub rpc: RpcArgs,
    #[arg(long, default_value = "127.0.0.1:8090")]
    pub listen: SocketAddr,
    /// Allow binding to a private (RFC1918/ULA) IP address for isolated container networks
    #[arg(long)]
    pub allow_private_listen: bool,
    /// Web origin allowed to call the bridge from a browser, e.g. `https://console.devnet.bombyx.network`
    /// (repeat for more; giving any replaces the default)
    #[arg(long = "allow-origin", default_value = "https://console.devnet.bombyx.network")]
    pub allow_origin: Vec<String>,
    /// Provider address for new orders
    #[arg(long)]
    pub provider: String,
    /// Arbitrator address for new orders. On `bombyx-devnet-pouw` it defaults to the official devnet arbitrator
    #[arg(long)]
    pub arbitrator: Option<String>,
    /// Provider bond required for new orders (BOMX)
    #[arg(long)]
    pub bond: String,
    /// Dispute deposit for new orders (BOMX)
    #[arg(long)]
    pub deposit: String,
    /// Maximum slash for new orders (BOMX, at most the bond)
    #[arg(long)]
    pub max_penalty: String,
    #[arg(long, default_value_t = 720)]
    pub challenge_blocks: u32,
    #[arg(long, default_value_t = 360)]
    pub review_blocks: u32,
    #[arg(long, default_value_t = 720)]
    pub arb_blocks: u32,
    /// Minimum budget for new orders (BOMX); budget = max(batch quote, this), and the rest stays for later batches
    #[arg(long)]
    pub min_budget: String,
    /// Spending limit per batch (BOMX, required); `metadata.max_price` can only lower it
    #[arg(long)]
    pub max_batch_price: String,
    /// Delivery deadline of each micro-batch = chain tip + this many blocks (must exceed 2K + 30 = 90 for the anti-front-running grace period to bind the provider)
    #[arg(long, default_value_t = 120)]
    pub deliver_in: u64,
    /// Do not accept automatically: after results are checked, stop in review until `POST /v1/batches/{id}/accept|dispute`
    #[arg(long)]
    pub manual_accept: bool,
    /// Time limit for the provider to accept an order (seconds)
    #[arg(long, default_value_t = 3600)]
    pub accept_timeout: u64,
    #[arg(long, default_value_t = 1000)]
    pub poll_ms: u64,
    #[arg(long, value_name = "IP:PORT")]
    pub explorer: Option<SocketAddr>,
}

#[derive(Subcommand)]
pub enum KeysCmd {
    /// Create an API key (printed only once); optional scope flags create a bounded session key
    Create {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        label: String,
        /// Optional lifetime in seconds (expired session keys are rejected with 401)
        #[arg(long)]
        expires_in: Option<u64>,
        /// Optional cumulative spend limit in BOMX across requests made with this key
        #[arg(long)]
        max_spend: Option<String>,
        /// Restrict this key to specific model names (repeatable)
        #[arg(long = "model")]
        models: Vec<String>,
    },
    List {
        #[arg(long)]
        data: PathBuf,
    },
    Revoke {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        label: String,
    },
}

pub fn params_for(network: &str) -> Result<ConsensusParams> {
    ConsensusParams::named(network).ok_or_else(|| format!("unknown network {network:?}"))
}

pub const DEVNET_ARBITRATOR: &str = "dbx1qsdgp8krgx673vz0u2tgvmsshfxjxxcandwqqd78nejn5q5gacywquzck2n";

fn arbitrator(a: &ServeArgs) -> Result<&str> {
    match (&a.arbitrator, a.network.as_str()) {
        (Some(x), _) => Ok(x),
        (None, "bombyx-devnet-pouw") => Ok(DEVNET_ARBITRATOR),
        (None, n) => Err(format!("give --arbitrator: network {n:?} has no default arbitrator")),
    }
}

pub fn config(a: &ServeArgs) -> Result<Config> {
    let rpc = a.rpc.require()?;
    let node = bombyx_wallet::rpc::info(&rpc)?.network;
    if node != a.network {
        return Err(format!("node is on network {node:?}, but --network is {:?}", a.network));
    }
    let net = node_net(&rpc)?;
    let (key, unlocked, wallet) = match (&a.key, a.wallet, &a.wallet_token_file) {
        (Some(k), None, _) => (k.clone(), Some(key_source(k)?), None),
        (None, Some(w), Some(t)) => {
            let link = WalletLink::connect(w, &read_token(t)?)?;
            if link.network != a.network {
                return Err(format!("wallet is on network {:?}, but --network is {:?}", link.network, a.network));
            }
            (PathBuf::new(), None, Some(link))
        }
        _ => return Err("give either --key or --wallet with --wallet-token-file".into()),
    };
    let conn = Conn { gateway: a.gateway, key, network: a.network.clone(), dir: a.data.join("evidence"), unlocked, wallet, service: Default::default() };
    let policy = OrderPolicy {
        provider: parse_user_address(&a.provider, net)?,
        arbitrator: parse_user_address(arbitrator(a)?, net)?,
        bond: parse_bomx(&a.bond)?,
        deposit: parse_bomx(&a.deposit)?,
        max_penalty: parse_bomx(&a.max_penalty)?,
        challenge_blocks: a.challenge_blocks,
        review_blocks: a.review_blocks,
        arb_blocks: a.arb_blocks,
        min_budget: parse_bomx(&a.min_budget)?,
    };
    if a.deliver_in <= 90 {
        eprintln!("[client] warning: --deliver-in {} leaves the provider no grace period; it can deliver at the full quote before you receipt", a.deliver_in);
    }
    if let Some(x) = a.explorer
        && !bombyx_channel::server::is_private(x.ip())
    {
        return Err(format!("--explorer {x}: plain HTTP is only allowed to a loopback or private address"));
    }
    Ok(Config {
        data: a.data.clone(),
        conn,
        rpc,
        params: params_for(&a.network)?,
        policy,
        max_batch_price: parse_bomx(&a.max_batch_price)?,
        deliver_in: a.deliver_in,
        manual_accept: a.manual_accept,
        accept_timeout: a.accept_timeout,
        open_timeout: 3600,
        submit_timeout: 600,
        origins: a.allow_origin.iter().map(|o| crate::api::parse_origin(o)).collect::<Result<_>>()?,
        explorer: a.explorer,
    })
}

pub fn spawn_driver(b: Arc<Bridge>, poll_ms: u64) {
    std::thread::spawn(move || {
        loop {
            b.tick();
            std::thread::sleep(std::time::Duration::from_millis(poll_ms));
        }
    });
}

fn serve(a: &ServeArgs) -> Result<()> {
    let ip = a.listen.ip();
    if !(ip.is_loopback() || (a.allow_private_listen && bombyx_channel::server::is_private(ip))) {
        return Err(format!("{}: the client bridge only binds a loopback address (pass --allow-private-listen for private networks)", a.listen));
    }
    let b = Arc::new(Bridge::new(config(a)?)?);
    if keys::load(&a.data)?.is_empty() {
        eprintln!("[client] no API keys yet: run `bombyx-client keys create --data {} --label <name>`", a.data.display());
    }
    eprintln!("[client] gateway {} models {:?}", b.gw.address.0, b.gw.models.iter().map(|(n, _)| n).collect::<Vec<_>>());
    spawn_driver(b.clone(), a.poll_ms);
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let l = tokio::net::TcpListener::bind(a.listen).await.map_err(|e| format!("bind {}: {e}", a.listen))?;
        eprintln!("[client] listening on http://{}/v1", a.listen);
        crate::api::serve(l, b).await;
        Ok(())
    })
}

fn keys_cmd(cmd: &KeysCmd, data: &Path) -> Result<()> {
    match cmd {
        KeysCmd::Create { label, expires_in, max_spend, models, .. } => {
            let now = bombyx_wallet::http::now();
            let scope = keys::KeyScope {
                expires_at: expires_in.map(|s| now.saturating_add(s)),
                max_spend: max_spend.as_deref().map(|s| parse_bomx(s).map(|a| a.atoms())).transpose()?,
                models: models.clone(),
            };
            println!("{}", keys::create_scoped(data, label, now, scope)?);
        }
        KeysCmd::List { .. } => {
            for k in keys::load(data)? {
                let mut extras = Vec::new();
                if let Some(exp) = k.scope.expires_at {
                    extras.push(format!("expires={exp}"));
                }
                if let Some(cap) = k.scope.max_spend {
                    extras.push(format!("max_spend_atoms={cap}"));
                }
                if !k.scope.models.is_empty() {
                    extras.push(format!("models={}", k.scope.models.join(",")));
                }
                let suffix = if extras.is_empty() { String::new() } else { format!(" [{}]", extras.join(" ")) };
                println!("{} created {} sha256 {}…{suffix}", k.label, k.created, &hex::encode(k.hash)[..12]);
            }
        }
        KeysCmd::Revoke { label, .. } => {
            if !keys::revoke(data, label)? {
                return Err(format!("no key labelled {label:?}"));
            }
        }
    }
    Ok(())
}

pub fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Serve(a) => serve(&a),
        Cmd::Keys(k) => {
            let data = match &k {
                KeysCmd::Create { data, .. } | KeysCmd::List { data } | KeysCmd::Revoke { data, .. } => data.clone(),
            };
            keys_cmd(&k, &data)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct T {
        #[command(flatten)]
        s: ServeArgs,
    }

    fn args(extra: &[&str]) -> ServeArgs {
        let base = ["t", "--data", "d", "--key", "k", "--gateway", "127.0.0.1:1", "--provider", "p", "--bond", "1", "--deposit", "1", "--max-penalty", "1", "--min-budget", "1", "--max-batch-price", "1"];
        T::parse_from(base.iter().chain(extra)).s
    }

    #[test]
    fn arbitrator_defaults_only_on_the_public_devnet() {
        assert_eq!(arbitrator(&args(&["--network", "bombyx-devnet-pouw"])).unwrap(), DEVNET_ARBITRATOR);
        assert_eq!(arbitrator(&args(&["--network", "bombyx-devnet-pouw", "--arbitrator", "x"])).unwrap(), "x");
        assert!(arbitrator(&args(&[])).unwrap_err().contains("give --arbitrator"));
        assert!(parse_user_address(DEVNET_ARBITRATOR, bombyx_wallet::hd::NetClass::of("bombyx-devnet-pouw").unwrap()).is_ok());
    }
}
