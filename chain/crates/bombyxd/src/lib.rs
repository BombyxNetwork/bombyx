use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bombyx_chain::Chain;
use bombyx_consensus::{Certificate, ConsensusParams, Header, WorkVerifier};
use bombyx_crypto::{Keypair, NetClass, SEED_LEN};
use bombyx_primitives::Amount;
use bombyx_tx::{TxOut, build_signed_transfer};
use bombyx_wallet::account::build_payment;
use bombyx_wallet::rpc::{Rpc, RpcArgs, spendable, submit_tx};
use bombyx_wallet::{address_of, load_key, parse_bomx, parse_user_address, write_secret};
use clap::{Parser, Subcommand};

pub mod contract;
pub mod contract_gen;
#[cfg(feature = "dev-work")]
pub mod dev;
mod order;
pub mod produce;
pub mod release;
#[cfg(any(test, feature = "testnode"))]
pub mod testnode;
pub mod rpc;
mod wallet;
mod wallet_serve;
pub mod work;

pub use bombyx_wallet::Result;

/// Network (`--network`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Network {
    /// Devnet, using the engine's own devnet parameters
    Devnet,
    /// Public devnet signing parameters for RPC clients
    DevnetPouw,
    /// Public testnet (real PoUW certificates)
    Testnet,
}

pub trait Engine {
    fn params(&self, net: Network) -> Result<ConsensusParams>;
    fn verifier(&self) -> Box<dyn WorkVerifier>;
    fn seal(&self, header: &mut Header) -> Result<Certificate>;
}

#[derive(Parser)]
#[command(version, about = "Bombyx node and command-line tools")]
pub struct Cli {
    /// Network
    #[arg(long, global = true, value_enum, default_value_t = Network::Devnet)]
    network: Network,
    /// Chain data file (default `<network>.redb`)
    #[arg(long, global = true)]
    data: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a new key (32-byte seed stored as hex, file mode 0600)
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Show the address of a key
    Address {
        #[arg(long)]
        key: PathBuf,
    },
    /// Mine N blocks offline, each followed by a ledger block that includes it; rewards go to the key's address
    Mine {
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value_t = 1)]
        blocks: u64,
        #[command(flatten)]
        vote: produce::VoteArgs,
    },
    /// Send a transfer offline in a new ledger block
    Send {
        #[arg(long)]
        key: PathBuf,
        /// Recipient address (64 hex digits)
        #[arg(long)]
        to: String,
        /// Amount in BOMX, up to 8 decimal places, such as 1.5
        #[arg(long)]
        amount: String,
        /// Fee in atoms
        #[arg(long, default_value_t = 10_000)]
        fee: u64,
        #[command(flatten)]
        vote: produce::VoteArgs,
    },
    /// Show a balance
    Balance {
        #[arg(long)]
        address: String,
    },
    /// Show chain status
    Info,
    /// Run a P2P node
    Run {
        /// Listen address, such as 0.0.0.0:18444
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
        /// Static peer `host:port`, domain names allowed and resolved at startup; reconnected whenever it drops (repeatable)
        #[arg(long, value_parser = bombyx_wallet::http::resolve)]
        connect: Vec<std::net::SocketAddr>,
        /// Seed node host:port, domain names allowed (repeatable); added to the address book to discover other nodes through GetAddr
        #[arg(long)]
        seed: Vec<String>,
        /// Number of automatic outbound connections, chosen from the address book (at most one per IPv4 /16)
        #[arg(long, default_value_t = bombyx_net::node::MAX_OUTBOUND)]
        max_outbound: usize,
        /// Accept and relay loopback and private addresses in the address book (private network testing only)
        #[arg(long)]
        allow_private: bool,
        /// Mine, paying rewards to this key's address
        #[arg(long)]
        mine_key: Option<PathBuf>,
        /// Delay between mining attempts in milliseconds
        #[arg(long, default_value_t = 0)]
        mine_interval_ms: u64,
        #[command(flatten)]
        vote: produce::VoteArgs,
        #[command(flatten)]
        json_rpc: JsonRpcArgs,
    },
    /// Call a node JSON-RPC method; string results print as is, others as single-line JSON (for scripts)
    Rpc {
        #[command(flatten)]
        rpc: RpcArgs,
        /// Method name (docs/en/specs/node-rpc.md section 5)
        method: String,
        /// Parameters as a JSON array or object (default `[]`)
        params: Option<String>,
    },
    /// Query a running node over RPC
    NodeInfo {
        #[command(flatten)]
        rpc: RpcArgs,
    },
    /// List connections and an address book summary over RPC
    NodePeers {
        #[command(flatten)]
        rpc: RpcArgs,
    },
    /// Send a transfer through a running node over RPC, signed locally
    NodeSend {
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: String,
        /// Amount in BOMX
        #[arg(long)]
        amount: String,
        /// Fee in atoms; default is 2 atoms per transaction byte
        #[arg(long)]
        fee: Option<u64>,
    },
    /// Native orders: open orders, sign off-chain authorizations, submit order actions, and query over RPC
    Order {
        #[command(subcommand)]
        cmd: order::OrderCmd,
    },
    /// Contracts: build, deploy, call, query accounts and receipts, and derive PDAs
    Contract {
        #[command(subcommand)]
        cmd: contract::ContractCmd,
    },
    /// Wallet: encrypted keystore, mnemonic backup, and multi-address payments
    Wallet {
        #[command(subcommand)]
        cmd: wallet::WalletCmd,
    },
    /// Release artifacts: ML-DSA-65 public key export, signing, and verification
    Release {
        #[command(subcommand)]
        cmd: release::ReleaseCmd,
    },
}

pub struct Service {
    pub node: std::sync::Arc<bombyx_net::NodeHandle>,
    pub templates: work::Templates,
    pub stop: Stop,
    fee_cache: std::sync::Mutex<std::collections::HashMap<bombyx_primitives::Hash48, Vec<u64>>>,
    pub(crate) sim_busy: std::sync::Mutex<()>,
}

impl Service {
    pub fn new(node: std::sync::Arc<bombyx_net::NodeHandle>) -> Self {
        Self { node, templates: work::Templates::default(), stop: Stop::default(), fee_cache: Default::default(), sim_busy: Default::default() }
    }

    pub fn fee_rates(&self, window: u64) -> Result<(Vec<u64>, usize)> {
        let tip = self.node.info()?.height;
        let mut ids = Vec::new();
        for h in tip.saturating_sub(window.saturating_sub(1))..=tip {
            if let Some(id) = self.node.active_id(h)? {
                ids.push(id);
            }
        }
        let mut cache = self.fee_cache.lock().map_err(|_| "fee cache poisoned".to_string())?;
        cache.retain(|id, _| ids.contains(id));
        let (mut rates, mut blocks) = (Vec::new(), 0);
        for id in ids {
            let r = match cache.entry(id) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => {
                    let Some(fees) = self.node.block_fees(id)? else { continue };
                    v.insert(fees.iter().map(|f| f.byte_fee / u64::from(f.size.max(1))).collect())
                }
            };
            rates.extend_from_slice(r);
            blocks += 1;
        }
        rates.sort_unstable();
        Ok((rates, blocks))
    }
}

#[derive(Default)]
pub struct Stop {
    flag: std::sync::Mutex<bool>,
    cv: std::sync::Condvar,
}

impl Stop {
    pub fn request(&self) {
        *self.flag.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.cv.notify_all();
    }

    pub fn requested(&self) -> bool {
        *self.flag.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn wait(&self) {
        let mut g = self.flag.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*g {
            g = self.cv.wait(g).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// JSON-RPC server options
#[derive(clap::Args, Debug, Clone, Default)]
pub struct JsonRpcArgs {
    /// JSON-RPC listen address; a non-loopback address also needs --rpc-allow
    #[arg(long)]
    pub json_rpc: Option<std::net::SocketAddr>,
    /// Allowed source network in CIDR notation (repeatable); loopback is always allowed
    #[arg(long)]
    pub rpc_allow: Vec<rpc::Cidr>,
    /// User name, used with --rpc-password-file; without it, `<data file>.cookie` is used
    #[arg(long, requires = "rpc_password_file")]
    pub rpc_user: Option<String>,
    /// Password file (first line is used)
    #[arg(long, requires = "rpc_user")]
    pub rpc_password_file: Option<PathBuf>,
}

impl JsonRpcArgs {
    fn config(&self, data: &Path) -> Result<Option<(std::net::SocketAddr, rpc::RpcConfig)>> {
        let Some(listen) = self.json_rpc else { return Ok(None) };
        rpc::check_listen(listen, &self.rpc_allow)?;
        let creds = match (&self.rpc_user, &self.rpc_password_file) {
            (Some(u), Some(f)) => rpc::Credentials::from_password_file(u, f)?,
            _ => rpc::Credentials::cookie(&data.with_extension("cookie"))?,
        };
        Ok(Some((listen, rpc::RpcConfig { allow: self.rpc_allow.clone(), creds, limits: rpc::Limits::default() })))
    }
}


struct NetOpts {
    listen: Option<std::net::SocketAddr>,
    connect: Vec<std::net::SocketAddr>,
    seed: Vec<String>,
    max_outbound: usize,
    allow_private: bool,
}

fn resolve_seeds(seeds: &[String]) -> Vec<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let mut out = Vec::new();
    for s in seeds {
        match s.to_socket_addrs() {
            Ok(a) => out.extend(a),
            Err(e) => eprintln!("[node] seed {s}: {e}"),
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn run_node(
    c: Chain,
    cli_data: &Path,
    eng: &dyn Engine,
    net: NetOpts,
    voter: Option<bombyx_net::Voter>,
    mine_key: Option<PathBuf>,
    mine_interval_ms: u64,
    json_rpc: Option<(std::net::SocketAddr, rpc::RpcConfig)>,
) -> Result<()> {
    if mine_key.is_some() && voter.is_none() {
        return Err("--mine-key needs --vote-keystore".into());
    }
    let cfg = bombyx_net::Config {
        listen: net.listen,
        connect: net.connect,
        seeds: resolve_seeds(&net.seed),
        max_outbound: net.max_outbound,
        allow_private: net.allow_private,
        addr_book: Some(cli_data.with_extension("peers")),
        verbose: true,
        ..bombyx_net::Config::default()
    };
    let n = std::sync::Arc::new(bombyx_net::start_with(c, cfg, voter).map_err(|e| e.to_string())?);
    let svc = std::sync::Arc::new(Service::new(n.clone()));
    stop_on_signal(svc.clone())?;
    if let Some(a) = n.local_addr() {
        eprintln!("[node] {} listening on {a}", n.params().network);
    }
    let mut cookie = None;
    if let Some((listen, cfg)) = json_rpc {
        cookie = cfg.creds.cookie_path().map(Path::to_path_buf);
        let a = rpc::spawn(listen, cfg, svc.clone())?;
        eprintln!("[node] json-rpc on {a}");
    }
    match mine_key {
        None => svc.stop.wait(),
        Some(key) => mine_loop(&svc, eng, &key, mine_interval_ms)?,
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    if let Some(p) = cookie {
        let _ = std::fs::remove_file(p);
    }
    eprintln!("[node] stopped");
    Ok(())
}

fn stop_on_signal(svc: std::sync::Arc<Service>) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_io().build().map_err(|e| e.to_string())?;
    let (mut term, mut int) = {
        let _g = rt.enter();
        use tokio::signal::unix::{SignalKind, signal};
        (signal(SignalKind::terminate()).map_err(|e| e.to_string())?, signal(SignalKind::interrupt()).map_err(|e| e.to_string())?)
    };
    std::thread::Builder::new()
        .name("signals".into())
        .spawn(move || {
            let s = rt.block_on(async {
                tokio::select! {
                    _ = term.recv() => "SIGTERM",
                    _ = int.recv() => "SIGINT",
                }
            });
            eprintln!("[node] {s}: shutting down");
            svc.stop.request();
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn mine_loop(svc: &Service, eng: &dyn Engine, key: &Path, mine_interval_ms: u64) -> Result<()> {
    let n = &svc.node;
    let payee = address_of(&load_key(key)?);
    while !svc.stop.requested() {
        let t = match svc.templates.issue(n, payee) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("[miner] template: {e}");
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
        };
        let mut header = t.header;
        if header.timestamp > now() + 2 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            continue;
        }
        let t = std::time::Instant::now();
        let cert = eng.seal(&mut header)?;
        let sealed = t.elapsed().as_secs_f64();
        let h = header.height;
        match svc.templates.submit(n, &header, cert) {
            Ok((id, o)) => eprintln!("[miner] height {h} id {id} seal {sealed:.3}s -> {o:?}"),
            Err(e) => eprintln!("[miner] height {h} rejected: {e}"),
        }
        if mine_interval_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(mine_interval_ms));
        }
    }
    Ok(())
}

fn rpc_address(n: &bombyx_net::NodeHandle, s: &str) -> Result<bombyx_crypto::Address> {
    let net = NetClass::of(n.params().network)?;
    match bombyx_wallet::parse_user_address_any(s)? {
        (Some(g), _) if g != net => Err(format!("address is for the {} network, this node runs {}", g.name(), net.name())),
        (_, a) => Ok(a),
    }
}

fn node_send(rpc: &Rpc, key: &Path, to: &str, amount: &str, fee: Option<u64>, chain: &bombyx_tx::ChainId, net: NetClass) -> Result<()> {
    let from = load_key(key)?;
    let from_addr = address_of(&from);
    let coins: Vec<_> = spendable(rpc, from_addr)?.into_iter().map(|(op, o)| (op, o, &from)).collect();
    let fee = fee.map(Amount::from_atoms).transpose().map_err(|e| e.to_string())?;
    let to = parse_user_address(to, net)?;
    bombyx_wallet::rpc::check_payee(rpc, to)?;
    let reg = bombyx_wallet::rpc::registered(rpc, [from_addr])?;
    let (tx, fee) = build_payment(chain, &coins, &reg, to, parse_bomx(amount)?, fee, from_addr)?;
    println!("txid {}\nfee {fee} size {}", submit_tx(rpc, &tx)?, tx.encode().len());
    Ok(())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn open(data: &Path, p: &ConsensusParams, eng: &dyn Engine) -> Result<Chain> {
    Chain::open(data, p.clone(), eng.verifier()).map_err(|e| e.to_string())
}

pub fn run(cli: Cli, eng: &dyn Engine) -> Result<()> {
    if cli.network == Network::DevnetPouw && matches!(cli.cmd, Cmd::Run { .. } | Cmd::Mine { .. } | Cmd::Send { .. } | Cmd::Balance { .. } | Cmd::Info) {
        return Err("devnet-pouw is for RPC clients only; run a PoUW node with bombyxd-pouw --network devnet".into());
    }
    let p = eng.params(cli.network)?;
    let net = NetClass::of(p.network)?;
    bombyx_wallet::rpc::sign_for(p.network, p.chain_id);
    let data = cli.data.unwrap_or_else(|| PathBuf::from(format!("{}.redb", p.network)));
    match cli.cmd {
        Cmd::Keygen { out } => {
            if out.exists() {
                return Err(format!("{} already exists; refusing to overwrite", out.display()));
            }
            let mut seed = [0u8; SEED_LEN];
            getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
            write_secret(&out, &hex::encode(seed))?;
            println!("{}", address_of(&Keypair::from_seed(&seed)).to_text(net));
        }
        Cmd::Address { key } => println!("{}", address_of(&load_key(&key)?).to_text(net)),
        Cmd::Mine { key, blocks, vote } => {
            let c = open(&data, &p, eng)?;
            let payee = address_of(&load_key(&key)?);
            let o = produce::Offline { chain: &c, eng, voter: vote.require(&data, &c)? };
            for _ in 0..blocks {
                let b = o.mine(payee)?;
                let m = b.mined.last().ok_or("ledger block without mined block")?;
                println!("mining_height {} mined {} height {} id {}", m.header.height, m.id(), b.header.ledger_height, b.id());
            }
        }
        Cmd::Send { key, to, amount, fee, vote } => {
            let c = open(&data, &p, eng)?;
            let from = load_key(&key)?;
            let from_addr = address_of(&from);
            let to = parse_user_address(&to, net)?;
            if let Some(a) = c.account(&to.0).map_err(|e| e.to_string())? {
                return Err(bombyx_wallet::rpc::payee_error(a.executable));
            }
            let amount = parse_bomx(&amount)?;
            let fee = Amount::from_atoms(fee).map_err(|e| e.to_string())?;
            let need = amount.checked_add(fee).map_err(|e| e.to_string())?;
            let mh = c.tip().map_err(|e| e.to_string())?.1.mining_height;
            let mut coins = c.spendable(&from_addr, mh).map_err(|e| e.to_string())?;
            coins.sort_by_key(|(_, e)| std::cmp::Reverse(e.out.value));
            let mut picked = Vec::new();
            let mut total = Amount::ZERO;
            for (op, e) in coins {
                if total >= need {
                    break;
                }
                total = total.checked_add(e.out.value).map_err(|e| e.to_string())?;
                picked.push((op, e.out, &from));
            }
            if total < need {
                return Err(format!("insufficient spendable funds: have {total}, need {need}"));
            }
            let mut outs = vec![TxOut::pay(amount, to)];
            let change = total.checked_sub(need).map_err(|e| e.to_string())?;
            if change > Amount::ZERO {
                outs.push(TxOut::pay(change, from_addr));
            }
            let tx = build_signed_transfer(&c.params().chain_id, &picked, outs).map_err(|e| e.to_string())?;
            let txid = tx.txid();
            let o = produce::Offline { chain: &c, eng, voter: vote.require(&data, &c)? };
            let b = o.ledger(vec![], vec![tx])?;
            println!("txid {txid}\nincluded in height {} id {}", b.header.ledger_height, b.id());
        }
        Cmd::Balance { address } => {
            let c = open(&data, &p, eng)?;
            let a = parse_user_address(&address, net)?;
            let h = c.tip().map_err(|e| e.to_string())?.1.mining_height;
            let all = c.utxos_for(&a).map_err(|e| e.to_string())?;
            let spend = c.spendable(&a, h).map_err(|e| e.to_string())?;
            let sum = |v: &[(bombyx_tx::OutPoint, bombyx_chain::UtxoEntry)]| {
                Amount::sum(v.iter().map(|(_, e)| e.out.value)).map_err(|e| e.to_string())
            };
            println!("total     {}\nspendable {}\nutxos     {}", sum(&all)?, sum(&spend)?, all.len());
        }
        Cmd::Run { listen, connect, seed, max_outbound, allow_private, mine_key, mine_interval_ms, vote, json_rpc } => {
            let net = NetOpts { listen, connect, seed, max_outbound, allow_private };
            let json_rpc = json_rpc.config(&data)?;
            let c = open(&data, &p, eng)?;
            let voter = vote.load(&data, &c)?;
            run_node(c, &data, eng, net, voter, mine_key, mine_interval_ms, json_rpc)?;
        }
        Cmd::Rpc { rpc, method, params } => {
            let params: serde_json::Value = serde_json::from_str(params.as_deref().unwrap_or("[]")).map_err(|e| format!("params: {e}"))?;
            match rpc.require()?.call(&method, params)? {
                serde_json::Value::String(s) => println!("{s}"),
                v => println!("{v}"),
            }
        }
        Cmd::NodeInfo { rpc } => print_json(&rpc.require()?.call("getinfo", serde_json::json!([]))?)?,
        Cmd::NodePeers { rpc } => print_json(&rpc.require()?.call("getpeers", serde_json::json!([]))?)?,
        Cmd::NodeSend { rpc, key, to, amount, fee } => node_send(&rpc.require()?, &key, &to, &amount, fee, &p.chain_id, net)?,
        Cmd::Order { cmd } => {
            order::run(cmd, &p.chain_id, p.dev_fund)?;
        }
        Cmd::Wallet { cmd } => wallet::run(cmd, &p)?,
        Cmd::Release { cmd } => release::run(cmd)?,
        Cmd::Contract { cmd } => contract::run(cmd, &p, net)?,
        Cmd::Info => {
            let c = open(&data, &p, eng)?;
            let (id, e) = c.tip().map_err(|e| e.to_string())?;
            let m = c.mindex(&e.last_mined).map_err(|e| e.to_string())?.ok_or("missing last mined block")?;
            println!(
                "network       {}\nheight        {}\nslot          {}\ntip           {}\nmining_height {}\nlast_mined    {}\ntimestamp     {}\ntarget        {:#x}\nchainwork     {:#x}\nfinal_epochs  {}",
                c.params().network, e.ledger_height, e.slot, id, e.mining_height, e.last_mined, m.timestamp, m.target, e.work, e.final_epochs
            );
        }
    }
    Ok(())
}

fn print_json(v: &serde_json::Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v).map_err(|e| e.to_string())?);
    Ok(())
}

pub fn main_with(eng: &dyn Engine) {
    if let Err(e) = run(Cli::parse(), eng) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
