use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use bombyx_consensus::WorkVerifier;
use bombyx_wallet::http::http;
use bombyx_crypto::Keypair;
use bombyx_wallet::http::Endpoint;
use bombyx_wallet::rpc::RpcArgs;
use bombyx_wallet::{Result, address_of, load_key, parse_bomx, parse_user_address, parse_user_address_any};
use std::sync::Arc;
use clap::{Parser, Subcommand};

use bombyx_channel::server::{bind_and_serve, serve_until_signal};

use crate::api::{App, Limits, WebLimits, public_mining_router, public_router, router};
use crate::payout::{PayoutConfig, Step, step};
use crate::pool::{Config, MAX_SHARE_SHIFT, Pool};
use crate::store::Store;
use crate::vardiff::{DEFAULT_VARDIFF_TARGET_SECS, VardiffConfig};

#[derive(Parser)]
#[command(about = "Bombyx mining pool")]
pub struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Cmd {
    /// Run the pool service
    Serve {
        /// Node JSON-RPC
        #[command(flatten)]
        rpc: RpcArgs,
        /// Listen address (ML-KEM-768 encrypted channel by default, authenticated by the pool address key)
        #[arg(long)]
        listen: SocketAddr,
        /// Pool address key (`<file>[:index]`): coinbase recipient and encrypted channel identity; also the payout hot wallet with `--payout`.
        /// Required in encrypted mode
        #[arg(long)]
        key: Option<PathBuf>,
        /// Pool address (64 hex digits). Optional with --key, which then supplies it; if given, it must match
        #[arg(long)]
        address: Option<String>,
        /// Plain HTTP (loopback or private addresses only, for development); --address without --key is enough in this mode
        #[arg(long)]
        plaintext: bool,
        /// Store file
        #[arg(long)]
        data: PathBuf,
        /// Share target = block target × 2^share_shift
        #[arg(long, default_value_t = 8)]
        share_shift: u32,
        /// Pool fee (basis points)
        #[arg(long, default_value_t = 100)]
        fee_bps: u64,
        /// PPLNS window = window_factor × expected work per block
        #[arg(long, default_value_t = 2)]
        window_factor: u64,
        /// Interval between maturity checks and payouts (seconds)
        #[arg(long, default_value_t = 10)]
        settle_secs: u64,
        /// Enable payouts (hot wallet = --key); otherwise only record balances
        #[arg(long, requires = "key")]
        payout: bool,
        /// Minimum amount owed before a miner is paid (BOMX)
        #[arg(long, default_value = "1")]
        min_payout: String,
        /// Maximum recipients per payout transaction
        #[arg(long, default_value_t = 50)]
        payout_outputs: usize,
        /// Shares per second per miner address (4 times this per peer IP); 0 = unlimited
        #[arg(long, default_value_t = 20)]
        share_rate: u64,
        /// Share burst limit (4 times this per peer IP)
        #[arg(long, default_value_t = 100)]
        share_burst: u64,
        /// Read-only plain HTTP endpoint for browsers (info/miner/blocks/payouts/stats, GET only); loopback or private addresses only
        #[arg(long)]
        public_listen: Option<SocketAddr>,
        /// Also expose browser mining routes (GET /v1/job and POST /v1/web-share for 0x8005 plain shares) on --public-listen
        #[arg(long, requires = "public_listen")]
        public_mining: bool,
        /// Web shares per second per client IP on --public-mining (0 = unlimited)
        #[arg(long, default_value_t = 2)]
        web_share_rate: u64,
        /// Web share burst limit per client IP on --public-mining
        #[arg(long, default_value_t = 8)]
        web_share_burst: u64,
        /// Enable per-worker variable share difficulty (vardiff) for workers requesting /v1/job?address=&worker=
        #[arg(long)]
        vardiff: bool,
        /// Target seconds between shares per worker when --vardiff is enabled
        #[arg(long, default_value_t = DEFAULT_VARDIFF_TARGET_SECS)]
        vardiff_target_secs: u64,
        /// Hardest share_shift allowed by --vardiff (0 = block target)
        #[arg(long, default_value_t = 0)]
        vardiff_min_shift: u32,
        /// Easiest share_shift allowed by --vardiff (defaults to share_shift + 4)
        #[arg(long)]
        vardiff_max_shift: Option<u32>,
        /// Hold a shared lock on this file while proving plain-share blocks so a local prover with --yield-to pauses
        #[arg(long)]
        hold_lock: Option<PathBuf>,
    },
    /// Show miner statistics
    Stats {
        #[arg(long)]
        pool: Endpoint,
        #[arg(long)]
        address: String,
    },
    /// List the pool's blocks and their accounting
    Blocks {
        #[arg(long)]
        pool: Endpoint,
    },
    /// List payout records
    Payouts {
        #[arg(long)]
        pool: Endpoint,
    },
}

struct Payer {
    key: Arc<Keypair>,
    cfg: PayoutConfig,
}

struct Serve {
    listen: SocketAddr,
    public_listen: Option<SocketAddr>,
    public_mining: bool,
    settle_secs: u64,
    limits: Limits,
    web_limits: WebLimits,
}

fn serve_cmd(pool: Pool, sv: Serve, identity: Option<Arc<Keypair>>, payer: Option<Payer>) -> Result<()> {
    let Serve { listen, public_listen, public_mining, settle_secs, limits, web_limits } = sv;
    if let Some(p) = public_listen
        && !bombyx_channel::server::is_private(p.ip())
    {
        return Err(format!("--public-listen {p}: only loopback or private addresses are allowed; put a reverse proxy in front"));
    }
    if identity.is_none() && !bombyx_channel::server::is_private(listen.ip()) {
        return Err(format!("{listen}: plaintext pool must bind a loopback or private address"));
    }
    eprintln!("[pool] network {} address {} maturity {}", pool.network, pool.cfg.address.to_text(pool.net), pool.maturity);
    let app = App::with_web_limits(pool, limits, web_limits);
    let app_stop = app.clone();
    let prover_worker = if app.pool.has_plain() {
        let rx = app.pool.enable_async_plain();
        let a3 = app.clone();
        Some(std::thread::spawn(move || {
            for task in rx {
                a3.pool.prove_pending(task);
            }
        }))
    } else {
        None
    };
    let a2 = app.clone();
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(Duration::from_secs(settle_secs.max(1))) {
            match a2.pool.settle() {
                Ok(done) => {
                    for b in done {
                        eprintln!("[pool] block {} height {} {}", b.id, b.height, b.status.name());
                    }
                }
                Err(e) => eprintln!("[pool] settle: {e}"),
            }
            if let Some(p) = &payer {
                match step(&a2.pool, &p.key, &p.cfg, bombyx_wallet::http::now()) {
                    Ok(Step::Idle) => {}
                    Ok(Step::Advanced { id, status }) => eprintln!("[pool] payout {id} {}", status.name()),
                    Ok(Step::Created { id, status, total, fee, outputs }) => {
                        eprintln!("[pool] payout {id} created: {outputs} outputs, total {total}, fee {fee}, {}", status.name())
                    }
                    Ok(Step::Insolvent { balance, need }) => eprintln!("[pool] payout skipped: hot wallet {balance} < owed + fee {need}"),
                    Err(e) => eprintln!("[pool] payout: {e}"),
                }
            }
        }
    });
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let served = rt.block_on(serve_until_signal("pool", async move {
        let main = bind_and_serve("pool", listen, router(app.clone()), identity);
        match public_listen {
            None => main.await,
            Some(p) => {
                let pub_app = if public_mining { public_mining_router(app) } else { public_router(app) };
                let public = bind_and_serve("pool-public", p, pub_app, None);
                tokio::try_join!(main, public).map(|_| ())
            }
        }
    }));
    drop(rt);
    app_stop.pool.stop_async_plain();
    drop(stop);
    worker.join().map_err(|_| "pool worker panicked".to_string())?;
    if let Some(pw) = prover_worker {
        pw.join().map_err(|_| "pool prover worker panicked".to_string())?;
    }
    served
}

pub struct Backends {
    pub work: Box<dyn WorkVerifier>,
    pub plain: Option<Box<dyn bombyx_pouw::plain::PlainShareBackend>>,
}

impl Backends {
    pub fn work(work: Box<dyn WorkVerifier>) -> Self {
        Self { work, plain: None }
    }
}

pub fn run(cli: Cli, maturity: u64, backends: impl FnOnce() -> Backends) -> Result<()> {
    match cli.cmd {
        Cmd::Serve {
            rpc,
            listen,
            key,
            address,
            plaintext,
            data,
            share_shift,
            fee_bps,
            window_factor,
            settle_secs,
            payout,
            min_payout,
            payout_outputs,
            share_rate,
            share_burst,
            public_listen,
            public_mining,
            web_share_rate,
            web_share_burst,
            vardiff,
            vardiff_target_secs,
            vardiff_min_shift,
            vardiff_max_shift,
            hold_lock,
        } => {
            let rpc = rpc.require()?;
            let key = key.map(|k| load_key(&k).map(Arc::new)).transpose()?;
            let net = bombyx_wallet::rpc::node_net(&rpc)?;
            let address = match (&key, address) {
                (Some(k), None) => address_of(k),
                (Some(k), Some(a)) => {
                    let a = parse_user_address(&a, net)?;
                    if address_of(k) != a {
                        return Err(format!("--key {} does not match --address {}", address_of(k).to_text(net), a.to_text(net)));
                    }
                    a
                }
                (None, Some(a)) if plaintext => parse_user_address(&a, net)?,
                (None, _) => return Err("give --key (the pool address key); only --plaintext may run with --address alone".into()),
            };
            let vardiff_cfg = if vardiff {
                let mut vd = VardiffConfig::enabled_defaults(share_shift);
                vd.target_secs = vardiff_target_secs;
                vd.min_shift = vardiff_min_shift;
                vd.max_shift = vardiff_max_shift.unwrap_or_else(|| share_shift.saturating_add(4).min(MAX_SHARE_SHIFT));
                vd
            } else {
                VardiffConfig::disabled(share_shift)
            };
            let cfg = Config { rpc, address, share_shift, fee_bps, window_factor, vardiff: vardiff_cfg };
            let identity = if plaintext { None } else { key.clone() };
            let payer = match (payout, key) {
                (false, _) | (true, None) => None,
                (true, Some(key)) => {
                    let pc = PayoutConfig {
                        min_payout: parse_bomx(&min_payout)?,
                        max_outputs: payout_outputs,
                    };
                    pc.check()?;
                    Some(Payer { key, cfg: pc })
                }
            };
            let b = backends();
            let mut pool = Pool::new(cfg, Store::open(&data)?, b.work, maturity)?;
            if let Some(plain) = b.plain {
                pool = pool.with_plain(plain);
            }
            if let Some(lock_path) = hold_lock {
                pool = pool.with_hold_lock(lock_path);
            }
            let limits = Limits { rate: share_rate, burst: share_burst };
            let web_limits = WebLimits { rate: web_share_rate, burst: web_share_burst };
            serve_cmd(pool, Serve { listen, public_listen, public_mining, settle_secs, limits, web_limits }, identity, payer)
        }
        Cmd::Stats { pool, address } => {
            parse_user_address_any(&address)?;
            println!("{}", http(pool, "GET", &format!("/v1/miner/{}", address.trim()), &[], b"")?.text()?);
            Ok(())
        }
        Cmd::Blocks { pool } => {
            println!("{}", serde_json::Value::Array(all_pages(pool, "/v1/blocks", "blocks")?));
            Ok(())
        }
        Cmd::Payouts { pool } => {
            println!("{}", serde_json::Value::Array(all_pages(pool, "/v1/payouts", "payouts")?));
            Ok(())
        }
    }
}

fn all_pages(pool: Endpoint, path: &str, key: &str) -> Result<Vec<serde_json::Value>> {
    let mut out = Vec::new();
    let mut before: Option<u64> = None;
    loop {
        let q = before.map_or_else(|| format!("{path}?limit=100"), |b| format!("{path}?limit=100&before={b}"));
        let v = http(pool, "GET", &q, &[], b"")?.json()?;
        out.extend(v[key].as_array().ok_or_else(|| format!("{path}: missing {key}"))?.iter().cloned());
        match v["next_before"].as_u64() {
            Some(b) if before != Some(b) => before = Some(b),
            _ => return Ok(out),
        }
    }
}

pub fn main_with(maturity: u64, backends: impl FnOnce() -> Backends) {
    if let Err(e) = run(Cli::parse(), maturity, backends) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
