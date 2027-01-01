use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};

use bombyx_primitives::{Amount, Hash48};
use bombyx_tx::order::{avail_msg, receipt_msg};
use bombyx_tx::{ChainId, EscrowLock, Lock};
use bombyx_wallet::auth::{AuthFile, AuthRequest};
use bombyx_wallet::signer::Signer;
use bombyx_wallet::rpc::{Rpc, RpcArgs, state};
use bombyx_wallet::service::{input_commitment, manifest_hash, result_commitment};
use bombyx_wallet::{Result, load_key, parse_bomx, parse_hash, read_file};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};

use crate::api::{App, RpcChain, router};
use crate::client::{Client, Endpoint, info};
use crate::pricing::{Manifest, Meter, Pricer, ToolMeter, Usage};
use crate::provider::Policy;
use crate::rules::{Gateway, Limits, Model, chain_view, settled_cumulative};
use crate::store::Store;

const DEFAULT_NETWORK: &str = "bombyx-devnet";

#[derive(Parser)]
#[command(name = "bombyx-gw", about = "Bombyx task gateway (devnet)")]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Run the gateway (ML-KEM-768 encrypted channel by default, authenticated by the gateway key; each request is ML-DSA signed)
    Serve {
        #[arg(long)]
        data: PathBuf,
        /// Gateway key (its address must be in the order terms)
        #[arg(long)]
        key: PathBuf,
        /// Node JSON-RPC
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long, default_value = DEFAULT_NETWORK)]
        network: String,
        /// Manifest file of a model this gateway serves (repeatable, paired in order with `--tokenizer`)
        #[arg(long, required = true)]
        manifest: Vec<PathBuf>,
        /// `tokenizer.json` for each manifest (SHA-256 must match the manifest)
        #[arg(long, required = true)]
        tokenizer: Vec<PathBuf>,
        /// Tool manifest (repeatable, paired in order with `--tool-weights`); its fallback must be one of the `--manifest` models
        #[arg(long)]
        tool_manifest: Vec<PathBuf>,
        /// Canonical `weights.json` for each tool manifest (hash must match the manifest)
        #[arg(long)]
        tool_weights: Vec<PathBuf>,
        /// Plain HTTP (loopback or private addresses only, for development)
        #[arg(long)]
        plaintext: bool,
        /// Read-only plain HTTP endpoint for browsers (info/providers/model manifest and tokenizer, GET only); loopback or private addresses only
        #[arg(long)]
        public_listen: Option<SocketAddr>,
        /// Days to keep results: input and result bytes of settled batches are deleted this long after their last event (commitments, authorizations, and events stay). Never deleted by default
        #[arg(long)]
        retain_days: Option<u64>,
        #[arg(long)]
        allow_provider_manifests: bool,
    },
    /// Operator: remove a community-registered manifest from the gateway store
    RemoveManifest {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        manifest: String,
    },
    /// Show the gateway's view of an order (progress, batches, events; open to all three parties)
    View {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        order: String,
    },
    /// Development: write `manifest.json` and `tokenizer.json` for a toy model (word-level tokenizer, model name toy-1)
    DevModel {
        #[arg(long)]
        dir: PathBuf,
        /// Price per 1000 input tokens (atoms)
        #[arg(long)]
        price_in: u64,
        /// Price per 1000 output tokens (atoms)
        #[arg(long)]
        price_out: u64,
        #[arg(long, default_value_t = 16)]
        max_output: u64,
    },
    /// Development: deterministic echo model (request lines on stdin, result lines on stdout; output = last message in upper case)
    DevEcho,
    #[command(subcommand)]
    Customer(CustomerCmd),
    #[command(subcommand)]
    Provider(ProviderCmd),
    #[command(subcommand)]
    Arbitrator(ArbitratorCmd),
}

/// Arbitrator: list disputes, fetch evidence, and hand over rulings. Rulings are signed with `bombyxd order sign ruling` and submitted with `bombyxd order act ruling`
#[derive(Subcommand)]
pub enum ArbitratorCmd {
    /// List this arbitrator's pending micro-batches disputed on chain (all pages): `<order> <seq> price <atoms> cumulative <atoms> arb_deadline <height> ruled <bool>`
    Disputes {
        #[command(flatten)]
        conn: Conn,
    },
    /// Fetch the evidence of a disputed micro-batch, check it against the on-chain input and result commitments, and save it to `<dir>/<order>-<seq>.{input,result,view.json}`
    Evidence {
        #[command(flatten)]
        conn: Conn,
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        order: String,
        #[arg(long)]
        seq: u64,
    },
    /// Store a ruling authorization file at the gateway (pre-checked against consensus rules, not submitted on chain; any of the three parties can fetch and submit it)
    PostRuling {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        order: String,
        #[arg(long)]
        seq: u64,
        /// Output of `bombyxd order sign … ruling`
        #[arg(long)]
        auth: PathBuf,
    },
}

#[derive(Args, Clone)]
pub struct Conn {
    /// Gateway endpoint: `host:port` (encrypted channel) or `plain://host:port` (plain text, for development)
    #[arg(long)]
    pub gateway: Endpoint,
    #[arg(long)]
    pub key: PathBuf,
    #[arg(long, default_value = DEFAULT_NETWORK)]
    pub network: String,
    /// Authorization file directory
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
    /// Key pre-unlocked by a long-running process (when set, the `key` file is not read)
    #[arg(skip)]
    pub unlocked: Option<bombyx_wallet::account::KeySource>,
    /// Sign via `wallet serve` (when set, no local key is used; see `bombyx_wallet::signer`)
    #[arg(skip)]
    pub wallet: Option<bombyx_wallet::signer::WalletLink>,
    #[arg(skip)]
    pub service: Arc<OnceLock<bombyx_crypto::Address>>,
}

#[derive(Subcommand)]
pub enum CustomerCmd {
    /// Send an unsigned order draft (`bombyxd order propose --out`) through the gateway to the provider in its terms
    PostProposal {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        draft: PathBuf,
    },
    /// Fetch the draft accepted by the provider (then check, sign, and submit it with `bombyxd order open --draft`)
    FetchAccepted {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        order: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Quote at manifest prices (no signing, no upload)
    Quote {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        input: PathBuf,
    },
    /// Sign a pre-authorization and upload a micro-batch (price = quote)
    SubmitBatch {
        #[command(flatten)]
        conn: Conn,
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        order: String,
        #[arg(long)]
        manifest: PathBuf,
        /// JSONL input file
        #[arg(long)]
        input: PathBuf,
        /// Maximum quote (BOMX): a higher quote is not signed
        #[arg(long)]
        max_price: Option<String>,
        /// Delivery deadline = chain tip + this many blocks. Must exceed 2K + the grace period (90 blocks) for the grace period to bind the provider; otherwise avail can be fetched as soon as the result is submitted
        #[arg(long, default_value_t = 120)]
        deliver_in: u64,
        /// Forbid the provider from mining with plain witness shares (off-chain field, enforced voluntarily by provider software; allowed by default)
        #[arg(long)]
        forbid_plain_shares: bool,
    },
    /// Fetch a result and check the gateway signature and result commitment; with `--receipt`, then accept it at the metered amount
    FetchResult {
        #[command(flatten)]
        conn: Conn,
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        order: String,
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        receipt: bool,
    },
}

/// Automatic order acceptance policy (signs and locks bonds)
#[derive(Args, Clone, Default)]
pub struct AcceptArgs {
    /// Automatically accept proposals relayed by the gateway under this policy; needs --rpc, --arbitrator, --max-budget, --max-bond-ratio, and --max-bond-total.
    /// With --rpc, the provider also watches its orders and challenges a unilateral close that reports less than the latest customer receipt
    #[arg(long)]
    pub auto_accept: bool,
    /// Accepted arbitrator address (repeatable). Arbitrators can slash bonds, so any other arbitrator is rejected
    #[arg(long = "arbitrator", value_name = "ADDR")]
    pub arbitrators: Vec<String>,
    /// Maximum budget per order (BOMX)
    #[arg(long, value_name = "BOMX")]
    pub max_budget: Option<String>,
    /// Maximum bond / budget ratio (per mille, 0..=1000)
    #[arg(long, value_name = "PERMILLE")]
    pub max_bond_ratio: Option<u32>,
    /// Maximum of bonds already committed plus this order's bond (BOMX)
    #[arg(long, value_name = "BOMX")]
    pub max_bond_total: Option<String>,
    /// Minimum unilateral-close challenge window (blocks)
    #[arg(long, default_value_t = crate::provider::DEFAULT_MIN_CHALLENGE_BLOCKS)]
    pub min_challenge_blocks: u32,
    /// Maximum unilateral-close challenge window (blocks)
    #[arg(long, default_value_t = crate::provider::DEFAULT_MAX_CHALLENGE_BLOCKS)]
    pub max_challenge_blocks: u32,
    /// Minimum order budget (BOMX) to prevent asymmetric open-tx fee drain
    #[arg(long, value_name = "BOMX")]
    pub min_budget: Option<String>,
    /// Minimum customer dispute deposit (BOMX)
    #[arg(long, value_name = "BOMX")]
    pub min_dispute_deposit: Option<String>,
    /// Maximum delivery review window (blocks)
    #[arg(long, default_value_t = crate::provider::DEFAULT_MAX_REVIEW_BLOCKS)]
    pub max_review_blocks: u32,
    /// Maximum dispute arbitration window (blocks)
    #[arg(long, default_value_t = crate::provider::DEFAULT_MAX_ARB_BLOCKS)]
    pub max_arb_blocks: u32,
    #[command(flatten)]
    pub rpc: RpcArgs,
}

impl AcceptArgs {
    pub fn policy(&self, network: &str) -> Result<Option<(Rpc, Policy)>> {
        if !self.auto_accept {
            return Ok(None);
        }
        let net = bombyx_crypto::NetClass::of(network)?;
        let need = |o: &Option<String>, f: &str| o.as_deref().ok_or_else(|| format!("--auto-accept needs {f}")).and_then(parse_bomx);
        if self.arbitrators.is_empty() {
            return Err("--auto-accept needs at least one --arbitrator".into());
        }
        let ratio = self.max_bond_ratio.ok_or("--auto-accept needs --max-bond-ratio")?;
        if ratio > 1000 {
            return Err("--max-bond-ratio is in permille (0..=1000)".into());
        }
        let p = Policy {
            arbitrators: self.arbitrators.iter().map(|a| bombyx_wallet::parse_user_address(a, net)).collect::<Result<_>>()?,
            min_budget: self
                .min_budget
                .as_deref()
                .map(parse_bomx)
                .transpose()?
                .unwrap_or_else(|| Amount::from_atoms(crate::provider::DEFAULT_MIN_BUDGET_ATOMS).unwrap_or(Amount::ZERO)),
            max_budget: need(&self.max_budget, "--max-budget")?,
            max_bond_ratio_permille: ratio,
            max_bond_total: need(&self.max_bond_total, "--max-bond-total")?,
            min_challenge_blocks: self.min_challenge_blocks,
            max_challenge_blocks: self.max_challenge_blocks,
            min_dispute_deposit: self.min_dispute_deposit.as_deref().map(parse_bomx).transpose()?.unwrap_or(Amount::ZERO),
            max_review_blocks: self.max_review_blocks,
            max_arb_blocks: self.max_arb_blocks,
        };
        Ok(Some((self.rpc.require()?, p)))
    }
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum ProviderCmd {
    /// List proposals waiting for this provider and save the drafts as `<dir>/<order>.proposal`
    Proposals {
        #[command(flatten)]
        conn: Conn,
    },
    /// Return an accepted draft (output of `bombyxd order accept --out`)
    PostAccepted {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        order: String,
        #[arg(long)]
        draft: PathBuf,
    },
    /// List batches waiting to run
    Poll {
        #[command(flatten)]
        conn: Conn,
    },
    /// Fetch an input (checks the input commitment)
    FetchInput {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        order: String,
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Fetch a receipt the customer submitted through the gateway (needed for on-chain checkpoints) and save it as `<dir>/<order>-<seq>.receipt`
    FetchReceipt {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        order: String,
        #[arg(long)]
        seq: u64,
    },
    /// Submit a result and save the customer's pre-authorization (needed for on-chain delivery); prints the tip height at which the provider can fetch avail
    SubmitResult {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        order: String,
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        result: PathBuf,
    },
    /// Fetch avail (given only after the grace period, if the customer has not accepted) and save it as `<dir>/<order>-<seq>.avail`
    FetchAvail {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        order: String,
        #[arg(long)]
        seq: u64,
    },
    Register {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        tokenizer: Option<PathBuf>,
    },
    /// Run continuously: heartbeat, accept orders under the policy (if enabled), and dispatch tasks to a worker pool; each worker runs `sh -c <cmd>` with the input on stdin and submits stdout as the result
    Work {
        #[command(flatten)]
        conn: Conn,
        /// Model command; stdout must be OpenAI Batch output lines (see `bombyx-gw dev-echo`). Environment: BOMBYX_ORDER, BOMBYX_SEQ, BOMBYX_WORKER,
        /// BOMBYX_MANIFEST (the batch's manifest ID), BOMBYX_MODEL and BOMBYX_MODEL_DIR (name and directory of the matching `--manifest`),
        /// and BOMBYX_PLAIN_SHARES (`allow`/`forbid`: whether the customer allows plain witness shares)
        #[arg(long)]
        cmd: String,
        /// Manifest file of a model you serve (repeatable); its directory is passed to the command as BOMBYX_MODEL_DIR.
        /// The gateway routes only these models to you. Without it you are listed as serving every model of the gateway
        #[arg(long = "manifest", value_name = "FILE")]
        manifests: Vec<PathBuf>,
        /// Number of parallel workers (for example, one per GPU, selected in the command with BOMBYX_WORKER)
        #[arg(long, default_value_t = 1)]
        workers: u32,
        /// Exit after the current tasks are done
        #[arg(long)]
        once: bool,
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        /// Interval between heartbeats to the gateway (seconds)
        #[arg(long, default_value_t = 30)]
        heartbeat_secs: u64,
        #[arg(long)]
        register_manifests: bool,
        #[arg(long)]
        no_forbid_plain: bool,
        #[command(flatten)]
        accept: AcceptArgs,
    },
    /// Run continuously: local read-only status proxy for the provider console, serving `/v1/provider/stats` (signed as this provider) and `/v1/providers`;
    /// loopback only, token in `<dir>/status.token`
    StatusServe {
        #[command(flatten)]
        conn: Conn,
        #[arg(long, default_value = "127.0.0.1:8093")]
        listen: SocketAddr,
    },
}

pub fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Serve { data, key, rpc, listen, network, manifest, tokenizer, tool_manifest, tool_weights, plaintext, public_listen, retain_days, allow_provider_manifests } => {
            let models = load_models(&manifest, &tokenizer, &tool_manifest, &tool_weights)?;
            serve_cmd(&data, &key, rpc.require()?, listen, &network, models, plaintext, public_listen, retain_days, allow_provider_manifests)
        }
        Cmd::RemoveManifest { data, manifest } => {
            let h = parse_hash(&manifest)?;
            let gw = Gateway::new(ChainId::from_network(DEFAULT_NETWORK), bombyx_crypto::Keypair::from_seed(&[0u8; 32]), Vec::new(), Limits::default())?;
            let store = Store::open(&data, gw)?;
            let removed = store.remove_manifest(&h)?;
            println!("{}", if removed { format!("removed {h}") } else { format!("not found: {h}") });
            Ok(())
        }
        Cmd::View { conn, order } => {
            let v = connect(&conn)?.call("GET", &opath(&parse_hash(&order)?, ""), b"")?.json()?;
            println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
            Ok(())
        }
        Cmd::DevModel { dir, price_in, price_out, max_output } => {
            use crate::pricing::dev;
            let m = dev::manifest(price_in, price_out, max_output).encode();
            let model = Model::new(m.clone().into_bytes(), dev::TOY_TOKENIZER.as_bytes().to_vec())?;
            std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            for (name, data) in [("manifest.json", m.as_str()), ("tokenizer.json", dev::TOY_TOKENIZER)] {
                std::fs::write(dir.join(name), data).map_err(|e| format!("write {name}: {e}"))?;
            }
            println!("manifest {}", model.meter.hash());
            Ok(())
        }
        Cmd::DevEcho => {
            use std::io::{Read, Write};
            let mut input = Vec::new();
            std::io::stdin().read_to_end(&mut input).map_err(|e| e.to_string())?;
            std::io::stdout().write_all(&crate::pricing::dev::echo(&input)?).map_err(|e| e.to_string())
        }
        Cmd::Customer(CustomerCmd::PostProposal { conn, draft }) => {
            let v = connect(&conn)?.call("POST", "/v1/proposals", read_file(&draft)?.as_bytes())?.json()?;
            println!("order {}", v["order"].as_str().ok_or("bad reply")?);
            Ok(())
        }
        Cmd::Customer(CustomerCmd::FetchAccepted { conn, order, out }) => {
            let v = connect(&conn)?.call("GET", &format!("/v1/proposals/{}", parse_hash(&order)?), b"")?.json()?;
            let a = v["accepted"].as_str().ok_or("the provider has not accepted this proposal yet")?;
            std::fs::write(&out, a).map_err(|e| format!("write {}: {e}", out.display()))
        }
        Cmd::Provider(ProviderCmd::Proposals { conn }) => {
            let c = connect(&conn)?;
            let list = c.call("GET", "/v1/provider/proposals", b"")?.json()?;
            for p in list.as_array().ok_or("bad reply")? {
                let o = parse_hash(p["order"].as_str().unwrap_or(""))?;
                let v = c.call("GET", &format!("/v1/proposals/{o}"), b"")?.json()?;
                let d = v["draft"].as_str().ok_or("bad reply")?;
                std::fs::create_dir_all(&conn.dir).map_err(|e| format!("create {}: {e}", conn.dir.display()))?;
                let f = conn.dir.join(format!("{o}.proposal"));
                std::fs::write(&f, d).map_err(|e| format!("write {}: {e}", f.display()))?;
                println!("{o} budget {} bond {} {}", p["budget"], p["bond_required"], f.display());
            }
            Ok(())
        }
        Cmd::Provider(ProviderCmd::PostAccepted { conn, order, draft }) => {
            let path = format!("/v1/proposals/{}", parse_hash(&order)?);
            connect(&conn)?.call("PUT", &path, read_file(&draft)?.as_bytes())?.json()?;
            Ok(())
        }
        Cmd::Customer(CustomerCmd::Quote { conn, manifest, input }) => {
            let (m, input) = (std::fs::read(&manifest).map_err(|e| format!("read manifest: {e}"))?, read_file(&input)?);
            let q = meter(&conn, &m)?.quote(input.as_bytes())?;
            println!("lines {}\ninput_tokens {}\nmax_output_tokens {}\nmax_price {}", q.lines.len(), q.input_tokens, q.max_output_tokens, q.max_price.atoms());
            Ok(())
        }
        Cmd::Customer(CustomerCmd::SubmitBatch { conn, rpc, order, manifest, input, max_price, deliver_in, forbid_plain_shares }) => {
            let (m, input) = (std::fs::read(&manifest).map_err(|e| format!("read manifest: {e}"))?, read_file(&input)?);
            let cap = max_price.as_deref().map(parse_bomx).transpose()?;
            let (seq, cum, price) = submit_batch(&conn, &rpc.require()?, &parse_hash(&order)?, &m, &input, cap, deliver_in, forbid_plain_shares)?;
            println!("seq {seq}\nprice {}\ncumulative {}", price.atoms(), cum.atoms());
            Ok(())
        }
        Cmd::Customer(CustomerCmd::FetchResult { conn, rpc, order, seq, out, receipt }) => {
            let r = fetch_result(&conn, &rpc.require()?, &parse_hash(&order)?, seq, receipt)?;
            std::fs::write(&out, r).map_err(|e| format!("write {}: {e}", out.display()))?;
            println!("result {}", out.display());
            Ok(())
        }
        Cmd::Provider(ProviderCmd::Poll { conn }) => {
            for (o, s) in poll(&conn)? {
                println!("{o} {s}");
            }
            Ok(())
        }
        Cmd::Provider(ProviderCmd::FetchInput { conn, order, seq, out }) => {
            let input = fetch_input(&conn, &parse_hash(&order)?, seq)?;
            std::fs::write(&out, input).map_err(|e| format!("write {}: {e}", out.display()))
        }
        Cmd::Provider(ProviderCmd::FetchReceipt { conn, order, seq }) => {
            let p = fetch_receipt(&conn, &parse_hash(&order)?, seq)?;
            println!("receipt {}", p.display());
            Ok(())
        }
        Cmd::Provider(ProviderCmd::SubmitResult { conn, order, seq, result }) => {
            let r = std::fs::read(&result).map_err(|e| format!("read {}: {e}", result.display()))?;
            println!("avail_after {}", submit_result(&conn, &parse_hash(&order)?, seq, &r)?);
            Ok(())
        }
        Cmd::Provider(ProviderCmd::FetchAvail { conn, order, seq }) => {
            println!("avail {}", fetch_avail(&conn, &parse_hash(&order)?, seq)?.display());
            Ok(())
        }
        Cmd::Provider(ProviderCmd::Register { conn, manifest, tokenizer }) => {
            let (hash, name, created) = crate::provider::register_manifest(&conn, &manifest, tokenizer.as_deref())?;
            println!("manifest {hash}\nname {name}\ncreated {created}");
            Ok(())
        }
        Cmd::Provider(ProviderCmd::Work { conn, cmd, manifests, workers, once, interval_ms, heartbeat_secs, register_manifests, no_forbid_plain, accept }) => {
            let models = manifests.iter().map(|p| crate::provider::Served::load(p)).collect::<Result<Vec<_>>>()?;
            let watch = match accept.rpc.connect()? {
                Some(rpc) => {
                    let p = bombyx_consensus::ConsensusParams::named(&conn.network).ok_or_else(|| format!("unknown network {:?}", conn.network))?;
                    Some((rpc, p.dev_fund))
                }
                None => {
                    eprintln!("[provider] no --rpc: unilateral closes of your orders are not watched, and an under-reported close cannot be challenged");
                    None
                }
            };
            let accept = accept.policy(&conn.network)?;
            crate::provider::work(&conn, crate::provider::WorkOpts { cmd, models, register_manifests, supports_forbid_plain: !no_forbid_plain, workers, once, interval_ms, heartbeat_secs, accept, watch })
        }
        Cmd::Provider(ProviderCmd::StatusServe { conn, listen }) => crate::status::serve(conn, listen),
        Cmd::Arbitrator(ArbitratorCmd::Disputes { conn }) => {
            for d in disputes(&conn)? {
                println!(
                    "{} {} price {} cumulative {} arb_deadline {} ruled {}",
                    d["order"].as_str().unwrap_or("?"),
                    d["seq"],
                    d["price"],
                    d["cumulative"],
                    d["arb_deadline"],
                    d["ruled"]
                );
            }
            Ok(())
        }
        Cmd::Arbitrator(ArbitratorCmd::Evidence { conn, rpc, order, seq }) => {
            let e = evidence(&conn, &rpc.require()?, &parse_hash(&order)?, seq)?;
            println!("tip {}\narb_deadline {}\nprice {}\ncumulative {}", e.tip, e.arb_deadline, e.price.atoms(), e.cumulative.atoms());
            for p in &e.files {
                println!("saved {}", p.display());
            }
            Ok(())
        }
        Cmd::Arbitrator(ArbitratorCmd::PostRuling { conn, order, seq, auth }) => {
            let order = parse_hash(&order)?;
            let f = AuthFile::decode(&read_file(&auth)?)?;
            if f.kind != "ruling" || f.order != order || f.u64("seq")? != seq {
                return Err(format!("{} is not a ruling for order {order} seq {seq}", auth.display()));
            }
            let v = connect(&conn)?.call("POST", &opath(&order, &format!("/batches/{seq}/ruling")), f.encode().as_bytes())?.json()?;
            println!("ruling posted seq {}", v["seq"]);
            Ok(())
        }
    }
}

pub fn disputes(conn: &Conn) -> Result<Vec<Value>> {
    let c = connect(conn)?;
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let path = match &after {
            Some(a) => format!("/v1/arbitrator/disputes?after={a}"),
            None => "/v1/arbitrator/disputes".to_string(),
        };
        let v = c.call("GET", &path, b"")?.json()?;
        out.extend(v["disputes"].as_array().ok_or("bad reply")?.iter().cloned());
        match v["next"].as_str() {
            Some(n) if after.as_deref() != Some(n) => after = Some(parse_hash(n)?.to_string()),
            Some(_) => return Err("gateway returned a non-advancing page cursor".into()),
            None => return Ok(out),
        }
    }
}

pub struct Evidence {
    pub tip: u64,
    pub arb_deadline: u64,
    pub price: Amount,
    pub cumulative: Amount,
    pub files: Vec<PathBuf>,
}

pub fn evidence(conn: &Conn, rpc: &Rpc, order: &Hash48, seq: u64) -> Result<Evidence> {
    let (tip, e, _) = live_escrow(rpc, order)?;
    let p = e.pending.filter(|p| p.seq == seq).ok_or_else(|| format!("order {order} has no pending batch with seq {seq} on chain"))?;
    let arb_deadline = p.arb_deadline.ok_or_else(|| format!("batch {seq} of order {order} is not disputed on chain"))?;
    let c = connect(conn)?;
    let view = c.call("GET", &opath(order, ""), b"")?.json()?;
    let entry = view["batches"].as_array().and_then(|bs| bs.iter().find(|x| x["seq"].as_u64() == Some(seq))).ok_or("batch not in gateway view")?;
    let m = parse_hash(entry["manifest"].as_str().unwrap_or(""))?;
    let input = c.call("GET", &opath(order, &format!("/batches/{seq}/input")), b"")?.ok()?;
    let result = c.call("GET", &opath(order, &format!("/batches/{seq}/result")), b"")?.ok()?;
    check_evidence(&p, &m, order, &input, &result)?;
    std::fs::create_dir_all(&conn.dir).map_err(|e| format!("create {}: {e}", conn.dir.display()))?;
    let (fi, fr, fv) = (file(conn, order, seq, "input"), file(conn, order, seq, "result"), file(conn, order, seq, "view.json"));
    save_bytes(&fi, &input)?;
    save_bytes(&fr, &result)?;
    std::fs::write(&fv, serde_json::to_string_pretty(&view).map_err(|e| e.to_string())?).map_err(|e| format!("write {}: {e}", fv.display()))?;
    Ok(Evidence { tip, arb_deadline, price: p.price, cumulative: p.cumulative, files: vec![fi, fr, fv] })
}

fn check_evidence(p: &bombyx_tx::Pending, manifest: &Hash48, order: &Hash48, input: &[u8], result: &[u8]) -> Result<()> {
    if input_commitment(manifest, order, p.seq, input) != p.input_commitment {
        return Err("gateway input does not match the on-chain input commitment".into());
    }
    if result_commitment(order, p.seq, &p.input_commitment, result) != p.result_commitment {
        return Err("gateway result does not match the on-chain result commitment".into());
    }
    Ok(())
}


pub fn load_models(manifests: &[PathBuf], tokenizers: &[PathBuf], tools: &[PathBuf], weights: &[PathBuf]) -> Result<Vec<Model>> {
    if manifests.len() != tokenizers.len() {
        return Err("give one --tokenizer per --manifest, in the same order".into());
    }
    if tools.len() != weights.len() {
        return Err("give one --tool-weights per --tool-manifest, in the same order".into());
    }
    let read = |p: &PathBuf| std::fs::read(p).map_err(|e| format!("read {}: {e}", p.display()));
    let mut models = Vec::new();
    for (m, t) in manifests.iter().zip(tokenizers) {
        models.push(Model::new(read(m)?, read(t)?).map_err(|e| format!("{}: {e}", m.display()))?);
    }
    for (m, w) in tools.iter().zip(weights) {
        let bytes = read(m)?;
        let fh = crate::pricing::ToolManifest::parse(&bytes).map_err(|e| format!("{}: {e}", m.display()))?.fallback_manifest_hash;
        let fallback = models
            .iter()
            .find(|x| x.meter.hash().to_string() == fh)
            .ok_or_else(|| format!("{}: fallback model {fh} is not among --manifest", m.display()))?;
        let model = Model::tool(bytes, read(w)?, fallback).map_err(|e| format!("{}: {e}", m.display()))?;
        models.push(model);
    }
    for model in &models {
        eprintln!("[gateway] model {} manifest {}", model.meter.name(), model.meter.hash());
    }
    Ok(models)
}

#[allow(clippy::too_many_arguments)]
fn serve_cmd(
    data: &Path,
    key: &Path,
    rpc: Rpc,
    listen: SocketAddr,
    network: &str,
    models: Vec<Model>,
    plaintext: bool,
    public_listen: Option<SocketAddr>,
    retain_days: Option<u64>,
    allow_provider_manifests: bool,
) -> Result<()> {
    if plaintext && !bombyx_channel::server::is_private(listen.ip()) {
        return Err(format!("{listen}: plaintext gateway must bind a loopback or private address"));
    }
    if let Some(p) = public_listen
        && !bombyx_channel::server::is_private(p.ip())
    {
        return Err(format!("--public-listen {p}: only loopback or private addresses are allowed; put a reverse proxy in front"));
    }
    let node = bombyx_wallet::rpc::info(&rpc)?.network;
    if ChainId::from_network(&node) != ChainId::from_network(network) {
        return Err(format!("node is on network {node:?}, but the gateway was started with --network {network:?}"));
    }
    let gw = Gateway::new(ChainId::from_network(network), load_key(key)?, models, Limits::default())?.with_provider_manifests(allow_provider_manifests);
    eprintln!("[gateway] address {}", gw.address.0);
    let identity = (!plaintext).then(|| gw.key.clone());
    let app = App::new(Store::open(data, gw)?, Box::new(RpcChain(rpc)));
    let retain = retain_days.map(|d| d.checked_mul(86_400).ok_or("--retain-days too large")).transpose()?;
    let sweeper = app.clone();
    std::thread::spawn(move || loop {
        let now = crate::api::now();
        if let Err(e) = sweeper.store.sweep_proposals(now) {
            eprintln!("[gateway] proposals sweep: {e}");
        }
        // Only known providers (with prior order history or verified status) can keep community manifests alive
        // via heartbeat, preventing zero-BOMX free keys from pinning expired manifests indefinitely.
        let live_manifests: std::collections::HashSet<Hash48> = sweeper
            .presence
            .live(now)
            .into_iter()
            .filter(|(_, b)| b.known)
            .filter_map(|(_, b)| b.models)
            .flatten()
            .collect();
        match sweeper.store.prune_community_manifests_except(now, crate::rules::COMMUNITY_MANIFEST_TTL_SECS, &live_manifests) {
            Ok(n) if n > 0 => eprintln!("[gateway] manifests sweep: expired {n} unused community manifests"),
            Err(e) => eprintln!("[gateway] manifests sweep: {e}"),
            _ => {}
        }
        match retain.map(|secs| sweeper.store.prune(now, secs)) {
            Some(Ok(n)) if n > 0 => eprintln!("[gateway] retention: deleted {n} blobs"),
            Some(Err(e)) => eprintln!("[gateway] retention: {e}"),
            _ => {}
        }
        std::thread::sleep(std::time::Duration::from_secs(3600));
    });
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let main = bombyx_channel::server::bind_and_serve("gateway", listen, router(app.clone()), identity);
        match public_listen {
            None => main.await,
            Some(p) => {
                let public = bombyx_channel::server::bind_and_serve("gateway-public", p, crate::api::public_router(app), None);
                tokio::try_join!(main, public).map(|_| ())
            }
        }
    })
}

pub fn connect(conn: &Conn) -> Result<Client> {
    let chain = ChainId::from_network(&conn.network);
    let service = match conn.service.get() {
        Some(a) => *a,
        None => {
            let i = info(conn.gateway)?;
            if i.chain != chain {
                return Err(format!("gateway serves chain {}, expected {}", i.chain.0, conn.network));
            }
            *conn.service.get_or_init(|| i.gateway)
        }
    };
    let signer = match (&conn.wallet, &conn.unlocked) {
        (Some(w), _) => Signer::Wallet(w.clone()),
        (None, Some(k)) => Signer::Local(k()),
        (None, None) => Signer::Local(load_key(&conn.key)?),
    };
    Ok(Client { addr: conn.gateway.expecting(service), chain, service, signer })
}

pub fn file(conn: &Conn, order: &Hash48, seq: u64, ext: &str) -> PathBuf {
    conn.dir.join(format!("{order}-{seq}.{ext}"))
}

pub fn latest_receipt(conn: &Conn, order: &Hash48) -> Result<Option<(u64, PathBuf)>> {
    let prefix = format!("{order}-");
    let rd = match std::fs::read_dir(&conn.dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {}: {e}", conn.dir.display())),
    };
    let mut best: Option<u64> = None;
    for ent in rd {
        let name = ent.map_err(|e| e.to_string())?.file_name();
        let seq = name.to_str().and_then(|n| n.strip_prefix(&prefix)).and_then(|n| n.strip_suffix(".receipt")).and_then(|n| n.parse::<u64>().ok());
        if let Some(s) = seq.filter(|s| best.is_none_or(|b| *s > b)) {
            best = Some(s);
        }
    }
    Ok(best.map(|s| (s, file(conn, order, s, "receipt"))))
}

fn save(p: &Path, s: &str) -> Result<()> {
    match std::fs::read_to_string(p) {
        Ok(old) if old == s => Ok(()),
        Ok(_) => Err(format!("{} exists with different content", p.display())),
        Err(_) => bombyx_wallet::write_new(p, s),
    }
}

fn save_bytes(p: &Path, b: &[u8]) -> Result<()> {
    match std::fs::read(p) {
        Ok(old) if old == b => Ok(()),
        Ok(_) => Err(format!("{} exists with different content", p.display())),
        Err(_) => std::fs::write(p, b).map_err(|e| format!("write {}: {e}", p.display())),
    }
}

pub fn live_escrow(rpc: &Rpc, order: &Hash48) -> Result<(u64, EscrowLock, bool)> {
    let st = state(rpc, order)?;
    match st.escrow.map(|(_, o)| o.lock) {
        Some(Lock::Escrow(e)) => Ok((st.mining_height, *e, st.pending_in_mempool)),
        _ => Err(format!("order {order} has no live escrow on chain")),
    }
}

fn max_signed_seq(conn: &Conn, order: &Hash48) -> Result<u64> {
    let prefix = format!("{order}-");
    let mut max = 0;
    let rd = match std::fs::read_dir(&conn.dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("read {}: {e}", conn.dir.display())),
    };
    for ent in rd {
        let name = ent.map_err(|e| e.to_string())?.file_name();
        let seq = name.to_str().and_then(|n| n.strip_prefix(&prefix)).and_then(|r| r.strip_suffix(".batch")).and_then(|s| s.parse().ok());
        max = max.max(seq.unwrap_or(0));
    }
    Ok(max)
}

fn opath(order: &Hash48, rest: &str) -> String {
    format!("/v1/orders/{order}{rest}")
}

fn batch_auth(c: &Client, order: &Hash48, seq: u64) -> Result<AuthFile> {
    let f = AuthFile::decode(&c.call("GET", &opath(order, &format!("/batches/{seq}/auth")), b"")?.text()?)?;
    if f.kind != "batch" || f.order != *order || f.u64("seq")? != seq {
        return Err("gateway returned a batch authorization for something else".into());
    }
    Ok(f)
}

fn cached(conn: &Conn, name: &str, path: &str, build: &dyn Fn(&[u8]) -> Result<()>) -> Result<Vec<u8>> {
    let cache = conn.dir.join(name);
    if let Ok(b) = std::fs::read(&cache)
        && build(&b).is_ok()
    {
        return Ok(b);
    }
    let ep = match conn.service.get() {
        Some(a) => conn.gateway.expecting(*a),
        None => conn.gateway,
    };
    let b = bombyx_wallet::http::http(ep, "GET", path, &[], b"")?.ok()?;
    build(&b)?;
    std::fs::create_dir_all(&conn.dir).map_err(|e| format!("create {}: {e}", conn.dir.display()))?;
    let tmp = cache.with_extension("tmp");
    std::fs::write(&tmp, &b).and_then(|()| std::fs::rename(&tmp, &cache)).map_err(|e| format!("cache {name}: {e}"))?;
    Ok(b)
}

pub fn model_manifest(conn: &Conn, m: &Hash48) -> Result<Vec<u8>> {
    cached(conn, &format!("manifest-{m}.json"), &format!("/v1/models/{m}/manifest"), &|b| {
        if manifest_hash(b) == *m { Ok(()) } else { Err("gateway returned a manifest that does not match its hash".into()) }
    })
}

pub fn chat_meter(conn: &Conn, manifest: &[u8]) -> Result<Meter> {
    let m = Manifest::parse(manifest)?;
    let path = format!("/v1/models/{}/tokenizer", manifest_hash(manifest));
    let t = cached(conn, &format!("tokenizer-{}.json", m.tokenizer_sha256), &path, &|t| Meter::new(manifest, t).map(|_| ()))?;
    Meter::new(manifest, &t)
}

pub fn meter(conn: &Conn, manifest: &[u8]) -> Result<Pricer> {
    if crate::pricing::is_embedding_manifest(manifest) {
        let em = crate::pricing::EmbeddingManifest::parse(manifest)?;
        let path = format!("/v1/models/{}/tokenizer", manifest_hash(manifest));
        let t = cached(conn, &format!("tokenizer-{}.json", em.tokenizer_sha256), &path, &|t| {
            crate::pricing::EmbeddingMeter::new(manifest, t).map(|_| ())
        })?;
        return Ok(Pricer::Embedding(Box::new(crate::pricing::EmbeddingMeter::new(manifest, &t)?)));
    }
    if crate::pricing::is_rerank_manifest(manifest) {
        let rm = crate::pricing::RerankManifest::parse(manifest)?;
        let path = format!("/v1/models/{}/tokenizer", manifest_hash(manifest));
        let t = cached(conn, &format!("tokenizer-{}.json", rm.tokenizer_sha256), &path, &|t| {
            crate::pricing::RerankMeter::new(manifest, t).map(|_| ())
        })?;
        return Ok(Pricer::Rerank(Box::new(crate::pricing::RerankMeter::new(manifest, &t)?)));
    }
    if !crate::pricing::is_tool_manifest(manifest) {
        return chat_meter(conn, manifest).map(|m| Pricer::Chat(Box::new(m)));
    }
    let tm = crate::pricing::ToolManifest::parse(manifest)?;
    let fb = model_manifest(conn, &parse_hash(&tm.fallback_manifest_hash)?)?;
    let check = |w: &[u8]| ToolMeter::new(manifest, w, chat_meter(conn, &fb)?).map(|_| ());
    let digest = tm.model_weights_hash.replace(':', "-");
    let w = cached(conn, &format!("weights-{digest}.json"), &format!("/v1/models/{}/weights", manifest_hash(manifest)), &check)?;
    Ok(Pricer::Tool(Box::new(ToolMeter::new(manifest, &w, chat_meter(conn, &fb)?)?)))
}

pub fn order_view(c: &Client, order: &Hash48) -> Result<Option<Value>> {
    let r = c.call("GET", &opath(order, ""), b"")?;
    if r.status == 404 {
        return Ok(None);
    }
    r.json().map(Some)
}

pub struct NextBatch {
    pub tip: u64,
    pub escrow: EscrowLock,
    pub last_seq: u64,
    pub base: Amount,
}

pub fn next_batch(conn: &Conn, c: &Client, rpc: &Rpc, order: &Hash48) -> Result<NextBatch> {
    let me = c.signer.address();
    let (tip, e, in_pool) = live_escrow(rpc, order)?;
    if in_pool {
        return Err("an order action is waiting in the mempool; retry after it confirms".into());
    }
    if let Some(p) = e.pending {
        return Err(format!("batch {} is pending on chain; wait for review/ruling", p.seq));
    }
    if e.terms.customer != me {
        return Err("this key is not the order's customer".into());
    }
    if e.terms.gateway != c.service {
        return Err("this gateway is not the order's gateway".into());
    }
    let (chain_seq, chain_base) = chain_view(&e);
    let (mut last_seq, mut base) = (chain_seq, chain_base);
    if let Some(v) = order_view(c, order)? {
        let n = |k: &str| v.get(k).and_then(Value::as_u64).ok_or_else(|| format!("gateway view: bad {k}"));
        if let Some(open) = v.get("open_batch").and_then(Value::as_u64).filter(|&s| s > chain_seq) {
            return Err(format!("batch {open} is still open: fetch its result and receipt it first"));
        }
        last_seq = last_seq.max(n("last_seq")?);
        let receipted = Amount::from_atoms(n("receipted")?).map_err(|e| e.to_string())?;
        if receipted > chain_base {
            let s = v["batches"]
                .as_array()
                .and_then(|bs| bs.iter().filter(|b| b["receipted"] == true).filter_map(|b| b["seq"].as_u64()).max())
                .ok_or("gateway claims a receipt but lists none")?;
            let rf = AuthFile::decode(&c.call("GET", &opath(order, &format!("/batches/{s}/receipt")), b"")?.text()?)?;
            let r = rf.receipt()?;
            let ok = rf.kind == "receipt"
                && rf.order == *order
                && r.cumulative == receipted
                && r.auth.policy.address() == me
                && r.auth.policy.authorizes(&receipt_msg(&c.chain, order, r.seq, r.cumulative), &r.auth.signature) == Ok(true);
            if !ok {
                return Err("gateway's receipted amount is not backed by a receipt signed by this key".into());
            }
            last_seq = last_seq.max(r.seq);
            base = receipted;
        }
    }
    last_seq = last_seq.max(max_signed_seq(conn, order)?);
    Ok(NextBatch { tip, escrow: e, last_seq, base })
}

#[allow(clippy::too_many_arguments)]
pub fn submit_batch(
    conn: &Conn,
    rpc: &Rpc,
    order: &Hash48,
    manifest: &[u8],
    input: &str,
    max_price: Option<Amount>,
    deliver_in: u64,
    forbid_plain: bool,
) -> Result<(u64, Amount, Amount)> {
    let c = connect(conn)?;
    let price = meter(conn, manifest)?.quote(input.as_bytes())?.max_price;
    if max_price.is_some_and(|cap| price > cap) {
        return Err(format!("quote {price} exceeds --max-price"));
    }
    let NextBatch { tip, escrow: e, last_seq, base } = next_batch(conn, &c, rpc, order)?;
    if e.closing.is_some() {
        return Err("order is closing on chain; no new batches may be submitted".into());
    }
    let seq = last_seq.checked_add(1).ok_or("sequence overflow")?;
    let cumulative = base.checked_add(price).map_err(|e| e.to_string())?;
    if price == Amount::ZERO || cumulative >= e.terms.budget {
        return Err(format!("price must be > 0 and cumulative {cumulative} strictly below budget {}", e.terms.budget));
    }
    let m = manifest_hash(manifest);
    let ic = input_commitment(&m, order, seq, input.as_bytes());
    let deliver_by = tip.checked_add(deliver_in).ok_or("deliver_by overflow")?;
    let f = c.signer.sign_auth(&c.chain, *order, AuthRequest::Batch { seq, cumulative, price, deliver_by, input: ic })?;
    save(&file(conn, order, seq, "batch"), &f.encode())?;
    save_bytes(&file(conn, order, seq, "input"), input.as_bytes())?;
    save_bytes(&file(conn, order, seq, "manifest"), manifest)?;
    let body = json!({
        "auth": f.encode(),
        "manifest": m.to_string(),
        "input": input,
        "plain_shares": crate::rules::plain_shares_str(forbid_plain),
    })
    .to_string();
    c.call("POST", &opath(order, "/batches"), body.as_bytes())?.json()?;
    Ok((seq, cumulative, price))
}

pub fn fetch_result(conn: &Conn, rpc: &Rpc, order: &Hash48, seq: u64, receipt: bool) -> Result<Vec<u8>> {
    let c = connect(conn)?;
    let b = AuthFile::decode(&read_file(&file(conn, order, seq, "batch"))?)?.batch()?;
    let (_, e, _) = live_escrow(rpc, order)?;
    let result = c.call("GET", &opath(order, &format!("/batches/{seq}/result")), b"")?.ok()?;
    let rc = result_commitment(order, seq, &b.input_commitment, &result);
    let avail_resp = c.call("GET", &opath(order, &format!("/batches/{seq}/avail")), b"")?;
    if avail_resp.status == 403 {
        let (_, usage) = receipt_preview(conn, order, seq, &result)?;
        if usage.cost > Amount::ZERO && usage.succeeded > 0 {
            return Err(format!("gateway refused availability proof for billable result: {}", avail_resp.text().unwrap_or_default()));
        }
        let view = order_view(&c, order)?.ok_or("gateway does not know the order")?;
        let committed = view["batches"]
            .as_array()
            .and_then(|bs| bs.iter().find(|x| x["seq"].as_u64() == Some(seq)))
            .and_then(|x| x["result_commitment"].as_str())
            .ok_or("gateway did not publish result commitment for zero-cost result")?;
        if committed != rc.to_string() {
            return Err("zero-cost result does not match the gateway's result commitment".into());
        }
    } else {
        let a = AuthFile::decode(&avail_resp.text()?)?;
        let ok = a.kind == "avail"
            && a.order == *order
            && a.u64("seq")? == seq
            && a.hash("result")? == rc
            && a.auth.policy.address() == e.terms.gateway
            && a.auth.policy.authorizes(&avail_msg(&c.chain, order, seq, &rc), &a.auth.signature) == Ok(true);
        if !ok {
            return Err("result does not match the gateway's signed availability confirmation".into());
        }
        save(&file(conn, order, seq, "avail"), &a.encode())?;
    }
    save_bytes(&file(conn, order, seq, "result"), &result)?;
    if receipt {
        sign_receipt(conn, &c, order, seq, &result)?;
    }
    Ok(result)
}

pub fn receipt_preview(conn: &Conn, order: &Hash48, seq: u64, result: &[u8]) -> Result<(Amount, Usage)> {
    let b = AuthFile::decode(&read_file(&file(conn, order, seq, "batch"))?)?.batch()?;
    let input = std::fs::read(file(conn, order, seq, "input")).map_err(|e| format!("read saved input: {e}"))?;
    let manifest = std::fs::read(file(conn, order, seq, "manifest")).map_err(|e| format!("read saved manifest: {e}"))?;
    if input_commitment(&manifest_hash(&manifest), order, seq, &input) != b.input_commitment {
        return Err("saved input/manifest do not match the batch authorization".into());
    }
    let usage = meter(conn, &manifest)?.metered(&input, result)?;
    Ok((settled_cumulative(&b, &usage)?, usage))
}

pub fn sign_receipt(conn: &Conn, c: &Client, order: &Hash48, seq: u64, result: &[u8]) -> Result<Amount> {
    let (cumulative, _) = receipt_preview(conn, order, seq, result)?;
    let r = c.signer.sign_auth(&c.chain, *order, AuthRequest::Receipt { seq, cumulative })?;
    save(&file(conn, order, seq, "receipt"), &r.encode())?;
    c.call("POST", &opath(order, "/receipt"), r.encode().as_bytes())?.json()?;
    Ok(cumulative)
}

pub fn poll(conn: &Conn) -> Result<Vec<(Hash48, u64)>> {
    let v = connect(conn)?.call("GET", "/v1/provider/batches", b"")?.json()?;
    v.as_array()
        .ok_or("bad poll reply")?
        .iter()
        .map(|t| Ok((parse_hash(t["order"].as_str().unwrap_or(""))?, t["seq"].as_u64().ok_or("bad seq")?)))
        .collect()
}

pub fn fetch_input(conn: &Conn, order: &Hash48, seq: u64) -> Result<Vec<u8>> {
    fetch_task(conn, order, seq).map(|t| t.input)
}

pub struct Task {
    pub manifest: Hash48,
    pub input: Vec<u8>,
    pub forbid_plain: bool,
}

pub fn fetch_task(conn: &Conn, order: &Hash48, seq: u64) -> Result<Task> {
    let c = connect(conn)?;
    let b = batch_auth(&c, order, seq)?.batch()?;
    let v = c.call("GET", &opath(order, ""), b"")?.json()?;
    let entry = v["batches"].as_array().and_then(|bs| bs.iter().find(|x| x["seq"].as_u64() == Some(seq))).ok_or("batch not in view")?;
    let m = parse_hash(entry["manifest"].as_str().unwrap_or(""))?;
    let forbid_plain = crate::rules::parse_plain_shares(entry.get("plain_shares"))?;
    let input = c.call("GET", &opath(order, &format!("/batches/{seq}/input")), b"")?.ok()?;
    if input_commitment(&m, order, seq, &input) != b.input_commitment {
        return Err("input does not match the customer's authorized input commitment".into());
    }
    Ok(Task { manifest: m, input, forbid_plain })
}

pub fn fetch_receipt(conn: &Conn, order: &Hash48, seq: u64) -> Result<PathBuf> {
    let c = connect(conn)?;
    let f = AuthFile::decode(&c.call("GET", &opath(order, &format!("/batches/{seq}/receipt")), b"")?.text()?)?;
    if f.kind != "receipt" || f.order != *order {
        return Err("gateway returned something other than a receipt for this order".into());
    }
    let p = file(conn, order, seq, "receipt");
    save(&p, &f.encode())?;
    Ok(p)
}

pub fn submit_result(conn: &Conn, order: &Hash48, seq: u64, result: &[u8]) -> Result<u64> {
    let c = connect(conn)?;
    save(&file(conn, order, seq, "batch"), &batch_auth(&c, order, seq)?.encode())?;
    let v = c.call("PUT", &opath(order, &format!("/batches/{seq}/result")), result)?.json()?;
    v["avail_after"].as_u64().ok_or_else(|| "gateway reply: bad avail_after".into())
}

pub fn fetch_avail(conn: &Conn, order: &Hash48, seq: u64) -> Result<PathBuf> {
    let c = connect(conn)?;
    let a = AuthFile::decode(&c.call("GET", &opath(order, &format!("/batches/{seq}/avail")), b"")?.text()?)?;
    let ok = a.kind == "avail"
        && a.order == *order
        && a.u64("seq")? == seq
        && a.auth.policy.address() == c.service
        && a.auth.policy.authorizes(&avail_msg(&c.chain, order, seq, &a.hash("result")?), &a.auth.signature) == Ok(true);
    if !ok {
        return Err("gateway returned an availability confirmation that is not its own for this batch".into());
    }
    let p = file(conn, order, seq, "avail");
    save(&p, &a.encode())?;
    Ok(p)
}

#[cfg(test)]
pub(crate) fn run_model(cmd: &str, order: &Hash48, seq: u64, worker: u32, task: &Task, served: Option<&crate::provider::Served>) -> Result<Vec<u8>> {
    run_model_streaming(None, cmd, order, seq, worker, task, served)
}

fn push_stream_delta(client: &Client, order: &Hash48, seq: u64, custom_id: Option<&str>, delta: &str) {
    if delta.is_empty() {
        return;
    }
    let body = match custom_id {
        Some(cid) => json!({ "delta": delta, "custom_id": cid }),
        None => json!({ "delta": delta }),
    };
    let _ = client.call("POST", &opath(order, &format!("/batches/{seq}/chunks")), body.to_string().as_bytes());
}

pub(crate) fn run_model_streaming(
    conn: Option<&Conn>,
    cmd: &str,
    order: &Hash48,
    seq: u64,
    worker: u32,
    task: &Task,
    served: Option<&crate::provider::Served>,
) -> Result<Vec<u8>> {
    use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut c = Command::new("sh");
    c.arg("-c")
        .arg(cmd)
        .env("BOMBYX_ORDER", order.to_string())
        .env("BOMBYX_SEQ", seq.to_string())
        .env("BOMBYX_WORKER", worker.to_string())
        .env("BOMBYX_MANIFEST", task.manifest.to_string())
        .env("BOMBYX_PLAIN_SHARES", crate::rules::plain_shares_str(task.forbid_plain));
    if let Some(m) = served {
        c.env("BOMBYX_MODEL", &m.name).env("BOMBYX_MODEL_DIR", &m.dir);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let mut stream_file: Option<PathBuf> = None;
    let mut forwarder: Option<std::thread::JoinHandle<()>> = None;
    if let Some(conn) = conn {
        let _ = std::fs::create_dir_all(&conn.dir);
        let p = conn.dir.join(format!(".stream-{order}-{seq}-{worker}.jsonl"));
        if std::fs::File::create(&p).is_ok() {
            c.env("BOMBYX_STREAM_FILE", &p);
            stream_file = Some(p.clone());
            let stop_bg = stop.clone();
            let conn_bg = conn.clone();
            let ord_bg = *order;
            forwarder = Some(std::thread::spawn(move || {
                let Ok(client) = connect(&conn_bg) else { return };
                let mut offset = 0u64;
                let mut partial = String::new();
                loop {
                    if let Ok(mut f) = std::fs::File::open(&p)
                        && f.seek(SeekFrom::Start(offset)).is_ok()
                    {
                        let mut reader = BufReader::new(f);
                        let mut pending_cid: Option<String> = None;
                        let mut pending_delta = String::new();
                        let mut line = String::new();
                        loop {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) => break,
                                Ok(n) => {
                                    offset += n as u64;
                                    partial.push_str(&line);
                                    if !partial.ends_with('\n') {
                                        continue;
                                    }
                                    let raw = std::mem::take(&mut partial);
                                    if let Ok(v) = serde_json::from_str::<Value>(raw.trim())
                                        && let Some(d) = v.get("delta").and_then(Value::as_str)
                                        && !d.is_empty()
                                    {
                                        let cid = v.get("custom_id").and_then(Value::as_str).map(str::to_string);
                                        if !pending_delta.is_empty() && (pending_cid != cid || pending_delta.len() + d.len() > 4096) {
                                            push_stream_delta(&client, &ord_bg, seq, pending_cid.as_deref(), &pending_delta);
                                            pending_delta.clear();
                                        }
                                        pending_cid = cid;
                                        pending_delta.push_str(d);
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        if !pending_delta.is_empty() {
                            push_stream_delta(&client, &ord_bg, seq, pending_cid.as_deref(), &pending_delta);
                        }
                    }
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(40));
                }
            }));
        }
    }

    let mut ch = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {cmd:?}: {e}"))?;
    let mut stdin = ch.stdin.take().ok_or("no stdin")?;
    let data = task.input.clone();
    let writer = std::thread::spawn(move || stdin.write_all(&data));
    let out = ch.wait_with_output().map_err(|e| e.to_string())?;
    let _ = writer.join();
    stop.store(true, Ordering::Relaxed);
    if let Some(h) = forwarder {
        let _ = h.join();
    }
    if let Some(p) = stream_file {
        let _ = std::fs::remove_file(p);
    }
    if !out.status.success() {
        return Err(format!("{cmd:?} exited with {}", out.status));
    }
    Ok(out.stdout)
}

pub fn conn(gateway: impl Into<Endpoint>, key: &Path, dir: &Path) -> Conn {
    let gateway = gateway.into();
    Conn { gateway, key: key.to_path_buf(), network: DEFAULT_NETWORK.into(), dir: dir.to_path_buf(), unlocked: None, wallet: None, service: Default::default() }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod evidence_tests {
    use super::*;

    #[test]
    fn evidence_must_match_onchain_commitments() {
        let (m, o, seq) = (Hash48([1; 48]), Hash48([2; 48]), 7);
        let (input, result) = (b"in".as_slice(), b"out".as_slice());
        let ic = input_commitment(&m, &o, seq, input);
        let p = bombyx_tx::Pending {
            seq,
            cumulative: Amount::from_atoms(5).unwrap(),
            price: Amount::from_atoms(5).unwrap(),
            input_commitment: ic,
            result_commitment: result_commitment(&o, seq, &ic, result),
            review_deadline: 10,
            arb_deadline: Some(20),
        };
        assert_eq!(check_evidence(&p, &m, &o, input, result), Ok(()));
        let input_err = Err("gateway input does not match the on-chain input commitment".to_string());
        let result_err = Err("gateway result does not match the on-chain result commitment".to_string());
        assert_eq!(check_evidence(&p, &m, &o, b"IN", result), input_err);
        assert_eq!(check_evidence(&p, &Hash48([9; 48]), &o, input, result), input_err, "manifest is committed");
        assert_eq!(check_evidence(&p, &m, &Hash48([3; 48]), input, result), input_err, "order is committed");
        assert_eq!(check_evidence(&p, &m, &o, input, b"OUT"), result_err);
    }
}
