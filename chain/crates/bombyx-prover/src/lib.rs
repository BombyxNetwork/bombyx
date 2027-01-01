use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bombyx_consensus::{Certificate, HEADER_LEN, Header};
use bombyx_crypto::Address;
use bombyx_primitives::{Hash48, Target, U256};
use bombyx_tx::ChainId;
use bombyx_tx::codec::Reader;
use bombyx_wallet::http::{Client, Endpoint, http};
use bombyx_wallet::rpc::{Rpc, TipWatch};
use serde_json::{Value, json};
use bombyx_wallet::{load_key, parse_address_hex, parse_hash, parse_user_address, parse_user_address_any};
use clap::Parser;

pub use bombyx_wallet::Result;
pub use bombyx_wallet::rpc::RpcArgs;

pub trait Sealer {
    fn seal(&self, header: &mut Header, bound: Target) -> Result<Certificate>;

    fn seal_plain(&self, _header: &mut Header, _bound: Target) -> Result<Certificate> {
        Err("this prover does not support --plain-shares".into())
    }
}

#[derive(Clone, Debug)]
pub struct Template {
    pub header: Header,
    pub reward: u64,
}

fn field<'a>(r: &'a str, k: &str) -> Result<&'a str> {
    r.lines()
        .find_map(|l| l.strip_prefix(k).and_then(|v| v.strip_prefix(' ')))
        .ok_or_else(|| format!("template response missing {k}"))
}

fn json_str<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k).and_then(Value::as_str).ok_or_else(|| format!("rpc reply missing string {k}"))
}

fn json_u64(v: &Value, k: &str) -> Result<u64> {
    v.get(k).and_then(Value::as_u64).ok_or_else(|| format!("rpc reply missing integer {k}"))
}

pub fn parse_template(r: &str) -> Result<Template> {
    let num = |k: &str| -> Result<u64> { field(r, k)?.parse().map_err(|e| format!("template {k}: {e}")) };
    template_of(field(r, "header")?, field(r, "id")?, num("height")?, num("reward")?)
}

fn template_of(hex_header: &str, id: &str, height: u64, reward: u64) -> Result<Template> {
    if hex_header.len() != 2 * HEADER_LEN {
        return Err(format!("template header must be {HEADER_LEN} bytes"));
    }
    let hb = hex::decode(hex_header).map_err(|e| format!("template header: {e}"))?;
    let mut rd = Reader::new(&hb);
    let header = Header::read(&mut rd).map_err(|e| format!("template header: {e}"))?;
    rd.finish().map_err(|e| format!("template header: {e}"))?;
    if id != header.challenge().to_string() || height != header.height {
        return Err("template id/height do not match header".into());
    }
    Ok(Template { header, reward })
}

pub fn get_template(rpc: &Rpc, payee: &str) -> Result<Template> {
    let v = rpc.call("gettemplate", json!([payee]))?;
    let reward = json_str(&v, "reward")?;
    if reward.is_empty() || !reward.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("template reward {reward:?}"));
    }
    let reward = reward.parse().map_err(|e| format!("template reward: {e}"))?;
    let t = template_of(json_str(&v, "header_hex")?, json_str(&v, "id")?, json_u64(&v, "height")?, reward)?;
    if json_str(&v, "anchor")? != t.header.anchor.to_string() || json_str(&v, "vote_key")? != t.header.vote_key.to_string() {
        return Err("template anchor/vote_key do not match header".into());
    }
    Ok(t)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    AlreadyKnown,
}

fn outcome(s: &str) -> Option<Outcome> {
    match s {
        "accepted" => Some(Outcome::Accepted),
        "already_known" => Some(Outcome::AlreadyKnown),
        _ => None,
    }
}

pub fn submit_work(rpc: &Rpc, header: &Header, cert: &Certificate) -> Result<(Hash48, Outcome)> {
    let v = rpc.call("submitwork", json!([hex::encode(header.encode()), cert.version, hex::encode(&cert.proof)]))?;
    let id = parse_hash(json_str(&v, "block_id")?)?;
    if id != header.id() {
        return Err(format!("node returned block id {id}, expected {}", header.id()));
    }
    let r = json_str(&v, "result")?;
    let o = outcome(r).ok_or_else(|| format!("unexpected submitwork result {r:?}"))?;
    Ok((id, o))
}

pub fn encode_share(header: &Header, cert: &Certificate) -> Vec<u8> {
    let mut b = header.encode();
    b.extend_from_slice(&cert.version.to_le_bytes());
    b.extend_from_slice(&cert.proof);
    b
}

#[derive(Clone, Debug)]
pub struct PoolInfo {
    pub pool: Address,
    pub chain: ChainId,
    pub net: bombyx_crypto::NetClass,
}

fn jstr<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k).and_then(Value::as_str).ok_or_else(|| format!("pool reply missing string {k}"))
}

fn jdec(v: &Value, k: &str) -> Result<u64> {
    let s = jstr(v, k)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("pool reply {k} must be a decimal string"));
    }
    s.parse().map_err(|e| format!("pool reply {k}: {e}"))
}

pub fn pool_info(addr: impl Into<Endpoint>) -> Result<PoolInfo> {
    let v = http(addr, "GET", "/v1/info", &[], b"")?.json()?;
    let net = bombyx_crypto::NetClass::of(jstr(&v, "network")?)?;
    Ok(PoolInfo { pool: parse_address_hex(jstr(&v, "pool")?)?, chain: ChainId(parse_hash(jstr(&v, "chain_id")?)?), net })
}

fn parse_pool_job(v: &Value) -> Result<(Template, Target)> {
    let t = template_of(jstr(v, "header_hex")?, jstr(v, "id")?, json_u64(v, "height")?, jdec(v, "reward_atoms")?)?;
    let st = jstr(v, "share_target")?;
    if st.len() != 64 {
        return Err("job share_target must be 32 bytes".into());
    }
    let st = U256::from_big_endian(&hex::decode(st).map_err(|e| format!("job share_target: {e}"))?);
    if st < t.header.target {
        return Err("job share_target below block target".into());
    }
    Ok((t, st))
}

pub fn pool_job(addr: impl Into<Endpoint>) -> Result<(Template, Target)> {
    let v = http(addr, "GET", "/v1/job", &[], b"")?.json()?;
    parse_pool_job(&v)
}

pub fn pool_job_auth(c: &Client, worker: &str) -> Result<(Template, Target)> {
    let path = if worker.is_empty() { "/v1/job".to_string() } else { format!("/v1/job?worker={worker}") };
    let v = c.call("GET", &path, b"")?.json()?;
    parse_pool_job(&v)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareReply {
    Share { seq: u64 },
    Block { seq: u64, id: Hash48, outcome: Outcome },
    BlockRejected { seq: u64, reason: String },
}

pub fn pool_share(c: &Client, worker: &str, header: &Header, cert: &Certificate) -> Result<ShareReply> {
    let path = if worker.is_empty() { "/v1/share".to_string() } else { format!("/v1/share?worker={worker}") };
    let v = c.call("POST", &path, &encode_share(header, cert))?.json()?;
    let bad = || format!("unexpected share response: {v}");
    let seq = json_u64(&v, "seq")?;
    match jstr(&v, "result")? {
        "share" => Ok(ShareReply::Share { seq }),
        "block" => {
            let outcome = outcome(jstr(&v, "outcome")?).ok_or_else(bad)?;
            Ok(ShareReply::Block { seq, id: parse_hash(jstr(&v, "block_id")?)?, outcome })
        }
        "block_rejected" => Ok(ShareReply::BlockRejected { seq, reason: jstr(&v, "reason")?.to_string() }),
        _ => Err(bad()),
    }
}

#[derive(Parser)]
#[command(about = "Bombyx prover: fetch templates, find certificates, and submit them (solo or pool)")]
pub struct Cli {
    /// Solo: node JSON-RPC address and credentials
    #[command(flatten)]
    pub rpc: RpcArgs,
    /// Solo: block reward address (64 hex digits or this network's Bech32m)
    #[arg(long, requires = "rpc")]
    pub payee: Option<String>,
    /// Pool: bombyx-pool endpoint, `host:port` (encrypted channel) or `plain://host:port` (plain text, for development)
    #[arg(long, requires = "key", conflicts_with = "rpc", required_unless_present = "rpc")]
    pub pool: Option<Endpoint>,
    /// Pool: expected pool address (64 hex digits). If given, the encrypted channel must prove this identity;
    /// otherwise the address from the first connection is trusted, and later jobs and shares are bound to it
    #[arg(long, requires = "pool")]
    pub pool_id: Option<String>,
    /// Pool: login key (shares are credited to its address)
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Pool: worker name (up to 32 bytes, `[A-Za-z0-9._-]`), used to list hashrate per worker
    #[arg(long, requires = "pool", default_value = "")]
    pub worker: String,
    /// Pool: submit plain witness shares without ZK proving on this machine; the pool proves those that reach the block target.
    /// Plain shares reveal 8 rows of activations of the winning tile to the pool, so use only a pool you trust
    #[arg(long, requires = "pool")]
    pub plain_shares: bool,
    /// Exit after the node accepts this many mined blocks (solo) or the pool accepts this many shares; runs forever by default
    #[arg(long)]
    pub blocks: Option<u64>,
    /// Delay between attempts in milliseconds
    #[arg(long, default_value_t = 0)]
    pub interval_ms: u64,
    /// Pause between attempts while another process holds a shared lock on this file, such as an inference worker
    /// started with `--hold-lock`. The file is created if missing
    #[arg(long)]
    pub yield_to: Option<PathBuf>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub trait Work: Send + Sync {
    fn fetch(&self) -> Result<(Template, Target)>;
    fn submit(&self, t: &Template, h: &Header, cert: &Certificate, sealed: f64) -> Result<bool>;
    fn stale(&self, _: &Template) -> bool {
        false
    }
}

struct Solo {
    rpc: Rpc,
    payee: String,
    tips: TipWatch,
}

impl Work for Solo {
    fn stale(&self, t: &Template) -> bool {
        self.tips.mining_height().is_some_and(|m| m >= t.header.height)
    }
    fn fetch(&self) -> Result<(Template, Target)> {
        let t = get_template(&self.rpc, &self.payee)?;
        let bound = t.header.target;
        Ok((t, bound))
    }
    fn submit(&self, t: &Template, h: &Header, cert: &Certificate, sealed: f64) -> Result<bool> {
        let (id, o) = submit_work(&self.rpc, h, cert)?;
        eprintln!(
            "[prover] height {} id {id} reward {} seal {sealed:.3}s cert {} B -> {o:?}",
            h.height,
            t.reward,
            cert.proof.len()
        );
        Ok(o == Outcome::Accepted)
    }
}

struct PoolWork {
    client: Client,
    worker: String,
}

impl Work for PoolWork {
    fn fetch(&self) -> Result<(Template, Target)> {
        pool_job_auth(&self.client, &self.worker)
    }
    fn submit(&self, _: &Template, h: &Header, cert: &Certificate, sealed: f64) -> Result<bool> {
        let r = pool_share(&self.client, &self.worker, h, cert)?;
        eprintln!("[prover] pool height {} seal {sealed:.3}s cert {} B -> {r:?}", h.height, cert.proof.len());
        Ok(true)
    }
}

pub fn solo(rpc: Rpc, payee: &str) -> Result<Box<dyn Work>> {
    let payee = parse_user_address(payee, bombyx_wallet::rpc::node_net(&rpc)?)?;
    let tips = TipWatch::start(rpc.clone());
    Ok(Box::new(Solo { rpc, payee: payee.0.to_string(), tips }))
}

pub fn connect(cli: &Cli) -> Result<Box<dyn Work>> {
    Ok(match (cli.rpc.connect()?, &cli.payee, cli.pool, &cli.key) {
        (Some(rpc), Some(payee), None, _) => {
            solo(rpc, payee)?
        }
        (None, _, Some(addr), Some(key)) => {
            let want = cli.pool_id.as_deref().map(parse_user_address_any).transpose()?;
            let i = pool_info(want.map_or(addr, |(_, w)| addr.expecting(w)))?;
            if let Some((Some(n), _)) = want
                && n != i.net
            {
                return Err(format!("--pool-id is a {} address but the pool is on {}", n.name(), i.net.name()));
            }
            let want = want.map(|(_, w)| w);
            if let Some(w) = want
                && w != i.pool
            {
                return Err(format!("pool reports address {}, expected {}", i.pool.0, w.0));
            }
            let key = load_key(key)?;
            eprintln!("[prover] pool {} ({addr}) login {}", i.pool.0, bombyx_wallet::address_of(&key).0);
            let w = cli.worker.as_str();
            if w.len() > 32 || !w.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
                return Err("--worker: at most 32 characters from A-Z a-z 0-9 . _ -".into());
            }
            Box::new(PoolWork { client: Client { addr, chain: i.chain, service: i.pool, signer: key.into() }, worker: w.to_string() })
        }
        _ => return Err("use either --rpc with --payee, or --pool with --key".into()),
    })
}

pub struct Turn {
    file: File,
    path: PathBuf,
}

impl Turn {
    pub fn open(path: &Path) -> Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self { file, path: path.to_path_buf() })
    }

    pub fn wait(&self, poll: Duration) -> Result<Duration> {
        let start = Instant::now();
        loop {
            match self.file.try_lock() {
                Ok(()) => {
                    self.file.unlock().map_err(|e| format!("{}: {e}", self.path.display()))?;
                    return Ok(start.elapsed());
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(poll),
                Err(TryLockError::Error(e)) => return Err(format!("{}: {e}", self.path.display())),
            }
        }
    }
}

const YIELD_POLL: Duration = Duration::from_millis(250);

pub fn run(cli: &Cli, sealer: &dyn Sealer) -> Result<u64> {
    let turn = cli.yield_to.as_deref().map(Turn::open).transpose()?;
    run_work(&*connect(cli)?, cli.blocks, cli.interval_ms, sealer, cli.plain_shares, turn.as_ref())
}

pub fn run_work(work: &dyn Work, blocks: Option<u64>, interval_ms: u64, sealer: &dyn Sealer, plain: bool, turn: Option<&Turn>) -> Result<u64> {
    let mut won = 0u64;
    while blocks.is_none_or(|n| won < n) {
        if let Some(t) = turn {
            let waited = t.wait(YIELD_POLL)?;
            if waited >= YIELD_POLL {
                eprintln!("[prover] resumed after yielding {:.1}s to {}", waited.as_secs_f64(), t.path.display());
            }
        }
        let (t, bound) = match work.fetch() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[prover] fetch: {e}");
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        if t.header.timestamp > now() + 2 {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        let mut h = t.header;
        let start = Instant::now();
        let cert = if plain { sealer.seal_plain(&mut h, bound)? } else { sealer.seal(&mut h, bound)? };
        let sealed = start.elapsed().as_secs_f64();
        if work.stale(&t) {
            eprintln!("[prover] height {} tip changed while sealing ({sealed:.3}s); refetching", h.height);
            continue;
        }
        match work.submit(&t, &h, &cert, sealed) {
            Ok(true) => won += 1,
            Ok(false) => {}
            Err(e) => eprintln!("[prover] height {} rejected: {e}", h.height),
        }
        if interval_ms > 0 {
            std::thread::sleep(Duration::from_millis(interval_ms));
        }
    }
    Ok(won)
}

fn exit_on_signal() -> Result<()> {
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
            eprintln!("[prover] {s}: exiting");
            std::process::exit(0);
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn main_with(sealer: &dyn Sealer) {
    if let Err(e) = exit_on_signal().and_then(|()| run(&Cli::parse(), sealer)) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
