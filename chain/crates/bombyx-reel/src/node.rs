use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bombyx_chain::{Chain, guard::VoteGuard};
use bombyx_consensus::{ConsensusParams, DevHashWork, genesis_tblock};
use bombyx_crypto::{Address, Keypair, NetClass};
use bombyx_net::{Config, Voter};
use bombyx_primitives::{Amount, TaggedHasher32};
use bombyx_wallet::hd::MasterSeed;
use bombyx_wallet::rpc::{Rpc, RpcArgs, spendable};
use bombyx_wallet::{Result, address_of};
use bombyxd::dev::DevEngine;
use bombyxd::produce::Offline;
use bombyxd::rpc::{self, Credentials, RpcConfig};
use bombyxd::{Service, Stop};
use serde_json::json;

const REWARDS: u64 = 100;
const DB: &str = "chain.redb";
const GUARD: &str = "vote.redb";
const FILES: [&str; 2] = [DB, GUARD];

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn seed() -> MasterSeed {
    MasterSeed::dev()
}

fn addresses() -> Vec<Address> {
    let root = seed();
    (0..10)
        .map(|i| address_of(&root.keypair(NetClass::Dev, 0, i)))
        .collect()
}

pub fn loopback(url: &str) -> Option<SocketAddr> {
    let host = url.strip_prefix("http://").unwrap_or(url);
    let host = host.strip_suffix('/').unwrap_or(host);
    if !host.rsplit_once(':')?.1.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let addr = if let Some(port) = host.strip_prefix("localhost:") {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port.parse().ok()?))
    } else {
        host.parse::<SocketAddr>().ok()?
    };
    (addr.ip().is_loopback() && addr.port() != 0).then_some(addr)
}

fn require_local(chain: &str, url: &str) -> Result<()> {
    if chain != "devnet" || loopback(url).is_none() {
        return Err("dev accounts require chain = \"devnet\" and a loopback RPC such as http://127.0.0.1:18545".into());
    }
    Ok(())
}

pub fn dev_key(spec: &str, chain: &str, url: &str) -> Result<Keypair> {
    require_local(chain, url)?;
    let Some([i @ b'0'..=b'9']) = spec.strip_prefix("dev:").map(str::as_bytes) else {
        return Err("expected a public test account from dev:0 to dev:9".into());
    };
    Ok(seed().keypair(NetClass::Dev, 0, u32::from(i - b'0')))
}

fn cache_dir() -> Result<PathBuf> {
    let root = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::home_dir().map(|home| {
                home.join(if cfg!(target_os = "macos") {
                    "Library/Caches"
                } else {
                    ".cache"
                })
            })
        })
        .ok_or("set XDG_CACHE_HOME to an absolute directory for Reel")?;
    Ok(root.join("bombyx/reel"))
}

fn rpc_path(addr: SocketAddr) -> Result<PathBuf> {
    Ok(cache_dir()?.join(format!("rpc-{}.cookie", addr.port())))
}

fn cookie(url: &str) -> Result<Option<(SocketAddr, PathBuf)>> {
    let Some(addr) = loopback(url) else {
        return Ok(None);
    };
    let path = rpc_path(addr)?;
    Ok(path.try_exists().map_err(err)?.then_some((addr, path)))
}

pub fn connect(url: &str) -> Result<Rpc> {
    if let Some((addr, path)) = cookie(url)? {
        return Rpc::with_cookie(addr, &path);
    }
    if let Some(addr) = loopback(url) {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err() {
            return Err(format!(
                "no local node is ready at {addr}. Start `reel node` and wait until it prints the test accounts"
            ));
        }
        return RpcArgs {
            rpc: Some(format!("http://{addr}")),
            ..Default::default()
        }
        .require();
    }
    RpcArgs {
        rpc: Some(url.to_owned()),
        ..Default::default()
    }
    .require()
}

fn read_id(file: &Path) -> Result<String> {
    let id = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid Reel instance ID in {}", file.display()));
    }
    Ok(id)
}

pub fn instance_id(url: &str) -> Result<Option<String>> {
    cookie(url)?
        .map(|(_, p)| read_id(&p.with_extension("instance")))
        .transpose()
}

fn display(url: &str, json: bool, funds: impl Fn(Address) -> Result<Vec<Amount>>) -> Result<()> {
    let mut rows = Vec::new();
    for (i, a) in addresses().into_iter().enumerate() {
        let coins = funds(a)?;
        let total = Amount::sum(coins.iter().copied()).map_err(err)?;
        rows.push((
            format!("dev:{i}"),
            a.to_text(NetClass::Dev),
            total,
            coins.len(),
        ));
    }
    if json {
        let accounts: Vec<_> = rows
            .into_iter()
            .map(|(key, address, total, utxos)| {
                json!({
                    "key": key,
                    "address": address,
                    "balance_atoms": total.atoms().to_string(),
                    "utxos": utxos
                })
            })
            .collect();
        println!("{}", json!({"rpc": url, "accounts": accounts}));
    } else {
        println!("RPC {url}\nPublic test accounts");
        for (key, address, total, n) in rows {
            println!("{key}  {address}  {total}  ({n} UTXOs)");
        }
    }
    Ok(())
}

pub fn accounts(chain: &str, url: &str, json: bool) -> Result<()> {
    require_local(chain, url)?;
    let rpc = connect(url)?;
    display(url, json, |a| {
        Ok(spendable(&rpc, a)?
            .into_iter()
            .map(|(_, o)| o.value)
            .collect())
    })
}

fn open(dir: &Path) -> Result<(Chain, Voter)> {
    let db = dir.join(DB);
    let c = Chain::open(&db, ConsensusParams::devnet(), Box::new(DevHashWork))
        .map_err(|e| format!("{}: {e}", db.display()))?;
    let guard = VoteGuard::open(&dir.join(GUARD), &c).map_err(err)?;
    let keys = vec![seed().vote_keypair(NetClass::Dev, 0, 0)];
    Ok((c, Voter { guard, keys }))
}

fn premine(dir: &Path, stop: &Stop) -> Result<()> {
    let (c, voter) = open(dir)?;
    let offline = Offline {
        chain: &c,
        eng: &DevEngine,
        voter,
    };
    let p = c.params();
    let accounts = addresses();
    let start = p.ledger.committee_size;
    let end = start + REWARDS;
    let height = end - 1 + p.coinbase_maturity;
    eprintln!("Preparing the local chain ({height} mining blocks)...");
    c.set_deferred_durability(true).map_err(err)?;
    for h in 1..=height {
        if stop.requested() {
            return Err("local node startup interrupted".into());
        }
        let payee = if (start..end).contains(&h) {
            accounts[usize::try_from(h - start).map_err(err)? % accounts.len()]
        } else {
            p.dev_fund
        };
        offline.mine(payee)?;
        if h % 100 == 0 {
            eprintln!("Mined {h}/{height}");
        }
    }
    c.set_deferred_durability(false).map_err(err)?;
    Ok(())
}

fn validate(dir: &Path) -> Result<()> {
    let (c, voter) = open(dir)?;
    let p = c.params();
    let tip = c.tip().map_err(err)?.1;
    if c.genesis_id() != genesis_tblock(p).id()
        || tip.mining_height != p.ledger.committee_size + REWARDS - 1 + p.coinbase_maturity
        || voter.guard.min_epoch() != 1
    {
        return Err("unexpected local chain checkpoint".into());
    }
    for a in addresses() {
        let coins = c.spendable(&a, tip.mining_height).map_err(err)?;
        let balance = Amount::sum(coins.iter().map(|(_, e)| e.out.value)).map_err(err)?;
        if coins.len() < 10 || balance < bombyx_wallet::parse_bomx("100")? {
            return Err(format!(
                "incomplete local funding for {}",
                a.to_text(NetClass::Dev)
            ));
        }
    }
    Ok(())
}

fn fingerprint(dir: &Path) -> Result<String> {
    let mut hash = TaggedHasher32::new(b"bombyx/reel/v1/cache");
    let mut buf = [0u8; 65536];
    for file in FILES {
        let mut f = fs::File::open(dir.join(file)).map_err(err)?;
        hash.update(&f.metadata().map_err(err)?.len().to_le_bytes());
        loop {
            let n = f.read(&mut buf).map_err(err)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
    }
    Ok(hash.finalize().to_string())
}

fn restore(cache: &Path, dir: &Path) -> Result<()> {
    let expected = fs::read_to_string(cache.join("digest")).map_err(err)?;
    for file in FILES {
        fs::copy(cache.join(file), dir.join(file)).map_err(err)?;
    }
    if fingerprint(dir)? != expected {
        return Err("snapshot checksum mismatch".into());
    }
    validate(dir)
}

fn initialize(parent: &Path, cache: &Path, stop: &Stop) -> Result<(Chain, Voter, String)> {
    let state = parent.join("reel-state");
    if !state.try_exists().map_err(err)? {
        let genesis = genesis_tblock(&ConsensusParams::devnet()).id();
        let base = cache.join(format!("premine-{}-{genesis}", env!("CARGO_PKG_VERSION")));
        fs::create_dir_all(&base).map_err(err)?;
        let lock = fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(base.join("lock"))
            .map_err(err)?;
        lock.try_lock()
            .map_err(|e| format!("Reel cache is busy: {e}. Wait for the other node to start."))?;
        let staged = tempfile::tempdir_in(parent).map_err(err)?;
        if let Err(e) = restore(&base, staged.path()) {
            if base.join("digest").exists() {
                eprintln!("Rebuilding Reel snapshot: {e}");
            }
            let fresh = tempfile::tempdir_in(&base).map_err(err)?;
            premine(fresh.path(), stop)?;
            validate(fresh.path())?;
            fs::write(fresh.path().join("digest"), fingerprint(fresh.path())?).map_err(err)?;
            for file in FILES.into_iter().chain(["digest"]) {
                fs::rename(fresh.path().join(file), base.join(file)).map_err(err)?;
            }
            restore(&base, staged.path())?;
        }
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(err)?;
        fs::write(staged.path().join("instance"), hex::encode(id)).map_err(err)?;
        fs::rename(staged.path(), &state).map_err(err)?;
    }
    let id = read_id(&state.join("instance"))?;
    for name in FILES {
        let path = state.join(name);
        if !path.is_file() || fs::metadata(&path).map_err(err)?.len() == 0 {
            return Err(format!(
                "missing Reel state file {}. Restore it or use another --data directory",
                path.display()
            ));
        }
    }
    let (c, v) = open(&state)?;
    Ok((c, v, id))
}

fn isolated() -> Config {
    Config {
        max_inbound: 0,
        max_outbound: 0,
        ..Config::default()
    }
}

fn mine_to(svc: &Service, stop: &Stop, payee: Address) -> Result<()> {
    let n = &svc.node;
    let mut h = svc.templates.issue(n, payee)?.header;
    let mut start = 0;
    let batch = 1 << 16;
    while !stop.requested() && !svc.stop.requested() {
        if let Some(cert) = DevHashWork::mine(&mut h, start, batch) {
            svc.templates.submit(n, &h, cert)?;
            break;
        }
        start = start.checked_add(batch).ok_or("nonce space exhausted")?;
    }
    Ok(())
}

fn mine(svc: &Service, stop: &Stop) -> Result<()> {
    mine_to(svc, stop, svc.node.params().dev_fund)
}

const MAX_DEV_MINE_BLOCKS: u64 = 100;
const MAX_DEV_INTERVAL_SECS: u64 = 3_600;

struct DevState {
    svc: Arc<Service>,
    stop: Arc<Stop>,
    auto_mine: Arc<AtomicBool>,
    interval_secs: Arc<AtomicU64>,
    fork_url: Option<String>,
    fork_rpc: Option<Rpc>,
}

fn parse_dev_address(s: &str) -> std::result::Result<Address, rpc::RpcError> {
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let id = bombyx_wallet::parse_id(s).map_err(|_| rpc::RpcError::params("invalid 64-hex address"))?;
        return Ok(Address(id));
    }
    let (net, addr) = Address::from_text(s).map_err(|e| rpc::RpcError::params(format!("invalid address: {e}")))?;
    if net != NetClass::Dev {
        return Err(rpc::RpcError::params("address network does not match local devnet"));
    }
    Ok(addr)
}

fn dev_dispatch(st: &DevState, method: &str, params: Option<&serde_json::Value>) -> Option<std::result::Result<serde_json::Value, rpc::RpcError>> {
    let arr: &[serde_json::Value] = match params {
        Some(serde_json::Value::Array(a)) => a.as_slice(),
        None | Some(serde_json::Value::Null) => &[],
        Some(_) => return Some(Err(rpc::RpcError::params("dev_* parameters must be a JSON array"))),
    };
    match method {
        "dev_mine" => {
            if arr.len() > 2 {
                return Some(Err(rpc::RpcError::params("dev_mine accepts at most [count, payee]")));
            }
            let count = match arr.first() {
                None | Some(serde_json::Value::Null) => 1u64,
                Some(v) => match v.as_u64() {
                    Some(n) if (1..=MAX_DEV_MINE_BLOCKS).contains(&n) => n,
                    _ => return Some(Err(rpc::RpcError::params(format!("count must be in 1..={MAX_DEV_MINE_BLOCKS}")))),
                },
            };
            let payee = match arr.get(1) {
                None | Some(serde_json::Value::Null) => st.svc.node.params().dev_fund,
                Some(v) => match v.as_str() {
                    Some(s) => match parse_dev_address(s) {
                        Ok(a) => a,
                        Err(e) => return Some(Err(e)),
                    },
                    None => return Some(Err(rpc::RpcError::params("payee must be an address string"))),
                },
            };
            for _ in 0..count {
                if let Err(e) = mine_to(&st.svc, &st.stop, payee) {
                    return Some(Err(rpc::RpcError::internal(e)));
                }
            }
            let info = match st.svc.node.info() {
                Ok(i) => i,
                Err(e) => return Some(Err(rpc::RpcError::internal(e.to_string()))),
            };
            Some(Ok(json!({
                "mined": count,
                "height": info.height,
                "mining_height": info.mining_height,
                "tip": info.tip.to_string(),
            })))
        }
        "dev_setAutoMine" => {
            if arr.len() != 1 {
                return Some(Err(rpc::RpcError::params("dev_setAutoMine requires [bool]")));
            }
            let Some(enabled) = arr[0].as_bool() else {
                return Some(Err(rpc::RpcError::params("dev_setAutoMine requires a boolean")));
            };
            st.auto_mine.store(enabled, Ordering::Relaxed);
            Some(Ok(json!({ "auto_mine": enabled, "interval_secs": st.interval_secs.load(Ordering::Relaxed) })))
        }
        "dev_setIntervalMining" => {
            if arr.len() != 1 {
                return Some(Err(rpc::RpcError::params("dev_setIntervalMining requires [seconds]")));
            }
            let Some(secs) = arr[0].as_u64() else {
                return Some(Err(rpc::RpcError::params("seconds must be an unsigned integer")));
            };
            if secs > MAX_DEV_INTERVAL_SECS {
                return Some(Err(rpc::RpcError::params(format!("seconds must be <= {MAX_DEV_INTERVAL_SECS}"))));
            }
            if secs == 0 {
                st.auto_mine.store(false, Ordering::Relaxed);
            } else {
                st.interval_secs.store(secs, Ordering::Relaxed);
                st.auto_mine.store(true, Ordering::Relaxed);
            }
            Some(Ok(json!({ "auto_mine": st.auto_mine.load(Ordering::Relaxed), "interval_secs": st.interval_secs.load(Ordering::Relaxed) })))
        }
        "dev_status" => {
            let info = match st.svc.node.info() {
                Ok(i) => i,
                Err(e) => return Some(Err(rpc::RpcError::internal(e.to_string()))),
            };
            Some(Ok(json!({
                "auto_mine": st.auto_mine.load(Ordering::Relaxed),
                "interval_secs": st.interval_secs.load(Ordering::Relaxed),
                "height": info.height,
                "mining_height": info.mining_height,
                "fork_url": st.fork_url,
            })))
        }
        "dev_forkAccount" => {
            let Some(fork_rpc) = &st.fork_rpc else {
                return Some(Err(rpc::RpcError::params("reel node was not started with --fork-url")));
            };
            if arr.len() != 1 {
                return Some(Err(rpc::RpcError::params("dev_forkAccount requires [account_id]")));
            }
            let Some(id_str) = arr[0].as_str() else {
                return Some(Err(rpc::RpcError::params("account_id must be a 64-hex string")));
            };
            let id = match bombyx_wallet::parse_id(id_str) {
                Ok(id) => id,
                Err(_) => return Some(Err(rpc::RpcError::params("account_id must be 64 hex characters"))),
            };
            match bombyx_wallet::rpc::account(fork_rpc, id) {
                Ok(Some(a)) => Some(Ok(json!({
                    "id": id.to_string(),
                    "owner": a.owner.to_string(),
                    "balance": a.balance.to_string(),
                    "executable": a.executable,
                    "data_hex": hex::encode(&a.data),
                }))),
                Ok(None) => Some(Ok(serde_json::Value::Null)),
                Err(e) => Some(Err(rpc::RpcError::internal(format!("fork rpc error: {e}")))),
            }
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    host: IpAddr,
    port: u16,
    data: Option<&Path>,
    allow: &[rpc::Cidr],
    block_time: Option<u64>,
    no_auto_mine: bool,
    fork_url: Option<&str>,
    json: bool,
) -> Result<()> {
    if !host.is_loopback() && allow.is_empty() {
        return Err(format!("refusing to bind RPC on non-loopback {host} without explicit --allow <CIDR>"));
    }
    let fork_rpc = match fork_url {
        Some(url) => {
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err(format!("--fork-url must start with http:// or https:// (got {url:?})"));
            }
            let client = Rpc::public(url)?;
            let remote = bombyx_wallet::rpc::info(&client)
                .map_err(|e| format!("cannot reach --fork-url {url}: {e}"))?;
            eprintln!("Fork reference connected: {url} (network={}, height={})", remote.network, remote.height);
            Some(client)
        }
        None => None,
    };
    let bind_addr = SocketAddr::from((host, port));
    let mut addr = {
        let probe = TcpListener::bind(bind_addr)
            .map_err(|e| format!("cannot bind RPC {bind_addr}: {e}. Choose another --port"))?;
        probe.local_addr().map_err(err)?
    };
    if host.is_unspecified() {
        addr.set_ip(Ipv4Addr::LOCALHOST.into());
    }
    let cache = cache_dir()?;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(&cache).map_err(err)?;
    let temp;
    let dir = match data {
        Some(path) => {
            builder.create(path).map_err(err)?;
            path
        }
        None => {
            temp = tempfile::Builder::new()
                .prefix("reel-")
                .tempdir()
                .map_err(err)?;
            temp.path()
        }
    };
    let stop = Arc::new(Stop::default());
    let svc;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(err)?;
    let signal = stop.clone();
    rt.spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal as unix_signal};
            let mut term = unix_signal(SignalKind::terminate()).ok();
            tokio::select! {
                res = tokio::signal::ctrl_c() => {
                    if let Err(e) = res {
                        eprintln!("cannot watch Ctrl-C: {e}");
                    }
                }
                _ = async {
                    match term.as_mut() {
                        Some(s) => { s.recv().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        if let Err(e) = tokio::signal::ctrl_c().await {
            eprintln!("cannot watch Ctrl-C: {e}");
        }
        signal.request();
    });
    let (chain, voter, id) = initialize(dir, &cache, &stop)?;
    let n = bombyx_net::start_with(chain, isolated(), Some(voter)).map_err(err)?;
    svc = Arc::new(Service::new(Arc::new(n)));
    let cookie = rpc_path(addr)?;
    let marker = cookie.with_extension("instance");
    let allow = allow.to_vec();
    let cfg = Arc::new(RpcConfig {
        allow,
        creds: Credentials::cookie(&cookie)?,
        limits: Default::default(),
    });
    let result = (|| {
        let staged = tempfile::NamedTempFile::new_in(&cache).map_err(err)?;
        fs::write(staged.path(), id).map_err(err)?;
        staged.persist(&marker).map_err(err)?;
        let listener = TcpListener::bind(SocketAddr::from((host, addr.port())))
            .map_err(|e| format!("cannot bind RPC {}: {e}. Choose another --port", SocketAddr::from((host, addr.port()))))?;
        listener.set_nonblocking(true).map_err(err)?;
        let socket = rt
            .block_on(async { tokio::net::TcpListener::from_std(listener) })
            .map_err(err)?;
        let auto_mine = Arc::new(AtomicBool::new(!no_auto_mine));
        let default_secs = block_time.unwrap_or(svc.node.params().ledger.slot_secs).clamp(1, MAX_DEV_INTERVAL_SECS);
        let interval_secs = Arc::new(AtomicU64::new(default_secs));
        let dev_state = Arc::new(DevState {
            svc: svc.clone(),
            stop: stop.clone(),
            auto_mine: auto_mine.clone(),
            interval_secs: interval_secs.clone(),
            fork_url: fork_url.map(ToOwned::to_owned),
            fork_rpc,
        });
        let dev_handler: rpc::DevHandler = Arc::new(move |m, p| dev_dispatch(&dev_state, m, p));
        let server = rt.spawn(rpc::serve_with_dev(socket, cfg.clone(), svc.clone(), Some(dev_handler)));
        display(&format!("http://{addr}"), json, |a| {
            Ok(svc
                .node
                .spendable(a)?
                .into_iter()
                .map(|(_, u)| u.out.value)
                .collect())
        })?;
        let mut next = Instant::now();
        while !stop.requested() && !svc.stop.requested() {
            if server.is_finished() {
                return rt.block_on(server).map_err(err)?.map_err(err);
            }
            if auto_mine.load(Ordering::Relaxed) && Instant::now() >= next {
                mine(&svc, &stop)?;
                let secs = interval_secs.load(Ordering::Relaxed).max(1);
                next = Instant::now() + Duration::from_secs(secs);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    })();
    cfg.creds.remove_cookie();
    let _ = fs::remove_file(marker);
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    const LOCAL: &str = "http://127.0.0.1:18545";

    #[test]
    fn dev_key_requires_both_loopback_and_devnet() {
        for url in [
            "http://192.0.2.1:18545",
            "https://rpc.example.test",
            "http://127.0.0.1:123@192.0.2.1:18545",
            "http://localhost.example.test:18545",
            "http://example.test/127.0.0.1:18545",
            "http://127.0.0.1:18545/path",
            "http://[::]:18545",
            "http://localhost:0",
            "http://127.0.0.1:65536",
        ] {
            assert!(dev_key("dev:0", "devnet", url).is_err(), "{url}");
        }
        for url in [
            LOCAL,
            "http://localhost:18545/",
            "http://[::1]:18545",
            "127.0.0.1:18545",
        ] {
            assert!(dev_key("dev:0", "devnet-pouw", url).is_err(), "{url}");
            assert!(dev_key("dev:0", "devnet", url).is_ok(), "{url}");
        }
        for key in ["dev:", "dev:10", "dev:-1", "dev:01", "dev:+1", "dev:1/2"] {
            assert!(dev_key(key, "devnet", LOCAL).is_err(), "{key}");
        }
    }

    #[test]
    fn wallet_derivation_matches_public_addresses() -> Result<()> {
        let data: serde_json::Value =
            serde_json::from_str(include_str!("../vectors/dev-accounts.json")).map_err(err)?;
        let accounts = data["accounts"].as_array().ok_or("missing vector")?;
        let addrs = addresses();
        assert_eq!(accounts.len(), 10);
        assert_eq!(addrs.len(), 10);
        for (i, a) in addrs.into_iter().enumerate() {
            let spec = format!("dev:{i}");
            assert_eq!(accounts[i]["key"], spec);
            assert_eq!(accounts[i]["address"], a.to_text(NetClass::Dev));
            assert_eq!(address_of(&dev_key(&spec, "devnet", LOCAL)?), a);
        }
        Ok(())
    }

    #[test]
    fn no_p2p_destinations_or_listeners() {
        let config = isolated();
        assert!(config.listen.is_none() && config.connect.is_empty() && config.seeds.is_empty());
        assert!(config.addr_book.is_none() && config.max_outbound == 0 && config.max_inbound == 0);
    }

    #[test]
    fn broken_snapshot_is_rejected_before_opening() -> Result<()> {
        let base = tempfile::tempdir().map_err(err)?;
        let work = tempfile::tempdir().map_err(err)?;
        for file in FILES {
            fs::write(base.path().join(file), b"before").map_err(err)?;
        }
        fs::write(base.path().join("digest"), fingerprint(base.path())?).map_err(err)?;
        fs::write(base.path().join(GUARD), b"damage").map_err(err)?;
        assert_eq!(
            restore(base.path(), work.path()),
            Err("snapshot checksum mismatch".into())
        );
        Ok(())
    }

    #[test]
    fn dev_rpc_mine_and_interval_controls() {
        let dir = tempfile::tempdir().unwrap();
        let (c, voter) = open(dir.path()).unwrap();
        let n = bombyx_net::start_with(c, isolated(), Some(voter)).unwrap();
        let svc = Arc::new(Service::new(Arc::new(n)));
        let st = DevState {
            svc: svc.clone(),
            stop: Arc::new(Stop::default()),
            auto_mine: Arc::new(AtomicBool::new(false)),
            interval_secs: Arc::new(AtomicU64::new(2)),
            fork_url: None,
            fork_rpc: None,
        };
        let status = dev_dispatch(&st, "dev_status", None).unwrap().unwrap();
        assert_eq!(status["auto_mine"], false);
        assert_eq!(status["height"], 0);

        // Bounds checks reject 0 and > 100 blocks.
        assert!(dev_dispatch(&st, "dev_mine", Some(&json!([0]))).unwrap().is_err());
        assert!(dev_dispatch(&st, "dev_mine", Some(&json!([101]))).unwrap().is_err());

        // Instant manual mining submits mined blocks cleanly and returns tip summary.
        let mined = dev_dispatch(&st, "dev_mine", Some(&json!([2]))).unwrap().unwrap();
        assert_eq!(mined["mined"], 2);
        assert!(mined["tip"].as_str().is_some_and(|s| s.len() == 96));

        let on = dev_dispatch(&st, "dev_setAutoMine", Some(&json!([true]))).unwrap().unwrap();
        assert_eq!(on["auto_mine"], true);
        let off = dev_dispatch(&st, "dev_setIntervalMining", Some(&json!([0]))).unwrap().unwrap();
        assert_eq!(off["auto_mine"], false);
        let set = dev_dispatch(&st, "dev_setIntervalMining", Some(&json!([5]))).unwrap().unwrap();
        assert_eq!((set["auto_mine"].as_bool(), set["interval_secs"].as_u64()), (Some(true), Some(5)));
        assert!(dev_dispatch(&st, "dev_setIntervalMining", Some(&json!([99999]))).unwrap().is_err());
    }
}
