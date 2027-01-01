use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use bombyx_crypto::Keypair;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Semaphore;

use crate::svc::{ChannelError, MAX_CHUNK, identity_proof};
use crate::transport::{CipherState, EK_LEN, LEN_BYTES, respond_service, random};

#[derive(Clone)]
pub struct ServerConfig {
    pub identity: Arc<Keypair>,
    pub max_conns: usize,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
    pub handshake_rate: u32,
    pub handshake_burst: u32,
    pub max_handshakes: usize,
}

impl ServerConfig {
    pub fn new(identity: Keypair) -> Self {
        Self::with_identity(Arc::new(identity))
    }
    pub fn with_identity(identity: Arc<Keypair>) -> Self {
        Self {
            identity,
            max_conns: 1024,
            handshake_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(120),
            max_lifetime: Duration::from_secs(600),
            handshake_rate: 40,
            handshake_burst: 160,
            max_handshakes: 64,
        }
    }
}

fn io(e: std::io::Error) -> ChannelError {
    ChannelError::Io(e.to_string())
}

async fn timed<T>(d: Duration, f: impl Future<Output = Result<T, ChannelError>>) -> Result<T, ChannelError> {
    tokio::time::timeout(d, f).await.map_err(|_| ChannelError::Io("timeout".into()))?
}

async fn accept_resilient(listener: &TcpListener) -> (TcpStream, std::net::SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(pair) => return pair,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                continue;
            }
            Err(e) => {
                eprintln!("[channel] accept error (retrying): {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handshake(tcp: &mut TcpStream, key: Arc<Keypair>, handshakes: Arc<Semaphore>) -> Result<(CipherState, CipherState), ChannelError> {
    let mut ek = [0u8; EK_LEN];
    tcp.read_exact(&mut ek).await.map_err(io)?;
    // Move owned semaphore permit into spawn_blocking so timeout/cancellation never leaks CPU concurrency.
    let slot = handshakes.acquire_owned().await.map_err(|e| ChannelError::Io(e.to_string()))?;
    let (ct, s, proof_frame) = tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, crate::transport::Session, Vec<u8>), ChannelError> {
        let _slot = slot;
        let (ct, mut s) = respond_service(&ek, random())?;
        let f = s.send.seal(&identity_proof(&key, &s.id)?)?;
        Ok((ct.to_vec(), s, f))
    })
    .await
    .map_err(|e| ChannelError::Io(e.to_string()))??;
    tcp.write_all(&ct).await.map_err(io)?;
    tcp.write_all(&proof_frame).await.map_err(io)?;
    Ok((s.send, s.recv))
}

async fn pump_in(mut tcp: OwnedReadHalf, mut rx: CipherState, mut out: tokio::io::WriteHalf<DuplexStream>, idle: Duration) -> Result<(), ChannelError> {
    let res = async {
        loop {
            let frame = timed(idle, async {
                let mut enc = [0u8; LEN_BYTES];
                tcp.read_exact(&mut enc).await.map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { ChannelError::Truncated } else { io(e) })?;
                let need = rx.frame_len(&enc, MAX_CHUNK)?;
                let mut body = vec![0u8; need];
                tcp.read_exact(&mut body).await.map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { ChannelError::Truncated } else { io(e) })?;
                Ok(rx.open(&enc, body)?)
            })
            .await?;
            if frame.is_empty() {
                return Ok(());
            }
            timed(idle, async { out.write_all(&frame).await.map_err(io) }).await?;
        }
    }
    .await;
    // Always shut down the duplex write half on exit (including abrupt TCP EOF/error)
    // so hyper immediately observes EOF instead of hanging until max_lifetime while pump_out
    // still holds the paired ReadHalf Arc.
    let _ = out.shutdown().await;
    res
}

async fn pump_out(mut tcp: OwnedWriteHalf, mut tx: CipherState, mut inp: tokio::io::ReadHalf<DuplexStream>, idle: Duration) -> Result<(), ChannelError> {
    let mut buf = vec![0u8; MAX_CHUNK];
    loop {
        let n = inp.read(&mut buf).await.map_err(io)?;
        let f = tx.seal(&buf[..n])?;
        timed(idle, async { tcp.write_all(&f).await.map_err(io) }).await?;
        if n == 0 {
            let _ = tcp.shutdown().await;
            return Ok(());
        }
    }
}

struct AbortOnDrop([tokio::task::AbortHandle; 2]);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

fn limit_key(ip: IpAddr) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(a) => u128::from(u32::from(a)),
        IpAddr::V6(a) => (u128::from(a) >> 64 << 64) | 1,
    }
}

const MILLI: u64 = 1_000;
const LIMITER_CAP: usize = 65_536;

pub struct HandshakeLimiter {
    rate: u64,
    burst: u64,
    buckets: Mutex<HashMap<u128, (u64, Instant)>>,
}

impl HandshakeLimiter {
    pub fn new(rate_per_sec: u32, burst: u32) -> Self {
        Self { rate: u64::from(rate_per_sec.max(1)), burst: u64::from(burst.max(1)), buckets: Mutex::new(HashMap::new()) }
    }

    pub fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        if ip.to_canonical().is_loopback() {
            return true;
        }
        let full = self.burst * MILLI;
        let Ok(mut map) = self.buckets.lock() else { return false };
        if map.len() >= LIMITER_CAP {
            let refill = |t: &(u64, Instant)| {
                t.0.saturating_add(self.rate.saturating_mul(u64::try_from(now.saturating_duration_since(t.1).as_millis()).unwrap_or(u64::MAX)))
            };
            map.retain(|_, t| refill(t) < full);
            if map.len() >= LIMITER_CAP {
                let drop: Vec<u128> = map.keys().take(LIMITER_CAP / 2).copied().collect();
                for k in drop {
                    map.remove(&k);
                }
            }
        }
        let (tokens, last) = map.entry(limit_key(ip)).or_insert((full, now));
        let elapsed = u64::try_from(now.saturating_duration_since(*last).as_millis()).unwrap_or(u64::MAX);
        *tokens = tokens.saturating_add(self.rate.saturating_mul(elapsed)).min(full);
        *last = now;
        if *tokens >= MILLI {
            *tokens -= MILLI;
            true
        } else {
            false
        }
    }
}

async fn connection(
    mut tcp: TcpStream,
    router: Router,
    cfg: ServerConfig,
    handshakes: Arc<Semaphore>,
    pre_handshake: tokio::sync::OwnedSemaphorePermit,
    pre_ip_guard: Option<PerIpGuard>,
) -> Result<(), ChannelError> {
    let (tx, rx) = timed(cfg.handshake_timeout, handshake(&mut tcp, cfg.identity.clone(), handshakes)).await?;
    drop(pre_handshake);
    drop(pre_ip_guard);
    let (app, ours) = tokio::io::duplex(2 * MAX_CHUNK);
    let (ours_r, ours_w) = tokio::io::split(ours);
    let (tr, tw) = tcp.into_split();
    let idle = cfg.idle_timeout;
    let pin = tokio::spawn(pump_in(tr, rx, ours_w, idle));
    let pout = tokio::spawn(pump_out(tw, tx, ours_r, idle));
    let _guard = AbortOnDrop([pin.abort_handle(), pout.abort_handle()]);
    let svc = TowerToHyperService::new(router);
    let http = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(cfg.handshake_timeout)
        .serve_connection(TokioIo::new(app), svc);
    let r = http.await;
    if r.is_ok() {
        let _ = tokio::time::timeout(cfg.handshake_timeout, pout).await;
    }
    pin.abort();
    r.map_err(|e| ChannelError::Io(e.to_string()))
}

const DEFAULT_MAX_CONNS_PER_IP: usize = 64;
const MAX_PRE_HANDSHAKE_PER_IP: usize = 8;

struct PerIpGuard {
    key: u128,
    counts: Arc<Mutex<HashMap<u128, usize>>>,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        if let Ok(mut m) = self.counts.lock()
            && let Some(c) = m.get_mut(&self.key)
        {
            *c = c.saturating_sub(1);
            if *c == 0 {
                m.remove(&self.key);
            }
        }
    }
}

fn try_acquire_ip(counts: &Arc<Mutex<HashMap<u128, usize>>>, ip: IpAddr, max_per_ip: usize) -> Option<PerIpGuard> {
    if ip.to_canonical().is_loopback() {
        return None;
    }
    let key = limit_key(ip);
    let mut m = counts.lock().ok()?;
    let cur = m.get(&key).copied().unwrap_or(0);
    if cur >= max_per_ip {
        return None;
    }
    m.insert(key, cur + 1);
    Some(PerIpGuard { key, counts: Arc::clone(counts) })
}

pub async fn serve(listener: TcpListener, router: Router, cfg: ServerConfig) -> std::io::Result<()> {
    let max_conns = cfg.max_conns.max(1);
    let slots = Arc::new(Semaphore::new(max_conns));
    let pre_handshakes = Arc::new(Semaphore::new((max_conns / 4).max(16).min(max_conns)));
    let handshakes = Arc::new(Semaphore::new(cfg.max_handshakes.max(1)));
    let limiter = HandshakeLimiter::new(cfg.handshake_rate, cfg.handshake_burst);
    let per_ip: Arc<Mutex<HashMap<u128, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let pre_per_ip: Arc<Mutex<HashMap<u128, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let max_per_ip = DEFAULT_MAX_CONNS_PER_IP.min(max_conns);
    let max_pre_per_ip = MAX_PRE_HANDSHAKE_PER_IP.min(max_per_ip);
    loop {
        let (tcp, peer) = accept_resilient(&listener).await;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let Ok(pre_permit) = pre_handshakes.clone().try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        if !is_private(peer.ip()) && !limiter.allow(peer.ip(), Instant::now()) {
            drop(tcp);
            continue;
        }
        let (ip_guard, pre_ip_guard) = if is_private(peer.ip()) {
            (None, None)
        } else {
            let Some(pg) = try_acquire_ip(&pre_per_ip, peer.ip(), max_pre_per_ip) else {
                drop(tcp);
                continue;
            };
            match try_acquire_ip(&per_ip, peer.ip(), max_per_ip) {
                Some(g) => (Some(g), Some(pg)),
                None => {
                    drop(tcp);
                    continue;
                }
            }
        };
        let router = router.clone().layer(axum::Extension(axum::extract::ConnectInfo(peer)));
        let (cfg, hs) = (cfg.clone(), handshakes.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_guard = ip_guard;
            let _ = tcp.set_nodelay(true);
            let life = cfg.max_lifetime;
            let _ = tokio::time::timeout(life, connection(tcp, router, cfg, hs, pre_permit, pre_ip_guard)).await;
        });
    }
}

pub const DEFAULT_HTTP_MAX_CONNS: usize = 256;
pub const DEFAULT_HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

pub fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_loopback() || a.is_private(),
        IpAddr::V6(a) => a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00,
    }
}

pub fn rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(a) => IpAddr::V4(a),
        IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) & !u128::from(u64::MAX))),
    }
}

pub fn forwarded_client_ip(headers: &axum::http::HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
    if !peer.is_some_and(is_private) {
        return None;
    }
    headers
        .get("x-bombyx-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.trim().parse::<IpAddr>().ok())
        .map(rate_limit_ip)
}

const MINUTE_MS: u128 = 60_000;

pub struct IpRateLimiter {
    per_minute: u64,
    burst: u64,
    start: Instant,
    buckets: Mutex<HashMap<IpAddr, (u128, u64)>>,
}

impl IpRateLimiter {
    pub fn new(per_minute: u64, burst: u64) -> Self {
        Self {
            per_minute,
            burst: burst.max(1),
            start: Instant::now(),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, self.now_ms())
    }

    pub fn allow_at(&self, ip: IpAddr, now_ms: u64) -> bool {
        if self.per_minute == 0 {
            return true;
        }
        let key = rate_limit_ip(ip);
        let cap = u128::from(self.burst).saturating_mul(MINUTE_MS);
        let rate = u128::from(self.per_minute);
        let refill = |(tokens, last): (u128, u64)| {
            tokens.saturating_add(u128::from(now_ms.saturating_sub(last)).saturating_mul(rate)).min(cap)
        };
        let Ok(mut map) = self.buckets.lock() else { return false };
        if !map.contains_key(&key) && map.len() >= LIMITER_CAP {
            map.retain(|_, b| refill(*b) < cap);
            if map.len() >= LIMITER_CAP {
                let drop_keys: Vec<IpAddr> = map.keys().take(LIMITER_CAP / 8).copied().collect();
                for k in drop_keys {
                    map.remove(&k);
                }
            }
        }
        let entry = map.entry(key).or_insert((cap, now_ms));
        let tokens = refill(*entry);
        if tokens < MINUTE_MS {
            *entry = (tokens, now_ms);
            return false;
        }
        *entry = (tokens - MINUTE_MS, now_ms);
        true
    }
}

pub async fn serve_http(
    listener: TcpListener,
    router: Router,
    max_conns: usize,
    header_timeout: Duration,
) -> std::io::Result<()> {
    serve_http_with_life(listener, router, max_conns, header_timeout, Duration::from_secs(120)).await
}

pub async fn serve_http_with_life(
    listener: TcpListener,
    router: Router,
    max_conns: usize,
    header_timeout: Duration,
    max_life: Duration,
) -> std::io::Result<()> {
    let slots = Arc::new(Semaphore::new(max_conns.max(1)));
    let rejects = Arc::new(Semaphore::new(32));
    let per_ip: Arc<Mutex<HashMap<u128, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let max_per_ip = DEFAULT_MAX_CONNS_PER_IP.min(max_conns.max(1));
    loop {
        let (mut tcp, peer) = accept_resilient(&listener).await;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            if let Ok(rp) = rejects.clone().try_acquire_owned() {
                tokio::spawn(async move {
                    let _rp = rp;
                    let msg = b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    let _ = tokio::time::timeout(Duration::from_secs(1), tcp.write_all(msg)).await;
                });
            }
            continue;
        };
        let ip_guard = if is_private(peer.ip()) {
            None
        } else {
            match try_acquire_ip(&per_ip, peer.ip(), max_per_ip) {
                Some(g) => Some(g),
                None => {
                    if let Ok(rp) = rejects.clone().try_acquire_owned() {
                        tokio::spawn(async move {
                            let _rp = rp;
                            let msg = b"HTTP/1.1 429 Too Many Requests\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                            let _ = tokio::time::timeout(Duration::from_secs(1), tcp.write_all(msg)).await;
                        });
                    }
                    continue;
                }
            }
        };
        let router = router.clone().layer(axum::Extension(axum::extract::ConnectInfo(peer)));
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_guard = ip_guard;
            let _ = tcp.set_nodelay(true);
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(header_timeout)
                .keep_alive(false)
                .serve_connection(TokioIo::new(tcp), TowerToHyperService::new(router));
            let _ = tokio::time::timeout(max_life, conn).await;
        });
    }
}

pub async fn bind_and_serve(name: &str, listen: std::net::SocketAddr, router: Router, identity: Option<Arc<Keypair>>) -> Result<(), String> {
    if identity.is_none() && !is_private(listen.ip()) {
        return Err(format!("{listen}: plaintext {name} must bind a loopback or private address"));
    }
    let l = TcpListener::bind(listen).await.map_err(|e| format!("bind {listen}: {e}"))?;
    let local = l.local_addr().map_err(|e| e.to_string())?;
    match identity {
        Some(id) => {
            eprintln!("[{name}] listening on {local} (ML-KEM-768 channel)");
            let cfg = ServerConfig::with_identity(id);
            serve(l, router, cfg).await.map_err(|e| e.to_string())
        }
        None => {
            eprintln!("[{name}] listening on {local} (plaintext)");
            serve_http(l, router, DEFAULT_HTTP_MAX_CONNS, DEFAULT_HTTP_HEADER_TIMEOUT).await.map_err(|e| e.to_string())
        }
    }
}

pub async fn shutdown_signal() -> &'static str {
    let ctrl_c = async {
        match tokio::signal::ctrl_c().await {
            Ok(()) => "SIGINT",
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            return tokio::select! {
                _ = term.recv() => "SIGTERM",
                s = ctrl_c => s,
            };
        }
    }
    ctrl_c.await
}

pub async fn serve_until_signal(name: &str, servers: impl std::future::Future<Output = Result<(), String>>) -> Result<(), String> {
    tokio::select! {
        r = servers => r,
        s = shutdown_signal() => {
            eprintln!("[{name}] {s}: shutting down");
            Ok(())
        }
    }
}
