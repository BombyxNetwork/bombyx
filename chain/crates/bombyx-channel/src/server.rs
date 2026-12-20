use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use bombyx_crypto::Keypair;
use hyper_util::rt::TokioIo;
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
            max_conns: 256,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(120),
            max_lifetime: Duration::from_secs(600),
            handshake_rate: 4,
            handshake_burst: 16,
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

async fn handshake(tcp: &mut TcpStream, key: &Keypair) -> Result<(CipherState, CipherState), ChannelError> {
    let mut ek = [0u8; EK_LEN];
    tcp.read_exact(&mut ek).await.map_err(io)?;
    let (ct, mut s) = respond_service(&ek, random())?;
    tcp.write_all(&ct).await.map_err(io)?;
    let f = s.send.seal(&identity_proof(key, &s.id)?)?;
    tcp.write_all(&f).await.map_err(io)?;
    Ok((s.send, s.recv))
}

async fn pump_in(mut tcp: OwnedReadHalf, mut rx: CipherState, mut out: tokio::io::WriteHalf<DuplexStream>, idle: Duration) -> Result<(), ChannelError> {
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
            out.shutdown().await.map_err(io)?;
            return Ok(());
        }
        timed(idle, async { out.write_all(&frame).await.map_err(io) }).await?;
    }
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
            let refill = |t: &(u64, Instant)| t.0 + self.rate * u64::try_from(now.saturating_duration_since(t.1).as_millis()).unwrap_or(u64::MAX);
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

async fn connection(mut tcp: TcpStream, router: Router, cfg: ServerConfig, handshakes: Arc<Semaphore>) -> Result<(), ChannelError> {
    let (tx, rx) = timed(cfg.handshake_timeout, async {
        let _slot = handshakes.acquire().await.map_err(|e| ChannelError::Io(e.to_string()))?;
        handshake(&mut tcp, &cfg.identity).await
    })
    .await?;
    let (app, ours) = tokio::io::duplex(2 * MAX_CHUNK);
    let (ours_r, ours_w) = tokio::io::split(ours);
    let (tr, tw) = tcp.into_split();
    let idle = cfg.idle_timeout;
    let pin = tokio::spawn(pump_in(tr, rx, ours_w, idle));
    let pout = tokio::spawn(pump_out(tw, tx, ours_r, idle));
    let _guard = AbortOnDrop([pin.abort_handle(), pout.abort_handle()]);
    let svc = TowerToHyperService::new(router);
    let http = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(app), svc);
    let r = http.await;
    let _ = pout.await;
    pin.abort();
    r.map_err(|e| ChannelError::Io(e.to_string()))
}

pub async fn serve(listener: TcpListener, router: Router, cfg: ServerConfig) -> std::io::Result<()> {
    let slots = Arc::new(Semaphore::new(cfg.max_conns.max(1)));
    let handshakes = Arc::new(Semaphore::new(cfg.max_handshakes.max(1)));
    let limiter = HandshakeLimiter::new(cfg.handshake_rate, cfg.handshake_burst);
    loop {
        let permit = slots.clone().acquire_owned().await.map_err(std::io::Error::other)?;
        let (tcp, peer) = listener.accept().await?;
        if !limiter.allow(peer.ip(), Instant::now()) {
            drop(tcp);
            continue;
        }
        let router = router.clone().layer(axum::Extension(axum::extract::ConnectInfo(peer)));
        let (cfg, hs) = (cfg.clone(), handshakes.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tcp.set_nodelay(true);
            let life = cfg.max_lifetime;
            let _ = tokio::time::timeout(life, connection(tcp, router, cfg, hs)).await;
        });
    }
}

pub fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_loopback() || a.is_private(),
        IpAddr::V6(a) => a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00,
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
            axum::serve(l, router.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.map_err(|e| e.to_string())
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
