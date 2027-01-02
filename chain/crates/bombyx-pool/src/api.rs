use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State};
use axum::http::Uri;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bombyx_channel::server::{IpRateLimiter, forwarded_client_ip, rate_limit_ip};
use bombyx_crypto::Address;
use bombyx_primitives::{Amount, U256};
use bombyx_prover::Outcome;
use bombyx_wallet::http::now;
use bombyx_wallet::parse_user_address;
use bombyx_wallet::service::{AuthError, ReplayGuard};
use serde_json::{Value, json};

use crate::limit::Limiter;
use crate::pool::{Accepted, MAX_SHARE_BODY, Pool, Reject};
use crate::store::{BlockStatus, WorkerName};

const MAX_REPLAY_ENTRIES: usize = 500_000;
pub const DEFAULT_LIMIT: usize = 20;
pub const MAX_LIMIT: usize = 100;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub rate: u64,
    pub burst: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct WebLimits {
    pub rate: u64,
    pub burst: u64,
}

pub const IP_FACTOR: u64 = 4;

impl Default for Limits {
    fn default() -> Self {
        Self { rate: 20, burst: 100 }
    }
}

impl Default for WebLimits {
    fn default() -> Self {
        Self { rate: 2, burst: 8 }
    }
}

pub struct App {
    pub pool: Pool,
    replay: ReplayGuard,
    by_ip: Limiter<IpAddr>,
    web_by_ip: Limiter<IpAddr>,
    job_by_ip: IpRateLimiter,
    native_job_by_ip: Limiter<IpAddr>,
    read_by_ip: IpRateLimiter,
    read_slots: Arc<tokio::sync::Semaphore>,
    verify_slots: Arc<tokio::sync::Semaphore>,
    web_verify_slots: Arc<tokio::sync::Semaphore>,
    by_miner: Limiter<Address>,
    stats_cache: std::sync::Mutex<Option<(std::time::Instant, Value)>>,
    blocks_cache: std::sync::Mutex<Option<(std::time::Instant, usize, Value)>>,
    shares_accepted: AtomicU64,
    shares_rejected: AtomicU64,
    blocks_found: AtomicU64,
    rate_limited: AtomicU64,
}

impl App {
    pub fn new(pool: Pool) -> Arc<Self> {
        Self::with_limits(pool, Limits::default())
    }

    pub fn with_limits(pool: Pool, l: Limits) -> Arc<Self> {
        Self::with_web_limits(pool, l, WebLimits::default())
    }

    pub fn with_web_limits(pool: Pool, l: Limits, wl: WebLimits) -> Arc<Self> {
        let cpus = std::thread::available_parallelism().map_or(8, std::num::NonZeroUsize::get).clamp(2, 16);
        Arc::new(Self {
            pool,
            replay: ReplayGuard::new(MAX_REPLAY_ENTRIES),
            by_ip: Limiter::new(l.rate.saturating_mul(IP_FACTOR), l.burst.saturating_mul(IP_FACTOR)),
            web_by_ip: Limiter::new(wl.rate, wl.burst),
            job_by_ip: IpRateLimiter::new(120, 60),
            native_job_by_ip: Limiter::new(l.rate.saturating_mul(IP_FACTOR), l.burst.saturating_mul(IP_FACTOR)),
            read_by_ip: IpRateLimiter::new(120, 60),
            read_slots: Arc::new(tokio::sync::Semaphore::new(32)),
            verify_slots: Arc::new(tokio::sync::Semaphore::new(cpus)),
            web_verify_slots: Arc::new(tokio::sync::Semaphore::new((cpus / 4).max(1))),
            by_miner: Limiter::new(l.rate, l.burst),
            stats_cache: std::sync::Mutex::default(),
            blocks_cache: std::sync::Mutex::default(),
            shares_accepted: AtomicU64::new(0),
            shares_rejected: AtomicU64::new(0),
            blocks_found: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
        })
    }

    #[cfg(test)]
    pub(crate) fn replay_len(&self) -> usize {
        self.replay.len()
    }
}

fn read_routes(r: Router<Arc<App>>) -> Router<Arc<App>> {
    r.route("/v1/info", get(info))
        .route("/v1/miner/{addr}", get(miner))
        .route("/v1/blocks", get(blocks))
        .route("/v1/payouts", get(payouts))
        .route("/v1/stats", get(stats))
}

async fn method_not_allowed() -> Response {
    fail(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
}

pub fn router(app: Arc<App>) -> Router {
    read_routes(Router::new())
        .layer(middleware::from_fn_with_state(app.clone(), main_read_limit))
        .route("/v1/job", get(job))
        .route("/v1/share", post(share))
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(DefaultBodyLimit::max(MAX_SHARE_BODY))
        .with_state(app)
}

async fn main_read_limit(State(app): State<Arc<App>>, req: Request<Body>, next: Next) -> Response {
    if req.method() == Method::GET {
        let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
        let ip = forwarded_client_ip(req.headers(), peer).or_else(|| peer.map(rate_limit_ip));
        if let Some(ip) = ip
            && !ip.is_loopback()
            && !app.read_by_ip.allow(ip)
        {
            app.rate_limited.fetch_add(1, Ordering::Relaxed);
            return fail(StatusCode::TOO_MANY_REQUESTS, "too many requests from this IP");
        }
        let Ok(_permit) = app.read_slots.clone().try_acquire_owned() else {
            return fail(StatusCode::SERVICE_UNAVAILABLE, "pool read endpoint busy");
        };
        return next.run(req).await;
    }
    next.run(req).await
}

async fn public_read_limit(State(app): State<Arc<App>>, req: Request<Body>, next: Next) -> Response {
    if req.method() == Method::GET {
        let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
        if let Some(ip) = forwarded_client_ip(req.headers(), peer).or_else(|| peer.filter(|ip| !ip.is_loopback()).map(rate_limit_ip))
            && !app.read_by_ip.allow(ip)
        {
            app.rate_limited.fetch_add(1, Ordering::Relaxed);
            return fail(StatusCode::TOO_MANY_REQUESTS, "too many requests from this IP");
        }
        // Keep /v1/job isolated from heavy analytics DB scans (/v1/miner, /v1/blocks, /v1/stats)
        // so dashboard/miner-scan bursts cannot 503 browser miners fetching jobs.
        if req.uri().path() != "/v1/job" {
            let Ok(_permit) = app.read_slots.clone().try_acquire_owned() else {
                return fail(StatusCode::SERVICE_UNAVAILABLE, "pool busy");
            };
            return next.run(req).await;
        }
        return next.run(req).await;
    }
    next.run(req).await
}

async fn metrics(State(app): State<Arc<App>>, headers: axum::http::HeaderMap, req: Request<Body>) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    if headers.contains_key("x-bombyx-ip")
        || headers.contains_key("x-forwarded-for")
        || peer.is_some_and(|ip| !bombyx_channel::server::is_private(ip))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    blocking(move || {
        use std::fmt::Write as _;
        let (miners, recent) = match app.pool.store.pool_hashrate(now()) {
            Ok((m, s, _, _)) => (m, s),
            Err(_) => (0, 0),
        };
        let mut out = String::with_capacity(512);
        let _ = writeln!(out, "bombyx_pool_shares_accepted_total {}", app.shares_accepted.load(Ordering::Relaxed));
        let _ = writeln!(out, "bombyx_pool_shares_rejected_total {}", app.shares_rejected.load(Ordering::Relaxed));
        let _ = writeln!(out, "bombyx_pool_blocks_found_total {}", app.blocks_found.load(Ordering::Relaxed));
        let _ = writeln!(out, "bombyx_pool_rate_limited_total {}", app.rate_limited.load(Ordering::Relaxed));
        let _ = writeln!(out, "bombyx_pool_miners_window {miners}");
        let _ = writeln!(out, "bombyx_pool_shares_window_native {recent}");
        ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], out).into_response()
    })
    .await
}

pub fn public_router(app: Arc<App>) -> Router {
    read_routes(Router::new())
        .route("/metrics", get(metrics))
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(middleware::from_fn_with_state(app.clone(), public_read_limit))
        .with_state(app)
}

pub fn public_mining_router(app: Arc<App>) -> Router {
    read_routes(Router::new())
        .route("/v1/job", get(public_job).options(cors_preflight))
        .route("/v1/web-share", post(web_share).options(cors_preflight))
        .route("/metrics", get(metrics))
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(DefaultBodyLimit::max(MAX_SHARE_BODY))
        .layer(middleware::from_fn_with_state(app.clone(), public_read_limit))
        .with_state(app)
}

async fn cors_preflight() -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    let h = r.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
    h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("Content-Type"));
    h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("86400"));
    r
}

pub async fn serve(listener: tokio::net::TcpListener, app: Arc<App>, identity: Arc<bombyx_crypto::Keypair>) -> std::io::Result<()> {
    bombyx_channel::server::serve(listener, router(app), bombyx_channel::server::ServerConfig::with_identity(identity)).await
}

fn reply(code: StatusCode, v: &Value) -> Response {
    let mut r = (code, v.to_string()).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    r
}

fn ok(v: &Value) -> Response {
    reply(StatusCode::OK, v)
}

fn fail(code: StatusCode, m: impl std::fmt::Display) -> Response {
    reply(code, &json!({ "error": m.to_string() }))
}

async fn not_found() -> Response {
    fail(StatusCode::NOT_FOUND, "no such endpoint")
}

async fn blocking(f: impl FnOnce() -> Response + Send + 'static) -> Response {
    tokio::task::spawn_blocking(f).await.unwrap_or_else(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal"))
}

fn atoms(a: Amount) -> String {
    a.atoms().to_string()
}

fn hex256(x: U256) -> String {
    format!("{x:#x}")
}

fn limit_of(q: &std::collections::HashMap<String, String>) -> Result<(usize, u64), Response> {
    let num = |k: &str| -> Result<Option<u64>, Response> {
        q.get(k)
            .map(|v| v.parse::<u64>().map_err(|_| fail(StatusCode::BAD_REQUEST, format!("{k} must be a non-negative integer"))))
            .transpose()
    };
    let limit = match num("limit")? {
        None => DEFAULT_LIMIT,
        Some(0) => return Err(fail(StatusCode::BAD_REQUEST, "limit must be at least 1")),
        Some(n) => usize::try_from(n).unwrap_or(MAX_LIMIT).min(MAX_LIMIT),
    };
    Ok((limit, num("before")?.unwrap_or(u64::MAX)))
}

fn params(uri: &Uri) -> std::collections::HashMap<String, String> {
    uri.query()
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

async fn info(State(app): State<Arc<App>>) -> Response {
    let p = &app.pool;
    let vd = p.cfg.vardiff;
    ok(&json!({
        "pool": p.cfg.address.0.to_string(),
        "pool_address": p.cfg.address.to_text(p.net),
        "chain_id": p.chain.0.to_string(),
        "network": p.network,
        "share_shift": p.cfg.share_shift,
        "fee_bps": p.cfg.fee_bps,
        "window_factor": p.cfg.window_factor,
        "vardiff": {
            "enabled": vd.enabled,
            "target_secs": vd.target_secs,
            "min_shift": vd.min_shift,
            "max_shift": vd.max_shift,
        },
    }))
}

fn job_params(query: Option<&str>, net: bombyx_crypto::NetClass) -> Result<Option<(Address, WorkerName)>, String> {
    let mut addr: Option<Address> = None;
    let mut worker: Option<WorkerName> = None;
    for kv in query.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
        match kv.split_once('=') {
            Some(("address", v)) if !v.is_empty() => addr = Some(parse_user_address(v, net)?),
            Some(("worker", v)) if !v.is_empty() => worker = Some(WorkerName::parse(v)?),
            Some(("address", "")) | Some(("worker", "")) => {}
            _ => return Err(format!("unknown query parameter {kv:?}")),
        }
    }
    Ok(addr.map(|a| (a, worker.unwrap_or_else(|| WorkerName::parse("web").unwrap_or_default()))))
}

async fn public_job(State(app): State<Arc<App>>, req: Request<Body>) -> Response {
    let (parts, _) = req.into_parts();
    if let Some(ip) = web_client_ip(&parts)
        && !app.job_by_ip.allow(ip)
    {
        app.rate_limited.fetch_add(1, Ordering::Relaxed);
        return fail(StatusCode::TOO_MANY_REQUESTS, "too many job requests from this IP");
    }
    let uri = parts.uri;
    blocking(move || {
        // Validate query parameters for API compatibility, but never mutate authenticated native vardiff state.
        if let Err(e) = job_params(uri.query(), app.pool.net) {
            return fail(StatusCode::BAD_REQUEST, e);
        }
        match app.pool.job_for(None, now()) {
            Ok((j, shift)) => ok(&json!({
                "id": j.id().to_string(),
                "height": j.header.height,
                "header_hex": hex::encode(j.header.encode()),
                "reward_atoms": atoms(j.coinbase),
                "share_target": hex::encode(j.share_target.to_big_endian()),
                "share_shift": shift,
            })),
            Err(e) => fail(StatusCode::BAD_GATEWAY, e),
        }
    })
    .await
}

async fn job(State(app): State<Arc<App>>, req: Request<Body>) -> Response {
    let (parts, _) = req.into_parts();
    if let Some(ip) = web_client_ip(&parts)
        && !app.native_job_by_ip.allow(&ip)
    {
        app.rate_limited.fetch_add(1, Ordering::Relaxed);
        return fail(StatusCode::TOO_MANY_REQUESTS, "too many job requests from this IP");
    }
    blocking(move || {
        let t = now();
        let has_auth = parts.headers.contains_key("x-bombyx-auth");
        let res = if has_auth {
            let worker = match worker_of(parts.uri.query()) {
                Ok(w) => w,
                Err(e) => return fail(StatusCode::BAD_REQUEST, e),
            };
            let path = parts.uri.path_and_query().map_or("/v1/job", |p| p.as_str());
            let get = |k: &str| parts.headers.get(k).and_then(|v| v.to_str().ok());
            let p = &app.pool;
            let pending = match app.replay.verify(&p.chain, &p.cfg.address, "GET", path, b"", get, t) {
                Ok(w) => w,
                Err(AuthError::Unauthorized(m)) => return fail(StatusCode::UNAUTHORIZED, m),
                Err(AuthError::Busy(m)) => return fail(StatusCode::SERVICE_UNAVAILABLE, m),
            };
            let who = pending.who;
            if !app.by_miner.allow(&who) {
                app.rate_limited.fetch_add(1, Ordering::Relaxed);
                return fail(StatusCode::TOO_MANY_REQUESTS, "too many job requests from this miner");
            }
            // Idempotent GET /v1/job is verified, rate-limited (IP + miner), and bounded in vardiff,
            // so it must not commit to the global ReplayGuard shared with POST /v1/share (otherwise
            // unfunded zero-PoW keys could fill the 500k replay cache and DoS honest share submissions).
            app.pool.job_for(Some((who, worker)), t)
        } else {
            let who = match job_params(parts.uri.query(), app.pool.net) {
                Ok(v) => v,
                Err(e) => return fail(StatusCode::BAD_REQUEST, e),
            };
            app.pool.job_for_readonly(who, t)
        };
        match res {
            Ok((j, shift)) => ok(&json!({
                "id": j.id().to_string(),
                "height": j.header.height,
                "header_hex": hex::encode(j.header.encode()),
                "reward_atoms": atoms(j.coinbase),
                "share_target": hex::encode(j.share_target.to_big_endian()),
                "share_shift": shift,
            })),
            Err(e) => fail(StatusCode::BAD_GATEWAY, e),
        }
    })
    .await
}

fn worker_of(query: Option<&str>) -> Result<WorkerName, String> {
    let mut w = WorkerName::default();
    for kv in query.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
        match kv.split_once('=') {
            Some(("worker", v)) => w = WorkerName::parse(v)?,
            _ => return Err(format!("unknown query parameter {kv:?}")),
        }
    }
    Ok(w)
}

fn share_reply(app: &App, who: Address, worker: WorkerName, body: &[u8], t: u64, is_web: bool) -> Response {
    let pool = &app.pool;
    let res = if is_web {
        pool.submit_web_share(who, worker, body, t)
    } else {
        pool.submit_share(who, worker, body, t)
    };
    match res {
        Ok(Ok(Accepted::Share { seq })) => {
            app.shares_accepted.fetch_add(1, Ordering::Relaxed);
            let next_shift = pool.worker_shift(&who, &worker);
            ok(&json!({"result": "share", "seq": seq, "next_share_shift": next_shift}))
        }
        Ok(Ok(Accepted::BlockPending { seq, id })) => {
            app.shares_accepted.fetch_add(1, Ordering::Relaxed);
            app.blocks_found.fetch_add(1, Ordering::Relaxed);
            eprintln!("[pool] block candidate {id} from {} ({}) queued for proving (seq {seq})", who.0, worker.as_str());
            let next_shift = pool.worker_shift(&who, &worker);
            ok(&json!({"result": "share", "seq": seq, "proving_block": true, "block_id": id.to_string(), "next_share_shift": next_shift}))
        }
        Ok(Ok(Accepted::Block { seq, id, outcome })) => {
            app.shares_accepted.fetch_add(1, Ordering::Relaxed);
            app.blocks_found.fetch_add(1, Ordering::Relaxed);
            eprintln!("[pool] block {id} from {} ({}) -> {outcome:?}", who.0, worker.as_str());
            let next_shift = pool.worker_shift(&who, &worker);
            let mut v = json!({"result": "block", "seq": seq, "block_id": id.to_string(), "next_share_shift": next_shift});
            v["outcome"] = json!(match outcome {
                Outcome::Accepted => "accepted",
                Outcome::AlreadyKnown => "already_known",
            });
            ok(&v)
        }
        Ok(Ok(Accepted::BlockRejected { seq, reason })) => {
            app.shares_rejected.fetch_add(1, Ordering::Relaxed);
            eprintln!("[pool] node rejected block from {}: {reason}", who.0);
            let next_shift = pool.worker_shift(&who, &worker);
            ok(&json!({"result": "block_rejected", "seq": seq, "reason": reason, "next_share_shift": next_shift}))
        }
        Ok(Err(Reject::Invalid(m))) => {
            app.shares_rejected.fetch_add(1, Ordering::Relaxed);
            fail(StatusCode::BAD_REQUEST, m)
        }
        Ok(Err(Reject::Duplicate)) => {
            app.shares_rejected.fetch_add(1, Ordering::Relaxed);
            fail(StatusCode::CONFLICT, "duplicate share")
        }
        Ok(Err(Reject::Stale)) => {
            app.shares_rejected.fetch_add(1, Ordering::Relaxed);
            fail(StatusCode::CONFLICT, "stale job")
        }
        Err(e) => fail(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

fn web_client_ip(parts: &axum::http::request::Parts) -> Option<IpAddr> {
    let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    if let Some(ip) = forwarded_client_ip(&parts.headers, peer) {
        return Some(ip);
    }
    peer.map(rate_limit_ip)
}

fn web_params(query: Option<&str>, net: bombyx_crypto::NetClass) -> Result<(Address, WorkerName), String> {
    let mut addr: Option<Address> = None;
    let mut worker = WorkerName::parse("web")?;
    for kv in query.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
        match kv.split_once('=') {
            Some(("address", v)) => addr = Some(parse_user_address(v, net)?),
            Some(("worker", v)) => worker = WorkerName::parse(v)?,
            _ => return Err(format!("unknown query parameter {kv:?}")),
        }
    }
    let addr = addr.ok_or_else(|| "missing address query parameter".to_string())?;
    Ok((addr, worker))
}

async fn web_share(State(app): State<Arc<App>>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    if let Some(ip) = web_client_ip(&parts)
        && !app.web_by_ip.allow(&ip)
    {
        app.rate_limited.fetch_add(1, Ordering::Relaxed);
        return fail(StatusCode::TOO_MANY_REQUESTS, "too many shares from this IP");
    }
    let (who, worker) = match web_params(parts.uri.query(), app.pool.net) {
        Ok(v) => v,
        Err(e) => return fail(StatusCode::BAD_REQUEST, e),
    };
    const SHARE_BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    let body = match tokio::time::timeout(SHARE_BODY_READ_TIMEOUT, axum::body::to_bytes(body, MAX_SHARE_BODY)).await {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return fail(StatusCode::PAYLOAD_TOO_LARGE, "share body too large"),
        Err(_) => return fail(StatusCode::REQUEST_TIMEOUT, "share body read timed out"),
    };
    match crate::pool::parse_share(&body) {
        Ok((_, cert)) if cert.version == bombyx_pouw::plain::SHARE_PLAIN => {}
        Ok(_) => return fail(StatusCode::BAD_REQUEST, "web-share requires plain share (0x8005)"),
        Err(Reject::Invalid(m)) => return fail(StatusCode::BAD_REQUEST, m),
        Err(Reject::Duplicate) => return fail(StatusCode::CONFLICT, "duplicate share"),
        Err(Reject::Stale) => return fail(StatusCode::CONFLICT, "stale job"),
    }
    // Isolate unauthenticated browser PoUW verification from native miner verify_slots
    // so zero-PoW web-share floods can never starve native miners or winning blocks.
    let Ok(_verify_permit) = app.web_verify_slots.clone().try_acquire_owned() else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "pool verification busy");
    };
    blocking(move || {
        let t = now();
        // Do not charge per-miner limit before PoW/job validation on unauthenticated web_share,
        // otherwise an attacker can lock out any victim address with dummy requests.
        share_reply(&app, who, worker, &body, t, true)
    })
    .await
}

async fn share(State(app): State<Arc<App>>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    if let Some(ConnectInfo(peer)) = parts.extensions.get::<ConnectInfo<SocketAddr>>()
        && !app.by_ip.allow(&rate_limit_ip(peer.ip()))
    {
        app.rate_limited.fetch_add(1, Ordering::Relaxed);
        return fail(StatusCode::TOO_MANY_REQUESTS, "too many shares from this IP");
    }
    let worker = match worker_of(parts.uri.query()) {
        Ok(w) => w,
        Err(e) => return fail(StatusCode::BAD_REQUEST, e),
    };
    const SHARE_BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    let body = match tokio::time::timeout(SHARE_BODY_READ_TIMEOUT, axum::body::to_bytes(body, MAX_SHARE_BODY)).await {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return fail(StatusCode::PAYLOAD_TOO_LARGE, "share body too large"),
        Err(_) => return fail(StatusCode::REQUEST_TIMEOUT, "share body read timed out"),
    };
    blocking(move || {
        let t = now();
        let path = parts.uri.path_and_query().map_or("/v1/share", |p| p.as_str());
        let get = |k: &str| parts.headers.get(k).and_then(|v| v.to_str().ok());
        let p = &app.pool;
        let mut pending = match app.replay.verify(&p.chain, &p.cfg.address, "POST", path, &body, get, t) {
            Ok(w) => w,
            Err(AuthError::Unauthorized(m)) => return fail(StatusCode::UNAUTHORIZED, m),
            Err(AuthError::Busy(m)) => return fail(StatusCode::SERVICE_UNAVAILABLE, m),
        };
        let who = pending.who;
        if let Err(e) = app.replay.reserve(&mut pending, t) {
            return match e {
                AuthError::Unauthorized(m) => fail(StatusCode::UNAUTHORIZED, m),
                AuthError::Busy(m) => fail(StatusCode::SERVICE_UNAVAILABLE, m),
            };
        }
        if !app.by_miner.allow(&who) {
            app.rate_limited.fetch_add(1, Ordering::Relaxed);
            return fail(StatusCode::TOO_MANY_REQUESTS, "too many shares from this miner");
        }
        let Ok(_verify_permit) = app.verify_slots.clone().try_acquire_owned() else {
            return fail(StatusCode::SERVICE_UNAVAILABLE, "pool verification busy");
        };
        let resp = share_reply(&app, who, worker, &body, t, false);
        if resp.status().is_success()
            && let Err(e) = app.replay.commit(pending, t)
        {
            return match e {
                AuthError::Unauthorized(m) => fail(StatusCode::UNAUTHORIZED, m),
                AuthError::Busy(m) => fail(StatusCode::SERVICE_UNAVAILABLE, m),
            };
        }
        resp
    })
    .await
}

async fn miner(State(app): State<Arc<App>>, Path(addr): Path<String>) -> Response {
    blocking(move || {
        let p = &app.pool;
        let a = match parse_user_address(&addr, p.net) {
            Ok(a) => a,
            Err(e) => return fail(StatusCode::BAD_REQUEST, e),
        };
        let (s, h) = match (p.store.miner(&a), p.store.hashrate(&a, now())) {
            (Ok(s), Ok(h)) => (s, h),
            (Err(e), _) | (_, Err(e)) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        let workers: Vec<Value> = h
            .workers
            .iter()
            .map(|w| {
                json!({
                    "name": w.worker.as_str(),
                    "shares": w.shares,
                    "work": hex256(w.work),
                    "rate": hex256(w.rate),
                    "last_share": w.last_share,
                })
            })
            .collect();
        ok(&json!({
            "address": a.to_text(p.net),
            "shares": s.shares,
            "work": hex256(s.work),
            "pending_atoms": atoms(s.pending),
            "matured_atoms": atoms(s.matured),
            "orphaned_atoms": atoms(s.orphaned),
            "paid_atoms": atoms(s.paid),
            "in_flight_atoms": atoms(s.in_flight),
            "owed_atoms": atoms(s.owed),
            "hashrate": {
                "window_secs": h.window_secs,
                "shares": h.shares,
                "work": hex256(h.work),
                "rate": hex256(h.rate),
                "workers": workers,
            },
        }))
    })
    .await
}

const PUBLIC_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(3);

async fn blocks(State(app): State<Arc<App>>, uri: Uri) -> Response {
    blocking(move || {
        let q = params(&uri);
        let (limit, before) = match limit_of(&q) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let now_i = std::time::Instant::now();
        if before == u64::MAX
            && let Ok(cache) = app.blocks_cache.lock()
            && let Some((at, cached_limit, val)) = cache.as_ref()
            && *cached_limit == limit
            && now_i.duration_since(*at) < PUBLIC_CACHE_TTL
        {
            return ok(val);
        }
        let s = &app.pool.store;
        let net = app.pool.net;
        let list = match s.blocks() {
            Ok(l) => l,
            Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        let mut out = Vec::new();
        let mut last: Option<u64> = None;
        for b in list.iter().rev().filter(|b| b.height < before) {
            if out.len() >= limit && last != Some(b.height) {
                break;
            }
            let credits = match s.credits(&b.id) {
                Ok(c) => c,
                Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e),
            };
            last = Some(b.height);
            out.push(json!({
                "id": b.id.to_string(),
                "height": b.height,
                "time": b.time,
                "coinbase_atoms": atoms(b.coinbase),
                "pool_atoms": atoms(b.pool),
                "finder": b.finder.to_text(net),
                "status": b.status.name(),
                "credits": credits.iter().map(|(a, c)| json!({"address": a.to_text(net), "amount_atoms": atoms(*c)})).collect::<Vec<_>>(),
            }));
        }
        let more = last.is_some_and(|h| list.iter().any(|b| b.height < h));
        let val = json!({"blocks": out, "next_before": if more { last } else { None }});
        if before == u64::MAX
            && let Ok(mut cache) = app.blocks_cache.lock()
        {
            *cache = Some((now_i, limit, val.clone()));
        }
        ok(&val)
    })
    .await
}

async fn payouts(State(app): State<Arc<App>>, uri: Uri) -> Response {
    blocking(move || {
        let q = params(&uri);
        let (limit, before) = match limit_of(&q) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let net = app.pool.net;
        let (page, more) = match app.pool.store.payouts_before(before, limit) {
            Ok(v) => v,
            Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        let out: Vec<Value> = page
            .iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "status": p.status.name(),
                    "txid": p.txid.to_string(),
                    "created": p.created,
                    "fee_atoms": atoms(p.fee),
                    "seen_height": p.seen_height,
                    "entries": p.entries.iter().map(|(a, x)| json!({"address": a.to_text(net), "amount_atoms": atoms(*x)})).collect::<Vec<_>>(),
                })
            })
            .collect();
        let next = if more { page.last().map(|p| p.id) } else { None };
        ok(&json!({"payouts": out, "next_before": next}))
    })
    .await
}

async fn stats(State(app): State<Arc<App>>) -> Response {
    blocking(move || {
        let now_i = std::time::Instant::now();
        if let Ok(cache) = app.stats_cache.lock()
            && let Some((at, val)) = cache.as_ref()
            && now_i.duration_since(*at) < PUBLIC_CACHE_TTL
        {
            return ok(val);
        }
        let s = &app.pool.store;
        let (hr, blocks, shares) = match (s.pool_hashrate(now()), s.blocks(), s.share_count()) {
            (Ok(h), Ok(b), Ok(n)) => (h, b, n),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        let count = |st: BlockStatus| blocks.iter().filter(|b| b.status == st).count();
        let (miners, recent, work, rate) = hr;
        let val = json!({
            "hashrate": {"window_secs": crate::store::HASHRATE_WINDOW_SECS, "miners": miners, "shares": recent, "work": hex256(work), "rate": hex256(rate)},
            "shares": shares,
            "blocks": {"pending": count(BlockStatus::Pending), "matured": count(BlockStatus::Matured), "orphaned": count(BlockStatus::Orphaned), "burned": count(BlockStatus::Burned)},
        });
        if let Ok(mut cache) = app.stats_cache.lock() {
            *cache = Some((now_i, val.clone()));
        }
        ok(&val)
    })
    .await
}
