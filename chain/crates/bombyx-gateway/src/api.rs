use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use bombyx_channel::server::{IpRateLimiter, forwarded_client_ip};
use bombyx_crypto::Address;
use bombyx_primitives::{Amount, Hash48};
use bombyx_tx::{EscrowLock, Lock};
use bombyx_wallet::auth::AuthFile;
use bombyx_wallet::rpc::Rpc;
use bombyx_wallet::service::{AuthError, MAX_CLOCK_SKEW_SECS, PendingReplay, ReplayGuard};
use bombyx_wallet::parse_hash;
use serde_json::{Value, json};

use crate::presence::Presence;
use crate::pricing::Pricer;
use crate::rules;
use crate::store::{MAX_PAGE, OrderRecord, Party, Store};
use crate::stream::{DEFAULT_WAIT_MS, MAX_WAIT_MS, StreamHub};

pub use bombyx_wallet::http::{HDR_AUTH, HDR_NONCE, HDR_TIME, now};

const MAX_REPLAY_ENTRIES: usize = 200_000;

pub trait ChainSource: Send + Sync {
    fn order(&self, order: &Hash48) -> Result<(u64, Option<EscrowLock>, bool), String>;
    fn tip(&self) -> Result<u64, String>;
    fn coins(&self, a: &Address) -> Result<Vec<(bombyx_tx::OutPoint, bombyx_tx::TxOut)>, String>;
    fn mined(&self, a: &Address) -> Result<Amount, String>;
}

pub struct RpcChain(pub Rpc);

impl ChainSource for RpcChain {
    fn order(&self, order: &Hash48) -> Result<(u64, Option<EscrowLock>, bool), String> {
        let s = bombyx_wallet::rpc::state(&self.0, order)?;
        let e = match s.escrow.map(|(_, o)| o.lock) {
            Some(Lock::Escrow(e)) => Some(*e),
            Some(_) => return Err("node returned a non-escrow output for the order".into()),
            None => None,
        };
        Ok((s.mining_height, e, s.pending_in_mempool))
    }

    fn tip(&self) -> Result<u64, String> {
        Ok(bombyx_wallet::rpc::info(&self.0)?.mining_height)
    }

    fn coins(&self, a: &Address) -> Result<Vec<(bombyx_tx::OutPoint, bombyx_tx::TxOut)>, String> {
        bombyx_wallet::rpc::spendable(&self.0, *a)
    }

    fn mined(&self, a: &Address) -> Result<Amount, String> {
        bombyx_wallet::rpc::mined(&self.0, *a)
    }
}

pub struct App {
    pub store: Store,
    pub chain: Box<dyn ChainSource>,
    pub presence: Presence,
    pub streams: StreamHub,
    replay: ReplayGuard,
    public_read: IpRateLimiter,
    public_model: IpRateLimiter,
    channel_rate: IpRateLimiter,
    result_body_slots: Arc<tokio::sync::Semaphore>,
    batch_body_slots: Arc<tokio::sync::Semaphore>,
    manifest_body_slots: Arc<tokio::sync::Semaphore>,
    order_probe_slots: Arc<tokio::sync::Semaphore>,
    stats_slots: Arc<tokio::sync::Semaphore>,
    large_body_by_ip: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>,
    large_body_cooldown: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, std::time::Instant>>,
    rate_limited: AtomicU64,
    batches_uploaded: AtomicU64,
    results_delivered: AtomicU64,
    rulings_submitted: AtomicU64,
}

impl App {
    pub fn new(store: Store, chain: Box<dyn ChainSource>) -> Arc<Self> {
        Arc::new(Self {
            store,
            chain,
            presence: Presence::default(),
            streams: StreamHub::default(),
            replay: ReplayGuard::new(MAX_REPLAY_ENTRIES),
            public_read: IpRateLimiter::new(60, 30),
            public_model: IpRateLimiter::new(10, 10),
            // 2,400 req/min == 40 req/s (burst 80) per remote IP /64 on the channel router.
            channel_rate: IpRateLimiter::new(2_400, 80),
            result_body_slots: Arc::new(tokio::sync::Semaphore::new(16)),
            batch_body_slots: Arc::new(tokio::sync::Semaphore::new(12)),
            manifest_body_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            order_probe_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            stats_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            large_body_by_ip: std::sync::Mutex::default(),
            large_body_cooldown: std::sync::Mutex::default(),
            rate_limited: AtomicU64::new(0),
            batches_uploaded: AtomicU64::new(0),
            results_delivered: AtomicU64::new(0),
            rulings_submitted: AtomicU64::new(0),
        })
    }
}

pub fn body_limit(store: &Store) -> usize {
    let l = &store.gw.limits;
    l.max_input_bytes.max(l.max_result_bytes).saturating_mul(6).saturating_add(256 << 10)
}

pub fn router(app: Arc<App>) -> Router {
    let limit = body_limit(&app.store);
    let small_limit = DefaultBodyLimit::max(64 << 10);
    let proposal_limit = DefaultBodyLimit::max(256 << 10);
    let manifest_limit = DefaultBodyLimit::max(rules::MAX_TOKENIZER_BYTES.saturating_mul(2) + (256 << 10));
    let small = Router::new()
        .route("/v1/info", get(info))
        .route("/v1/models/{m}/manifest", get(model_manifest))
        .route("/v1/models/{m}/tokenizer", get(model_tokenizer))
        .route("/v1/models/{m}/weights", get(model_weights))
        .route("/v1/providers", get(providers))
        .route("/v1/provider/batches", get(provider_batches))
        .route("/v1/provider/heartbeat", post(provider_heartbeat))
        .route("/v1/provider/stats", get(get_provider_stats))
        .route("/v1/customer/orders", get(customer_orders))
        .route("/v1/provider/orders", get(provider_orders))
        .route("/v1/arbitrator/disputes", get(arbitrator_disputes))
        .route("/v1/provider/proposals", get(provider_proposals))
        .route("/v1/orders/{oid}", get(order_view))
        .route("/v1/orders/{oid}/receipt", post(upload_receipt))
        .route("/v1/orders/{oid}/batches/{seq}/input", get(get_input))
        .route("/v1/orders/{oid}/batches/{seq}/chunks", get(get_chunks).post(post_chunk))
        .route("/v1/orders/{oid}/batches/{seq}/auth", get(get_batch_auth))
        .route("/v1/orders/{oid}/batches/{seq}/avail", get(get_avail))
        .route("/v1/orders/{oid}/batches/{seq}/receipt", get(get_receipt))
        .route("/v1/orders/{oid}/batches/{seq}/ruling", get(get_ruling).post(post_ruling))
        .layer(small_limit)
        .layer(middleware::from_fn(timeout_small_body));
    let proposals = Router::new()
        .route("/v1/proposals", post(post_proposal))
        .route("/v1/proposals/{oid}", get(get_proposal).put(put_accepted).delete(delete_proposal))
        .layer(proposal_limit)
        .layer(middleware::from_fn(timeout_small_body));
    let manifests = Router::new()
        .route("/v1/provider/manifests", post(register_manifest))
        .layer(manifest_limit)
        .layer(middleware::from_fn_with_state(app.clone(), gate_large_body));
    let payloads = Router::new()
        .route("/v1/orders/{oid}/batches", post(upload_batch))
        .route("/v1/orders/{oid}/batches/{seq}/result", get(get_result).put(put_result))
        .layer(DefaultBodyLimit::max(limit))
        .layer(middleware::from_fn_with_state(app.clone(), gate_large_body));
    small
        .merge(proposals)
        .merge(manifests)
        .merge(payloads)
        .layer(middleware::from_fn_with_state(app.clone(), channel_rate_limit))
        .with_state(app)
}

async fn timeout_small_body(req: Request<Body>, next: Next) -> Response {
    if req.method() == Method::GET || req.method() == Method::DELETE {
        return next.run(req).await;
    }
    let max_len = if req.uri().path().starts_with("/v1/proposals") { 256 << 10 } else { 64 << 10 };
    let (parts, body) = req.into_parts();
    let bytes = match tokio::time::timeout(std::time::Duration::from_secs(10), axum::body::to_bytes(body, max_len)).await {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return ApiError(StatusCode::PAYLOAD_TOO_LARGE, "request body too large".into()).into_response(),
        Err(_) => return ApiError(StatusCode::REQUEST_TIMEOUT, "request body read timed out".into()).into_response(),
    };
    next.run(Request::from_parts(parts, Body::from(bytes))).await
}

async fn channel_rate_limit(State(app): State<Arc<App>>, req: Request<Body>, next: Next) -> Response {
    if let Some(peer) = req.extensions().get::<ConnectInfo<std::net::SocketAddr>>().map(|c| c.0.ip()) {
        let ip = bombyx_channel::server::rate_limit_ip(peer);
        if !bombyx_channel::server::is_private(peer) && !app.channel_rate.allow(ip) {
            app.rate_limited.fetch_add(1, Ordering::Relaxed);
            return (StatusCode::TOO_MANY_REQUESTS, "err too many requests\n").into_response();
        }
    }
    next.run(req).await
}

const UPLOAD_COOLDOWN_CAP: usize = 65_536;
const UPLOAD_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(60);

fn is_upload_cooled(app: &App, ip: std::net::IpAddr, now_inst: std::time::Instant) -> bool {
    let Ok(mut map) = app.large_body_cooldown.lock() else { return false };
    match map.get(&ip).copied() {
        Some(until) if now_inst < until => true,
        Some(_) => {
            map.remove(&ip);
            false
        }
        None => false,
    }
}

fn note_upload_failure(app: &App, ip: std::net::IpAddr) {
    let now_inst = std::time::Instant::now();
    let Ok(mut map) = app.large_body_cooldown.lock() else { return };
    if !map.contains_key(&ip) && map.len() >= UPLOAD_COOLDOWN_CAP {
        map.retain(|_, until| *until > now_inst);
        if map.len() >= UPLOAD_COOLDOWN_CAP {
            let drop_keys: Vec<_> = map.keys().take(UPLOAD_COOLDOWN_CAP / 4).copied().collect();
            for k in drop_keys {
                map.remove(&k);
            }
        }
    }
    map.insert(ip, now_inst + UPLOAD_COOLDOWN);
}

enum BodyReadErr {
    TooLarge,
    Timeout,
    Stream,
}

async fn read_body_bounded(
    body: Body,
    max_len: usize,
    total_timeout: std::time::Duration,
    idle_timeout: std::time::Duration,
) -> Result<Bytes, BodyReadErr> {
    use futures_util::StreamExt;
    let mut stream = body.into_data_stream();
    let deadline = tokio::time::Instant::now() + total_timeout;
    let mut buf = Vec::new();
    loop {
        let now_i = tokio::time::Instant::now();
        if now_i >= deadline {
            return Err(BodyReadErr::Timeout);
        }
        let step_wait = idle_timeout.min(deadline.saturating_duration_since(now_i));
        match tokio::time::timeout(step_wait, stream.next()).await {
            Err(_) => return Err(BodyReadErr::Timeout),
            Ok(None) => return Ok(Bytes::from(buf)),
            Ok(Some(Err(_))) => return Err(BodyReadErr::Stream),
            Ok(Some(Ok(chunk))) => {
                if buf.len().saturating_add(chunk.len()) > max_len {
                    return Err(BodyReadErr::TooLarge);
                }
                buf.extend_from_slice(&chunk);
            }
        }
    }
}

async fn gate_large_body(State(app): State<Arc<App>>, req: Request<Body>, next: Next) -> Response {
    const MAX_LARGE_BODY_PER_IP: usize = 1;
    const BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
    const BODY_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
    if req.method() == Method::GET {
        return next.run(req).await;
    }
    let remote_ip = req
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip())
        .filter(|ip| !bombyx_channel::server::is_private(*ip))
        .map(bombyx_channel::server::rate_limit_ip);
    if let Some(ip) = remote_ip
        && is_upload_cooled(&app, ip, std::time::Instant::now())
    {
        app.rate_limited.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, "err upload temporarily rate-limited after failed request\n").into_response();
    }
    let path = req.uri().path();
    if path == "/v1/provider/manifests" && !app.store.gw.allow_provider_manifests {
        return bad("provider manifest registration is disabled on this gateway").into_response();
    }
    // Pre-validate auth header syntax & clock skew before reserving any upload slot or reading multi-MB bodies.
    // Note: Authorization::from_bytes does not verify the body signature yet, so NEVER acquire a per-order
    // or per-caller lock here (an attacker with a victim's public key from chain could lock out the victim).
    let t = now();
    let time_ok = req
        .headers()
        .get(HDR_TIME)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|ts| ts.abs_diff(t) <= MAX_CLOCK_SKEW_SECS);
    let nonce_ok = req
        .headers()
        .get(HDR_NONCE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .is_some();
    let caller = req
        .headers()
        .get(HDR_AUTH)
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.len() >= 128 && s.len() <= 32_768 && s.len().is_multiple_of(2))
        .and_then(|s| hex::decode(s).ok())
        .and_then(|raw| bombyx_tx::Authorization::from_bytes(&raw).ok())
        .map(|a| a.policy.address());
    let Some(caller) = caller else {
        return ApiError(StatusCode::UNAUTHORIZED, "missing or malformed auth headers".into()).into_response();
    };
    if !time_ok || !nonce_ok {
        return ApiError(StatusCode::UNAUTHORIZED, "missing or malformed auth headers".into()).into_response();
    }
    enum BodyPool {
        Manifest,
        Batch,
        Result,
    }
    let body_pool = if path == "/v1/provider/manifests" {
        BodyPool::Manifest
    } else if let Some(rest) = path.strip_prefix("/v1/orders/") {
        let mut segs = rest.split('/');
        let oid_str = segs.next().unwrap_or("");
        let Ok(order) = parse_hash(oid_str) else {
            return bad("invalid order id").into_response();
        };
        let seg1 = segs.next();
        let seg2 = segs.next();
        let seg3 = segs.next();
        let seg4 = segs.next();
        if seg1 == Some("batches") && seg2.is_some() && seg3 == Some("result") && seg4.is_none() {
            // Result uploads must reference an already-accepted batch in the store and match the order's provider.
            let Ok(seq) = seg2.unwrap_or("").parse::<u64>() else {
                return bad("invalid batch seq").into_response();
            };
            if app.store.batch(&order, seq).ok().flatten().is_none() {
                return not_found(format!("no batch {seq} for order {order}")).into_response();
            }
            if let Some(o) = app.store.order(&order).ok().flatten()
                && caller != o.provider
            {
                return ApiError(StatusCode::FORBIDDEN, "caller is not the order provider".into()).into_response();
            }
            BodyPool::Result
        } else if seg1 == Some("batches") && seg2.is_none() {
            // Batch uploads must reference a known order and match its customer before acquiring a body slot.
            let customer = if let Some(o) = app.store.order(&order).ok().flatten() {
                o.customer
            } else if let Some(p) = app.store.proposal(&order).ok().flatten() {
                p.customer
            } else {
                let Ok(_probe_permit) = app.order_probe_slots.clone().try_acquire_owned() else {
                    return ApiError(StatusCode::SERVICE_UNAVAILABLE, "gateway busy".into()).into_response();
                };
                let probe_app = app.clone();
                match tokio::task::spawn_blocking(move || probe_app.chain.order(&order)).await {
                    Ok(Ok((_, Some(es), _))) => es.terms.customer,
                    Ok(Ok((_, None, _))) => return not_found(format!("unknown order {order}")).into_response(),
                    Ok(Err(e)) => return ApiError(StatusCode::BAD_GATEWAY, e).into_response(),
                    Err(_) => return ApiError(StatusCode::INTERNAL_SERVER_ERROR, "order lookup task failed".into()).into_response(),
                }
            };
            if caller != customer {
                return ApiError(StatusCode::FORBIDDEN, "caller is not the order customer".into()).into_response();
            }
            BodyPool::Batch
        } else {
            return not_found("unknown upload route").into_response();
        }
    } else {
        return not_found("unknown upload route").into_response();
    };
    struct IpUploadGuard {
        app: Arc<App>,
        ip: std::net::IpAddr,
    }
    impl Drop for IpUploadGuard {
        fn drop(&mut self) {
            if let Ok(mut m) = self.app.large_body_by_ip.lock()
                && let Some(c) = m.get_mut(&self.ip)
            {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    m.remove(&self.ip);
                }
            }
        }
    }
    let _ip_guard = if let Some(ip) = remote_ip {
        let Ok(mut m) = app.large_body_by_ip.lock() else {
            return ApiError(StatusCode::SERVICE_UNAVAILABLE, "gateway upload busy".into()).into_response();
        };
        let cur = m.get(&ip).copied().unwrap_or(0);
        if cur >= MAX_LARGE_BODY_PER_IP {
            app.rate_limited.fetch_add(1, Ordering::Relaxed);
            return (StatusCode::TOO_MANY_REQUESTS, "err too many concurrent uploads from this IP\n").into_response();
        }
        m.insert(ip, cur + 1);
        Some(IpUploadGuard { app: app.clone(), ip })
    } else {
        None
    };
    let pool_sem = match body_pool {
        BodyPool::Result => app.result_body_slots.clone(),
        BodyPool::Batch => app.batch_body_slots.clone(),
        BodyPool::Manifest => app.manifest_body_slots.clone(),
    };
    let Ok(_permit) = pool_sem.try_acquire_owned() else {
        return ApiError(StatusCode::SERVICE_UNAVAILABLE, "gateway upload busy".into()).into_response();
    };
    let max_len = match body_pool {
        BodyPool::Manifest => rules::MAX_TOKENIZER_BYTES.saturating_mul(2) + (256 << 10),
        BodyPool::Batch | BodyPool::Result => body_limit(&app.store),
    };
    let (parts, body) = req.into_parts();
    let bytes = match read_body_bounded(body, max_len, BODY_READ_TIMEOUT, BODY_IDLE_TIMEOUT).await {
        Ok(b) => b,
        Err(BodyReadErr::TooLarge) => {
            if let Some(ip) = remote_ip {
                note_upload_failure(&app, ip);
            }
            return ApiError(StatusCode::PAYLOAD_TOO_LARGE, "request body too large".into()).into_response();
        }
        Err(BodyReadErr::Timeout) => {
            if let Some(ip) = remote_ip {
                note_upload_failure(&app, ip);
            }
            return ApiError(StatusCode::REQUEST_TIMEOUT, "request body read timed out".into()).into_response();
        }
        Err(BodyReadErr::Stream) => {
            if let Some(ip) = remote_ip {
                note_upload_failure(&app, ip);
            }
            return ApiError(StatusCode::BAD_REQUEST, "failed reading request body".into()).into_response();
        }
    };
    let resp = next.run(Request::from_parts(parts, Body::from(bytes))).await;
    if let Some(ip) = remote_ip
        && matches!(
            resp.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::REQUEST_TIMEOUT | StatusCode::PAYLOAD_TOO_LARGE
        )
    {
        note_upload_failure(&app, ip);
    }
    resp
}

async fn public_rate_limit(State(app): State<Arc<App>>, req: Request<Body>, next: Next) -> Response {
    let is_model = req.uri().path().starts_with("/v1/models/");
    let peer = req.extensions().get::<ConnectInfo<std::net::SocketAddr>>().map(|c| c.0.ip());
    let ip = forwarded_client_ip(req.headers(), peer).or_else(|| peer.map(bombyx_channel::server::rate_limit_ip));
    if let Some(ip) = ip
        && !ip.is_loopback()
    {
        let allowed = if is_model { app.public_model.allow(ip) } else { app.public_read.allow(ip) };
        if !allowed {
            app.rate_limited.fetch_add(1, Ordering::Relaxed);
            return (StatusCode::TOO_MANY_REQUESTS, "err too many requests\n").into_response();
        }
    }
    let mut resp = next.run(req).await;
    if is_model && resp.status() == StatusCode::OK {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=3600"));
    }
    resp
}

async fn metrics(State(app): State<Arc<App>>, headers: HeaderMap, req: Request<Body>) -> Response {
    let peer = req.extensions().get::<ConnectInfo<std::net::SocketAddr>>().map(|c| c.0.ip());
    if headers.contains_key("x-bombyx-ip")
        || headers.contains_key("x-forwarded-for")
        || peer.is_some_and(|ip| !bombyx_channel::server::is_private(ip))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let body = tokio::task::spawn_blocking(move || {
        use std::fmt::Write as _;
        let live = app.presence.live(now());
        let providers = live.len();
        let workers: u64 = live.iter().map(|(_, b)| u64::from(b.workers)).sum();
        let idle: u64 = live.iter().map(|(_, b)| u64::from(b.idle)).sum();
        let models = app.store.gw.model_count();
        let mut out = String::with_capacity(512);
        let _ = writeln!(out, "bombyx_gateway_providers_online {providers}");
        let _ = writeln!(out, "bombyx_gateway_workers_online {workers}");
        let _ = writeln!(out, "bombyx_gateway_workers_idle {idle}");
        let _ = writeln!(out, "bombyx_gateway_models {models}");
        let _ = writeln!(out, "bombyx_gateway_rate_limited_total {}", app.rate_limited.load(Ordering::Relaxed));
        let _ = writeln!(out, "bombyx_gateway_batches_uploaded_total {}", app.batches_uploaded.load(Ordering::Relaxed));
        let _ = writeln!(out, "bombyx_gateway_results_delivered_total {}", app.results_delivered.load(Ordering::Relaxed));
        let _ = writeln!(out, "bombyx_gateway_rulings_total {}", app.rulings_submitted.load(Ordering::Relaxed));
        out
    })
    .await;
    match body {
        Ok(text) => ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], text).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub fn public_router(app: Arc<App>) -> Router {
    Router::new()
        .route("/v1/info", get(info))
        .route("/v1/models/{m}/manifest", get(model_manifest))
        .route("/v1/models/{m}/tokenizer", get(model_tokenizer))
        .route("/v1/models/{m}/weights", get(model_weights))
        .route("/v1/providers", get(providers))
        .route("/metrics", get(metrics))
        .layer(DefaultBodyLimit::max(0))
        .layer(middleware::from_fn_with_state(app.clone(), public_rate_limit))
        .with_state(app)
}

pub async fn serve(listener: tokio::net::TcpListener, app: Arc<App>) -> std::io::Result<()> {
    let cfg = bombyx_channel::server::ServerConfig::with_identity(app.store.gw.key.clone());
    bombyx_channel::server::serve(listener, router(app), cfg).await
}

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, format!("err {}\n", self.1)).into_response()
    }
}

fn bad(e: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, e.into())
}
fn forbidden(e: &str) -> ApiError {
    ApiError(StatusCode::FORBIDDEN, e.into())
}
fn not_found(e: impl Into<String>) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, e.into())
}

type ApiResult = Result<Response, ApiError>;

struct Req {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Bytes,
}

fn verify_auth(app: &App, r: &Req, now: u64) -> Result<PendingReplay, ApiError> {
    let get = |k: &str| r.headers.get(k).and_then(|v| v.to_str().ok());
    app.replay.verify(&app.store.gw.chain, &app.store.gw.address, r.method.as_str(), &r.path, &r.body, get, now).map_err(|e| match e {
        AuthError::Unauthorized(m) => ApiError(StatusCode::UNAUTHORIZED, m),
        AuthError::Busy(m) => ApiError(StatusCode::SERVICE_UNAVAILABLE, m),
    })
}

fn commit_replay(app: &App, pending: PendingReplay, now: u64) -> Result<(), ApiError> {
    app.replay.commit(pending, now).map_err(|e| match e {
        AuthError::Unauthorized(m) => ApiError(StatusCode::UNAUTHORIZED, m),
        AuthError::Busy(m) => ApiError(StatusCode::SERVICE_UNAVAILABLE, m),
    })
}

fn should_record_replay(app: &App, method: &Method, path: &str, who: &Address) -> bool {
    // Only state-changing non-streaming routes consume global replay slots:
    // - GET is read-only/idempotent;
    // - /v1/proposals* is already keyed/deduped by order_id in redb (excluding it prevents zero-BOMX
    //   POST+DELETE loops from filling the global replay cache);
    // - /chunks is high-frequency append-only streaming output from a busy provider (protected by in-flight dedup).
    if *method == Method::GET
        || path == "/v1/provider/heartbeat"
        || path.starts_with("/v1/proposals")
        || path.ends_with("/chunks")
    {
        return false;
    }
    path.starts_with("/v1/orders/")
        || path == "/v1/provider/manifests"
        || app.store.has_any_order(who)
}

async fn run(
    app: Arc<App>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    f: impl FnOnce(&App, Address, &[u8], u64) -> ApiResult + Send + 'static,
) -> Response {
    let path = uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
    let r = Req { method, path, headers, body };
    let res = tokio::task::spawn_blocking(move || {
        let t = now();
        let mut pending = verify_auth(&app, &r, t)?;
        let who = pending.who;
        let record = should_record_replay(&app, &r.method, &r.path, &who);
        if record {
            app.replay.reserve(&mut pending, t).map_err(|e| match e {
                AuthError::Unauthorized(m) => ApiError(StatusCode::UNAUTHORIZED, m),
                AuthError::Busy(m) => ApiError(StatusCode::SERVICE_UNAVAILABLE, m),
            })?;
        }
        let resp = f(&app, who, &r.body, t)?;
        if record {
            commit_replay(&app, pending, t)?;
        }
        Ok::<_, ApiError>(resp)
    })
    .await;
    match res {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => e.into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "err internal\n").into_response(),
    }
}

fn oid(s: &str) -> Result<Hash48, ApiError> {
    parse_hash(s).map_err(|e| bad(format!("order id: {e}")))
}

fn known_order(app: &App, order: &Hash48) -> Result<OrderRecord, ApiError> {
    app.store.order(order).map_err(bad)?.ok_or_else(|| not_found("order unknown to this gateway"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Customer,
    Provider,
    Arbitrator,
}

fn role(rec: &OrderRecord, who: &Address) -> Option<Role> {
    if *who == rec.customer {
        Some(Role::Customer)
    } else if *who == rec.provider {
        Some(Role::Provider)
    } else if *who == rec.arbitrator {
        Some(Role::Arbitrator)
    } else {
        None
    }
}

fn require(rec: &OrderRecord, who: &Address, allowed: &[Role]) -> Result<Role, ApiError> {
    role(rec, who).filter(|r| allowed.contains(r)).ok_or_else(|| forbidden("caller is not allowed for this order"))
}

fn chain_tip(app: &App) -> Result<u64, ApiError> {
    app.chain.tip().map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))
}

fn live_escrow(app: &App, order: &Hash48) -> Result<(u64, EscrowLock), ApiError> {
    let (tip, e, spent_in_pool) = app.chain.order(order).map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let e = e.ok_or_else(|| not_found("order has no live escrow on chain"))?;
    if spent_in_pool {
        return Err(ApiError(StatusCode::CONFLICT, "an order action is waiting in the mempool; retry after it confirms".into()));
    }
    Ok((tip, e))
}

fn text(s: String) -> Response {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], s).into_response()
}

fn octets(b: Vec<u8>) -> Response {
    ([(header::CONTENT_TYPE, "application/octet-stream")], b).into_response()
}

fn json_resp(v: Value) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], v.to_string()).into_response()
}

fn auth_text(body: &[u8]) -> Result<AuthFile, ApiError> {
    AuthFile::decode(std::str::from_utf8(body).map_err(|_| bad("authorization file must be utf-8"))?).map_err(bad)
}

async fn info(State(app): State<Arc<App>>) -> Response {
    let res = tokio::task::spawn_blocking(move || -> Value {
        let gw = &app.store.gw;
        let l = &gw.limits;
        let t = now();
        let live: Vec<_> = app
            .presence
            .live(t)
            .into_iter()
            .map(|(a, b)| {
                let med = app.store.provider_metrics(&a).ok().and_then(|pm| pm.median_latency_secs());
                (b, med)
            })
            .collect();
        let all = gw.all_models();
        json!({
            "gateway": gw.address.0.to_string(),
            "chain_id": gw.chain.0.to_string(),
            "allow_provider_manifests": gw.allow_provider_manifests,
            "manifests": all.iter().map(|(m, _)| m.meter.hash().to_string()).collect::<Vec<_>>(),
            "models": all.iter().map(|(m, owner)| {
                let mh = m.meter.hash();
                let mut online = 0usize;
                let mut forbid_plain = false;
                let mut min_med: Option<u64> = None;
                for (b, med) in &live {
                    if b.serves(&mh) {
                        online += 1;
                        if b.supports_forbid_plain {
                            forbid_plain = true;
                        }
                        if let Some(secs) = med {
                            min_med = Some(min_med.map_or(*secs, |cur| cur.min(*secs)));
                        }
                    }
                }
                let mut v = match &m.meter {
                    Pricer::Chat(c) => {
                        let f = &c.manifest;
                        let mut v = json!({
                            "manifest": c.hash.to_string(),
                            "kind": "chat",
                            "tier": if owner.is_some() { "community" } else { "official" },
                            "name": f.name,
                            "price_in_per_1k": f.price_in_per_1k,
                            "price_out_per_1k": f.price_out_per_1k,
                            "max_input_tokens": f.max_input_tokens,
                            "max_output_tokens": f.max_output_tokens,
                            "max_lines": f.max_lines,
                            "tokenizer_sha256": f.tokenizer_sha256,
                        });
                        if let Some(o) = owner {
                            v["owner"] = json!(o.0.to_string());
                        }
                        v
                    }
                    Pricer::Tool(t) => {
                        let f = &t.manifest;
                        json!({
                            "manifest": t.hash.to_string(),
                            "kind": "tool",
                            "tier": "official",
                            "name": f.name,
                            "tool": f.tool,
                            "price_per_call": f.price_per_call,
                            "escalate_below": f.escalate_below,
                            "fallback_manifest": f.fallback_manifest_hash,
                            "fallback_max_output_tokens": f.fallback_max_output_tokens,
                            "max_input_bytes": f.max_input_bytes,
                            "max_lines": f.max_lines,
                            "model_weights_hash": f.model_weights_hash,
                        })
                    }
                    Pricer::Embedding(e) => {
                        let f = &e.manifest;
                        let mut v = json!({
                            "manifest": e.hash.to_string(),
                            "kind": "embedding",
                            "tier": if owner.is_some() { "community" } else { "official" },
                            "name": f.name,
                            "dimensions": f.dimensions,
                            "pooling": f.pooling,
                            "normalize": f.normalize,
                            "encoding_format": f.encoding_format,
                            "price_in_per_1k": f.price_in_per_1k,
                            "max_input_tokens": f.max_input_tokens,
                            "max_lines": f.max_lines,
                            "tokenizer_sha256": f.tokenizer_sha256,
                        });
                        if let Some(o) = owner {
                            v["owner"] = json!(o.0.to_string());
                        }
                        v
                    }
                    Pricer::Rerank(r) => {
                        let f = &r.manifest;
                        let mut v = json!({
                            "manifest": r.hash.to_string(),
                            "kind": "rerank",
                            "tier": if owner.is_some() { "community" } else { "official" },
                            "name": f.name,
                            "scoring": f.scoring,
                            "max_documents": f.max_documents,
                            "price_in_per_1k": f.price_in_per_1k,
                            "max_input_tokens": f.max_input_tokens,
                            "max_lines": f.max_lines,
                            "tokenizer_sha256": f.tokenizer_sha256,
                        });
                        if let Some(o) = owner {
                            v["owner"] = json!(o.0.to_string());
                        }
                        v
                    }
                };
                v["online_providers"] = json!(online);
                v["supports_forbid_plain"] = json!(forbid_plain);
                v["min_median_latency_secs"] = json!(min_med);
                v
            }).collect::<Vec<_>>(),
            "limits": {
                "max_input_bytes": l.max_input_bytes,
                "max_result_bytes": l.max_result_bytes,
                "max_lines": l.max_lines,
                "max_line_bytes": l.max_line_bytes,
            },
            "max_clock_skew_secs": MAX_CLOCK_SKEW_SECS,
            "time": t,
        })
    })
    .await;
    match res {
        Ok(v) => json_resp(v),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "err internal\n").into_response(),
    }
}

fn model_file(app: &App, m: &str, pick: fn(&crate::rules::Model) -> Option<&[u8]>) -> Response {
    let found = parse_hash(m).map_err(|e| e.to_string()).and_then(|h| app.store.gw.model(&h).map(|x| pick(x.as_ref()).map(<[u8]>::to_vec)));
    match found.and_then(|b| b.ok_or_else(|| format!("model {m} has no such file"))) {
        Ok(b) => octets(b),
        Err(e) => not_found(e).into_response(),
    }
}

async fn model_manifest(State(app): State<Arc<App>>, Path(m): Path<String>) -> Response {
    model_file(&app, &m, |x| Some(&x.manifest))
}

async fn model_tokenizer(State(app): State<Arc<App>>, Path(m): Path<String>) -> Response {
    model_file(&app, &m, crate::rules::Model::tokenizer)
}

async fn model_weights(State(app): State<Arc<App>>, Path(m): Path<String>) -> Response {
    model_file(&app, &m, crate::rules::Model::weights)
}

async fn upload_batch(
    State(app): State<Arc<App>>,
    Path(o): Path<String>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    run(app, m, u, h, body, move |app, who, body, now| {
        let order = oid(&o)?;
        let v: Value = serde_json::from_slice(body).map_err(|e| bad(format!("json: {e}")))?;
        let field = |k: &str| v.get(k).and_then(Value::as_str).ok_or_else(|| bad(format!("missing string field {k}")));
        let auth = AuthFile::decode(field("auth")?).map_err(bad)?;
        let manifest = parse_hash(field("manifest")?).map_err(bad)?;
        let input = field("input")?.as_bytes();
        let forbid_plain = rules::parse_plain_shares(v.get("plain_shares")).map_err(bad)?;
        let (tip, e) = live_escrow(app, &order)?;
        if who != e.terms.customer {
            return Err(forbidden("only the order's customer may upload batches"));
        }
        if app.presence.serves(&e.terms.provider, &manifest, now) == Some(false) {
            let name = app.store.gw.model(&manifest).map_err(bad)?.meter.name().to_string();
            return Err(bad(format!("the order's provider does not serve model {name}")));
        }
        if forbid_plain && app.presence.supports_forbid_plain(&e.terms.provider, now) == Some(false) {
            return Err(bad("the order's provider does not support plain_shares=forbid"));
        }
        let b = app.store.submit_batch(&e, tip, &auth, &manifest, input, forbid_plain, now).map_err(bad)?;
        app.batches_uploaded.fetch_add(1, Ordering::Relaxed);
        Ok(json_resp(json!({ "seq": b.seq, "cumulative": b.cumulative.atoms(), "input_commitment": b.input_commitment.to_string() })))
    })
    .await
}

async fn provider_batches(State(app): State<Arc<App>>, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, |app, who, _, _| {
        let todo = app.store.todo_for_provider(&who).map_err(bad)?;
        Ok(json_resp(Value::Array(todo.iter().map(|(o, s)| json!({ "order": o.to_string(), "seq": s })).collect())))
    })
    .await
}

async fn providers(State(app): State<Arc<App>>) -> Response {
    let res = tokio::task::spawn_blocking(move || -> ApiResult {
        let t = now();
        let tip = app.chain.tip().ok();
        let mut out = Vec::new();
        for (a, b) in app.presence.live(t) {
            let todo = app.store.todo_for_provider(&a).map_err(bad)?;
            let queued = todo.len();
            let in_flight: u64 = match tip {
                Some(h) => {
                    let mut n = 0u64;
                    for (o, seq) in &todo {
                        if app.store.batch(o, *seq).map_err(bad)?.and_then(|br| br.batch().ok()).is_some_and(|ba| ba.deliver_by > h) {
                            n += 1;
                        }
                    }
                    n
                }
                None => queued as u64,
            };
            let pm = app.store.provider_metrics(&a).map_err(bad)?;
            let manifests: Vec<String> = match &b.models {
                Some(m) => m.iter().map(ToString::to_string).collect(),
                None => app.store.gw.models.iter().map(|m| m.meter.hash().to_string()).collect(),
            };
            out.push(json!({
                "provider": a.0.to_string(),
                "workers": b.workers,
                "idle": b.idle,
                "queued": queued,
                "last_seen": b.last_seen,
                "supports_forbid_plain": b.supports_forbid_plain,
                "manifests": manifests,
                "metrics": {
                    "batches_accepted": pm.accepted,
                    "batches_delivered": pm.delivered,
                    "batches_receipted": pm.receipted,
                    "batches_disputed": pm.disputed,
                    "success_rate_bps": pm.success_rate_bps(in_flight),
                    "median_latency_secs": pm.median_latency_secs(),
                    "p95_latency_secs": pm.p95_latency_secs(),
                },
            }));
        }
        Ok(json_resp(Value::Array(out)))
    })
    .await;
    match res {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => e.into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "err internal\n").into_response(),
    }
}

async fn provider_heartbeat(State(app): State<Arc<App>>, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, |app, who, body, now| {
        let v: Value = serde_json::from_slice(body).map_err(|e| bad(format!("json: {e}")))?;
        let n = |k: &str| v.get(k).and_then(Value::as_u64).and_then(|x| u32::try_from(x).ok()).ok_or_else(|| bad(format!("missing u32 field {k}")));
        let (workers, idle) = (n("workers")?, n("idle")?);
        if workers == 0 || workers > crate::presence::MAX_WORKERS || idle > workers {
            return Err(bad(format!("need 1 <= workers <= {} and idle <= workers", crate::presence::MAX_WORKERS)));
        }
        let supports_forbid_plain = match v.get("supports_forbid_plain") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(bad("supports_forbid_plain must be a boolean")),
        };
        let models = declared_models(app, v.get("manifests"))?;
        // Only real non-self on-chain order history grants protected `known` status.
        let known = app
            .store
            .orders_of(Party::Provider, &who, None, 16)
            .map_err(bad)?
            .iter()
            .any(|(_, r)| r.customer != r.provider);
        app.presence.beat(who, workers, idle, models, supports_forbid_plain, known, now).map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, e))?;
        Ok(json_resp(json!({ "ttl_secs": crate::presence::HEARTBEAT_TTL_SECS })))
    })
    .await
}

async fn register_manifest(State(app): State<Arc<App>>, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, |app, who, body, now| {
        if !app.store.gw.allow_provider_manifests {
            return Err(bad("provider manifest registration is disabled on this gateway"));
        }
        // Check eligibility (order history or >= 10 BOMX) BEFORE parsing a potentially 32 MiB JSON DOM.
        let has_history = app
            .store
            .orders_of(Party::Provider, &who, None, 16)
            .map_err(bad)?
            .iter()
            .any(|(_, r)| r.customer != r.provider);
        if !has_history {
            let coins = app.chain.coins(&who).map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
            let bal: u64 = coins.iter().fold(0u64, |acc, (_, o)| acc.saturating_add(o.value.atoms()));
            if bal < rules::MIN_MANIFEST_BALANCE_ATOMS {
                return Err(forbidden(
                    "registering a community manifest requires prior provider order history or at least 10 BOMX on chain",
                ));
            }
        }
        let v: Value = serde_json::from_slice(body).map_err(|e| bad(format!("json: {e}")))?;
        let manifest = v.get("manifest").and_then(Value::as_str).ok_or_else(|| bad("missing string field manifest"))?;
        let tokenizer = match v.get("tokenizer") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_bytes()),
            Some(_) => return Err(bad("tokenizer must be a string")),
        };
        let (hash, name, created) = app.store.register_manifest(who, manifest.as_bytes(), tokenizer, now).map_err(bad)?;
        Ok(json_resp(json!({ "manifest": hash.to_string(), "name": name, "tier": "community", "owner": who.0.to_string(), "created": created })))
    })
    .await
}

fn declared_models(app: &App, v: Option<&Value>) -> Result<Option<Vec<Hash48>>, ApiError> {
    let Some(v) = v else { return Ok(None) };
    let list = v.as_array().ok_or_else(|| bad("manifests must be an array of manifest IDs"))?;
    let cap = app.store.gw.model_count();
    if list.is_empty() || list.len() > cap {
        return Err(bad(format!("manifests must list 1 to {cap} models this gateway serves")));
    }
    let mut out = Vec::with_capacity(list.len());
    for m in list {
        let h = parse_hash(m.as_str().ok_or_else(|| bad("manifests must be an array of manifest IDs"))?).map_err(bad)?;
        app.store.gw.model(&h).map_err(bad)?;
        if out.contains(&h) {
            return Err(bad(format!("manifest {h} is listed twice")));
        }
        out.push(h);
    }
    Ok(Some(out))
}

pub const MAX_STATS_ORDERS: usize = 10_000;
const MAX_STATS_CHAIN_LOOKUPS: usize = 64;
const MAX_DISPUTES_PAGE: usize = 50;

pub fn provider_stats(app: &App, who: &Address) -> Result<Value, String> {
    let add = |a: &mut Amount, b: Amount| -> Result<(), String> {
        *a = a.checked_add(b).map_err(|e| e.to_string())?;
        Ok(())
    };
    let tip = app.chain.tip()?;
    let (mut receipted, mut executing, mut awaiting, mut disputed) = (Amount::ZERO, Amount::ZERO, Amount::ZERO, Amount::ZERO);
    let (mut orders, mut chain_lookups, mut after, mut truncated) = (0usize, 0usize, None::<Hash48>, false);
    'pages: loop {
        let page = app.store.orders_of(Party::Provider, who, after.as_ref(), MAX_PAGE)?;
        for (o, rec) in &page {
            if orders == MAX_STATS_ORDERS {
                truncated = true;
                break 'pages;
            }
            orders += 1;
            add(&mut receipted, rec.progress.receipted)?;
            let Some(seq) = rec.progress.open_batch else { continue };
            let Some(b) = app.store.batch(o, seq)? else { continue };
            if b.receipt.is_some() {
                continue;
            }
            let ba = b.batch()?;
            let deliverable = ba.deliver_by > tip;
            if b.result.is_none() {
                if deliverable {
                    add(&mut executing, ba.price)?;
                }
                continue;
            }
            if chain_lookups >= MAX_STATS_CHAIN_LOOKUPS {
                truncated = true;
                continue;
            }
            chain_lookups += 1;
            let (_, e, _) = app.chain.order(o)?;
            let Some(e) = e else { continue };
            match e.pending {
                Some(p) if p.seq == seq && p.arb_deadline.is_some() => add(&mut disputed, ba.price)?,
                Some(p) if p.seq == seq => add(&mut awaiting, ba.price)?,
                _ if e.seq < seq && deliverable => add(&mut awaiting, ba.price)?,
                _ => {}
            }
        }
        if page.len() < MAX_PAGE {
            break;
        }
        after = page.last().map(|(o, _)| *o);
    }
    let pouw = app.chain.mined(who)?;
    Ok(json!({
        "provider": who.0.to_string(),
        "mining_height": tip,
        "orders": orders,
        "truncated": truncated,
        "receipted": receipted.atoms(),
        "executing": executing.atoms(),
        "awaiting_acceptance": awaiting.atoms(),
        "disputed": disputed.atoms(),
        "pouw": pouw.atoms(),
    }))
}

async fn get_provider_stats(State(app): State<Arc<App>>, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    let Ok(_permit) = app.stats_slots.clone().try_acquire_owned() else {
        return ApiError(StatusCode::SERVICE_UNAVAILABLE, "gateway stats busy".into()).into_response();
    };
    run(app, m, u, h, body, |app, who, _, _| {
        Ok(json_resp(provider_stats(app, &who).map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?))
    })
    .await
}

fn page_capped(q: &std::collections::HashMap<String, String>, max_page: usize) -> Result<(Option<Hash48>, usize), ApiError> {
    let after = q.get("after").map(|s| oid(s)).transpose()?;
    let limit = match q.get("limit") {
        Some(s) => s.parse::<usize>().ok().filter(|&n| (1..=max_page).contains(&n)).ok_or_else(|| bad(format!("limit must be 1..={max_page}")))?,
        None => 100.min(max_page),
    };
    Ok((after, limit))
}

fn page(q: &std::collections::HashMap<String, String>) -> Result<(Option<Hash48>, usize), ApiError> {
    page_capped(q, MAX_PAGE)
}

fn order_summary(order: &Hash48, rec: &OrderRecord) -> Value {
    let p = rec.progress;
    json!({
        "order": order.to_string(),
        "customer": rec.customer.0.to_string(),
        "provider": rec.provider.0.to_string(),
        "arbitrator": rec.arbitrator.0.to_string(),
        "last_seq": p.last_seq,
        "receipted": p.receipted.atoms(),
        "open_batch": p.open_batch,
    })
}

fn list_orders(app: &App, party: Party, who: &Address, q: &std::collections::HashMap<String, String>) -> ApiResult {
    let (after, limit) = page(q)?;
    let list = app.store.orders_of(party, who, after.as_ref(), limit).map_err(bad)?;
    let next = (list.len() == limit).then(|| list.last().map(|(o, _)| o.to_string())).flatten();
    Ok(json_resp(json!({ "orders": list.iter().map(|(o, r)| order_summary(o, r)).collect::<Vec<_>>(), "next": next })))
}

type QueryMap = Query<std::collections::HashMap<String, String>>;

async fn customer_orders(State(app): State<Arc<App>>, Query(q): QueryMap, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, move |app, who, _, _| list_orders(app, Party::Customer, &who, &q)).await
}

async fn provider_orders(State(app): State<Arc<App>>, Query(q): QueryMap, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, move |app, who, _, _| list_orders(app, Party::Provider, &who, &q)).await
}

async fn arbitrator_disputes(State(app): State<Arc<App>>, Query(q): QueryMap, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, move |app, who, _, _| {
        let (after, limit) = page_capped(&q, MAX_DISPUTES_PAGE)?;
        let list = app.store.orders_of(Party::Arbitrator, &who, after.as_ref(), limit).map_err(bad)?;
        let mut out = Vec::new();
        for (o, _) in &list {
            let (_, e, _) = app.chain.order(o).map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
            let Some((p, d)) = e.and_then(|e| e.pending).and_then(|p| p.arb_deadline.map(|d| (p, d))) else { continue };
            let ruled = app.store.batch(o, p.seq).map_err(bad)?.is_some_and(|b| b.ruling.is_some());
            out.push(json!({
                "order": o.to_string(),
                "seq": p.seq,
                "cumulative": p.cumulative.atoms(),
                "price": p.price.atoms(),
                "arb_deadline": d,
                "ruled": ruled,
            }));
        }
        let next = (list.len() == limit).then(|| list.last().map(|(o, _)| o.to_string())).flatten();
        Ok(json_resp(json!({ "disputes": out, "next": next })))
    })
    .await
}

async fn post_ruling(
    State(app): State<Arc<App>>,
    Path((o, seq)): Path<(String, u64)>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    run(app, m, u, h, body, move |app, who, body, now| {
        let order = oid(&o)?;
        let f = auth_text(body)?;
        require(&known_order(app, &order)?, &who, &[Role::Arbitrator])?;
        ensure_batch(app, &order, seq)?;
        let (tip, e, _) = app.chain.order(&order).map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
        let e = e.ok_or_else(|| not_found("order has no live escrow on chain"))?;
        rules::admit_ruling(&app.store.gw, &e, seq, tip, &f).map_err(|e| ApiError(StatusCode::CONFLICT, e))?;
        app.store.submit_ruling(&order, seq, &f, now).map_err(bad)?;
        app.rulings_submitted.fetch_add(1, Ordering::Relaxed);
        Ok(json_resp(json!({ "seq": seq })))
    })
    .await
}

async fn get_ruling(
    State(app): State<Arc<App>>,
    Path((o, seq)): Path<(String, u64)>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    run(app, m, u, h, body, move |app, who, _, _| {
        let order = oid(&o)?;
        require(&known_order(app, &order)?, &who, &[Role::Customer, Role::Provider, Role::Arbitrator])?;
        let b = ensure_batch(app, &order, seq)?;
        Ok(text(b.ruling.ok_or_else(|| not_found(format!("batch {seq} has no ruling")))?))
    })
    .await
}

fn draft_text(body: &[u8]) -> Result<(&str, bombyx_wallet::open::Draft), ApiError> {
    let t = std::str::from_utf8(body).map_err(|_| bad("draft must be utf-8"))?;
    Ok((t, bombyx_wallet::open::Draft::decode(t).map_err(bad)?))
}

async fn post_proposal(State(app): State<Arc<App>>, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, |app, who, body, now| {
        let (text, d) = draft_text(body)?;
        let coins = app.chain.coins(&who).map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
        let e = rules::admit_proposal(&app.store.gw, &d, &who, &coins).map_err(bad)?;
        app.store.submit_proposal(&e.order_id, e.terms.customer, e.terms.provider, text, now).map_err(|e| ApiError(StatusCode::CONFLICT, e))?;
        Ok(json_resp(json!({ "order": e.order_id.to_string() })))
    })
    .await
}

async fn provider_proposals(State(app): State<Arc<App>>, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, |app, who, _, now| {
        let mut out = Vec::new();
        for (o, p) in app.store.inbox(&who, now).map_err(bad)? {
            let t = bombyx_wallet::open::Draft::decode(&p.draft).and_then(|d| d.escrow()).map_err(bad)?.terms;
            out.push(json!({
                "order": o.to_string(),
                "customer": p.customer.0.to_string(),
                "budget": t.budget.atoms(),
                "bond_required": t.bond_required.atoms(),
                "created": p.created,
            }));
        }
        Ok(json_resp(Value::Array(out)))
    })
    .await
}

fn proposal_for(app: &App, o: &str, who: &Address) -> Result<(Hash48, crate::store::Proposal, bool), ApiError> {
    let order = oid(o)?;
    let p = app.store.proposal(&order).map_err(bad)?.ok_or_else(|| not_found("no proposal for this order"))?;
    if *who != p.customer && *who != p.provider {
        return Err(forbidden("caller is not a party to this proposal"));
    }
    let is_customer = *who == p.customer;
    Ok((order, p, is_customer))
}

async fn get_proposal(State(app): State<Arc<App>>, Path(o): Path<String>, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, move |app, who, _, _| {
        let (_, p, _) = proposal_for(app, &o, &who)?;
        Ok(json_resp(json!({ "draft": p.draft, "accepted": p.accepted })))
    })
    .await
}

async fn put_accepted(State(app): State<Arc<App>>, Path(o): Path<String>, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, move |app, who, body, now| {
        let (order, _, is_customer) = proposal_for(app, &o, &who)?;
        if is_customer {
            return Err(forbidden("only the provider accepts a proposal"));
        }
        let (text, d) = draft_text(body)?;
        rules::admit_accepted(&order, &d, &who).map_err(bad)?;
        app.store.accept_proposal(&order, text, now).map_err(|e| ApiError(StatusCode::CONFLICT, e))?;
        Ok(json_resp(json!({ "order": order.to_string() })))
    })
    .await
}

async fn delete_proposal(State(app): State<Arc<App>>, Path(o): Path<String>, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, move |app, who, _, _| {
        let (order, p, is_customer) = proposal_for(app, &o, &who)?;
        if is_customer && p.accepted.is_some() {
            let already_open = app.store.order(&order).map_err(bad)?.is_some()
                || app.chain.order(&order).ok().is_some_and(|(_, escrow, _)| escrow.is_some());
            if !already_open {
                return Err(ApiError(StatusCode::CONFLICT, "cannot delete an already-accepted proposal".into()));
            }
        }
        app.store.drop_proposal(&order).map_err(bad)?;
        Ok(json_resp(json!({ "order": order.to_string() })))
    })
    .await
}

async fn get_input(
    State(app): State<Arc<App>>,
    Path((o, seq)): Path<(String, u64)>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    run(app, m, u, h, body, move |app, who, _, now| {
        let order = oid(&o)?;
        let r = require(&known_order(app, &order)?, &who, &[Role::Provider, Role::Arbitrator])?;
        ensure_batch(app, &order, seq)?;
        let record = (r == Role::Provider).then_some(now);
        Ok(octets(app.store.fetch_input(&order, seq, record).map_err(bad)?))
    })
    .await
}

fn ensure_batch(app: &App, order: &Hash48, seq: u64) -> Result<crate::store::BatchRecord, ApiError> {
    app.store.batch(order, seq).map_err(bad)?.ok_or_else(|| not_found(format!("no batch {seq}")))
}

async fn post_chunk(
    State(app): State<Arc<App>>,
    Path((o, seq)): Path<(String, u64)>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    run(app, m, u, h, body, move |app, who, body, _| {
        let order = oid(&o)?;
        require(&known_order(app, &order)?, &who, &[Role::Provider])?;
        let b = ensure_batch(app, &order, seq)?;
        if b.result.is_some() {
            return Err(ApiError(StatusCode::CONFLICT, format!("batch {seq} result already submitted")));
        }
        let v: Value = serde_json::from_slice(body).map_err(|e| bad(format!("invalid json: {e}")))?;
        let delta = v.get("delta").and_then(Value::as_str).unwrap_or("").to_string();
        let custom_id = match v.get("custom_id") {
            None | Some(Value::Null) => None,
            Some(x) => Some(x.as_str().ok_or_else(|| bad("custom_id must be a string"))?.to_string()),
        };
        let done = match v.get("done") {
            None | Some(Value::Null) => false,
            Some(x) => x.as_bool().ok_or_else(|| bad("done must be a boolean"))?,
        };
        let idx = app.streams.push(order, seq, delta, custom_id, done).map_err(|e| {
            if e.contains("already") { ApiError(StatusCode::CONFLICT, e) } else { bad(e) }
        })?;
        Ok(json_resp(json!({ "ok": true, "idx": idx })))
    })
    .await
}

async fn get_chunks(
    State(app): State<Arc<App>>,
    Path((o, seq)): Path<(String, u64)>,
    Query(q): QueryMap,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    let req = Req { method: m, path: u.path_and_query().map_or_else(|| u.path().into(), |p| p.as_str().into()), headers: h, body };
    let after = match q.get("after") {
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v,
            Err(_) => return bad("after must be a non-negative integer").into_response(),
        },
        None => 0,
    };
    let wait_ms = match q.get("wait_ms") {
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v.min(MAX_WAIT_MS),
            Err(_) => return bad("wait_ms must be a non-negative integer").into_response(),
        },
        None => DEFAULT_WAIT_MS,
    };
    let app2 = app.clone();
    let check = tokio::task::spawn_blocking(move || -> Result<(Hash48, bool), ApiError> {
        let t = now();
        let pending = verify_auth(&app2, &req, t)?;
        let order = oid(&o)?;
        require(&known_order(&app2, &order)?, &pending.who, &[Role::Customer])?;
        let b = ensure_batch(&app2, &order, seq)?;
        Ok((order, b.result.is_some()))
    })
    .await;
    let (order, db_ready) = match check {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => return e.into_response(),
        Err(e) => return ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let reply = app.streams.poll_wait(order, seq, after, wait_ms, db_ready).await;
    json_resp(reply.to_json())
}

async fn put_result(
    State(app): State<Arc<App>>,
    Path((o, seq)): Path<(String, u64)>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    run(app, m, u, h, body, move |app, who, body, now| {
        let order = oid(&o)?;
        require(&known_order(app, &order)?, &who, &[Role::Provider])?;
        ensure_batch(app, &order, seq)?;
        let r = app.store.submit_result(&order, seq, body, chain_tip(app)?, now).map_err(bad)?;
        app.results_delivered.fetch_add(1, Ordering::Relaxed);
        app.streams.mark_result_ready(order, seq);
        Ok(json_resp(json!({ "result_commitment": r.commitment.to_string(), "avail_after": r.release_at })))
    })
    .await
}

async fn get_result(
    State(app): State<Arc<App>>,
    Path((o, seq)): Path<(String, u64)>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    let app2 = app.clone();
    run(app, m, u, h, body, move |app, who, _, _| {
        let order = oid(&o)?;
        let r = require(&known_order(app, &order)?, &who, &[Role::Customer, Role::Arbitrator])?;
        ensure_batch(app, &order, seq)?;
        let data = app.store.fetch_result(&order, seq, None).map_err(bad)?;
        if r != Role::Customer {
            return Ok(octets(data));
        }
        use futures_util::StreamExt;
        let head = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(data))]);
        let tail = futures_util::stream::once(async move {
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(e) = app2.store.note_result_fetched(&order, seq, now()) {
                    eprintln!("[gateway] record result fetch {order}/{seq}: {e}");
                }
            })
            .await;
            Ok(Bytes::new())
        });
        Ok(([(header::CONTENT_TYPE, "application/octet-stream")], Body::from_stream(head.chain(tail))).into_response())
    })
    .await
}

async fn get_batch_auth(
    State(app): State<Arc<App>>,
    Path((o, seq)): Path<(String, u64)>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    run(app, m, u, h, body, move |app, who, _, _| {
        let order = oid(&o)?;
        require(&known_order(app, &order)?, &who, &[Role::Customer, Role::Provider, Role::Arbitrator])?;
        Ok(text(ensure_batch(app, &order, seq)?.auth))
    })
    .await
}

async fn get_avail(
    State(app): State<Arc<App>>,
    Path((o, seq)): Path<(String, u64)>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    run(app, m, u, h, body, move |app, who, _, _| {
        let order = oid(&o)?;
        let r = require(&known_order(app, &order)?, &who, &[Role::Customer, Role::Provider, Role::Arbitrator])?;
        let b = ensure_batch(app, &order, seq)?;
        let res = b.result.ok_or_else(|| not_found(format!("batch {seq} has no result yet")))?;
        if res.avail.is_empty() {
            return Err(forbidden("no billable result: availability proof is not issued for zero-cost results"));
        }
        if r == Role::Provider {
            let tip = chain_tip(app)?;
            // Never collapse release_at to 0 when e.closing.is_some(): a malicious provider can call
            // OrderAction::StartClose itself and would otherwise bypass AVAIL_GRACE_BLOCKS immediately.
            rules::provider_avail(res.release_at, b.receipt.is_some(), tip).map_err(|e| ApiError(StatusCode::FORBIDDEN, e))?;
        }
        Ok(text(res.avail))
    })
    .await
}

async fn upload_receipt(
    State(app): State<Arc<App>>,
    Path(o): Path<String>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    run(app, m, u, h, body, move |app, who, body, now| {
        let order = oid(&o)?;
        let f = auth_text(body)?;
        let (_, e) = live_escrow(app, &order)?;
        if who != e.terms.customer {
            return Err(forbidden("only the order's customer may submit receipts"));
        }
        let r = app.store.submit_receipt(&e, &f, now).map_err(bad)?;
        Ok(json_resp(json!({ "seq": r.seq, "cumulative": r.cumulative.atoms() })))
    })
    .await
}

async fn get_receipt(
    State(app): State<Arc<App>>,
    Path((o, seq)): Path<(String, u64)>,
    m: Method,
    u: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    run(app, m, u, h, body, move |app, who, _, _| {
        let order = oid(&o)?;
        require(&known_order(app, &order)?, &who, &[Role::Customer, Role::Provider, Role::Arbitrator])?;
        let b = ensure_batch(app, &order, seq)?;
        Ok(text(b.receipt.ok_or_else(|| not_found(format!("batch {seq} has no receipt")))?))
    })
    .await
}

async fn order_view(State(app): State<Arc<App>>, Path(o): Path<String>, m: Method, u: Uri, h: HeaderMap, body: Bytes) -> Response {
    run(app, m, u, h, body, move |app, who, _, _| {
        let order = oid(&o)?;
        let rec = known_order(app, &order)?;
        require(&rec, &who, &[Role::Customer, Role::Provider, Role::Arbitrator])?;
        let mut batches = Vec::new();
        for (seq, b) in app.store.batches(&order).map_err(bad)? {
            let ba = b.batch().map_err(bad)?;
            let events = app.store.events(&order, seq).map_err(bad)?;
            batches.push(json!({
                "seq": seq,
                "cumulative": ba.cumulative.atoms(),
                "price": ba.price.atoms(),
                "deliver_by": ba.deliver_by,
                "manifest": b.manifest.to_string(),
                "input_commitment": ba.input_commitment.to_string(),
                "has_result": b.result.is_some(),
                "has_avail": b.result.as_ref().is_some_and(|r| !r.avail.is_empty()),
                "result_commitment": b.result.as_ref().map(|r| r.commitment.to_string()),
                "receipted": b.receipt.is_some(),
                "plain_shares": rules::plain_shares_str(b.forbid_plain),
                "events": events.iter().map(|e| json!({ "time": e.time, "kind": format!("{:?}", e.kind) })).collect::<Vec<_>>(),
            }));
        }
        let mut v = order_summary(&order, &rec);
        v["batches"] = Value::Array(batches);
        Ok(json_resp(v))
    })
    .await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Mutex;

    use bombyx_crypto::{Keypair, SpendPolicy};
    use bombyx_primitives::{Amount, Hash32};
    use bombyx_tx::order::avail_msg;
    use bombyx_tx::{ChainId, OrderTerms};
    use bombyx_wallet::auth::{AuthRequest, sign};
    use bombyx_wallet::service::{Request, input_commitment, sign_request};

    use super::*;
    use crate::client::{Client, http, info};
    use crate::pricing::tests::{TOY_TOKENIZER, ok_line};
    use crate::rules::tests::{M, Q, input, result, toy_model, toy_model_2};
    use crate::rules::{Gateway, Limits};

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; 32])
    }
    fn addr(k: &Keypair) -> Address {
        SpendPolicy::MlDsa65(k.public_key().clone()).address()
    }
    fn amt(v: u64) -> Amount {
        Amount::from_atoms(v).unwrap()
    }

    struct Mock(Mutex<(u64, Option<EscrowLock>, bool)>);
    impl ChainSource for Arc<Mock> {
        fn order(&self, order: &Hash48) -> Result<(u64, Option<EscrowLock>, bool), String> {
            let g = self.0.lock().unwrap();
            Ok((g.0, g.1.filter(|e| e.order_id == *order), g.2))
        }
        fn tip(&self) -> Result<u64, String> {
            Ok(self.0.lock().unwrap().0)
        }
        fn coins(&self, a: &Address) -> Result<Vec<(bombyx_tx::OutPoint, bombyx_tx::TxOut)>, String> {
            Ok(COINS.lock().unwrap().iter().filter(|(_, o)| o.lock.signer() == Some(*a)).cloned().collect())
        }
        fn mined(&self, _: &Address) -> Result<Amount, String> {
            Ok(amt(7))
        }
    }

    static COINS: Mutex<Vec<(bombyx_tx::OutPoint, bombyx_tx::TxOut)>> = Mutex::new(Vec::new());

    struct T {
        addr: std::net::SocketAddr,
        public: std::net::SocketAddr,
        chain: ChainId,
        gw: Address,
        m: Hash48,
        e: EscrowLock,
        mock: Arc<Mock>,
        app: Arc<App>,
        dir: std::path::PathBuf,
        _rt: tokio::runtime::Runtime,
    }

    impl Drop for T {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn setup(tag: &str, limits: Limits) -> T {
        setup_models(tag, limits, vec![toy_model()])
    }

    fn setup_models(tag: &str, limits: Limits, models: Vec<crate::rules::Model>) -> T {
        let chain = ChainId::from_network("devnet");
        let m = models[0].meter.hash();
        let gk = kp(4);
        let gw = addr(&gk);
        let terms = OrderTerms {
            customer: addr(&kp(1)),
            provider: addr(&kp(2)),
            gateway: gw,
            arbitrator: addr(&kp(5)),
            budget: amt(1_000),
            bond_required: amt(200),
            dispute_deposit: amt(100),
            max_penalty: amt(100),
            challenge_blocks: 5,
            review_blocks: 5,
            arb_blocks: 5,
        };
        let e = EscrowLock {
            order_id: Hash48([0x10; 48]),
            terms,
            settled: Amount::ZERO,
            seq: 0,
            penalty: Amount::ZERO,
            closing: None,
            pending: None,
        };
        let dir = std::env::temp_dir().join(format!("bombyx-gw-api-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, Gateway::new(chain, gk, models, limits).unwrap()).unwrap();
        let mock = Arc::new(Mock(Mutex::new((10, Some(e), false))));
        let app = App::new(store, Box::new(mock.clone()));
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap();
        let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let addr = l.local_addr().unwrap();
        let pl = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let public = pl.local_addr().unwrap();
        let pr = public_router(app.clone());
        rt.spawn(async move { axum::serve(pl, pr).await });
        rt.spawn(serve(l, app.clone()));
        T { addr, public, chain, gw, m, e, mock, app, dir, _rt: rt }
    }

    impl T {
        fn client(&self, i: u8) -> Client {
            Client { addr: self.addr.into(), chain: self.chain, service: self.gw, signer: kp(i).into() }
        }
        fn batch_body(&self, seq: u64, cum: u64, price: u64) -> Vec<u8> {
            let inp = input();
            let ic = input_commitment(&self.m, &self.e.order_id, seq, &inp);
            let req = AuthRequest::Batch { seq, cumulative: amt(cum), price: amt(price), deliver_by: 100, input: ic };
            let f = sign(&self.chain, &kp(1), self.e.order_id, req).unwrap();
            json!({ "auth": f.encode(), "manifest": self.m.to_string(), "input": String::from_utf8(inp).unwrap() }).to_string().into_bytes()
        }
        fn p(&self, rest: &str) -> String {
            format!("/v1/orders/{}{rest}", self.e.order_id)
        }
    }

    fn plain(addr: std::net::SocketAddr, method: &str, path: &str) -> (u16, String) {
        use std::io::{Read, Write};
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        write!(c, "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        let mut r = String::new();
        c.read_to_string(&mut r).unwrap();
        (r[9..12].parse().unwrap(), r.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default())
    }

    #[test]
    fn public_router_serves_reads_only() {
        let t = setup("public", Limits::default());
        let (code, body) = plain(t.public, "GET", "/v1/info");
        assert_eq!(code, 200);
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), t.client(1).call("GET", "/v1/info", b"").unwrap().json().unwrap());
        assert_eq!(plain(t.public, "GET", "/v1/providers").0, 200);
        assert_eq!(plain(t.public, "GET", &format!("/v1/models/{}/manifest", t.m)).0, 200);
        assert_eq!(plain(t.public, "GET", &format!("/v1/models/{}/tokenizer", t.m)).0, 200);
        for (m, p) in [("GET", "/v1/provider/stats"), ("POST", "/v1/proposals"), ("GET", "/v1/customer/orders"), ("GET", &*t.p(""))] {
            assert_eq!(plain(t.public, m, p).0, 404, "{m} {p}");
        }
        assert_eq!(plain(t.public, "POST", "/v1/info").0, 405);
    }

    #[test]
    fn upload_plain_shares_field() {
        let t = setup("plain", Limits::default());
        let cust = t.client(1);
        let body = t.batch_body(1, Q, Q);
        let with = |v: Value| {
            let mut b: Value = serde_json::from_slice(&body).unwrap();
            b["plain_shares"] = v;
            b.to_string().into_bytes()
        };
        for bad in [json!("Forbid"), json!(null), json!(false)] {
            assert_eq!(cust.call("POST", &t.p("/batches"), &with(bad)).unwrap().status, 400);
        }
        cust.call("POST", &t.p("/batches"), &with(json!("forbid"))).unwrap().json().unwrap();
        cust.call("POST", &t.p("/batches"), &with(json!("forbid"))).unwrap().json().unwrap();
        assert_eq!(cust.call("POST", &t.p("/batches"), &with(json!("allow"))).unwrap().status, 400);
        assert_eq!(cust.call("POST", &t.p("/batches"), &body).unwrap().status, 400);
        let v = cust.call("GET", &t.p(""), b"").unwrap().json().unwrap();
        assert_eq!(v["batches"][0]["plain_shares"], "forbid");
    }

    #[test]
    fn provider_stats_heartbeat_and_listing() {
        use bombyx_tx::Pending;
        let t = setup("stats", Limits::default());
        let (cust, prov) = (t.client(1), t.client(2));
        let stats = || prov.call("GET", "/v1/provider/stats", b"").unwrap().json().unwrap();
        let buckets = |v: &Value| ["receipted", "executing", "awaiting_acceptance", "disputed"].map(|k| v[k].as_u64().unwrap());
        let v = stats();
        assert_eq!((v["orders"].as_u64(), buckets(&v), &v["pouw"]), (Some(0), [0; 4], &json!(7)));

        assert!(http(t.addr, "GET", "/v1/providers", &[], b"").unwrap().json().unwrap().as_array().unwrap().is_empty());
        assert_eq!(prov.call("POST", "/v1/provider/heartbeat", br#"{"workers":2,"idle":3}"#).unwrap().status, 400);
        assert_eq!(prov.call("POST", "/v1/provider/heartbeat", br#"{"workers":2}"#).unwrap().status, 400);
        prov.call("POST", "/v1/provider/heartbeat", br#"{"workers":2,"idle":1}"#).unwrap().json().unwrap();
        cust.call("POST", &t.p("/batches"), &t.batch_body(1, Q, Q)).unwrap().json().unwrap();
        let l = http(t.addr, "GET", "/v1/providers", &[], b"").unwrap().json().unwrap();
        assert_eq!((l[0]["provider"].as_str(), l[0]["workers"].as_u64(), l[0]["idle"].as_u64(), l[0]["queued"].as_u64()), (Some(addr(&kp(2)).0.to_string().as_str()), Some(2), Some(1), Some(1)));

        assert_eq!(buckets(&stats()), [0, Q, 0, 0]);
        t.mock.0.lock().unwrap().0 = 100;
        assert_eq!(buckets(&stats()), [0, 0, 0, 0]);
        t.mock.0.lock().unwrap().0 = 10;

        prov.call("PUT", &t.p("/batches/1/result"), &result()).unwrap().json().unwrap();
        assert_eq!(buckets(&stats()), [0, 0, Q, 0]);
        t.mock.0.lock().unwrap().0 = 100;
        assert_eq!(buckets(&stats()), [0, 0, 0, 0]);
        let pend = Pending {
            seq: 1,
            cumulative: amt(Q),
            price: amt(Q),
            input_commitment: Hash48([1; 48]),
            result_commitment: Hash48([2; 48]),
            review_deadline: 110,
            arb_deadline: None,
        };
        t.mock.0.lock().unwrap().1 = Some(EscrowLock { pending: Some(pend), ..t.e });
        assert_eq!(buckets(&stats()), [0, 0, Q, 0]);
        t.mock.0.lock().unwrap().1 = Some(EscrowLock { pending: Some(Pending { arb_deadline: Some(120), ..pend }), ..t.e });
        assert_eq!(buckets(&stats()), [0, 0, 0, Q]);
        t.mock.0.lock().unwrap().1 = Some(EscrowLock { seq: 1, settled: amt(Q), ..t.e });
        assert_eq!(buckets(&stats()), [0, 0, 0, 0]);

        t.mock.0.lock().unwrap().0 = 10;
        t.mock.0.lock().unwrap().1 = Some(t.e);
        let rf = sign(&t.chain, &kp(1), t.e.order_id, AuthRequest::Receipt { seq: 1, cumulative: amt(M) }).unwrap();
        cust.call("POST", &t.p("/receipt"), rf.encode().as_bytes()).unwrap().json().unwrap();
        let v = stats();
        assert_eq!((v["orders"].as_u64(), buckets(&v)), (Some(1), [M, 0, 0, 0]));
        assert_eq!(cust.call("GET", "/v1/provider/stats", b"").unwrap().json().unwrap()["orders"], 0);
    }

    #[test]
    fn provider_work_pool_dispatches_once_and_reports_heartbeat() {
        let t = setup("pool", Limits::default());
        t.client(1).call("POST", &t.p("/batches"), &t.batch_body(1, Q, Q)).unwrap().json().unwrap();
        let pd = t.dir.join("prov");
        std::fs::create_dir_all(&pd).unwrap();
        let key = pd.join("key");
        std::fs::write(&key, hex::encode([2u8; 32])).unwrap();
        let (res, log) = (pd.join("result"), pd.join("workers.log"));
        std::fs::write(&res, result()).unwrap();
        let conn = crate::cli::Conn { network: "devnet".into(), ..crate::cli::conn(t.addr, &key, &pd) };
        let cmd = format!("echo \"$BOMBYX_WORKER $BOMBYX_SEQ\" >> '{}'; cat '{}'", log.display(), res.display());
        let opts = || crate::provider::WorkOpts { cmd: cmd.clone(), models: Vec::new(), register_manifests: false, supports_forbid_plain: true, workers: 3, once: true, interval_ms: 10, heartbeat_secs: 30, accept: None, watch: None };
        crate::provider::work(&conn, opts()).unwrap();
        crate::provider::work(&conn, opts()).unwrap();
        let lines = std::fs::read_to_string(&log).unwrap();
        assert_eq!(lines.lines().count(), 1, "{lines}");
        let (w, seq) = lines.trim().split_once(' ').unwrap();
        assert!(w.parse::<u32>().unwrap() < 3);
        assert_eq!(seq, "1");
        assert_eq!(t.client(1).call("GET", &t.p("/batches/1/result"), b"").unwrap().ok().unwrap(), result());
        let l = http(t.addr, "GET", "/v1/providers", &[], b"").unwrap().json().unwrap();
        assert_eq!((l[0]["workers"].as_u64(), l[0]["queued"].as_u64()), (Some(3), Some(0)));
        assert_eq!(l[0]["manifests"], json!([t.m.to_string()]));
        assert!(crate::provider::work(&conn, crate::provider::WorkOpts { workers: 0, ..opts() }).is_err());
    }

    #[test]
    fn uploads_follow_the_models_a_provider_declares() {
        let t = setup_models("models", Limits::default(), vec![toy_model(), toy_model_2()]);
        let m2 = toy_model_2().meter.hash();
        let (cust, prov) = (t.client(1), t.client(2));
        let beat = |ms: Option<Vec<String>>| {
            let mut b = json!({ "workers": 1, "idle": 1 });
            if let Some(ms) = ms {
                b["manifests"] = json!(ms);
            }
            prov.call("POST", "/v1/provider/heartbeat", b.to_string().as_bytes()).unwrap().status
        };
        for bad in [Some(vec![]), Some(vec![Hash48([9; 48]).to_string()]), Some(vec![m2.to_string(), m2.to_string()])] {
            assert_eq!(beat(bad), 400);
        }
        assert_eq!(beat(Some(vec![m2.to_string()])), 200);
        let listed = || http(t.addr, "GET", "/v1/providers", &[], b"").unwrap().json().unwrap()[0]["manifests"].clone();
        assert_eq!(listed(), json!([m2.to_string()]));
        let r = cust.call("POST", &t.p("/batches"), &t.batch_body(1, Q, Q)).unwrap();
        assert_eq!(r.status, 400);
        assert!(String::from_utf8_lossy(&r.body).contains("does not serve model toy-1"), "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(beat(None), 200);
        assert_eq!(listed(), json!([t.m.to_string(), m2.to_string()]));
        cust.call("POST", &t.p("/batches"), &t.batch_body(1, Q, Q)).unwrap().json().unwrap();
    }

    #[test]
    fn full_flow_over_http() {
        let t = setup("flow", Limits::default());
        let (cust, prov, arb) = (t.client(1), t.client(2), t.client(5));
        let (inp_v, res_v) = (input(), result());
        let (inp, res) = (inp_v.as_slice(), res_v.as_slice());
        let i = info(t.addr).unwrap();
        assert_eq!((i.gateway, i.chain, i.manifests.clone()), (t.gw, t.chain, vec![t.m]));
        let v = http(t.addr, "GET", "/v1/info", &[], b"").unwrap().json().unwrap();
        assert_eq!((v["models"][0]["name"].as_str(), v["models"][0]["price_out_per_1k"].as_u64()), (Some("toy-1"), Some(2_000)));
        let mb = http(t.addr, "GET", &format!("/v1/models/{}/manifest", t.m), &[], b"").unwrap().ok().unwrap();
        assert_eq!(bombyx_wallet::service::manifest_hash(&mb), t.m);
        assert_eq!(http(t.addr, "GET", &format!("/v1/models/{}/tokenizer", t.m), &[], b"").unwrap().ok().unwrap(), TOY_TOKENIZER.as_bytes());
        assert_eq!(http(t.addr, "GET", &format!("/v1/models/{}/tokenizer", Hash48([9; 48])), &[], b"").unwrap().status, 404);
        assert_eq!(http(t.addr, "GET", "/v1/models/zz/manifest", &[], b"").unwrap().status, 404);

        let r = cust.call("POST", &t.p("/batches"), &t.batch_body(1, Q, Q)).unwrap().json().unwrap();
        assert_eq!(r["seq"], 1);
        let todo = prov.call("GET", "/v1/provider/batches", b"").unwrap().json().unwrap();
        assert_eq!(todo, json!([{ "order": t.e.order_id.to_string(), "seq": 1 }]));
        assert_eq!(prov.call("GET", &t.p("/batches/1/input"), b"").unwrap().ok().unwrap(), inp);

        let put = prov.call("PUT", &t.p("/batches/1/result"), res).unwrap().json().unwrap();
        assert_eq!(put["avail_after"], 40);
        let avail = cust.call("GET", &t.p("/batches/1/avail"), b"").unwrap().text().unwrap();
        let af = AuthFile::decode(&avail).unwrap();
        let rc = af.hash("result").unwrap();
        assert_eq!(put["result_commitment"], rc.to_string());
        let msg = avail_msg(&t.chain, &t.e.order_id, 1, &rc);
        assert_eq!(af.auth.policy.authorizes(&msg, &af.auth.signature), Ok(true));
        assert_eq!(arb.call("GET", &t.p("/batches/1/avail"), b"").unwrap().text().unwrap(), avail);
        assert_eq!(prov.call("GET", &t.p("/batches/1/avail"), b"").unwrap().status, 403);
        t.mock.0.lock().unwrap().0 = 40;
        assert_eq!(prov.call("GET", &t.p("/batches/1/avail"), b"").unwrap().text().unwrap(), avail);
        t.mock.0.lock().unwrap().0 = 10;
        let ba = AuthFile::decode(&prov.call("GET", &t.p("/batches/1/auth"), b"").unwrap().text().unwrap()).unwrap();
        assert_eq!((ba.kind.as_str(), ba.batch().unwrap().seq), ("batch", 1));

        assert_eq!(cust.call("GET", &t.p("/batches/1/result"), b"").unwrap().ok().unwrap(), res);
        assert_eq!(arb.call("GET", &t.p("/batches/1/result"), b"").unwrap().ok().unwrap(), res);

        let full = sign(&t.chain, &kp(1), t.e.order_id, AuthRequest::Receipt { seq: 1, cumulative: amt(Q) }).unwrap();
        assert_eq!(cust.call("POST", &t.p("/receipt"), full.encode().as_bytes()).unwrap().status, 400);
        let rf = sign(&t.chain, &kp(1), t.e.order_id, AuthRequest::Receipt { seq: 1, cumulative: amt(M) }).unwrap();
        let r = cust.call("POST", &t.p("/receipt"), rf.encode().as_bytes()).unwrap().json().unwrap();
        assert_eq!((r["seq"].as_u64(), r["cumulative"].as_u64()), (Some(1), Some(M)));
        assert_eq!(prov.call("GET", &t.p("/batches/1/receipt"), b"").unwrap().text().unwrap(), rf.encode());
        t.mock.0.lock().unwrap().0 = 99;
        assert_eq!(prov.call("GET", &t.p("/batches/1/avail"), b"").unwrap().status, 403);

        let v = arb.call("GET", &t.p(""), b"").unwrap().json().unwrap();
        assert_eq!((v["receipted"].as_u64(), v["open_batch"].is_null()), (Some(M), true));
        let l = cust.call("GET", "/v1/customer/orders", b"").unwrap().json().unwrap();
        assert_eq!((l["orders"][0]["order"].as_str(), l["orders"][0]["receipted"].as_u64(), l["next"].is_null()), (Some(t.e.order_id.to_string().as_str()), Some(M), true));
        assert_eq!(prov.call("GET", "/v1/provider/orders?limit=1", b"").unwrap().json().unwrap()["next"], t.e.order_id.to_string());
        let after = format!("/v1/provider/orders?after={}", t.e.order_id);
        assert_eq!(prov.call("GET", &after, b"").unwrap().json().unwrap()["orders"], json!([]));
        assert_eq!(cust.call("GET", "/v1/provider/orders", b"").unwrap().json().unwrap()["orders"], json!([]));
        assert_eq!(cust.call("GET", "/v1/customer/orders?limit=0", b"").unwrap().status, 400);
        let kinds: Vec<&str> = v["batches"][0]["events"].as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["BatchAccepted", "InputFetched", "ResultAvailable", "ResultFetched", "ReceiptAccepted"]);
        assert_eq!(v["batches"][0]["result_commitment"], rc.to_string());
    }

    #[test]
    fn tool_batch_end_to_end() {
        use crate::pricing::tool::tests::{
            ARTICLE, EMPTY, GOOD, WEIGHTS, fallback_manifest, fallback_meter, line, tool_manifest,
        };
        let fb = crate::rules::Model::new(
            fallback_manifest().encode().into_bytes(),
            TOY_TOKENIZER.as_bytes().to_vec(),
        )
        .unwrap();
        let tmb = tool_manifest(&fallback_meter(), 500).encode().into_bytes();
        let tool =
            crate::rules::Model::tool(tmb.clone(), WEIGHTS.as_bytes().to_vec(), &fb).unwrap();
        let tm = tool.meter.hash();
        let t = setup_models("tool", Limits::default(), vec![fb, tool]);
        let (cust, prov) = (t.client(1), t.client(2));

        let v = http(t.addr, "GET", "/v1/info", &[], b"")
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(
            (
                v["models"][1]["kind"].as_str(),
                v["models"][1]["price_per_call"].as_u64()
            ),
            (Some("tool"), Some(7))
        );
        assert_eq!(
            http(t.addr, "GET", &format!("/v1/models/{tm}/weights"), &[], b"")
                .unwrap()
                .ok()
                .unwrap(),
            WEIGHTS.as_bytes()
        );
        assert_eq!(
            http(
                t.addr,
                "GET",
                &format!("/v1/models/{tm}/tokenizer"),
                &[],
                b""
            )
            .unwrap()
            .status,
            404
        );
        assert_eq!(
            http(
                t.addr,
                "GET",
                &format!("/v1/models/{}/weights", t.m),
                &[],
                b""
            )
            .unwrap()
            .status,
            404
        );

        let keyed = |i: u8, name: &str| {
            let d = t.dir.join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("key"), hex::encode([i; 32])).unwrap();
            crate::cli::Conn {
                network: "devnet".into(),
                ..crate::cli::conn(t.addr, &d.join("key"), &d)
            }
        };
        let (cc, pc) = (keyed(1, "cust"), keyed(2, "prov"));
        let input =
            format!("{}\n{}\n", line("a", ARTICLE, None), line("b", EMPTY, None)).into_bytes();
        let pricer = crate::cli::meter(&cc, &tmb).unwrap();
        let price = pricer.quote(&input).unwrap().max_price;
        assert!(price.atoms() > 2 * 7 && price.atoms() < 1_000);
        let ic = input_commitment(&tm, &t.e.order_id, 1, &input);
        let body = |p: Amount| {
            let req = AuthRequest::Batch {
                seq: 1,
                cumulative: p,
                price: p,
                deliver_by: 100,
                input: ic,
            };
            let f = sign(&t.chain, &kp(1), t.e.order_id, req).unwrap();
            json!({ "auth": f.encode(), "manifest": tm.to_string(), "input": String::from_utf8(input.clone()).unwrap() }).to_string().into_bytes()
        };
        assert_eq!(
            cust.call("POST", &t.p("/batches"), &body(amt(price.atoms() - 1)))
                .unwrap()
                .status,
            400
        );
        cust.call("POST", &t.p("/batches"), &body(price))
            .unwrap()
            .json()
            .unwrap();

        let forged = crate::toolexec::run_tool(
            match &pricer {
                crate::pricing::Pricer::Tool(x) => x,
                _ => unreachable!(),
            },
            &input,
            &mut |_: &[u8]| Ok(format!("{}\n", ok_line("a", GOOD)).into_bytes()),
        )
        .unwrap();
        let forged = String::from_utf8(forged)
            .unwrap()
            .replace("\"confidence\":", "\"confidence\":1");
        assert!(forged.matches("\"confidence\":1").count() == 2);
        assert_eq!(
            prov.call("PUT", &t.p("/batches/1/result"), forged.as_bytes())
                .unwrap()
                .status,
            400
        );

        let answers = t.dir.join("answers.jsonl");
        std::fs::write(&answers, format!("{}\n", ok_line("a", GOOD))).unwrap();
        let seen = t.dir.join("fallback-input.jsonl");
        let cmd = format!("cat > '{}'; cat '{}'", seen.display(), answers.display());
        let opts = crate::provider::WorkOpts {
            cmd,
            models: Vec::new(),
            register_manifests: false,
            supports_forbid_plain: true,
            workers: 1,
            once: true,
            interval_ms: 10,
            heartbeat_secs: 30,
            accept: None,
            watch: None,
        };
        crate::provider::work(&pc, opts).unwrap();
        let sub = std::fs::read_to_string(&seen).unwrap();
        assert_eq!(
            sub.lines().count(),
            1,
            "only the escalated line goes to the fallback model"
        );
        let sv: Value = serde_json::from_str(sub.trim()).unwrap();
        assert_eq!(
            (
                sv["custom_id"].as_str(),
                sv["body"]["model"].as_str(),
                sv["body"]["max_tokens"].as_u64()
            ),
            (Some("a"), Some("toy-1"), Some(32))
        );

        let res = cust
            .call("GET", &t.p("/batches/1/result"), b"")
            .unwrap()
            .ok()
            .unwrap();
        let u = pricer.metered(&input, &res).unwrap();
        assert_eq!(u.succeeded, 2);
        assert!(u.cost < price);
        let over = sign(
            &t.chain,
            &kp(1),
            t.e.order_id,
            AuthRequest::Receipt {
                seq: 1,
                cumulative: price,
            },
        )
        .unwrap();
        assert_eq!(
            cust.call("POST", &t.p("/receipt"), over.encode().as_bytes())
                .unwrap()
                .status,
            400
        );
        let rf = sign(
            &t.chain,
            &kp(1),
            t.e.order_id,
            AuthRequest::Receipt {
                seq: 1,
                cumulative: u.cost,
            },
        )
        .unwrap();
        let r = cust
            .call("POST", &t.p("/receipt"), rf.encode().as_bytes())
            .unwrap()
            .json()
            .unwrap();
        assert_eq!(r["cumulative"].as_u64(), Some(u.cost.atoms()));
    }

    #[test]
    fn disputes_and_ruling_relay() {
        use bombyx_tx::Pending;
        let t = setup("ruling", Limits::default());
        let (cust, prov, arb) = (t.client(1), t.client(2), t.client(5));
        cust.call("POST", &t.p("/batches"), &t.batch_body(1, Q, Q)).unwrap().ok().unwrap();
        prov.call("PUT", &t.p("/batches/1/result"), &result()).unwrap().ok().unwrap();
        let ruling = |fp: bool, pen: u64| {
            let f = sign(&t.chain, &kp(5), t.e.order_id, AuthRequest::Ruling { seq: 1, for_provider: fp, penalty: amt(pen) }).unwrap();
            f.encode().into_bytes()
        };
        assert_eq!(arb.call("GET", "/v1/arbitrator/disputes", b"").unwrap().json().unwrap()["disputes"], json!([]));
        assert_eq!(arb.call("POST", &t.p("/batches/1/ruling"), &ruling(true, 0)).unwrap().status, 409);
        let pend = Pending {
            seq: 1,
            cumulative: amt(Q),
            price: amt(Q),
            input_commitment: Hash48::ZERO,
            result_commitment: Hash48::ZERO,
            review_deadline: 30,
            arb_deadline: Some(60),
        };
        t.mock.0.lock().unwrap().1 = Some(EscrowLock { pending: Some(pend), ..t.e });
        let d = arb.call("GET", "/v1/arbitrator/disputes", b"").unwrap().json().unwrap();
        assert_eq!(d["disputes"], json!([{ "order": t.e.order_id.to_string(), "seq": 1, "cumulative": Q, "price": Q, "arb_deadline": 60, "ruled": false }]));
        assert_eq!(cust.call("GET", "/v1/arbitrator/disputes", b"").unwrap().json().unwrap()["disputes"], json!([]));
        let rb = ruling(false, 50);
        assert_eq!(cust.call("POST", &t.p("/batches/1/ruling"), &rb).unwrap().status, 403);
        assert_eq!(prov.call("GET", &t.p("/batches/1/ruling"), b"").unwrap().status, 404);
        assert_eq!(arb.call("POST", &t.p("/batches/1/ruling"), &rb).unwrap().json().unwrap()["seq"], 1);
        assert_eq!(arb.call("POST", &t.p("/batches/1/ruling"), &rb).unwrap().status, 200);
        assert_eq!(arb.call("POST", &t.p("/batches/1/ruling"), &ruling(true, 0)).unwrap().status, 400);
        assert_eq!(prov.call("GET", &t.p("/batches/1/ruling"), b"").unwrap().text().unwrap().as_bytes(), rb);
        assert_eq!(arb.call("GET", "/v1/arbitrator/disputes", b"").unwrap().json().unwrap()["disputes"][0]["ruled"], true);
        let v = cust.call("GET", &t.p(""), b"").unwrap().json().unwrap();
        assert_eq!(v["batches"][0]["events"].as_array().unwrap().last().unwrap()["kind"], "RulingAccepted");
        t.mock.0.lock().unwrap().0 = 59;
        assert_eq!(arb.call("POST", &t.p("/batches/1/ruling"), &ruling(false, 10)).unwrap().status, 409);
    }

    #[test]
    fn proposal_relay() {
        use bombyx_tx::{BondLock, OutPoint, Transaction, TxIn, TxOut, placeholder_witness};
        use bombyx_wallet::open::Draft;
        let t = setup("proposal", Limits::default());
        let (cust, prov, outsider) = (t.client(1), t.client(2), t.client(9));
        let (ca, pa) = (t.e.terms.customer, t.e.terms.provider);
        let coin = |b: u8, v: u64, a: Address| (OutPoint { txid: Hash48([b; 48]), index: 0 }, TxOut::pay(amt(v), a));
        let (c1, p1) = (coin(0x71, 5_000, ca), coin(0x72, 900, pa));
        COINS.lock().unwrap().extend([c1.clone(), p1.clone()]);
        let draft = |terms: OrderTerms, first: &(OutPoint, TxOut)| {
            let order_id = bombyx_tx::order::order_id(&terms, &first.0);
            let e = EscrowLock { order_id, terms, ..t.e };
            let outputs = vec![TxOut { value: terms.budget, lock: Lock::escrow(e) }, TxOut::pay(amt(4_000), terms.customer)];
            let inputs = vec![TxIn { prev: first.0, witness: placeholder_witness(&kp(1)).unwrap() }];
            Draft { tx: Transaction::Transfer { inputs, outputs }, spent: vec![first.1.clone()] }
        };
        let d = draft(t.e.terms, &c1);
        let oid = d.order_id().unwrap();
        let body = d.encode();
        assert_eq!(prov.call("POST", "/v1/proposals", body.as_bytes()).unwrap().status, 400);
        let ghost = draft(t.e.terms, &coin(0x73, 5_000, ca));
        assert_eq!(cust.call("POST", "/v1/proposals", ghost.encode().as_bytes()).unwrap().status, 400);
        let other_gw = draft(OrderTerms { gateway: addr(&kp(9)), ..t.e.terms }, &c1);
        assert_eq!(cust.call("POST", "/v1/proposals", other_gw.encode().as_bytes()).unwrap().status, 400);
        assert_eq!(cust.call("POST", "/v1/proposals", b"not a draft").unwrap().status, 400);
        let r = cust.call("POST", "/v1/proposals", body.as_bytes()).unwrap().json().unwrap();
        assert_eq!(r["order"], oid.to_string());

        let inbox = prov.call("GET", "/v1/provider/proposals", b"").unwrap().json().unwrap();
        assert_eq!((inbox[0]["order"].as_str(), inbox[0]["budget"].as_u64(), inbox[0]["bond_required"].as_u64()), (Some(oid.to_string().as_str()), Some(1_000), Some(200)));
        assert_eq!(outsider.call("GET", "/v1/provider/proposals", b"").unwrap().json().unwrap(), json!([]));
        let path = format!("/v1/proposals/{oid}");
        assert_eq!(outsider.call("GET", &path, b"").unwrap().status, 403);
        let v = prov.call("GET", &path, b"").unwrap().json().unwrap();
        assert_eq!((v["draft"].as_str(), v["accepted"].is_null()), (Some(body.as_str()), true));

        let mut a = Draft::decode(&body).unwrap();
        a.outputs_mut().insert(1, TxOut { value: amt(200), lock: Lock::Bond(BondLock { provider: pa, order: Some(oid) }) });
        if let Transaction::Transfer { inputs, .. } = &mut a.tx {
            inputs.push(TxIn { prev: p1.0, witness: placeholder_witness(&kp(2)).unwrap() });
        }
        a.spent.push(p1.1.clone());
        assert_eq!(prov.call("PUT", &path, body.as_bytes()).unwrap().status, 400);
        assert_eq!(cust.call("PUT", &path, a.encode().as_bytes()).unwrap().status, 403);
        assert_eq!(prov.call("PUT", &path, a.encode().as_bytes()).unwrap().json().unwrap()["order"], oid.to_string());
        assert_eq!(prov.call("GET", "/v1/provider/proposals", b"").unwrap().json().unwrap(), json!([]));
        assert_eq!(cust.call("GET", &path, b"").unwrap().json().unwrap()["accepted"], a.encode());
        assert_eq!(outsider.call("DELETE", &path, b"").unwrap().status, 403);
        // Once accepted by the provider, customer DELETE is rejected (409) so the provider's bond cannot be stranded.
        assert_eq!(cust.call("DELETE", &path, b"").unwrap().status, 409);
        assert_eq!(cust.call("GET", &path, b"").unwrap().status, 200);
    }

    #[test]
    fn authentication_and_roles() {
        let t = setup("auth", Limits::default());
        let (cust, prov, outsider) = (t.client(1), t.client(2), t.client(9));
        let status = |r: crate::client::Response| r.status;
        let res_v = result();
        let res = res_v.as_slice();
        let up = t.batch_body(1, Q, Q);
        assert_eq!(status(prov.call("POST", &t.p("/batches"), &up).unwrap()), 403);
        t.mock.0.lock().unwrap().2 = true;
        assert_eq!(status(cust.call("POST", &t.p("/batches"), &up).unwrap()), 409);
        t.mock.0.lock().unwrap().2 = false;
        let other = format!("/v1/orders/{}/batches", Hash48([0x11; 48]));
        assert_eq!(status(cust.call("POST", &other, &up).unwrap()), 404);
        assert_eq!(status(cust.call("POST", &t.p("/batches"), &up).unwrap()), 200);

        assert_eq!(status(cust.call("PUT", &t.p("/batches/1/result"), res).unwrap()), 403);
        assert_eq!(status(cust.call("GET", &t.p("/batches/1/input"), b"").unwrap()), 403);
        assert_eq!(status(outsider.call("GET", &t.p(""), b"").unwrap()), 403);
        assert_eq!(status(cust.call("GET", &t.p("/batches/1/result"), b"").unwrap()), 400);
        prov.call("PUT", &t.p("/batches/1/result"), res).unwrap().ok().unwrap();
        assert_eq!(status(prov.call("GET", &t.p("/batches/1/result"), b"").unwrap()), 403);
        let r2 = format!("{}\n{}\n", ok_line("1", "X"), ok_line("2", "B"));
        assert_eq!(status(prov.call("PUT", &t.p("/batches/1/result"), r2.as_bytes()).unwrap()), 400);
        assert_eq!(status(prov.call("GET", &t.p("/batches/7/input"), b"").unwrap()), 404);

        let path = t.p("");
        assert_eq!(http(t.addr, "GET", &path, &[], b"").unwrap().status, 401);
        let signed = |gw: Address, time: u64, body: &[u8]| {
            let r = Request { method: "GET", path: &path, body, time, nonce: 42 };
            let a = sign_request(&t.chain, &gw, &kp(1), &r).unwrap();
            vec![(HDR_TIME, time.to_string()), (HDR_NONCE, "42".to_string()), (HDR_AUTH, hex::encode(a.to_bytes()))]
        };
        let n = now();
        assert_eq!(http(t.addr, "GET", &path, &signed(t.gw, n, b"x"), b"y").unwrap().status, 401);
        assert_eq!(http(t.addr, "GET", &path, &signed(Address(Hash32([7; 32])), n, b""), b"").unwrap().status, 401);
        assert_eq!(http(t.addr, "GET", &path, &signed(t.gw, n - 3 * MAX_CLOCK_SKEW_SECS, b""), b"").unwrap().status, 401);
        let h = signed(t.gw, n, b"");
        assert_eq!(http(t.addr, "GET", &path, &h, b"").unwrap().status, 200);
        // Idempotent heartbeats do not consume ReplayGuard slots; state-changing order routes are replay-protected.
        let hb_body = br#"{"workers":1,"idle":1}"#;
        let hb_req = Request { method: "POST", path: "/v1/provider/heartbeat", body: hb_body, time: n, nonce: 42 };
        let hb_auth = sign_request(&t.chain, &t.gw, &kp(2), &hb_req).unwrap();
        let hb_hdrs = vec![(HDR_TIME, n.to_string()), (HDR_NONCE, "42".to_string()), (HDR_AUTH, hex::encode(hb_auth.to_bytes()))];
        assert_eq!(http(t.addr, "POST", "/v1/provider/heartbeat", &hb_hdrs, hb_body).unwrap().status, 200);
        let r_path = t.p("/batches/1/result");
        let r_req = Request { method: "PUT", path: &r_path, body: res, time: n, nonce: 99 };
        let r_auth = sign_request(&t.chain, &t.gw, &kp(2), &r_req).unwrap();
        let r_hdrs = vec![(HDR_TIME, n.to_string()), (HDR_NONCE, "99".to_string()), (HDR_AUTH, hex::encode(r_auth.to_bytes()))];
        assert_eq!(http(t.addr, "PUT", &r_path, &r_hdrs, res).unwrap().status, 200);
        let replay = http(t.addr, "PUT", &r_path, &r_hdrs, res).unwrap();
        assert_eq!(replay.status, 401);
        assert!(String::from_utf8_lossy(&replay.body).contains("replayed"));
        let mut h2 = h.clone();
        h2[1].1 = "43".into();
        assert_eq!(http(t.addr, "GET", &path, &h2, b"").unwrap().status, 401);
        for _ in 0..3 {
            assert_eq!(cust.call("GET", &path, b"").unwrap().status, 200);
        }
        assert_eq!(http(t.addr, "GET", &t.p("/batches/1/avail"), &signed(t.gw, n + 1, b""), b"").unwrap().status, 401);
    }

    #[test]
    fn body_limit_enforced_before_parsing() {
        let small = Limits { max_input_bytes: 1024, max_result_bytes: 1024, max_lines: 16, max_line_bytes: 256 };
        let t = setup("limit", small);
        let cust = t.client(1);
        let big = vec![b'a'; 1024 * 6 + (256 << 10) + 1];
        assert_eq!(cust.call("POST", &t.p("/batches"), &big).unwrap().status, 413);
    }

    fn relay(back: std::net::SocketAddr, trip: std::path::PathBuf) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let opened = Arc::new(AtomicUsize::new(0));
        let front = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let via = front.local_addr().unwrap();
        let n = opened.clone();
        std::thread::spawn(move || {
            let mut dropped = 0;
            for c in front.incoming().flatten() {
                n.fetch_add(1, SeqCst);
                if trip.exists() {
                    dropped += 1;
                    if dropped == 2 {
                        std::fs::remove_file(&trip).unwrap();
                    }
                    continue;
                }
                let s = std::net::TcpStream::connect(back).unwrap();
                let (mut up_r, mut up_w, mut down_r, mut down_w) = (c.try_clone().unwrap(), s.try_clone().unwrap(), s, c);
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut up_r, &mut up_w);
                    let _ = up_w.shutdown(std::net::Shutdown::Write);
                });
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut down_r, &mut down_w);
                    let _ = down_w.shutdown(std::net::Shutdown::Write);
                });
            }
        });
        (via, opened)
    }

    #[test]
    fn connections_learn_the_gateway_identity_once() {
        let t = setup("once", Limits::default());
        let (via, opened) = relay(t.addr, t.dir.join("never"));
        let key = t.dir.join("once.key");
        std::fs::write(&key, hex::encode([2u8; 32])).unwrap();
        let conn = crate::cli::Conn { network: "devnet".into(), ..crate::cli::conn(via, &key, &t.dir) };
        let copy = conn.clone();
        for c in [&conn, &copy, &conn] {
            crate::cli::poll(c).unwrap();
        }
        assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 4);
        let other = crate::cli::Conn { network: "bombyx-devnet".into(), ..crate::cli::conn(t.addr, &key, &t.dir) };
        assert!(crate::cli::poll(&other).unwrap_err().contains("gateway serves chain"));
    }

    #[test]
    fn provider_retries_a_result_the_gateway_did_not_take() {
        let t = setup("retry", Limits::default());
        t.client(1).call("POST", &t.p("/batches"), &t.batch_body(1, Q, Q)).unwrap().json().unwrap();
        let pd = t.dir.join("prov");
        std::fs::create_dir_all(&pd).unwrap();
        let (key, res, trip) = (pd.join("key"), pd.join("result"), pd.join("trip"));
        std::fs::write(&key, hex::encode([2u8; 32])).unwrap();
        std::fs::write(&res, result()).unwrap();
        let (via, _) = relay(t.addr, trip.clone());
        let conn = crate::cli::Conn { network: "devnet".into(), ..crate::cli::conn(via, &key, &pd) };
        let cmd = format!("touch '{}'; cat '{}'", trip.display(), res.display());
        let opts = crate::provider::WorkOpts { cmd, models: Vec::new(), register_manifests: false, supports_forbid_plain: true, workers: 1, once: true, interval_ms: 10, heartbeat_secs: 30, accept: None, watch: None };
        crate::provider::work(&conn, opts).unwrap();
        assert!(!trip.exists());
        assert_eq!(t.client(1).call("GET", &t.p("/batches/1/result"), b"").unwrap().ok().unwrap(), result());
    }

    #[test]
    fn provider_status_proxy() {
        use crate::status;
        let t = setup("status", Limits::default());
        let dir = t.dir.join("status");
        let tok = status::load_or_create_token(&dir).unwrap();
        assert_eq!(status::load_or_create_token(&dir).unwrap(), tok);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(status::token_path(&dir)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let bad = t.dir.join("status-bad");
        std::fs::create_dir_all(&bad).unwrap();
        std::fs::write(status::token_path(&bad), "bxs-zz\n").unwrap();
        assert!(status::load_or_create_token(&bad).is_err());

        let proxy = |gateway: std::net::SocketAddr| {
            let mut c = crate::cli::conn(gateway, std::path::Path::new("unused"), &dir);
            c.network = "devnet".into();
            c.unlocked = Some(Arc::new(|| kp(2)));
            let app = status::router(c, tok.clone()).unwrap();
            let l = t._rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
            let a = l.local_addr().unwrap();
            t._rt.spawn(async move { axum::serve(l, app).await });
            crate::client::Endpoint::Plain(a)
        };
        let p = proxy(t.addr);
        let bearer = |v: &str| [("authorization", format!("Bearer {v}"))];
        let get = |path: &str| http(p, "GET", path, &bearer(&tok), b"").unwrap();

        assert_eq!(http(p, "GET", "/v1/provider/stats", &[], b"").unwrap().status, 401);
        let last = if tok.ends_with('0') { '1' } else { '0' };
        let wrong = format!("{}{last}", &tok[..tok.len() - 1]);
        assert_eq!(http(p, "GET", "/v1/provider/stats", &bearer(&wrong), b"").unwrap().status, 401);
        assert_eq!(http(p, "GET", "/v1/providers", &bearer(&tok[..10]), b"").unwrap().status, 401);

        let id = get("/v1/identity").json().unwrap();
        assert_eq!(id["provider"], addr(&kp(2)).0.to_string());
        assert_eq!(id["network"], "devnet");

        let prov = t.client(2);
        prov.call("POST", "/v1/provider/heartbeat", br#"{"workers":2,"idle":1}"#).unwrap().json().unwrap();
        t.client(1).call("POST", &t.p("/batches"), &t.batch_body(1, Q, Q)).unwrap().json().unwrap();
        let direct = prov.call("GET", "/v1/provider/stats", b"").unwrap().ok().unwrap();
        let via = get("/v1/provider/stats");
        assert_eq!((via.status, &via.body), (200, &direct));
        assert_eq!(serde_json::from_slice::<Value>(&direct).unwrap()["executing"], Q);
        let list = get("/v1/providers");
        assert_eq!((list.status, list.body), (200, http(t.addr, "GET", "/v1/providers", &[], b"").unwrap().ok().unwrap()));

        assert_eq!(http(p, "POST", "/v1/provider/heartbeat", &bearer(&tok), br#"{"workers":1,"idle":1}"#).unwrap().status, 404);
        assert_eq!(http(p, "POST", "/v1/providers", &bearer(&tok), b"").unwrap().status, 405);
        assert_eq!(get("/v1/provider/batches").status, 404);

        let sink = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = sink.local_addr().unwrap();
        std::thread::spawn(move || sink.incoming().for_each(drop));
        let q = proxy(dead);
        let r = http(q, "GET", "/v1/provider/stats", &bearer(&tok), b"").unwrap();
        assert_eq!(r.status, 502);
        assert_eq!(http(q, "GET", "/v1/providers", &bearer(&tok), b"").unwrap().status, 502);
    }

    #[test]
    fn provider_manifests_registration_self_pricing_anti_spoofing_and_persistence() {
        let disabled = setup("prov-mf-off", Limits::default());
        let mut custom = crate::pricing::dev::manifest(2000, 8000, 16);
        custom.name = "community-1".into();
        let body = json!({ "manifest": custom.encode(), "tokenizer": crate::pricing::dev::TOY_TOKENIZER }).to_string();
        assert_eq!(disabled.client(2).call("POST", "/v1/provider/manifests", body.as_bytes()).unwrap().status, 400);

        let chain = ChainId::from_network("devnet");
        let gk_addr = addr(&kp(4));
        let dir = std::env::temp_dir().join(format!("bombyx-gw-api-prov-mf-on-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let gw = Gateway::new(chain, kp(4), vec![toy_model()], Limits::default()).unwrap().with_provider_manifests(true);
        let mock = Arc::new(Mock(Mutex::new((10, None, false))));
        let store = Store::open(&dir, gw).unwrap();
        let app = App::new(store, Box::new(mock));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (addr_listen, pub_listen) = rt.block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let pa = pl.local_addr().unwrap();
            let app_r = app.clone();
            tokio::spawn(async move { serve(l, app_r).await.unwrap() });
            tokio::spawn(async move { axum::serve(pl, public_router(app)).await.unwrap() });
            (a, pa)
        });
        let c = |seed: u8| crate::client::Client {
            addr: addr_listen.into(),
            chain,
            service: gk_addr,
            signer: bombyx_wallet::signer::Signer::Local(kp(seed)),
        };

        assert_eq!(plain(pub_listen, "POST", "/v1/provider/manifests").0, 404);

        // Unfunded keys without prior order history must be rejected (Finding 7).
        assert_eq!(c(9).call("POST", "/v1/provider/manifests", body.as_bytes()).unwrap().status, 403);
        COINS.lock().unwrap().extend([
            (bombyx_tx::OutPoint { txid: Hash48([0xa2; 48]), index: 0 }, bombyx_tx::TxOut::pay(amt(crate::rules::MIN_MANIFEST_BALANCE_ATOMS), addr(&kp(2)))),
            (bombyx_tx::OutPoint { txid: Hash48([0xa3; 48]), index: 0 }, bombyx_tx::TxOut::pay(amt(crate::rules::MIN_MANIFEST_BALANCE_ATOMS), addr(&kp(3)))),
        ]);

        let mut spoof = crate::pricing::dev::manifest(2000, 8000, 16);
        spoof.model_weights_hash = format!("sha256:{}", "f".repeat(64));
        let spoof_body = json!({ "manifest": spoof.encode() }).to_string();
        let r = c(2).call("POST", "/v1/provider/manifests", spoof_body.as_bytes()).unwrap();
        assert_eq!(r.status, 400);

        let self_priced = crate::pricing::dev::manifest(2000, 8000, 16);
        let sp_hash = bombyx_wallet::service::manifest_hash(self_priced.encode().as_bytes());
        let sp_body = json!({ "manifest": self_priced.encode() }).to_string();
        let rep = c(2).call("POST", "/v1/provider/manifests", sp_body.as_bytes()).unwrap().json().unwrap();
        assert_eq!(rep["manifest"], sp_hash.to_string());
        assert_eq!(rep["tier"], "community");
        assert_eq!(rep["created"], true);

        let rep2 = c(2).call("POST", "/v1/provider/manifests", sp_body.as_bytes()).unwrap().json().unwrap();
        assert_eq!(rep2["created"], false);
        assert_eq!(c(3).call("POST", "/v1/provider/manifests", sp_body.as_bytes()).unwrap().status, 400);

        let rep3 = c(2).call("POST", "/v1/provider/manifests", body.as_bytes()).unwrap().json().unwrap();
        let custom_hash = rep3["manifest"].as_str().unwrap().to_string();
        assert_eq!(rep3["name"], "community-1");

        let info_v = http(addr_listen, "GET", "/v1/info", &[], b"").unwrap().json().unwrap();
        assert_eq!(info_v["allow_provider_manifests"], true);
        let models = info_v["models"].as_array().unwrap();
        assert_eq!(models.len(), 3);
        assert!(models.iter().any(|m| m["manifest"] == sp_hash.to_string() && m["tier"] == "community" && m["price_out_per_1k"] == 8000));
        assert!(models.iter().any(|m| m["manifest"] == custom_hash && m["name"] == "community-1" && m["tier"] == "community"));

        let hb = json!({ "workers": 1, "idle": 1, "manifests": [sp_hash.to_string(), custom_hash] }).to_string();
        c(2).call("POST", "/v1/provider/heartbeat", hb.as_bytes()).unwrap().json().unwrap();
        let plist = http(addr_listen, "GET", "/v1/providers", &[], b"").unwrap().json().unwrap();
        assert_eq!(plist.as_array().unwrap().len(), 1);
        assert_eq!(plist[0]["manifests"].as_array().unwrap().len(), 2);

        for i in 2..crate::rules::MAX_MANIFESTS_PER_PROVIDER {
            let mut m = crate::pricing::dev::manifest(1000 + i as u64, 5000, 16);
            m.name = format!("community-{i}");
            let b = json!({ "manifest": m.encode() }).to_string();
            assert_eq!(c(2).call("POST", "/v1/provider/manifests", b.as_bytes()).unwrap().status, 200);
        }
        let mut extra = crate::pricing::dev::manifest(9999, 9999, 16);
        extra.name = "community-overflow".into();
        let eb = json!({ "manifest": extra.encode() }).to_string();
        assert_eq!(c(2).call("POST", "/v1/provider/manifests", eb.as_bytes()).unwrap().status, 400);

        drop(rt);
        let gw2 = Gateway::new(chain, kp(4), vec![toy_model()], Limits::default()).unwrap().with_provider_manifests(true);
        let store2 = Store::open(&dir, gw2).unwrap();
        assert!(store2.gw.model(&sp_hash).is_ok());
        assert_eq!(store2.gw.model_count(), 1 + crate::rules::MAX_MANIFESTS_PER_PROVIDER);
        // Operator removal and unused-manifest TTL expiry both work and persist.
        assert!(store2.remove_manifest(&sp_hash).unwrap());
        assert!(store2.gw.model(&sp_hash).is_err());
        assert_eq!(store2.prune_community_manifests(now().saturating_add(crate::rules::COMMUNITY_MANIFEST_TTL_SECS + 1), crate::rules::COMMUNITY_MANIFEST_TTL_SECS).unwrap(), crate::rules::MAX_MANIFESTS_PER_PROVIDER - 1);
        assert_eq!(store2.gw.model_count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_stream_chunks_auth_long_poll_and_result_wakeup() {
        let t = setup("stream-chunks", Limits::default());
        let (cust, prov, arb) = (t.client(1), t.client(2), t.client(5));
        cust.call("POST", &t.p("/batches"), &t.batch_body(1, Q, Q)).unwrap().json().unwrap();

        let chunks_path = t.p("/batches/1/chunks");
        // Only provider may push; customer and arbitrator are forbidden.
        assert_eq!(cust.call("POST", &chunks_path, br#"{"delta":"hi"}"#).unwrap().status, 403);
        assert_eq!(arb.call("POST", &chunks_path, br#"{"delta":"hi"}"#).unwrap().status, 403);
        // Only customer may read; provider and arbitrator are forbidden.
        assert_eq!(prov.call("GET", &format!("{chunks_path}?after=0&wait_ms=0"), b"").unwrap().status, 403);
        assert_eq!(arb.call("GET", &format!("{chunks_path}?after=0&wait_ms=0"), b"").unwrap().status, 403);

        // Provider pushes two incremental chunks.
        let r0 = prov.call("POST", &chunks_path, br#"{"delta":"Hel","custom_id":"chat-1"}"#).unwrap().json().unwrap();
        assert_eq!(r0["idx"], 0);
        let r1 = prov.call("POST", &chunks_path, br#"{"delta":"lo!","custom_id":"chat-1"}"#).unwrap().json().unwrap();
        assert_eq!(r1["idx"], 1);

        // Customer reads immediately from after=0.
        let p0 = cust.call("GET", &format!("{chunks_path}?after=0&wait_ms=0"), b"").unwrap().json().unwrap();
        assert_eq!(p0["next"], 2);
        assert_eq!(p0["done"], false);
        assert_eq!(p0["result_ready"], false);
        assert_eq!(p0["chunks"].as_array().unwrap().len(), 2);
        assert_eq!(p0["chunks"][0]["delta"], "Hel");
        assert_eq!(p0["chunks"][1]["delta"], "lo!");

        // Customer long-polls after=2 while provider finalizes via PUT /result -> wakes immediately.
        let cust_bg = t.client(1);
        let poll_path = format!("{chunks_path}?after=2&wait_ms=5000");
        let h = std::thread::spawn(move || cust_bg.call("GET", &poll_path, b"").unwrap().json().unwrap());
        std::thread::sleep(std::time::Duration::from_millis(40));
        prov.call("PUT", &t.p("/batches/1/result"), &result()).unwrap().json().unwrap();
        let p1 = h.join().unwrap();
        assert_eq!(p1["done"], true);
        assert_eq!(p1["result_ready"], true);

        // Pushing after PUT /result is rejected with 409 Conflict.
        assert_eq!(prov.call("POST", &chunks_path, br#"{"delta":"late"}"#).unwrap().status, 409);
    }

    #[test]
    fn provider_metrics_and_forbid_plain_capability() {
        let t = setup("metrics-cap", Limits::default());
        let (cust, prov) = (t.client(1), t.client(2));

        let info0 = http(t.addr, "GET", "/v1/info", &[], b"").unwrap().json().unwrap();
        assert_eq!(info0["models"][0]["online_providers"], 0);
        assert_eq!(info0["models"][0]["supports_forbid_plain"], false);
        assert!(info0["models"][0]["min_median_latency_secs"].is_null());

        assert_eq!(prov.call("POST", "/v1/provider/heartbeat", br#"{"workers":1,"idle":1,"supports_forbid_plain":"yes"}"#).unwrap().status, 400);
        prov.call("POST", "/v1/provider/heartbeat", br#"{"workers":2,"idle":2,"supports_forbid_plain":false}"#).unwrap().json().unwrap();
        let info1 = http(t.addr, "GET", "/v1/info", &[], b"").unwrap().json().unwrap();
        assert_eq!(info1["models"][0]["online_providers"], 1);
        assert_eq!(info1["models"][0]["supports_forbid_plain"], false);

        let mut body: Value = serde_json::from_slice(&t.batch_body(1, Q, Q)).unwrap();
        body["plain_shares"] = json!("forbid");
        let rejected = cust.call("POST", &t.p("/batches"), body.to_string().as_bytes()).unwrap();
        assert_eq!(rejected.status, 400);
        assert!(String::from_utf8_lossy(&rejected.body).contains("does not support plain_shares=forbid"));

        prov.call("POST", "/v1/provider/heartbeat", br#"{"workers":2,"idle":2,"supports_forbid_plain":true}"#).unwrap().json().unwrap();
        let info2 = http(t.addr, "GET", "/v1/info", &[], b"").unwrap().json().unwrap();
        assert_eq!(info2["models"][0]["supports_forbid_plain"], true);

        cust.call("POST", &t.p("/batches"), body.to_string().as_bytes()).unwrap().json().unwrap();
        let p_inflight = http(t.addr, "GET", "/v1/providers", &[], b"").unwrap().json().unwrap();
        assert_eq!(p_inflight[0]["supports_forbid_plain"], true);
        assert_eq!(p_inflight[0]["metrics"]["batches_accepted"], 1);
        assert_eq!(p_inflight[0]["metrics"]["batches_delivered"], 0);
        assert!(p_inflight[0]["metrics"]["success_rate_bps"].is_null());

        prov.call("PUT", &t.p("/batches/1/result"), &result()).unwrap().json().unwrap();
        let rf = sign(&t.chain, &kp(1), t.e.order_id, AuthRequest::Receipt { seq: 1, cumulative: amt(M) }).unwrap();
        cust.call("POST", &t.p("/receipt"), rf.encode().as_bytes()).unwrap().json().unwrap();

        let p_done = http(t.addr, "GET", "/v1/providers", &[], b"").unwrap().json().unwrap();
        assert_eq!(p_done[0]["metrics"]["batches_accepted"], 1);
        assert_eq!(p_done[0]["metrics"]["batches_delivered"], 1);
        assert_eq!(p_done[0]["metrics"]["batches_receipted"], 1);
        assert_eq!(p_done[0]["metrics"]["batches_disputed"], 0);
        assert_eq!(p_done[0]["metrics"]["success_rate_bps"], 10_000);
        assert!(p_done[0]["metrics"]["median_latency_secs"].as_u64().is_some());
        assert!(p_done[0]["metrics"]["p95_latency_secs"].as_u64().is_some());

        let info3 = http(t.addr, "GET", "/v1/info", &[], b"").unwrap().json().unwrap();
        assert!(info3["models"][0]["min_median_latency_secs"].as_u64().is_some());
    }

    #[test]
    fn unfunded_free_keys_do_not_fill_replay_cache_and_channel_rate_limits_remote_ip() {
        let t = setup("replay-dos", Limits::default());
        // 128 distinct unfunded keys spam signed routes (list, heartbeat, unknown order).
        // None of them should consume ReplayGuard slots, so an honest participant never sees 503.
        for i in 10u8..138u8 {
            let c = t.client(i);
            assert_eq!(c.call("GET", "/v1/customer/orders", b"").unwrap().status, 200);
            assert_eq!(c.call("POST", "/v1/provider/heartbeat", br#"{"workers":1,"idle":1}"#).unwrap().status, 200);
            assert_eq!(c.call("GET", &t.p(""), b"").unwrap().status, 404);
        }
        assert_eq!(t.app.replay.len(), 0, "unfunded free keys must not populate the replay cache");
        // Honest customer still gets normal 200 (never 503 replay cache full).
        // Mutating POST is recorded; read-only GET does not consume replay slots.
        let cust = t.client(1);
        assert_eq!(cust.call("POST", &t.p("/batches"), &t.batch_body(1, Q, Q)).unwrap().status, 200);
        assert_eq!(cust.call("GET", &t.p(""), b"").unwrap().status, 200);
        assert_eq!(t.app.replay.len(), 1);

        // Verify channel_rate throttles a non-loopback IP after burst (80), and refills at 40 req/s (2400/min).
        let remote: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let mut allowed = 0usize;
        for _ in 0..100 {
            if t.app.channel_rate.allow(remote) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, 80, "non-loopback IP burst must be capped at 80");
        assert!(!t.app.channel_rate.allow(remote));
    }

    #[test]
    fn spoofed_pubkey_cannot_lock_order_and_triggers_ip_cooldown() {
        let t = setup("spoof-lock", Limits::default());
        let remote: std::net::IpAddr = "198.51.100.42".parse().unwrap();
        assert!(!is_upload_cooled(&t.app, remote, std::time::Instant::now()));
        // Simulating a failed/timed-out upload from a remote IP places it in cooldown.
        note_upload_failure(&t.app, remote);
        assert!(is_upload_cooled(&t.app, remote, std::time::Instant::now()));

        // A spoofed header carrying the honest customer's public key with an invalid signature
        // is rejected with 401 and must never prevent the real customer from uploading a batch.
        let cust = t.client(1);
        let real_body = t.batch_body(1, Q, Q);
        let fake_auth = bombyx_tx::authorize(&kp(1), &Hash48([0xaa; 48])).unwrap();
        let mut fake_bytes = fake_auth.to_bytes();
        let last = fake_bytes.len() - 1;
        fake_bytes[last] ^= 0xff;
        let spoof_headers = vec![
            (HDR_TIME, now().to_string()),
            (HDR_NONCE, "777".to_string()),
            (HDR_AUTH, hex::encode(fake_bytes)),
        ];
        let spoof = http(t.addr, "POST", &t.p("/batches"), &spoof_headers, b"{}").unwrap();
        assert_eq!(spoof.status, 401);
        let ok_resp = cust.call("POST", &t.p("/batches"), &real_body).unwrap();
        assert_eq!(ok_resp.status, 200);
    }

    #[test]
    fn slowloris_idle_body_aborts_in_idle_window_not_total_timeout() {
        struct StallAfterFirst {
            sent: bool,
        }
        impl futures_util::Stream for StallAfterFirst {
            type Item = Result<Bytes, std::io::Error>;
            fn poll_next(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Self::Item>> {
                if !self.sent {
                    self.sent = true;
                    std::task::Poll::Ready(Some(Ok(Bytes::from_static(b"a"))))
                } else {
                    std::task::Poll::Pending
                }
            }
        }
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let t0 = std::time::Instant::now();
        let res = rt.block_on(read_body_bounded(
            Body::from_stream(StallAfterFirst { sent: false }),
            64 << 10,
            std::time::Duration::from_secs(10),
            std::time::Duration::from_millis(150),
        ));
        assert!(matches!(res, Err(BodyReadErr::Timeout)));
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "slowloris idle body must abort near 150ms idle timeout, took {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn arbitrator_disputes_enforces_capped_page_limit() {
        let t = setup("arb-limit", Limits::default());
        let arb = t.client(5);
        assert_eq!(arb.call("GET", "/v1/arbitrator/disputes?limit=51", b"").unwrap().status, 400);
        assert_eq!(arb.call("GET", "/v1/arbitrator/disputes?limit=50", b"").unwrap().status, 200);
    }
}
