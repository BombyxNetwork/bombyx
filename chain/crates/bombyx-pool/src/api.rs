use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State};
use axum::http::Uri;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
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
    by_miner: Limiter<Address>,
}

impl App {
    pub fn new(pool: Pool) -> Arc<Self> {
        Self::with_limits(pool, Limits::default())
    }

    pub fn with_limits(pool: Pool, l: Limits) -> Arc<Self> {
        Self::with_web_limits(pool, l, WebLimits::default())
    }

    pub fn with_web_limits(pool: Pool, l: Limits, wl: WebLimits) -> Arc<Self> {
        Arc::new(Self {
            pool,
            replay: ReplayGuard::new(MAX_REPLAY_ENTRIES),
            by_ip: Limiter::new(l.rate.saturating_mul(IP_FACTOR), l.burst.saturating_mul(IP_FACTOR)),
            web_by_ip: Limiter::new(wl.rate, wl.burst),
            by_miner: Limiter::new(l.rate, l.burst),
        })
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
        .route("/v1/job", get(job))
        .route("/v1/share", post(share))
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(DefaultBodyLimit::max(MAX_SHARE_BODY))
        .with_state(app)
}

pub fn public_router(app: Arc<App>) -> Router {
    read_routes(Router::new()).fallback(not_found).method_not_allowed_fallback(method_not_allowed).with_state(app)
}

pub fn public_mining_router(app: Arc<App>) -> Router {
    read_routes(Router::new())
        .route("/v1/job", get(job).options(cors_preflight))
        .route("/v1/web-share", post(web_share).options(cors_preflight))
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(DefaultBodyLimit::max(MAX_SHARE_BODY))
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

async fn job(State(app): State<Arc<App>>, uri: Uri) -> Response {
    blocking(move || {
        let who = match job_params(uri.query(), app.pool.net) {
            Ok(v) => v,
            Err(e) => return fail(StatusCode::BAD_REQUEST, e),
        };
        match app.pool.job_for(who, now()) {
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

fn share_reply(pool: &Pool, who: Address, worker: WorkerName, body: &[u8], t: u64) -> Response {
    match pool.submit_share(who, worker, body, t) {
        Ok(Ok(Accepted::Share { seq })) => {
            let next_shift = pool.worker_shift(&who, &worker);
            ok(&json!({"result": "share", "seq": seq, "next_share_shift": next_shift}))
        }
        Ok(Ok(Accepted::BlockPending { seq, id })) => {
            eprintln!("[pool] block candidate {id} from {} ({}) queued for proving (seq {seq})", who.0, worker.as_str());
            let next_shift = pool.worker_shift(&who, &worker);
            ok(&json!({"result": "share", "seq": seq, "proving_block": true, "block_id": id.to_string(), "next_share_shift": next_shift}))
        }
        Ok(Ok(Accepted::Block { seq, id, outcome })) => {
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
            eprintln!("[pool] node rejected block from {}: {reason}", who.0);
            let next_shift = pool.worker_shift(&who, &worker);
            ok(&json!({"result": "block_rejected", "seq": seq, "reason": reason, "next_share_shift": next_shift}))
        }
        Ok(Err(Reject::Invalid(m))) => fail(StatusCode::BAD_REQUEST, m),
        Ok(Err(Reject::Duplicate)) => fail(StatusCode::CONFLICT, "duplicate share"),
        Ok(Err(Reject::Stale)) => fail(StatusCode::CONFLICT, "stale job"),
        Err(e) => fail(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

fn web_client_ip(parts: &axum::http::request::Parts) -> Option<IpAddr> {
    let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let trust_forwarded = peer.is_none_or(bombyx_channel::server::is_private);
    if trust_forwarded
        && let Some(raw) = parts.headers.get("x-bombyx-ip").and_then(|v| v.to_str().ok())
        && let Ok(ip) = raw.trim().parse::<IpAddr>()
    {
        return Some(ip);
    }
    peer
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
        return fail(StatusCode::TOO_MANY_REQUESTS, "too many shares from this IP");
    }
    let Ok(body) = axum::body::to_bytes(body, MAX_SHARE_BODY).await else {
        return fail(StatusCode::PAYLOAD_TOO_LARGE, "share body too large");
    };
    blocking(move || {
        let t = now();
        let (who, worker) = match web_params(parts.uri.query(), app.pool.net) {
            Ok(v) => v,
            Err(e) => return fail(StatusCode::BAD_REQUEST, e),
        };
        if !app.by_miner.allow(&who) {
            return fail(StatusCode::TOO_MANY_REQUESTS, "too many shares from this miner");
        }
        match crate::pool::parse_share(&body) {
            Ok((_, cert)) if cert.version == bombyx_pouw::plain::SHARE_PLAIN => {}
            Ok(_) => return fail(StatusCode::BAD_REQUEST, "web-share requires plain share (0x8005)"),
            Err(Reject::Invalid(m)) => return fail(StatusCode::BAD_REQUEST, m),
            Err(Reject::Duplicate) => return fail(StatusCode::CONFLICT, "duplicate share"),
            Err(Reject::Stale) => return fail(StatusCode::CONFLICT, "stale job"),
        }
        share_reply(&app.pool, who, worker, &body, t)
    })
    .await
}

async fn share(State(app): State<Arc<App>>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    let Ok(body) = axum::body::to_bytes(body, MAX_SHARE_BODY).await else {
        return fail(StatusCode::PAYLOAD_TOO_LARGE, "share body too large");
    };
    if let Some(ConnectInfo(peer)) = parts.extensions.get::<ConnectInfo<SocketAddr>>()
        && !app.by_ip.allow(&peer.ip())
    {
        return fail(StatusCode::TOO_MANY_REQUESTS, "too many shares from this IP");
    }
    blocking(move || {
        let t = now();
        let worker = match worker_of(parts.uri.query()) {
            Ok(w) => w,
            Err(e) => return fail(StatusCode::BAD_REQUEST, e),
        };
        let path = parts.uri.path_and_query().map_or("/v1/share", |p| p.as_str());
        let get = |k: &str| parts.headers.get(k).and_then(|v| v.to_str().ok());
        let p = &app.pool;
        let who = match app.replay.authenticate(&p.chain, &p.cfg.address, "POST", path, &body, get, t) {
            Ok(w) => w,
            Err(AuthError::Unauthorized(m)) => return fail(StatusCode::UNAUTHORIZED, m),
            Err(AuthError::Busy(m)) => return fail(StatusCode::SERVICE_UNAVAILABLE, m),
        };
        if !app.by_miner.allow(&who) {
            return fail(StatusCode::TOO_MANY_REQUESTS, "too many shares from this miner");
        }
        share_reply(p, who, worker, &body, t)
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

async fn blocks(State(app): State<Arc<App>>, uri: Uri) -> Response {
    blocking(move || {
        let q = params(&uri);
        let (limit, before) = match limit_of(&q) {
            Ok(v) => v,
            Err(r) => return r,
        };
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
        ok(&json!({"blocks": out, "next_before": if more { last } else { None }}))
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
        let list = match app.pool.store.payouts() {
            Ok(l) => l,
            Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        let mut page: Vec<_> = list.iter().filter(|p| p.id < before).collect();
        page.sort_by_key(|p| std::cmp::Reverse(p.id));
        let more = page.len() > limit;
        page.truncate(limit);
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
        let s = &app.pool.store;
        let (hr, blocks, shares) = match (s.pool_hashrate(now()), s.blocks(), s.share_count()) {
            (Ok(h), Ok(b), Ok(n)) => (h, b, n),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        let count = |st: BlockStatus| blocks.iter().filter(|b| b.status == st).count();
        let (miners, recent, work, rate) = hr;
        ok(&json!({
            "hashrate": {"window_secs": crate::store::HASHRATE_WINDOW_SECS, "miners": miners, "shares": recent, "work": hex256(work), "rate": hex256(rate)},
            "shares": shares,
            "blocks": {"pending": count(BlockStatus::Pending), "matured": count(BlockStatus::Matured), "orphaned": count(BlockStatus::Orphaned), "burned": count(BlockStatus::Burned)},
        }))
    })
    .await
}
