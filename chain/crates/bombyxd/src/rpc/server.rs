use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, rejection::WebSocketUpgradeRejection};
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http_body_util::{BodyExt, Limited};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::auth::Credentials;
use super::methods::{self, RpcError, WS_ONLY};
use super::subscribe::{EventAction, Subs, on_event};
use crate::Service;

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_conns: usize,
    pub max_body: usize,
    pub max_batch: usize,
    pub read_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_conns: 64, max_body: 8 << 20, max_batch: 50, read_timeout: Duration::from_secs(10) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl std::str::FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (ip, prefix) = s.split_once('/').ok_or_else(|| format!("bad CIDR {s:?}: expected <ip>/<prefix>"))?;
        let net: IpAddr = ip.parse().map_err(|e| format!("bad CIDR {s:?}: {e}"))?;
        let prefix: u8 = prefix.parse().map_err(|e| format!("bad CIDR {s:?}: {e}"))?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("bad CIDR {s:?}: prefix > {max}"));
        }
        Ok(Self { net: net.to_canonical(), prefix })
    }
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let p = u32::from(self.prefix);
        match (self.net, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX.checked_shl(32 - p).unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX.checked_shl(128 - p).unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

pub struct RpcConfig {
    pub allow: Vec<Cidr>,
    pub creds: Credentials,
    pub limits: Limits,
}

impl RpcConfig {
    pub fn allows(&self, ip: IpAddr) -> bool {
        ip.to_canonical().is_loopback() || self.allow.iter().any(|c| c.contains(ip))
    }
}

pub type DevFn = dyn Fn(&str, Option<&Value>) -> Option<Result<Value, RpcError>> + Send + Sync;
pub type DevHandler = Arc<DevFn>;

#[derive(Clone)]
struct Ctx {
    cfg: Arc<RpcConfig>,
    svc: Arc<Service>,
    rpc_requests: Arc<AtomicU64>,
    dev: Option<DevHandler>,
}

#[derive(Clone)]
struct Slot(#[allow(dead_code)] Arc<OwnedSemaphorePermit>, #[allow(dead_code)] Option<Arc<PerIpGuard>>);

const MAX_CONNS_PER_IP: usize = 16;
const MAX_HTTP_CONN_LIFETIME: Duration = Duration::from_secs(300);
const UNAUTH_DRAIN_BYTES: usize = 8192;
const UNAUTH_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BATCH_RESPONSE_BYTES: usize = 16 << 20;
const MAX_SINGLE_RESPONSE_BYTES: usize = 64 << 20;

fn is_private_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

struct PerIpGuard {
    ip: IpAddr,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        if let Ok(mut m) = self.counts.lock()
            && let Some(c) = m.get_mut(&self.ip)
        {
            *c = c.saturating_sub(1);
            if *c == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

fn try_acquire_ip(counts: &Arc<Mutex<HashMap<IpAddr, usize>>>, ip: IpAddr, cap: usize) -> Option<PerIpGuard> {
    let key = match ip.to_canonical() {
        IpAddr::V4(a) => IpAddr::V4(a),
        IpAddr::V6(a) => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(a) & !u128::from(u64::MAX))),
    };
    let mut m = counts.lock().ok()?;
    let cur = m.get(&key).copied().unwrap_or(0);
    if cur >= cap {
        return None;
    }
    m.insert(key, cur + 1);
    Some(PerIpGuard { ip: key, counts: Arc::clone(counts) })
}

pub async fn serve(listener: TcpListener, cfg: Arc<RpcConfig>, svc: Arc<Service>) -> std::io::Result<()> {
    serve_with_dev(listener, cfg, svc, None).await
}

/// Serves JSON-RPC with an optional local-only `dev_*` method hook (used exclusively by `reel node`).
/// Production `bombyxd` always calls [`serve`] (`dev: None`).
pub async fn serve_with_dev(
    listener: TcpListener,
    cfg: Arc<RpcConfig>,
    svc: Arc<Service>,
    dev: Option<DevHandler>,
) -> std::io::Result<()> {
    let max_conns = cfg.limits.max_conns.max(1);
    let slots = Arc::new(Semaphore::new(max_conns));
    let rejects = Arc::new(Semaphore::new(32));
    let per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let max_per_ip = MAX_CONNS_PER_IP.min(max_conns);
    let ctx = Ctx { cfg: cfg.clone(), svc, rpc_requests: Arc::new(AtomicU64::new(0)), dev };
    let router = Router::new()
        .route("/", post(http_rpc).get(ws_rpc))
        .route("/metrics", get(http_metrics))
        .fallback(|| async { (StatusCode::NOT_FOUND, [(header::CONNECTION, "close")], "") })
        .method_not_allowed_fallback(|| async { (StatusCode::METHOD_NOT_ALLOWED, [(header::CONNECTION, "close")], "") })
        .with_state(ctx);
    loop {
        let (mut tcp, peer) = match listener.accept().await {
            Ok(pair) => pair,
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
                eprintln!("[rpc] accept error (retrying): {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !cfg.allows(peer.ip()) {
            continue;
        }
        let ip_guard = if is_private_ip(peer.ip()) {
            None
        } else {
            match try_acquire_ip(&per_ip, peer.ip(), max_per_ip) {
                Some(g) => Some(Arc::new(g)),
                None => {
                    if let Ok(rp) = rejects.clone().try_acquire_owned() {
                        tokio::spawn(async move {
                            let _rp = rp;
                            let msg = b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                            let _ = tokio::time::timeout(Duration::from_secs(1), tcp.write_all(msg)).await;
                        });
                    }
                    continue;
                }
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(ip_guard);
            if let Ok(rp) = rejects.clone().try_acquire_owned() {
                tokio::spawn(async move {
                    let _rp = rp;
                    let msg = b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    let _ = tokio::time::timeout(Duration::from_secs(1), tcp.write_all(msg)).await;
                });
            }
            continue;
        };
        let router = router.clone().layer(Extension(Slot(Arc::new(permit), ip_guard)));
        let read_timeout = cfg.limits.read_timeout;
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(read_timeout)
                .serve_connection(TokioIo::new(tcp), TowerToHyperService::new(router))
                .with_upgrades();
            let _ = tokio::time::timeout(MAX_HTTP_CONN_LIFETIME, conn).await;
        });
    }
}

fn authorized(cfg: &RpcConfig, h: &HeaderMap) -> bool {
    cfg.creds.check(h.get(header::AUTHORIZATION).map(|v| v.as_bytes()))
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"bombyxd\""), (header::CONNECTION, "close")],
    )
        .into_response()
}

async fn http_metrics(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx.cfg, &headers) {
        return unauthorized();
    }
    let rpc_requests = ctx.rpc_requests.load(Ordering::Relaxed);
    let svc = ctx.svc.clone();
    let body = tokio::task::spawn_blocking(move || render_metrics(&svc, rpc_requests)).await;
    match body {
        Ok(Ok(text)) => ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], text).into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

fn render_metrics(svc: &Service, rpc_requests: u64) -> Result<String, String> {
    use std::fmt::Write as _;
    let info = svc.node.info()?;
    let peers = svc.node.peers()?;
    let banned = svc.node.banned().len();
    let m = svc.node.metrics();
    let inbound = peers.peers.iter().filter(|p| p.kind == bombyx_net::PeerKind::Inbound).count();
    let outbound = peers.peers.len().saturating_sub(inbound);
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "bombyx_node_height {}", info.height);
    let _ = writeln!(out, "bombyx_node_mining_height {}", info.mining_height);
    let _ = writeln!(out, "bombyx_node_final_height {}", info.final_height);
    let _ = writeln!(out, "bombyx_node_synced {}", u8::from(info.synced));
    let _ = writeln!(out, "bombyx_node_peers {}", info.peers);
    let _ = writeln!(out, "bombyx_node_peers_inbound {inbound}");
    let _ = writeln!(out, "bombyx_node_peers_outbound {outbound}");
    let _ = writeln!(out, "bombyx_node_addrbook_new {}", peers.book_new);
    let _ = writeln!(out, "bombyx_node_addrbook_tried {}", peers.book_tried);
    let _ = writeln!(out, "bombyx_node_banned_active {banned}");
    let _ = writeln!(out, "bombyx_node_mempool_txs {}", info.mempool_txs);
    let _ = writeln!(out, "bombyx_node_mempool_bytes {}", info.mempool_bytes);
    let _ = writeln!(out, "bombyx_node_orphans {}", info.orphans);
    let _ = writeln!(out, "bombyx_node_blocks_accepted_total {}", m.blocks_accepted);
    let _ = writeln!(out, "bombyx_node_blocks_rejected_total {}", m.blocks_rejected);
    let _ = writeln!(out, "bombyx_node_last_block_accept_us {}", m.last_block_accept_us);
    let _ = writeln!(out, "bombyx_node_reorgs_total {}", m.reorgs);
    let _ = writeln!(out, "bombyx_node_reorg_max_depth {}", m.reorg_max_depth);
    let _ = writeln!(out, "bombyx_node_peers_banned_total {}", m.peers_banned);
    let _ = writeln!(out, "bombyx_node_votes_counted_total {}", m.votes_counted);
    let _ = writeln!(out, "bombyx_node_votes_cast_total {}", m.votes_cast);
    let _ = writeln!(out, "bombyx_node_mempool_removed_total {}", m.mempool_removed);
    let _ = writeln!(out, "bombyx_node_rpc_requests_total {rpc_requests}");
    Ok(out)
}

async fn http_rpc(State(ctx): State<Ctx>, Extension(slot): Extension<Slot>, headers: HeaderMap, body: Body) -> Response {
    let lim = &ctx.cfg.limits;
    if !authorized(&ctx.cfg, &headers) {
        let drain = async {
            let mut body = Limited::new(body, UNAUTH_DRAIN_BYTES.min(lim.max_body));
            while let Some(Ok(_)) = body.frame().await {}
        };
        let _ = tokio::time::timeout(UNAUTH_DRAIN_TIMEOUT.min(lim.read_timeout), drain).await;
        return unauthorized();
    }
    ctx.rpc_requests.fetch_add(1, Ordering::Relaxed);
    let read = tokio::time::timeout(lim.read_timeout, Limited::new(body, lim.max_body).collect()).await;
    let bytes = match read {
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Ok(Err(_)) => return StatusCode::BAD_REQUEST.into_response(),
        Ok(Ok(c)) => c.to_bytes(),
    };
    match handle_blocking(ctx, bytes.to_vec(), slot).await {
        Some(v) => {
            let cap = if v.is_array() { MAX_BATCH_RESPONSE_BYTES } else { MAX_SINGLE_RESPONSE_BYTES };
            let s = v.to_string();
            if s.len() > cap {
                let id = v.get("id").cloned().unwrap_or(Value::Null);
                let err = response(id, Err(RpcError::invalid_request("response exceeds size limit")));
                return ([(header::CONTENT_TYPE, "application/json")], err.to_string()).into_response();
            }
            ([(header::CONTENT_TYPE, "application/json")], s).into_response()
        }
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn ws_rpc(
    State(ctx): State<Ctx>,
    Extension(slot): Extension<Slot>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if !authorized(&ctx.cfg, &headers) {
        return unauthorized();
    }
    let Ok(ws) = ws else {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::CONNECTION, "close")]).into_response();
    };
    let max = ctx.cfg.limits.max_body;
    ws.max_message_size(max).max_frame_size(max).on_upgrade(move |socket| ws_session(socket, ctx, slot))
}

async fn ws_session(mut socket: WebSocket, ctx: Ctx, _slot: Slot) {
    let mut events = ctx.svc.node.subscribe();
    let mut subs = Subs::default();
    let close = loop {
        tokio::select! {
            msg = socket.recv() => {
                let text = match msg {
                    Some(Ok(Message::Text(t))) => t,
                    Some(Ok(Message::Binary(_))) => break Some((1003, "binary frames are not supported")),
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break None,
                    Some(Ok(_)) => continue,
                };
                let (svc, max_batch, bytes, dev) = (
                    ctx.svc.clone(),
                    ctx.cfg.limits.max_batch,
                    text.as_bytes().to_vec(),
                    ctx.dev.clone(),
                );
                let mut s = std::mem::take(&mut subs);
                let r = tokio::task::spawn_blocking(move || {
                    let v = handle_payload(&svc, &bytes, max_batch, Some(&mut s), dev.as_deref());
                    (v, s)
                })
                .await;
                let Ok((v, s)) = r else { break Some((1011, "handler panicked")) };
                subs = s;
                if let Some(v) = v
                    && !matches!(tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(v.to_string().into()))).await, Ok(Ok(())))
                {
                    break None;
                }
            }
            ev = events.recv() => match on_event(ev) {
                EventAction::Push(ev) => {
                    let frames = if subs.needs_node(&ev) {
                        let (svc, mut s) = (ctx.svc.clone(), std::mem::take(&mut subs));
                        let Ok((n, s)) = tokio::task::spawn_blocking(move || (s.notifications(&svc, &ev), s)).await else {
                            break Some((1011, "handler panicked"));
                        };
                        subs = s;
                        n
                    } else {
                        subs.notifications(&ctx.svc, &ev)
                    };
                    for n in frames {
                        if !matches!(tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(n.to_string().into()))).await, Ok(Ok(()))) {
                            return;
                        }
                    }
                }
                EventAction::Close(code, reason) => break Some((code, reason)),
            },
        }
    };
    if let Some((code, reason)) = close {
        let _ = socket.send(Message::Close(Some(CloseFrame { code, reason: reason.into() }))).await;
    }
}

async fn handle_blocking(ctx: Ctx, bytes: Vec<u8>, slot: Slot) -> Option<Value> {
    let max_batch = ctx.cfg.limits.max_batch;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        handle_payload(&ctx.svc, &bytes, max_batch, None, ctx.dev.as_deref())
    })
    .await
    .unwrap_or_else(|_| Some(response(Value::Null, Err(RpcError::internal("handler panicked")))))
}

fn response(id: Value, r: Result<Value, RpcError>) -> Value {
    match r {
        Ok(v) => json!({ "jsonrpc": "2.0", "id": id, "result": v }),
        Err(e) => json!({ "jsonrpc": "2.0", "id": id, "error": e.to_json() }),
    }
}

pub fn handle_http_payload(svc: &Service, bytes: &[u8], max_batch: usize) -> Option<Value> {
    handle_payload(svc, bytes, max_batch, None, None)
}

fn handle_payload(
    svc: &Service,
    bytes: &[u8],
    max_batch: usize,
    mut subs: Option<&mut Subs>,
    dev: Option<&DevFn>,
) -> Option<Value> {
    let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
        return Some(response(Value::Null, Err(RpcError::parse())));
    };
    match v {
        Value::Array(a) if a.is_empty() || a.len() > max_batch => {
            Some(response(Value::Null, Err(RpcError::invalid_request(format!("batch must have 1..={max_batch} requests")))))
        }
        Value::Array(a) => {
            let mut out = Vec::with_capacity(a.len());
            let mut approx_bytes = 2usize;
            for r in &a {
                if let Some(item) = handle_one(svc, r, subs.as_deref_mut(), true, dev) {
                    approx_bytes = approx_bytes.saturating_add(item.to_string().len() + 1);
                    if approx_bytes > MAX_BATCH_RESPONSE_BYTES {
                        return Some(response(Value::Null, Err(RpcError::invalid_request("batch response exceeds size limit"))));
                    }
                    out.push(item);
                }
            }
            (!out.is_empty()).then_some(Value::Array(out))
        }
        v => handle_one(svc, &v, subs, false, dev),
    }
}

fn handle_one(
    svc: &Service,
    v: &Value,
    subs: Option<&mut Subs>,
    in_batch: bool,
    dev: Option<&DevFn>,
) -> Option<Value> {
    let Some(o) = v.as_object() else {
        return Some(response(Value::Null, Err(RpcError::invalid_request("request must be an object"))));
    };
    let id = o.get("id");
    if !matches!(id, None | Some(Value::Null | Value::String(_) | Value::Number(_))) {
        return Some(response(Value::Null, Err(RpcError::invalid_request("id must be a string, number or null"))));
    }
    let method = match (o.get("jsonrpc"), o.get("method")) {
        (Some(Value::String(j)), Some(Value::String(m))) if j == "2.0" => m,
        _ => {
            let e = RpcError::invalid_request("expected jsonrpc \"2.0\" and a string method");
            return Some(response(id.cloned().unwrap_or(Value::Null), Err(e)));
        }
    };
    if in_batch
        && (method.starts_with("dev_")
            || matches!(
                method.as_str(),
                "simulatecall"
                    | "getutxos"
                    | "getordersof"
                    | "getmultipleaccounts"
                    | "getprogramaccounts"
                    | "getlogs"
                    | "getrecentpriorityfees"
            ))
    {
        let e = RpcError::invalid_request(format!("{method} is not allowed inside a batch request"));
        return id.map(|id| response(id.clone(), Err(e)));
    }
    let r = if method.starts_with("dev_")
        && let Some(handler) = dev
        && let Some(res) = handler(method, o.get("params"))
    {
        res
    } else {
        match subs {
            Some(s) if WS_ONLY.contains(&method.as_str()) => s.call(svc, method, o.get("params")),
            _ => methods::dispatch(svc, method, o.get("params")),
        }
    };
    id.map(|id| response(id.clone(), r))
}
