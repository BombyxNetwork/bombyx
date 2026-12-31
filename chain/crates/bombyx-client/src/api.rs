use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Extension, Multipart, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::bridge::{Bridge, Decision, Seen};
use crate::keys::{self, KeyEntry};
use crate::store::{BatchRec, FileRec, Phase};

pub const MAX_UPLOAD: usize = 128 << 20;
const WINDOW_SECS: u64 = 86_400;

type ApiResult = Result<Response, Response>;

fn error(status: StatusCode, message: &str) -> Response {
    let kind = if status == StatusCode::UNAUTHORIZED { "authentication_error" } else { "invalid_request_error" };
    (status, axum::Json(json!({ "error": { "message": message, "type": kind, "param": null, "code": null } }))).into_response()
}

fn bad(e: String) -> Response {
    let status = if e.starts_with("no such") {
        StatusCode::NOT_FOUND
    } else if e.starts_with("scope denied:") {
        StatusCode::FORBIDDEN
    } else if e.starts_with("idempotency key reused") || e.starts_with("review changed") || e.starts_with("a batch is still using") {
        StatusCode::CONFLICT
    } else {
        StatusCode::BAD_REQUEST
    };
    error(status, &e)
}

fn ok(v: Value) -> Response {
    axum::Json(v).into_response()
}

const LOOPBACK: [&str; 3] = ["127.0.0.1", "localhost", "[::1]"];
const PRIVATE_NETWORK_REQUEST: HeaderName = HeaderName::from_static("access-control-request-private-network");
const PRIVATE_NETWORK_ALLOW: HeaderName = HeaderName::from_static("access-control-allow-private-network");

fn host_name(authority: &str) -> &str {
    match authority.find(']') {
        Some(i) if authority.starts_with('[') => &authority[..=i],
        _ => authority.split(':').next().unwrap_or_default(),
    }
}

pub fn parse_origin(s: &str) -> Result<String, String> {
    let bad = || format!("--allow-origin {s:?}: expected https://host[:port], or http:// with a loopback host");
    let (scheme, rest) = s.split_once("://").ok_or_else(bad)?;
    let host = host_name(rest);
    let port = &rest[host.len()..];
    let loopback = LOOPBACK.contains(&host);
    let host_ok = loopback || (!host.is_empty() && host.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-'));
    let port_ok = port.is_empty()
        || port.strip_prefix(':').is_some_and(|p| !p.starts_with('0') && p.bytes().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok());
    let default_port = (scheme == "https" && port == ":443") || (scheme == "http" && port == ":80");
    let scheme_ok = scheme == "https" || (scheme == "http" && loopback);
    if scheme_ok && host_ok && port_ok && !default_port { Ok(s.to_string()) } else { Err(bad()) }
}

fn text(h: &HeaderMap, name: HeaderName) -> Option<String> {
    h.get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

fn allow(r: &mut Response, origin: &str) {
    if let Ok(v) = HeaderValue::from_str(origin) {
        r.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
    }
    r.headers_mut().append(header::VARY, HeaderValue::from_static("origin"));
}

async fn guard(State((b, allowed_host)): State<(Arc<Bridge>, Option<String>)>, req: Request, next: Next) -> Response {
    let h = req.headers();
    let host_ok = text(h, header::HOST).is_some_and(|v| {
        let host = host_name(&v);
        LOOPBACK.contains(&host) || allowed_host.as_deref().is_some_and(|x| x == host)
    });
    if !host_ok {
        return error(StatusCode::MISDIRECTED_REQUEST, "the client bridge only answers requests addressed to its bound host");
    }
    let origin = text(h, header::ORIGIN);
    if let Some(o) = &origin
        && !b.cfg.origins.contains(o)
    {
        return error(StatusCode::FORBIDDEN, &format!("origin {o} is not allowed: start the bridge with --allow-origin {o}"));
    }
    if req.method() == Method::OPTIONS {
        let Some(o) = origin else {
            return error(StatusCode::METHOD_NOT_ALLOWED, "OPTIONS is only answered for cross-origin preflight requests");
        };
        let method_ok = text(h, header::ACCESS_CONTROL_REQUEST_METHOD).is_some_and(|m| m == "GET" || m == "POST");
        let headers_ok = text(h, header::ACCESS_CONTROL_REQUEST_HEADERS)
            .unwrap_or_default()
            .split(',')
            .map(|x| x.trim().to_ascii_lowercase())
            .all(|x| x.is_empty() || x == "authorization" || x == "content-type");
        if !method_ok || !headers_ok {
            return error(StatusCode::FORBIDDEN, "cross-origin requests may only use GET or POST with Authorization and Content-Type");
        }
        let private = text(h, PRIVATE_NETWORK_REQUEST).is_some_and(|v| v == "true");
        let mut r = StatusCode::NO_CONTENT.into_response();
        allow(&mut r, &o);
        let rh = r.headers_mut();
        rh.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST"));
        rh.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("authorization, content-type"));
        rh.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
        if private {
            rh.insert(PRIVATE_NETWORK_ALLOW, HeaderValue::from_static("true"));
        }
        return r;
    }
    let mut r = next.run(req).await;
    if let Some(o) = origin {
        allow(&mut r, &o);
    }
    r
}

async fn blocking<T: Send + 'static>(b: &Arc<Bridge>, f: impl FnOnce(&Bridge) -> bombyx_wallet::Result<T> + Send + 'static) -> Result<T, Response> {
    let b = b.clone();
    tokio::task::spawn_blocking(move || f(&b))
        .await
        .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .map_err(bad)
}

pub fn file_json(f: &FileRec) -> Value {
    json!({
        "id": f.id,
        "object": "file",
        "bytes": f.bytes,
        "created_at": f.created_at,
        "filename": f.filename,
        "purpose": f.purpose,
        "status": "processed",
        "status_details": null,
        "expires_at": null,
    })
}

pub fn batch_json(b: &BatchRec) -> Value {
    let total: u64 = b.chunks.iter().map(|c| c.end - c.start).sum();
    let done = &b.chunks[..b.next.min(b.chunks.len())];
    let completed: u64 = done.iter().map(|c| c.succeeded).sum();
    let failed: u64 = done.iter().map(|c| c.failed).sum();
    let errors = (!b.errors.is_empty()).then(|| {
        json!({
            "object": "list",
            "data": b.errors.iter().map(|e| json!({ "code": e.code, "message": e.message, "param": null, "line": null })).collect::<Vec<_>>(),
        })
    });
    let phase = serde_json::to_value(&b.phase).unwrap_or(Value::Null);
    json!({
        "id": b.id,
        "object": "batch",
        "endpoint": b.endpoint,
        "errors": errors,
        "input_file_id": b.input_file_id,
        "completion_window": b.completion_window,
        "status": b.status,
        "output_file_id": b.output_file_id,
        "error_file_id": b.error_file_id,
        "created_at": b.created_at,
        "in_progress_at": b.in_progress_at,
        "expires_at": b.created_at.saturating_add(WINDOW_SECS),
        "finalizing_at": b.finalizing_at,
        "completed_at": b.completed_at,
        "failed_at": b.failed_at,
        "expired_at": null,
        "cancelling_at": b.cancelling_at,
        "cancelled_at": b.cancelled_at,
        "request_counts": { "total": total, "completed": completed, "failed": failed },
        "metadata": b.metadata,
        "bombyx": {
            "phase": phase["phase"],
            "order": b.phase.order(),
            "model": b.model,
            "manifest": b.manifest,
            "max_price": b.max_price.to_string(),
            "quote": b.chunks.iter().map(|c| c.quote).sum::<u64>().to_string(),
            "metered": b.chunks.iter().filter_map(|c| c.metered).sum::<u64>().to_string(),
            "micro_batches": b.chunks.iter().map(|c| json!({
                "lines": [c.start, c.end],
                "seq": c.seq,
                "quote": c.quote.to_string(),
                "metered": c.metered.map(|m| m.to_string()),
            })).collect::<Vec<_>>(),
            "last_error": b.last_error,
        },
    })
}

fn list(data: Vec<Value>, has_more: bool) -> Value {
    let id = |v: Option<&Value>| v.and_then(|x| x["id"].as_str()).map(str::to_string);
    json!({ "object": "list", "first_id": id(data.first()), "last_id": id(data.last()), "has_more": has_more, "data": data })
}

async fn auth(State(b): State<Arc<Bridge>>, mut req: Request, next: Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    let dir = b.cfg.data.clone();
    let now = bombyx_wallet::http::now();
    let allowed = match token {
        Some(t) => tokio::task::spawn_blocking(move || keys::load(&dir).map(|ks| keys::authenticate(&ks, &t, now))).await,
        None => Ok(Ok(None)),
    };
    match allowed {
        Ok(Ok(Some(entry))) => {
            req.extensions_mut().insert(entry);
            next.run(req).await
        }
        Ok(Err(e)) => error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        _ => error(StatusCode::UNAUTHORIZED, "missing, invalid, or expired API key (create one with `bombyx-client keys create`)"),
    }
}

pub fn router(b: Arc<Bridge>) -> Router {
    router_with_host(b, None)
}

pub fn router_with_host(b: Arc<Bridge>, allowed_host: Option<String>) -> Router {
    Router::new()
        .route("/v1/models", get(models))
        .route("/v1/models/{id}", get(model))
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/embeddings", post(embeddings))
        .route("/v1/rerank", post(rerank))
        .route("/v1/files", post(upload).get(files))
        .route("/v1/files/{id}", get(file))
        .route("/v1/files/{id}/content", get(content))
        .route("/v1/quotes", post(quote))
        .route("/v1/batches", post(create).get(batches))
        .route("/v1/batches/{id}", get(batch))
        .route("/v1/batches/{id}/cancel", post(cancel))
        .route("/v1/batches/{id}/accept", post(accept))
        .route("/v1/batches/{id}/dispute", post(dispute))
        .route("/v1/batches/{id}/review", get(review))
        .route("/v1/batches/{id}/review/content", get(review_content))
        .route("/v1/billing", get(billing))
        .route("/v1/orders/{id}/close", post(close))
        .layer(middleware::from_fn_with_state(b.clone(), auth))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD + (1 << 20)))
        .layer(middleware::from_fn_with_state((b.clone(), allowed_host), guard))
        .with_state(b)
}

fn model_json(b: &Bridge, m: &Value) -> Value {
    json!({
        "id": m["name"],
        "object": "model",
        "created": 0,
        "owned_by": b.gw.address.0.to_string(),
        "bombyx": m,
    })
}

async fn models(State(b): State<Arc<Bridge>>) -> ApiResult {
    let raw = tokio::task::spawn_blocking({
        let b = b.clone();
        move || crate::bridge::GatewayInfo::fetch(&b.cfg.conn).map(|g| g.raw).unwrap_or_else(|_| b.gw.raw.clone())
    })
    .await
    .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let data: Vec<Value> = raw["models"].as_array().map(|ms| ms.iter().map(|m| model_json(&b, m)).collect()).unwrap_or_default();
    Ok(ok(json!({ "object": "list", "data": data })))
}

async fn model(State(b): State<Arc<Bridge>>, Path(id): Path<String>) -> ApiResult {
    let found = tokio::task::spawn_blocking({
        let b = b.clone();
        let id = id.clone();
        move || -> bombyx_wallet::Result<Option<(Value, bool, Option<Value>)>> {
            let fresh = crate::bridge::GatewayInfo::fetch(&b.cfg.conn).unwrap_or_else(|_| b.gw.clone());
            let candidates: Vec<(bombyx_primitives::Hash48, Value)> = fresh
                .raw["models"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|m| m["name"].as_str() == Some(id.as_str()))
                .filter_map(|m| bombyx_wallet::parse_hash(m["manifest"].as_str()?).ok().map(|h| (h, m.clone())))
                .collect();
            if candidates.is_empty() {
                return Ok(None);
            }
            let pinfo = b.provider_info()?;
            let served: Option<Vec<bombyx_primitives::Hash48>> = match &pinfo {
                None => None,
                Some(p) => {
                    let mut out = Vec::new();
                    if let Some(arr) = p["manifests"].as_array() {
                        for x in arr {
                            if let Some(s) = x.as_str() {
                                out.push(bombyx_wallet::parse_hash(s)?);
                            }
                        }
                    }
                    Some(out)
                }
            };
            if let Some(list) = &served
                && let Some((_, v)) = candidates.iter().find(|(h, _)| list.is_empty() || list.contains(h))
            {
                return Ok(Some((v.clone(), true, pinfo)));
            }
            let chosen = candidates
                .iter()
                .find(|(_, v)| v["tier"].as_str() == Some("official"))
                .unwrap_or(&candidates[0]);
            Ok(Some((chosen.1.clone(), false, pinfo)))
        }
    })
    .await
    .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
    .map_err(|e| error(StatusCode::BAD_GATEWAY, &e))?;
    let Some((m, available, pinfo)) = found else {
        return Err(error(StatusCode::NOT_FOUND, &format!("no such model {id}")));
    };
    let mut v = model_json(&b, &m);
    v["bombyx"]["available"] = json!(available);
    if let Some(p) = pinfo {
        v["bombyx"]["provider_supports_forbid_plain"] = p["supports_forbid_plain"].clone();
        v["bombyx"]["provider_metrics"] = p["metrics"].clone();
    }
    Ok(ok(v))
}

fn require_unrestricted(k: &KeyEntry) -> Result<(), Response> {
    if k.scope.is_unrestricted() {
        Ok(())
    } else {
        Err(error(StatusCode::FORBIDDEN, "scoped API keys may only access inference endpoints"))
    }
}

async fn upload(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, mut mp: Multipart) -> ApiResult {
    require_unrestricted(&api_key)?;
    let (mut purpose, mut name, mut data) = (None, None, None);
    while let Some(field) = mp.next_field().await.map_err(|e| bad(format!("multipart: {e}")))? {
        match field.name() {
            Some("purpose") => purpose = Some(field.text().await.map_err(|e| bad(format!("multipart: {e}")))?),
            Some("file") => {
                name = Some(field.file_name().unwrap_or("input.jsonl").to_string());
                data = Some(field.bytes().await.map_err(|e| bad(format!("multipart: {e}")))?);
            }
            _ => {}
        }
    }
    let (purpose, name, data) = match (purpose, name, data) {
        (Some(p), Some(n), Some(d)) => (p, n, d),
        _ => return Err(bad("multipart form needs `purpose` and `file`".into())),
    };
    if data.len() > MAX_UPLOAD {
        return Err(bad(format!("file larger than {MAX_UPLOAD} bytes")));
    }
    let f = blocking(&b, move |b| b.upload(&name, &purpose, &data)).await?;
    Ok(ok(file_json(&f)))
}

async fn files(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>) -> ApiResult {
    require_unrestricted(&api_key)?;
    let fs = blocking(&b, |b| b.store.files()).await?;
    Ok(ok(list(fs.iter().rev().map(file_json).collect(), false)))
}

async fn file(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, Path(id): Path<String>) -> ApiResult {
    require_unrestricted(&api_key)?;
    let f = blocking(&b, move |b| b.store.file(&id)?.ok_or_else(|| format!("no such file {id}"))).await?;
    Ok(ok(file_json(&f)))
}

async fn content(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, Path(id): Path<String>) -> ApiResult {
    require_unrestricted(&api_key)?;
    let data = blocking(&b, move |b| {
        b.store.file(&id)?.ok_or_else(|| format!("no such file {id}"))?;
        b.store.blob(&id)?.ok_or_else(|| format!("no such file {id}"))
    })
    .await?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

async fn review(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, Path(id): Path<String>) -> ApiResult {
    require_unrestricted(&api_key)?;
    let (v, _) = blocking(&b, move |b| b.review_preview(&id)).await?;
    Ok(ok(v))
}

async fn review_content(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, Path(id): Path<String>) -> ApiResult {
    require_unrestricted(&api_key)?;
    let (_, data) = blocking(&b, move |b| b.review_preview(&id)).await?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

fn body_json(body: &Bytes) -> Result<Value, Response> {
    let v: Value = serde_json::from_slice(body).map_err(|e| bad(format!("request body: {e}")))?;
    if !v.is_object() {
        return Err(bad("request body must be a JSON object".into()));
    }
    Ok(v)
}

fn atoms_field(v: &Value, k: &str) -> Result<u64, Response> {
    let s = str_field(v, k)?;
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(bad(format!("{k} must be a decimal atom string")));
    }
    s.parse().map_err(|_| bad(format!("{k} is out of range")))
}

fn str_field(v: &Value, k: &str) -> Result<String, Response> {
    v.get(k).and_then(Value::as_str).map(str::to_string).ok_or_else(|| bad(format!("{k} must be a string")))
}

async fn quote(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, body: Bytes) -> ApiResult {
    require_unrestricted(&api_key)?;
    let v = body_json(&body)?;
    let id = str_field(&v, "input_file_id")?;
    let p = blocking(&b, move |b| b.plan(&id)).await?;
    Ok(ok(json!({
        "object": "quote",
        "model": p.model,
        "manifest": p.manifest.to_string(),
        "lines": p.chunks.iter().map(|c| c.end - c.start).sum::<u64>(),
        "micro_batches": p.chunks.len(),
        "input_tokens": p.input_tokens,
        "max_output_tokens": p.max_output_tokens,
        "max_price": p.total.atoms().to_string(),
        "unit": "atom",
    })))
}

async fn create(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, headers: HeaderMap, body: Bytes) -> ApiResult {
    let key = match headers.get("idempotency-key") {
        Some(h) => Some(h.to_str().map_err(|_| bad("Idempotency-Key must be 1..=255 visible ASCII characters".into()))?.to_owned()),
        None => None,
    };
    let v = body_json(&body)?;
    let (id, endpoint) = (str_field(&v, "input_file_id")?, str_field(&v, "endpoint")?);
    let window = str_field(&v, "completion_window")?;
    let meta = v.get("metadata").cloned().unwrap_or(Value::Null);
    let (rec, replayed) = blocking(&b, move |b| b.create_batch_for_key(&id, &endpoint, &window, meta, key.as_deref(), Some(&api_key))).await?;
    let mut r = ok(batch_json(&rec));
    if replayed {
        r.headers_mut().insert("idempotent-replayed", header::HeaderValue::from_static("true"));
    }
    Ok(r)
}

fn sse_event(v: &Value) -> Bytes {
    Bytes::from(format!("data: {v}\n\n"))
}

async fn send_sse(tx: &tokio::sync::mpsc::Sender<std::result::Result<Bytes, std::io::Error>>, b: Bytes) -> bool {
    tx.send(Ok(b)).await.is_ok()
}

fn batch_failure_message(b: &BatchRec) -> String {
    if let Some(e) = b.errors.first() {
        return format!("{}: {}", e.code, e.message);
    }
    b.last_error.clone().unwrap_or_else(|| format!("batch ended with status {}", b.status))
}

const SYNC_TICK_INTERVAL: Duration = Duration::from_millis(750);

async fn wait_sync_batch(b: Arc<Bridge>, batch_id: String, timeout_secs: u64, chat_shape: bool) -> ApiResult {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut last_order: Option<String> = None;
    let mut force_tick = true;
    loop {
        let bid = batch_id.clone();
        let immediate = force_tick;
        force_tick = false;
        let rec = blocking(&b, move |b| {
            if immediate {
                b.tick();
            } else {
                b.tick_paced(SYNC_TICK_INTERVAL);
            }
            b.store.batch(&bid)?.ok_or_else(|| format!("no such batch {bid}"))
        })
        .await?;
        if let Some(o) = rec.phase.order() {
            last_order = Some(o.to_string());
        }
        match rec.status.as_str() {
            "completed" => {
                let hint = last_order.clone();
                let result = blocking(&b, move |b| {
                    if chat_shape { b.extract_chat_result(&rec, hint.as_deref()) } else { b.extract_online_result(&rec, hint.as_deref()) }
                })
                .await?;
                return Ok(ok(result));
            }
            "failed" | "cancelled" => {
                return Err(error(StatusCode::BAD_GATEWAY, &batch_failure_message(&rec)));
            }
            _ => {
                if matches!(rec.phase, Phase::Review { .. }) && b.cfg.manual_accept {
                    return Err(error(
                        StatusCode::CONFLICT,
                        &format!("batch {} is awaiting manual review (`POST /v1/batches/{}/accept`)", rec.id, rec.id),
                    ));
                }
                if Instant::now() >= deadline {
                    return Err(error(
                        StatusCode::GATEWAY_TIMEOUT,
                        &format!("request timed out waiting for batch {} (phase {:?})", rec.id, rec.phase),
                    ));
                }
                if let Phase::Submitted { ref order, seq, .. } = rec.phase
                    && let Ok(oid) = bombyx_wallet::parse_hash(order)
                {
                    let b_poll = b.clone();
                    let wait_ms = deadline.saturating_duration_since(Instant::now()).as_millis().min(1500) as u64;
                    if let Ok(Ok(poll)) = tokio::task::spawn_blocking(move || b_poll.poll_stream_chunks(&oid, seq, 0, wait_ms)).await
                        && poll["result_ready"].as_bool() == Some(true)
                    {
                        force_tick = true;
                        continue;
                    }
                }
                tokio::time::sleep(SYNC_TICK_INTERVAL).await;
            }
        }
    }
}

async fn embeddings(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, body: Bytes) -> ApiResult {
    let v = body_json(&body)?;
    let job = blocking(&b, move |b| b.prepare_embedding(&v, Some(&api_key))).await?;
    wait_sync_batch(b, job.batch_id, job.timeout_secs, false).await
}

async fn rerank(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, body: Bytes) -> ApiResult {
    let v = body_json(&body)?;
    let job = blocking(&b, move |b| b.prepare_rerank(&v, Some(&api_key))).await?;
    wait_sync_batch(b, job.batch_id, job.timeout_secs, false).await
}

async fn chat_completions(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, body: Bytes) -> ApiResult {
    let v = body_json(&body)?;
    let chat = blocking(&b, move |b| b.prepare_chat_completion(&v, Some(&api_key))).await?;
    let cmpl_id = format!("chatcmpl-{}", chat.batch_id);

    if !chat.stream {
        return wait_sync_batch(b, chat.batch_id, chat.timeout_secs, true).await;
    }

    let (tx, rx) = tokio::sync::mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(64);
    let bridge = b.clone();
    tokio::spawn(async move {
        let role_chunk = json!({
            "id": cmpl_id,
            "object": "chat.completion.chunk",
            "created": chat.created_at,
            "model": chat.model,
            "choices": [{ "index": 0, "delta": { "role": "assistant", "content": "" }, "finish_reason": null }],
        });
        if !send_sse(&tx, sse_event(&role_chunk)).await {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(chat.timeout_secs);
        let mut next_idx = 0u64;
        let mut streamed = String::new();
        let mut last_order: Option<String> = None;
        let mut force_tick = true;
        loop {
            let bid = chat.batch_id.clone();
            let b_tick = bridge.clone();
            let immediate = force_tick;
            force_tick = false;
            let rec = match tokio::task::spawn_blocking(move || {
                if immediate {
                    b_tick.tick();
                } else {
                    b_tick.tick_paced(SYNC_TICK_INTERVAL);
                }
                b_tick.store.batch(&bid)
            })
            .await
            {
                Ok(Ok(Some(r))) => r,
                Ok(Ok(None)) => {
                    let _ = send_sse(&tx, sse_event(&json!({ "error": { "message": "batch disappeared", "type": "server_error" } }))).await;
                    let _ = send_sse(&tx, Bytes::from_static(b"data: [DONE]\n\n")).await;
                    return;
                }
                Ok(Err(e)) => {
                    let _ = send_sse(&tx, sse_event(&json!({ "error": { "message": e, "type": "server_error" } }))).await;
                    let _ = send_sse(&tx, Bytes::from_static(b"data: [DONE]\n\n")).await;
                    return;
                }
                Err(e) => {
                    let _ = send_sse(&tx, sse_event(&json!({ "error": { "message": e.to_string(), "type": "server_error" } }))).await;
                    let _ = send_sse(&tx, Bytes::from_static(b"data: [DONE]\n\n")).await;
                    return;
                }
            };
            if let Some(o) = rec.phase.order() {
                last_order = Some(o.to_string());
            }

            match rec.status.as_str() {
                "completed" => {
                    let b_ext = bridge.clone();
                    let hint = last_order.clone();
                    match tokio::task::spawn_blocking(move || b_ext.extract_chat_result(&rec, hint.as_deref())).await {
                        Ok(Ok(full)) => {
                            let full_text = full["choices"][0]["message"]["content"].as_str().unwrap_or("");
                            let finish_reason = full["choices"][0]["finish_reason"].as_str().unwrap_or("stop");
                            if !streamed.is_empty() && !full_text.starts_with(&streamed) {
                                let _ = send_sse(
                                    &tx,
                                    sse_event(&json!({
                                        "error": {
                                            "message": "provider streamed text diverged from committed billed result",
                                            "type": "provider_mismatch",
                                        }
                                    })),
                                )
                                .await;
                                return;
                            }
                            let suffix = full_text.strip_prefix(&streamed).unwrap_or(full_text);
                            if !suffix.is_empty() {
                                let c = json!({
                                    "id": cmpl_id,
                                    "object": "chat.completion.chunk",
                                    "created": chat.created_at,
                                    "model": chat.model,
                                    "choices": [{ "index": 0, "delta": { "content": suffix }, "finish_reason": null }],
                                });
                                if !send_sse(&tx, sse_event(&c)).await {
                                    return;
                                }
                            }
                            let final_chunk = json!({
                                "id": cmpl_id,
                                "object": "chat.completion.chunk",
                                "created": chat.created_at,
                                "model": chat.model,
                                "choices": [{ "index": 0, "delta": {}, "finish_reason": finish_reason }],
                                "usage": full["usage"],
                                "bombyx": full["bombyx"],
                            });
                            let _ = send_sse(&tx, sse_event(&final_chunk)).await;
                        }
                        Ok(Err(e)) => {
                            let _ = send_sse(&tx, sse_event(&json!({ "error": { "message": e, "type": "server_error" } }))).await;
                        }
                        Err(e) => {
                            let _ = send_sse(&tx, sse_event(&json!({ "error": { "message": e.to_string(), "type": "server_error" } }))).await;
                        }
                    }
                    let _ = send_sse(&tx, Bytes::from_static(b"data: [DONE]\n\n")).await;
                    return;
                }
                "failed" | "cancelled" => {
                    let msg = batch_failure_message(&rec);
                    let _ = send_sse(&tx, sse_event(&json!({ "error": { "message": msg, "type": "server_error" } }))).await;
                    let _ = send_sse(&tx, Bytes::from_static(b"data: [DONE]\n\n")).await;
                    return;
                }
                _ => {}
            }

            if matches!(rec.phase, Phase::Review { .. }) && bridge.cfg.manual_accept {
                let msg = format!("batch {} is awaiting manual review", rec.id);
                let _ = send_sse(&tx, sse_event(&json!({ "error": { "message": msg, "type": "invalid_request_error" } }))).await;
                let _ = send_sse(&tx, Bytes::from_static(b"data: [DONE]\n\n")).await;
                return;
            }
            if Instant::now() >= deadline {
                let msg = format!("chat completion timed out waiting for batch {}", rec.id);
                let _ = send_sse(&tx, sse_event(&json!({ "error": { "message": msg, "type": "timeout" } }))).await;
                let _ = send_sse(&tx, Bytes::from_static(b"data: [DONE]\n\n")).await;
                return;
            }

            if let Phase::Submitted { ref order, seq, .. } = rec.phase
                && let Ok(oid) = bombyx_wallet::parse_hash(order)
            {
                let b_poll = bridge.clone();
                let wait_ms = deadline.saturating_duration_since(Instant::now()).as_millis().min(1000) as u64;
                if let Ok(Ok(poll)) = tokio::task::spawn_blocking(move || b_poll.poll_stream_chunks(&oid, seq, next_idx, wait_ms)).await {
                    if let Some(arr) = poll["chunks"].as_array() {
                        for item in arr {
                            if let Some(d) = item["delta"].as_str()
                                && !d.is_empty()
                            {
                                streamed.push_str(d);
                                let c = json!({
                                    "id": cmpl_id,
                                    "object": "chat.completion.chunk",
                                    "created": chat.created_at,
                                    "model": chat.model,
                                    "choices": [{ "index": 0, "delta": { "content": d }, "finish_reason": null }],
                                });
                                if !send_sse(&tx, sse_event(&c)).await {
                                    return;
                                }
                            }
                        }
                    }
                    if let Some(n) = poll["next"].as_u64() {
                        next_idx = next_idx.max(n);
                    }
                    if poll["result_ready"].as_bool() == Some(true) {
                        force_tick = true;
                        continue;
                    }
                    continue;
                }
            }
            tokio::time::sleep(SYNC_TICK_INTERVAL).await;
        }
    });

    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/event-stream; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
            (HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

async fn batches(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, Query(q): Query<std::collections::HashMap<String, String>>) -> ApiResult {
    require_unrestricted(&api_key)?;
    let limit = match q.get("limit") {
        Some(l) => l.parse::<usize>().ok().filter(|l| (1..=100).contains(l)).ok_or_else(|| bad("limit must be in 1..=100".into()))?,
        None => 20,
    };
    let after = q.get("after").cloned();
    let all = blocking(&b, |b| b.store.batches()).await?;
    let mut it: Vec<&BatchRec> = all.iter().rev().collect();
    if let Some(a) = after {
        let pos = it.iter().position(|x| x.id == a).ok_or_else(|| bad(format!("no such batch {a}")))?;
        it.drain(..=pos);
    }
    let has_more = it.len() > limit;
    Ok(ok(list(it.into_iter().take(limit).map(batch_json).collect(), has_more)))
}

async fn batch(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, Path(id): Path<String>) -> ApiResult {
    require_unrestricted(&api_key)?;
    let rec = blocking(&b, move |b| b.store.batch(&id)?.ok_or_else(|| format!("no such batch {id}"))).await?;
    Ok(ok(batch_json(&rec)))
}

async fn cancel(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, Path(id): Path<String>) -> ApiResult {
    require_unrestricted(&api_key)?;
    let rec = blocking(&b, move |b| b.cancel(&id)).await?;
    Ok(ok(batch_json(&rec)))
}

async fn decide(b: Arc<Bridge>, id: String, body: Bytes, d: Decision) -> ApiResult {
    let v = body_json(&body)?;
    let seen = Seen {
        order: str_field(&v, "order")?,
        seq: v.get("seq").and_then(Value::as_u64).ok_or_else(|| bad("seq must be a non-negative integer".into()))?,
        receipt_cumulative: atoms_field(&v, "receipt_cumulative")?,
        metered: atoms_field(&v, "metered")?,
    };
    let rec = blocking(&b, move |b| b.decide(&id, &seen, d)).await?;
    Ok(ok(batch_json(&rec)))
}

async fn accept(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, Path(id): Path<String>, body: Bytes) -> ApiResult {
    require_unrestricted(&api_key)?;
    decide(b, id, body, Decision::Accept).await
}

async fn dispute(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, Path(id): Path<String>, body: Bytes) -> ApiResult {
    require_unrestricted(&api_key)?;
    decide(b, id, body, Decision::Dispute).await
}

async fn close(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>, Path(id): Path<String>) -> ApiResult {
    require_unrestricted(&api_key)?;
    Ok(ok(blocking(&b, move |b| b.request_close(&id)).await?))
}

async fn billing(State(b): State<Arc<Bridge>>, Extension(api_key): Extension<KeyEntry>) -> ApiResult {
    require_unrestricted(&api_key)?;
    Ok(ok(blocking(&b, |b| b.billing()).await?))
}

pub async fn serve(l: tokio::net::TcpListener, b: Arc<Bridge>) {
    let bound_host = l.local_addr().ok().and_then(|a| {
        let ip = a.ip();
        if ip.is_loopback() {
            None
        } else if ip.is_ipv6() {
            Some(format!("[{ip}]"))
        } else {
            Some(ip.to_string())
        }
    });
    if let Err(e) = bombyx_channel::server::serve_http_with_life(
        l,
        router_with_host(b, bound_host),
        128,
        std::time::Duration::from_secs(15),
        std::time::Duration::from_secs(660),
    )
    .await
    {
        eprintln!("[client] http: {e}");
    }
}
