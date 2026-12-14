use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::bridge::{Bridge, Decision, Seen};
use crate::keys;
use crate::store::{BatchRec, FileRec};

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
    } else if e.starts_with("idempotency key reused") || e.starts_with("review changed") {
        StatusCode::CONFLICT
    } else {
        StatusCode::BAD_REQUEST
    };
    error(status, &e)
}

fn ok(v: Value) -> Response {
    axum::Json(v).into_response()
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

async fn auth(State(b): State<Arc<Bridge>>, req: Request, next: Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    let dir = b.cfg.data.clone();
    let allowed = match token {
        Some(t) => tokio::task::spawn_blocking(move || keys::load(&dir).map(|ks| keys::check(&ks, &t))).await,
        None => Ok(Ok(false)),
    };
    match allowed {
        Ok(Ok(true)) => next.run(req).await,
        Ok(Err(e)) => error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        _ => error(StatusCode::UNAUTHORIZED, "missing or invalid API key (create one with `bombyx-client keys create`)"),
    }
}

pub fn router(b: Arc<Bridge>) -> Router {
    Router::new()
        .route("/v1/models", get(models))
        .route("/v1/models/{id}", get(model))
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
        .layer(middleware::from_fn_with_state(b.clone(), auth))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD + (1 << 20)))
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

async fn models(State(b): State<Arc<Bridge>>) -> Response {
    let data: Vec<Value> = b.gw.raw["models"].as_array().map(|ms| ms.iter().map(|m| model_json(&b, m)).collect()).unwrap_or_default();
    ok(json!({ "object": "list", "data": data }))
}

async fn model(State(b): State<Arc<Bridge>>, Path(id): Path<String>) -> Response {
    match b.gw.raw["models"].as_array().and_then(|ms| ms.iter().find(|m| m["name"] == id.as_str())) {
        Some(m) => ok(model_json(&b, m)),
        None => error(StatusCode::NOT_FOUND, &format!("no such model {id}")),
    }
}

async fn upload(State(b): State<Arc<Bridge>>, mut mp: Multipart) -> ApiResult {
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

async fn files(State(b): State<Arc<Bridge>>) -> ApiResult {
    let fs = blocking(&b, |b| b.store.files()).await?;
    Ok(ok(list(fs.iter().rev().map(file_json).collect(), false)))
}

async fn file(State(b): State<Arc<Bridge>>, Path(id): Path<String>) -> ApiResult {
    let f = blocking(&b, move |b| b.store.file(&id)?.ok_or_else(|| format!("no such file {id}"))).await?;
    Ok(ok(file_json(&f)))
}

async fn content(State(b): State<Arc<Bridge>>, Path(id): Path<String>) -> ApiResult {
    let data = blocking(&b, move |b| {
        b.store.file(&id)?.ok_or_else(|| format!("no such file {id}"))?;
        b.store.blob(&id)?.ok_or_else(|| format!("no such file {id}"))
    })
    .await?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

async fn review(State(b): State<Arc<Bridge>>, Path(id): Path<String>) -> ApiResult {
    let (v, _) = blocking(&b, move |b| b.review_preview(&id)).await?;
    Ok(ok(v))
}

async fn review_content(State(b): State<Arc<Bridge>>, Path(id): Path<String>) -> ApiResult {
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

async fn quote(State(b): State<Arc<Bridge>>, body: Bytes) -> ApiResult {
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

async fn create(State(b): State<Arc<Bridge>>, headers: HeaderMap, body: Bytes) -> ApiResult {
    let key = match headers.get("idempotency-key") {
        Some(h) => Some(h.to_str().map_err(|_| bad("Idempotency-Key must be 1..=255 visible ASCII characters".into()))?.to_owned()),
        None => None,
    };
    let v = body_json(&body)?;
    let (id, endpoint) = (str_field(&v, "input_file_id")?, str_field(&v, "endpoint")?);
    let window = str_field(&v, "completion_window")?;
    let meta = v.get("metadata").cloned().unwrap_or(Value::Null);
    let (rec, replayed) = blocking(&b, move |b| b.create_batch(&id, &endpoint, &window, meta, key.as_deref())).await?;
    let mut r = ok(batch_json(&rec));
    if replayed {
        r.headers_mut().insert("idempotent-replayed", header::HeaderValue::from_static("true"));
    }
    Ok(r)
}

async fn batches(State(b): State<Arc<Bridge>>, Query(q): Query<std::collections::HashMap<String, String>>) -> ApiResult {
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

async fn batch(State(b): State<Arc<Bridge>>, Path(id): Path<String>) -> ApiResult {
    let rec = blocking(&b, move |b| b.store.batch(&id)?.ok_or_else(|| format!("no such batch {id}"))).await?;
    Ok(ok(batch_json(&rec)))
}

async fn cancel(State(b): State<Arc<Bridge>>, Path(id): Path<String>) -> ApiResult {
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

async fn accept(State(b): State<Arc<Bridge>>, Path(id): Path<String>, body: Bytes) -> ApiResult {
    decide(b, id, body, Decision::Accept).await
}

async fn dispute(State(b): State<Arc<Bridge>>, Path(id): Path<String>, body: Bytes) -> ApiResult {
    decide(b, id, body, Decision::Dispute).await
}

async fn billing(State(b): State<Arc<Bridge>>) -> ApiResult {
    Ok(ok(blocking(&b, |b| b.billing()).await?))
}

pub async fn serve(l: tokio::net::TcpListener, b: Arc<Bridge>) {
    if let Err(e) = axum::serve(l, router(b)).await {
        eprintln!("[client] http: {e}");
    }
}
