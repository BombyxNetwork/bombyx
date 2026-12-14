use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bombyx_wallet::Result;
use serde_json::json;

use crate::cli::{Conn, connect};

pub const TOKEN_PREFIX: &str = "bxs-";
const TOKEN_FILE: &str = "status.token";

pub fn token_path(dir: &Path) -> PathBuf {
    dir.join(TOKEN_FILE)
}

pub fn load_or_create_token(dir: &Path) -> Result<String> {
    let p = token_path(dir);
    match std::fs::read_to_string(&p) {
        Ok(t) => {
            let t = t.trim().to_string();
            let ok = t.strip_prefix(TOKEN_PREFIX).is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
            return if ok { Ok(t) } else { Err(format!("{}: malformed token (delete it to regenerate)", p.display())) };
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("read {}: {e}", p.display())),
    }
    let mut r = [0u8; 32];
    getrandom::fill(&mut r).map_err(|e| format!("random token: {e}"))?;
    let t = format!("{TOKEN_PREFIX}{}", hex::encode(r));
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&p).map_err(|e| format!("create {}: {e}", p.display()))?;
    std::io::Write::write_all(&mut f, format!("{t}\n").as_bytes()).map_err(|e| format!("write {}: {e}", p.display()))?;
    Ok(t)
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

struct St {
    conn: Conn,
    token: String,
    identity: serde_json::Value,
}

fn json_bytes(code: StatusCode, body: Vec<u8>) -> Response {
    (code, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

fn error(code: StatusCode, msg: &str) -> Response {
    json_bytes(code, json!({ "error": msg }).to_string().into_bytes())
}

async fn auth(State(s): State<Arc<St>>, req: Request, next: Next) -> Response {
    let given = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    match given {
        Some(t) if same(t.as_bytes(), s.token.as_bytes()) => next.run(req).await,
        _ => error(StatusCode::UNAUTHORIZED, "missing or invalid status token (see <dir>/status.token)"),
    }
}

async fn forward(s: Arc<St>, path: &'static str, signed: bool) -> Response {
    let r = tokio::task::spawn_blocking(move || -> Result<bombyx_wallet::http::Response> {
        if signed {
            connect(&s.conn)?.call("GET", path, b"")
        } else {
            crate::client::http(s.conn.gateway, "GET", path, &[], b"")
        }
    })
    .await;
    match r {
        Ok(Ok(r)) if (200..300).contains(&r.status) => match serde_json::from_slice::<serde_json::Value>(&r.body) {
            Ok(_) => json_bytes(StatusCode::OK, r.body),
            Err(e) => error(StatusCode::BAD_GATEWAY, &format!("gateway json: {e}")),
        },
        Ok(Ok(r)) => {
            let code = StatusCode::from_u16(r.status).unwrap_or(StatusCode::BAD_GATEWAY);
            error(code, String::from_utf8_lossy(&r.body).trim().trim_start_matches("err "))
        }
        Ok(Err(e)) => error(StatusCode::BAD_GATEWAY, &e),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

pub fn router(conn: Conn, token: String) -> Result<Router> {
    let key = match &conn.unlocked {
        Some(k) => k(),
        None => bombyx_wallet::account::load_key(&conn.key)?,
    };
    let identity = json!({
        "provider": bombyx_wallet::address_of(&key).0.to_string(),
        "gateway": conn.gateway.to_string(),
        "network": conn.network,
    });
    let s = Arc::new(St { conn, token, identity });
    Ok(Router::new()
        .route("/v1/identity", get(|State(s): State<Arc<St>>| async move { json_bytes(StatusCode::OK, s.identity.to_string().into_bytes()) }))
        .route("/v1/provider/stats", get(|State(s): State<Arc<St>>| forward(s, "/v1/provider/stats", true)))
        .route("/v1/providers", get(|State(s): State<Arc<St>>| forward(s, "/v1/providers", false)))
        .layer(middleware::from_fn_with_state(s.clone(), auth))
        .with_state(s))
}

pub fn serve(mut conn: Conn, listen: SocketAddr) -> Result<()> {
    if !listen.ip().is_loopback() {
        return Err(format!("{listen}: status proxy must bind a loopback address"));
    }
    conn.unlocked = Some(bombyx_wallet::account::key_source(&conn.key)?);
    let token = load_or_create_token(&conn.dir)?;
    let app = router(conn.clone(), token)?;
    eprintln!("[status] token file {}", token_path(&conn.dir).display());
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let l = tokio::net::TcpListener::bind(listen).await.map_err(|e| format!("bind {listen}: {e}"))?;
        eprintln!("[status] listening on {}", l.local_addr().map_err(|e| e.to_string())?);
        axum::serve(l, app).await.map_err(|e| e.to_string())
    })
}
