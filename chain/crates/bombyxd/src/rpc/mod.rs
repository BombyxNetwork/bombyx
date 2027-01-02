mod auth;
mod methods;
mod server;
mod subscribe;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::cast_possible_truncation)]
mod method_tests;

use std::net::SocketAddr;
use std::sync::Arc;

pub use auth::{COOKIE_USER, Credentials};
pub use methods::{METHODS, RpcError, WS_ONLY, dispatch};
pub use server::{Cidr, DevHandler, Limits, RpcConfig, handle_http_payload, serve, serve_with_dev};

use crate::{Result, Service};

pub fn check_listen(listen: SocketAddr, allow: &[Cidr]) -> Result<()> {
    if !listen.ip().to_canonical().is_loopback() && allow.is_empty() {
        return Err(format!("json-rpc listen address {listen} is not loopback; give --rpc-allow <CIDR>"));
    }
    Ok(())
}

pub fn spawn(listen: SocketAddr, cfg: RpcConfig, svc: Arc<Service>) -> Result<SocketAddr> {
    check_listen(listen, &cfg.allow)?;
    let l = std::net::TcpListener::bind(listen).map_err(|e| format!("json-rpc bind {listen}: {e}"))?;
    let addr = l.local_addr().map_err(|e| e.to_string())?;
    l.set_nonblocking(true).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("rpc")
        .enable_all()
        .build()
        .map_err(|e| format!("json-rpc runtime: {e}"))?;
    let cfg = Arc::new(cfg);
    std::thread::Builder::new()
        .name("rpc-accept".into())
        .spawn(move || {
            rt.block_on(async move {
                match tokio::net::TcpListener::from_std(l) {
                    Ok(l) => {
                        if let Err(e) = serve(l, cfg, svc).await {
                            eprintln!("[rpc] stopped: {e}");
                        }
                    }
                    Err(e) => eprintln!("[rpc] listener: {e}"),
                }
            });
        })
        .map_err(|e| e.to_string())?;
    Ok(addr)
}

pub fn spawn_loopback(svc: Arc<Service>) -> Result<bombyx_wallet::rpc::Rpc> {
    let mut r = [0u8; 16];
    getrandom::fill(&mut r).map_err(|e| format!("rpc password random: {e}"))?;
    let pw = hex::encode(r);
    let cfg = RpcConfig { allow: vec![], creds: Credentials::new("local", &pw)?, limits: Limits::default() };
    let addr = spawn(SocketAddr::from(([127, 0, 0, 1], 0)), cfg, svc)?;
    bombyx_wallet::rpc::Rpc::new(addr, "local", &pw)
}
