use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use bombyx_crypto::{Keypair, SpendPolicy};
use bombyx_tx::ChainId;

use crate::svc::{ChannelError, IDENTITY_LEN, MAX_CHUNK, SecureStream, accept_blocking, check_identity, identity_msg, identity_proof};
use crate::transport::{Initiator, Session, respond, respond_service};

fn key(i: u8) -> Keypair {
    Keypair::from_seed(&[i; 32])
}

fn addr_of(k: &Keypair) -> bombyx_crypto::Address {
    SpendPolicy::MlDsa65(k.public_key().clone()).address()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn service_handshake_vector() {
    let i = Initiator::new([7; 64]);
    let (ct, r) = respond_service(i.message(), [9; 32]).unwrap();
    let mut s = i.finish_service(&ct);
    assert_eq!(s.id, r.id);
    let i2 = Initiator::new([7; 64]);
    let (ct2, _) = respond(&ChainId::from_network("bombyx-devnet"), i2.message(), [9; 32]).unwrap();
    assert_eq!(ct, ct2, "same seed gives the same encapsulation; only the derivation differs");
    assert_ne!(s.id, i2.finish(&ChainId::from_network("bombyx-devnet"), &ct2).id);
    assert_eq!(s.id.to_string(), SVC_SID);
    assert_eq!(hex(&s.send.seal(b"bombyx").unwrap()), SVC_FRAME);
    assert_eq!(identity_msg(&s.id).to_string(), SVC_AUTH_MSG);
}

const SVC_SID: &str = "c4e99abe9444a217dd019627f4571a166765e2b6d3448256a23169e2807b3edb6bd4f0ed70803b38b1f456e5ec50b2bc";
const SVC_FRAME: &str = "ccdad312d46d6ab0427c69bd467ee842904f56b47232d6f847";
const SVC_AUTH_MSG: &str = "864b1dad26a980d254528d1ab7fcbc0bd51ed6effb2895456c3bfadb304739ad83db06ffc4fd0834c3b0e4d605602190";

#[test]
fn identity_proof_binds_key_and_session() {
    let (k, sid, other) = (key(1), bombyx_primitives::Hash48([3; 48]), bombyx_primitives::Hash48([4; 48]));
    let p = identity_proof(&k, &sid).unwrap();
    assert_eq!(p.len(), IDENTITY_LEN);
    assert_eq!(check_identity(&p, &sid).unwrap(), addr_of(&k));
    assert_eq!(check_identity(&p, &other), Err(ChannelError::BadIdentity));
    for at in [0, 1, 500, IDENTITY_LEN - 1] {
        let mut q = p.clone();
        q[at] ^= 1;
        assert_eq!(check_identity(&q, &sid), Err(ChannelError::BadIdentity), "byte {at}");
    }
    assert_eq!(check_identity(&p[..IDENTITY_LEN - 1], &sid), Err(ChannelError::BadIdentity));
}

fn server(k: Keypair, f: impl FnOnce(TcpStream, Session) + Send + 'static) -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let (t, _) = l.accept().unwrap();
        if let Ok((t, s)) = accept_blocking(t, &k) {
            f(t, s);
        }
    });
    a
}

#[test]
fn stream_roundtrip_close_and_truncation() {
    let big: Vec<u8> = (0..3 * MAX_CHUNK + 17).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let want = big.clone();
    let a = server(key(1), move |mut t, mut s| {
        for c in big.chunks(MAX_CHUNK) {
            t.write_all(&s.send.seal(c).unwrap()).unwrap();
        }
        t.write_all(&s.send.seal(&[]).unwrap()).unwrap();
    });
    let mut c = SecureStream::connect(TcpStream::connect(a).unwrap(), Some(addr_of(&key(1)))).unwrap();
    let mut got = Vec::new();
    c.read_to_end(&mut got).unwrap();
    assert_eq!(got, want);

    let a = server(key(1), move |mut t, mut s| {
        t.write_all(&s.send.seal(b"HTTP/1.1 200 OK\r\n").unwrap()).unwrap();
    });
    let mut c = SecureStream::connect(TcpStream::connect(a).unwrap(), None).unwrap();
    let e = c.read_to_end(&mut Vec::new()).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof);

    let a = server(key(1), move |mut t, mut s| {
        let mut f = s.send.seal(b"hello").unwrap();
        f[5] ^= 1;
        t.write_all(&f).unwrap();
    });
    let mut c = SecureStream::connect(TcpStream::connect(a).unwrap(), None).unwrap();
    assert_eq!(c.read_to_end(&mut Vec::new()).unwrap_err().kind(), std::io::ErrorKind::InvalidData);

    let a = server(key(1), move |mut t, mut s| {
        t.write_all(&s.send.seal(&vec![0; MAX_CHUNK + 1]).unwrap()).unwrap();
    });
    let mut c = SecureStream::connect(TcpStream::connect(a).unwrap(), None).unwrap();
    assert!(c.read(&mut [0u8; 16]).unwrap_err().to_string().contains("exceeds"));
}

#[test]
fn impersonation_is_detected() {
    let a = server(key(2), |_, _| {});
    let e = SecureStream::connect(TcpStream::connect(a).unwrap(), Some(addr_of(&key(1)))).err().unwrap();
    assert_eq!(e, ChannelError::WrongService { got: addr_of(&key(2)), want: addr_of(&key(1)) });
    let a = server(key(2), |_, _| {});
    assert_eq!(SecureStream::connect(TcpStream::connect(a).unwrap(), None).unwrap().peer, addr_of(&key(2)));
}

#[cfg(feature = "server")]
mod http {
    use super::*;
    use crate::server::{ServerConfig, serve};
    use axum::Router;
    use axum::routing::{get, post};

    fn start(cfg_key: u8) -> std::net::SocketAddr {
        let router = Router::new()
            .route("/big", get(|| async { vec![7u8; 200_000] }))
            .route("/echo", post(|b: axum::body::Bytes| async move { b }));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let a = l.local_addr().unwrap();
        let mut cfg = ServerConfig::new(key(cfg_key));
        cfg.handshake_timeout = std::time::Duration::from_millis(500);
        std::thread::spawn(move || rt.block_on(serve(l, router, cfg)));
        a
    }

    fn request(a: std::net::SocketAddr, raw: &[u8]) -> Vec<u8> {
        let mut c = SecureStream::connect(TcpStream::connect(a).unwrap(), Some(addr_of(&key(5)))).unwrap();
        c.write_all(raw).unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn serves_http_over_channel_and_survives_bad_peers() {
        let a = start(5);
        let r = request(a, b"GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        assert!(r.starts_with(b"HTTP/1.1 200"));
        assert!(r.ends_with(&[7u8; 1000]));
        assert!(r.len() > 200_000);
        let body = vec![9u8; 150_000];
        let mut raw = format!("POST /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        raw.extend_from_slice(&body);
        let r = request(a, &raw);
        assert!(r.ends_with(&body));
        let mut t = TcpStream::connect(a).unwrap();
        t.write_all(&[0xFF; crate::transport::EK_LEN]).unwrap();
        assert_eq!(t.read(&mut [0u8; 8]).unwrap_or(0), 0);
        let mut t = TcpStream::connect(a).unwrap();
        t.write_all(&[0u8; 100]).unwrap();
        assert_eq!(t.read(&mut [0u8; 8]).unwrap_or(0), 0);
        let mut t = TcpStream::connect(a).unwrap();
        t.write_all(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(t.read(&mut [0u8; 8]).unwrap_or(0), 0);
        assert!(request(a, b"GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").starts_with(b"HTTP/1.1 200"));
    }
}

#[cfg(feature = "server")]
#[test]
fn trickling_peer_is_cut_at_max_lifetime() {
    use crate::server::{ServerConfig, serve};
    let rt = tokio::runtime::Runtime::new().unwrap();
    let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let a = l.local_addr().unwrap();
    let mut cfg = ServerConfig::new(key(5));
    cfg.max_lifetime = std::time::Duration::from_millis(600);
    std::thread::spawn(move || rt.block_on(serve(l, axum::Router::new(), cfg)));
    let mut c = SecureStream::connect(TcpStream::connect(a).unwrap(), None).unwrap();
    let t0 = std::time::Instant::now();
    let cut = loop {
        if c.write_all(b"G").is_err() || t0.elapsed() > std::time::Duration::from_secs(5) {
            break t0.elapsed();
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    };
    assert!(cut < std::time::Duration::from_secs(3), "cut after {cut:?}");
    assert!(c.read(&mut [0u8; 8]).is_err() || c.read(&mut [0u8; 8]).unwrap() == 0);
}

#[cfg(feature = "server")]
#[test]
fn handshake_limiter_buckets() {
    use crate::server::HandshakeLimiter;
    use std::time::{Duration, Instant};
    let l = HandshakeLimiter::new(4, 16);
    let t0 = Instant::now();
    let a: std::net::IpAddr = "203.0.113.7".parse().unwrap();
    let allowed = (0..40).filter(|_| l.allow(a, t0)).count();
    assert_eq!(allowed, 16, "burst capacity");
    let v1: std::net::IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let v2: std::net::IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
    let v3: std::net::IpAddr = "2001:db8:1:3::1".parse().unwrap();
    assert_eq!((0..16).filter(|_| l.allow(v1, t0)).count(), 16);
    assert!(!l.allow(v2, t0));
    assert!(l.allow(v3, t0));
    assert!(!l.allow("::ffff:203.0.113.7".parse().unwrap(), t0));
    let t1 = t0 + Duration::from_secs(1);
    assert_eq!((0..10).filter(|_| l.allow(a, t1)).count(), 4);
    assert!((0..1000).all(|_| l.allow("127.0.0.1".parse().unwrap(), t0)));
    assert!((0..1000).all(|_| l.allow("::1".parse().unwrap(), t0)));
}

#[cfg(feature = "server")]
#[test]
fn private_address_classification() {
    use crate::server::is_private;
    for (ip, ok) in [
        ("127.0.0.1", true), ("10.1.2.3", true), ("172.16.0.1", true), ("192.168.1.1", true), ("::1", true),
        ("fd00::1", true), ("fc12::1", true), ("::ffff:10.0.0.1", true), ("::ffff:127.0.0.1", true),
        ("8.8.8.8", false), ("2001:db8::1", false), ("fe80::1", false), ("::ffff:8.8.8.8", false), ("0.0.0.0", false), ("::", false),
    ] {
        assert_eq!(is_private(ip.parse().unwrap()), ok, "{ip}");
    }
}

#[cfg(feature = "server")]
#[test]
fn ip_rate_limiter_aggregates_ipv6_and_trusts_only_private_proxy() {
    use crate::server::{IpRateLimiter, forwarded_client_ip, rate_limit_ip};
    use axum::http::{HeaderMap, HeaderValue};

    assert_eq!(rate_limit_ip("2001:db8:1:2::a".parse().unwrap()), "2001:db8:1:2::".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(rate_limit_ip("2001:db8:1:2:ffff::b".parse().unwrap()), "2001:db8:1:2::".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(rate_limit_ip("::ffff:198.51.100.7".parse().unwrap()), "198.51.100.7".parse::<std::net::IpAddr>().unwrap());

    let mut headers = HeaderMap::new();
    headers.insert("x-bombyx-ip", HeaderValue::from_static("2001:db8:1:2::99"));
    assert_eq!(
        forwarded_client_ip(&headers, Some("10.0.0.2".parse().unwrap())),
        Some("2001:db8:1:2::".parse().unwrap())
    );
    assert_eq!(forwarded_client_ip(&headers, Some("8.8.8.8".parse().unwrap())), None);

    let lim = IpRateLimiter::new(60, 2);
    assert!(lim.allow_at("2001:db8:1:2::1".parse().unwrap(), 0));
    assert!(lim.allow_at("2001:db8:1:2:dead::2".parse().unwrap(), 0));
    assert!(!lim.allow_at("2001:db8:1:2:beef::3".parse().unwrap(), 0));
    assert!(lim.allow_at("2001:db8:1:2:beef::3".parse().unwrap(), 1_000));
    assert!(lim.allow_at("2001:db8:1:3::1".parse().unwrap(), 0));
}

#[cfg(feature = "server")]
#[test]
fn serve_http_rejects_excess_connections_with_503() {
    use crate::server::serve_http;
    use axum::Router;
    use axum::routing::get;
    use std::time::Duration;

    let rt = tokio::runtime::Runtime::new().unwrap();
    let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = l.local_addr().unwrap();
    let router = Router::new().route("/ok", get(|| async { "ok" }));
    std::thread::spawn(move || rt.block_on(serve_http(l, router, 1, Duration::from_secs(2))));

    // Hold the single connection slot open without sending a request yet.
    let _held = TcpStream::connect(addr).unwrap();
    std::thread::sleep(Duration::from_millis(50));

    let mut second = TcpStream::connect(addr).unwrap();
    second.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut buf = [0u8; 64];
    let n = second.read(&mut buf).unwrap();
    assert!(std::str::from_utf8(&buf[..n]).unwrap().starts_with("HTTP/1.1 503"));
}

#[cfg(feature = "server")]
#[test]
fn abrupt_disconnect_mid_body_releases_slot_immediately() {
    use crate::server::{ServerConfig, serve};
    use axum::Router;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::routing::post;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::sync::Semaphore;

    let rt = tokio::runtime::Runtime::new().unwrap();
    let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = l.local_addr().unwrap();
    let k = key(9);
    let expected = addr_of(&k);
    let slots = Arc::new(Semaphore::new(1));
    let s_route = Arc::clone(&slots);
    let router = Router::new().route(
        "/upload",
        post(move |body: Body| {
            let s = Arc::clone(&s_route);
            async move {
                let Ok(_permit) = s.try_acquire_owned() else {
                    return StatusCode::SERVICE_UNAVAILABLE;
                };
                match axum::body::to_bytes(body, 256 << 10).await {
                    Ok(_) => StatusCode::OK,
                    Err(_) => StatusCode::BAD_REQUEST,
                }
            }
        }),
    );
    let mut cfg = ServerConfig::new(k);
    cfg.idle_timeout = Duration::from_secs(60);
    cfg.max_lifetime = Duration::from_secs(600);
    std::thread::spawn(move || rt.block_on(serve(l, router, cfg)));

    // Send an incomplete HTTP body over the encrypted channel, then drop TCP abruptly without a close frame.
    let mut c1 = SecureStream::connect(TcpStream::connect(addr).unwrap(), Some(expected)).unwrap();
    c1.write_all(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\na").unwrap();
    c1.flush().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    drop(c1);

    // The single handler slot must be released immediately on EOF (well under idle_timeout/max_lifetime).
    let start = Instant::now();
    loop {
        if slots.available_permits() == 1 {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(2), "slot stayed leaked after abrupt client disconnect");
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut c2 = SecureStream::connect(TcpStream::connect(addr).unwrap(), Some(expected)).unwrap();
    c2.write_all(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();
    c2.flush().unwrap();
    let mut resp = Vec::new();
    let _ = c2.read_to_end(&mut resp);
    assert!(std::str::from_utf8(&resp).unwrap().starts_with("HTTP/1.1 200"));
}
