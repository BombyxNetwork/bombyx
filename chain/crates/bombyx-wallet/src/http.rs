use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bombyx_channel::svc::SecureStream;
use bombyx_crypto::Address;
use bombyx_tx::ChainId;

use crate::Result;
use crate::service::Request;

pub const HDR_TIME: &str = "x-bombyx-time";
pub const HDR_NONCE: &str = "x-bombyx-nonce";
pub const HDR_AUTH: &str = "x-bombyx-auth";

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub(crate) const MAX_RESPONSE: u64 = 64 << 20;
const MAX_HEAD: usize = 16 << 10;

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    pub fn ok(self) -> Result<Vec<u8>> {
        if (200..300).contains(&self.status) {
            Ok(self.body)
        } else {
            let msg = String::from_utf8_lossy(&self.body);
            Err(format!("server {}: {}", self.status, msg.trim().trim_start_matches("err ")))
        }
    }
    pub fn text(self) -> Result<String> {
        String::from_utf8(self.ok()?).map_err(|_| "server reply is not utf-8".into())
    }
    pub fn json(self) -> Result<serde_json::Value> {
        serde_json::from_slice(&self.ok()?).map_err(|e| format!("server json: {e}"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Secure { addr: SocketAddr, expect: Option<Address> },
    Plain(SocketAddr),
}

pub const PLAIN_PREFIX: &str = "plain://";

impl Endpoint {
    pub fn addr(&self) -> SocketAddr {
        match self {
            Self::Secure { addr, .. } | Self::Plain(addr) => *addr,
        }
    }
    pub fn expecting(self, service: Address) -> Self {
        match self {
            Self::Secure { addr, .. } => Self::Secure { addr, expect: Some(service) },
            p @ Self::Plain(_) => p,
        }
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(addr: SocketAddr) -> Self {
        Self::Secure { addr, expect: None }
    }
}

pub fn resolve(hostport: &str) -> Result<SocketAddr> {
    if let Ok(a) = hostport.parse::<SocketAddr>() {
        return Ok(a);
    }
    let all: Vec<SocketAddr> = hostport.to_socket_addrs().map_err(|e| format!("{hostport:?}: {e}"))?.collect();
    all.iter()
        .find(|a| a.is_ipv4())
        .or(all.first())
        .copied()
        .ok_or_else(|| format!("{hostport:?}: the name has no addresses"))
}

impl std::str::FromStr for Endpoint {
    type Err = String;
    fn from_str(s: &str) -> Result<Self> {
        let parse = |a: &str| resolve(a).map_err(|e| format!("endpoint {e}"));
        if let Some(a) = s.strip_prefix(PLAIN_PREFIX) {
            return Ok(Self::Plain(parse(a)?));
        }
        // Support explicit identity pinning via `<64-hex-address>@<host:port>`.
        if let Some((id_hex, hostport)) = s.split_once('@') {
            let expect = crate::parse_address_hex(id_hex).map_err(|e| format!("endpoint identity {e}"))?;
            return Ok(Self::Secure { addr: parse(hostport)?, expect: Some(expect) });
        }
        Ok(parse(s)?.into())
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Secure { addr, expect: Some(a) } => write!(f, "{}@{addr}", a.0),
            Self::Secure { addr, expect: None } => write!(f, "{addr}"),
            Self::Plain(addr) => write!(f, "{PLAIN_PREFIX}{addr}"),
        }
    }
}

pub fn http_peer(
    ep: impl Into<Endpoint>,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<(Response, Option<Address>)> {
    let ep = ep.into();
    let addr = ep.addr();
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| format!("connect {addr}: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(120))).map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(Duration::from_secs(120))).map_err(|e| e.to_string())?;
    match ep {
        Endpoint::Plain(_) => Ok((exchange(tcp, addr, method, path, headers, body)?, None)),
        Endpoint::Secure { expect, .. } => {
            let mut s = SecureStream::connect(tcp, expect).map_err(|e| format!("secure channel {addr}: {e}"))?;
            let peer = s.peer;
            let r = exchange(&mut s, addr, method, path, headers, body)?;
            let _ = s.close();
            Ok((r, Some(peer)))
        }
    }
}

pub fn http(ep: impl Into<Endpoint>, method: &str, path: &str, headers: &[(&str, String)], body: &[u8]) -> Result<Response> {
    http_peer(ep, method, path, headers, body).map(|(r, _)| r)
}

fn exchange(mut s: impl Read + Write, addr: SocketAddr, method: &str, path: &str, headers: &[(&str, String)], body: &[u8]) -> Result<Response> {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).and_then(|()| s.write_all(body)).and_then(|()| s.flush()).map_err(|e| format!("send: {e}"))?;
    receive(s)
}

fn receive(s: impl Read) -> Result<Response> {
    let mut raw = Vec::new();
    let read = s.take(MAX_RESPONSE + 1).read_to_end(&mut raw);
    if raw.len() as u64 > MAX_RESPONSE {
        return Err("server response too large".into());
    }
    match read {
        Ok(_) => parse_response(&raw, true),
        Err(e) => parse_response(&raw, false).map_err(|_| format!("receive: {e}")),
    }
}

fn parse_response(raw: &[u8], eof: bool) -> Result<Response> {
    let end = raw.windows(4).take(MAX_HEAD).position(|w| w == b"\r\n\r\n").ok_or("bad http response head")?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| "bad http response head")?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("bad http status line")?;
    let (mut chunked, mut len) = (false, None);
    for l in lines {
        let (k, v) = l.split_once(':').ok_or("bad http header")?;
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        if k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked") {
            chunked = true;
        } else if k == "content-length" {
            len = Some(v.parse::<usize>().map_err(|_| "bad content-length")?);
        }
    }
    let rest = &raw[end + 4..];
    let body = if chunked {
        dechunk(rest)?
    } else if let Some(n) = len {
        rest.get(..n).ok_or("truncated http body")?.to_vec()
    } else if eof {
        rest.to_vec()
    } else {
        return Err("unframed http body without a clean close".into());
    };
    Ok(Response { status, body })
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = b.windows(2).position(|w| w == b"\r\n").ok_or("bad chunk")?;
        let size_s = std::str::from_utf8(&b[..nl]).map_err(|_| "bad chunk")?;
        let size = usize::from_str_radix(size_s.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "bad chunk size")?;
        b = &b[nl + 2..];
        if size == 0 {
            return Ok(out);
        }
        let data = b.get(..size).ok_or("truncated chunk")?;
        out.extend_from_slice(data);
        b = b.get(size + 2..).ok_or("truncated chunk")?;
    }
}

pub struct Client {
    pub addr: Endpoint,
    pub chain: ChainId,
    pub service: Address,
    pub signer: crate::signer::Signer,
}

impl Client {
    pub fn call(&self, method: &str, path: &str, body: &[u8]) -> Result<Response> {
        let time = now();
        let mut n = [0u8; 8];
        getrandom::fill(&mut n).map_err(|e| format!("random nonce: {e}"))?;
        let nonce = u64::from_le_bytes(n);
        let r = Request { method, path, body, time, nonce };
        let auth = self.signer.sign_request(&self.chain, &self.service, &r)?;
        let hdrs = [(HDR_TIME, time.to_string()), (HDR_NONCE, nonce.to_string()), (HDR_AUTH, hex::encode(auth.to_bytes()))];
        http(self.addr.expecting(self.service), method, path, &hdrs, body)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_accept_names() {
        let local: SocketAddr = "127.0.0.1:18470".parse().unwrap();
        assert_eq!(resolve("127.0.0.1:18470").unwrap(), local);
        assert_eq!(resolve("localhost:18470").unwrap(), local);
        assert_eq!("localhost:18470".parse::<Endpoint>().unwrap(), Endpoint::from(local));
        assert_eq!("plain://localhost:18470".parse::<Endpoint>().unwrap(), Endpoint::Plain(local));
        assert_eq!(resolve("[::1]:5").unwrap(), "[::1]:5".parse::<SocketAddr>().unwrap());
        for bad in ["localhost", "name.invalid:1", "plain://", ":1"] {
            assert!(bad.parse::<Endpoint>().is_err(), "{bad}");
        }
        let svc = Address(bombyx_primitives::Hash32([0x5a; 32]));
        let pinned = format!("{}@127.0.0.1:18470", hex::encode(svc.0.as_bytes())).parse::<Endpoint>().unwrap();
        assert_eq!(pinned, Endpoint::Secure { addr: local, expect: Some(svc) });
        assert!("nothex@127.0.0.1:18470".parse::<Endpoint>().is_err());
    }

    #[test]
    fn parses_length_and_chunked_bodies() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nabcXX", true).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"abc"[..]));
        let r = parse_response(b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\na\r\n0123456789\r\n0\r\n\r\n", true).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (404, &b"abc0123456789"[..]));
        assert!(parse_response(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nabc", true).is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab", true).is_err());
        assert!(parse_response(b"garbage", true).is_err());
        assert_eq!(parse_response(b"HTTP/1.1 200 OK\r\n\r\nabc", true).unwrap().body, b"abc");
    }

    struct ThenReset<'a>(&'a [u8]);
    impl Read for ThenReset<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(std::io::ErrorKind::ConnectionReset.into());
            }
            let n = buf.len().min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn reset_after_complete_response_is_not_an_error() {
        let r = receive(ThenReset(b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n\r\n")).unwrap();
        assert_eq!((r.status, r.body.len()), (401, 0));
        let r = receive(ThenReset(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")).unwrap();
        assert_eq!(r.body, b"ok");
        for raw in [&b""[..], b"HTTP/1.1 200 OK\r\ncontent-le", b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n", b"HTTP/1.1 200 OK\r\n\r\nabc"] {
            let e = receive(ThenReset(raw)).err().unwrap();
            assert!(e.starts_with("receive: "), "{e}");
        }
    }
}
