use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use bombyx_wallet::Result;
use bombyx_wallet::rpc::{Rpc, info};
use serde_json::{Map, Value, json};

pub const MAX_TOOLS: usize = 8;
pub const MAX_CALLS: usize = 16;
pub const MAX_PATHS: usize = 32;
pub const MAX_REPO: usize = 512;
pub const MAX_PATH: usize = 512;
pub const CHAIN_TRIES: usize = 3;
pub const GIT_TIMEOUT: Duration = Duration::from_secs(120);
pub const MAX_SELECT_ROWS: usize = 1024;
pub const MAX_SELECT_PATH: usize = 8;
pub const MAX_SELECT_FIELDS: usize = 8;

pub const CHAIN_METHODS: [&str; 11] = [
    "getblockhash",
    "getblock",
    "getblockheader",
    "gettx",
    "getutxos",
    "getaddresstxs",
    "getorder",
    "getordersof",
    "getaccount",
    "getreceipts",
    "validateaddress",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tool {
    Chain { calls: Vec<(String, Value)> },
    Code { repo: String, commit: String, paths: Vec<String>, diff_from: Option<String> },
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChainPin {
    pub height: u64,
    pub tip: String,
    pub results: Vec<Value>,
}

pub trait Fetch {
    fn chain(&self, calls: &[(String, Value)]) -> Result<ChainPin>;
    fn files(&self, repo: &str, commit: &str, paths: &[String]) -> Result<Vec<String>>;
    fn diff(&self, repo: &str, from: &str, commit: &str, paths: &[String]) -> Result<String>;
}

pub fn canonical(v: &Value) -> Result<String> {
    let mut out = String::new();
    write_canonical(v, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, out: &mut String) -> Result<()> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(format!("tool data: non-integer number {n} is not allowed"));
            }
        }
        Value::String(s) => write_str(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let sorted: BTreeMap<&[u8], (&String, &Value)> = m.iter().map(|(k, x)| (k.as_bytes(), (k, x))).collect();
            out.push('{');
            for (i, (k, x)) in sorted.values().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                write_canonical(x, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn exact_keys(o: &Map<String, Value>, required: &[&str], optional: &[&str], what: &str) -> Result<()> {
    for k in o.keys() {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            return Err(format!("{what}: unknown key {k:?}"));
        }
    }
    for k in required {
        if !o.contains_key(*k) {
            return Err(format!("{what}: missing key {k:?}"));
        }
    }
    Ok(())
}

fn is_commit(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_forbidden_ip(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(a) => {
            let o = a.octets();
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_broadcast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || o[0] >= 240
        }
        std::net::IpAddr::V6(a) => {
            let s = a.segments();
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
        }
    }
}

fn repo_host_port(url: &str) -> Result<(&str, u16)> {
    let rest = url.strip_prefix("https://").ok_or("code: repo must start with https://")?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("code: repo URL must not contain credentials or an empty host".into());
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']').ok_or("code: malformed IPv6 host in repo URL")?;
        let port = match tail {
            "" => 443,
            t => t.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()).ok_or("code: invalid port in repo URL")?,
        };
        Ok((host, port))
    } else if let Some((host, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| "code: invalid port in repo URL")?;
        Ok((host, port))
    } else {
        Ok((authority, 443))
    }
}

fn check_repo(s: &str) -> Result<()> {
    if !s.starts_with("https://") || s.len() > MAX_REPO || !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!("code: repo must be an https:// URL of at most {MAX_REPO} visible ASCII characters"));
    }
    let (host, _) = repo_host_port(s)?;
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") {
        return Err("code: repo host must be a public address".into());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>()
        && is_forbidden_ip(ip)
    {
        return Err("code: repo host must be a public address".into());
    }
    Ok(())
}

fn check_repo_public(s: &str) -> Result<(String, u16, Vec<std::net::SocketAddr>)> {
    use std::net::ToSocketAddrs;
    check_repo(s)?;
    let (host, port) = repo_host_port(s)?;
    let addrs = (host, port).to_socket_addrs().map_err(|_| "code: failed to resolve repo host".to_string())?;
    let mut pinned = Vec::new();
    for sa in addrs {
        if is_forbidden_ip(sa.ip()) {
            return Err("code: repo host resolves to a non-public IP address".into());
        }
        pinned.push(sa);
    }
    if pinned.is_empty() {
        return Err("code: repo host did not resolve".into());
    }
    Ok((host.to_string(), port, pinned))
}

/// Ephemeral loopback HTTP CONNECT proxy that forwards only to pre-validated public SocketAddrs,
/// preventing DNS rebinding TOCTOU between `check_repo_public` and libcurl inside `git fetch`.
struct PinnedConnectProxy {
    addr: std::net::SocketAddr,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl PinnedConnectProxy {
    fn start(expected_host: String, expected_port: u16, targets: Vec<std::net::SocketAddr>) -> Result<Self> {
        use std::io::{BufRead, BufReader, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("code proxy bind: {e}"))?;
        let addr = listener.local_addr().map_err(|e| format!("code proxy addr: {e}"))?;
        let _ = listener.set_nonblocking(true);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let expected_auth = format!("{expected_host}:{expected_port}").to_ascii_lowercase();
        let expected_bracketed = format!("[{expected_host}]:{expected_port}").to_ascii_lowercase();
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((mut client, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                let _ = client.set_nonblocking(false);
                let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = client.set_write_timeout(Some(Duration::from_secs(30)));
                let mut reader = BufReader::new(match client.try_clone() {
                    Ok(c) => c,
                    Err(_) => continue,
                });
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("").to_ascii_lowercase();
                if !method.eq_ignore_ascii_case("CONNECT") || (target != expected_auth && target != expected_bracketed) {
                    let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
                    continue;
                }
                loop {
                    let mut hdr = String::new();
                    let n = reader.read_line(&mut hdr).unwrap_or(0);
                    if n == 0 || hdr == "\r\n" || hdr == "\n" {
                        break;
                    }
                }
                let mut upstream = None;
                for &sa in &targets {
                    if let Ok(s) = TcpStream::connect_timeout(&sa, Duration::from_secs(10)) {
                        upstream = Some(s);
                        break;
                    }
                }
                let Some(mut up) = upstream else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
                    continue;
                };
                let _ = up.set_read_timeout(Some(Duration::from_secs(60)));
                let _ = up.set_write_timeout(Some(Duration::from_secs(60)));
                if client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() {
                    continue;
                }
                let Ok(mut up_r) = up.try_clone() else { continue };
                let Ok(mut cl_w) = client.try_clone() else { continue };
                let t1 = std::thread::spawn(move || {
                    let _ = std::io::copy(&mut reader, &mut up);
                    let _ = up.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut up_r, &mut cl_w);
                let _ = cl_w.shutdown(std::net::Shutdown::Write);
                let _ = t1.join();
            }
        });
        Ok(Self { addr, stop, handle: Some(handle) })
    }
}

impl Drop for PinnedConnectProxy {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn check_path(p: &str) -> Result<()> {
    let ok = !p.is_empty()
        && p.len() <= MAX_PATH
        && p.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b'\\')
        && !p.starts_with('/')
        && p.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..");
    if !ok {
        return Err(format!("code: bad path {p:?} (relative, no empty/./.. segments, printable ASCII without \\)"));
    }
    Ok(())
}

pub fn parse_tool(v: &Value) -> Result<Tool> {
    let o = v.as_object().ok_or("bombyx_tools: each tool must be an object")?;
    match o.get("tool").and_then(Value::as_str) {
        Some("chain") => {
            exact_keys(o, &["tool", "calls"], &[], "chain")?;
            let calls = o["calls"].as_array().ok_or("chain: calls must be an array")?;
            if calls.is_empty() || calls.len() > MAX_CALLS {
                return Err(format!("chain: calls must have 1..={MAX_CALLS} entries"));
            }
            let calls = calls
                .iter()
                .map(|c| {
                    let c = c.as_object().ok_or("chain: each call must be an object")?;
                    exact_keys(c, &["method", "params"], &[], "chain call")?;
                    let m = c["method"].as_str().ok_or("chain: method must be a string")?;
                    if !CHAIN_METHODS.contains(&m) {
                        return Err(format!("chain: method {m:?} is not an allowed read-only method"));
                    }
                    let p = &c["params"];
                    if !p.is_object() && !p.is_array() {
                        return Err("chain: params must be an object or array".into());
                    }
                    Ok((m.to_string(), p.clone()))
                })
                .collect::<Result<_>>()?;
            Ok(Tool::Chain { calls })
        }
        Some("code") => {
            exact_keys(o, &["tool", "repo", "commit", "paths"], &["diff_from"], "code")?;
            let repo = o["repo"].as_str().ok_or("code: repo must be a string")?;
            check_repo(repo)?;
            let commit = o["commit"].as_str().filter(|c| is_commit(c)).ok_or("code: commit must be 40 or 64 lowercase hex digits")?;
            let diff_from = match o.get("diff_from") {
                None => None,
                Some(d) => Some(d.as_str().filter(|c| is_commit(c)).ok_or("code: diff_from must be 40 or 64 lowercase hex digits")?.to_string()),
            };
            if diff_from.as_ref().is_some_and(|d| d.len() != commit.len()) {
                return Err("code: diff_from and commit must use the same hash length".into());
            }
            let paths = o["paths"].as_array().ok_or("code: paths must be an array")?;
            if paths.is_empty() || paths.len() > MAX_PATHS {
                return Err(format!("code: paths must have 1..={MAX_PATHS} entries"));
            }
            let paths = paths
                .iter()
                .map(|p| {
                    let p = p.as_str().ok_or("code: each path must be a string")?;
                    check_path(p)?;
                    Ok(p.to_string())
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(Tool::Code { repo: repo.into(), commit: commit.into(), paths, diff_from })
        }
        _ => Err("bombyx_tools: tool must be \"chain\" or \"code\"".into()),
    }
}

pub fn render(t: &Tool, f: &dyn Fetch) -> Result<String> {
    render_pinned(t, f).map(|(text, _)| text)
}

fn render_pinned(t: &Tool, f: &dyn Fetch) -> Result<(String, Vec<Value>)> {
    match t {
        Tool::Chain { calls } => {
            let pin = f.chain(calls)?;
            if pin.results.len() != calls.len() {
                return Err("chain: fetcher returned the wrong number of results".into());
            }
            let rendered: Vec<Value> =
                calls.iter().zip(&pin.results).map(|((m, p), r)| json!({ "method": m, "params": p, "result": r })).collect();
            let text = format!("[tool: chain @ height {} block {}]\n{}", pin.height, pin.tip, canonical(&json!({ "calls": rendered }))?);
            Ok((text, pin.results))
        }
        _ => render_code(t, f).map(|text| (text, Vec::new())),
    }
}

fn render_code(t: &Tool, f: &dyn Fetch) -> Result<String> {
    match t {
        Tool::Chain { .. } => Err("internal: not a code tool".into()),
        Tool::Code { repo, commit, paths, diff_from: None } => {
            let contents = f.files(repo, commit, paths)?;
            if contents.len() != paths.len() {
                return Err("code: fetcher returned the wrong number of files".into());
            }
            let files: Vec<Value> = paths.iter().zip(contents).map(|(p, c)| json!({ "path": p, "content": c })).collect();
            Ok(format!("[tool: code @ {repo} {commit}]\n{}", canonical(&json!({ "files": files }))?))
        }
        Tool::Code { repo, commit, paths, diff_from: Some(from) } => {
            let d = f.diff(repo, from, commit, paths)?;
            Ok(format!("[tool: code @ {repo} {from}..{commit}]\n{}", canonical(&json!({ "diff": d }))?))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SelectSpec {
    tool: usize,
    call: usize,
    path: Vec<String>,
    sum: Vec<String>,
    pick: Vec<String>,
}

fn names(v: &Value, min: usize, max: usize, what: &str) -> Result<Vec<String>> {
    let a = v.as_array().filter(|a| (min..=max).contains(&a.len()));
    let a = a.ok_or_else(|| format!("bombyx_select: {what} must be an array of {min}..={max} strings"))?;
    let out = a.iter().map(|x| x.as_str().map(str::to_string)).collect::<Option<Vec<_>>>();
    out.ok_or_else(|| format!("bombyx_select: {what} must be an array of {min}..={max} strings"))
}

fn fields(o: &Map<String, Value>, key: &str) -> Result<Vec<String>> {
    let Some(v) = o.get(key) else { return Ok(Vec::new()) };
    let out = names(v, 1, MAX_SELECT_FIELDS, key)?;
    if out.iter().collect::<HashSet<_>>().len() != out.len() {
        return Err(format!("bombyx_select: {key} has a repeated name"));
    }
    Ok(out)
}

fn parse_select(v: &Value, tools: &[Tool]) -> Result<SelectSpec> {
    let o = v.as_object().ok_or("bombyx_select must be an object")?;
    exact_keys(o, &["tool", "call", "path"], &["sum", "pick"], "bombyx_select")?;
    let index = |k: &str| o[k].as_u64().and_then(|n| usize::try_from(n).ok()).ok_or_else(|| format!("bombyx_select: {k} must be a non-negative integer"));
    let (tool, call) = (index("tool")?, index("call")?);
    match tools.get(tool) {
        Some(Tool::Chain { calls }) if call < calls.len() => {}
        Some(Tool::Chain { .. }) => return Err("bombyx_select: call is out of range".into()),
        _ => return Err("bombyx_select: tool must be the index of a chain tool".into()),
    }
    let path = names(&o["path"], 0, MAX_SELECT_PATH, "path")?;
    Ok(SelectSpec { tool, call, path, sum: fields(o, "sum")?, pick: fields(o, "pick")? })
}

fn amount(v: &Value) -> Option<u64> {
    let digits = |s: &&str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (*s == "0" || !s.starts_with('0'));
    v.as_u64().or_else(|| v.as_str().filter(digits).and_then(|s| s.parse().ok()))
}

fn select_rows(s: &SelectSpec, result: &Value) -> Result<Value> {
    let mut at = result;
    for k in &s.path {
        at = at.as_object().and_then(|o| o.get(k)).ok_or_else(|| format!("bombyx_select: the result has no key {k:?} on the path"))?;
    }
    let a = at.as_array().filter(|a| a.len() <= MAX_SELECT_ROWS);
    let a = a.ok_or_else(|| format!("bombyx_select: the path must lead to an array of at most {MAX_SELECT_ROWS} objects"))?;
    let mut total = vec![0u64; s.sum.len()];
    let mut rows = Vec::with_capacity(a.len());
    for (i, x) in a.iter().enumerate() {
        let o = x.as_object().ok_or_else(|| format!("bombyx_select: row {i} is not an object"))?;
        let mut row = Map::new();
        for (k, t) in s.sum.iter().zip(&mut total) {
            let n = o.get(k).and_then(amount).ok_or_else(|| format!("bombyx_select: row {i} has no unsigned integer {k:?}"))?;
            *t = t.checked_add(n).ok_or_else(|| format!("bombyx_select: the total of {k:?} overflows"))?;
            row.insert(k.clone(), o[k].clone());
        }
        for k in &s.pick {
            row.insert(k.clone(), o.get(k).ok_or_else(|| format!("bombyx_select: row {i} has no key {k:?}"))?.clone());
        }
        rows.push(Value::Object(row));
    }
    Ok(json!({ "pick": s.pick, "rows": rows, "sum": s.sum }))
}

fn select_format(n: usize) -> Value {
    let rows = json!({ "items": { "maximum": n.saturating_sub(1), "minimum": 0, "type": "integer" }, "maxItems": n, "type": "array" });
    let schema = json!({ "additionalProperties": false, "properties": { "rows": rows }, "required": ["rows"], "type": "object" });
    json!({ "json_schema": { "name": "bombyx_select", "schema": schema, "strict": true }, "type": "json_schema" })
}

#[derive(Clone, Debug, PartialEq)]
pub struct Expanded {
    pub line: String,
    pub select: Option<Value>,
}

pub fn expand_line(line: &str, f: &dyn Fetch) -> Result<Option<String>> {
    expand_request(line, f).map(|e| e.map(|e| e.line))
}

pub fn expand_request(line: &str, f: &dyn Fetch) -> Result<Option<Expanded>> {
    let mut v: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
    let Some(body) = v.get_mut("body").and_then(Value::as_object_mut) else {
        return Ok(None);
    };
    let select = body.remove("bombyx_select");
    let Some(tools) = body.remove("bombyx_tools") else {
        return match select {
            Some(_) => Err("bombyx_select requires bombyx_tools".into()),
            None => Ok(None),
        };
    };
    let tools = tools.as_array().ok_or("bombyx_tools must be an array")?;
    if tools.is_empty() || tools.len() > MAX_TOOLS {
        return Err(format!("bombyx_tools must have 1..={MAX_TOOLS} entries"));
    }
    let tools = tools.iter().map(parse_tool).collect::<Result<Vec<_>>>()?;
    let spec = select.as_ref().map(|s| parse_select(s, &tools)).transpose()?;
    if spec.is_some() && body.contains_key("response_format") {
        return Err("bombyx_select: the line must not set response_format".into());
    }
    let msgs = body.get_mut("messages").and_then(Value::as_array_mut).ok_or("bombyx_tools: messages must be an array")?;
    let last_user = msgs
        .iter_mut()
        .rev()
        .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        .ok_or("bombyx_tools: the request has no user message")?;
    let content = last_user.get_mut("content").ok_or("bombyx_tools: user message has no content")?;
    let mut text = content.as_str().ok_or("bombyx_tools: user message content must be a string")?.to_string();
    let mut picked = None;
    for (i, t) in tools.iter().enumerate() {
        let (block, results) = render_pinned(t, f)?;
        if let Some(s) = spec.as_ref().filter(|s| s.tool == i) {
            picked = Some(select_rows(s, results.get(s.call).ok_or("internal: missing call result")?)?);
        }
        text.push_str("\n\n");
        text.push_str(&block);
    }
    let mut format = None;
    if let (Some(s), Some(p)) = (&spec, &picked) {
        let n = p["rows"].as_array().map_or(0, Vec::len);
        text.push_str(&format!(
            "\n\n[select: tool {} call {} path {}] Answer {{\"rows\":[...]}} with the zero-based positions of the matching entries.",
            s.tool,
            s.call,
            canonical(&json!(s.path))?
        ));
        format = Some(select_format(n));
    }
    *content = Value::String(text);
    if let Some(fmt) = format {
        body.insert("response_format".into(), fmt);
    }
    Ok(Some(Expanded { line: canonical(&v)?, select: picked }))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExpandedFile {
    pub data: Vec<u8>,
    pub selects: Map<String, Value>,
}

pub fn expand<F: Fetch>(data: &[u8], make: impl FnOnce() -> Result<F>) -> Result<ExpandedFile> {
    let text = std::str::from_utf8(data).map_err(|_| "file is not UTF-8")?;
    let mut make = Some(make);
    let mut fetcher: Option<F> = None;
    let mut out = ExpandedFile { data: Vec::with_capacity(data.len()), selects: Map::new() };
    for (i, line) in text.split_terminator('\n').enumerate() {
        let probe: Value = serde_json::from_str(line).map_err(|e| format!("line {}: {e}", i + 1))?;
        let body = probe.get("body");
        if body.and_then(|b| b.get("bombyx_tools")).is_none() {
            if body.and_then(|b| b.get("bombyx_select")).is_some() {
                return Err(format!("line {}: bombyx_select requires bombyx_tools", i + 1));
            }
            out.data.extend_from_slice(line.as_bytes());
        } else {
            if fetcher.is_none() {
                let m = make.take().ok_or("internal: fetcher factory used twice")?;
                fetcher = Some(m()?);
            }
            let f = fetcher.as_ref().ok_or("internal: no fetcher")?;
            let e = expand_request(line, f).map_err(|e| format!("line {}: {e}", i + 1))?.ok_or("internal: tools vanished")?;
            if let Some(sel) = e.select {
                let id = probe.get("custom_id").and_then(Value::as_str).ok_or_else(|| format!("line {}: custom_id must be a string", i + 1))?;
                out.selects.insert(id.to_string(), sel);
            }
            out.data.extend_from_slice(e.line.as_bytes());
        }
        out.data.push(b'\n');
    }
    Ok(out)
}

fn tally(sel: &Value, content: &str) -> Result<Value> {
    let rows = sel["rows"].as_array().ok_or("internal: stored selection has no rows")?;
    let answer: Value = serde_json::from_str(content).map_err(|_| "the answer is not JSON")?;
    let chosen = answer.as_object().filter(|o| o.len() == 1).and_then(|o| o.get("rows")).and_then(Value::as_array);
    let chosen = chosen.ok_or("the answer must be {\"rows\":[...]}")?;
    let mut idx = chosen
        .iter()
        .map(|x| x.as_u64().and_then(|n| usize::try_from(n).ok()).filter(|&n| n < rows.len()))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| format!("rows must be integers below {}", rows.len()))?;
    idx.sort_unstable();
    if idx.windows(2).any(|w| w[0] == w[1]) {
        return Err("rows must be distinct".into());
    }
    let mut sum = Map::new();
    for k in sel["sum"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        let t = idx.iter().try_fold(0u64, |t, &i| rows[i].get(k).and_then(amount).and_then(|n| t.checked_add(n)));
        sum.insert(k.into(), json!(t.ok_or("internal: stored selection is inconsistent")?));
    }
    let mut pick = Map::new();
    for k in sel["pick"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        pick.insert(k.into(), Value::Array(idx.iter().map(|&i| rows[i].get(k).cloned().unwrap_or(Value::Null)).collect()));
    }
    Ok(json!({ "count": idx.len(), "pick": pick, "rows": idx, "sum": sum }))
}

pub fn annotate(line: &[u8], selects: &Map<String, Value>) -> Result<Vec<u8>> {
    let mut v: Value = serde_json::from_slice(line).map_err(|e| e.to_string())?;
    let sel = v.get("custom_id").and_then(Value::as_str).and_then(|id| selects.get(id));
    let Some(sel) = sel.filter(|_| v["error"].is_null() && v["response"]["status_code"] == 200) else {
        return Ok(line.to_vec());
    };
    let content = v["response"]["body"]["choices"][0]["message"]["content"].as_str();
    let out = content.ok_or_else(|| "the answer has no content".to_string()).and_then(|c| tally(sel, c));
    let out = out.unwrap_or_else(|e| json!({ "error": e }));
    v.as_object_mut().ok_or("result line must be an object")?.insert("bombyx_select".into(), out);
    serde_json::to_vec(&v).map_err(|e| e.to_string())
}

pub struct Live {
    rpc: Rpc,
    work: PathBuf,
    protocol: &'static str,
    fetched: std::cell::RefCell<HashSet<String>>,
}

impl Live {
    pub fn new(rpc: Rpc, parent: &Path) -> Result<Self> {
        Self::with_protocol(rpc, parent, "https")
    }

    pub fn with_protocol(rpc: Rpc, parent: &Path, protocol: &'static str) -> Result<Self> {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).map_err(|e| format!("random: {e}"))?;
        let work = parent.join(format!("tools-{}", hex::encode(r)));
        std::fs::create_dir_all(&work).map_err(|e| format!("tools work dir: {e}"))?;
        Ok(Self { rpc, work, protocol, fetched: Default::default() })
    }

    fn repo(&self, commit: &str) -> Result<PathBuf> {
        let (name, format) = if commit.len() == 64 { ("sha256", "sha256") } else { ("sha1", "sha1") };
        let dir = self.work.join(name);
        if !dir.exists() {
            std::fs::create_dir_all(&dir).map_err(|e| format!("tools work dir: {e}"))?;
            git(&dir, &["init", "-q", "--bare", &format!("--object-format={format}")], self.protocol, usize::MAX)?;
        }
        Ok(dir)
    }

    fn fetch_commit(&self, repo: &str, commit: &str) -> Result<PathBuf> {
        let dir = self.repo(commit)?;
        let key = format!("{repo} {commit}");
        if !self.fetched.borrow().contains(&key) {
            let _proxy;
            let proxy_cfg;
            let mut args: Vec<&str> = vec!["-c", "http.followRedirects=false"];
            if self.protocol == "https" {
                let (host, port, pinned) = check_repo_public(repo)?;
                let p = PinnedConnectProxy::start(host, port, pinned)?;
                proxy_cfg = format!("http.proxy=http://{}", p.addr);
                _proxy = Some(p);
                args.push("-c");
                args.push(&proxy_cfg);
            }
            args.extend(["fetch", "-q", "--depth=1", "--no-tags", "--", repo, commit]);
            git(&dir, &args, self.protocol, usize::MAX)?;
            let got = git(&dir, &["rev-parse", "--verify", "FETCH_HEAD^{commit}"], self.protocol, 1024)?;
            if String::from_utf8_lossy(&got).trim() != commit {
                return Err(format!("code: {repo} returned a different commit than {commit}"));
            }
            self.fetched.borrow_mut().insert(key);
        }
        Ok(dir)
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

const MAX_OUTPUT: usize = 64 << 20;

fn utf8(b: Vec<u8>, what: &str) -> Result<String> {
    String::from_utf8(b).map_err(|_| format!("code: {what} is not UTF-8"))
}

impl Fetch for Live {
    fn chain(&self, calls: &[(String, Value)]) -> Result<ChainPin> {
        for _ in 0..CHAIN_TRIES {
            let before = info(&self.rpc)?;
            let results = calls.iter().map(|(m, p)| self.rpc.call(m, p.clone()).map_err(|e| format!("chain {m}: {e}"))).collect::<Result<Vec<_>>>()?;
            let after = info(&self.rpc)?;
            if before.tip == after.tip {
                return Ok(ChainPin { height: before.height, tip: before.tip.to_string(), results });
            }
        }
        Err(format!("chain: tip kept moving during {CHAIN_TRIES} attempts; retry the upload"))
    }

    fn files(&self, repo: &str, commit: &str, paths: &[String]) -> Result<Vec<String>> {
        let dir = self.fetch_commit(repo, commit)?;
        paths
            .iter()
            .map(|p| utf8(git(&dir, &["cat-file", "blob", &format!("{commit}:{p}")], self.protocol, MAX_OUTPUT)?, p))
            .collect()
    }

    fn diff(&self, repo: &str, from: &str, commit: &str, paths: &[String]) -> Result<String> {
        self.fetch_commit(repo, from)?;
        let dir = self.fetch_commit(repo, commit)?;
        let mut args = vec!["diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--full-index", from, commit, "--"];
        args.extend(paths.iter().map(String::as_str));
        utf8(git(&dir, &args, self.protocol, MAX_OUTPUT)?, "diff")
    }
}

const MAX_GIT_WORK_BYTES: u64 = 64 << 20;

fn dir_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(rd) = std::fs::read_dir(path) else { return 0 };
    for ent in rd.flatten() {
        let Ok(meta) = ent.metadata() else { continue };
        if meta.is_dir() {
            total = total.saturating_add(dir_bytes(&ent.path()));
        } else {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn git(dir: &Path, args: &[&str], protocol: &str, max_out: usize) -> Result<Vec<u8>> {
    let out_path = dir.join(".tool-out");
    let err_path = dir.join(".tool-err");
    let file = |p: &Path| File::create(p).map_err(|e| format!("git: {e}"));
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(dir).args(args).env_clear();
    for k in ["PATH", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "SYSTEMROOT"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", protocol)
        .stdin(Stdio::null())
        .stdout(file(&out_path)?)
        .stderr(file(&err_path)?);
    let mut child = cmd.spawn().map_err(|e| format!("git: cannot run git: {e}"))?;
    let start = Instant::now();
    let mut ticks = 0u32;
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| format!("git: {e}"))? {
            break s;
        }
        if start.elapsed() > GIT_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("git {}: timed out after {}s", args[0], GIT_TIMEOUT.as_secs()));
        }
        ticks = ticks.wrapping_add(1);
        if ticks.is_multiple_of(10) && dir_bytes(dir) > MAX_GIT_WORK_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("git: repository data exceeds {MAX_GIT_WORK_BYTES} bytes limit"));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if !status.success() {
        let sub = args.iter().copied().find(|a| !a.starts_with('-') && *a != "http.followRedirects=false").unwrap_or("command");
        return Err(format!("git {sub}: command failed"));
    }
    let len = std::fs::metadata(&out_path).map_err(|e| format!("git: {e}"))?.len();
    if len > max_out as u64 {
        return Err(format!("git {}: output larger than {max_out} bytes", args[0]));
    }
    std::fs::read(&out_path).map_err(|e| format!("git: {e}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    struct Mock;
    impl Fetch for Mock {
        fn chain(&self, calls: &[(String, Value)]) -> Result<ChainPin> {
            Ok(ChainPin { height: 7, tip: "ab".repeat(48), results: calls.iter().map(|(m, _)| json!({ "m": m })).collect() })
        }
        fn files(&self, _: &str, _: &str, paths: &[String]) -> Result<Vec<String>> {
            Ok(paths.iter().map(|p| format!("// {p}\n\"q\"\t\u{1}é")).collect())
        }
        fn diff(&self, _: &str, _: &str, _: &str, _: &[String]) -> Result<String> {
            Ok("diff --git a/x b/x\n".into())
        }
    }

    const C40: &str = "0123456789abcdef0123456789abcdef01234567";

    fn line(tools: Value) -> String {
        json!({"custom_id":"a","method":"POST","url":"/v1/chat/completions","body":{"model":"m","messages":[
            {"role":"user","content":"first"},{"role":"assistant","content":"ok"},{"role":"user","content":"ask"}],
            "bombyx_tools": tools}})
        .to_string()
    }

    #[test]
    fn canonical_sorts_escapes_and_rejects_floats() {
        let v: Value = serde_json::from_str(r#"{"b":1,"a":["x\"\\\n\u0001\u007f",-2,true,null],"é":{}}"#).unwrap();
        assert_eq!(canonical(&v).unwrap(), "{\"a\":[\"x\\\"\\\\\\n\\u0001\u{7f}\",-2,true,null],\"b\":1,\"é\":{}}");
        assert!(canonical(&json!({"x": 1.5})).unwrap_err().contains("non-integer"));
        assert_eq!(canonical(&json!(u64::MAX)).unwrap(), u64::MAX.to_string());
    }

    #[test]
    fn expands_into_last_user_message() {
        let l = line(json!([{"tool":"chain","calls":[{"method":"getutxos","params":{"address":"x"}}]},
                            {"tool":"code","repo":"https://h/r.git","commit":C40,"paths":["src/a.rs"]}]));
        let e = expand_line(&l, &Mock).unwrap().unwrap();
        let v: Value = serde_json::from_str(&e).unwrap();
        assert!(v["body"].get("bombyx_tools").is_none());
        assert_eq!(v["body"]["messages"][0]["content"], "first");
        let c = v["body"]["messages"][2]["content"].as_str().unwrap();
        let tip = "ab".repeat(48);
        assert_eq!(
            c,
            format!(
                "ask\n\n[tool: chain @ height 7 block {tip}]\n{{\"calls\":[{{\"method\":\"getutxos\",\"params\":{{\"address\":\"x\"}},\"result\":{{\"m\":\"getutxos\"}}}}]}}\
                 \n\n[tool: code @ https://h/r.git {C40}]\n{{\"files\":[{{\"content\":\"// src/a.rs\\n\\\"q\\\"\\t\\u0001é\",\"path\":\"src/a.rs\"}}]}}"
            )
        );
        assert_eq!(e, canonical(&v).unwrap());
        assert_eq!(expand_line(r#"{"body":{"z":1,"a":2}}"#, &Mock).unwrap(), None);
        let diff = line(json!([{"tool":"code","repo":"https://h/r","commit":C40,"diff_from":C40,"paths":["a"]}]));
        assert!(expand_line(&diff, &Mock).unwrap().unwrap().contains(&format!("[tool: code @ https://h/r {C40}..{C40}]\\n{{\\\"diff\\\"")));
    }

    #[test]
    fn rejects_bad_tools() {
        let bad = |t: Value| expand_line(&line(t), &Mock).unwrap_err();
        let code = |k: &str, v: Value| {
            let mut o = json!({"tool":"code","repo":"https://h/r","commit":C40,"paths":["a"]});
            o[k] = v;
            bad(json!([o]))
        };
        assert!(bad(json!([])).contains("1..=8"));
        assert!(bad(json!({})).contains("array"));
        assert!(bad(json!([{"tool":"shell"}])).contains("chain"));
        assert!(bad(json!([{"tool":"chain","calls":[{"method":"sendrawtx","params":[]}]}])).contains("read-only"));
        assert!(bad(json!([{"tool":"chain","calls":[{"method":"gettx","params":"x"}]}])).contains("params"));
        assert!(bad(json!([{"tool":"chain","calls":[{"method":"gettx"}]}])).contains("missing"));
        assert!(bad(json!([{"tool":"chain","calls":[],"x":1}])).contains("unknown"));
        assert!(code("repo", json!("file:///etc")).contains("https"));
        assert!(code("repo", json!("https://h/a b")).contains("https"));
        assert!(code("commit", json!("ABCDEF0123456789abcdef0123456789abcdef01")).contains("hex"));
        assert!(code("diff_from", json!("ab".repeat(32))).contains("same hash length"));
        for p in ["/etc/passwd", "a/../b", "a//b", "./a", "a\\b", ""] {
            assert!(code("paths", json!([p])).contains("bad path"), "{p}");
        }
        assert!(code("paths", json!([])).contains("1..=32"));
        let no_user = json!({"body":{"messages":[{"role":"system","content":"s"}],"bombyx_tools":[{"tool":"chain","calls":[{"method":"gettx","params":[]}]}]}});
        assert!(expand_line(&no_user.to_string(), &Mock).unwrap_err().contains("no user message"));
    }

    #[test]
    fn expand_only_builds_fetcher_when_needed() {
        let plain = b"{\"body\":{\"b\":1,\"a\":2}}\n".to_vec();
        let out = expand::<Mock>(&plain, || panic!("must not build a fetcher")).unwrap();
        assert_eq!(out.data, plain);
        let mixed = format!("{}\n{}\n", r#"{"body":{"b":1}}"#, line(json!([{"tool":"chain","calls":[{"method":"gettx","params":[]}]}])));
        let out = String::from_utf8(expand(mixed.as_bytes(), || Ok(Mock)).unwrap().data).unwrap();
        assert!(out.starts_with("{\"body\":{\"b\":1}}\n") && out.contains("[tool: chain @ height 7") && out.ends_with("}\n"));
    }

    struct Replay(std::cell::RefCell<std::collections::VecDeque<Value>>);
    impl Replay {
        fn next(&self) -> Value {
            self.0.borrow_mut().pop_front().unwrap()
        }
        fn strings(v: &Value) -> Vec<String> {
            v.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
        }
    }
    impl Fetch for Replay {
        fn chain(&self, _: &[(String, Value)]) -> Result<ChainPin> {
            let g = self.next();
            Ok(ChainPin { height: g["height"].as_u64().unwrap(), tip: g["tip"].as_str().unwrap().into(), results: g["results"].as_array().unwrap().clone() })
        }
        fn files(&self, _: &str, _: &str, _: &[String]) -> Result<Vec<String>> {
            Ok(Self::strings(&self.next()["files"]))
        }
        fn diff(&self, _: &str, _: &str, _: &str, _: &[String]) -> Result<String> {
            Ok(self.next()["diff"].as_str().unwrap().into())
        }
    }

    #[test]
    fn vectors_match_python_reference() {
        let v: Value = serde_json::from_str(include_str!("../tests/vectors/tools.json")).unwrap();
        let cases = v.as_array().unwrap();
        assert_eq!(cases.len(), 3);
        for c in cases {
            let f = Replay(std::cell::RefCell::new(c["fetched"].as_array().unwrap().iter().cloned().collect()));
            let got = expand_line(c["line"].as_str().unwrap(), &f).unwrap().unwrap();
            assert_eq!(got, c["expanded"].as_str().unwrap(), "{}", c["name"]);
            assert!(f.0.borrow().is_empty(), "{}: unused fetch results", c["name"]);
        }
    }

    fn result_line(id: &str, content: &str) -> Vec<u8> {
        let body = json!({"choices":[{"index":0,"message":{"role":"assistant","content":content}}]});
        serde_json::to_vec(&json!({"id":"x","custom_id":id,"response":{"status_code":200,"body":body},"error":null})).unwrap()
    }

    #[test]
    fn select_vectors_match_python_reference() {
        let v: Value = serde_json::from_str(include_str!("../tests/vectors/select.json")).unwrap();
        let cases = v.as_array().unwrap();
        assert_eq!(cases.len(), 3);
        for c in cases {
            let f = Replay(std::cell::RefCell::new(c["fetched"].as_array().unwrap().iter().cloned().collect()));
            let file = expand(format!("{}\n", c["line"].as_str().unwrap()).as_bytes(), || Ok(f)).unwrap();
            assert_eq!(String::from_utf8(file.data).unwrap(), format!("{}\n", c["expanded"].as_str().unwrap()), "{}", c["name"]);
            let id = serde_json::from_str::<Value>(c["line"].as_str().unwrap()).unwrap()["custom_id"].as_str().unwrap().to_string();
            assert_eq!(file.selects.get(&id), Some(&c["stored"]), "{}", c["name"]);
            for a in c["answers"].as_array().unwrap() {
                let out: Value = serde_json::from_slice(&annotate(&result_line(&id, a["content"].as_str().unwrap()), &file.selects).unwrap()).unwrap();
                let got = &out["bombyx_select"];
                if a["result"]["error"] == true {
                    assert!(got["error"].is_string(), "{}: {}", c["name"], a["content"]);
                } else {
                    assert_eq!(got, &a["result"], "{}: {}", c["name"], a["content"]);
                }
            }
        }
    }

    #[test]
    fn select_rejections_and_pass_through() {
        let tools = json!([{"tool":"chain","calls":[{"method":"getutxos","params":[]}]},{"tool":"code","repo":"https://h/r","commit":C40,"paths":["a"]}]);
        let with = |sel: Value, extra: Option<(&str, Value)>| {
            let mut v: Value = serde_json::from_str(&line(tools.clone())).unwrap();
            v["body"]["bombyx_select"] = sel;
            if let Some((k, x)) = extra {
                v["body"][k] = x;
            }
            v.to_string()
        };
        struct Rows(Value);
        impl Fetch for Rows {
            fn chain(&self, _: &[(String, Value)]) -> Result<ChainPin> {
                Ok(ChainPin { height: 1, tip: "ab".repeat(48), results: vec![self.0.clone()] })
            }
            fn files(&self, _: &str, _: &str, p: &[String]) -> Result<Vec<String>> {
                Ok(p.iter().map(|_| String::new()).collect())
            }
            fn diff(&self, _: &str, _: &str, _: &str, _: &[String]) -> Result<String> {
                Ok(String::new())
            }
        }
        let ok_rows = Rows(json!([{"a":"1","b":2},{"a":3,"b":null}]));
        let bad = |sel: Value, rows: &Rows| expand_request(&with(sel, None), rows).unwrap_err();
        assert!(bad(json!({"tool":1,"call":0,"path":[]}), &ok_rows).contains("chain tool"));
        assert!(bad(json!({"tool":2,"call":0,"path":[]}), &ok_rows).contains("chain tool"));
        assert!(bad(json!({"tool":0,"call":1,"path":[]}), &ok_rows).contains("out of range"));
        assert!(bad(json!({"tool":0,"call":0}), &ok_rows).contains("missing"));
        assert!(bad(json!({"tool":0,"call":0,"path":[],"x":1}), &ok_rows).contains("unknown"));
        assert!(bad(json!({"tool":-1,"call":0,"path":[]}), &ok_rows).contains("non-negative"));
        assert!(bad(json!({"tool":0,"call":0,"path":vec!["x"; 9]}), &ok_rows).contains("0..=8"));
        assert!(bad(json!({"tool":0,"call":0,"path":[],"sum":[]}), &ok_rows).contains("1..=8"));
        assert!(bad(json!({"tool":0,"call":0,"path":[],"pick":["a","a"]}), &ok_rows).contains("repeated"));
        assert!(bad(json!({"tool":0,"call":0,"path":["k"]}), &ok_rows).contains("no key \"k\""));
        assert!(bad(json!({"tool":0,"call":0,"path":[],"sum":["b"]}), &ok_rows).contains("unsigned integer \"b\""));
        assert!(bad(json!({"tool":0,"call":0,"path":[],"pick":["c"]}), &ok_rows).contains("no key \"c\""));
        for n in ["01", "-1", "1.5", "", "18446744073709551616"] {
            assert!(bad(json!({"tool":0,"call":0,"path":[],"sum":["a"]}), &Rows(json!([{"a":n}]))).contains("unsigned"), "{n}");
        }
        assert!(bad(json!({"tool":0,"call":0,"path":[],"sum":["a"]}), &Rows(json!([{"a":u64::MAX},{"a":1}]))).contains("overflows"));
        assert!(bad(json!({"tool":0,"call":0,"path":[]}), &Rows(json!({"a":1}))).contains("array"));
        assert!(bad(json!({"tool":0,"call":0,"path":[]}), &Rows(json!([1]))).contains("not an object"));
        assert!(bad(json!({"tool":0,"call":0,"path":[]}), &Rows(Value::Array(vec![json!({}); MAX_SELECT_ROWS + 1]))).contains("at most 1024"));
        let fmt = with(json!({"tool":0,"call":0,"path":[]}), Some(("response_format", json!({"type":"text"}))));
        assert!(expand_request(&fmt, &ok_rows).unwrap_err().contains("response_format"));
        let lone = json!({"custom_id":"a","body":{"messages":[],"bombyx_select":{}}}).to_string();
        assert!(expand_request(&lone, &ok_rows).unwrap_err().contains("requires bombyx_tools"));
        assert!(expand::<Mock>(format!("{lone}\n").as_bytes(), || panic!("no fetch")).unwrap_err().contains("requires bombyx_tools"));
        let file = expand(format!("{}\n", with(json!({"tool":0,"call":0,"path":[]}), None)).as_bytes(), || Ok(ok_rows)).unwrap();
        let sel = file.selects;
        assert_eq!(sel["a"], json!({"pick":[],"rows":[{},{}],"sum":[]}));
        let fail = serde_json::to_vec(&json!({"id":"x","custom_id":"a","response":null,"error":{"code":"c","message":"m"}})).unwrap();
        assert_eq!(annotate(&fail, &sel).unwrap(), fail);
        let other = result_line("b", "{}");
        assert_eq!(annotate(&other, &sel).unwrap(), other);
        let empty = json!({"id":"x","custom_id":"a","response":{"status_code":200,"body":{"choices":[]}},"error":null});
        let out: Value = serde_json::from_slice(&annotate(&serde_json::to_vec(&empty).unwrap(), &sel).unwrap()).unwrap();
        assert!(out["bombyx_select"]["error"].as_str().unwrap().contains("no content"));
    }

    #[test]
    fn live_git_files_and_diff() {
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let tmp = std::env::temp_dir().join(format!("bombyx-tools-test-{}", std::process::id()));
        let src = tmp.join("src");
        std::fs::create_dir_all(&src).unwrap();
        let run = |args: &[&str]| {
            let o = Command::new("git")
                .arg("-C")
                .arg(&src)
                .args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .output()
                .unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8(o.stdout).unwrap().trim().to_string()
        };
        run(&["init", "-q"]);
        run(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
        std::fs::write(src.join("a.txt"), "one\n").unwrap();
        run(&["add", "a.txt"]);
        run(&["commit", "-q", "-m", "1"]);
        let c1 = run(&["rev-parse", "HEAD"]);
        std::fs::write(src.join("a.txt"), "two\n").unwrap();
        run(&["commit", "-q", "-am", "2"]);
        let c2 = run(&["rev-parse", "HEAD"]);
        let url = format!("file://{}", src.display());

        let rpc = Rpc::new("127.0.0.1:1".parse().unwrap(), "u", "p").unwrap();
        let live = Live::with_protocol(rpc, &tmp, "file").unwrap();
        let work = live.work.clone();
        assert_eq!(live.files(&url, &c1, &["a.txt".into()]).unwrap(), vec!["one\n".to_string()]);
        assert_eq!(live.files(&url, &c2, &["a.txt".into()]).unwrap(), vec!["two\n".to_string()]);
        let d = live.diff(&url, &c1, &c2, &["a.txt".into()]).unwrap();
        assert!(d.contains("-one\n+two\n") && d.contains(&format!("index {}", run(&["rev-parse", &format!("{c1}:a.txt")]))), "{d}");
        assert!(live.files(&url, &c1, &["missing".into()]).unwrap_err().contains("git cat-file"));
        let wrong = "0".repeat(40);
        assert!(live.files(&url, &wrong, &["a.txt".into()]).is_err());
        let https_only = Live::with_protocol(Rpc::new("127.0.0.1:1".parse().unwrap(), "u", "p").unwrap(), &tmp, "https").unwrap();
        assert!(https_only.files(&url, &c1, &["a.txt".into()]).is_err());
        drop(live);
        assert!(!work.exists());
        drop(https_only);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
