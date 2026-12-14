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

fn check_repo(s: &str) -> Result<()> {
    if !s.starts_with("https://") || s.len() > MAX_REPO || !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!("code: repo must be an https:// URL of at most {MAX_REPO} visible ASCII characters"));
    }
    Ok(())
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
    match t {
        Tool::Chain { calls } => {
            let pin = f.chain(calls)?;
            if pin.results.len() != calls.len() {
                return Err("chain: fetcher returned the wrong number of results".into());
            }
            let calls: Vec<Value> =
                calls.iter().zip(&pin.results).map(|((m, p), r)| json!({ "method": m, "params": p, "result": r })).collect();
            Ok(format!("[tool: chain @ height {} block {}]\n{}", pin.height, pin.tip, canonical(&json!({ "calls": calls }))?))
        }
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

pub fn expand_line(line: &str, f: &dyn Fetch) -> Result<Option<String>> {
    let mut v: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
    let Some(body) = v.get_mut("body").and_then(Value::as_object_mut) else {
        return Ok(None);
    };
    let Some(tools) = body.remove("bombyx_tools") else {
        return Ok(None);
    };
    let tools = tools.as_array().ok_or("bombyx_tools must be an array")?;
    if tools.is_empty() || tools.len() > MAX_TOOLS {
        return Err(format!("bombyx_tools must have 1..={MAX_TOOLS} entries"));
    }
    let tools = tools.iter().map(parse_tool).collect::<Result<Vec<_>>>()?;
    let msgs = body.get_mut("messages").and_then(Value::as_array_mut).ok_or("bombyx_tools: messages must be an array")?;
    let last_user = msgs
        .iter_mut()
        .rev()
        .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        .ok_or("bombyx_tools: the request has no user message")?;
    let content = last_user.get_mut("content").ok_or("bombyx_tools: user message has no content")?;
    let mut text = content.as_str().ok_or("bombyx_tools: user message content must be a string")?.to_string();
    for t in &tools {
        text.push_str("\n\n");
        text.push_str(&render(t, f)?);
    }
    *content = Value::String(text);
    canonical(&v).map(Some)
}

pub fn expand<F: Fetch>(data: &[u8], make: impl FnOnce() -> Result<F>) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(data).map_err(|_| "file is not UTF-8")?;
    let mut make = Some(make);
    let mut fetcher: Option<F> = None;
    let mut out = String::with_capacity(data.len());
    for (i, line) in text.split_terminator('\n').enumerate() {
        let probe: Value = serde_json::from_str(line).map_err(|e| format!("line {}: {e}", i + 1))?;
        if probe.get("body").and_then(|b| b.get("bombyx_tools")).is_none() {
            out.push_str(line);
        } else {
            if fetcher.is_none() {
                let m = make.take().ok_or("internal: fetcher factory used twice")?;
                fetcher = Some(m()?);
            }
            let f = fetcher.as_ref().ok_or("internal: no fetcher")?;
            let e = expand_line(line, f).map_err(|e| format!("line {}: {e}", i + 1))?.ok_or("internal: tools vanished")?;
            out.push_str(&e);
        }
        out.push('\n');
    }
    Ok(out.into_bytes())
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
            git(&dir, &["fetch", "-q", "--depth=1", "--no-tags", "--", repo, commit], self.protocol, usize::MAX)?;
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
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| format!("git: {e}"))? {
            break s;
        }
        if start.elapsed() > GIT_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("git {}: timed out after {}s", args[0], GIT_TIMEOUT.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if !status.success() {
        let err = std::fs::read(&err_path).unwrap_or_default();
        let msg: String = String::from_utf8_lossy(&err).chars().filter(|c| !c.is_control() || *c == ' ').take(300).collect();
        return Err(format!("git {}: {}", args[0], msg.trim()));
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
        assert_eq!(out, plain);
        let mixed = format!("{}\n{}\n", r#"{"body":{"b":1}}"#, line(json!([{"tool":"chain","calls":[{"method":"gettx","params":[]}]}])));
        let out = String::from_utf8(expand(mixed.as_bytes(), || Ok(Mock)).unwrap()).unwrap();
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
