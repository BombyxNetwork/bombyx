use bombyx_primitives::{Amount, Hash48};
use bombyx_wallet::Result;
use bombyx_wallet::service::manifest_hash;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokenizers::Tokenizer;

pub const TOKENS_PER_MESSAGE: u64 = 5;
pub const TOKENS_PER_REQUEST: u64 = 3;
pub const MAX_PRICE_PER_1K: u64 = (1 << 53) - 1;
const MAX_TOKEN_LIMIT: u64 = 1 << 20;
const MAX_MESSAGES: usize = 256;
const MAX_CUSTOM_ID: usize = 64;
const MAX_STOP: usize = 4;
pub const MAX_SCHEMA_BYTES: usize = 8192;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub decoding: String,
    pub eval_suite_hash: String,
    pub kernel_profile: String,
    pub max_input_tokens: u64,
    pub max_lines: u64,
    pub max_output_tokens: u64,
    pub model_weights_hash: String,
    pub name: String,
    pub price_in_per_1k: u64,
    pub price_out_per_1k: u64,
    pub quantization: String,
    pub runtime: String,
    pub tokenizer_sha256: String,
}

const MANIFEST_KEYS: [&str; 13] = [
    "decoding",
    "eval_suite_hash",
    "kernel_profile",
    "max_input_tokens",
    "max_lines",
    "max_output_tokens",
    "model_weights_hash",
    "name",
    "price_in_per_1k",
    "price_out_per_1k",
    "quantization",
    "runtime",
    "tokenizer_sha256",
];

fn plain_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

fn text_field(m: &Map<String, Value>, k: &str, max: usize) -> Result<String> {
    let s = m.get(k).and_then(Value::as_str).ok_or_else(|| format!("manifest: {k} must be a string"))?;
    if s.is_empty() || s.len() > max || !plain_ascii(s) {
        return Err(format!("manifest: {k} must be 1..={max} printable ASCII characters without quotes or backslashes"));
    }
    Ok(s.to_string())
}

fn int_field(m: &Map<String, Value>, k: &str, lo: u64, hi: u64) -> Result<u64> {
    let v = m.get(k).and_then(Value::as_u64).ok_or_else(|| format!("manifest: {k} must be an unsigned integer"))?;
    if !(lo..=hi).contains(&v) {
        return Err(format!("manifest: {k} must be in {lo}..={hi}"));
    }
    Ok(v)
}

fn lower_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hash_field(m: &Map<String, Value>, k: &str) -> Result<String> {
    let s = text_field(m, k, 145)?;
    let ok = s.split_once(':').is_some_and(|(alg, hex)| {
        (1..=16).contains(&alg.len())
            && alg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && (32..=128).contains(&hex.len())
            && lower_hex(hex)
    });
    if !ok {
        return Err(format!("manifest: {k} must be algorithm:hex (lowercase, 32..=128 hex digits)"));
    }
    Ok(s)
}

impl Manifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("manifest: {e}"))?;
        let m = v.as_object().ok_or("manifest: must be a JSON object")?;
        if m.len() != MANIFEST_KEYS.len() || MANIFEST_KEYS.iter().any(|k| !m.contains_key(*k)) {
            return Err(format!("manifest: keys must be exactly {MANIFEST_KEYS:?}"));
        }
        let name = text_field(m, "name", 64)?;
        if !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)) {
            return Err("manifest: name must match [a-z0-9._-]{1,64}".into());
        }
        let tokenizer_sha256 = text_field(m, "tokenizer_sha256", 64)?;
        if tokenizer_sha256.len() != 64 || !lower_hex(&tokenizer_sha256) {
            return Err("manifest: tokenizer_sha256 must be 64 lowercase hex digits".into());
        }
        let out = Self {
            decoding: text_field(m, "decoding", 128)?,
            eval_suite_hash: hash_field(m, "eval_suite_hash")?,
            kernel_profile: text_field(m, "kernel_profile", 128)?,
            max_input_tokens: int_field(m, "max_input_tokens", 1, MAX_TOKEN_LIMIT)?,
            max_lines: int_field(m, "max_lines", 1, MAX_TOKEN_LIMIT)?,
            max_output_tokens: int_field(m, "max_output_tokens", 1, MAX_TOKEN_LIMIT)?,
            model_weights_hash: hash_field(m, "model_weights_hash")?,
            name,
            price_in_per_1k: int_field(m, "price_in_per_1k", 0, MAX_PRICE_PER_1K)?,
            price_out_per_1k: int_field(m, "price_out_per_1k", 0, MAX_PRICE_PER_1K)?,
            quantization: text_field(m, "quantization", 128)?,
            runtime: text_field(m, "runtime", 128)?,
            tokenizer_sha256,
        };
        if out.price_in_per_1k == 0 && out.price_out_per_1k == 0 {
            return Err("manifest: prices must not both be zero".into());
        }
        if out.encode().as_bytes() != bytes {
            return Err("manifest: not in canonical form (sorted keys, no whitespace, no trailing newline)".into());
        }
        Ok(out)
    }

    pub fn encode(&self) -> String {
        format!(
            "{{\"decoding\":\"{}\",\"eval_suite_hash\":\"{}\",\"kernel_profile\":\"{}\",\"max_input_tokens\":{},\"max_lines\":{},\
             \"max_output_tokens\":{},\"model_weights_hash\":\"{}\",\"name\":\"{}\",\"price_in_per_1k\":{},\"price_out_per_1k\":{},\
             \"quantization\":\"{}\",\"runtime\":\"{}\",\"tokenizer_sha256\":\"{}\"}}",
            self.decoding,
            self.eval_suite_hash,
            self.kernel_profile,
            self.max_input_tokens,
            self.max_lines,
            self.max_output_tokens,
            self.model_weights_hash,
            self.name,
            self.price_in_per_1k,
            self.price_out_per_1k,
            self.quantization,
            self.runtime,
            self.tokenizer_sha256,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineQuote {
    pub custom_id: String,
    pub input_tokens: u64,
    pub max_output_tokens: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quote {
    pub lines: Vec<LineQuote>,
    pub input_tokens: u64,
    pub max_output_tokens: u64,
    pub max_price: Amount,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineUsage {
    pub input_tokens: u64,
    pub output_tokens: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Usage {
    pub lines: Vec<LineUsage>,
    pub succeeded: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost: Amount,
}

pub struct Meter {
    pub manifest: Manifest,
    pub hash: Hash48,
    tokenizer: Tokenizer,
}

impl std::fmt::Debug for Meter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Meter").field("name", &self.manifest.name).field("hash", &self.hash).finish_non_exhaustive()
    }
}

fn per_1k(total: u128) -> Result<Amount> {
    let atoms = u64::try_from(total.div_ceil(1000)).map_err(|_| "price overflows u64".to_string())?;
    Amount::from_atoms(atoms).map_err(|e| e.to_string())
}

fn mul_add(acc: u128, tokens: u64, price: u64) -> Result<u128> {
    u128::from(tokens)
        .checked_mul(u128::from(price))
        .and_then(|x| acc.checked_add(x))
        .ok_or_else(|| "price computation overflows".to_string())
}

fn lines(data: &[u8], what: &str) -> Result<Vec<Value>> {
    let body = data.strip_suffix(b"\n").ok_or_else(|| format!("{what}: must end with a newline"))?;
    body.split(|&b| b == b'\n')
        .enumerate()
        .map(|(i, l)| serde_json::from_slice::<Value>(l).map_err(|e| format!("{what}: line {}: {e}", i + 1)))
        .collect()
}

fn exact_keys(o: &Map<String, Value>, keys: &[&str], what: &str) -> Result<()> {
    if o.len() != keys.len() || keys.iter().any(|k| !o.contains_key(*k)) {
        return Err(format!("{what}: keys must be exactly {keys:?}"));
    }
    Ok(())
}

fn response_format(v: &Value) -> Result<()> {
    let o = v.as_object().ok_or("response_format must be an object")?;
    match o.get("type").and_then(Value::as_str) {
        Some("text" | "json_object") => exact_keys(o, &["type"], "response_format"),
        Some("json_schema") => {
            exact_keys(o, &["type", "json_schema"], "response_format")?;
            let s = o["json_schema"].as_object().ok_or("response_format.json_schema must be an object")?;
            if s.keys().any(|k| !matches!(k.as_str(), "name" | "schema" | "description" | "strict")) {
                return Err("response_format.json_schema: keys must be name, schema, and optionally description, strict".into());
            }
            let name = s.get("name").and_then(Value::as_str).unwrap_or_default();
            if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                return Err("response_format.json_schema.name must be 1..=64 characters of [A-Za-z0-9_-]".into());
            }
            let schema = s.get("schema").filter(|v| v.is_object()).ok_or("response_format.json_schema.schema must be an object")?;
            if serde_json::to_vec(schema).map_err(|e| e.to_string())?.len() > MAX_SCHEMA_BYTES {
                return Err(format!("response_format.json_schema.schema exceeds {MAX_SCHEMA_BYTES} bytes"));
            }
            if s.get("description").is_some_and(|d| !d.is_string()) || s.get("strict").is_some_and(|d| !d.is_boolean()) {
                return Err("response_format.json_schema: description must be a string and strict a boolean".into());
            }
            Ok(())
        }
        _ => Err("response_format.type must be text, json_object or json_schema".into()),
    }
}

fn custom_id(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| !s.is_empty() && s.len() <= MAX_CUSTOM_ID && s.bytes().all(|b| (0x20..=0x7e).contains(&b)))
}

impl Meter {
    pub fn new(manifest_bytes: &[u8], tokenizer_json: &[u8]) -> Result<Self> {
        let manifest = Manifest::parse(manifest_bytes)?;
        if hex::encode(Sha256::digest(tokenizer_json)) != manifest.tokenizer_sha256 {
            return Err("tokenizer.json does not match manifest tokenizer_sha256".into());
        }
        let mut tokenizer = Tokenizer::from_bytes(tokenizer_json).map_err(|e| format!("tokenizer: {e}"))?;
        tokenizer.with_truncation(None).map_err(|e| format!("tokenizer: {e}"))?;
        tokenizer.with_padding(None);
        Ok(Self { hash: manifest_hash(manifest_bytes), manifest, tokenizer })
    }

    pub fn tokens(&self, s: &str) -> Result<u64> {
        let e = self.tokenizer.encode(s, false).map_err(|e| format!("tokenizer: {e}"))?;
        Ok(e.len() as u64)
    }

    fn request_line(&self, v: &Value, i: usize) -> Result<LineQuote> {
        let at = |m: &str| format!("input line {}: {m}", i + 1);
        let o = v.as_object().ok_or_else(|| at("must be a JSON object"))?;
        exact_keys(o, &["custom_id", "method", "url", "body"], &at("request"))?;
        let id = custom_id(o.get("custom_id")).ok_or_else(|| at("custom_id must be 1..=64 printable ASCII characters"))?;
        if o.get("method").and_then(Value::as_str) != Some("POST") || o.get("url").and_then(Value::as_str) != Some("/v1/chat/completions") {
            return Err(at("method must be POST and url /v1/chat/completions"));
        }
        let body = o.get("body").and_then(Value::as_object).ok_or_else(|| at("body must be an object"))?;
        const ALLOWED: [&str; 9] =
            ["model", "messages", "max_tokens", "max_completion_tokens", "temperature", "top_p", "seed", "stop", "response_format"];
        if let Some(k) = body.keys().find(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(at(&format!("body key {k:?} is not supported")));
        }
        if body.get("model").and_then(Value::as_str) != Some(self.manifest.name.as_str()) {
            return Err(at(&format!("body.model must be {:?}", self.manifest.name)));
        }
        let cap = self.manifest.max_output_tokens;
        let max_out = match (body.get("max_tokens"), body.get("max_completion_tokens")) {
            (Some(_), Some(_)) => return Err(at("give max_tokens or max_completion_tokens, not both")),
            (Some(x), None) | (None, Some(x)) => x.as_u64().filter(|n| (1..=cap).contains(n)).ok_or_else(|| at(&format!("max_tokens must be in 1..={cap}")))?,
            (None, None) => cap,
        };
        if let Some(t) = body.get("temperature") {
            t.as_f64()
                .filter(|t| *t == 0.0 || (1e-4..=2.0).contains(t))
                .ok_or_else(|| at("temperature must be 0 or in 1e-4..=2"))?;
        }
        if let Some(t) = body.get("top_p") {
            t.as_f64().filter(|t| *t > 0.0 && *t <= 1.0).ok_or_else(|| at("top_p must be a number in (0, 1]"))?;
        }
        if body.get("seed").is_some_and(|s| !(s.is_i64() || s.is_u64())) {
            return Err(at("seed must be an integer"));
        }
        if let Some(s) = body.get("stop") {
            const MAX_STOP_CHARS: usize = 128;
            let short = |v: &Value| v.as_str().is_some_and(|x| x.chars().count() <= MAX_STOP_CHARS);
            let ok = short(s) || s.as_array().is_some_and(|a| a.len() <= MAX_STOP && a.iter().all(short));
            if !ok {
                return Err(at("stop must be a string or an array of at most 4 strings (<=128 chars each)"));
            }
        }
        if let Some(f) = body.get("response_format") {
            response_format(f).map_err(|e| at(&e))?;
        }
        let msgs = body.get("messages").and_then(Value::as_array).ok_or_else(|| at("messages must be an array"))?;
        if msgs.is_empty() || msgs.len() > MAX_MESSAGES {
            return Err(at(&format!("messages must have 1..={MAX_MESSAGES} entries")));
        }
        let mut input = TOKENS_PER_REQUEST;
        for (j, m) in msgs.iter().enumerate() {
            let m = m.as_object().ok_or_else(|| at(&format!("message {j} must be an object")))?;
            exact_keys(m, &["role", "content"], &at(&format!("message {j}")))?;
            if !matches!(m.get("role").and_then(Value::as_str), Some("system" | "user" | "assistant")) {
                return Err(at(&format!("message {j}: role must be system, user or assistant")));
            }
            let c = m.get("content").and_then(Value::as_str).ok_or_else(|| at(&format!("message {j}: content must be a string")))?;
            input = input.checked_add(self.tokens(c)?.checked_add(TOKENS_PER_MESSAGE).ok_or("token overflow")?).ok_or("token overflow")?;
        }
        if input > self.manifest.max_input_tokens {
            return Err(at(&format!("{input} input tokens exceed the limit {}", self.manifest.max_input_tokens)));
        }
        Ok(LineQuote { custom_id: id.to_string(), input_tokens: input, max_output_tokens: max_out })
    }

    pub fn quote(&self, input: &[u8]) -> Result<Quote> {
        let rows = lines(input, "input")?;
        if rows.len() as u64 > self.manifest.max_lines {
            return Err(format!("input: {} lines exceed the manifest limit {}", rows.len(), self.manifest.max_lines));
        }
        let mut seen = std::collections::HashSet::new();
        let (mut total, mut tin, mut tout) = (0u128, 0u64, 0u64);
        let mut out = Vec::with_capacity(rows.len());
        for (i, v) in rows.iter().enumerate() {
            let l = self.request_line(v, i)?;
            if !seen.insert(l.custom_id.clone()) {
                return Err(format!("input line {}: duplicate custom_id {:?}", i + 1, l.custom_id));
            }
            total = mul_add(total, l.input_tokens, self.manifest.price_in_per_1k)?;
            total = mul_add(total, l.max_output_tokens, self.manifest.price_out_per_1k)?;
            tin = tin.checked_add(l.input_tokens).ok_or("token overflow")?;
            tout = tout.checked_add(l.max_output_tokens).ok_or("token overflow")?;
            out.push(l);
        }
        Ok(Quote { lines: out, input_tokens: tin, max_output_tokens: tout, max_price: per_1k(total)? })
    }

    pub fn metered(&self, input: &[u8], result: &[u8]) -> Result<Usage> {
        let q = self.quote(input)?;
        let rows = lines(result, "result")?;
        if rows.len() != q.lines.len() {
            return Err(format!("result has {} lines, input has {}", rows.len(), q.lines.len()));
        }
        let (mut total, mut tin, mut tout, mut ok) = (0u128, 0u64, 0u64, 0u64);
        let mut out = Vec::with_capacity(rows.len());
        for (i, (v, l)) in rows.iter().zip(&q.lines).enumerate() {
            let at = |m: &str| format!("result line {}: {m}", i + 1);
            let o = v.as_object().ok_or_else(|| at("must be a JSON object"))?;
            exact_keys(o, &["id", "custom_id", "response", "error"], &at("result"))?;
            if !o.get("id").is_some_and(Value::is_string) {
                return Err(at("id must be a string"));
            }
            if o.get("custom_id").and_then(Value::as_str) != Some(l.custom_id.as_str()) {
                return Err(at(&format!("custom_id must be {:?} (same order as input)", l.custom_id)));
            }
            let content = match (o.get("response"), o.get("error")) {
                (Some(Value::Null), Some(Value::Object(e))) => {
                    exact_keys(e, &["code", "message"], &at("error"))?;
                    if !e.values().all(Value::is_string) {
                        return Err(at("error code and message must be strings"));
                    }
                    None
                }
                (Some(Value::Object(r)), Some(Value::Null)) => success_content(r).map_err(|m| at(&m))?,
                _ => return Err(at("exactly one of response and error must be null")),
            };
            let usage = match content {
                Some(c) => {
                    let n = self.tokens(c)?.min(l.max_output_tokens);
                    total = mul_add(total, l.input_tokens, self.manifest.price_in_per_1k)?;
                    total = mul_add(total, n, self.manifest.price_out_per_1k)?;
                    tin = tin.checked_add(l.input_tokens).ok_or("token overflow")?;
                    tout = tout.checked_add(n).ok_or("token overflow")?;
                    ok += 1;
                    LineUsage { input_tokens: l.input_tokens, output_tokens: Some(n) }
                }
                None => LineUsage { input_tokens: l.input_tokens, output_tokens: None },
            };
            out.push(usage);
        }
        Ok(Usage { lines: out, succeeded: ok, input_tokens: tin, output_tokens: tout, cost: per_1k(total)? })
    }
}

fn success_content(r: &Map<String, Value>) -> std::result::Result<Option<&str>, String> {
    if let Some(k) = r.keys().find(|k| !matches!(k.as_str(), "status_code" | "request_id" | "body")) {
        return Err(format!("response key {k:?} is not allowed"));
    }
    if r.get("request_id").is_some_and(|v| !v.is_string()) {
        return Err("response.request_id must be a string".into());
    }
    let code = r.get("status_code").and_then(Value::as_u64).ok_or("response.status_code must be an integer")?;
    if code != 200 {
        return Ok(None);
    }
    let choices = r.get("body").and_then(|b| b.get("choices")).and_then(Value::as_array).ok_or("response.body.choices must be an array")?;
    match choices.as_slice() {
        [c] => c.get("message").and_then(|m| m.get("content")).and_then(Value::as_str).map(Some).ok_or_else(|| "choices[0].message.content must be a string".into()),
        _ => Err("response.body.choices must have exactly one element".into()),
    }
}

pub mod dev;
pub mod retrieval;
pub mod tool;

pub use retrieval::{
    EMBEDDING_ENDPOINT, EMBEDDING_KIND, EmbeddingManifest, EmbeddingMeter, RERANK_ENDPOINT,
    RERANK_KIND, RerankManifest, RerankMeter, is_embedding_manifest, is_rerank_manifest,
};
pub use tool::{ToolManifest, ToolMeter, is_tool_manifest};

#[derive(Debug)]
pub enum Pricer {
    Chat(Box<Meter>),
    Tool(Box<ToolMeter>),
    Embedding(Box<EmbeddingMeter>),
    Rerank(Box<RerankMeter>),
}

impl Pricer {
    pub fn hash(&self) -> Hash48 {
        match self {
            Self::Chat(m) => m.hash,
            Self::Tool(t) => t.hash,
            Self::Embedding(e) => e.hash,
            Self::Rerank(r) => r.hash,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Chat(m) => &m.manifest.name,
            Self::Tool(t) => &t.manifest.name,
            Self::Embedding(e) => &e.manifest.name,
            Self::Rerank(r) => &r.manifest.name,
        }
    }

    pub fn endpoint(&self) -> String {
        match self {
            Self::Chat(_) => "/v1/chat/completions".into(),
            Self::Tool(t) => t.manifest.url(),
            Self::Embedding(_) => EMBEDDING_ENDPOINT.into(),
            Self::Rerank(_) => RERANK_ENDPOINT.into(),
        }
    }

    pub fn max_lines(&self) -> u64 {
        match self {
            Self::Chat(m) => m.manifest.max_lines,
            Self::Tool(t) => t.manifest.max_lines,
            Self::Embedding(e) => e.manifest.max_lines,
            Self::Rerank(r) => r.manifest.max_lines,
        }
    }

    pub fn quote(&self, input: &[u8]) -> Result<Quote> {
        match self {
            Self::Chat(m) => m.quote(input),
            Self::Tool(t) => t.quote(input),
            Self::Embedding(e) => e.quote(input),
            Self::Rerank(r) => r.quote(input),
        }
    }

    pub fn metered(&self, input: &[u8], result: &[u8]) -> Result<Usage> {
        match self {
            Self::Chat(m) => m.metered(input, result),
            Self::Tool(t) => t.metered(input, result),
            Self::Embedding(e) => e.metered(input, result),
            Self::Rerank(r) => r.metered(input, result),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests;
