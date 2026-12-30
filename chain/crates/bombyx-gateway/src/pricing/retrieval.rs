use bombyx_primitives::Hash48;
use bombyx_wallet::Result;
use bombyx_wallet::service::manifest_hash;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokenizers::Tokenizer;

use super::{
    LineQuote, LineUsage, MAX_PRICE_PER_1K, Quote, TOKENS_PER_MESSAGE, Usage, custom_id, exact_keys,
    hash_field, int_field, lines, lower_hex, mul_add, per_1k, text_field,
};

pub const EMBEDDING_KIND: &str = "embedding";
pub const RERANK_KIND: &str = "rerank";
pub const EMBEDDING_ENDPOINT: &str = "/v1/embeddings";
pub const RERANK_ENDPOINT: &str = "/v1/rerank";
const MAX_TOKEN_LIMIT: u64 = 1 << 20;
const MAX_DIMENSIONS: u64 = 16_384;
const MAX_EMBED_INPUTS: usize = 128;
const MAX_DOCUMENTS: u64 = 1024;
const Q60_ONE: u128 = 1u128 << 60;
const NORM_SQ_MIN_Q60: u128 = (Q60_ONE / 100) * 96;
const NORM_SQ_MAX_Q60: u128 = (Q60_ONE / 100) * 104;

fn f64_abs_q30(f: f64) -> Option<u64> {
    if !f.is_finite() {
        return None;
    }
    let bits = f.to_bits() & !(1u64 << 63);
    if bits == 0 {
        return Some(0);
    }
    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    if raw_exp == 0 {
        return Some(0);
    }
    let exp = raw_exp - 1023;
    if exp >= 2 {
        return Some(u64::MAX);
    }
    if exp < -30 {
        return Some(0);
    }
    let mant = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
    let shift = (22 - exp) as u32;
    Some(mant >> shift)
}

pub fn manifest_kind(bytes: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|v| v.get("kind").and_then(Value::as_str).map(ToOwned::to_owned))
}

pub fn is_embedding_manifest(bytes: &[u8]) -> bool {
    manifest_kind(bytes).as_deref() == Some(EMBEDDING_KIND)
}

pub fn is_rerank_manifest(bytes: &[u8]) -> bool {
    manifest_kind(bytes).as_deref() == Some(RERANK_KIND)
}

fn bool_field(m: &Map<String, Value>, k: &str) -> Result<bool> {
    m.get(k).and_then(Value::as_bool).ok_or_else(|| format!("manifest: {k} must be a boolean"))
}

fn check_name(m: &Map<String, Value>) -> Result<String> {
    let name = text_field(m, "name", 64)?;
    if !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)) {
        return Err("manifest: name must match [a-z0-9._-]{1,64}".into());
    }
    Ok(name)
}

fn check_tok_sha(m: &Map<String, Value>) -> Result<String> {
    let s = text_field(m, "tokenizer_sha256", 64)?;
    if s.len() != 64 || !lower_hex(&s) {
        return Err("manifest: tokenizer_sha256 must be 64 lowercase hex digits".into());
    }
    Ok(s)
}

fn load_tokenizer(sha: &str, bytes: &[u8]) -> Result<Tokenizer> {
    if hex::encode(Sha256::digest(bytes)) != sha {
        return Err("tokenizer.json does not match manifest tokenizer_sha256".into());
    }
    let mut tok = Tokenizer::from_bytes(bytes).map_err(|e| format!("tokenizer: {e}"))?;
    tok.with_truncation(None).map_err(|e| format!("tokenizer: {e}"))?;
    tok.with_padding(None);
    Ok(tok)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbeddingManifest {
    pub dimensions: u64,
    pub encoding_format: String,
    pub eval_suite_hash: String,
    pub kernel_profile: String,
    pub max_input_tokens: u64,
    pub max_lines: u64,
    pub model_weights_hash: String,
    pub name: String,
    pub normalize: bool,
    pub pooling: String,
    pub price_in_per_1k: u64,
    pub quantization: String,
    pub runtime: String,
    pub tokenizer_sha256: String,
}

const EMBEDDING_KEYS: [&str; 15] = [
    "dimensions",
    "encoding_format",
    "eval_suite_hash",
    "kernel_profile",
    "kind",
    "max_input_tokens",
    "max_lines",
    "model_weights_hash",
    "name",
    "normalize",
    "pooling",
    "price_in_per_1k",
    "quantization",
    "runtime",
    "tokenizer_sha256",
];

impl EmbeddingManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("manifest: {e}"))?;
        let m = v.as_object().ok_or("manifest: must be a JSON object")?;
        exact_keys(m, &EMBEDDING_KEYS, "embedding manifest")?;
        if m.get("kind").and_then(Value::as_str) != Some(EMBEDDING_KIND) {
            return Err(format!("manifest: kind must be {EMBEDDING_KIND:?}"));
        }
        let encoding_format = text_field(m, "encoding_format", 16)?;
        if !matches!(encoding_format.as_str(), "float" | "int8") {
            return Err("manifest: encoding_format must be \"float\" or \"int8\"".into());
        }
        let pooling = text_field(m, "pooling", 16)?;
        if !matches!(pooling.as_str(), "mean" | "cls" | "last") {
            return Err("manifest: pooling must be \"mean\", \"cls\" or \"last\"".into());
        }
        let out = Self {
            dimensions: int_field(m, "dimensions", 1, MAX_DIMENSIONS)?,
            encoding_format,
            eval_suite_hash: hash_field(m, "eval_suite_hash")?,
            kernel_profile: text_field(m, "kernel_profile", 128)?,
            max_input_tokens: int_field(m, "max_input_tokens", 1, MAX_TOKEN_LIMIT)?,
            max_lines: int_field(m, "max_lines", 1, MAX_TOKEN_LIMIT)?,
            model_weights_hash: hash_field(m, "model_weights_hash")?,
            name: check_name(m)?,
            normalize: bool_field(m, "normalize")?,
            pooling,
            price_in_per_1k: int_field(m, "price_in_per_1k", 1, MAX_PRICE_PER_1K)?,
            quantization: text_field(m, "quantization", 128)?,
            runtime: text_field(m, "runtime", 128)?,
            tokenizer_sha256: check_tok_sha(m)?,
        };
        if out.encode().as_bytes() != bytes {
            return Err("manifest: not in canonical form (sorted keys, no whitespace, no trailing newline)".into());
        }
        Ok(out)
    }

    pub fn encode(&self) -> String {
        format!(
            "{{\"dimensions\":{},\"encoding_format\":\"{}\",\"eval_suite_hash\":\"{}\",\"kernel_profile\":\"{}\",\
             \"kind\":\"{EMBEDDING_KIND}\",\"max_input_tokens\":{},\"max_lines\":{},\"model_weights_hash\":\"{}\",\
             \"name\":\"{}\",\"normalize\":{},\"pooling\":\"{}\",\"price_in_per_1k\":{},\"quantization\":\"{}\",\
             \"runtime\":\"{}\",\"tokenizer_sha256\":\"{}\"}}",
            self.dimensions,
            self.encoding_format,
            self.eval_suite_hash,
            self.kernel_profile,
            self.max_input_tokens,
            self.max_lines,
            self.model_weights_hash,
            self.name,
            self.normalize,
            self.pooling,
            self.price_in_per_1k,
            self.quantization,
            self.runtime,
            self.tokenizer_sha256,
        )
    }
}

pub struct EmbeddingMeter {
    pub manifest: EmbeddingManifest,
    pub hash: Hash48,
    tokenizer: Tokenizer,
}

impl std::fmt::Debug for EmbeddingMeter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddingMeter").field("name", &self.manifest.name).field("hash", &self.hash).finish_non_exhaustive()
    }
}

struct EmbedLineSpec {
    quote: LineQuote,
    inputs: usize,
}

impl EmbeddingMeter {
    pub fn new(manifest_bytes: &[u8], tokenizer_json: &[u8]) -> Result<Self> {
        let manifest = EmbeddingManifest::parse(manifest_bytes)?;
        let tokenizer = load_tokenizer(&manifest.tokenizer_sha256, tokenizer_json)?;
        Ok(Self { hash: manifest_hash(manifest_bytes), manifest, tokenizer })
    }

    pub fn tokens(&self, s: &str) -> Result<u64> {
        let e = self.tokenizer.encode(s, false).map_err(|e| format!("tokenizer: {e}"))?;
        Ok((e.len() as u64).max(1))
    }

    fn parse_line(&self, v: &Value, i: usize) -> Result<EmbedLineSpec> {
        let at = |m: &str| format!("input line {}: {m}", i + 1);
        let o = v.as_object().ok_or_else(|| at("must be a JSON object"))?;
        exact_keys(o, &["custom_id", "method", "url", "body"], &at("request"))?;
        let id = custom_id(o.get("custom_id")).ok_or_else(|| at("custom_id must be 1..=64 printable ASCII characters"))?;
        if o.get("method").and_then(Value::as_str) != Some("POST") || o.get("url").and_then(Value::as_str) != Some(EMBEDDING_ENDPOINT) {
            return Err(at(&format!("method must be POST and url {EMBEDDING_ENDPOINT}")));
        }
        let body = o.get("body").and_then(Value::as_object).ok_or_else(|| at("body must be an object"))?;
        if let Some(k) = body.keys().find(|k| !matches!(k.as_str(), "model" | "input" | "encoding_format")) {
            return Err(at(&format!("body key {k:?} is not supported")));
        }
        if body.get("model").and_then(Value::as_str) != Some(self.manifest.name.as_str()) {
            return Err(at(&format!("body.model must be {:?}", self.manifest.name)));
        }
        if let Some(ef) = body.get("encoding_format")
            && ef.as_str() != Some(self.manifest.encoding_format.as_str())
        {
            return Err(at(&format!("encoding_format must be {:?}", self.manifest.encoding_format)));
        }
        let texts: Vec<&str> = match body.get("input") {
            Some(Value::String(s)) => vec![s.as_str()],
            Some(Value::Array(arr)) => {
                if arr.is_empty() || arr.len() > MAX_EMBED_INPUTS {
                    return Err(at(&format!("input array must have 1..={MAX_EMBED_INPUTS} strings")));
                }
                arr.iter()
                    .map(|x| x.as_str().ok_or_else(|| at("every input element must be a string")))
                    .collect::<Result<Vec<_>>>()?
            }
            _ => return Err(at("input must be a string or an array of strings")),
        };
        let mut total_in = 0u64;
        for (j, s) in texts.iter().enumerate() {
            let n = self.tokens(s)?;
            if n > self.manifest.max_input_tokens {
                return Err(at(&format!("input[{j}]: {n} tokens exceed the limit {}", self.manifest.max_input_tokens)));
            }
            total_in = total_in.checked_add(n).ok_or("token overflow")?;
        }
        Ok(EmbedLineSpec {
            quote: LineQuote { custom_id: id.to_string(), input_tokens: total_in, max_output_tokens: 0 },
            inputs: texts.len(),
        })
    }

    fn quote_specs(&self, input: &[u8]) -> Result<(Vec<EmbedLineSpec>, Quote)> {
        let rows = lines(input, "input")?;
        if rows.len() as u64 > self.manifest.max_lines {
            return Err(format!("input: {} lines exceed the manifest limit {}", rows.len(), self.manifest.max_lines));
        }
        let mut seen = std::collections::HashSet::new();
        let (mut total, mut tin) = (0u128, 0u64);
        let mut specs = Vec::with_capacity(rows.len());
        let mut out = Vec::with_capacity(rows.len());
        for (i, v) in rows.iter().enumerate() {
            let s = self.parse_line(v, i)?;
            if !seen.insert(s.quote.custom_id.clone()) {
                return Err(format!("input line {}: duplicate custom_id {:?}", i + 1, s.quote.custom_id));
            }
            total = mul_add(total, s.quote.input_tokens, self.manifest.price_in_per_1k)?;
            tin = tin.checked_add(s.quote.input_tokens).ok_or("token overflow")?;
            out.push(s.quote.clone());
            specs.push(s);
        }
        Ok((specs, Quote { lines: out, input_tokens: tin, max_output_tokens: 0, max_price: per_1k(total)? }))
    }

    pub fn quote(&self, input: &[u8]) -> Result<Quote> {
        Ok(self.quote_specs(input)?.1)
    }

    fn verify_success(&self, r: &Map<String, Value>, expected_inputs: usize) -> std::result::Result<bool, String> {
        if let Some(k) = r.keys().find(|k| !matches!(k.as_str(), "status_code" | "request_id" | "body")) {
            return Err(format!("response key {k:?} is not allowed"));
        }
        if r.get("request_id").is_some_and(|v| !v.is_string()) {
            return Err("response.request_id must be a string".into());
        }
        let code = r.get("status_code").and_then(Value::as_u64).ok_or("response.status_code must be an integer")?;
        if code != 200 {
            return Ok(false);
        }
        let data = r.get("body").and_then(|b| b.get("data")).and_then(Value::as_array).ok_or("response.body.data must be an array")?;
        if data.len() != expected_inputs {
            return Err(format!("response.body.data has {} items, expected {expected_inputs}", data.len()));
        }
        let dim = usize::try_from(self.manifest.dimensions).map_err(|e| e.to_string())?;
        for (j, item) in data.iter().enumerate() {
            let o = item.as_object().ok_or_else(|| format!("data[{j}] must be an object"))?;
            if o.get("index").and_then(Value::as_u64) != Some(j as u64) {
                return Err(format!("data[{j}].index must be {j}"));
            }
            let emb = o.get("embedding").and_then(Value::as_array).ok_or_else(|| format!("data[{j}].embedding must be an array"))?;
            if emb.len() != dim {
                return Err(format!("data[{j}].embedding has {} dims, expected {dim}", emb.len()));
            }
            if self.manifest.encoding_format == "int8" {
                for (k, val) in emb.iter().enumerate() {
                    let Some(n) = val.as_i64() else {
                        return Err(format!("data[{j}].embedding[{k}] must be an integer"));
                    };
                    if !(-127..=127).contains(&n) {
                        return Err(format!("data[{j}].embedding[{k}] out of -127..=127"));
                    }
                }
            } else {
                let mut norm_sq_q60 = 0u128;
                let mut overflowed = false;
                for (k, val) in emb.iter().enumerate() {
                    let Some(f) = val.as_f64().filter(|x| x.is_finite()) else {
                        return Err(format!("data[{j}].embedding[{k}] must be a finite number"));
                    };
                    if self.manifest.normalize {
                        let q = f64_abs_q30(f).ok_or_else(|| format!("data[{j}].embedding[{k}] must be a finite number"))?;
                        if q == u64::MAX {
                            overflowed = true;
                        } else {
                            norm_sq_q60 = norm_sq_q60.saturating_add(u128::from(q).saturating_mul(u128::from(q)));
                        }
                    }
                }
                if self.manifest.normalize && (overflowed || !(NORM_SQ_MIN_Q60..=NORM_SQ_MAX_Q60).contains(&norm_sq_q60)) {
                    return Err(format!("data[{j}].embedding is not unit L2-normalized"));
                }
            }
        }
        Ok(true)
    }

    pub fn metered(&self, input: &[u8], result: &[u8]) -> Result<Usage> {
        let (specs, _) = self.quote_specs(input)?;
        let rows = lines(result, "result")?;
        if rows.len() != specs.len() {
            return Err(format!("result has {} lines, input has {}", rows.len(), specs.len()));
        }
        let (mut total, mut tin, mut ok) = (0u128, 0u64, 0u64);
        let mut out = Vec::with_capacity(rows.len());
        for (i, (v, spec)) in rows.iter().zip(&specs).enumerate() {
            let at = |m: &str| format!("result line {}: {m}", i + 1);
            let o = v.as_object().ok_or_else(|| at("must be a JSON object"))?;
            exact_keys(o, &["id", "custom_id", "response", "error"], &at("result"))?;
            if !o.get("id").is_some_and(Value::is_string) {
                return Err(at("id must be a string"));
            }
            if o.get("custom_id").and_then(Value::as_str) != Some(spec.quote.custom_id.as_str()) {
                return Err(at(&format!("custom_id must be {:?} (same order as input)", spec.quote.custom_id)));
            }
            let succeeded = match (o.get("response"), o.get("error")) {
                (Some(Value::Null), Some(Value::Object(e))) => {
                    exact_keys(e, &["code", "message"], &at("error"))?;
                    if !e.values().all(Value::is_string) {
                        return Err(at("error code and message must be strings"));
                    }
                    false
                }
                (Some(Value::Object(r)), Some(Value::Null)) => self.verify_success(r, spec.inputs).map_err(|m| at(&m))?,
                _ => return Err(at("exactly one of response and error must be null")),
            };
            if succeeded {
                total = mul_add(total, spec.quote.input_tokens, self.manifest.price_in_per_1k)?;
                tin = tin.checked_add(spec.quote.input_tokens).ok_or("token overflow")?;
                ok += 1;
                out.push(LineUsage { input_tokens: spec.quote.input_tokens, output_tokens: Some(0) });
            } else {
                out.push(LineUsage { input_tokens: spec.quote.input_tokens, output_tokens: None });
            }
        }
        Ok(Usage { lines: out, succeeded: ok, input_tokens: tin, output_tokens: 0, cost: per_1k(total)? })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RerankManifest {
    pub eval_suite_hash: String,
    pub kernel_profile: String,
    pub max_documents: u64,
    pub max_input_tokens: u64,
    pub max_lines: u64,
    pub model_weights_hash: String,
    pub name: String,
    pub price_in_per_1k: u64,
    pub quantization: String,
    pub runtime: String,
    pub scoring: String,
    pub tokenizer_sha256: String,
}

const RERANK_KEYS: [&str; 13] = [
    "eval_suite_hash",
    "kernel_profile",
    "kind",
    "max_documents",
    "max_input_tokens",
    "max_lines",
    "model_weights_hash",
    "name",
    "price_in_per_1k",
    "quantization",
    "runtime",
    "scoring",
    "tokenizer_sha256",
];

impl RerankManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("manifest: {e}"))?;
        let m = v.as_object().ok_or("manifest: must be a JSON object")?;
        exact_keys(m, &RERANK_KEYS, "rerank manifest")?;
        if m.get("kind").and_then(Value::as_str) != Some(RERANK_KIND) {
            return Err(format!("manifest: kind must be {RERANK_KIND:?}"));
        }
        let scoring = text_field(m, "scoring", 16)?;
        if !matches!(scoring.as_str(), "logits" | "sigmoid") {
            return Err("manifest: scoring must be \"logits\" or \"sigmoid\"".into());
        }
        let out = Self {
            eval_suite_hash: hash_field(m, "eval_suite_hash")?,
            kernel_profile: text_field(m, "kernel_profile", 128)?,
            max_documents: int_field(m, "max_documents", 1, MAX_DOCUMENTS)?,
            max_input_tokens: int_field(m, "max_input_tokens", 1, MAX_TOKEN_LIMIT)?,
            max_lines: int_field(m, "max_lines", 1, MAX_TOKEN_LIMIT)?,
            model_weights_hash: hash_field(m, "model_weights_hash")?,
            name: check_name(m)?,
            price_in_per_1k: int_field(m, "price_in_per_1k", 1, MAX_PRICE_PER_1K)?,
            quantization: text_field(m, "quantization", 128)?,
            runtime: text_field(m, "runtime", 128)?,
            scoring,
            tokenizer_sha256: check_tok_sha(m)?,
        };
        if out.encode().as_bytes() != bytes {
            return Err("manifest: not in canonical form (sorted keys, no whitespace, no trailing newline)".into());
        }
        Ok(out)
    }

    pub fn encode(&self) -> String {
        format!(
            "{{\"eval_suite_hash\":\"{}\",\"kernel_profile\":\"{}\",\"kind\":\"{RERANK_KIND}\",\"max_documents\":{},\
             \"max_input_tokens\":{},\"max_lines\":{},\"model_weights_hash\":\"{}\",\"name\":\"{}\",\"price_in_per_1k\":{},\
             \"quantization\":\"{}\",\"runtime\":\"{}\",\"scoring\":\"{}\",\"tokenizer_sha256\":\"{}\"}}",
            self.eval_suite_hash,
            self.kernel_profile,
            self.max_documents,
            self.max_input_tokens,
            self.max_lines,
            self.model_weights_hash,
            self.name,
            self.price_in_per_1k,
            self.quantization,
            self.runtime,
            self.scoring,
            self.tokenizer_sha256,
        )
    }
}

pub struct RerankMeter {
    pub manifest: RerankManifest,
    pub hash: Hash48,
    tokenizer: Tokenizer,
}

impl std::fmt::Debug for RerankMeter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RerankMeter").field("name", &self.manifest.name).field("hash", &self.hash).finish_non_exhaustive()
    }
}

struct RerankLineSpec {
    quote: LineQuote,
    doc_count: usize,
    top_n: usize,
}

impl RerankMeter {
    pub fn new(manifest_bytes: &[u8], tokenizer_json: &[u8]) -> Result<Self> {
        let manifest = RerankManifest::parse(manifest_bytes)?;
        let tokenizer = load_tokenizer(&manifest.tokenizer_sha256, tokenizer_json)?;
        Ok(Self { hash: manifest_hash(manifest_bytes), manifest, tokenizer })
    }

    pub fn tokens(&self, s: &str) -> Result<u64> {
        let e = self.tokenizer.encode(s, false).map_err(|e| format!("tokenizer: {e}"))?;
        Ok(e.len() as u64)
    }

    fn parse_line(&self, v: &Value, i: usize) -> Result<RerankLineSpec> {
        let at = |m: &str| format!("input line {}: {m}", i + 1);
        let o = v.as_object().ok_or_else(|| at("must be a JSON object"))?;
        exact_keys(o, &["custom_id", "method", "url", "body"], &at("request"))?;
        let id = custom_id(o.get("custom_id")).ok_or_else(|| at("custom_id must be 1..=64 printable ASCII characters"))?;
        if o.get("method").and_then(Value::as_str) != Some("POST") || o.get("url").and_then(Value::as_str) != Some(RERANK_ENDPOINT) {
            return Err(at(&format!("method must be POST and url {RERANK_ENDPOINT}")));
        }
        let body = o.get("body").and_then(Value::as_object).ok_or_else(|| at("body must be an object"))?;
        if let Some(k) = body.keys().find(|k| !matches!(k.as_str(), "model" | "query" | "documents" | "top_n")) {
            return Err(at(&format!("body key {k:?} is not supported")));
        }
        if body.get("model").and_then(Value::as_str) != Some(self.manifest.name.as_str()) {
            return Err(at(&format!("body.model must be {:?}", self.manifest.name)));
        }
        let query = body.get("query").and_then(Value::as_str).ok_or_else(|| at("query must be a string"))?;
        let docs = body.get("documents").and_then(Value::as_array).ok_or_else(|| at("documents must be an array"))?;
        if docs.is_empty() || docs.len() as u64 > self.manifest.max_documents {
            return Err(at(&format!("documents must have 1..={} entries", self.manifest.max_documents)));
        }
        let top_n = match body.get("top_n") {
            None => docs.len(),
            Some(x) => {
                let n = x.as_u64().ok_or_else(|| at("top_n must be an integer"))?;
                if n == 0 || n > docs.len() as u64 {
                    return Err(at(&format!("top_n must be in 1..={}", docs.len())));
                }
                usize::try_from(n).map_err(|e| e.to_string())?
            }
        };
        let q_tok = self.tokens(query)?;
        let mut total_in = 0u64;
        for (j, d) in docs.iter().enumerate() {
            let text = d.as_str().ok_or_else(|| at(&format!("documents[{j}] must be a string")))?;
            let pair_tok = q_tok
                .checked_add(self.tokens(text)?)
                .and_then(|x| x.checked_add(TOKENS_PER_MESSAGE))
                .ok_or("token overflow")?;
            if pair_tok > self.manifest.max_input_tokens {
                return Err(at(&format!("pair {j}: {pair_tok} tokens exceed the limit {}", self.manifest.max_input_tokens)));
            }
            total_in = total_in.checked_add(pair_tok).ok_or("token overflow")?;
        }
        Ok(RerankLineSpec {
            quote: LineQuote { custom_id: id.to_string(), input_tokens: total_in, max_output_tokens: 0 },
            doc_count: docs.len(),
            top_n,
        })
    }

    fn quote_specs(&self, input: &[u8]) -> Result<(Vec<RerankLineSpec>, Quote)> {
        let rows = lines(input, "input")?;
        if rows.len() as u64 > self.manifest.max_lines {
            return Err(format!("input: {} lines exceed the manifest limit {}", rows.len(), self.manifest.max_lines));
        }
        let mut seen = std::collections::HashSet::new();
        let (mut total, mut tin) = (0u128, 0u64);
        let mut specs = Vec::with_capacity(rows.len());
        let mut out = Vec::with_capacity(rows.len());
        for (i, v) in rows.iter().enumerate() {
            let s = self.parse_line(v, i)?;
            if !seen.insert(s.quote.custom_id.clone()) {
                return Err(format!("input line {}: duplicate custom_id {:?}", i + 1, s.quote.custom_id));
            }
            total = mul_add(total, s.quote.input_tokens, self.manifest.price_in_per_1k)?;
            tin = tin.checked_add(s.quote.input_tokens).ok_or("token overflow")?;
            out.push(s.quote.clone());
            specs.push(s);
        }
        Ok((specs, Quote { lines: out, input_tokens: tin, max_output_tokens: 0, max_price: per_1k(total)? }))
    }

    pub fn quote(&self, input: &[u8]) -> Result<Quote> {
        Ok(self.quote_specs(input)?.1)
    }

    fn verify_success(&self, r: &Map<String, Value>, doc_count: usize, top_n: usize) -> std::result::Result<bool, String> {
        if let Some(k) = r.keys().find(|k| !matches!(k.as_str(), "status_code" | "request_id" | "body")) {
            return Err(format!("response key {k:?} is not allowed"));
        }
        if r.get("request_id").is_some_and(|v| !v.is_string()) {
            return Err("response.request_id must be a string".into());
        }
        let code = r.get("status_code").and_then(Value::as_u64).ok_or("response.status_code must be an integer")?;
        if code != 200 {
            return Ok(false);
        }
        let results = r.get("body").and_then(|b| b.get("results")).and_then(Value::as_array).ok_or("response.body.results must be an array")?;
        if results.len() != top_n {
            return Err(format!("response.body.results has {} entries, expected {top_n}", results.len()));
        }
        let mut seen = std::collections::HashSet::with_capacity(top_n);
        let mut prev: Option<(f64, usize)> = None;
        for (j, item) in results.iter().enumerate() {
            let o = item.as_object().ok_or_else(|| format!("results[{j}] must be an object"))?;
            let idx = o
                .get("index")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n < doc_count)
                .ok_or_else(|| format!("results[{j}].index must be in 0..{doc_count}"))?;
            if !seen.insert(idx) {
                return Err(format!("results[{j}].index {idx} is duplicated"));
            }
            let score = o
                .get("relevance_score")
                .and_then(Value::as_f64)
                .filter(|x| x.is_finite())
                .ok_or_else(|| format!("results[{j}].relevance_score must be a finite number"))?;
            if self.manifest.scoring == "sigmoid" && !(0.0..=1.0).contains(&score) {
                return Err(format!("results[{j}].relevance_score {score} outside [0, 1] for sigmoid scoring"));
            }
            if let Some((ps, pi)) = prev
                && (score > ps || (score == ps && idx < pi))
            {
                return Err(format!("results[{j}] is not sorted by descending relevance_score and ascending index"));
            }
            prev = Some((score, idx));
        }
        Ok(true)
    }

    pub fn metered(&self, input: &[u8], result: &[u8]) -> Result<Usage> {
        let (specs, _) = self.quote_specs(input)?;
        let rows = lines(result, "result")?;
        if rows.len() != specs.len() {
            return Err(format!("result has {} lines, input has {}", rows.len(), specs.len()));
        }
        let (mut total, mut tin, mut ok) = (0u128, 0u64, 0u64);
        let mut out = Vec::with_capacity(rows.len());
        for (i, (v, spec)) in rows.iter().zip(&specs).enumerate() {
            let at = |m: &str| format!("result line {}: {m}", i + 1);
            let o = v.as_object().ok_or_else(|| at("must be a JSON object"))?;
            exact_keys(o, &["id", "custom_id", "response", "error"], &at("result"))?;
            if !o.get("id").is_some_and(Value::is_string) {
                return Err(at("id must be a string"));
            }
            if o.get("custom_id").and_then(Value::as_str) != Some(spec.quote.custom_id.as_str()) {
                return Err(at(&format!("custom_id must be {:?} (same order as input)", spec.quote.custom_id)));
            }
            let succeeded = match (o.get("response"), o.get("error")) {
                (Some(Value::Null), Some(Value::Object(e))) => {
                    exact_keys(e, &["code", "message"], &at("error"))?;
                    if !e.values().all(Value::is_string) {
                        return Err(at("error code and message must be strings"));
                    }
                    false
                }
                (Some(Value::Object(r)), Some(Value::Null)) => self.verify_success(r, spec.doc_count, spec.top_n).map_err(|m| at(&m))?,
                _ => return Err(at("exactly one of response and error must be null")),
            };
            if succeeded {
                total = mul_add(total, spec.quote.input_tokens, self.manifest.price_in_per_1k)?;
                tin = tin.checked_add(spec.quote.input_tokens).ok_or("token overflow")?;
                ok += 1;
                out.push(LineUsage { input_tokens: spec.quote.input_tokens, output_tokens: Some(0) });
            } else {
                out.push(LineUsage { input_tokens: spec.quote.input_tokens, output_tokens: None });
            }
        }
        Ok(Usage { lines: out, succeeded: ok, input_tokens: tin, output_tokens: 0, cost: per_1k(total)? })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::pricing::tests::TOY_TOKENIZER;

    fn tok_sha() -> String {
        hex::encode(Sha256::digest(TOY_TOKENIZER.as_bytes()))
    }

    pub(crate) fn embed_manifest(dim: u64, fmt: &str, normalize: bool, price: u64) -> EmbeddingManifest {
        EmbeddingManifest {
            dimensions: dim,
            encoding_format: fmt.into(),
            eval_suite_hash: format!("sha256:{}", "11".repeat(32)),
            kernel_profile: "pouw-int7-v1".into(),
            max_input_tokens: 512,
            max_lines: 64,
            model_weights_hash: format!("sha256:{}", "22".repeat(32)),
            name: "bmx-embed-1".into(),
            normalize,
            pooling: "mean".into(),
            price_in_per_1k: price,
            quantization: "int7-per-row".into(),
            runtime: "bombyx-worker-1".into(),
            tokenizer_sha256: tok_sha(),
        }
    }

    pub(crate) fn rerank_manifest(scoring: &str, price: u64) -> RerankManifest {
        RerankManifest {
            eval_suite_hash: format!("sha256:{}", "33".repeat(32)),
            kernel_profile: "pouw-int7-v1".into(),
            max_documents: 32,
            max_input_tokens: 512,
            max_lines: 64,
            model_weights_hash: format!("sha256:{}", "44".repeat(32)),
            name: "bmx-rerank-1".into(),
            price_in_per_1k: price,
            quantization: "int7-per-row".into(),
            runtime: "bombyx-worker-1".into(),
            scoring: scoring.into(),
            tokenizer_sha256: tok_sha(),
        }
    }

    #[test]
    fn embedding_manifest_quote_and_metered() {
        let m = embed_manifest(2, "float", true, 5_000);
        let enc = m.encode();
        assert_eq!(EmbeddingManifest::parse(enc.as_bytes()).unwrap(), m);
        assert!(is_embedding_manifest(enc.as_bytes()));
        assert!(!is_rerank_manifest(enc.as_bytes()));

        let meter = EmbeddingMeter::new(enc.as_bytes(), TOY_TOKENIZER.as_bytes()).unwrap();
        let input = format!(
            "{}\n{}\n",
            json!({"custom_id":"e1","method":"POST","url":"/v1/embeddings","body":{"model":"bmx-embed-1","input":["a b","a"]}}),
            json!({"custom_id":"e2","method":"POST","url":"/v1/embeddings","body":{"model":"bmx-embed-1","input":"a"}}),
        );
        let q = meter.quote(input.as_bytes()).unwrap();
        assert_eq!(q.input_tokens, 4);
        assert_eq!(q.max_output_tokens, 0);
        assert_eq!(q.max_price.atoms(), 20);

        let res = format!(
            "{}\n{}\n",
            json!({"id":"r1","custom_id":"e1","response":{"status_code":200,"body":{"object":"list","model":"bmx-embed-1","data":[{"object":"embedding","index":0,"embedding":[0.6,0.8]},{"object":"embedding","index":1,"embedding":[1.0,0.0]}]}},"error":null}),
            json!({"id":"r2","custom_id":"e2","response":null,"error":{"code":"failed","message":"oom"}}),
        );
        let u = meter.metered(input.as_bytes(), res.as_bytes()).unwrap();
        assert_eq!((u.succeeded, u.input_tokens, u.output_tokens, u.cost.atoms()), (1, 3, 0, 15));

        let bad_norm = format!(
            "{}\n{}\n",
            json!({"id":"r1","custom_id":"e1","response":{"status_code":200,"body":{"object":"list","model":"bmx-embed-1","data":[{"object":"embedding","index":0,"embedding":[0.0,0.0]},{"object":"embedding","index":1,"embedding":[1.0,0.0]}]}},"error":null}),
            json!({"id":"r2","custom_id":"e2","response":null,"error":{"code":"failed","message":"oom"}}),
        );
        assert!(meter.metered(input.as_bytes(), bad_norm.as_bytes()).unwrap_err().contains("L2-normalized"));

        let mi8 = embed_manifest(2, "int8", false, 1_000).encode();
        let meter8 = EmbeddingMeter::new(mi8.as_bytes(), TOY_TOKENIZER.as_bytes()).unwrap();
        let in8 = format!("{}\n", json!({"custom_id":"i1","method":"POST","url":"/v1/embeddings","body":{"model":"bmx-embed-1","input":"a","encoding_format":"int8"}}));
        let ok8 = format!("{}\n", json!({"id":"r1","custom_id":"i1","response":{"status_code":200,"body":{"data":[{"index":0,"embedding":[-127,127]}]}},"error":null}));
        assert_eq!(meter8.metered(in8.as_bytes(), ok8.as_bytes()).unwrap().succeeded, 1);
        let bad8 = format!("{}\n", json!({"id":"r1","custom_id":"i1","response":{"status_code":200,"body":{"data":[{"index":0,"embedding":[-128,0]}]}},"error":null}));
        assert!(meter8.metered(in8.as_bytes(), bad8.as_bytes()).unwrap_err().contains("-127..=127"));
    }

    #[test]
    fn rerank_manifest_quote_and_metered() {
        let m = rerank_manifest("sigmoid", 2_000);
        let enc = m.encode();
        assert_eq!(RerankManifest::parse(enc.as_bytes()).unwrap(), m);
        assert!(is_rerank_manifest(enc.as_bytes()));

        let meter = RerankMeter::new(enc.as_bytes(), TOY_TOKENIZER.as_bytes()).unwrap();
        let input = format!(
            "{}\n",
            json!({"custom_id":"r1","method":"POST","url":"/v1/rerank","body":{"model":"bmx-rerank-1","query":"a","documents":["b","a b","a"],"top_n":2}}),
        );
        let q = meter.quote(input.as_bytes()).unwrap();
        assert_eq!(q.input_tokens, (1 + 1 + 5) + (1 + 2 + 5) + (1 + 1 + 5));
        assert_eq!(q.max_price.atoms(), (22u64 * 2000).div_ceil(1000));

        let ok = format!(
            "{}\n",
            json!({"id":"x1","custom_id":"r1","response":{"status_code":200,"body":{"object":"list","model":"bmx-rerank-1","results":[{"index":1,"relevance_score":0.9},{"index":2,"relevance_score":0.9}]}},"error":null}),
        );
        let u = meter.metered(input.as_bytes(), ok.as_bytes()).unwrap();
        assert_eq!((u.succeeded, u.input_tokens, u.cost.atoms()), (1, 22, 44));

        let bad_tie = format!(
            "{}\n",
            json!({"id":"x1","custom_id":"r1","response":{"status_code":200,"body":{"results":[{"index":2,"relevance_score":0.9},{"index":1,"relevance_score":0.9}]}},"error":null}),
        );
        assert!(meter.metered(input.as_bytes(), bad_tie.as_bytes()).unwrap_err().contains("sorted"));

        let bad_range = format!(
            "{}\n",
            json!({"id":"x1","custom_id":"r1","response":{"status_code":200,"body":{"results":[{"index":1,"relevance_score":1.5},{"index":0,"relevance_score":0.1}]}},"error":null}),
        );
        assert!(meter.metered(input.as_bytes(), bad_range.as_bytes()).unwrap_err().contains("sigmoid"));

        let bad_dup = format!(
            "{}\n",
            json!({"id":"x1","custom_id":"r1","response":{"status_code":200,"body":{"results":[{"index":1,"relevance_score":0.9},{"index":1,"relevance_score":0.8}]}},"error":null}),
        );
        assert!(meter.metered(input.as_bytes(), bad_dup.as_bytes()).unwrap_err().contains("duplicated"));
    }
}
