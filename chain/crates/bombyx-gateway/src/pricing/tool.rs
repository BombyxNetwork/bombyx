use bombyx_primitives::Hash48;
use bombyx_wallet::Result;
use bombyx_wallet::service::manifest_hash;
use bombyx_webx::tool::{self as webx, Article, Runtime};
use serde_json::{Map, Value};

use super::{
    LineQuote, LineUsage, Meter, Quote, TOKENS_PER_MESSAGE, TOKENS_PER_REQUEST, Usage, custom_id,
    exact_keys, hash_field, int_field, lines, lower_hex, mul_add, per_1k, text_field,
};

pub const KIND: &str = "tool";
pub const CONFIDENCE_MAX: u64 = 1000;
pub const MAX_INPUT_BYTES: u64 = 4 << 20;
pub const MAX_FALLBACK_INPUT_BYTES: u64 = 256 << 10;
pub const MAX_URL_CHARS: usize = 2048;
pub const MAX_PRICE_PER_CALL: u64 = (1 << 53) - 1;
const MAX_LINES: u64 = 1 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolManifest {
    pub escalate_below: u64,
    pub eval_suite_hash: String,
    pub fallback_manifest_hash: String,
    pub fallback_max_input_bytes: u64,
    pub fallback_max_output_tokens: u64,
    pub features_hash: String,
    pub max_input_bytes: u64,
    pub max_lines: u64,
    pub model_weights_hash: String,
    pub name: String,
    pub price_per_call: u64,
    pub runtime: String,
    pub tool: String,
    pub vectors_hash: String,
}

const KEYS: [&str; 15] = [
    "escalate_below",
    "eval_suite_hash",
    "fallback_manifest_hash",
    "fallback_max_input_bytes",
    "fallback_max_output_tokens",
    "features_hash",
    "kind",
    "max_input_bytes",
    "max_lines",
    "model_weights_hash",
    "name",
    "price_per_call",
    "runtime",
    "tool",
    "vectors_hash",
];

pub fn is_tool_manifest(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Value>(bytes)
        .is_ok_and(|v| v.get("kind").and_then(Value::as_str) == Some(KIND))
}

impl ToolManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("manifest: {e}"))?;
        let m = v.as_object().ok_or("manifest: must be a JSON object")?;
        exact_keys(m, &KEYS, "tool manifest")?;
        if m.get("kind").and_then(Value::as_str) != Some(KIND) {
            return Err(format!("manifest: kind must be {KIND:?}"));
        }
        let name = text_field(m, "name", 64)?;
        if !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        {
            return Err("manifest: name must match [a-z0-9._-]{1,64}".into());
        }
        let tool = text_field(m, "tool", 64)?;
        if tool != webx::TOOL {
            return Err(format!("manifest: tool must be {:?}", webx::TOOL));
        }
        let fallback_manifest_hash = text_field(m, "fallback_manifest_hash", 96)?;
        if fallback_manifest_hash.len() != 96 || !lower_hex(&fallback_manifest_hash) {
            return Err("manifest: fallback_manifest_hash must be 96 lowercase hex digits".into());
        }
        let out = Self {
            escalate_below: int_field(m, "escalate_below", 0, CONFIDENCE_MAX)?,
            eval_suite_hash: hash_field(m, "eval_suite_hash")?,
            fallback_manifest_hash,
            fallback_max_input_bytes: int_field(
                m,
                "fallback_max_input_bytes",
                1,
                MAX_FALLBACK_INPUT_BYTES,
            )?,
            fallback_max_output_tokens: int_field(m, "fallback_max_output_tokens", 1, 1 << 20)?,
            features_hash: hash_field(m, "features_hash")?,
            max_input_bytes: int_field(m, "max_input_bytes", 1, MAX_INPUT_BYTES)?,
            max_lines: int_field(m, "max_lines", 1, MAX_LINES)?,
            model_weights_hash: hash_field(m, "model_weights_hash")?,
            name,
            price_per_call: int_field(m, "price_per_call", 1, MAX_PRICE_PER_CALL)?,
            runtime: text_field(m, "runtime", 128)?,
            tool,
            vectors_hash: hash_field(m, "vectors_hash")?,
        };
        if out.encode().as_bytes() != bytes {
            return Err(
                "manifest: not in canonical form (sorted keys, no whitespace, no trailing newline)"
                    .into(),
            );
        }
        Ok(out)
    }

    pub fn encode(&self) -> String {
        format!(
            "{{\"escalate_below\":{},\"eval_suite_hash\":\"{}\",\"fallback_manifest_hash\":\"{}\",\"fallback_max_input_bytes\":{},\
             \"fallback_max_output_tokens\":{},\"features_hash\":\"{}\",\"kind\":\"{KIND}\",\"max_input_bytes\":{},\"max_lines\":{},\
             \"model_weights_hash\":\"{}\",\"name\":\"{}\",\"price_per_call\":{},\"runtime\":\"{}\",\"tool\":\"{}\",\"vectors_hash\":\"{}\"}}",
            self.escalate_below,
            self.eval_suite_hash,
            self.fallback_manifest_hash,
            self.fallback_max_input_bytes,
            self.fallback_max_output_tokens,
            self.features_hash,
            self.max_input_bytes,
            self.max_lines,
            self.model_weights_hash,
            self.name,
            self.price_per_call,
            self.runtime,
            self.tool,
            self.vectors_hash,
        )
    }

    pub fn url(&self) -> String {
        format!("/v1/bombyx/tools/{}", self.tool)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolLine {
    pub custom_id: String,
    pub html: String,
    pub url: String,
    pub escalate: bool,
}

pub struct ToolMeter {
    pub manifest: ToolManifest,
    pub hash: Hash48,
    pub fallback: Meter,
    pub runtime: Runtime,
}

impl std::fmt::Debug for ToolMeter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolMeter")
            .field("name", &self.manifest.name)
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolResult {
    pub confidence: u16,
    pub escalated: bool,
    pub output: Article,
    pub fallback_content: Option<String>,
}

impl ToolResult {
    pub fn body(&self) -> Value {
        let mut o = Map::new();
        o.insert("confidence".into(), Value::from(self.confidence));
        o.insert("escalated".into(), Value::Bool(self.escalated));
        if let Some(c) = &self.fallback_content {
            o.insert("fallback_content".into(), Value::String(c.clone()));
        }
        o.insert("output".into(), self.output.to_value());
        o.insert("tool".into(), Value::String(webx::TOOL.into()));
        Value::Object(o)
    }
}

impl ToolMeter {
    pub fn new(manifest_bytes: &[u8], weights: &[u8], fallback: Meter) -> Result<Self> {
        let manifest = ToolManifest::parse(manifest_bytes)?;
        if fallback.hash.to_string() != manifest.fallback_manifest_hash {
            return Err("fallback manifest does not match fallback_manifest_hash".into());
        }
        if manifest.fallback_max_output_tokens > fallback.manifest.max_output_tokens {
            return Err(format!(
                "fallback_max_output_tokens exceeds the fallback model limit {}",
                fallback.manifest.max_output_tokens
            ));
        }
        if manifest.runtime != webx::RUNTIME {
            return Err(format!(
                "runtime {:?} is not supported (this build runs {:?})",
                manifest.runtime,
                webx::RUNTIME
            ));
        }
        if manifest.features_hash != webx::features_hash() {
            return Err("features_hash does not match this runtime's feature set".into());
        }
        let runtime = Runtime::from_weights(weights)?;
        if runtime.weights_hash != manifest.model_weights_hash {
            return Err("weights file does not match model_weights_hash".into());
        }
        Ok(Self {
            hash: manifest_hash(manifest_bytes),
            manifest,
            fallback,
            runtime,
        })
    }

    pub fn escalated(&self, line: &ToolLine, confidence: u16) -> bool {
        line.escalate && u64::from(confidence) < self.manifest.escalate_below
    }

    pub fn run(&self, line: &ToolLine) -> (Article, u16, bool) {
        let r = self.runtime.run(&line.html, &line.url);
        let e = self.escalated(line, r.confidence);
        (r.output, r.confidence, e)
    }

    pub fn fallback_body(&self, line: &ToolLine) -> Value {
        webx::fallback_body(
            &self.fallback.manifest.name,
            &line.html,
            &line.url,
            usize::try_from(self.manifest.fallback_max_input_bytes).unwrap_or(usize::MAX),
            self.manifest.fallback_max_output_tokens,
        )
    }

    fn fallback_input_tokens(&self, line: &ToolLine) -> Result<u64> {
        let msgs = webx::fallback_messages(
            &line.html,
            &line.url,
            usize::try_from(self.manifest.fallback_max_input_bytes).unwrap_or(usize::MAX),
        );
        let mut n = TOKENS_PER_REQUEST;
        for m in msgs.as_array().into_iter().flatten() {
            let c = m["content"].as_str().unwrap_or_default();
            n = n
                .checked_add(
                    self.fallback
                        .tokens(c)?
                        .checked_add(TOKENS_PER_MESSAGE)
                        .ok_or("token overflow")?,
                )
                .ok_or("token overflow")?;
        }
        Ok(n)
    }

    pub fn parse_line(&self, v: &Value, i: usize) -> Result<ToolLine> {
        let at = |m: &str| format!("input line {}: {m}", i + 1);
        let o = v.as_object().ok_or_else(|| at("must be a JSON object"))?;
        exact_keys(o, &["custom_id", "method", "url", "body"], &at("request"))?;
        let id = custom_id(o.get("custom_id"))
            .ok_or_else(|| at("custom_id must be 1..=64 printable ASCII characters"))?;
        let url = self.manifest.url();
        if o.get("method").and_then(Value::as_str) != Some("POST")
            || o.get("url").and_then(Value::as_str) != Some(url.as_str())
        {
            return Err(at(&format!("method must be POST and url {url}")));
        }
        let body = o
            .get("body")
            .and_then(Value::as_object)
            .ok_or_else(|| at("body must be an object"))?;
        if let Some(k) = body
            .keys()
            .find(|k| !matches!(k.as_str(), "model" | "html" | "url" | "escalate"))
        {
            return Err(at(&format!("body key {k:?} is not supported")));
        }
        if body.get("model").and_then(Value::as_str) != Some(self.manifest.name.as_str()) {
            return Err(at(&format!("body.model must be {:?}", self.manifest.name)));
        }
        let html = body
            .get("html")
            .and_then(Value::as_str)
            .ok_or_else(|| at("body.html must be a string"))?;
        if html.is_empty() || html.len() as u64 > self.manifest.max_input_bytes {
            return Err(at(&format!(
                "body.html must be 1..={} bytes",
                self.manifest.max_input_bytes
            )));
        }
        let page_url = match body.get("url") {
            None => "",
            Some(u) => u
                .as_str()
                .filter(|u| (1..=MAX_URL_CHARS).contains(&u.chars().count()))
                .ok_or_else(|| at("body.url must be 1..=2048 characters"))?,
        };
        let escalate = match body.get("escalate") {
            None => true,
            Some(e) => e
                .as_bool()
                .ok_or_else(|| at("body.escalate must be a boolean"))?,
        };
        Ok(ToolLine {
            custom_id: id.to_string(),
            html: html.to_string(),
            url: page_url.to_string(),
            escalate,
        })
    }

    pub fn parse_input(&self, input: &[u8]) -> Result<Vec<ToolLine>> {
        let rows = lines(input, "input")?;
        if rows.len() as u64 > self.manifest.max_lines {
            return Err(format!(
                "input: {} lines exceed the manifest limit {}",
                rows.len(),
                self.manifest.max_lines
            ));
        }
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(rows.len());
        for (i, v) in rows.iter().enumerate() {
            let l = self.parse_line(v, i)?;
            if !seen.insert(l.custom_id.clone()) {
                return Err(format!(
                    "input line {}: duplicate custom_id {:?}",
                    i + 1,
                    l.custom_id
                ));
            }
            out.push(l);
        }
        Ok(out)
    }

    fn call_part(&self, acc: u128) -> Result<u128> {
        mul_add(acc, self.manifest.price_per_call, 1000)
    }

    fn line_quote(&self, l: &ToolLine, i: usize) -> Result<LineQuote> {
        if !l.escalate || self.manifest.escalate_below == 0 {
            return Ok(LineQuote {
                custom_id: l.custom_id.clone(),
                input_tokens: 0,
                max_output_tokens: 0,
            });
        }
        let n = self.fallback_input_tokens(l)?;
        if n > self.fallback.manifest.max_input_tokens {
            return Err(format!(
                "input line {}: fallback prompt has {n} tokens, over the fallback limit {}",
                i + 1,
                self.fallback.manifest.max_input_tokens
            ));
        }
        Ok(LineQuote {
            custom_id: l.custom_id.clone(),
            input_tokens: n,
            max_output_tokens: self.manifest.fallback_max_output_tokens,
        })
    }

    pub fn quote_lines(&self, rows: &[ToolLine]) -> Result<Quote> {
        let f = &self.fallback.manifest;
        let (mut total, mut tin, mut tout) = (0u128, 0u64, 0u64);
        let mut out = Vec::with_capacity(rows.len());
        for (i, l) in rows.iter().enumerate() {
            let q = self.line_quote(l, i)?;
            total = self.call_part(total)?;
            total = mul_add(total, q.input_tokens, f.price_in_per_1k)?;
            total = mul_add(total, q.max_output_tokens, f.price_out_per_1k)?;
            tin = tin.checked_add(q.input_tokens).ok_or("token overflow")?;
            tout = tout
                .checked_add(q.max_output_tokens)
                .ok_or("token overflow")?;
            out.push(q);
        }
        Ok(Quote {
            lines: out,
            input_tokens: tin,
            max_output_tokens: tout,
            max_price: per_1k(total)?,
        })
    }

    pub fn quote(&self, input: &[u8]) -> Result<Quote> {
        self.quote_lines(&self.parse_input(input)?)
    }

    pub fn check_success(
        &self,
        line: &ToolLine,
        body: &Value,
    ) -> std::result::Result<Option<String>, String> {
        let b = body.as_object().ok_or("response.body must be an object")?;
        let (output, confidence, escalated) = self.run(line);
        let want_keys: &[&str] = if escalated {
            &[
                "confidence",
                "escalated",
                "fallback_content",
                "output",
                "tool",
            ]
        } else {
            &["confidence", "escalated", "output", "tool"]
        };
        exact_keys(b, want_keys, "response.body")?;
        if b.get("tool").and_then(Value::as_str) != Some(webx::TOOL) {
            return Err(format!("response.body.tool must be {:?}", webx::TOOL));
        }
        if b.get("confidence").and_then(Value::as_u64) != Some(u64::from(confidence)) {
            return Err(format!("confidence must be {confidence}"));
        }
        if b.get("escalated").and_then(Value::as_bool) != Some(escalated) {
            return Err(format!("escalated must be {escalated}"));
        }
        if !escalated {
            if b.get("output") != Some(&output.to_value()) {
                return Err("output does not match the runtime result".into());
            }
            return Ok(None);
        }
        let content = b
            .get("fallback_content")
            .and_then(Value::as_str)
            .ok_or("fallback_content must be a string")?;
        let parsed = Article::parse(content).map_err(|e| format!("fallback_content: {e}"))?;
        let canonical = parsed.to_value();
        if b.get("output") != Some(&canonical) {
            return Err("output must equal the parsed fallback_content".into());
        }
        // Bill tokens on canonical compact JSON rather than raw fallback_content so whitespace,
        // redundant escapes, or duplicate keys cannot inflate billed fallback output tokens.
        let canon_str = serde_json::to_string(&canonical).map_err(|e| format!("canonical fallback json: {e}"))?;
        Ok(Some(canon_str))
    }

    pub fn metered(&self, input: &[u8], result: &[u8]) -> Result<Usage> {
        let rows = self.parse_input(input)?;
        let q = self.quote_lines(&rows)?;
        let res = lines(result, "result")?;
        if res.len() != rows.len() {
            return Err(format!(
                "result has {} lines, input has {}",
                res.len(),
                rows.len()
            ));
        }
        let f = &self.fallback.manifest;
        let (mut total, mut tin, mut tout, mut ok) = (0u128, 0u64, 0u64, 0u64);
        let mut out = Vec::with_capacity(res.len());
        for (i, ((v, l), lq)) in res.iter().zip(&rows).zip(&q.lines).enumerate() {
            let at = |m: &str| format!("result line {}: {m}", i + 1);
            let o = v.as_object().ok_or_else(|| at("must be a JSON object"))?;
            exact_keys(o, &["id", "custom_id", "response", "error"], &at("result"))?;
            if !o.get("id").is_some_and(Value::is_string) {
                return Err(at("id must be a string"));
            }
            if o.get("custom_id").and_then(Value::as_str) != Some(l.custom_id.as_str()) {
                return Err(at(&format!(
                    "custom_id must be {:?} (same order as input)",
                    l.custom_id
                )));
            }
            let success = match (o.get("response"), o.get("error")) {
                (Some(Value::Null), Some(Value::Object(e))) => {
                    exact_keys(e, &["code", "message"], &at("error"))?;
                    if !e.values().all(Value::is_string) {
                        return Err(at("error code and message must be strings"));
                    }
                    None
                }
                (Some(Value::Object(r)), Some(Value::Null)) => {
                    if let Some(k) = r
                        .keys()
                        .find(|k| !matches!(k.as_str(), "status_code" | "request_id" | "body"))
                    {
                        return Err(at(&format!("response key {k:?} is not allowed")));
                    }
                    if r.get("request_id").is_some_and(|v| !v.is_string()) {
                        return Err(at("response.request_id must be a string"));
                    }
                    match r.get("status_code").and_then(Value::as_u64) {
                        Some(200) => Some(
                            self.check_success(l, r.get("body").unwrap_or(&Value::Null))
                                .map_err(|m| at(&m))?,
                        ),
                        Some(_) => None,
                        None => return Err(at("response.status_code must be an integer")),
                    }
                }
                _ => return Err(at("exactly one of response and error must be null")),
            };
            let usage = match success {
                None => LineUsage {
                    input_tokens: lq.input_tokens,
                    output_tokens: None,
                },
                Some(fallback) => {
                    total = self.call_part(total)?;
                    let (n_in, n_out) = match fallback {
                        Some(c) => (
                            lq.input_tokens,
                            self.fallback
                                .tokens(&c)?
                                .min(self.manifest.fallback_max_output_tokens),
                        ),
                        None => (0, 0),
                    };
                    total = mul_add(total, n_in, f.price_in_per_1k)?;
                    total = mul_add(total, n_out, f.price_out_per_1k)?;
                    tin = tin.checked_add(n_in).ok_or("token overflow")?;
                    tout = tout.checked_add(n_out).ok_or("token overflow")?;
                    ok += 1;
                    LineUsage {
                        input_tokens: n_in,
                        output_tokens: Some(n_out),
                    }
                }
            };
            out.push(usage);
        }
        Ok(Usage {
            lines: out,
            succeeded: ok,
            input_tokens: tin,
            output_tokens: tout,
            cost: per_1k(total)?,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests;
