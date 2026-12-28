use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{Models, blocks, extract, features, fields};

pub const TOOL: &str = "extract-article";
pub const RUNTIME: &str = "bombyx-webx-1 html5ever-0.40.1";
pub const PARTS: [&str; 4] = ["author", "date", "main", "title"];
pub const ARTICLE_KEYS: [&str; 4] = ["author", "date", "text", "title"];

pub const SYSTEM_EXTRACT: &str = "Extract the main article from the text of a web page. \
Reply with a JSON object: title (the article headline), author (the byline name), \
date (publication date as YYYY-MM-DD) and text (the article body, one paragraph per line, \
without navigation, ads, comments or related links). Use null for a missing title, author or date, \
and an empty string when the page has no article. Copy text verbatim; do not summarize or translate.";

pub fn article_schema() -> Value {
    let nullable = |extra: Value| {
        let mut o = json!({"type": ["string", "null"]});
        if let (Some(o), Some(e)) = (o.as_object_mut(), extra.as_object()) {
            o.extend(e.clone());
        }
        o
    };
    json!({
        "additionalProperties": false,
        "properties": {
            "author": nullable(json!({})),
            "date": nullable(json!({"pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"})),
            "text": {"type": "string"},
            "title": nullable(json!({})),
        },
        "required": ["author", "date", "text", "title"],
        "type": "object",
    })
}

pub fn sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn canonical(v: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(v, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => out.push_str(&v.to_string()),
        Value::Number(n) if n.is_i64() || n.is_u64() => out.push_str(&n.to_string()),
        Value::Number(_) => return Err("non-integer number".into()),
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
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write_canonical(&o[k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn feature_lists() -> Value {
    json!({
        "author": fields::AUTHOR_NAMES,
        "date": fields::DATE_NAMES,
        "main": features::NAMES,
        "title": fields::TITLE_NAMES,
    })
}

pub fn features_hash() -> String {
    let s = canonical(&feature_lists()).unwrap_or_default();
    sha256(s.as_bytes())
}

pub fn pack(main: &str, title: &str, author: &str, date: &str) -> Result<String, String> {
    let mut o = Map::new();
    for (k, s) in [
        ("author", author),
        ("date", date),
        ("main", main),
        ("title", title),
    ] {
        o.insert(
            k.into(),
            serde_json::from_str(s).map_err(|e| format!("{k}: {e}"))?,
        );
    }
    let out = canonical(&Value::Object(o))?;
    Runtime::from_weights(out.as_bytes())?;
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Article {
    pub author: Option<String>,
    pub date: Option<String>,
    pub text: String,
    pub title: Option<String>,
}

fn opt(s: &Option<String>) -> Value {
    s.as_ref().map_or(Value::Null, |x| Value::String(x.clone()))
}

impl Article {
    pub fn to_value(&self) -> Value {
        let mut o = Map::new();
        o.insert("author".into(), opt(&self.author));
        o.insert("date".into(), opt(&self.date));
        o.insert("text".into(), Value::String(self.text.clone()));
        o.insert("title".into(), opt(&self.title));
        Value::Object(o)
    }

    pub fn encode(&self) -> String {
        canonical(&self.to_value()).unwrap_or_default()
    }

    pub fn from_value(v: &Value) -> Result<Article, String> {
        let o = v.as_object().ok_or("article must be a JSON object")?;
        if o.len() != ARTICLE_KEYS.len() || ARTICLE_KEYS.iter().any(|k| !o.contains_key(*k)) {
            return Err("article keys must be exactly author, date, text, title".into());
        }
        let field = |k: &str| match &o[k] {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s.clone())),
            _ => Err(format!("article {k} must be a string or null")),
        };
        let date = field("date")?;
        if let Some(d) = &date
            && !iso_date(d)
        {
            return Err("article date must be a valid YYYY-MM-DD date or null".into());
        }
        let text = o["text"]
            .as_str()
            .ok_or("article text must be a string")?
            .to_string();
        Ok(Article {
            author: field("author")?,
            date,
            text,
            title: field("title")?,
        })
    }

    pub fn parse(s: &str) -> Result<Article, String> {
        let v: Value = serde_json::from_str(s).map_err(|e| format!("article: {e}"))?;
        Article::from_value(&v)
    }
}

fn iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let p = &b[r];
        p.iter()
            .all(u8::is_ascii_digit)
            .then(|| p.iter().fold(0u32, |a, &c| a * 10 + u32::from(c - b'0')))
    };
    match (num(0..4), num(5..7), num(8..10)) {
        (Some(y), Some(m), Some(d)) => {
            y >= 1 && fields::month_days(y, m).is_some_and(|n| (1..=n).contains(&d))
        }
        _ => false,
    }
}

pub struct Runtime {
    pub models: Models,
    pub weights_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub output: Article,
    pub confidence: u16,
}

impl Runtime {
    pub fn from_weights(bytes: &[u8]) -> Result<Runtime, String> {
        let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("weights: {e}"))?;
        let o = v.as_object().ok_or("weights: must be a JSON object")?;
        if o.len() != PARTS.len() || PARTS.iter().any(|k| !o.contains_key(*k)) {
            return Err(format!("weights: keys must be exactly {PARTS:?}"));
        }
        if canonical(&v)?.as_bytes() != bytes {
            return Err("weights: not in canonical form".into());
        }
        let part = |k: &str| o[k].to_string();
        let models = Models::from_json(
            &part("main"),
            &part("title"),
            &part("author"),
            &part("date"),
        )?;
        Ok(Runtime {
            models,
            weights_hash: sha256(bytes),
        })
    }

    pub fn run(&self, html: &str, url: &str) -> Run {
        let e = extract(html, url, &self.models);
        Run {
            output: Article {
                author: e.author.value,
                date: e.date.value,
                text: e.text.unwrap_or_default(),
                title: e.title.value,
            },
            confidence: e.confidence,
        }
    }
}

pub fn visible_text(html: &str) -> String {
    let page = blocks::parse(html);
    let mut out = String::new();
    for (i, b) in page.blocks.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&b.text);
    }
    out
}

pub fn truncate(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut n = max_bytes;
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

pub fn fallback_messages(html: &str, url: &str, max_input_bytes: usize) -> Value {
    let text = visible_text(html);
    let page = truncate(&text, max_input_bytes);
    json!([
        {"role": "system", "content": SYSTEM_EXTRACT},
        {"role": "user", "content": format!("URL: {url}\n\n{page}")},
    ])
}

pub fn fallback_body(
    model: &str,
    html: &str,
    url: &str,
    max_input_bytes: usize,
    max_output_tokens: u64,
) -> Value {
    let mut o = Map::new();
    o.insert("max_tokens".into(), json!(max_output_tokens));
    o.insert(
        "messages".into(),
        fallback_messages(html, url, max_input_bytes),
    );
    o.insert("model".into(), json!(model));
    o.insert(
        "response_format".into(),
        json!({"json_schema": {"name": "article", "schema": article_schema(), "strict": true}, "type": "json_schema"}),
    );
    Value::Object(o)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sorts_and_rejects_floats() {
        let v: Value = serde_json::from_str(r#"{"b":[1,{"d":null,"c":"x\"y"}],"a":-2}"#).unwrap();
        assert_eq!(
            canonical(&v).unwrap(),
            r#"{"a":-2,"b":[1,{"c":"x\"y","d":null}]}"#
        );
        assert!(canonical(&json!({"a": 1.5})).is_err());
    }

    #[test]
    fn article_roundtrip_and_validation() {
        let a = Article {
            author: None,
            date: Some("2024-02-29".into()),
            text: "a\nb".into(),
            title: Some("T".into()),
        };
        assert_eq!(
            a.encode(),
            r#"{"author":null,"date":"2024-02-29","text":"a\nb","title":"T"}"#
        );
        assert_eq!(Article::parse(&a.encode()).unwrap(), a);
        for bad in [
            r#"{"author":null,"date":"2023-02-29","text":"","title":null}"#,
            r#"{"author":null,"date":"2023-2-01","text":"","title":null}"#,
            r#"{"author":null,"date":null,"text":null,"title":null}"#,
            r#"{"author":1,"date":null,"text":"","title":null}"#,
            r#"{"author":null,"date":null,"text":"","title":null,"x":1}"#,
            r#"{"author":null,"date":null,"title":null}"#,
            r#"[]"#,
        ] {
            assert!(Article::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn truncate_on_char_boundary() {
        assert_eq!(truncate("héllo", 2), "h");
        assert_eq!(truncate("héllo", 3), "hé");
        assert_eq!(truncate("abc", 9), "abc");
        assert_eq!(truncate("中文", 5), "中");
    }

    #[test]
    fn weights_must_be_canonical() {
        let m = |f: &[&str]| {
            format!(
                r#"{{"base":0,"bias":0,"calib":[],"features":{},"trees":[],"version":1}}"#,
                serde_json::to_string(f).unwrap()
            )
        };
        let w = pack(
            &m(features::NAMES),
            &m(fields::TITLE_NAMES),
            &m(fields::AUTHOR_NAMES),
            &m(fields::DATE_NAMES),
        )
        .unwrap();
        let rt = Runtime::from_weights(w.as_bytes()).unwrap();
        assert_eq!(rt.weights_hash, sha256(w.as_bytes()));
        assert!(Runtime::from_weights(format!("{w}\n").as_bytes()).is_err());
        assert!(
            Runtime::from_weights(w.replacen("{\"author\"", "{ \"author\"", 1).as_bytes()).is_err()
        );
        let r = rt.run("<html><body><p>hello</p></body></html>", "");
        assert_eq!(r.output.text, "");
        assert!(features_hash().starts_with("sha256:"));
    }
}
