use std::collections::HashMap;

use bombyx_wallet::Result;
use bombyx_webx::tool::Article;
use serde_json::{Value, json};

use crate::pricing::ToolMeter;
use crate::pricing::tool::ToolResult;

pub const FALLBACK_INVALID: &str = "fallback_invalid";
pub const FALLBACK_MISSING: &str = "fallback_missing";

fn ok_line(n: usize, id: &str, r: &ToolResult) -> Value {
    json!({"id": format!("tool_req_{n}"), "custom_id": id, "response": {"status_code": 200, "body": r.body()}, "error": null})
}

fn err_line(n: usize, id: &str, code: &str, message: &str) -> Value {
    json!({"id": format!("tool_req_{n}"), "custom_id": id, "response": null, "error": {"code": code, "message": message}})
}

enum Fallback {
    Content(String),
    Failed(String, String),
}

fn fallback_outcome(v: &Value) -> Option<(String, Fallback)> {
    let id = v.get("custom_id")?.as_str()?.to_string();
    let r = v.get("response").filter(|r| !r.is_null());
    let content = r
        .filter(|r| r.get("status_code").and_then(Value::as_u64) == Some(200))
        .and_then(|r| r.pointer("/body/choices/0/message/content"))
        .and_then(Value::as_str);
    let out = match content {
        Some(c) => Fallback::Content(c.to_string()),
        None => {
            let e = v.get("error");
            let code = e
                .and_then(|e| e.get("code"))
                .and_then(Value::as_str)
                .unwrap_or("fallback_failed");
            let msg = e
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("fallback request failed");
            Fallback::Failed(code.to_string(), msg.to_string())
        }
    };
    Some((id, out))
}

pub fn run_tool(
    tm: &ToolMeter,
    input: &[u8],
    fallback: &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let rows = tm.parse_input(input)?;
    let runs: Vec<(Article, u16, bool)> = rows.iter().map(|l| tm.run(l)).collect();
    let mut sub = String::new();
    for (l, r) in rows.iter().zip(&runs) {
        if r.2 {
            let line = json!({"custom_id": l.custom_id, "method": "POST", "url": "/v1/chat/completions", "body": tm.fallback_body(l)});
            sub.push_str(&line.to_string());
            sub.push('\n');
        }
    }
    let mut answers: HashMap<String, Fallback> = HashMap::new();
    if !sub.is_empty() {
        let out = fallback(sub.as_bytes())?;
        for line in out.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            if let Some((id, f)) = serde_json::from_slice::<Value>(line)
                .ok()
                .as_ref()
                .and_then(fallback_outcome)
            {
                answers.insert(id, f);
            }
        }
    }
    let mut out = String::new();
    for (n, (l, (output, confidence, escalated))) in rows.iter().zip(runs).enumerate() {
        let line = if !escalated {
            ok_line(
                n,
                &l.custom_id,
                &ToolResult {
                    confidence,
                    escalated,
                    output,
                    fallback_content: None,
                },
            )
        } else {
            match answers.remove(&l.custom_id) {
                Some(Fallback::Content(c)) => match Article::parse(&c) {
                    Ok(a) => ok_line(
                        n,
                        &l.custom_id,
                        &ToolResult {
                            confidence,
                            escalated,
                            output: a,
                            fallback_content: Some(c),
                        },
                    ),
                    Err(e) => err_line(n, &l.custom_id, FALLBACK_INVALID, &e),
                },
                Some(Fallback::Failed(code, msg)) => err_line(n, &l.custom_id, &code, &msg),
                None => err_line(
                    n,
                    &l.custom_id,
                    FALLBACK_MISSING,
                    "the fallback model returned no line for this request",
                ),
            }
        };
        out.push_str(&line.to_string());
        out.push('\n');
    }
    Ok(out.into_bytes())
}
