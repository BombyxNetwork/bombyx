use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::Manifest;
use bombyx_wallet::Result;

pub const TOY_TOKENIZER: &str = r#"{"version":"1.0","truncation":null,"padding":null,"added_tokens":[],"normalizer":null,"pre_tokenizer":{"type":"Whitespace"},"post_processor":null,"decoder":null,"model":{"type":"WordLevel","vocab":{"[UNK]":0,"a":1},"unk_token":"[UNK]"}}"#;

pub fn manifest(price_in_per_1k: u64, price_out_per_1k: u64, max_output_tokens: u64) -> Manifest {
    Manifest {
        decoding: "greedy".into(),
        eval_suite_hash: format!("sha256:{}", "ab".repeat(32)),
        kernel_profile: "pouw-int7".into(),
        max_input_tokens: 1000,
        max_lines: 8,
        max_output_tokens,
        model_weights_hash: format!("sha256:{}", "cd".repeat(32)),
        name: "toy-1".into(),
        price_in_per_1k,
        price_out_per_1k,
        quantization: "w8a8-int7".into(),
        runtime: "vllm-0.9 bombyx-worker-0.1".into(),
        tokenizer_sha256: hex::encode(Sha256::digest(TOY_TOKENIZER.as_bytes())),
    }
}

pub fn request(id: &str, model: &str, content: &str, max_tokens: Option<u64>) -> String {
    let mut body = json!({ "model": model, "messages": [{ "role": "user", "content": content }] });
    if let Some(m) = max_tokens {
        body["max_tokens"] = json!(m);
    }
    json!({ "custom_id": id, "method": "POST", "url": "/v1/chat/completions", "body": body }).to_string()
}

pub fn ok_line(id: &str, content: &str) -> String {
    json!({ "id": format!("batch_req_{id}"), "custom_id": id, "response": { "status_code": 200, "body": { "choices": [{ "index": 0, "message": { "role": "assistant", "content": content }, "finish_reason": "stop" }] } }, "error": null }).to_string()
}

pub fn echo(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = String::new();
    for line in input.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let v: Value = serde_json::from_slice(line).map_err(|e| format!("echo: {e}"))?;
        let id = v["custom_id"].as_str().ok_or("echo: custom_id")?;
        let last = v["body"]["messages"].as_array().and_then(|m| m.last()).and_then(|m| m["content"].as_str()).ok_or("echo: messages")?;
        out.push_str(&ok_line(id, &last.to_uppercase()));
        out.push('\n');
    }
    Ok(out.into_bytes())
}
