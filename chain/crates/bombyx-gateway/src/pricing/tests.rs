use serde_json::json;

use super::*;

pub(crate) use super::dev::TOY_TOKENIZER;

pub(crate) fn toy_manifest(p_in: u64, p_out: u64, max_out: u64) -> Manifest {
    super::dev::manifest(p_in, p_out, max_out)
}

pub(crate) fn toy_meter(p_in: u64, p_out: u64, max_out: u64) -> Meter {
    Meter::new(toy_manifest(p_in, p_out, max_out).encode().as_bytes(), TOY_TOKENIZER.as_bytes()).unwrap()
}

pub(crate) fn req(id: &str, content: &str, max_tokens: Option<u64>) -> String {
    super::dev::request(id, "toy-1", content, max_tokens)
}

pub(crate) use super::dev::ok_line;

fn err_line(id: &str) -> String {
    json!({ "id": format!("b-{id}"), "custom_id": id, "response": null, "error": { "code": "server_error", "message": "oom" } }).to_string()
}

fn jsonl(rows: &[String]) -> Vec<u8> {
    let mut s = rows.join("\n");
    s.push('\n');
    s.into_bytes()
}

#[test]
fn manifest_canonical_roundtrip_and_rejections() {
    let m = toy_manifest(7, 11, 16);
    let b = m.encode();
    assert_eq!(Manifest::parse(b.as_bytes()).unwrap(), m);
    let v: Value = serde_json::from_str(&b).unwrap();
    assert!(Manifest::parse(serde_json::to_string_pretty(&v).unwrap().as_bytes()).unwrap_err().contains("canonical"));
    assert!(Manifest::parse(format!("{b}\n").as_bytes()).is_err());
    assert!(Manifest::parse(b.replace("\"max_lines\":8", "\"max_lines\":8.0").as_bytes()).is_err());
    let swapped = format!("{},\"decoding\":\"greedy\"}}", b.replacen("{\"decoding\":\"greedy\",", "{", 1).trim_end_matches('}'));
    assert!(Manifest::parse(swapped.as_bytes()).unwrap_err().contains("canonical"));
    let bad = |f: &dyn Fn(&mut Manifest)| {
        let mut m = toy_manifest(7, 11, 16);
        f(&mut m);
        Manifest::parse(m.encode().as_bytes()).unwrap_err()
    };
    assert!(bad(&|m| m.name = "Toy".into()).contains("name"));
    assert!(bad(&|m| { m.price_in_per_1k = 0; m.price_out_per_1k = 0 }).contains("zero"));
    assert!(bad(&|m| m.price_out_per_1k = MAX_PRICE_PER_1K + 1).contains("price_out_per_1k"));
    assert!(bad(&|m| m.max_output_tokens = 0).contains("max_output_tokens"));
    assert!(bad(&|m| m.tokenizer_sha256 = "AB".repeat(32)).contains("tokenizer_sha256"));
    assert!(bad(&|m| m.model_weights_hash = "sha256:xyz".into()).contains("model_weights_hash"));
    assert!(bad(&|m| m.runtime = "a\\b".into()).contains("runtime"));
    let extra = b.replacen('{', "{\"a\":1,", 1);
    assert!(Manifest::parse(extra.as_bytes()).unwrap_err().contains("keys"));
}

#[test]
fn manifest_zero_input_price_is_allowed() {
    let mut m = toy_manifest(0, 11, 16);
    assert!(Manifest::parse(m.encode().as_bytes()).is_ok());
    m.price_out_per_1k = 0;
    m.price_in_per_1k = 3;
    assert!(Manifest::parse(m.encode().as_bytes()).is_ok());
}

#[test]
fn tokenizer_must_match_manifest() {
    let m = toy_manifest(7, 11, 16).encode();
    let other = TOY_TOKENIZER.replace("\"a\":1", "\"b\":1");
    assert!(Meter::new(m.as_bytes(), other.as_bytes()).unwrap_err().contains("tokenizer_sha256"));
}

#[test]
fn quote_and_metered_arithmetic() {
    let mt = toy_meter(7, 11, 16);
    assert_eq!(mt.tokens("hello world, again").unwrap(), 4);
    let input = jsonl(&[req("a", "one two three", Some(10)), req("b", "x", None), req("c", "y z", Some(1))]);
    let q = mt.quote(&input).unwrap();
    assert_eq!(q.lines.iter().map(|l| (l.input_tokens, l.max_output_tokens)).collect::<Vec<_>>(), [(11, 10), (9, 16), (10, 1)]);
    assert_eq!((q.input_tokens, q.max_output_tokens), (30, 27));
    assert_eq!(q.max_price, Amount::from_atoms(1).unwrap());

    let big = toy_meter(7_000, 11_000, 16);
    assert_eq!(big.quote(&input).unwrap().max_price.atoms(), 507);
    let result = jsonl(&[ok_line("a", "p q r"), err_line("b"), ok_line("c", "u v w x y")]);
    let u = big.metered(&input, &result).unwrap();
    assert_eq!(u.lines.iter().map(|l| l.output_tokens).collect::<Vec<_>>(), [Some(3), None, Some(1)]);
    assert_eq!((u.succeeded, u.input_tokens, u.output_tokens), (2, 21, 4));
    assert_eq!(u.cost.atoms(), 21 * 7 + 4 * 11);
    assert!(u.cost <= big.quote(&input).unwrap().max_price);

    let odd = toy_meter(1_001, 0, 16);
    let one = jsonl(&[req("a", "x", None)]);
    assert_eq!(odd.quote(&one).unwrap().max_price.atoms(), 10);
    assert_eq!(odd.metered(&one, &jsonl(&[err_line("a")])).unwrap().cost, Amount::ZERO);
    let r500 = json!({ "id": "x", "custom_id": "a", "response": { "status_code": 500, "body": {} }, "error": null }).to_string();
    assert_eq!(odd.metered(&one, &jsonl(&[r500])).unwrap().succeeded, 0);
}

#[test]
fn price_overflow_is_an_error() {
    let mt = toy_meter(MAX_PRICE_PER_1K, MAX_PRICE_PER_1K, 1 << 20);
    let input = jsonl(&(0..8).map(|i| req(&i.to_string(), "x", None)).collect::<Vec<_>>());
    assert!(mt.quote(&input).is_err());
}

#[test]
fn request_line_rejections() {
    let mt = toy_meter(7, 11, 16);
    let base = || json!({ "custom_id": "a", "method": "POST", "url": "/v1/chat/completions", "body": { "model": "toy-1", "messages": [{ "role": "user", "content": "x" }] } });
    let check = |f: &dyn Fn(&mut Value), want: &str| {
        let mut v = base();
        f(&mut v);
        let e = mt.quote(&jsonl(&[v.to_string()])).unwrap_err();
        assert!(e.contains(want), "{want}: {e}");
    };
    assert!(mt.quote(&jsonl(&[base().to_string()])).is_ok());
    check(&|v| v["extra"] = json!(1), "keys");
    check(&|v| v["custom_id"] = json!(""), "custom_id");
    check(&|v| v["custom_id"] = json!("x".repeat(65)), "custom_id");
    check(&|v| v["method"] = json!("GET"), "POST");
    check(&|v| v["url"] = json!("/v1/embeddings"), "POST");
    check(&|v| v["body"]["model"] = json!("other"), "model");
    check(&|v| v["body"]["stream"] = json!(true), "\"stream\"");
    check(&|v| v["body"]["max_tokens"] = json!(17), "max_tokens");
    check(&|v| v["body"]["max_tokens"] = json!(0), "max_tokens");
    check(&|v| { v["body"]["max_tokens"] = json!(4); v["body"]["max_completion_tokens"] = json!(4) }, "not both");
    check(&|v| v["body"]["temperature"] = json!(2.5), "temperature");
    check(&|v| v["body"]["top_p"] = json!(0), "top_p");
    check(&|v| v["body"]["seed"] = json!(1.5), "seed");
    check(&|v| v["body"]["stop"] = json!(["a", "b", "c", "d", "e"]), "stop");
    check(&|v| v["body"]["response_format"] = json!("json"), "response_format");
    check(&|v| v["body"]["response_format"] = json!({ "type": "xml" }), "response_format.type");
    check(&|v| v["body"]["response_format"] = json!({ "type": "json_object", "x": 1 }), "keys");
    check(&|v| v["body"]["response_format"] = json!({ "type": "json_schema" }), "keys");
    let schema = |s: Value| json!({ "type": "json_schema", "json_schema": s });
    check(&|v| v["body"]["response_format"] = schema(json!({ "name": "a b", "schema": {} })), "name");
    check(&|v| v["body"]["response_format"] = schema(json!({ "name": "a", "schema": [] })), "schema must");
    check(&|v| v["body"]["response_format"] = schema(json!({ "name": "a", "schema": {}, "strict": 1 })), "strict");
    check(&|v| v["body"]["response_format"] = schema(json!({ "name": "a", "schema": {}, "extra": 1 })), "keys");
    check(&|v| v["body"]["response_format"] = schema(json!({ "name": "a", "schema": { "d": "x".repeat(8185) } })), "8192");
    for f in [json!({ "type": "text" }), json!({ "type": "json_object" }), schema(json!({ "name": "a", "schema": { "d": "x".repeat(8184) }, "strict": true, "description": "d" }))] {
        let mut v = base();
        v["body"]["response_format"] = f;
        mt.quote(&jsonl(&[v.to_string()])).unwrap();
    }
    check(&|v| v["body"]["messages"] = json!([]), "messages");
    check(&|v| v["body"]["messages"][0]["role"] = json!("tool"), "role");
    check(&|v| v["body"]["messages"][0]["content"] = json!([{ "type": "text", "text": "x" }]), "content");
    check(&|v| v["body"]["messages"][0]["name"] = json!("n"), "keys");
    check(&|v| v["body"]["messages"][0]["content"] = json!("w ".repeat(1000)), "exceed");
    let mut v = base();
    v["body"]["max_completion_tokens"] = json!(16);
    v["body"]["temperature"] = json!(0);
    v["body"]["top_p"] = json!(0.9);
    v["body"]["seed"] = json!(-3);
    v["body"]["stop"] = json!(["\n"]);
    assert_eq!(mt.quote(&jsonl(&[v.to_string()])).unwrap().lines[0].max_output_tokens, 16);
    assert!(mt.quote(&jsonl(&[req("a", "x", None), req("a", "y", None)])).unwrap_err().contains("duplicate"));
    assert!(mt.quote(&jsonl(&(0..9).map(|i| req(&i.to_string(), "x", None)).collect::<Vec<_>>())).unwrap_err().contains("manifest limit"));
    assert!(mt.quote(req("a", "x", None).as_bytes()).unwrap_err().contains("newline"));
}

#[test]
fn result_line_rejections() {
    let mt = toy_meter(7, 11, 16);
    let input = jsonl(&[req("a", "x", None), req("b", "y", None)]);
    let good = || vec![serde_json::from_str::<Value>(&ok_line("a", "o")).unwrap(), serde_json::from_str::<Value>(&err_line("b")).unwrap()];
    let check = |f: &dyn Fn(&mut Vec<Value>), want: &str| {
        let mut rows = good();
        f(&mut rows);
        let e = mt.metered(&input, &jsonl(&rows.iter().map(Value::to_string).collect::<Vec<_>>())).unwrap_err();
        assert!(e.contains(want), "{want}: {e}");
    };
    assert!(mt.metered(&input, &jsonl(&good().iter().map(Value::to_string).collect::<Vec<_>>())).is_ok());
    check(&|r| r.truncate(1), "lines");
    check(&|r| r.swap(0, 1), "custom_id");
    check(&|r| r[0]["extra"] = json!(1), "keys");
    check(&|r| r[0]["id"] = json!(1), "id");
    check(&|r| r[0]["error"] = json!({ "code": "x", "message": "y" }), "exactly one");
    check(&|r| r[1]["error"] = Value::Null, "exactly one");
    check(&|r| r[1]["error"]["code"] = json!(5), "strings");
    check(&|r| r[0]["response"]["status_code"] = json!("200"), "status_code");
    check(&|r| r[0]["response"]["extra"] = json!(1), "not allowed");
    check(&|r| r[0]["response"]["body"]["choices"] = json!([]), "exactly one element");
    check(&|r| r[0]["response"]["body"]["choices"][0]["message"]["content"] = Value::Null, "content");
}

#[test]
fn qwen3_vectors() {
    let Some(tok) = qwen_tokenizer() else {
        eprintln!("skip qwen3_vectors: set BOMBYX_TOKENIZER to Qwen3 tokenizer.json");
        return;
    };
    let v: Value = serde_json::from_str(include_str!("../../tests/vectors/pricing.json")).unwrap();
    let manifest = v["manifest"].as_str().unwrap();
    let mt = Meter::new(manifest.as_bytes(), &tok).unwrap();
    assert_eq!(mt.hash.to_string(), v["manifest_hash"].as_str().unwrap());
    for t in v["tokens"].as_array().unwrap() {
        assert_eq!(mt.tokens(t[0].as_str().unwrap()).unwrap(), t[1].as_u64().unwrap(), "{t}");
    }
    for c in v["cases"].as_array().unwrap() {
        let input = c["input"].as_str().unwrap().as_bytes();
        let q = mt.quote(input).unwrap();
        let ins: Vec<u64> = q.lines.iter().map(|l| l.input_tokens).collect();
        assert_eq!(json!(ins), c["input_tokens"]);
        assert_eq!(q.max_price.atoms(), c["max_price"].as_u64().unwrap());
        let u = mt.metered(input, c["result"].as_str().unwrap().as_bytes()).unwrap();
        let outs: Vec<Value> = u.lines.iter().map(|l| json!(l.output_tokens)).collect();
        assert_eq!(json!(outs), c["output_tokens"]);
        assert_eq!(u.cost.atoms(), c["metered"].as_u64().unwrap());
    }
}

fn qwen_tokenizer() -> Option<Vec<u8>> {
    if let Ok(p) = std::env::var("BOMBYX_TOKENIZER") {
        return std::fs::read(p).ok();
    }
    let home = std::env::var("HOME").ok()?;
    let snaps = std::path::Path::new(&home).join(".cache/huggingface/hub/models--Qwen--Qwen3-8B/snapshots");
    std::fs::read_dir(snaps).ok()?.flatten().find_map(|d| std::fs::read(d.path().join("tokenizer.json")).ok())
}
