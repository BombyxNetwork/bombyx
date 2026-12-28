use serde_json::{Value, json};

use super::*;
use crate::pricing::dev;

pub(crate) const WEIGHTS: &str = include_str!("../../../../bombyx-webx/tests/vectors/weights.json");

pub(crate) const ARTICLE: &str = r#"<html><head><title>River survey finds clearer water</title><meta name="author" content="Dana Lee"></head><body><nav><a href="/">Home</a> <a href="/w">World</a></nav><article><h1>River survey finds clearer water</h1><p>By Dana Lee, March 14, 2026</p><p>A three-year survey of the lower river shows that water clarity has improved at nine of the twelve monitoring stations, the regional water board said on Friday.</p><p>Researchers measured turbidity every month and compared the readings with records from the previous decade.</p></article><footer>Example News</footer></body></html>"#;
pub(crate) const EMPTY: &str = "<p>x</p>";
pub(crate) const GOOD: &str = r#"{"author":"a a","date":"2026-03-14","text":"a a a","title":"a"}"#;

pub(crate) fn fallback_manifest() -> crate::pricing::Manifest {
    let mut m = dev::manifest(1_000, 2_000, 64);
    m.max_input_tokens = 4096;
    m
}

pub(crate) fn tool_manifest(fallback: &Meter, escalate_below: u64) -> ToolManifest {
    ToolManifest {
        escalate_below,
        eval_suite_hash: format!("sha256:{}", "ee".repeat(32)),
        fallback_manifest_hash: fallback.hash.to_string(),
        fallback_max_input_bytes: 160,
        fallback_max_output_tokens: 32,
        features_hash: webx::features_hash(),
        max_input_bytes: 4096,
        max_lines: 8,
        model_weights_hash: webx::sha256(WEIGHTS.as_bytes()),
        name: "webx-1".into(),
        price_per_call: 7,
        runtime: webx::RUNTIME.into(),
        tool: webx::TOOL.into(),
        vectors_hash: format!("sha256:{}", "ff".repeat(32)),
    }
}

pub(crate) fn fallback_meter() -> Meter {
    Meter::new(
        fallback_manifest().encode().as_bytes(),
        dev::TOY_TOKENIZER.as_bytes(),
    )
    .unwrap()
}

pub(crate) fn tool_meter(escalate_below: u64) -> ToolMeter {
    let fb = fallback_meter();
    let m = tool_manifest(&fb, escalate_below).encode();
    ToolMeter::new(m.as_bytes(), WEIGHTS.as_bytes(), fb).unwrap()
}

pub(crate) fn line(id: &str, html: &str, escalate: Option<bool>) -> String {
    let mut body = json!({"model": "webx-1", "html": html, "url": "https://news.example.com/a"});
    if let Some(e) = escalate {
        body["escalate"] = json!(e);
    }
    json!({"custom_id": id, "method": "POST", "url": "/v1/bombyx/tools/extract-article", "body": body}).to_string()
}

fn jsonl(rows: &[String]) -> Vec<u8> {
    let mut s = rows.join("\n");
    s.push('\n');
    s.into_bytes()
}

pub(crate) fn answer(content: &str) -> impl FnMut(&[u8]) -> Result<Vec<u8>> + '_ {
    move |sub: &[u8]| {
        let mut out = String::new();
        for l in sub.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let v: Value = serde_json::from_slice(l).unwrap();
            out.push_str(&dev::ok_line(v["custom_id"].as_str().unwrap(), content));
            out.push('\n');
        }
        Ok(out.into_bytes())
    }
}

#[test]
fn manifest_canonical_and_bindings() {
    let fb = fallback_meter();
    let m = tool_manifest(&fb, 500);
    let b = m.encode();
    assert_eq!(ToolManifest::parse(b.as_bytes()).unwrap(), m);
    assert!(is_tool_manifest(b.as_bytes()));
    assert!(!is_tool_manifest(fallback_manifest().encode().as_bytes()));
    assert!(ToolManifest::parse(format!("{b}\n").as_bytes()).is_err());
    let bad = |f: &dyn Fn(&mut ToolManifest)| {
        let mut x = tool_manifest(&fb, 500);
        f(&mut x);
        ToolManifest::parse(x.encode().as_bytes()).unwrap_err()
    };
    assert!(bad(&|m| m.escalate_below = 1001).contains("escalate_below"));
    assert!(bad(&|m| m.tool = "other".into()).contains("tool"));
    assert!(bad(&|m| m.price_per_call = 0).contains("price_per_call"));
    assert!(bad(&|m| m.fallback_manifest_hash = "ab".into()).contains("fallback_manifest_hash"));
    assert!(bad(&|m| m.max_input_bytes = MAX_INPUT_BYTES + 1).contains("max_input_bytes"));
    let new = |f: &dyn Fn(&mut ToolManifest), w: &str| {
        let mut x = tool_manifest(&fb, 500);
        f(&mut x);
        ToolMeter::new(x.encode().as_bytes(), w.as_bytes(), fallback_meter()).unwrap_err()
    };
    assert!(new(&|_| {}, &WEIGHTS.replacen("\"bias\":", "\"bias\": ", 1)).contains("weights"));
    assert!(
        new(
            &|m| m.model_weights_hash = format!("sha256:{}", "00".repeat(32)),
            WEIGHTS
        )
        .contains("model_weights_hash")
    );
    assert!(new(&|m| m.runtime = "other".into(), WEIGHTS).contains("runtime"));
    assert!(
        new(
            &|m| m.features_hash = format!("sha256:{}", "00".repeat(32)),
            WEIGHTS
        )
        .contains("features_hash")
    );
    assert!(
        new(&|m| m.fallback_max_output_tokens = 65, WEIGHTS).contains("fallback_max_output_tokens")
    );
    assert!(new(&|m| m.fallback_manifest_hash = "00".repeat(48), WEIGHTS).contains("fallback"));
}

#[test]
fn input_lines_are_strict() {
    let t = tool_meter(500);
    let ok = line("r1", EMPTY, None);
    assert!(t.quote(&jsonl(std::slice::from_ref(&ok))).is_ok());
    let mut v: Value = serde_json::from_str(&ok).unwrap();
    let bad = |f: &dyn Fn(&mut Value)| {
        let mut x = v.clone();
        f(&mut x);
        t.quote(&jsonl(&[x.to_string()])).unwrap_err()
    };
    assert!(bad(&|x| x["url"] = json!("/v1/chat/completions")).contains("url"));
    assert!(bad(&|x| x["body"]["model"] = json!("toy-1")).contains("model"));
    assert!(bad(&|x| x["body"]["html"] = json!("")).contains("html"));
    assert!(bad(&|x| x["body"]["html"] = json!("a".repeat(4097))).contains("html"));
    assert!(bad(&|x| x["body"]["url"] = json!("")).contains("url"));
    assert!(bad(&|x| x["body"]["escalate"] = json!("yes")).contains("escalate"));
    assert!(bad(&|x| x["body"]["temperature"] = json!(0)).contains("not supported"));
    v["body"].as_object_mut().unwrap().remove("url");
    assert!(t.quote(&jsonl(&[v.to_string()])).is_ok());
    assert!(
        t.quote(&jsonl(&[ok.clone(), ok]))
            .unwrap_err()
            .contains("duplicate")
    );
    let many: Vec<String> = (0..9)
        .map(|i| line(&format!("r{i}"), EMPTY, None))
        .collect();
    assert!(t.quote(&jsonl(&many)).unwrap_err().contains("limit"));
}

#[test]
fn quote_and_meter_with_fallback() {
    let t = tool_meter(500);
    let rows = [
        line("a", ARTICLE, None),
        line("b", ARTICLE, Some(false)),
        line("c", EMPTY, None),
    ];
    let input = jsonl(&rows);
    let parsed = t.parse_input(&input).unwrap();
    let runs: Vec<_> = parsed.iter().map(|l| t.run(l)).collect();
    let conf: Vec<u16> = runs.iter().map(|r| r.1).collect();
    assert!(
        runs[0].2 && !runs[1].2,
        "article escalates only when allowed: {conf:?}"
    );
    assert!(
        !runs[2].2,
        "confident page is answered by the runtime: {conf:?}"
    );
    let q = t.quote(&input).unwrap();
    let in_a = q.lines[0].input_tokens;
    assert!(in_a > 3);
    assert_eq!(
        (q.lines[1].input_tokens, q.lines[1].max_output_tokens),
        (0, 0)
    );
    assert_eq!(q.lines[2].max_output_tokens, 32);
    let in_c = q.lines[2].input_tokens;
    let want = (3 * 7 * 1000 + u128::from(in_a + in_c) * 1000 + 2 * 32 * 2000).div_ceil(1000);
    assert_eq!(u128::from(q.max_price.atoms()), want);

    let result = crate::toolexec::run_tool(&t, &input, &mut answer(GOOD)).unwrap();
    let u = t.metered(&input, &result).unwrap();
    assert_eq!(u.succeeded, 3);
    let n_out = t.fallback.tokens(GOOD).unwrap();
    assert!(n_out < 32);
    assert_eq!(u.lines[0].output_tokens, Some(n_out));
    assert_eq!(
        u.lines[1],
        LineUsage {
            input_tokens: 0,
            output_tokens: Some(0)
        }
    );
    let want = (3 * 7 * 1000 + u128::from(in_a) * 1000 + u128::from(n_out) * 2000).div_ceil(1000);
    assert_eq!(u128::from(u.cost.atoms()), want);
    assert!(u.cost <= q.max_price);
    let r: Vec<Value> = result
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).unwrap())
        .collect();
    assert_eq!(r[0]["response"]["body"]["output"]["date"], "2026-03-14");
    assert_eq!(r[0]["response"]["body"]["fallback_content"], GOOD);
    assert!(r[1]["response"]["body"].get("fallback_content").is_none());
}

fn edit(result: &[u8], i: usize, f: &dyn Fn(&mut Value)) -> Vec<u8> {
    let mut rows: Vec<Value> = result
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).unwrap())
        .collect();
    f(&mut rows[i]);
    jsonl(&rows.iter().map(Value::to_string).collect::<Vec<_>>())
}

#[test]
fn results_are_recomputed() {
    let t = tool_meter(500);
    let input = jsonl(&[line("a", ARTICLE, None), line("b", ARTICLE, Some(false))]);
    let result = crate::toolexec::run_tool(&t, &input, &mut answer(GOOD)).unwrap();
    assert!(t.metered(&input, &result).is_ok());
    let bad =
        |i: usize, f: &dyn Fn(&mut Value)| t.metered(&input, &edit(&result, i, f)).unwrap_err();
    assert!(
        bad(1, &|v| v["response"]["body"]["output"]["title"] =
            json!("forged"))
        .contains("runtime result")
    );
    assert!(bad(1, &|v| v["response"]["body"]["confidence"] = json!(999)).contains("confidence"));
    assert!(bad(0, &|v| v["response"]["body"]["escalated"] = json!(false)).contains("escalated"));
    assert!(
        bad(0, &|v| v["response"]["body"]["output"]["text"] =
            json!("other"))
        .contains("parsed fallback_content")
    );
    assert!(
        bad(0, &|v| v["response"]["body"]["fallback_content"] =
            json!("not json"))
        .contains("fallback_content")
    );
    assert!(
        bad(1, &|v| v["response"]["body"]["fallback_content"] =
            json!(GOOD))
        .contains("keys")
    );
    assert!(bad(1, &|v| v["response"]["body"]["tool"] = json!("x")).contains("tool"));
    assert!(bad(1, &|v| v["custom_id"] = json!("a")).contains("custom_id"));
    let failed = edit(&result, 0, &|v| {
        v["response"] = Value::Null;
        v["error"] = json!({"code": "server_error", "message": "oom"});
    });
    let u = t.metered(&input, &failed).unwrap();
    assert_eq!((u.succeeded, u.cost.atoms()), (1, 7));
}

#[test]
fn invalid_fallback_fails_the_line() {
    let t = tool_meter(500);
    let input = jsonl(&[line("a", ARTICLE, None)]);
    for bad in [
        "{}",
        "not json",
        r#"{"author":null,"date":"2026-13-01","text":"","title":null}"#,
    ] {
        let result = crate::toolexec::run_tool(&t, &input, &mut answer(bad)).unwrap();
        let v: Value = serde_json::from_slice(result.strip_suffix(b"\n").unwrap()).unwrap();
        assert_eq!(
            v["error"]["code"],
            crate::toolexec::FALLBACK_INVALID,
            "{bad}"
        );
        assert_eq!(t.metered(&input, &result).unwrap().cost.atoms(), 0);
    }
    let result = crate::toolexec::run_tool(&t, &input, &mut |_: &[u8]| Ok(Vec::new())).unwrap();
    assert!(
        String::from_utf8(result)
            .unwrap()
            .contains(crate::toolexec::FALLBACK_MISSING)
    );
}

#[test]
fn never_escalates_when_disabled() {
    let t = tool_meter(0);
    let input = jsonl(&[line("a", ARTICLE, None)]);
    let q = t.quote(&input).unwrap();
    assert_eq!((q.max_price.atoms(), q.lines[0].input_tokens), (7, 0));
    let mut called = false;
    let result = crate::toolexec::run_tool(&t, &input, &mut |_: &[u8]| {
        called = true;
        Ok(Vec::new())
    })
    .unwrap();
    assert!(!called);
    assert_eq!(t.metered(&input, &result).unwrap().cost.atoms(), 7);
}

#[test]
fn tools_pricing_vectors() {
    let t = tool_meter(500);
    let cases: Vec<(&str, Vec<String>, &str)> = vec![
        (
            "escalated-and-direct",
            vec![
                line("a", ARTICLE, None),
                line("b", ARTICLE, Some(false)),
                line("c", EMPTY, None),
            ],
            GOOD,
        ),
        (
            "fallback-invalid",
            vec![line("a", ARTICLE, None), line("c", EMPTY, None)],
            "{\"title\":1}",
        ),
    ];
    let entries: Vec<Value> = cases
        .iter()
        .map(|(name, rows, content)| {
            let input = jsonl(rows);
            let q = t.quote(&input).unwrap();
            let result = crate::toolexec::run_tool(&t, &input, &mut answer(content)).unwrap();
            let u = t.metered(&input, &result).unwrap();
            json!({
                "name": name,
                "input": String::from_utf8(input).unwrap(),
                "result": String::from_utf8(result).unwrap(),
                "in_f": q.lines.iter().map(|l| l.input_tokens).collect::<Vec<_>>(),
                "out_f": u.lines.iter().map(|l| l.output_tokens).collect::<Vec<_>>(),
                "max_price": q.max_price.atoms().to_string(),
                "metered": u.cost.atoms().to_string(),
            })
        })
        .collect();
    let doc = json!({
        "format": "bombyx-vectors/1",
        "about": "extract-article tool pricing: tool manifest, fallback chat manifest (toy word-level tokenizer from bombyx-gw dev-model), per-line in_f/out_f (null = failed line), max_price and metered. Weights are bombyx-webx tests/vectors/weights.json.",
        "tool_manifest": t.manifest.encode(),
        "tool_manifest_hash": t.hash.to_string(),
        "fallback_manifest": t.fallback.manifest.encode(),
        "fallback_tokenizer": dev::TOY_TOKENIZER,
        "entries": entries,
    });
    let text = format!("{}\n", serde_json::to_string_pretty(&doc).unwrap());
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/tools-pricing.json");
    if std::env::var_os("BOMBYX_UPDATE_VECTORS").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    assert!(
        std::fs::read_to_string(&path).unwrap_or_default() == text,
        "tools-pricing.json out of date; rerun with BOMBYX_UPDATE_VECTORS=1"
    );
}
