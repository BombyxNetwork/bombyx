#![allow(clippy::unwrap_used, clippy::expect_used)]

use bombyx_webx::tool::{self, Runtime, canonical};
use serde_json::{Value, json};

const FALLBACK_MODEL: &str = "fallback-1";
const FALLBACK_MAX_INPUT_BYTES: usize = 240;
const FALLBACK_MAX_OUTPUT_TOKENS: u64 = 512;

const PAGES: &[(&str, &str, &str)] = &[
    ("empty", "", ""),
    (
        "plain",
        "https://example.org/p",
        "<p>Just one short line.</p>",
    ),
    (
        "article",
        "https://news.example.com/2026/03/14/river-survey",
        r#"<!doctype html><html><head><title>River survey finds clearer water | Example News</title>
<meta property="og:title" content="River survey finds clearer water">
<meta name="author" content="Dana Lee">
<meta property="article:published_time" content="2026-03-14T08:30:00Z"></head>
<body><header><nav><a href="/">Home</a> <a href="/world">World</a> <a href="/science">Science</a></nav></header>
<main><article><h1>River survey finds clearer water</h1>
<p class="byline">By <span itemprop="author">Dana Lee</span> · <time datetime="2026-03-14">March 14, 2026</time></p>
<p>A three-year survey of the lower river shows that water clarity has improved at nine of the twelve monitoring stations, the regional water board said on Friday.</p>
<p>Researchers measured turbidity every month and compared the readings with records from the previous decade. The largest gains were downstream of two treatment plants that were upgraded in 2024.</p>
<p>"The trend is steady and it is not limited to one season," said the survey's lead author. Fish counts rose at the same stations, although the board cautioned that one survey cannot separate the effects of weather from those of the upgrades.</p>
</article></main>
<aside><h2>Related</h2><ul><li><a href="/a">Flood plans</a></li><li><a href="/b">Rain record</a></li></ul></aside>
<footer>© 2026 Example News. All rights reserved.</footer></body></html>"#,
    ),
    (
        "cjk",
        "https://blog.example.cn/posts/tea",
        r#"<html><head><title>山间茶园的春天 - 示例博客</title><meta name="author" content="林晓"></head>
<body><div class="nav"><a href="/">首页</a><a href="/about">关于</a></div>
<div class="post"><h1>山间茶园的春天</h1><div class="meta">作者：林晓 发布于 2025年4月2日</div>
<p>清明前后，山间的茶园开始采摘第一批新芽。茶农天不亮就上山，趁露水未干时采下最嫩的芽头。</p>
<p>今年雨水充足，气温回升平稳，新茶的香气比往年更足。镇上的合作社按等级收购鲜叶，当天就送进炒制车间。</p>
<p>傍晚的作坊里，炒锅的温度要靠手掌感觉，火候稍有偏差，整锅茶的味道就会不同。</p></div>
<div class="comments"><p>评论（3）</p></div></body></html>"#,
    ),
    (
        "listing",
        "https://shop.example.net/",
        r#"<html><head><title>Example Shop</title></head><body>
<nav><ul><li><a href="/1">Lamps</a></li><li><a href="/2">Chairs</a></li><li><a href="/3">Tables</a></li><li><a href="/4">Rugs</a></li></ul></nav>
<div class="grid"><div><a href="/p/1">Desk lamp</a> $25</div><div><a href="/p/2">Oak chair</a> $80</div><div><a href="/p/3">Side table</a> $60</div></div>
<form><input name="q"><button>Search</button></form><footer><a href="/terms">Terms</a> <a href="/privacy">Privacy</a></footer></body></html>"#,
    ),
    (
        "malformed",
        "https://example.org/2021-07-09/notes",
        "<html><body><div><h2>Field notes<p>Unclosed paragraph about the morning count of birds at the lake, with <b>bold <i>nested</b> text</i> and a stray </span> tag.<p>Second paragraph continues the notes &amp; adds entities like &eacute; and &#x4e2d;.<script>var x = '<p>not text</p>';</script><style>p{color:red}</style>",
    ),
    (
        "jsonld",
        "https://example.com/story?id=42",
        r#"<html><head><script type="application/ld+json">{"@type":"NewsArticle","headline":"Harbor reopens after repairs","author":{"name":"Sam Ortiz"},"datePublished":"2025-11-30"}</script><title>Harbor reopens</title></head>
<body><h1>Harbor reopens after repairs</h1><p>The harbor reopened to small boats on Sunday after eight months of repairs to the breakwater, which was damaged in a winter storm.</p><p>Larger vessels will return next month once dredging is complete.</p></body></html>"#,
    ),
];

fn entry(rt: &Runtime, name: &str, url: &str, html: &str) -> Value {
    let r = rt.run(html, url);
    let body = tool::fallback_body(
        FALLBACK_MODEL,
        html,
        url,
        FALLBACK_MAX_INPUT_BYTES,
        FALLBACK_MAX_OUTPUT_TOKENS,
    );
    json!({
        "name": name,
        "url": url,
        "html": html,
        "output": r.output.encode(),
        "confidence": r.confidence,
        "visible_text": tool::visible_text(html),
        "fallback_body": canonical(&body).unwrap(),
    })
}

#[test]
fn tools_run_vectors() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    let weights = std::fs::read(dir.join("weights.json")).unwrap();
    let rt = Runtime::from_weights(&weights).unwrap();
    let doc = json!({
        "format": "bombyx-vectors/1",
        "about": "extract-article runtime: html/url to canonical output, confidence, visible_text and fallback request body. Weights are tests/vectors/weights.json.",
        "runtime": tool::RUNTIME,
        "features_hash": tool::features_hash(),
        "model_weights_hash": rt.weights_hash,
        "system_extract": tool::SYSTEM_EXTRACT,
        "article_schema": canonical(&tool::article_schema()).unwrap(),
        "fallback": {"model": FALLBACK_MODEL, "max_input_bytes": FALLBACK_MAX_INPUT_BYTES, "max_output_tokens": FALLBACK_MAX_OUTPUT_TOKENS},
        "entries": PAGES.iter().map(|(n, u, h)| entry(&rt, n, u, h)).collect::<Vec<_>>(),
    });
    let text = format!("{}\n", serde_json::to_string_pretty(&doc).unwrap());
    let path = dir.join("tools-run.json");
    if std::env::var_os("BOMBYX_UPDATE_VECTORS").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "tools-run.json out of date; rerun with BOMBYX_UPDATE_VECTORS=1"
    );

    let v: Value = serde_json::from_str(&committed).unwrap();
    for e in v["entries"].as_array().unwrap() {
        let (html, url) = (e["html"].as_str().unwrap(), e["url"].as_str().unwrap());
        let r = rt.run(html, url);
        assert_eq!(
            r.output.encode(),
            e["output"].as_str().unwrap(),
            "{}",
            e["name"]
        );
        assert_eq!(u64::from(r.confidence), e["confidence"].as_u64().unwrap());
        assert_eq!(
            tool::Article::parse(e["output"].as_str().unwrap()).unwrap(),
            r.output
        );
    }
}
