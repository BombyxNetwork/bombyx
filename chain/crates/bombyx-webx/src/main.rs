use std::io::{BufRead, Write};
use std::path::Path;

use bombyx_webx::{Models, blocks, features, fields};
use serde_json::{Value, json};

fn page_json(id: &Value, p: &blocks::Page) -> Value {
    let blocks: Vec<Value> = p
        .blocks
        .iter()
        .map(|b| json!({"text": b.text, "tag": b.tag, "depth": b.depth, "heading": b.heading, "chars": b.chars, "link_chars": b.link_chars, "hints": b.hints}))
        .collect();
    json!({"id": id, "title": p.title, "meta": p.meta, "times": p.times, "blocks": blocks})
}

fn cands(c: &[fields::Candidate]) -> Value {
    c.iter()
        .map(|c| json!({"value": c.value, "x": c.x}))
        .collect()
}

fn features_json(id: &Value, p: &blocks::Page, url: &str) -> Value {
    let texts: Vec<&str> = p.blocks.iter().map(|b| b.text.as_str()).collect();
    let x: Vec<Vec<i32>> = features::block_rows(p).iter().map(|r| r.to_vec()).collect();
    let f = fields::candidates(p, url);
    json!({"id": id, "texts": texts, "x": x, "title": cands(&f.title), "author": cands(&f.author), "date": cands(&f.date)})
}

fn extract_json(id: &Value, html: &str, url: &str, m: &Models) -> Value {
    let e = bombyx_webx::extract(html, url, m);
    let fm = |f: &bombyx_webx::Field| json!({"margin": f.margin, "confidence": f.confidence});
    json!({
        "id": id,
        "title": e.title.value,
        "author": e.author.value,
        "date": e.date.value,
        "text": e.text,
        "main": e.main,
        "confidence": e.confidence,
        "fields": {
            "title": fm(&e.title),
            "author": fm(&e.author),
            "date": fm(&e.date),
            "main": {"margin": e.main_margin, "confidence": e.main_confidence},
        },
    })
}

fn load(dir: &str) -> Models {
    let read = |n: &str| {
        let f = Path::new(dir).join(format!("{n}.json"));
        std::fs::read_to_string(&f).unwrap_or_else(|e| panic!("{}: {e}", f.display()))
    };
    Models::from_json(
        &read("main"),
        &read("title"),
        &read("author"),
        &read("date"),
    )
    .unwrap_or_else(|e| panic!("{dir}: {e}"))
}

fn usage() -> ! {
    eprintln!(
        "usage: bombyx-webx blocks|features|extract --models DIR < pages.jsonl  (lines {{\"id\", \"url\", \"html\"}})\n       bombyx-webx pack --models DIR > weights.json"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or_default();
    if let ("pack", Some("--models"), Some(d)) = (cmd, args.get(2).map(String::as_str), args.get(3))
    {
        let read = |n: &str| {
            let f = Path::new(d).join(format!("{n}.json"));
            std::fs::read_to_string(&f).unwrap_or_else(|e| panic!("{}: {e}", f.display()))
        };
        let w = bombyx_webx::tool::pack(
            &read("main"),
            &read("title"),
            &read("author"),
            &read("date"),
        )
        .unwrap_or_else(|e| panic!("{d}: {e}"));
        print!("{w}");
        return;
    }
    let models = match (cmd, args.get(2).map(String::as_str), args.get(3)) {
        ("extract", Some("--models"), Some(d)) => Some(load(d)),
        ("blocks" | "features", None, None) => None,
        _ => usage(),
    };
    let stdin = std::io::stdin().lock();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for (n, line) in stdin.lines().enumerate() {
        let line = line.unwrap_or_else(|e| panic!("line {n}: {e}"));
        let v: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("line {n}: {e}"));
        let html = v["html"].as_str().unwrap_or_default();
        let url = v["url"].as_str().unwrap_or_default();
        let row = match (cmd, &models) {
            ("blocks", _) => page_json(&v["id"], &blocks::parse(html)),
            ("features", _) => features_json(&v["id"], &blocks::parse(html), url),
            (_, Some(m)) => extract_json(&v["id"], html, url, m),
            _ => usage(),
        };
        writeln!(out, "{row}").expect("stdout");
    }
}
