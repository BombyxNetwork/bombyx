use std::cell::RefCell;
use std::collections::BTreeMap;

use html5ever::TokenizerResult;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer,
};

pub const TITLE_MAX: usize = 300;
pub const META_MAX: usize = 200;
pub const MAX_DEPTH: usize = 256;
pub const AUTHOR_MAX: usize = 100;
pub const AUTHOR_SPANS: usize = 50;

const SKIP: &[&str] = &[
    "script", "style", "noscript", "template", "svg", "head", "iframe", "canvas", "select",
    "option",
];
pub(crate) const BLOCK: &[&str] = &[
    "p",
    "div",
    "section",
    "article",
    "main",
    "header",
    "footer",
    "nav",
    "aside",
    "li",
    "ul",
    "ol",
    "table",
    "tr",
    "td",
    "th",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "pre",
    "blockquote",
    "br",
    "hr",
    "dd",
    "dt",
    "dl",
    "figure",
    "figcaption",
    "form",
    "time",
    "address",
    "summary",
    "details",
    "body",
    "html",
];
const VOID: &[&str] = &[
    "br", "hr", "img", "meta", "link", "input", "source", "area", "base", "col", "embed", "param",
    "track", "wbr",
];
const META: &[&str] = &[
    "og:title",
    "og:site_name",
    "og:type",
    "author",
    "article:author",
    "article:published_time",
    "date",
    "pubdate",
    "publishdate",
    "dc.date",
    "dc.creator",
    "dcterms.created",
    "datepublished",
    "twitter:title",
];
const NEG: &[&str] = &[
    "nav",
    "menu",
    "footer",
    "header",
    "sidebar",
    "comment",
    "share",
    "social",
    "related",
    "breadcrumb",
    "widget",
    "banner",
    "cookie",
    "promo",
    "advert",
    "popup",
    "modal",
    "subscribe",
    "newsletter",
    "pagination",
    "tag",
];
const POS: &[&str] = &[
    "article", "content", "main", "post", "entry", "story", "body", "text", "blog", "news",
    "detail",
];
const BYLINE: &[&str] = &["author", "byline", "writer", "creator"];
const DATE: &[&str] = &["date", "time", "publish", "posted", "updated"];

pub const H_NEG: u32 = 1;
pub const H_POS: u32 = 2;
pub const H_BYLINE: u32 = 4;
pub const H_DATE: u32 = 8;
pub const H_ARTICLE: u32 = 16;
pub const H_MAIN: u32 = 32;
pub const H_NAV: u32 = 64;
pub const H_ASIDE: u32 = 128;
pub const H_FOOTER: u32 = 256;
pub const H_HEADER: u32 = 512;
pub const H_LIST: u32 = 1024;
pub const H_TABLE: u32 = 2048;
pub const H_FORM: u32 = 4096;
pub const H_ITEMPROP_BODY: u32 = 8192;
pub const H_ITEMPROP_AUTHOR: u32 = 16384;
pub const H_ITEMPROP_DATE: u32 = 32768;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub text: String,
    pub tag: String,
    pub depth: u32,
    pub heading: u8,
    pub chars: u32,
    pub link_chars: u32,
    pub hints: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Page {
    pub title: Option<String>,
    pub meta: BTreeMap<String, String>,
    pub times: Vec<String>,
    pub blocks: Vec<Block>,
    pub authors: Vec<(String, usize)>,
}

struct Open {
    name: String,
    hints: u32,
}

#[derive(Default)]
struct State {
    page: Page,
    cur: String,
    cur_links: u32,
    skip: u32,
    in_title: bool,
    title_buf: String,
    links: u32,
    stack: Vec<Open>,
    last_block: String,
    author: Option<(usize, usize, String)>,
}

struct Sink(RefCell<State>);

fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn cut(s: String, n: usize) -> String {
    match s.char_indices().nth(n) {
        Some((i, _)) => s[..i].to_string(),
        None => s,
    }
}

fn attr<'a>(t: &'a Tag, name: &str) -> Option<&'a str> {
    t.attrs
        .iter()
        .find(|a| &*a.name.local == name)
        .map(|a| &*a.value)
}

fn words_hint(s: &str) -> u32 {
    let s = s.to_ascii_lowercase();
    let toks: Vec<&str> = s
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let any = |set: &[&str]| toks.iter().any(|t| set.iter().any(|k| t.starts_with(k)));
    let mut h = 0;
    if any(NEG) {
        h |= H_NEG;
    }
    if any(POS) {
        h |= H_POS;
    }
    if any(BYLINE) {
        h |= H_BYLINE;
    }
    if any(DATE) {
        h |= H_DATE;
    }
    h
}

fn authorish(t: &Tag) -> bool {
    let rel = attr(t, "rel").is_some_and(|r| {
        r.to_ascii_lowercase()
            .split_whitespace()
            .any(|x| x == "author")
    });
    let item = attr(t, "itemprop")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "author" | "creator"));
    let class = ["class", "id"]
        .iter()
        .any(|k| attr(t, k).is_some_and(|v| words_hint(v) & H_BYLINE != 0));
    rel || item || class
}

fn tag_hints(t: &Tag) -> u32 {
    let mut h = 0;
    for k in ["class", "id", "role"] {
        if let Some(v) = attr(t, k) {
            h |= words_hint(v);
        }
    }
    match attr(t, "itemprop").map(str::to_ascii_lowercase).as_deref() {
        Some("articlebody" | "text" | "description") => h |= H_ITEMPROP_BODY,
        Some("author" | "creator" | "name") => h |= H_ITEMPROP_AUTHOR,
        Some("datepublished" | "datecreated" | "datemodified") => h |= H_ITEMPROP_DATE,
        _ => {}
    }
    h | match &*t.name {
        "article" => H_ARTICLE,
        "main" => H_MAIN,
        "nav" => H_NAV,
        "aside" => H_ASIDE,
        "footer" => H_FOOTER,
        "header" => H_HEADER,
        "ul" | "ol" | "li" | "dl" => H_LIST,
        "table" => H_TABLE,
        "form" => H_FORM,
        _ => 0,
    }
}

impl State {
    fn hints(&self) -> u32 {
        self.stack.iter().fold(0, |h, o| h | o.hints)
    }

    fn flush(&mut self) {
        let text = collapse(&self.cur);
        if !text.is_empty() {
            let chars = u32::try_from(text.chars().count()).unwrap_or(u32::MAX);
            let heading = match self.last_block.as_str() {
                "h1" => 1,
                "h2" => 2,
                "h3" => 3,
                "h4" => 4,
                "h5" => 5,
                "h6" => 6,
                _ => 0,
            };
            self.page.blocks.push(Block {
                text,
                tag: self.last_block.clone(),
                depth: u32::try_from(self.stack.len()).unwrap_or(u32::MAX),
                heading,
                chars,
                link_chars: self.cur_links.min(chars),
                hints: self.hints(),
            });
        }
        self.cur.clear();
        self.cur_links = 0;
    }

    fn start(&mut self, t: &Tag) {
        let name = &*t.name;
        if name == "title" {
            self.in_title = true;
        }
        if name == "meta" {
            let key = attr(t, "property")
                .or_else(|| attr(t, "name"))
                .or_else(|| attr(t, "itemprop"))
                .unwrap_or("")
                .to_ascii_lowercase();
            if let Some(v) = attr(t, "content")
                && META.contains(&key.as_str())
                && !self.page.meta.contains_key(&key)
                && !v.trim().is_empty()
            {
                self.page.meta.insert(key, cut(collapse(v), META_MAX));
            }
            return;
        }
        if name == "time"
            && let Some(v) = attr(t, "datetime")
        {
            let v = cut(collapse(v), META_MAX);
            if !v.is_empty() {
                self.page.times.push(v);
            }
        }
        if name == "body" && self.stack.iter().any(|o| o.name == "head") {
            self.end_named("head");
        }
        let void = VOID.contains(&name) || t.self_closing;
        if BLOCK.contains(&name) {
            self.flush();
            self.last_block = name.to_string();
        }
        if !void && self.stack.len() < MAX_DEPTH {
            if SKIP.contains(&name) {
                self.skip += 1;
            }
            if name == "a" {
                self.links += 1;
            }
            if self.author.is_none()
                && self.skip == 0
                && self.page.authors.len() < AUTHOR_SPANS
                && authorish(t)
            {
                self.author = Some((self.stack.len(), self.page.blocks.len(), String::new()));
            }
            self.stack.push(Open {
                name: name.to_string(),
                hints: tag_hints(t),
            });
        }
    }

    fn end_named(&mut self, name: &str) {
        if let Some(i) = self.stack.iter().rposition(|o| o.name == name) {
            if self.author.as_ref().is_some_and(|a| a.0 >= i)
                && let Some((_, block, buf)) = self.author.take()
            {
                let t = cut(collapse(&buf), AUTHOR_MAX);
                if !t.is_empty() {
                    self.page.authors.push((t, block));
                }
            }
            for o in self.stack.drain(i..).collect::<Vec<_>>().into_iter().rev() {
                if SKIP.contains(&o.name.as_str()) {
                    self.skip = self.skip.saturating_sub(1);
                }
                if o.name == "a" {
                    self.links = self.links.saturating_sub(1);
                }
                if o.name == "title" {
                    self.in_title = false;
                }
            }
        }
    }

    fn end(&mut self, t: &Tag) {
        let name = &*t.name;
        if name == "title" {
            self.in_title = false;
        }
        if BLOCK.contains(&name) {
            self.flush();
            self.last_block = name.to_string();
        }
        self.end_named(name);
    }

    fn text(&mut self, s: &str) {
        if self.in_title && self.page.title.is_none() {
            self.title_buf.push_str(s);
        }
        if self.skip == 0 {
            if let Some(a) = self.author.as_mut()
                && a.2.len() < AUTHOR_MAX * 4
            {
                a.2.push_str(s);
            }
            self.cur.push_str(s);
            if self.links > 0 {
                let n = u32::try_from(s.chars().filter(|c| !c.is_whitespace()).count())
                    .unwrap_or(u32::MAX);
                self.cur_links = self.cur_links.saturating_add(n);
            }
        }
    }
}

impl TokenSink for Sink {
    type Handle = ();

    fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
        let mut s = self.0.borrow_mut();
        match token {
            Token::TagToken(t) => match t.kind {
                TagKind::StartTag => {
                    s.start(&t);
                    if !t.self_closing {
                        match &*t.name {
                            "script" => return TokenSinkResult::RawData(RawKind::ScriptData),
                            "style" | "xmp" | "iframe" | "noembed" | "noframes" => {
                                return TokenSinkResult::RawData(RawKind::Rawtext);
                            }
                            "title" | "textarea" => {
                                return TokenSinkResult::RawData(RawKind::Rcdata);
                            }
                            _ => {}
                        }
                    }
                }
                TagKind::EndTag => {
                    if &*t.name == "title" && s.page.title.is_none() {
                        let t = cut(collapse(&s.title_buf), TITLE_MAX);
                        s.page.title = (!t.is_empty()).then_some(t);
                    }
                    s.end(&t);
                }
            },
            Token::CharacterTokens(c) => s.text(&c),
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

pub fn parse(html: &str) -> Page {
    let tok = Tokenizer::new(Sink(RefCell::new(State::default())), Default::default());
    let input = BufferQueue::default();
    input.push_back(StrTendril::from_slice(html));
    while let TokenizerResult::Script(()) = tok.feed(&input) {}
    tok.end();
    let mut s = tok.sink.0.into_inner();
    s.flush();
    if s.page.title.is_none() {
        let t = cut(collapse(&s.title_buf), TITLE_MAX);
        s.page.title = (!t.is_empty()).then_some(t);
    }
    s.page
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_title_meta_and_hints() {
        let html = r#"<!doctype html><html><head><title> A  &amp; B </title><meta property="og:title" content="OG"><meta name="author" content="Ann">
<script>var x = "<p>no</p>";</script><style>p{}</style></head><body><nav class="main-menu"><ul><li><a href="/">Home</a></li></ul></nav>
<article class="post-body"><h1>Head line</h1><p class="byline">By <a rel=author>Ann</a></p><time datetime="2026-12-01T08:00">Dec 1</time>
<p>First para&nbsp;text.</p><p>Second <b>para</b></p></article><footer>(c) 2026</footer></body></html>"#;
        let p = parse(html);
        assert_eq!(p.title.as_deref(), Some("A & B"));
        assert_eq!(p.meta.get("og:title").map(String::as_str), Some("OG"));
        assert_eq!(p.meta.get("author").map(String::as_str), Some("Ann"));
        assert_eq!(p.times, vec!["2026-12-01T08:00".to_string()]);
        let texts: Vec<&str> = p.blocks.iter().map(|b| b.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "Home",
                "Head line",
                "By Ann",
                "Dec 1",
                "First para text.",
                "Second para",
                "(c) 2026"
            ]
        );
        assert_eq!(
            p.blocks[0].hints & (H_NEG | H_NAV | H_LIST),
            H_NEG | H_NAV | H_LIST
        );
        assert_eq!(p.blocks[0].link_chars, 4);
        assert_eq!(p.blocks[1].heading, 1);
        assert_eq!(p.blocks[1].hints & (H_ARTICLE | H_POS), H_ARTICLE | H_POS);
        assert_eq!(p.blocks[2].hints & H_BYLINE, H_BYLINE);
        assert_eq!(p.blocks[2].link_chars, 3);
        assert_eq!(p.blocks[6].hints & H_FOOTER, H_FOOTER);
        assert_eq!(p.authors, vec![("By Ann".to_string(), 2)]);
        let q = parse(
            r#"<p>Posted by <span class="author vcard"><a rel="author" class="fn">Brad  Greaves</a></span> on <a rel=author>X</a></p>"#,
        );
        assert_eq!(
            q.authors,
            vec![("Brad Greaves".to_string(), 0), ("X".to_string(), 0)]
        );
    }

    #[test]
    fn unclosed_head_and_malformed_markup() {
        let p = parse("<html><head><title>T</title><body><p>Body text<div>more</p></div><p>x");
        assert_eq!(p.title.as_deref(), Some("T"));
        let texts: Vec<&str> = p.blocks.iter().map(|b| b.text.as_str()).collect();
        assert_eq!(texts, ["Body text", "more", "x"]);
        assert_eq!(parse("").blocks, vec![]);
        let deep = "<div>".repeat(10_000) + "deep";
        assert_eq!(parse(&deep).blocks[0].depth as usize, MAX_DEPTH);
    }
}
