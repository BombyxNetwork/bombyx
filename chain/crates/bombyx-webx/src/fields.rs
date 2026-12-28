use std::collections::BTreeMap;

use crate::blocks::{H_BYLINE, H_DATE, H_FOOTER, H_ITEMPROP_AUTHOR, H_ITEMPROP_DATE, H_NEG, Page};
use crate::features::NONE;

pub const MAX_CANDIDATES: usize = 40;
pub const SHORT_BLOCK: u32 = 120;
pub const SEPARATORS: &[&str] = &[
    " | ", " - ", " – ", " — ", " :: ", " · ", " » ", " / ", "_", "｜", " ｜ ",
];

pub const TITLE_NAMES: &[&str] = &[
    "from_title",
    "from_segment",
    "from_og",
    "from_twitter",
    "heading",
    "block",
    "block_permille",
    "from_longest",
    "from_h1",
    "chars",
    "words",
    "cjk_permille",
    "digit_permille",
    "segment",
    "segments",
    "title_share_permille",
    "is_site_name",
    "has_site_name",
    "occurrences",
    "candidates",
    "in_title",
    "in_og",
    "link_permille",
];

pub const AUTHOR_NAMES: &[&str] = &[
    "from_meta_author",
    "from_article_author",
    "from_dc_creator",
    "from_byline_hint",
    "from_itemprop",
    "from_prefix",
    "from_inline",
    "from_segment",
    "from_site_name",
    "segment",
    "segments",
    "block",
    "block_permille",
    "from_h1",
    "chars",
    "words",
    "digits",
    "has_at",
    "is_url",
    "link_permille",
    "capitalized",
    "candidates",
    "occurrences",
    "is_site_name",
    "neg_hint",
    "footer_hint",
];

pub const DATE_NAMES: &[&str] = &[
    "from_meta_published",
    "from_meta_other",
    "from_time_tag",
    "time_tag",
    "from_block_hint",
    "from_block",
    "from_url",
    "block",
    "block_permille",
    "from_h1",
    "block_chars",
    "sources",
    "occurrences",
    "candidates",
    "rank_oldest",
    "rank_newest",
    "days_from_newest",
    "format",
    "year",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub value: String,
    pub x: Vec<i32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    pub title: Vec<Candidate>,
    pub author: Vec<Candidate>,
    pub date: Vec<Candidate>,
}

fn n32(v: usize) -> i32 {
    i32::try_from(v).unwrap_or(i32::MAX)
}

fn permille(num: usize, den: usize) -> i32 {
    num.saturating_mul(1000).checked_div(den).map_or(0, n32)
}

fn cjk(c: char) -> bool {
    matches!(c as u32, 0x3040..=0x30ff | 0x3400..=0x9fff | 0xac00..=0xd7af | 0xf900..=0xfaff)
}

fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

struct Ctx<'a> {
    page: &'a Page,
    n: usize,
    longest: usize,
    h1: Option<usize>,
    site: String,
}

impl<'a> Ctx<'a> {
    fn new(page: &'a Page) -> Self {
        let mut longest = 0;
        for (i, b) in page.blocks.iter().enumerate() {
            if b.chars > page.blocks[longest].chars {
                longest = i;
            }
        }
        let site = page
            .meta
            .get("og:site_name")
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        Ctx {
            page,
            n: page.blocks.len(),
            longest,
            h1: page.blocks.iter().position(|b| b.heading == 1),
            site,
        }
    }

    fn block(&self, i: Option<usize>) -> i32 {
        i.map_or(NONE, n32)
    }

    fn block_permille(&self, i: Option<usize>) -> i32 {
        i.map_or(NONE, |i| permille(i, self.n))
    }

    fn from(&self, i: Option<usize>, anchor: Option<usize>) -> i32 {
        match (i, anchor) {
            (Some(i), Some(a)) => n32(i) - n32(a),
            _ => NONE,
        }
    }

    fn link_permille(&self, i: Option<usize>) -> i32 {
        i.map_or(NONE, |i| {
            let b = &self.page.blocks[i];
            permille(b.link_chars as usize, b.chars as usize)
        })
    }

    fn occurrences(&self, v: &str) -> i32 {
        n32(self.page.blocks.iter().filter(|b| b.text == v).count())
    }
}

#[derive(Default)]
struct TitleSrc {
    title: bool,
    segment: Option<usize>,
    og: bool,
    twitter: bool,
    heading: u8,
    block: Option<usize>,
}

fn split_title(t: &str) -> Vec<String> {
    let mut parts = vec![t.to_string()];
    for sep in SEPARATORS {
        parts = parts
            .iter()
            .flat_map(|p| p.split(sep).map(str::to_string).collect::<Vec<_>>())
            .collect();
    }
    parts
        .into_iter()
        .map(|p| collapse(&p))
        .filter(|p| !p.is_empty())
        .collect()
}

fn titles(c: &Ctx) -> Vec<Candidate> {
    let mut m: BTreeMap<String, TitleSrc> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut add = |v: String, f: &dyn Fn(&mut TitleSrc)| {
        if v.is_empty() {
            return;
        }
        if !m.contains_key(&v) {
            if order.len() >= MAX_CANDIDATES {
                return;
            }
            order.push(v.clone());
        }
        f(m.entry(v).or_default());
    };
    let title = c.page.title.clone().unwrap_or_default();
    let segs = split_title(&title);
    add(title.clone(), &|s| s.title = true);
    for (k, p) in segs.iter().enumerate() {
        add(p.clone(), &|s| {
            if s.segment.is_none() {
                s.segment = Some(k);
            }
        });
    }
    if let Some(v) = c.page.meta.get("og:title") {
        add(v.clone(), &|s| s.og = true);
    }
    if let Some(v) = c.page.meta.get("twitter:title") {
        add(v.clone(), &|s| s.twitter = true);
    }
    for (i, b) in c.page.blocks.iter().enumerate() {
        if (1..=3).contains(&b.heading) && b.chars <= 300 {
            let h = b.heading;
            add(b.text.clone(), &|s| {
                if s.heading == 0 || h < s.heading {
                    s.heading = h;
                }
                if s.block.is_none() {
                    s.block = Some(i);
                }
            });
        }
    }
    let og = c.page.meta.get("og:title").cloned().unwrap_or_default();
    let total = n32(order.len());
    let tchars = title.chars().count();
    order
        .into_iter()
        .map(|v| {
            let s = &m[&v];
            let chars = v.chars().count();
            let lower = v.to_lowercase();
            let x = vec![
                i32::from(s.title),
                i32::from(s.segment.is_some()),
                i32::from(s.og),
                i32::from(s.twitter),
                i32::from(s.heading),
                c.block(s.block),
                c.block_permille(s.block),
                c.from(s.block, Some(c.longest)),
                c.from(s.block, c.h1),
                n32(chars),
                n32(v.split_whitespace().count()),
                permille(v.chars().filter(|&ch| cjk(ch)).count(), chars),
                permille(v.chars().filter(char::is_ascii_digit).count(), chars),
                s.segment.map_or(NONE, n32),
                n32(segs.len()),
                permille(chars, tchars),
                i32::from(!c.site.is_empty() && lower == c.site),
                i32::from(!c.site.is_empty() && lower != c.site && lower.contains(&c.site)),
                c.occurrences(&v),
                total,
                i32::from(title.contains(&v)),
                i32::from(!og.is_empty() && og.contains(&v)),
                c.link_permille(s.block),
            ];
            Candidate { value: v, x }
        })
        .collect()
}

const AUTHOR_PREFIXES: &[&str] = &[
    "written by ",
    "posted by ",
    "author: ",
    "autor: ",
    "autor ",
    "by ",
    "von ",
    "par ",
    "por ",
    "av ",
    "door ",
    "作者：",
    "作者:",
    "作者 ",
    "文／",
    "文/",
    "文 / ",
];

fn strip_prefix(t: &str) -> Option<String> {
    let lower = t.to_lowercase();
    for p in AUTHOR_PREFIXES {
        if lower.starts_with(p) {
            let rest: String = t.chars().skip(p.chars().count()).collect();
            let rest = collapse(rest.trim_start_matches([':', '：', ' ']));
            return (!rest.is_empty()).then_some(rest);
        }
    }
    None
}

#[derive(Default)]
struct AuthorSrc {
    meta: bool,
    article: bool,
    dc: bool,
    byline: bool,
    itemprop: bool,
    prefix: bool,
    inline: bool,
    segment: Option<usize>,
    site: bool,
    block: Option<usize>,
}

fn authors(c: &Ctx) -> Vec<Candidate> {
    let mut m: BTreeMap<String, AuthorSrc> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut add = |v: String, f: &dyn Fn(&mut AuthorSrc)| {
        let v = collapse(&v);
        if v.is_empty() || v.chars().count() > 100 {
            return;
        }
        if !m.contains_key(&v) {
            if order.len() >= MAX_CANDIDATES {
                return;
            }
            order.push(v.clone());
        }
        f(m.entry(v).or_default());
    };
    for (k, f) in [("author", 0), ("article:author", 1), ("dc.creator", 2)] {
        if let Some(v) = c.page.meta.get(k) {
            add(v.clone(), &|s| match f {
                0 => s.meta = true,
                1 => s.article = true,
                _ => s.dc = true,
            });
        }
    }
    for (v, i) in &c.page.authors {
        let i = (*i < c.n).then_some(*i);
        let v = strip_prefix(v).unwrap_or_else(|| v.clone());
        add(v, &|s| {
            s.inline = true;
            if s.block.is_none() {
                s.block = i;
            }
        });
    }
    let segs = split_title(c.page.title.as_deref().unwrap_or(""));
    if segs.len() > 1 {
        for (k, v) in segs.iter().enumerate() {
            add(v.clone(), &|s| {
                if s.segment.is_none() {
                    s.segment = Some(k);
                }
            });
        }
    }
    if let Some(v) = c.page.meta.get("og:site_name") {
        add(v.clone(), &|s| s.site = true);
    }
    for (i, b) in c.page.blocks.iter().enumerate() {
        if b.chars > SHORT_BLOCK {
            continue;
        }
        let set_block = |s: &mut AuthorSrc| {
            if s.block.is_none() {
                s.block = Some(i);
            }
        };
        let byline = b.hints & H_BYLINE != 0;
        let item = b.hints & H_ITEMPROP_AUTHOR != 0;
        let stripped = strip_prefix(&b.text);
        if let Some(v) = &stripped {
            add(v.clone(), &|s| {
                s.prefix = true;
                s.byline |= byline;
                s.itemprop |= item;
                set_block(s);
            });
        } else if (byline || item) && b.chars <= 60 {
            add(b.text.clone(), &|s| {
                s.byline |= byline;
                s.itemprop |= item;
                set_block(s);
            });
        }
    }
    let total = n32(order.len());
    order
        .into_iter()
        .map(|v| {
            let s = &m[&v];
            let chars = v.chars().count();
            let lower = v.to_lowercase();
            let hints = s.block.map_or(0, |i| c.page.blocks[i].hints);
            let x = vec![
                i32::from(s.meta),
                i32::from(s.article),
                i32::from(s.dc),
                i32::from(s.byline),
                i32::from(s.itemprop),
                i32::from(s.prefix),
                i32::from(s.inline),
                i32::from(s.segment.is_some()),
                i32::from(s.site),
                s.segment.map_or(NONE, n32),
                n32(segs.len()),
                c.block(s.block),
                c.block_permille(s.block),
                c.from(s.block, c.h1),
                n32(chars),
                n32(v.split_whitespace().count()),
                n32(v.chars().filter(char::is_ascii_digit).count()),
                i32::from(v.contains('@')),
                i32::from(
                    lower.starts_with("http://")
                        || lower.starts_with("https://")
                        || lower.starts_with("www."),
                ),
                c.link_permille(s.block),
                n32(v
                    .split_whitespace()
                    .filter(|w| w.chars().next().is_some_and(char::is_uppercase))
                    .count()),
                total,
                c.occurrences(&v),
                i32::from(!c.site.is_empty() && lower == c.site),
                i32::from(hints & H_NEG != 0),
                i32::from(hints & H_FOOTER != 0),
            ];
            Candidate { value: v, x }
        })
        .collect()
}

const MONTHS: &[(&str, u32)] = &[
    ("january", 1),
    ("february", 2),
    ("march", 3),
    ("april", 4),
    ("may", 5),
    ("june", 6),
    ("july", 7),
    ("august", 8),
    ("september", 9),
    ("october", 10),
    ("november", 11),
    ("december", 12),
    ("jan", 1),
    ("feb", 2),
    ("mar", 3),
    ("apr", 4),
    ("jun", 6),
    ("jul", 7),
    ("aug", 8),
    ("sep", 9),
    ("sept", 9),
    ("oct", 10),
    ("nov", 11),
    ("dec", 12),
];

pub const FMT_ISO: u8 = 1;
pub const FMT_DMY: u8 = 2;
pub const FMT_MDY: u8 = 3;
pub const FMT_NAME: u8 = 4;
pub const FMT_CJK: u8 = 5;

fn leap(y: u32) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

pub fn month_days(y: u32, m: u32) -> Option<u32> {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if leap(y) => Some(29),
        2 => Some(28),
        _ => None,
    }
}

fn valid(y: u32, m: u32, d: u32) -> bool {
    (1990..=2100).contains(&y) && month_days(y, m).is_some_and(|n| (1..=n).contains(&d))
}

pub fn days(y: u32, m: u32, d: u32) -> i64 {
    let (y, m, d) = (i64::from(y), i64::from(m), i64::from(d));
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

struct Tok {
    num: bool,
    s: String,
    sep: String,
}

fn tokens(t: &str) -> Vec<Tok> {
    let mut out: Vec<Tok> = Vec::new();
    let (mut cur, mut sep) = (String::new(), String::new());
    let mut kind: Option<bool> = None;
    for ch in t.chars().take(4000) {
        let k = if ch.is_ascii_digit() {
            Some(true)
        } else if ch.is_ascii_alphabetic() {
            Some(false)
        } else {
            None
        };
        if k.is_some() && k == kind {
            cur.push(ch.to_ascii_lowercase());
            continue;
        }
        if let Some(num) = kind {
            out.push(Tok {
                num,
                s: std::mem::take(&mut cur),
                sep: String::new(),
            });
        }
        kind = k;
        match k {
            Some(_) => {
                let s = std::mem::take(&mut sep);
                if let Some(last) = out.last_mut() {
                    last.sep = s;
                }
                cur.push(ch.to_ascii_lowercase());
            }
            None => sep.push(ch),
        }
    }
    if let Some(num) = kind {
        out.push(Tok {
            num,
            s: cur,
            sep: String::new(),
        });
    }
    out
}

fn num(t: &Tok, max_len: usize) -> Option<u32> {
    if t.num && t.s.len() <= max_len {
        t.s.parse().ok()
    } else {
        None
    }
}

fn month(t: &Tok) -> Option<u32> {
    if t.num {
        return None;
    }
    MONTHS.iter().find(|(n, _)| *n == t.s).map(|&(_, m)| m)
}

fn sep_ok(s: &str, set: &[&str]) -> bool {
    set.contains(&s.trim())
}

pub fn find_dates(t: &str) -> Vec<(u32, u32, u32, u8)> {
    let toks = tokens(t);
    let mut out = Vec::new();
    let mut i = 0;
    while i < toks.len() && out.len() < 4 {
        let a = &toks[i];
        let b = toks.get(i + 1);
        let c = toks.get(i + 2);
        let mut hit = None;
        if let (Some(b), Some(c)) = (b, c) {
            if a.num && a.s.len() == 4 {
                if let (Some(y), Some(m), Some(d)) = (num(a, 4), num(b, 2), num(c, 2)) {
                    let cjk_fmt = a.sep.trim() == "年" && b.sep.trim() == "月";
                    if cjk_fmt || (sep_ok(&a.sep, &["-", "/", "."]) && a.sep == b.sep) {
                        hit = Some((y, m, d, if cjk_fmt { FMT_CJK } else { FMT_ISO }));
                    }
                }
            } else if let (Some(p), Some(q), Some(y)) = (num(a, 2), num(b, 2), num(c, 4)) {
                if c.s.len() == 4 && a.sep == b.sep && sep_ok(&a.sep, &["-", "/", "."]) {
                    hit = if a.sep.trim() == "." || p > 12 {
                        Some((y, q, p, FMT_DMY))
                    } else if q > 12 {
                        Some((y, p, q, FMT_MDY))
                    } else {
                        None
                    };
                }
            } else if let (Some(m), Some(d), Some(y)) = (month(a), num(b, 2), num(c, 4))
                && c.s.len() == 4
            {
                hit = Some((y, m, d, FMT_NAME));
            } else if let (Some(d), Some(m), Some(y)) = (num(a, 2), month(b), num(c, 4))
                && c.s.len() == 4
            {
                hit = Some((y, m, d, FMT_NAME));
            }
        }
        match hit {
            Some((y, m, d, f)) if valid(y, m, d) => {
                out.push((y, m, d, f));
                i += 3;
            }
            _ => i += 1,
        }
    }
    out
}

fn url_date(url: &str) -> Option<(u32, u32, u32)> {
    let path = url.split("://").nth(1).unwrap_or(url);
    let segs: Vec<&str> = path.split(['/', '?', '&', '=']).collect();
    for w in segs.windows(3) {
        if w[0].len() == 4
            && let (Ok(y), Ok(m), Ok(d)) = (w[0].parse(), w[1].parse(), w[2].parse())
            && w[1].len() <= 2
            && w[2].len() <= 2
            && valid(y, m, d)
        {
            return Some((y, m, d));
        }
    }
    for s in &segs {
        if s.len() >= 10 {
            for d in find_dates(s) {
                if d.3 == FMT_ISO {
                    return Some((d.0, d.1, d.2));
                }
            }
        }
    }
    None
}

#[derive(Default)]
struct DateSrc {
    published: bool,
    other: bool,
    time: Option<usize>,
    hinted: bool,
    block: Option<usize>,
    url: bool,
    occurrences: i32,
    format: u8,
}

const PUBLISHED: &[&str] = &[
    "article:published_time",
    "datepublished",
    "dcterms.created",
    "pubdate",
    "publishdate",
];
const OTHER_META: &[&str] = &["date", "dc.date"];

fn dates(c: &Ctx, url: &str) -> Vec<Candidate> {
    let mut m: BTreeMap<(u32, u32, u32), DateSrc> = BTreeMap::new();
    let mut add = |(y, mo, d, f): (u32, u32, u32, u8), g: &dyn Fn(&mut DateSrc)| {
        if !m.contains_key(&(y, mo, d)) && m.len() >= MAX_CANDIDATES {
            return;
        }
        let s = m.entry((y, mo, d)).or_default();
        s.occurrences += 1;
        if s.format == 0 || f < s.format {
            s.format = f;
        }
        g(s);
    };
    for (k, v) in &c.page.meta {
        let published = PUBLISHED.contains(&k.as_str());
        if published || OTHER_META.contains(&k.as_str()) {
            for d in find_dates(v).into_iter().take(1) {
                add(d, &|s| {
                    if published {
                        s.published = true
                    } else {
                        s.other = true
                    }
                });
            }
        }
    }
    for (i, t) in c.page.times.iter().enumerate().take(20) {
        for d in find_dates(t).into_iter().take(1) {
            add(d, &|s| {
                if s.time.is_none() {
                    s.time = Some(i);
                }
            });
        }
    }
    for (i, b) in c.page.blocks.iter().enumerate() {
        if b.chars > SHORT_BLOCK {
            continue;
        }
        let hinted = b.hints & (H_DATE | H_ITEMPROP_DATE) != 0;
        for d in find_dates(&b.text) {
            add(d, &|s| {
                s.hinted |= hinted;
                if s.block.is_none() {
                    s.block = Some(i);
                }
            });
        }
    }
    if let Some((y, mo, d)) = url_date(url) {
        add((y, mo, d, FMT_ISO), &|s| s.url = true);
    }
    let keys: Vec<(u32, u32, u32)> = m.keys().copied().collect();
    let total = n32(keys.len());
    let newest = keys.last().map_or(0, |&(y, mo, d)| days(y, mo, d));
    keys.iter()
        .enumerate()
        .map(|(rank, &(y, mo, d))| {
            let s = &m[&(y, mo, d)];
            let sources = [
                s.published,
                s.other,
                s.time.is_some(),
                s.block.is_some(),
                s.url,
            ]
            .iter()
            .filter(|&&b| b)
            .count();
            let x = vec![
                i32::from(s.published),
                i32::from(s.other),
                i32::from(s.time.is_some()),
                s.time.map_or(NONE, n32),
                i32::from(s.hinted),
                i32::from(s.block.is_some()),
                i32::from(s.url),
                c.block(s.block),
                c.block_permille(s.block),
                c.from(s.block, c.h1),
                s.block.map_or(NONE, |i| {
                    i32::try_from(c.page.blocks[i].chars).unwrap_or(i32::MAX)
                }),
                n32(sources),
                s.occurrences,
                total,
                n32(rank),
                total - 1 - n32(rank),
                i32::try_from(newest - days(y, mo, d)).unwrap_or(i32::MAX),
                i32::from(s.format),
                i32::try_from(y).unwrap_or(0),
            ];
            Candidate {
                value: format!("{y:04}-{mo:02}-{d:02}"),
                x,
            }
        })
        .collect()
}

pub fn candidates(page: &Page, url: &str) -> Fields {
    let c = Ctx::new(page);
    Fields {
        title: titles(&c),
        author: authors(&c),
        date: dates(&c, url),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::parse;

    #[test]
    fn names_match_rows() {
        let p = parse(
            r#"<head><title>Big Story | Daily</title><meta property="og:title" content="Big Story"><meta property="og:site_name" content="Daily">
<meta name="author" content="Ann Lee"><meta property="article:published_time" content="2026-12-01T08:00:00Z"></head>
<body><h1>Big Story</h1><p class="byline">By Ann Lee</p><time datetime="2026-12-01">Dec 1, 2026</time><p>Text.</p></body>"#,
        );
        let f = candidates(&p, "https://x.com/2026/11/30/big-story");
        for c in &f.title {
            assert_eq!(c.x.len(), TITLE_NAMES.len());
        }
        for c in &f.author {
            assert_eq!(c.x.len(), AUTHOR_NAMES.len());
        }
        for c in &f.date {
            assert_eq!(c.x.len(), DATE_NAMES.len());
        }
        let t: Vec<&str> = f.title.iter().map(|c| c.value.as_str()).collect();
        assert_eq!(t, ["Big Story | Daily", "Big Story", "Daily"]);
        let big = &f.title[1];
        assert_eq!(&big.x[..5], &[0, 1, 1, 0, 1]);
        assert_eq!(f.title[2].x[16], 1);
        let a: Vec<&str> = f.author.iter().map(|c| c.value.as_str()).collect();
        assert_eq!(a, ["Ann Lee", "Big Story", "Daily"]);
        assert_eq!(&f.author[0].x[..9], &[1, 0, 0, 1, 0, 1, 1, 0, 0]);
        assert_eq!(&f.author[2].x[6..9], &[0, 1, 1]);
        let d: Vec<&str> = f.date.iter().map(|c| c.value.as_str()).collect();
        assert_eq!(d, ["2026-11-30", "2026-12-01"]);
        assert_eq!(&f.date[1].x[..3], &[1, 0, 1]);
        assert_eq!(f.date[1].x[11], 3);
        assert_eq!(f.date[1].x[12], 3);
        assert_eq!(f.date[0].x[6], 1);
        assert_eq!(f.date[0].x[16], 1);
    }

    #[test]
    fn date_formats() {
        let f = |s: &str| find_dates(s);
        assert_eq!(f("2024-05-12T08:00"), [(2024, 5, 12, FMT_ISO)]);
        assert_eq!(f("2024年5月12日"), [(2024, 5, 12, FMT_CJK)]);
        assert_eq!(f("12.05.2024"), [(2024, 5, 12, FMT_DMY)]);
        assert_eq!(f("25/12/2024"), [(2024, 12, 25, FMT_DMY)]);
        assert_eq!(f("12/25/2024"), [(2024, 12, 25, FMT_MDY)]);
        assert!(f("05/06/2024").is_empty());
        assert_eq!(f("Posted March 3, 2021 by x"), [(2021, 3, 3, FMT_NAME)]);
        assert_eq!(f("3 Sept 2021"), [(2021, 9, 3, FMT_NAME)]);
        assert!(f("2023-02-29").is_empty());
        assert_eq!(f("2024-02-29"), [(2024, 2, 29, FMT_ISO)]);
        assert!(f("2024-05/12").is_empty());
        assert!(f("1850-01-01").is_empty());
        assert_eq!(days(1970, 1, 1), 0);
        assert_eq!(days(2000, 3, 1), 11_017);
    }

    #[test]
    fn authors_and_title_split() {
        assert_eq!(strip_prefix("By  Jane Doe"), Some("Jane Doe".into()));
        assert_eq!(strip_prefix("作者：张三"), Some("张三".into()));
        assert_eq!(strip_prefix("Byron"), None);
        assert_eq!(
            strip_prefix("Av Kjell Skartveit"),
            Some("Kjell Skartveit".into())
        );
        assert_eq!(split_title("A - B | C"), ["A", "B", "C"]);
        assert_eq!(url_date("https://a.b/2009/01/15/x"), Some((2009, 1, 15)));
        assert_eq!(url_date("https://a.b/p?d=2020-02-03"), Some((2020, 2, 3)));
        assert_eq!(url_date("https://a.b/2009/13/15/"), None);
    }
}
