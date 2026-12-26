use crate::blocks::{BLOCK, Block, Page};

pub const HINT_BITS: usize = 16;
pub const WINDOW: usize = 3;
pub const NONE: i32 = -1_000_000;

pub const NAMES: &[&str] = &[
    "chars",
    "link_chars",
    "link_permille",
    "depth",
    "depth_vs_longest",
    "heading",
    "tag",
    "hint_neg",
    "hint_pos",
    "hint_byline",
    "hint_date",
    "hint_article",
    "hint_main",
    "hint_nav",
    "hint_aside",
    "hint_footer",
    "hint_header",
    "hint_list",
    "hint_table",
    "hint_form",
    "hint_itemprop_body",
    "hint_itemprop_author",
    "hint_itemprop_date",
    "pos_permille",
    "index",
    "from_end",
    "blocks",
    "cjk_permille",
    "digit_permille",
    "punct",
    "words",
    "prev_chars",
    "next_chars",
    "window_chars",
    "window_link_permille",
    "same_as_prev",
    "from_longest",
    "chars_before_permille",
    "copyright",
    "in_title",
    "terminal_punct",
    "from_h1",
];

pub const COUNT: usize = 42;

fn sat(v: i64) -> i32 {
    i32::try_from(v.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or(0)
}

fn permille(num: i64, den: i64) -> i64 {
    if den <= 0 { 0 } else { num * 1000 / den }
}

fn is_cjk(c: char) -> bool {
    matches!(c as u32, 0x3040..=0x30ff | 0x3400..=0x9fff | 0xac00..=0xd7af | 0xf900..=0xfaff)
}

fn is_punct(c: char) -> bool {
    matches!(
        c,
        '.' | ',' | ';' | ':' | '!' | '?' | '。' | '，' | '；' | '：' | '！' | '？' | '、'
    )
}

fn tag_code(tag: &str) -> i64 {
    BLOCK
        .iter()
        .position(|t| *t == tag)
        .map_or(0, |i| i64::try_from(i).unwrap_or(0) + 1)
}

fn in_title(text: &str, title: &str) -> i64 {
    if title.is_empty() {
        return 0;
    }
    if text == title {
        2
    } else if text.chars().count() >= 8 && title.contains(text) {
        1
    } else {
        0
    }
}

pub fn block_rows(page: &Page) -> Vec<[i32; COUNT]> {
    let b: &[Block] = &page.blocks;
    let n = b.len();
    if n == 0 {
        return Vec::new();
    }
    let chars: Vec<i64> = b.iter().map(|x| i64::from(x.chars)).collect();
    let links: Vec<i64> = b.iter().map(|x| i64::from(x.link_chars)).collect();
    let total: i64 = chars.iter().sum();
    let mut longest = 0;
    for i in 1..n {
        if chars[i] > chars[longest] {
            longest = i;
        }
    }
    let longest_depth = i64::from(b[longest].depth);
    let h1 = b.iter().position(|x| x.heading == 1);
    let title = page.title.as_deref().unwrap_or("");
    let idx = |i: usize| i64::try_from(i).unwrap_or(i64::MAX);
    let nn = idx(n);
    let mut before = 0i64;
    let mut rows = Vec::with_capacity(n);
    for (i, x) in b.iter().enumerate() {
        let (mut cjk, mut digit, mut punct) = (0i64, 0i64, 0i64);
        for c in x.text.chars() {
            if is_cjk(c) {
                cjk += 1;
            } else if c.is_ascii_digit() {
                digit += 1;
            }
            if is_punct(c) {
                punct += 1;
            }
        }
        let lo = i.saturating_sub(WINDOW);
        let hi = (i + WINDOW + 1).min(n);
        let wc: i64 = chars[lo..hi].iter().sum();
        let wl: i64 = links[lo..hi].iter().sum();
        let lower = x.text.to_lowercase();
        let last = x.text.chars().last().unwrap_or(' ');
        let mut r = [0i64; COUNT];
        r[0] = chars[i];
        r[1] = links[i];
        r[2] = permille(links[i], chars[i]);
        r[3] = i64::from(x.depth);
        r[4] = i64::from(x.depth) - longest_depth;
        r[5] = i64::from(x.heading);
        r[6] = tag_code(&x.tag);
        for (k, slot) in r[7..7 + HINT_BITS].iter_mut().enumerate() {
            *slot = i64::from((x.hints >> k) & 1);
        }
        r[23] = permille(idx(i), nn);
        r[24] = idx(i);
        r[25] = nn - 1 - idx(i);
        r[26] = nn;
        r[27] = permille(cjk, chars[i]);
        r[28] = permille(digit, chars[i]);
        r[29] = punct;
        r[30] = idx(x.text.split_whitespace().count());
        r[31] = if i > 0 { chars[i - 1] } else { i64::from(NONE) };
        r[32] = if i + 1 < n {
            chars[i + 1]
        } else {
            i64::from(NONE)
        };
        r[33] = wc;
        r[34] = permille(wl, wc);
        r[35] = i64::from(i > 0 && b[i - 1].tag == x.tag && b[i - 1].depth == x.depth);
        r[36] = idx(i) - idx(longest);
        r[37] = permille(before, total);
        r[38] = i64::from(lower.contains('©') || lower.contains("copyright"));
        r[39] = in_title(&x.text, title);
        r[40] = i64::from(matches!(
            last,
            '.' | '!' | '?' | '。' | '！' | '？' | '"' | '”'
        ));
        r[41] = h1.map_or(i64::from(NONE), |h| idx(i) - idx(h));
        before += chars[i];
        let mut out = [0i32; COUNT];
        for (o, v) in out.iter_mut().zip(r) {
            *o = sat(v);
        }
        rows.push(out);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::{H_FOOTER, H_NEG, parse};

    #[test]
    fn names_match_count() {
        assert_eq!(NAMES.len(), COUNT);
        assert_eq!(NAMES[7 + H_NEG.trailing_zeros() as usize], "hint_neg");
        assert_eq!(NAMES[7 + H_FOOTER.trailing_zeros() as usize], "hint_footer");
    }

    #[test]
    fn rows_for_small_page() {
        let p = parse(
            "<head><title>Big news today</title></head><nav><a href=/>Home</a></nav><h1>Big news today</h1><p>第一段，正文。</p><p>Second, with 2 digits 1.</p><footer>© 2026</footer>",
        );
        let r = block_rows(&p);
        assert_eq!(r.len(), 5);
        assert_eq!(r[0][2], 1000);
        assert_eq!(r[1][5], 1);
        assert_eq!(r[1][39], 2);
        assert_eq!(r[2][27], 714);
        assert_eq!(r[2][41], 1);
        assert_eq!(r[0][41], -1);
        assert_eq!(r[0][31], NONE);
        assert_eq!(r[3][40], 1);
        assert_eq!(r[4][38], 1);
        assert_eq!(r[4][7 + H_FOOTER.trailing_zeros() as usize], 1);
        assert_eq!(r[4][25], 0);
        assert!(block_rows(&parse("")).is_empty());
    }
}
