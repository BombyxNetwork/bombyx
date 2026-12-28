pub mod blocks;
pub mod features;
pub mod fields;
pub mod gbdt;
pub mod tool;

use gbdt::Model;

pub struct Models {
    pub main: Model,
    pub title: Model,
    pub author: Model,
    pub date: Model,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub value: Option<String>,
    pub margin: i64,
    pub confidence: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extracted {
    pub title: Field,
    pub author: Field,
    pub date: Field,
    pub main: Option<(usize, usize)>,
    pub main_margin: i64,
    pub main_confidence: u16,
    pub text: Option<String>,
    pub confidence: u16,
}

impl Models {
    pub fn from_json(main: &str, title: &str, author: &str, date: &str) -> Result<Models, String> {
        let load = |s: &str, names: &[&str], what: &str| {
            Model::from_json(s)
                .and_then(|m| m.check_features(names).map(|()| m))
                .map_err(|e| format!("{what}: {e}"))
        };
        Ok(Models {
            main: load(main, features::NAMES, "main")?,
            title: load(title, fields::TITLE_NAMES, "title")?,
            author: load(author, fields::AUTHOR_NAMES, "author")?,
            date: load(date, fields::DATE_NAMES, "date")?,
        })
    }
}

pub fn main_span(page: &blocks::Page, model: &Model) -> (Option<(usize, usize)>, i64) {
    let scores: Vec<i64> = features::block_rows(page)
        .iter()
        .map(|r| model.score(r))
        .collect();
    let span = gbdt::best_span(&scores, model.bias).map(|(s, e, _)| (s, e));
    (span, gbdt::span_margin(&scores, model.bias, span))
}

pub fn pick(cands: &[fields::Candidate], model: &Model) -> Field {
    let scores: Vec<i64> = cands.iter().map(|c| model.score(&c.x)).collect();
    let (top, margin) = gbdt::pick_margin(&scores, model.bias);
    Field {
        value: top.map(|i| cands[i].value.clone()),
        margin,
        confidence: model.confidence(margin),
    }
}

pub fn combine(parts: &[u16]) -> u16 {
    let max = u64::from(gbdt::CONFIDENCE_MAX);
    let mut c = max;
    for &p in parts {
        c = c * u64::from(p.min(gbdt::CONFIDENCE_MAX)) / max;
    }
    u16::try_from(c).unwrap_or(gbdt::CONFIDENCE_MAX)
}

pub fn extract(html: &str, url: &str, m: &Models) -> Extracted {
    let page = blocks::parse(html);
    let (main, main_margin) = main_span(&page, &m.main);
    let text = main.map(|(s, e)| {
        page.blocks[s..=e]
            .iter()
            .map(|b| b.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    });
    let f = fields::candidates(&page, url);
    let (title, author, date) = (
        pick(&f.title, &m.title),
        pick(&f.author, &m.author),
        pick(&f.date, &m.date),
    );
    let main_confidence = m.main.confidence(main_margin);
    let confidence = combine(&[
        main_confidence,
        title.confidence,
        author.confidence,
        date.confidence,
    ]);
    Extracted {
        title,
        author,
        date,
        main,
        main_margin,
        main_confidence,
        text,
        confidence,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn combine_is_floor_product() {
        assert_eq!(super::combine(&[]), 1000);
        assert_eq!(super::combine(&[900, 800]), 720);
        assert_eq!(super::combine(&[999, 999, 999]), 997);
        assert_eq!(super::combine(&[1000, 0, 1000]), 0);
        assert_eq!(super::combine(&[2000]), 1000);
    }
}
