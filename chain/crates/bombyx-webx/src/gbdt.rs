use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Split {
        feature: u16,
        threshold: i32,
        left: u32,
        right: u32,
    },
    Leaf(i32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Model {
    pub features: Vec<String>,
    pub base: i64,
    pub bias: i64,
    pub calib: Vec<(i64, u16)>,
    pub trees: Vec<Vec<Node>>,
}

pub const CONFIDENCE_MAX: u16 = 1000;

fn int(v: &Value, what: &str) -> Result<i64, String> {
    v.as_i64()
        .ok_or_else(|| format!("{what}: expected integer"))
}

fn small<T: TryFrom<i64>>(v: &Value, what: &str) -> Result<T, String> {
    T::try_from(int(v, what)?).map_err(|_| format!("{what}: out of range"))
}

impl Model {
    pub fn from_json(s: &str) -> Result<Model, String> {
        let v: Value = serde_json::from_str(s).map_err(|e| e.to_string())?;
        if v["version"] != 1 {
            return Err("unsupported model version".into());
        }
        let features: Vec<String> = v["features"]
            .as_array()
            .ok_or("features: expected array")?
            .iter()
            .map(|f| {
                f.as_str()
                    .map(str::to_string)
                    .ok_or("features: expected strings")
            })
            .collect::<Result<_, _>>()?;
        let nf = features.len();
        let mut trees = Vec::new();
        for (ti, t) in v["trees"]
            .as_array()
            .ok_or("trees: expected array")?
            .iter()
            .enumerate()
        {
            let raw = t.as_array().ok_or("tree: expected array")?;
            if raw.is_empty() {
                return Err(format!("tree {ti}: empty"));
            }
            let len = raw.len();
            let mut nodes = Vec::with_capacity(len);
            for (ni, n) in raw.iter().enumerate() {
                let a = n.as_array().ok_or("node: expected array")?;
                let node = match a.as_slice() {
                    [leaf] => Node::Leaf(small(leaf, "leaf")?),
                    [f, t, l, r] => {
                        let (feature, left, right): (u16, u32, u32) =
                            (small(f, "feature")?, small(l, "left")?, small(r, "right")?);
                        let ok = |c: u32| (c as usize) > ni && (c as usize) < len;
                        if usize::from(feature) >= nf || !ok(left) || !ok(right) {
                            return Err(format!("tree {ti} node {ni}: bad reference"));
                        }
                        Node::Split {
                            feature,
                            threshold: small(t, "threshold")?,
                            left,
                            right,
                        }
                    }
                    _ => return Err(format!("tree {ti} node {ni}: bad shape")),
                };
                nodes.push(node);
            }
            trees.push(nodes);
        }
        let mut calib: Vec<(i64, u16)> = Vec::new();
        for e in v["calib"].as_array().ok_or("calib: expected array")? {
            let (upper, conf) = match e.as_array().map(Vec::as_slice) {
                Some([u, c]) => (int(u, "calib upper")?, small::<u16>(c, "calib confidence")?),
                _ => return Err("calib: expected [upper, confidence] pairs".into()),
            };
            if conf > CONFIDENCE_MAX || calib.last().is_some_and(|&(u, _)| upper <= u) {
                return Err("calib: bad entry".into());
            }
            calib.push((upper, conf));
        }
        Ok(Model {
            features,
            base: int(&v["base"], "base")?,
            bias: int(&v["bias"], "bias")?,
            calib,
            trees,
        })
    }

    pub fn check_features(&self, names: &[&str]) -> Result<(), String> {
        if self
            .features
            .iter()
            .map(String::as_str)
            .eq(names.iter().copied())
        {
            Ok(())
        } else {
            Err("model features do not match the extractor".into())
        }
    }

    pub fn score(&self, x: &[i32]) -> i64 {
        let mut s = self.base;
        for t in &self.trees {
            let mut i = 0usize;
            loop {
                match t[i] {
                    Node::Leaf(v) => {
                        s = s.saturating_add(i64::from(v));
                        break;
                    }
                    Node::Split {
                        feature,
                        threshold,
                        left,
                        right,
                    } => {
                        let f = x.get(usize::from(feature)).copied().unwrap_or(0);
                        i = if f <= threshold { left } else { right } as usize;
                    }
                }
            }
        }
        s
    }
}

impl Model {
    pub fn confidence(&self, margin: i64) -> u16 {
        self.calib
            .iter()
            .find(|&&(u, _)| margin <= u)
            .or(self.calib.last())
            .map_or(0, |&(_, c)| c)
    }
}

pub fn pick_margin(scores: &[i64], bias: i64) -> (Option<usize>, i64) {
    let mut top: Option<usize> = None;
    let mut second: Option<i64> = None;
    for (i, &s) in scores.iter().enumerate() {
        match top {
            Some(t) if s <= scores[t] => {
                if second.is_none_or(|x| s > x) {
                    second = Some(s);
                }
            }
            _ => {
                second = top.map(|t| scores[t]);
                top = Some(i);
            }
        }
    }
    match top {
        None => (None, i64::MAX),
        Some(t) if scores[t] > bias => {
            let m = scores[t].saturating_sub(bias);
            (Some(t), second.map_or(m, |x| m.min(scores[t].saturating_sub(x))))
        }
        Some(t) => (None, bias.saturating_sub(scores[t])),
    }
}

pub fn span_margin(scores: &[i64], bias: i64, span: Option<(usize, usize)>) -> i64 {
    match span {
        None => scores.iter().map(|s| bias.saturating_sub(*s)).min().unwrap_or(i64::MAX),
        Some((s, e)) => {
            let mut m = scores[s].saturating_sub(bias).min(scores[e].saturating_sub(bias));
            if s > 0 {
                m = m.min(bias.saturating_sub(scores[s - 1]));
            }
            if let Some(x) = scores.get(e + 1) {
                m = m.min(bias.saturating_sub(*x));
            }
            m.max(0)
        }
    }
}

pub fn best_span(scores: &[i64], bias: i64) -> Option<(usize, usize, i64)> {
    let mut best: Option<(usize, usize, i64)> = None;
    let (mut start, mut run) = (0usize, 0i64);
    for (i, s) in scores.iter().enumerate() {
        if run <= 0 {
            start = i;
            run = 0;
        }
        run = run.saturating_add(s.saturating_sub(bias));
        if run > 0 && best.is_none_or(|(_, _, b)| run > b) {
            best = Some((start, i, run));
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &str = r#"{"version":1,"features":["a","b"],"base":-5,"bias":0,"calib":[[-1,100],[10,600],[99,900]],
        "trees":[[[0,10,1,2],[-100],[1,0,3,4],[50],[200]],[[7]]]}"#;

    #[test]
    fn parse_and_score() {
        let m = Model::from_json(M).expect("model");
        assert!(m.check_features(&["a", "b"]).is_ok());
        assert!(m.check_features(&["a"]).is_err());
        assert_eq!(m.score(&[10, 9]), -98);
        assert_eq!(m.score(&[11, 0]), 52);
        assert_eq!(m.score(&[11, 1]), 202);
        assert_eq!(m.confidence(-50), 100);
        assert_eq!(m.confidence(0), 600);
        assert_eq!(m.confidence(10), 600);
        assert_eq!(m.confidence(11), 900);
        assert_eq!(m.confidence(i64::MAX), 900);
    }

    #[test]
    fn margins() {
        assert_eq!(pick_margin(&[], 0), (None, i64::MAX));
        assert_eq!(pick_margin(&[5, 9, 2], 0), (Some(1), 4));
        assert_eq!(pick_margin(&[5, 9, 2], 7), (Some(1), 2));
        assert_eq!(pick_margin(&[9, 9], 0), (Some(0), 0));
        assert_eq!(pick_margin(&[3, -2], 10), (None, 7));
        assert_eq!(pick_margin(&[4], 1), (Some(0), 3));
        assert_eq!(span_margin(&[-5, 3, 4, -2, 6, -9, 1], 0, Some((1, 4))), 3);
        assert_eq!(span_margin(&[-1, -4], 0, None), 1);
        assert_eq!(span_margin(&[], 0, None), i64::MAX);
        assert_eq!(span_margin(&[2, -1, 3], 0, Some((2, 2))), 1);
        assert_eq!(span_margin(&[2, 5], 3, Some((1, 1))), 1);
    }

    #[test]
    fn rejects_bad_models() {
        for bad in [
            r#"{"version":2,"features":[],"base":0,"bias":0,"calib":[],"trees":[]}"#,
            r#"{"version":1,"features":["a"],"base":0,"bias":0,"calib":[],"trees":[[[0,1,0,1],[1]]]}"#,
            r#"{"version":1,"features":["a"],"base":0,"bias":0,"calib":[],"trees":[[[1,1,1,2],[1],[2]]]}"#,
            r#"{"version":1,"features":["a"],"base":0,"bias":0,"calib":[],"trees":[[[0,1,1,5],[1],[2]]]}"#,
            r#"{"version":1,"features":["a"],"base":0,"bias":0,"calib":[],"trees":[[]]}"#,
            r#"{"version":1,"features":["a"],"base":0.5,"bias":0,"calib":[],"trees":[]}"#,
            r#"{"version":1,"features":["a"],"base":0,"bias":0,"calib":[],"trees":[[[0,1,1]]]}"#,
            r#"{"version":1,"features":["a"],"base":0,"bias":0,"calib":[[5,1],[5,2]],"trees":[]}"#,
            r#"{"version":1,"features":["a"],"base":0,"bias":0,"calib":[[5,1001]],"trees":[]}"#,
            r#"{"version":1,"features":["a"],"base":0,"bias":0,"trees":[]}"#,
        ] {
            assert!(Model::from_json(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn spans() {
        assert_eq!(best_span(&[-5, 3, 4, -2, 6, -9, 1], 0), Some((1, 4, 11)));
        assert_eq!(best_span(&[-1, -2], 0), None);
        assert_eq!(best_span(&[5, 5, 5], 5), None);
        assert_eq!(best_span(&[2, -2, 2], 0), Some((0, 0, 2)));
        assert_eq!(best_span(&[], 0), None);
    }
}
