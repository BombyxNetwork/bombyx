use std::collections::HashSet;

use bombyx_wallet::Result;
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upload {
    pub data: Vec<u8>,
    pub lines: u64,
    pub model: String,
}

pub fn check_upload(raw: &[u8], max_line_bytes: usize) -> Result<Upload> {
    let text = std::str::from_utf8(raw).map_err(|_| "file is not UTF-8")?;
    let (mut data, mut seen, mut model) = (Vec::with_capacity(raw.len() + 1), HashSet::new(), None::<String>);
    let mut n = 0u64;
    for (i, line) in text.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            continue;
        }
        let at = |m: &str| format!("line {}: {m}", i + 1);
        if line.len() > max_line_bytes {
            return Err(at(&format!("longer than {max_line_bytes} bytes")));
        }
        let v: Value = serde_json::from_str(line).map_err(|e| at(&e.to_string()))?;
        let id = v.get("custom_id").and_then(Value::as_str).ok_or_else(|| at("custom_id must be a string"))?;
        if !seen.insert(id.to_string()) {
            return Err(at(&format!("duplicate custom_id {id:?}")));
        }
        let m = v.get("body").and_then(|b| b.get("model")).and_then(Value::as_str).ok_or_else(|| at("body.model must be a string"))?;
        match &model {
            None => model = Some(m.to_string()),
            Some(x) if x != m => return Err(at(&format!("all lines must use one model ({x:?}), found {m:?}"))),
            Some(_) => {}
        }
        data.extend_from_slice(line.as_bytes());
        data.push(b'\n');
        n += 1;
    }
    let model = model.ok_or("file has no requests")?;
    Ok(Upload { data, lines: n, model })
}

fn offsets(data: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut s = 0;
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' {
            out.push((s, i + 1));
            s = i + 1;
        }
    }
    out
}

pub fn split(data: &[u8], max_lines: u64, max_bytes: usize) -> Result<Vec<(u64, u64)>> {
    if max_lines == 0 {
        return Err("max_lines must be positive".into());
    }
    let off = offsets(data);
    let mut out = Vec::new();
    let (mut start, mut bytes) = (0u64, 0usize);
    for (i, (a, b)) in off.iter().enumerate() {
        let (i, len) = (i as u64, b - a);
        if len > max_bytes {
            return Err(format!("line {} is longer than the gateway's batch size limit {max_bytes}", i + 1));
        }
        if i > start && (i - start >= max_lines || bytes + len > max_bytes) {
            out.push((start, i));
            (start, bytes) = (i, 0);
        }
        bytes += len;
    }
    let total = off.len() as u64;
    if total > start {
        out.push((start, total));
    }
    Ok(out)
}

pub fn lines(data: &[u8], start: u64, end: u64) -> Result<Vec<u8>> {
    let off = offsets(data);
    let (s, e) = (usize::try_from(start).map_err(|e| e.to_string())?, usize::try_from(end).map_err(|e| e.to_string())?);
    if s >= e || e > off.len() {
        return Err(format!("line range {start}..{end} out of bounds"));
    }
    Ok(data[off[s].0..off[e - 1].1].to_vec())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn req(id: &str, model: &str) -> String {
        format!(r#"{{"custom_id":"{id}","method":"POST","url":"/v1/chat/completions","body":{{"model":"{model}","messages":[{{"role":"user","content":"hi"}}]}}}}"#)
    }

    #[test]
    fn upload_normalizes_and_checks_file_wide_rules() {
        let raw = format!("{}\r\n\n{}", req("a", "m"), req("b", "m"));
        let u = check_upload(raw.as_bytes(), 1 << 16).unwrap();
        assert_eq!(u.data, format!("{}\n{}\n", req("a", "m"), req("b", "m")).into_bytes());
        assert_eq!((u.lines, u.model.as_str()), (2, "m"));
        assert!(check_upload(format!("{}\n{}\n", req("a", "m"), req("a", "m")).as_bytes(), 1 << 16).unwrap_err().contains("duplicate"));
        assert!(check_upload(format!("{}\n{}\n", req("a", "m"), req("b", "n")).as_bytes(), 1 << 16).unwrap_err().contains("one model"));
        assert!(check_upload(b"\n\n", 1 << 16).unwrap_err().contains("no requests"));
        assert!(check_upload(b"{\"x\":1}\n", 1 << 16).unwrap_err().contains("custom_id"));
        assert!(check_upload(req("a", "m").as_bytes(), 10).unwrap_err().contains("longer"));
        assert!(check_upload(&[0xff, b'\n'], 1 << 16).is_err());
    }

    #[test]
    fn split_respects_lines_and_bytes() {
        let data: Vec<u8> = (0..5).flat_map(|i| format!("{i:03}\n").into_bytes()).collect();
        assert_eq!(split(&data, 2, 100).unwrap(), vec![(0, 2), (2, 4), (4, 5)]);
        assert_eq!(split(&data, 10, 8).unwrap(), vec![(0, 2), (2, 4), (4, 5)]);
        assert_eq!(split(&data, 10, 100).unwrap(), vec![(0, 5)]);
        assert_eq!(split(&data, 1, 100).unwrap().len(), 5);
        assert!(split(&data, 10, 3).is_err());
        assert_eq!(lines(&data, 1, 3).unwrap(), b"001\n002\n");
        assert_eq!(lines(&data, 4, 5).unwrap(), b"004\n");
        assert!(lines(&data, 3, 3).is_err() && lines(&data, 4, 6).is_err());
    }
}
