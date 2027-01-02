use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use bombyx_wallet::Result;
use bombyxd::contract::Artifact;
use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GasStats {
    pub calls: usize,
    pub reverts: usize,
    pub min: u64,
    pub avg: u64,
    pub median: u64,
    pub max: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotDiff {
    pub key: String,
    pub baseline: Option<u64>,
    pub current: Option<u64>,
    pub delta: i128,
    pub pct: i64, // basis points (100 = 1.00%)
    pub regressed: bool,
}

/// Parses a `REEL_GAS_LOG` file produced by `Sandbox::call` into per-`program::op` statistics.
pub fn parse_gas_log(text: &str) -> BTreeMap<String, GasStats> {
    let mut samples: BTreeMap<String, (Vec<u64>, usize)> = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split('\t');
        let (Some(prog), Some(op), Some(gas_str), Some(ok_str)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(gas) = gas_str.parse::<u64>() else { continue };
        let ok = ok_str == "1";
        let key = format!("{prog}::{op}");
        let entry = samples.entry(key).or_default();
        entry.0.push(gas);
        if !ok {
            entry.1 += 1;
        }
    }
    let mut out = BTreeMap::new();
    for (k, (mut vals, reverts)) in samples {
        vals.sort_unstable();
        let n = vals.len();
        let sum: u128 = vals.iter().map(|&v| u128::from(v)).sum();
        let avg = u64::try_from(sum / (n as u128)).unwrap_or(u64::MAX);
        let median = if n % 2 == 1 {
            vals[n / 2]
        } else {
            vals[n / 2 - 1].midpoint(vals[n / 2])
        };
        out.insert(
            k,
            GasStats {
                calls: n,
                reverts,
                min: vals[0],
                avg,
                median,
                max: vals[n - 1],
            },
        );
    }
    out
}

/// Renders a Foundry-style gas report table for artifacts and collected instruction calls.
pub fn render_table(artifacts: &[Artifact], stats: &BTreeMap<String, GasStats>) -> String {
    let mut out = String::new();
    if !artifacts.is_empty() {
        let _ = writeln!(out, "\n╭──────────────────────────────┬──────────────┬────────────────────╮");
        let _ = writeln!(out, "│ Contract Artifact            │ Wasm Bytes   │ Deploy Deposit     │");
        let _ = writeln!(out, "├──────────────────────────────┼──────────────┼────────────────────┤");
        for a in artifacts {
            let name = a.path.file_name().and_then(|s| s.to_str()).unwrap_or("contract.wasm");
            let _ = writeln!(out, "│ {:<28} │ {:>12} │ {:>18} │", truncate(name, 28), a.bytes, a.deposit);
        }
        let _ = writeln!(out, "╰──────────────────────────────┴──────────────┴────────────────────╯");
    }
    if stats.is_empty() {
        let _ = writeln!(out, "\n(no Sandbox gas records captured during test run)");
        return out;
    }
    let key_w = stats.keys().map(String::len).max().unwrap_or(16).clamp(16, 40);
    let bar = "─".repeat(key_w + 2);
    let _ = writeln!(out, "\n╭{bar}┬────────┬───────────┬───────────┬───────────┬───────────╮");
    let _ = writeln!(
        out,
        "│ {:<key_w$} │ {:>6} │ {:>9} │ {:>9} │ {:>9} │ {:>9} │",
        "Function (prog::op)", "Calls", "Min", "Avg", "Median", "Max"
    );
    let _ = writeln!(out, "├{bar}┼────────┼───────────┼───────────┼───────────┼───────────┤");
    for (k, s) in stats {
        let _ = writeln!(
            out,
            "│ {:<key_w$} │ {:>6} │ {:>9} │ {:>9} │ {:>9} │ {:>9} │",
            truncate(k, key_w),
            s.calls,
            s.min,
            s.avg,
            s.median,
            s.max
        );
    }
    let _ = writeln!(out, "╰{bar}┴────────┴───────────┴───────────┴───────────┴───────────╯");
    out
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else if max > 3 {
        format!("{}...", &s[..max - 3])
    } else {
        s[..max].to_string()
    }
}

pub fn stats_to_json(stats: &BTreeMap<String, GasStats>) -> Value {
    let mut map = serde_json::Map::new();
    for (k, s) in stats {
        map.insert(
            k.clone(),
            json!({
                "calls": s.calls,
                "reverts": s.reverts,
                "min": s.min,
                "avg": s.avg,
                "median": s.median,
                "max": s.max,
            }),
        );
    }
    Value::Object(map)
}

pub fn format_snapshot(stats: &BTreeMap<String, GasStats>) -> String {
    let mut out = String::new();
    for (k, s) in stats {
        let _ = writeln!(out, "{k}: {}", s.median);
    }
    out
}

pub fn parse_snapshot(text: &str) -> Result<BTreeMap<String, u64>> {
    let mut map = BTreeMap::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.rsplit_once(':') else {
            return Err(format!("invalid snapshot line {}: {line}", lineno + 1));
        };
        let gas = v
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid gas value on snapshot line {}: {}", lineno + 1, v.trim()))?;
        map.insert(k.trim().to_string(), gas);
    }
    Ok(map)
}

pub fn load_snapshot(path: &Path) -> Result<BTreeMap<String, u64>> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_snapshot(&text)
}

/// Parses a non-negative percentage string like `"2.5"` or `"0"` into basis points (1% = 100 bps).
pub fn parse_tolerance_bps(s: &str) -> Result<i64> {
    let s = s.trim();
    if s.is_empty() || s.starts_with('-') {
        return Err(format!("invalid tolerance percentage: {s}"));
    }
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    let w: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| format!("invalid tolerance percentage: {s}"))?
    };
    if frac.len() > 2 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("tolerance supports at most 2 decimal places: {s}"));
    }
    let f: u64 = match frac.len() {
        0 => 0,
        1 => frac.parse::<u64>().unwrap_or(0) * 10,
        _ => frac.parse::<u64>().unwrap_or(0),
    };
    let bps = w.saturating_mul(100).saturating_add(f);
    i64::try_from(bps).map_err(|_| format!("tolerance out of range: {s}"))
}

/// Compares `current` median gas against `baseline` snapshot; `tolerance_bps` allows up to e.g. 0 or 250 (2.50%) growth.
pub fn compare_snapshots(
    baseline: &BTreeMap<String, u64>,
    current: &BTreeMap<String, GasStats>,
    tolerance_bps: i64,
) -> Vec<SnapshotDiff> {
    let mut keys: Vec<&String> = baseline.keys().chain(current.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut diffs = Vec::new();
    let tol_bps = tolerance_bps.max(0);
    for key in keys {
        let b = baseline.get(key).copied();
        let c = current.get(key).map(|s| s.median);
        match (b, c) {
            (Some(bv), Some(cv)) => {
                let delta = i128::from(cv) - i128::from(bv);
                let pct = if bv == 0 {
                    if cv == 0 { 0 } else { 10_000 }
                } else {
                    i64::try_from((delta * 10_000) / i128::from(bv)).unwrap_or(i64::MAX)
                };
                let regressed = delta > 0 && pct > tol_bps;
                diffs.push(SnapshotDiff { key: key.clone(), baseline: b, current: c, delta, pct, regressed });
            }
            (None, Some(cv)) => {
                diffs.push(SnapshotDiff { key: key.clone(), baseline: None, current: Some(cv), delta: i128::from(cv), pct: 0, regressed: false });
            }
            (Some(bv), None) => {
                diffs.push(SnapshotDiff { key: key.clone(), baseline: Some(bv), current: None, delta: -i128::from(bv), pct: -10_000, regressed: false });
            }
            (None, None) => {}
        }
    }
    diffs
}

pub fn render_diff(diffs: &[SnapshotDiff]) -> String {
    let mut out = String::new();
    for d in diffs {
        match (d.baseline, d.current) {
            (Some(b), Some(c)) if d.delta != 0 => {
                let sign = if d.delta > 0 { "+" } else { "" };
                let abs_bps = d.pct.unsigned_abs();
                let pct_sign = if d.pct > 0 { "+" } else if d.pct < 0 { "-" } else { "" };
                let flag = if d.regressed { " [REGRESSION]" } else { "" };
                let _ = writeln!(
                    out,
                    "  {}: {b} -> {c} ({sign}{}, {pct_sign}{}.{:02}%){flag}",
                    d.key,
                    d.delta,
                    abs_bps / 100,
                    abs_bps % 100
                );
            }
            (None, Some(c)) => {
                let _ = writeln!(out, "  + {}: {c} (new)", d.key);
            }
            (Some(b), None) => {
                let _ = writeln!(out, "  - {}: {b} (removed)", d.key);
            }
            _ => {}
        }
    }
    if out.is_empty() {
        out.push_str("  (no gas changes)\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aggregates_and_detects_regressions() {
        let log = "wbomx::op0\t1200\t1\n\
                   wbomx::op0\t1000\t1\n\
                   wbomx::op0\t1400\t1\n\
                   brc1\top1\t5000\t1\n\
                   brc1\top1\t5400\t0\n\
                   brc1\top2\t3000\t1\n";
        let stats = parse_gas_log(log);
        assert_eq!(stats.len(), 2);
        let op1 = &stats["brc1::op1"];
        assert_eq!((op1.calls, op1.reverts, op1.min, op1.avg, op1.median, op1.max), (2, 1, 5000, 5200, 5200, 5400));

        let snap_text = format_snapshot(&stats);
        let baseline = parse_snapshot(&snap_text).expect("parse snapshot");
        assert_eq!(baseline["brc1::op1"], 5200);
        assert_eq!(baseline["brc1::op2"], 3000);

        let mut next = stats.clone();
        next.get_mut("brc1::op1").expect("op1").median = 5600; // +7.69%
        next.get_mut("brc1::op2").expect("op2").median = 2900; // -3.33%

        assert_eq!(parse_tolerance_bps("0").expect("0"), 0);
        assert_eq!(parse_tolerance_bps("2.5").expect("2.5"), 250);
        assert_eq!(parse_tolerance_bps("10.05").expect("10.05"), 1005);

        let diffs_strict = compare_snapshots(&baseline, &next, 0);
        assert!(diffs_strict.iter().any(|d| d.key == "brc1::op1" && d.regressed));
        assert!(diffs_strict.iter().any(|d| d.key == "brc1::op2" && !d.regressed));

        let diffs_loose = compare_snapshots(&baseline, &next, 1000);
        assert!(diffs_loose.iter().all(|d| !d.regressed));

        let rendered = render_table(&[], &stats);
        assert!(rendered.contains("brc1::op1"));
        assert!(render_diff(&diffs_strict).contains("[REGRESSION]"));
    }
}
