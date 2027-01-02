use std::collections::HashMap;
use std::fmt::Write as _;

use bombyx_primitives::Hash32;

use crate::{Failure, Log, Slot};

/// Per-frame execution trace captured during `execute_traced` (including nested CPI calls).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameTrace {
    pub program: Hash32,
    pub depth: usize,
    pub input: Vec<u8>,
    pub signers: Vec<Hash32>,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub result: Result<(), Failure>,
    pub return_data: Vec<u8>,
    pub logs: Vec<Log>,
    pub children: Vec<FrameTrace>,
}

/// Summary of an account's state transition across a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDiff {
    pub id: Hash32,
    pub before_balance: Option<u64>,
    pub after_balance: Option<u64>,
    pub before_len: Option<usize>,
    pub after_len: Option<usize>,
    pub before_owner: Option<Hash32>,
    pub after_owner: Option<Hash32>,
    pub data_changed: bool,
}

impl AccountDiff {
    pub fn created(&self) -> bool {
        self.before_balance.is_none() && self.after_balance.is_some()
    }

    pub fn deleted(&self) -> bool {
        self.before_balance.is_some() && self.after_balance.is_none()
    }
}

/// Full execution trace of a top-level contract call (root CPI tree + account diffs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionTrace {
    pub root: Option<FrameTrace>,
    pub diffs: Vec<AccountDiff>,
    pub gas_used: u64,
    pub result: Result<(), Failure>,
}

pub(crate) fn compute_diffs(before: &[Slot], after: &[Slot]) -> Vec<AccountDiff> {
    let mut diffs = Vec::new();
    for (b, a) in before.iter().zip(after.iter()) {
        if b.account == a.account {
            continue;
        }
        let ba = b.account.as_ref();
        let aa = a.account.as_ref();
        diffs.push(AccountDiff {
            id: b.id,
            before_balance: ba.map(|x| x.balance),
            after_balance: aa.map(|x| x.balance),
            before_len: ba.map(|x| x.data.len()),
            after_len: aa.map(|x| x.data.len()),
            before_owner: ba.map(|x| x.owner),
            after_owner: aa.map(|x| x.owner),
            data_changed: ba.map(|x| x.data.as_slice()) != aa.map(|x| x.data.as_slice()),
        });
    }
    diffs
}

fn short_id(id: &Hash32, labels: &HashMap<Hash32, String>) -> String {
    if let Some(name) = labels.get(id) {
        return name.clone();
    }
    let hex = id.to_string();
    format!("{}..{}", &hex[..8], &hex[hex.len() - 6..])
}

fn short_hex(bytes: &[u8], limit: usize) -> String {
    let shown = bytes.len().min(limit);
    let mut s = String::with_capacity(shown * 2 + 8);
    for b in &bytes[..shown] {
        let _ = write!(s, "{b:02x}");
    }
    if bytes.len() > limit {
        let _ = write!(s, "...({}B)", bytes.len());
    }
    s
}

fn format_log(log: &Log) -> String {
    if let Some(rest) = log.data.strip_prefix(b"EVT")
        && rest.len() >= 8
    {
        let raw_topic = &rest[..8];
        let end = raw_topic.iter().position(|&b| b == 0).unwrap_or(8);
        if let Ok(name) = std::str::from_utf8(&raw_topic[..end])
            && !name.is_empty()
            && name.bytes().all(|b| b.is_ascii_graphic())
        {
            return format!("event {name}({})", short_hex(&rest[8..], 24));
        }
    }
    if let Ok(s) = std::str::from_utf8(&log.data)
        && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        return format!("log \"{s}\"");
    }
    format!("log 0x{}", short_hex(&log.data, 24))
}

fn write_frame(
    out: &mut String,
    frame: &FrameTrace,
    labels: &HashMap<Hash32, String>,
    prefix: &str,
    is_last: bool,
    verbosity: u8,
) {
    let branch = if frame.depth == 0 {
        ""
    } else if is_last {
        "└─ "
    } else {
        "├─ "
    };
    let op_desc = if let Some((&op, rest)) = frame.input.split_first() {
        if rest.is_empty() {
            format!("op={op}")
        } else {
            format!("op={op}, args=0x{}", short_hex(rest, 20))
        }
    } else {
        String::new()
    };
    let status = match &frame.result {
        Ok(()) if frame.return_data.is_empty() => "Ok".to_string(),
        Ok(()) => format!("Ok(ret=0x{})", short_hex(&frame.return_data, 20)),
        Err(f) => format!("Err({f})"),
    };
    let _ = writeln!(
        out,
        "{prefix}{branch}[{} gas] {}({op_desc}) -> {status}",
        frame.gas_used,
        short_id(&frame.program, labels)
    );
    let child_prefix = if frame.depth == 0 {
        "  ".to_string()
    } else if is_last {
        format!("{prefix}   ")
    } else {
        format!("{prefix}│  ")
    };
    if verbosity >= 2 {
        for log in &frame.logs {
            let _ = writeln!(out, "{child_prefix}· {}", format_log(log));
        }
    }
    let total = frame.children.len();
    for (idx, child) in frame.children.iter().enumerate() {
        write_frame(out, child, labels, &child_prefix, idx + 1 == total, verbosity);
    }
}

impl ExecutionTrace {
    /// Renders a Foundry-style execution trace tree.
    ///
    /// `verbosity`:
    /// - `1`: call header & error only
    /// - `2`: include emitted logs & events
    /// - `3`: include nested CPI tree & logs
    /// - `4+`: include account balance/size state diffs
    pub fn format_tree(&self, labels: &HashMap<Hash32, String>, verbosity: u8) -> String {
        let mut out = String::new();
        if let Some(root) = &self.root {
            write_frame(&mut out, root, labels, "", true, verbosity);
        } else {
            let status = match &self.result {
                Ok(()) => "Ok".to_string(),
                Err(f) => format!("Err({f})"),
            };
            let _ = writeln!(out, "[{} gas] <preflight> -> {status}", self.gas_used);
        }
        if verbosity >= 4 && !self.diffs.is_empty() {
            let _ = writeln!(out, "  State diffs:");
            for d in &self.diffs {
                let tag = if d.created() {
                    "CREATED"
                } else if d.deleted() {
                    "DELETED"
                } else {
                    "MODIFIED"
                };
                let b0 = d.before_balance.map_or_else(|| "-".into(), |v| v.to_string());
                let b1 = d.after_balance.map_or_else(|| "-".into(), |v| v.to_string());
                let l0 = d.before_len.map_or_else(|| "-".into(), |v| format!("{v}B"));
                let l1 = d.after_len.map_or_else(|| "-".into(), |v| format!("{v}B"));
                let _ = writeln!(
                    out,
                    "    [{tag}] {} bal: {b0} -> {b1}, data: {l0} -> {l1}",
                    short_id(&d.id, labels)
                );
            }
        }
        out
    }
}
