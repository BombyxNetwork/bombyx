//! Pure-Rust Wasm binary & IDL inspector (`reel inspect`, Foundry `forge inspect` / `twiggy` equivalent).

use std::fmt::Write as _;

use bombyx_vm::{MAX_CODE_BYTES, deploy_deposit};
use bombyx_wallet::Result;
use bombyx_wallet::idl::{self, Idl};
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct SectionInfo {
    pub id: u8,
    pub name: String,
    pub bytes: usize,
}

#[derive(Clone, Debug)]
pub struct WasmReport {
    pub total_bytes: usize,
    pub stripped_bytes: usize,
    pub max_bytes: usize,
    pub deploy_deposit_atoms: u64,
    pub stripped_deposit_atoms: u64,
    pub sections: Vec<SectionInfo>,
    pub idl: Option<Idl>,
}

fn read_uleb(b: &[u8], pos: &mut usize) -> Result<usize> {
    let mut val = 0usize;
    let mut shift = 0u32;
    loop {
        let byte = *b.get(*pos).ok_or("truncated Wasm LEB128")?;
        *pos += 1;
        val |= usize::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or("Wasm LEB128 overflow")?;
        if byte & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 35 {
            return Err("Wasm LEB128 too long".into());
        }
    }
}

fn section_label(id: u8) -> &'static str {
    match id {
        0 => "custom",
        1 => "type",
        2 => "import",
        3 => "function",
        4 => "table",
        5 => "memory",
        6 => "global",
        7 => "export",
        8 => "start",
        9 => "element",
        10 => "code",
        11 => "data",
        12 => "data_count",
        _ => "unknown",
    }
}

pub fn analyze(wasm: &[u8]) -> Result<WasmReport> {
    if wasm.len() < 8 || &wasm[..4] != b"\0asm" {
        return Err("not a valid Wasm binary (missing \\0asm magic)".into());
    }
    let mut pos = 8usize;
    let mut sections = Vec::new();
    while pos < wasm.len() {
        let start = pos;
        let id = wasm[pos];
        pos += 1;
        let payload_len = read_uleb(wasm, &mut pos)?;
        let end = pos.checked_add(payload_len).filter(|&e| e <= wasm.len()).ok_or("truncated Wasm section")?;
        let name = if id == 0 {
            let mut npos = pos;
            let nlen = read_uleb(wasm, &mut npos)?;
            let nend = npos.checked_add(nlen).filter(|&e| e <= end).ok_or("truncated custom section name")?;
            let cname = std::str::from_utf8(&wasm[npos..nend]).unwrap_or("<non-utf8>");
            format!("custom:{cname}")
        } else {
            section_label(id).to_string()
        };
        sections.push(SectionInfo { id, name, bytes: end - start });
        pos = end;
    }
    let stripped = idl::strip(wasm)?;
    let parsed_idl = match idl::section(wasm)? {
        Some(raw) => {
            let text = std::str::from_utf8(raw).map_err(|_| "embedded IDL is not UTF-8")?;
            Some(Idl::parse(text)?)
        }
        None => None,
    };
    Ok(WasmReport {
        total_bytes: wasm.len(),
        stripped_bytes: stripped.len(),
        max_bytes: MAX_CODE_BYTES,
        deploy_deposit_atoms: deploy_deposit(wasm.len()),
        stripped_deposit_atoms: deploy_deposit(stripped.len()),
        sections,
        idl: parsed_idl,
    })
}

pub fn to_json(r: &WasmReport) -> Value {
    let pct_bps = (r.stripped_bytes.saturating_mul(10_000)) / r.max_bytes.max(1);
    let secs: Vec<Value> = r
        .sections
        .iter()
        .map(|s| json!({ "id": s.id, "name": s.name, "bytes": s.bytes }))
        .collect();
    let idl_summary = r.idl.as_ref().map(|i| {
        json!({
            "name": i.name,
            "version": i.version,
            "instructions": i.instructions.iter().map(|ix| json!({"tag": ix.tag, "name": ix.name, "accounts": ix.accounts.len(), "args": ix.args.len()})).collect::<Vec<_>>(),
            "states": i.states.iter().map(|s| &s.name).collect::<Vec<_>>(),
            "events": i.events.iter().map(|e| &e.name).collect::<Vec<_>>(),
            "errors": i.errors.iter().map(|e| json!({"code": e.code, "name": e.name})).collect::<Vec<_>>(),
        })
    });
    json!({
        "total_bytes": r.total_bytes,
        "stripped_bytes": r.stripped_bytes,
        "max_code_bytes": r.max_bytes,
        "limit_used_pct": format!("{}.{:02}%", pct_bps / 100, pct_bps % 100),
        "deploy_deposit_atoms": r.stripped_deposit_atoms.to_string(),
        "keep_idl_deposit_atoms": r.deploy_deposit_atoms.to_string(),
        "sections": secs,
        "idl": idl_summary,
    })
}

pub fn render(r: &WasmReport) -> String {
    let pct_bps = (r.stripped_bytes.saturating_mul(10_000)) / r.max_bytes.max(1);
    let mut out = String::new();
    let _ = writeln!(out, "Wasm size: {} B (stripped: {} B / {} B = {}.{:02}%)", r.total_bytes, r.stripped_bytes, r.max_bytes, pct_bps / 100, pct_bps % 100);
    let _ = writeln!(out, "Deploy deposit (stripped): {} atoms (with IDL: {} atoms)", r.stripped_deposit_atoms, r.deploy_deposit_atoms);
    let _ = writeln!(out, "\nSections:");
    let mut sorted = r.sections.clone();
    sorted.sort_by_key(|b| std::cmp::Reverse(b.bytes));
    for s in sorted {
        let sbps = (s.bytes.saturating_mul(10_000)) / r.total_bytes.max(1);
        let _ = writeln!(out, "  {:<24} {:>8} B  ({:>2}.{:02}%)", s.name, s.bytes, sbps / 100, sbps % 100);
    }
    if let Some(idl) = &r.idl {
        let _ = writeln!(
            out,
            "\nIDL: {} v{} ({} instructions, {} states, {} events, {} errors)",
            idl.name,
            idl.version,
            idl.instructions.len(),
            idl.states.len(),
            idl.events.len(),
            idl.errors.len()
        );
        for ix in &idl.instructions {
            let args: Vec<String> = ix.args.iter().map(|a| format!("{}: {}", a.name, a.ty)).collect();
            let _ = writeln!(out, "  [op {:>2}] {}({}) [{} accounts]", ix.tag, ix.name, args.join(", "), ix.accounts.len());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_system_brc1_wasm() {
        let code = bombyx_vm::system::PROGRAMS
            .iter()
            .find(|(n, _)| *n == "brc1")
            .expect("brc1 system program")
            .1;
        let rep = analyze(code).expect("analyze brc1");
        assert_eq!(rep.total_bytes, code.len());
        assert!(rep.sections.iter().any(|s| s.name == "code"));
        assert!(rep.sections.iter().any(|s| s.name == "custom:bombyx.idl"));
        let idl = rep.idl.as_ref().expect("embedded idl");
        assert_eq!(idl.instructions.len(), 14);
        assert!(render(&rep).contains("bombyx-std-brc1"));

        // Verify encode + decode_instruction roundtrip on brc1::transfer and brc1::init_mint (bytes(32)).
        let raw = idl
            .encode("transfer", &[("amount".into(), "12345".into())], &|_| Err("no id".into()))
            .expect("encode transfer");
        let (name, args) = idl.decode_instruction(&raw).expect("decode transfer");
        assert_eq!(name, "transfer");
        assert_eq!(args, vec![("amount", "12345".to_string())]);

        let raw_mint = idl
            .encode(
                "init_mint",
                &[
                    ("tag".into(), "text:SILK".into()),
                    ("authority".into(), "11".repeat(32)),
                    ("decimals".into(), "8".into()),
                ],
                &|s| Ok(bombyx_wallet::parse_id(s)?.0),
            )
            .expect("encode init_mint");
        let (mname, margs) = idl.decode_instruction(&raw_mint).expect("decode init_mint");
        assert_eq!(mname, "init_mint");
        assert_eq!(margs[0], ("tag", "text:SILK".to_string()));
        assert_eq!(margs[2], ("decimals", "8".to_string()));
    }
}
