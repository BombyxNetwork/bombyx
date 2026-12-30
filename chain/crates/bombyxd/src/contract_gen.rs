use std::collections::HashSet;
use std::fmt::Write as _;

use bombyx_wallet::idl::{Idl, Instruction, Ty};
pub use bombyx_wallet::idl::BUILTIN_ERRORS;

#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum Lang {
    Ts,
    Py,
}

const TS_RESERVED: &[&str] = &[
    "break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do", "else", "enum", "export", "extends", "false",
    "finally", "for", "function", "if", "import", "in", "instanceof", "new", "null", "return", "super", "switch", "this", "throw", "true", "try",
    "typeof", "var", "void", "while", "with", "yield", "let", "static", "implements", "interface", "package", "private", "protected", "public",
    "await", "__proto__",
];
const PY_RESERVED: &[&str] = &[
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue", "def", "del", "elif", "else", "except",
    "finally", "for", "from", "global", "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while",
    "with", "yield",
];
const TS_FIXED: &[&str] = &["INSTRUCTIONS", "ERRORS", "EVENTS", "ACCOUNTS", "STATE_LENGTHS", "minBalance", "decodeAccount", "_field", "decodeEvent", "errorName", "_u", "_u64", "_bool", "_raw", "_fixed", "_var"];
const PY_FIXED: &[&str] = &["INSTRUCTIONS", "ERRORS", "EVENTS", "ACCOUNTS", "STATE_LENGTHS", "min_balance", "decode_account", "decode_account_with_trailing", "_field", "decode_event", "error_name", "_u", "_bool", "_raw", "_fixed", "_var"];

struct Names(HashSet<String>);

impl Names {
    fn new(reserved: &[&[&str]]) -> Names {
        Names(reserved.iter().flat_map(|r| r.iter().map(|s| s.to_string())).collect())
    }
    fn take(&mut self, base: String) -> String {
        let mut n = base;
        while !self.0.insert(n.clone()) {
            n.push('_');
        }
        n
    }
}

fn arg_names(ix: &Instruction, lang: Lang) -> Vec<String> {
    let mut names = match lang {
        Lang::Ts => Names::new(&[TS_RESERVED]),
        Lang::Py => Names::new(&[PY_RESERVED, PY_FIXED]),
    };
    ix.args.iter().map(|f| names.take(f.name.clone())).collect()
}

fn pascal(name: &str) -> String {
    name.split('_').filter(|s| !s.is_empty()).flat_map(|s| s[..1].to_uppercase().chars().chain(s[1..].chars()).collect::<Vec<_>>()).collect()
}

fn enc_call(ty: Ty, v: &str, what: &str, lang: Lang) -> String {
    match ty {
        Ty::U8 => format!("_u({v}, 1, {what:?})"),
        Ty::U16 => format!("_u({v}, 2, {what:?})"),
        Ty::U32 => format!("_u({v}, 4, {what:?})"),
        Ty::U64 if lang == Lang::Ts => format!("_u64({v}, {what:?})"),
        Ty::U64 => format!("_u({v}, 8, {what:?})"),
        Ty::Bool => format!("_bool({v}, {what:?})"),
        Ty::Id => format!("_fixed({v}, 32, {what:?})"),
        Ty::Array(n) => format!("_fixed({v}, {n}, {what:?})"),
        Ty::Bytes(n) => format!("_var({v}, {n}, {what:?})"),
    }
}

fn errors(idl: &Idl) -> Vec<(i32, &str)> {
    BUILTIN_ERRORS.iter().copied().chain(idl.errors.iter().map(|e| (e.code, e.name.as_str()))).collect()
}

pub fn generate(idl: &Idl, lang: Lang) -> String {
    match lang {
        Lang::Ts => ts(idl),
        Lang::Py => py(idl),
    }
}

const TS_PRELUDE: &str = r#"function _u(v: number, n: number, what: string): number[] {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v >= 2 ** (8 * n)) throw new Error(`${what}: expected an integer in [0, 2^${8 * n})`);
  const out: number[] = [];
  for (let i = 0; i < n; i++) { out.push(v % 256); v = Math.floor(v / 256); }
  return out;
}
function _u64(v: bigint, what: string): number[] {
  if (typeof v !== "bigint" || v < 0n || v >= 1n << 64n) throw new Error(`${what}: expected a bigint in [0, 2^64)`);
  const out: number[] = [];
  for (let i = 0; i < 8; i++) { out.push(Number(v & 0xffn)); v >>= 8n; }
  return out;
}
function _bool(v: boolean, what: string): number[] {
  if (typeof v !== "boolean") throw new Error(`${what}: expected a boolean`);
  return [v ? 1 : 0];
}
function _raw(v: Uint8Array, what: string): number[] {
  if (!(v instanceof Uint8Array)) throw new Error(`${what}: expected a Uint8Array`);
  return Array.from(v);
}
function _fixed(v: Uint8Array, n: number, what: string): number[] {
  const b = _raw(v, what);
  if (b.length !== n) throw new Error(`${what}: expected exactly ${n} bytes, got ${b.length}`);
  return b;
}
function _var(v: Uint8Array, n: number, what: string): number[] {
  const b = _raw(v, what);
  if (b.length > n) throw new Error(`${what}: at most ${n} bytes, got ${b.length}`);
  return [b.length, ...b];
}
"#;

const TS_DECODE: &str = r#"
export type EventValue = number | bigint | boolean | Uint8Array;

function _field(kind: string, b: Uint8Array): EventValue | undefined {
  if (kind === "bool") return b[0] > 1 ? undefined : b[0] === 1;
  if (kind === "big") {
    let v = 0n;
    for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]);
    return v;
  }
  if (kind === "num") {
    let v = 0;
    for (let i = b.length - 1; i >= 0; i--) v = v * 256 + b[i];
    return v;
  }
  if (kind === "var") return b[0] > b.length - 1 ? undefined : b.slice(1, 1 + b[0]);
  return b.slice();
}

/** Minimum storage deposit in atoms for an account holding `dataLen` bytes. */
export function minBalance(dataLen: number): bigint {
  return BigInt(400 + dataLen) * 1000n;
}

/** Decode account data by the `#[state]` layout it matches; `null` if no single layout matches. */
export function decodeAccount(data: Uint8Array): { name: string, fields: Record<string, EventValue>, trailing?: Uint8Array } | null {
  const size = (f: readonly [string, string, number]) => (f[1] === "var" ? f[2] + 1 : f[2]);
  const hits = ACCOUNTS.filter((a) => {
    const n = (a.tag === null ? 0 : 1) + a.fields.reduce((t, f) => t + size(f), 0);
    return (data.length === n || (a.trailing && data.length > n)) && (a.tag === null || data[0] === a.tag);
  });
  const tagged = hits.filter((a) => a.tag !== null);
  const st = tagged.length === 1 ? tagged[0] : tagged.length === 0 && hits.length === 1 ? hits[0] : undefined;
  if (!st) return null;
  const fields: Record<string, EventValue> = Object.create(null);
  let p = st.tag === null ? 0 : 1;
  for (const f of st.fields) {
    const v = _field(f[1], data.subarray(p, p + size(f)));
    if (v === undefined) return null;
    fields[f[0]] = v;
    p += size(f);
  }
  return st.trailing ? { name: st.name, fields, trailing: data.slice(p) } : { name: st.name, fields };
}

/** Decode a contract log as an event of this IDL; `null` if prefix, topic or length do not match. */
export function decodeEvent(log: Uint8Array): { name: string, fields: Record<string, EventValue> } | null {
  if (log.length < 11 || log[0] !== 0x45 || log[1] !== 0x56 || log[2] !== 0x54) return null;
  for (const ev of EVENTS) {
    if (!ev.topic.every((b, i) => log[3 + i] === b)) continue;
    let size = 11;
    for (const f of ev.fields) size += f[2];
    if (log.length !== size) return null;
    const fields: Record<string, EventValue> = Object.create(null);
    let p = 11;
    for (const [name, kind, n] of ev.fields) {
      const v = _field(kind, log.subarray(p, p + n));
      p += n;
      if (v === undefined) return null;
      fields[name] = v;
    }
    return { name: ev.name, fields };
  }
  return null;
}

export function errorName(code: number): string | null {
  return ERRORS[code] ?? null;
}
"#;

fn ts_kind(ty: Ty) -> &'static str {
    match ty {
        Ty::U8 | Ty::U16 | Ty::U32 => "num",
        Ty::U64 => "big",
        Ty::Bool => "bool",
        Ty::Bytes(_) => "var",
        Ty::Id | Ty::Array(_) => "bytes",
    }
}

fn field_width(ty: Ty) -> usize {
    match ty {
        Ty::Bytes(n) => n,
        t => t.fixed_len().unwrap_or(0),
    }
}

fn ts_ty(ty: Ty) -> &'static str {
    match ty {
        Ty::U8 | Ty::U16 | Ty::U32 => "number",
        Ty::U64 => "bigint",
        Ty::Bool => "boolean",
        Ty::Id | Ty::Bytes(_) | Ty::Array(_) => "Uint8Array",
    }
}

fn ts_key(name: &str) -> String {
    if name == "__proto__" { format!("[{name:?}]") } else { format!("{name:?}") }
}

fn ts(idl: &Idl) -> String {
    let mut o = format!(
        "// Generated by `bombyxd contract gen` from IDL {} {}. DO NOT EDIT.\n\
         // Encodes instructions and decodes accounts, events and errors. Does not sign or send transactions.\n\
         /* eslint-disable */\n\n{TS_PRELUDE}",
        idl.name, idl.version
    );
    let mut top = Names::new(&[TS_FIXED]);
    for ix in &idl.instructions {
        let keys = arg_names(ix, Lang::Ts);
        let fname = top.take(format!("encode{}", pascal(&ix.name)));
        let params = ix.args.iter().zip(&keys).map(|(f, k)| format!("{k}: {}", ts_ty(f.ty))).collect::<Vec<_>>().join(", ");
        let sig = if ix.args.is_empty() { String::new() } else { format!("args: {{ {params} }}") };
        let mut bytes = vec![ix.tag.to_string()];
        for (f, k) in ix.args.iter().zip(&keys) {
            bytes.push(format!("...{}", enc_call(f.ty, &format!("args.{k}"), &format!("{}.{}", ix.name, f.name), Lang::Ts)));
        }
        let _ = write!(o, "\n/** `{}` (tag {}) */\nexport function {fname}({sig}): Uint8Array {{\n  return new Uint8Array([{}]);\n}}\n", ix.name, ix.tag, bytes.join(", "));
        let accts = ix.accounts.iter().map(|a| format!("\n  {{ name: {:?}, writable: {}, signer: {} }},", a.name, a.writable, a.signer)).collect::<String>();
        let _ = writeln!(o, "export const {} = [{accts}{}] as const;", top.take(format!("{}_ACCOUNTS", ix.name.to_uppercase())), if accts.is_empty() { "" } else { "\n" });
        if !ix.accounts.is_empty() {
            let mut acct_names = Names::new(&[TS_RESERVED]);
            let ak: Vec<_> = ix.accounts.iter().map(|a| acct_names.take(a.name.clone())).collect();
            let aparams = ak.iter().map(|k| format!("{k}: string")).collect::<Vec<_>>().join(", ");
            let entries = ix.accounts.iter().zip(&ak).map(|(a, k)| format!("{{ id: accounts.{k}, writable: {} }}", a.writable)).collect::<Vec<_>>().join(", ");
            let aname = top.take(format!("accounts{}", pascal(&ix.name)));
            let _ = writeln!(o, "export function {aname}(accounts: {{ {aparams} }}): Array<{{ id: string, writable: boolean }}> {{\n  return [{entries}];\n}}");
        }
    }
    o.push_str("\nexport const INSTRUCTIONS = {\n");
    for ix in &idl.instructions {
        let _ = writeln!(o, "  {}: {},", ts_key(&ix.name), ix.tag);
    }
    o.push_str("} as const;\n\nexport const ERRORS: Record<number, string> = {\n");
    for (c, n) in errors(idl) {
        let _ = writeln!(o, "  {c}: {n:?},");
    }
    o.push_str("};\n\nexport const EVENTS: ReadonlyArray<{ name: string, topic: number[], fields: ReadonlyArray<[string, string, number]> }> = [\n");
    for ev in &idl.events {
        let topic = ev.topic.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
        let fields = ev.fields.iter().map(|f| format!("[{:?}, {:?}, {}]", f.name, ts_kind(f.ty), field_width(f.ty))).collect::<Vec<_>>().join(", ");
        let _ = writeln!(o, "  {{ name: {:?}, topic: [{topic}], fields: [{fields}] }},", ev.name);
    }
    o.push_str("];\n\nexport const ACCOUNTS: ReadonlyArray<{ name: string, tag: number | null, trailing: boolean, fields: ReadonlyArray<readonly [string, string, number]> }> = [\n");
    for st in &idl.states {
        let fields = st.fields.iter().map(|f| format!("[{:?}, {:?}, {}]", f.name, ts_kind(f.ty), field_width(f.ty))).collect::<Vec<_>>().join(", ");
        let tag = st.tag.map_or("null".to_string(), |t| t.to_string());
        let _ = writeln!(o, "  {{ name: {:?}, tag: {tag}, trailing: {}, fields: [{fields}] }},", st.name, st.trailing);
    }
    o.push_str("];\n\nexport const STATE_LENGTHS = {\n");
    for st in &idl.states {
        let len = usize::from(st.tag.is_some())
            + st.fields
                .iter()
                .map(|f| match f.ty {
                    Ty::Bytes(n) => n + 1,
                    t => t.fixed_len().unwrap_or(0),
                })
                .sum::<usize>();
        let _ = writeln!(o, "  {}: {},", ts_key(&st.name), len);
    }
    o.push_str("} as const;\n");
    for st in &idl.states {
        let iname = top.take(format!("{}State", pascal(&st.name)));
        let _ = writeln!(o, "\nexport interface {iname} {{");
        for f in &st.fields {
            let _ = writeln!(o, "  {}: {};", ts_key(&f.name), ts_ty(f.ty));
        }
        o.push_str("}\n");
    }
    o.push_str(TS_DECODE);
    o
}

const PY_PRELUDE: &str = r#"from __future__ import annotations


def _u(v: int, n: int, what: str) -> bytes:
    if not isinstance(v, int) or isinstance(v, bool) or v < 0 or v >> (8 * n):
        raise ValueError(f"{what}: expected an int in [0, 2^{8 * n})")
    return v.to_bytes(n, "little")


def _bool(v: bool, what: str) -> bytes:
    if not isinstance(v, bool):
        raise ValueError(f"{what}: expected a bool")
    return b"\x01" if v else b"\x00"


def _raw(v: bytes, what: str) -> bytes:
    if not isinstance(v, (bytes, bytearray, memoryview)):
        raise ValueError(f"{what}: expected bytes")
    return bytes(v)


def _fixed(v: bytes, n: int, what: str) -> bytes:
    b = _raw(v, what)
    if len(b) != n:
        raise ValueError(f"{what}: expected exactly {n} bytes, got {len(b)}")
    return b


def _var(v: bytes, n: int, what: str) -> bytes:
    b = _raw(v, what)
    if len(b) > n:
        raise ValueError(f"{what}: at most {n} bytes, got {len(b)}")
    return bytes([len(b)]) + b
"#;

const PY_DECODE: &str = r#"

def _field(kind: str, b: bytes):
    if kind == "bool":
        return None if b[0] > 1 else b[0] == 1
    if kind == "int":
        return int.from_bytes(b, "little")
    if kind == "var":
        return None if b[0] > len(b) - 1 else b[1:1 + b[0]]
    return b


def min_balance(data_len: int) -> int:
    """Minimum storage deposit in atoms for an account holding `data_len` bytes."""
    return (400 + data_len) * 1000


def decode_account_with_trailing(data: bytes) -> tuple[str, dict, bytes] | None:
    """Decode account data by the `#[state]` layout it matches, including any trailing bytes."""
    data = bytes(data)

    def size(f):
        return f[2] + 1 if f[1] == "var" else f[2]

    def fits(a):
        n = (a[1] is not None) + sum(size(f) for f in a[3])
        return (len(data) == n or a[2] and len(data) > n) and (a[1] is None or data[:1] == bytes([a[1]]))

    hits = [a for a in ACCOUNTS if fits(a)]
    tagged = [a for a in hits if a[1] is not None]
    st = tagged[0] if len(tagged) == 1 else hits[0] if not tagged and len(hits) == 1 else None
    if st is None:
        return None
    out = {}
    p = int(st[1] is not None)
    for f in st[3]:
        v = _field(f[1], data[p:p + size(f)])
        if v is None:
            return None
        out[f[0]] = v
        p += size(f)
    return st[0], out, data[p:]


def decode_account(data: bytes) -> tuple[str, dict] | None:
    """Decode account data by the `#[state]` layout it matches; None if no single layout matches."""
    res = decode_account_with_trailing(data)
    return None if res is None else (res[0], res[1])


def decode_event(log: bytes) -> tuple[str, dict] | None:
    """Decode a contract log as an event of this IDL; None if prefix, topic or length do not match."""
    log = bytes(log)
    if len(log) < 11 or log[:3] != b"EVT":
        return None
    for name, topic, fields in EVENTS:
        if log[3:11] != topic:
            continue
        if len(log) != 11 + sum(f[2] for f in fields):
            return None
        out = {}
        p = 11
        for fname, kind, n in fields:
            v = _field(kind, log[p:p + n])
            p += n
            if v is None:
                return None
            out[fname] = v
        return name, out
    return None


def error_name(code: int) -> str | None:
    return ERRORS.get(code)
"#;

fn py_ty(ty: Ty) -> &'static str {
    match ty {
        Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 => "int",
        Ty::Bool => "bool",
        Ty::Id | Ty::Bytes(_) | Ty::Array(_) => "bytes",
    }
}

fn py_kind(ty: Ty) -> &'static str {
    match ty {
        Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 => "int",
        Ty::Bool => "bool",
        Ty::Bytes(_) => "var",
        Ty::Id | Ty::Array(_) => "bytes",
    }
}

fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

fn py(idl: &Idl) -> String {
    let mut o = format!(
        "# Generated by `bombyxd contract gen` from IDL {} {}. DO NOT EDIT.\n\
         # Encodes instructions and decodes accounts, events and errors. Does not sign or send transactions.\n{PY_PRELUDE}",
        idl.name, idl.version
    );
    let mut top = Names::new(&[PY_FIXED, PY_RESERVED]);
    for ix in &idl.instructions {
        let names = arg_names(ix, Lang::Py);
        let fname = top.take(format!("encode_{}", ix.name));
        let params = ix.args.iter().zip(&names).map(|(f, n)| format!("{n}: {}", py_ty(f.ty))).collect::<Vec<_>>().join(", ");
        let mut parts = vec![format!("b\"\\x{:02x}\"", ix.tag)];
        for (f, n) in ix.args.iter().zip(&names) {
            parts.push(enc_call(f.ty, n, &format!("{}.{}", ix.name, f.name), Lang::Py));
        }
        let _ = write!(o, "\n\ndef {fname}({params}) -> bytes:\n    \"\"\"`{}` (tag {})\"\"\"\n    return {}\n", ix.name, ix.tag, parts.join(" + "));
        let accts = ix
            .accounts
            .iter()
            .map(|a| format!("\n    {{\"name\": {:?}, \"writable\": {}, \"signer\": {}}},", a.name, py_bool(a.writable), py_bool(a.signer)))
            .collect::<String>();
        let _ = writeln!(o, "\n\n{} = [{accts}{}]", top.take(format!("{}_ACCOUNTS", ix.name.to_uppercase())), if accts.is_empty() { "" } else { "\n" });
        if !ix.accounts.is_empty() {
            let mut acct_names = Names::new(&[PY_RESERVED, PY_FIXED]);
            let ak: Vec<_> = ix.accounts.iter().map(|a| acct_names.take(a.name.clone())).collect();
            let aparams = ak.iter().map(|k| format!("{k}: str")).collect::<Vec<_>>().join(", ");
            let entries = ix.accounts.iter().zip(&ak).map(|(a, k)| format!("{{\"id\": {k}, \"writable\": {}}}", py_bool(a.writable))).collect::<Vec<_>>().join(", ");
            let aname = top.take(format!("accounts_{}", ix.name));
            let _ = write!(o, "\n\ndef {aname}({aparams}) -> list[dict]:\n    return [{entries}]\n");
        }
    }
    o.push_str("\n\nINSTRUCTIONS = {\n");
    for ix in &idl.instructions {
        let _ = writeln!(o, "    {:?}: {},", ix.name, ix.tag);
    }
    o.push_str("}\n\nERRORS = {\n");
    for (c, n) in errors(idl) {
        let _ = writeln!(o, "    {c}: {n:?},");
    }
    o.push_str("}\n\nEVENTS = [\n");
    for ev in &idl.events {
        let fields = ev.fields.iter().map(|f| format!("({:?}, {:?}, {})", f.name, py_kind(f.ty), field_width(f.ty))).collect::<Vec<_>>().join(", ");
        let _ = writeln!(o, "    ({:?}, bytes.fromhex({:?}), [{fields}]),", ev.name, hex::encode(ev.topic));
    }
    o.push_str("]\n\nACCOUNTS = [\n");
    for st in &idl.states {
        let fields = st.fields.iter().map(|f| format!("({:?}, {:?}, {})", f.name, py_kind(f.ty), field_width(f.ty))).collect::<Vec<_>>().join(", ");
        let tag = st.tag.map_or("None".to_string(), |t| t.to_string());
        let _ = writeln!(o, "    ({:?}, {tag}, {}, [{fields}]),", st.name, py_bool(st.trailing));
    }
    o.push_str("]\n\nSTATE_LENGTHS = {\n");
    for st in &idl.states {
        let len = usize::from(st.tag.is_some())
            + st.fields
                .iter()
                .map(|f| match f.ty {
                    Ty::Bytes(n) => n + 1,
                    t => t.fixed_len().unwrap_or(0),
                })
                .sum::<usize>();
        let _ = writeln!(o, "    {:?}: {},", st.name, len);
    }
    o.push_str("}\n");
    o.push_str(PY_DECODE);
    o
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use super::*;

    const TOKEN: &str = include_str!("../../../contracts/examples/token/token.idl.json");

    const ALL: &str = concat!(
        r#"{"bombyx_idl":1,"name":"gen-test","version":"1.2.3","instructions":["#,
        r#"{"tag":7,"name":"all_types","accounts":[{"name":"a","writable":true,"signer":true},{"name":"b","writable":false,"signer":false}],"#,
        r#""args":[{"name":"x8","type":"u8"},{"name":"x16","type":"u16"},{"name":"x32","type":"u32"},{"name":"x64","type":"u64"},"#,
        r#"{"name":"flag","type":"bool"},{"name":"who","type":"id"},{"name":"memo","type":"bytes(5)"},{"name":"blob","type":"array(3)"}]},"#,
        r#"{"tag":255,"name":"noop","accounts":[],"args":[]},"#,
        r#"{"tag":0,"name":"class","accounts":[{"name":"x","writable":false,"signer":true}],"args":[{"name":"from","type":"u8"},{"name":"in","type":"bool"},{"name":"_u","type":"u16"}]}],"#,
        r#""events":[{"name":"ev","topic":"6576000000000000","fields":[{"name":"x8","type":"u8"},{"name":"x16","type":"u16"},{"name":"x32","type":"u32"},"#,
        r#"{"name":"x64","type":"u64"},{"name":"flag","type":"bool"},{"name":"who","type":"id"},{"name":"blob","type":"array(4)"}]},"#,
        r#"{"name":"empty","topic":"656d707479000000","fields":[]}],"#,
        r#""errors":[{"name":"BAD_THING","code":100},{"name":"WORSE","code":4242}]}"#
    );

    #[derive(Clone)]
    enum V {
        I(u64),
        B(bool),
        X(Vec<u8>),
    }

    fn lit(lang: Lang, ty: Ty, v: &V) -> String {
        match (v, lang) {
            (V::I(n), Lang::Ts) if ty == Ty::U64 => format!("{n}n"),
            (V::I(n), _) => n.to_string(),
            (V::B(b), Lang::Ts) => b.to_string(),
            (V::B(b), Lang::Py) => py_bool(*b).into(),
            (V::X(b), Lang::Ts) => format!("_h({:?})", hex::encode(b)),
            (V::X(b), Lang::Py) => format!("bytes.fromhex({:?})", hex::encode(b)),
        }
    }

    fn call(idl: &Idl, lang: Lang, ix: &str, vals: &[V], raw: Option<(usize, &str)>) -> String {
        let ix = idl.instruction(ix).unwrap();
        let names = arg_names(ix, lang);
        let vs = ix.args.iter().enumerate().map(|(i, f)| match raw {
            Some((j, r)) if i == j => r.to_string(),
            _ => lit(lang, f.ty, &vals[i]),
        });
        match lang {
            Lang::Ts => {
                let obj = names.iter().zip(vs).map(|(n, v)| format!("{n}: {v}")).collect::<Vec<_>>().join(", ");
                let a = if ix.args.is_empty() { String::new() } else { format!("{{ {obj} }}") };
                format!("encode{}({a})", pascal(&ix.name))
            }
            Lang::Py => format!("encode_{}({})", ix.name, vs.collect::<Vec<_>>().join(", ")),
        }
    }

    fn rust_encode(idl: &Idl, ix: &str, vals: &[V]) -> String {
        let spec = idl.instruction(ix).unwrap();
        let args = spec
            .args
            .iter()
            .zip(vals)
            .map(|(f, v)| {
                let s = match v {
                    V::I(n) => n.to_string(),
                    V::B(b) => b.to_string(),
                    V::X(b) if f.ty == Ty::Id => hex::encode(b),
                    V::X(b) => format!("hex:{}", hex::encode(b)),
                };
                (f.name.clone(), s)
            })
            .collect::<Vec<_>>();
        let id = |s: &str| -> bombyx_wallet::Result<[u8; 32]> { hex::decode(s).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| "bad id".into()) };
        hex::encode(idl.encode(ix, &args, &id).unwrap())
    }

    fn rust_event(idl: &Idl, log: &[u8]) -> String {
        match idl.decode_event(log) {
            Some((n, f)) => format!("{n}{}", f.iter().map(|(k, v)| format!(" {k}={v}")).collect::<String>()),
            None => "none".into(),
        }
    }

    fn all_types([x8, x16, x32, x64]: [u64; 4], flag: bool, who: u8, memo: &[u8], blob: [u8; 3]) -> Vec<V> {
        vec![V::I(x8), V::I(x16), V::I(x32), V::I(x64), V::B(flag), V::X(vec![who; 32]), V::X(memo.to_vec()), V::X(blob.to_vec())]
    }

    fn event_log(topic: &[u8; 8], body: &[u8]) -> Vec<u8> {
        [b"EVT".as_slice(), topic, body].concat()
    }

    fn driver(idl: &Idl, lang: Lang) -> (String, Vec<String>) {
        let cases: Vec<(&str, Vec<V>)> = vec![
            ("all_types", all_types([0, 0, 0, 0], false, 0, &[], [0, 0, 0])),
            ("all_types", all_types([255, 65535, u64::from(u32::MAX), u64::MAX], true, 0xab, &[1, 2, 3, 4, 5], [9, 8, 7])),
            ("all_types", all_types([1, 258, 16_909_060, 72_623_859_790_382_856], true, 1, b"hi", [0xff, 0, 0x80])),
            ("noop", vec![]),
            ("class", vec![V::I(3), V::B(true), V::I(513)]),
        ];
        let base = all_types([1, 1, 1, 1], false, 0, &[], [0; 3]);
        let (big_ts, big_py) = (format!("{}n", u128::from(u64::MAX) + 1), (u128::from(u64::MAX) + 1).to_string());
        let h = |n: usize| match lang {
            Lang::Ts => format!("_h({:?})", "00".repeat(n)),
            Lang::Py => format!("bytes.fromhex({:?})", "00".repeat(n)),
        };
        let pick = |ts: &str, py: &str| if lang == Lang::Ts { ts.to_string() } else { py.to_string() };
        let rejects: Vec<(usize, String)> = vec![
            (0, "256".into()),
            (0, "-1".into()),
            (1, "65536".into()),
            (2, "1.5".into()),
            (2, "4294967296".into()),
            (3, pick(&big_ts, &big_py)),
            (3, pick("5", "True")),
            (3, pick("-1n", "-1")),
            (4, "1".into()),
            (5, h(47)),
            (6, h(6)),
            (6, "\"text\"".into()),
            (7, h(2)),
            (7, h(4)),
        ];
        let ev = idl.events[0].topic;
        let full = [vec![0xff], vec![0xff; 2], vec![0xff; 4], vec![0xff; 8], vec![1], vec![7; 32], vec![1, 2, 3, 4]].concat();
        let mixed = [vec![5], vec![2, 1], vec![4, 3, 2, 1], 0x0102_0304_0506_0708u64.to_le_bytes().to_vec(), vec![0], vec![0xab; 32], vec![0; 4]].concat();
        let mut badbool = full.clone();
        badbool[15] = 2;
        let logs: Vec<Vec<u8>> = vec![
            event_log(&ev, &full),
            event_log(&ev, &mixed),
            event_log(&ev, &badbool),
            event_log(&ev, &full[..full.len() - 1]),
            event_log(&ev, &[full.clone(), vec![0]].concat()),
            event_log(&idl.events[1].topic, &[]),
            event_log(&idl.events[1].topic, &[0]),
            event_log(b"nope\0\0\0\0", &full),
            [b"EVX".as_slice(), &ev, &full].concat(),
            b"EV".to_vec(),
        ];
        assert!(rust_event(idl, &logs[0]).starts_with("ev ") && rust_event(idl, &logs[5]) == "empty", "vector self-check");

        let mut want = Vec::new();
        let mut src = String::new();
        let emit = |src: &mut String, expr: &str| match lang {
            Lang::Ts => src.push_str(&format!("console.log(_hex({expr}));\n")),
            Lang::Py => src.push_str(&format!("print(({expr}).hex())\n")),
        };
        for (ix, vals) in &cases {
            emit(&mut src, &call(idl, lang, ix, vals, None));
            want.push(rust_encode(idl, ix, vals));
        }
        for (i, r) in &rejects {
            let c = call(idl, lang, "all_types", &base, Some((*i, r)));
            match lang {
                Lang::Ts => src.push_str(&format!("try {{ {c}; console.log(\"OK\"); }} catch (e) {{ console.log(\"ERR\"); }}\n")),
                Lang::Py => src.push_str(&format!("try:\n    {c}\n    print(\"OK\")\nexcept ValueError:\n    print(\"ERR\")\n")),
            }
            want.push("ERR".into());
        }
        for log in &logs {
            match lang {
                Lang::Ts => src.push_str(&format!("_ev(decodeEvent(_h({:?})));\n", hex::encode(log))),
                Lang::Py => src.push_str(&format!("_ev(decode_event(bytes.fromhex({:?})))\n", hex::encode(log))),
            }
            want.push(rust_event(idl, log));
        }
        let head = match lang {
            Lang::Ts => concat!(
                "function _h(s: string): Uint8Array { return new Uint8Array((s.match(/../g) ?? []).map((x) => parseInt(x, 16))); }\n",
                "function _hex(b: Uint8Array): string { return Array.from(b, (x) => x.toString(16).padStart(2, \"0\")).join(\"\"); }\n",
                "function _ev(e: { name: string, fields: Record<string, EventValue> } | null): void {\n",
                "  if (e === null) { console.log(\"none\"); return; }\n",
                "  console.log(e.name + Object.entries(e.fields).map(([k, v]) => ` ${k}=${v instanceof Uint8Array ? _hex(v) : String(v)}`).join(\"\"));\n",
                "}\n",
                "console.log(JSON.stringify([INSTRUCTIONS.noop, ERRORS[2], errorName(4242), errorName(99), ALL_TYPES_ACCOUNTS[0].signer, CLASS_ACCOUNTS.length, NOOP_ACCOUNTS.length]));\n",
            ),
            Lang::Py => concat!(
                "def _ev(e):\n",
                "    if e is None:\n        print(\"none\")\n        return\n",
                "    def s(v):\n        return (\"true\" if v else \"false\") if isinstance(v, bool) else v.hex() if isinstance(v, bytes) else str(v)\n",
                "    print(e[0] + \"\".join(f\" {k}={s(v)}\" for k, v in e[1].items()))\n",
                "import json\n",
                "print(json.dumps([INSTRUCTIONS[\"noop\"], ERRORS[2], error_name(4242), error_name(99), ALL_TYPES_ACCOUNTS[0][\"signer\"], len(CLASS_ACCOUNTS), len(NOOP_ACCOUNTS)], separators=(\",\", \":\")))\n",
            ),
        };
        want.insert(0, r#"[255,"MISSING_SIGNER","WORSE",null,true,1,0]"#.into());
        let mark = if lang == Lang::Py { "#" } else { "//" };
        (format!("\n{mark} ---- driver ----\n{head}{src}"), want)
    }

    fn run(lang: Lang, path: &Path) -> Option<Vec<String>> {
        let mut cmd = match lang {
            Lang::Ts => {
                let mut c = Command::new("node");
                c.args(["--experimental-strip-types", "--no-warnings"]);
                c
            }
            Lang::Py => {
                let mut c = Command::new("python3");
                c.arg("-I");
                c
            }
        };
        let out = match cmd.arg(path).output() {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => panic!("{lang:?}: {e}"),
        };
        assert!(out.status.success(), "{lang:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        Some(String::from_utf8(out.stdout).unwrap().lines().map(str::to_string).collect())
    }

    fn roundtrip(lang: Lang, ext: &str) {
        let idl = Idl::parse(ALL).unwrap();
        let code = generate(&idl, lang);
        assert_eq!(code, generate(&idl, lang), "deterministic");
        let (drv, want) = driver(&idl, lang);
        let dir = std::env::temp_dir().join(format!("bombyx-contract-gen-{}-{ext}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("client.{ext}"));
        std::fs::write(&path, format!("{code}{drv}")).unwrap();
        let got = run(lang, &path);
        let _ = std::fs::remove_dir_all(&dir);
        match got {
            None => eprintln!("skip {lang:?} runtime check: interpreter not on PATH"),
            Some(got) => {
                assert_eq!(got.len(), want.len(), "{lang:?} output:\n{}", got.join("\n"));
                for (i, (g, w)) in got.iter().zip(&want).enumerate() {
                    assert_eq!(g, w, "{lang:?} line {i}");
                }
            }
        }
    }

    #[test]
    fn typescript_matches_rust_encoder() {
        roundtrip(Lang::Ts, "ts");
    }

    #[test]
    fn python_matches_rust_encoder() {
        roundtrip(Lang::Py, "py");
    }

    #[test]
    fn reserved_names_are_escaped() {
        let idl = Idl::parse(ALL).unwrap();
        let ts = generate(&idl, Lang::Ts);
        assert!(ts.contains("export function encodeClass(args: { from: number, in_: boolean, _u: number })"), "{ts}");
        let py = generate(&idl, Lang::Py);
        assert!(py.contains("def encode_class(from_: int, in_: bool, _u_: int) -> bytes:"), "{py}");
        assert!(py.contains("def encode_noop() -> bytes:\n    \"\"\"`noop` (tag 255)\"\"\"\n    return b\"\\xff\"\n"));
        assert!(ts.starts_with("// Generated by `bombyxd contract gen` from IDL gen-test 1.2.3. DO NOT EDIT."));
        assert!(py.starts_with("# Generated by `bombyxd contract gen` from IDL gen-test 1.2.3. DO NOT EDIT."));
        let clash = ALL.replace(r#""name":"noop""#, r#""name":"all_Types""#);
        let ts = generate(&Idl::parse(&clash).unwrap(), Lang::Ts);
        assert!(ts.contains("export function encodeAllTypes_(") && ts.contains("export const ALL_TYPES_ACCOUNTS_ ="));
    }

    #[test]
    fn token_vector_generates() {
        let idl = Idl::parse(TOKEN).unwrap();
        let ts = generate(&idl, Lang::Ts);
        assert!(ts.contains("export function encodeInitMint(args: { tag: Uint8Array, authority: Uint8Array, decimals: number }): Uint8Array"));
        assert!(ts.contains("export const TRANSFER_ACCOUNTS = ["));
        let py = generate(&idl, Lang::Py);
        assert!(py.contains("def encode_init_mint(tag: bytes, authority: bytes, decimals: int) -> bytes:"));
        assert!(py.contains("(\"transfer\", bytes.fromhex(\"7472616e73666572\"), [(\"from\", \"bytes\", 32), (\"to\", \"bytes\", 32), (\"amount\", \"int\", 8)]),"));

        let holder = format!("41{}{}5802000000000000", "05".repeat(32), "06".repeat(32));
        let note = "4e026869000001";
        let idl_note = TOKEN.replacen(r#""accounts":[{"name":"Mint""#, r#""accounts":[{"name":"Note","tag":78,"trailing":false,"fields":[{"name":"label","type":"bytes(4)"},{"name":"on","type":"bool"}]},{"name":"Mint""#, 1);
        let idl = Idl::parse(&idl_note).unwrap();
        let drivers = [
            (Lang::Ts, "ts", format!("\nconst h = (s: string) => new Uint8Array(s.match(/../g)!.map((x) => parseInt(x, 16)));\nfor (const d of [{holder:?}, {note:?}, \"41\"]) {{ const a = decodeAccount(h(d)); console.log(a ? a.name + \" \" + Object.entries(a.fields).map(([k, v]) => k + \"=\" + (v instanceof Uint8Array ? Array.from(v).map((x) => x.toString(16).padStart(2, \"0\")).join(\"\") : String(v))).join(\",\") : \"null\"); }}\n")),
            (Lang::Py, "py", format!("\nfor d in [{holder:?}, {note:?}, \"41\"]:\n    a = decode_account(bytes.fromhex(d))\n    print(a[0] + \" \" + \",\".join(k + \"=\" + (v.hex() if isinstance(v, bytes) else str(v).lower() if isinstance(v, bool) else str(v)) for k, v in a[1].items()) if a else \"null\")\n")),
        ];
        let want = [format!("TokenAccount mint={},owner={},amount=600", "05".repeat(32), "06".repeat(32)), "Note label=6869,on=true".into(), "null".into()];
        for (lang, ext, drv) in drivers {
            let dir = std::env::temp_dir().join(format!("bombyx-contract-gen-acct-{}-{ext}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(format!("client.{ext}"));
            std::fs::write(&path, format!("{}{drv}", generate(&idl, lang))).unwrap();
            let got = run(lang, &path);
            let _ = std::fs::remove_dir_all(&dir);
            if let Some(got) = got {
                assert_eq!(got, want, "{lang:?}");
            }
        }
    }
}
