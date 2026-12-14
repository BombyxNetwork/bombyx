use serde_json::{Map, Value};

use crate::Result;

pub const SECTION: &str = "bombyx.idl";
pub const MAX_LEN: usize = 16 * 1024;
pub const FORMAT_VERSION: u64 = 1;
const MAX_NAME: usize = 64;
const MAX_BYTES: usize = 255;
const MAX_ARRAY: usize = 1024;
const TOPIC_LEN: usize = 8;
const MAX_EVENT_DATA: usize = 1024;
const CUSTOM_BASE: i64 = 100;
const EVENT_PREFIX: &[u8] = b"EVT";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ty {
    U8,
    U16,
    U32,
    U64,
    Bool,
    Id,
    Bytes(usize),
    Array(usize),
}

impl Ty {
    fn parse(s: &str) -> Result<Ty> {
        let sized = |p: &str, max: usize| -> Option<Result<usize>> {
            let n = s.strip_prefix(p)?.strip_suffix(')')?;
            let ok = !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()) && !(n.len() > 1 && n.starts_with('0'));
            Some(n.parse::<usize>().ok().filter(|v| ok && (1..=max).contains(v)).ok_or_else(|| format!("type {s:?}: N out of range")))
        };
        Ok(match s {
            "u8" => Ty::U8,
            "u16" => Ty::U16,
            "u32" => Ty::U32,
            "u64" => Ty::U64,
            "bool" => Ty::Bool,
            "id" => Ty::Id,
            _ => {
                if let Some(n) = sized("bytes(", MAX_BYTES) {
                    Ty::Bytes(n?)
                } else if let Some(n) = sized("array(", MAX_ARRAY) {
                    Ty::Array(n?)
                } else {
                    return Err(format!("unknown type {s:?}"));
                }
            }
        })
    }

    pub fn fixed_len(self) -> Option<usize> {
        match self {
            Ty::U8 | Ty::Bool => Some(1),
            Ty::U16 => Some(2),
            Ty::U32 => Some(4),
            Ty::U64 => Some(8),
            Ty::Id => Some(32),
            Ty::Bytes(_) => None,
            Ty::Array(n) => Some(n),
        }
    }
}

impl std::fmt::Display for Ty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ty::U8 => f.write_str("u8"),
            Ty::U16 => f.write_str("u16"),
            Ty::U32 => f.write_str("u32"),
            Ty::U64 => f.write_str("u64"),
            Ty::Bool => f.write_str("bool"),
            Ty::Id => f.write_str("id"),
            Ty::Bytes(n) => write!(f, "bytes({n})"),
            Ty::Array(n) => write!(f, "array({n})"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub ty: Ty,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSpec {
    pub name: String,
    pub writable: bool,
    pub signer: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub tag: u8,
    pub name: String,
    pub accounts: Vec<AccountSpec>,
    pub args: Vec<Field>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub name: String,
    pub topic: [u8; TOPIC_LEN],
    pub fields: Vec<Field>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorCode {
    pub name: String,
    pub code: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Idl {
    pub name: String,
    pub version: String,
    pub instructions: Vec<Instruction>,
    pub events: Vec<Event>,
    pub errors: Vec<ErrorCode>,
}

fn leb_u32(b: &[u8], i: &mut usize) -> Result<usize> {
    let mut v: u64 = 0;
    for k in 0..5 {
        let x = *b.get(*i).ok_or("wasm: truncated LEB128")?;
        *i += 1;
        v |= u64::from(x & 0x7f) << (7 * k);
        if x & 0x80 == 0 {
            return u32::try_from(v).map(|v| v as usize).map_err(|_| "wasm: LEB128 overflow".into());
        }
    }
    Err("wasm: LEB128 too long".into())
}

fn sections(wasm: &[u8]) -> Result<Vec<(u8, usize, usize, usize)>> {
    if wasm.len() < 8 || wasm[..4] != *b"\0asm" || wasm[4..8] != [1, 0, 0, 0] {
        return Err("not a wasm 1.0 module".into());
    }
    let mut out = Vec::new();
    let mut i = 8;
    while i < wasm.len() {
        let start = i;
        let id = wasm[i];
        i += 1;
        let n = leb_u32(wasm, &mut i)?;
        let end = i.checked_add(n).filter(|e| *e <= wasm.len()).ok_or("wasm: section overruns module")?;
        out.push((id, start, i, end));
        i = end;
    }
    Ok(out)
}

fn custom(wasm: &[u8], body: usize, end: usize) -> Result<(&[u8], &[u8])> {
    let mut i = body;
    let n = leb_u32(wasm, &mut i)?;
    let name_end = i.checked_add(n).filter(|e| *e <= end).ok_or("wasm: custom section name overruns")?;
    Ok((&wasm[i..name_end], &wasm[name_end..end]))
}

pub fn section(wasm: &[u8]) -> Result<Option<&[u8]>> {
    let mut found = None;
    for (id, _, body, end) in sections(wasm)? {
        if id == 0 {
            let (name, data) = custom(wasm, body, end)?;
            if name == SECTION.as_bytes() {
                if found.is_some() {
                    return Err("more than one bombyx.idl section".into());
                }
                found = Some(data);
            }
        }
    }
    Ok(found)
}

pub fn strip(wasm: &[u8]) -> Result<Vec<u8>> {
    let mut out = wasm[..8.min(wasm.len())].to_vec();
    for (id, start, body, end) in sections(wasm)? {
        if id == 0 && custom(wasm, body, end)?.0 == SECTION.as_bytes() {
            continue;
        }
        out.extend_from_slice(&wasm[start..end]);
    }
    Ok(out)
}

fn ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= MAX_NAME && !b[0].is_ascii_digit() && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn pkg(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NAME && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
}

fn obj<'a>(v: &'a Value, keys: &[&str], what: &str) -> Result<&'a Map<String, Value>> {
    let m = v.as_object().ok_or_else(|| format!("{what}: expected an object"))?;
    if m.len() != keys.len() || !keys.iter().all(|k| m.contains_key(*k)) {
        return Err(format!("{what}: expected exactly the keys {keys:?}"));
    }
    Ok(m)
}

fn s<'a>(m: &'a Map<String, Value>, k: &str, what: &str) -> Result<&'a str> {
    m[k].as_str().ok_or_else(|| format!("{what}.{k}: expected a string"))
}

fn arr<'a>(m: &'a Map<String, Value>, k: &str, what: &str) -> Result<&'a Vec<Value>> {
    m[k].as_array().ok_or_else(|| format!("{what}.{k}: expected an array"))
}

fn boolean(m: &Map<String, Value>, k: &str, what: &str) -> Result<bool> {
    m[k].as_bool().ok_or_else(|| format!("{what}.{k}: expected a boolean"))
}

fn name(m: &Map<String, Value>, what: &str) -> Result<String> {
    let n = s(m, "name", what)?;
    if !ident(n) {
        return Err(format!("{what}: invalid name {n:?}"));
    }
    Ok(n.to_string())
}

fn fields(v: &[Value], what: &str) -> Result<Vec<Field>> {
    v.iter()
        .map(|f| {
            let m = obj(f, &["name", "type"], what)?;
            Ok(Field { name: name(m, what)?, ty: Ty::parse(s(m, "type", what)?)? })
        })
        .collect()
}

fn unique<'a>(names: impl IntoIterator<Item = &'a str>, what: &str) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    for n in names {
        if !seen.insert(n) {
            return Err(format!("{what}: duplicate name {n:?}"));
        }
    }
    Ok(())
}

impl Idl {
    pub fn parse(json: &str) -> Result<Idl> {
        if json.len() > MAX_LEN {
            return Err("IDL longer than 16 KiB".into());
        }
        let v: Value = serde_json::from_str(json).map_err(|e| format!("IDL JSON: {e}"))?;
        let m = obj(&v, &["bombyx_idl", "name", "version", "instructions", "events", "errors"], "idl")?;
        if m["bombyx_idl"].as_u64() != Some(FORMAT_VERSION) {
            return Err(format!("unsupported IDL format version {}", m["bombyx_idl"]));
        }
        let (pname, version) = (s(m, "name", "idl")?, s(m, "version", "idl")?);
        if !pkg(pname) || !pkg(version) {
            return Err("idl: invalid package name or version".into());
        }

        let mut instructions = Vec::new();
        for ix in arr(m, "instructions", "idl")? {
            let what = "instruction";
            let o = obj(ix, &["tag", "name", "accounts", "args"], what)?;
            let tag = o["tag"].as_u64().and_then(|t| u8::try_from(t).ok()).ok_or("instruction.tag: expected 0..=255")?;
            let accounts = arr(o, "accounts", what)?
                .iter()
                .map(|a| {
                    let am = obj(a, &["name", "writable", "signer"], "account")?;
                    Ok(AccountSpec { name: name(am, "account")?, writable: boolean(am, "writable", "account")?, signer: boolean(am, "signer", "account")? })
                })
                .collect::<Result<Vec<_>>>()?;
            let args = fields(arr(o, "args", what)?, "arg")?;
            unique(accounts.iter().map(|a| a.name.as_str()).chain(args.iter().map(|f| f.name.as_str())), "instruction accounts/args")?;
            instructions.push(Instruction { tag, name: name(o, what)?, accounts, args });
        }
        unique(instructions.iter().map(|i| i.name.as_str()), "instructions")?;
        let mut tags = std::collections::HashSet::new();
        if !instructions.iter().all(|i| tags.insert(i.tag)) {
            return Err("instructions: duplicate tag".into());
        }

        let mut events = Vec::new();
        for e in arr(m, "events", "idl")? {
            let o = obj(e, &["name", "topic", "fields"], "event")?;
            let n = name(o, "event")?;
            if n.len() > TOPIC_LEN {
                return Err(format!("event {n:?}: name longer than 8 bytes"));
            }
            let mut topic = [0u8; TOPIC_LEN];
            topic[..n.len()].copy_from_slice(n.as_bytes());
            if s(o, "topic", "event")? != hex::encode(topic) {
                return Err(format!("event {n:?}: topic does not match the name"));
            }
            let f = fields(arr(o, "fields", "event")?, "event field")?;
            unique(f.iter().map(|x| x.name.as_str()), "event fields")?;
            let mut total = 0;
            for x in &f {
                total += x.ty.fixed_len().ok_or_else(|| format!("event {n:?}: field {:?} is not fixed-size", x.name))?;
            }
            if total > MAX_EVENT_DATA {
                return Err(format!("event {n:?}: data longer than 1 KiB"));
            }
            events.push(Event { name: n, topic, fields: f });
        }
        unique(events.iter().map(|e| e.name.as_str()), "events")?;

        let mut errors = Vec::new();
        for e in arr(m, "errors", "idl")? {
            let o = obj(e, &["name", "code"], "error")?;
            let code = o["code"]
                .as_i64()
                .filter(|c| *c >= CUSTOM_BASE)
                .and_then(|c| i32::try_from(c).ok())
                .ok_or("error.code: expected an integer >= 100")?;
            errors.push(ErrorCode { name: name(o, "error")?, code });
        }
        unique(errors.iter().map(|e| e.name.as_str()), "errors")?;
        let mut codes = std::collections::HashSet::new();
        if !errors.iter().all(|e| codes.insert(e.code)) {
            return Err("errors: duplicate code".into());
        }

        Ok(Idl { name: pname.into(), version: version.into(), instructions, events, errors })
    }

    pub fn instruction(&self, name: &str) -> Result<&Instruction> {
        self.instructions.iter().find(|i| i.name == name).ok_or_else(|| format!("no instruction {name:?} in IDL {}", self.name))
    }

    pub fn encode(&self, ix: &str, args: &[(String, String)], id: &dyn Fn(&str) -> Result<[u8; 32]>) -> Result<Vec<u8>> {
        let ix = self.instruction(ix)?;
        unique(args.iter().map(|(k, _)| k.as_str()), "arguments")?;
        if let Some((k, _)) = args.iter().find(|(k, _)| !ix.args.iter().any(|f| f.name == *k)) {
            return Err(format!("{}: unknown argument {k:?}", ix.name));
        }
        let mut out = vec![ix.tag];
        for f in &ix.args {
            let (_, v) = args.iter().find(|(k, _)| *k == f.name).ok_or_else(|| format!("{}: missing argument {:?}", ix.name, f.name))?;
            encode_value(f.ty, v, id, &mut out).map_err(|e| format!("{}.{}: {e}", ix.name, f.name))?;
        }
        Ok(out)
    }

    pub fn decode_event(&self, log: &[u8]) -> Option<(&str, Vec<(&str, String)>)> {
        let rest = log.strip_prefix(EVENT_PREFIX)?;
        let (topic, mut data) = rest.split_at_checked(TOPIC_LEN)?;
        let ev = self.events.iter().find(|e| e.topic == topic)?;
        let total: usize = ev.fields.iter().filter_map(|f| f.ty.fixed_len()).sum();
        if data.len() != total {
            return None;
        }
        let mut out = Vec::new();
        for f in &ev.fields {
            let (b, t) = data.split_at(f.ty.fixed_len()?);
            data = t;
            let le = |b: &[u8]| b.iter().rev().fold(0u64, |a, x| (a << 8) | u64::from(*x));
            let v = match f.ty {
                Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 => le(b).to_string(),
                Ty::Bool => match b[0] {
                    0 => "false".into(),
                    1 => "true".into(),
                    _ => return None,
                },
                Ty::Id | Ty::Array(_) | Ty::Bytes(_) => hex::encode(b),
            };
            out.push((f.name.as_str(), v));
        }
        Some((&ev.name, out))
    }

    pub fn error_name(&self, code: i32) -> Option<&str> {
        self.errors.iter().find(|e| e.code == code).map(|e| e.name.as_str())
    }
}

pub fn encode_value(ty: Ty, v: &str, id: &dyn Fn(&str) -> Result<[u8; 32]>, out: &mut Vec<u8>) -> Result<()> {
    let uint = |max: u64| -> Result<u64> {
        if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) || (v.len() > 1 && v.starts_with('0')) {
            return Err(format!("{v:?}: expected a decimal integer"));
        }
        v.parse::<u64>().ok().filter(|n| *n <= max).ok_or_else(|| format!("{v:?}: out of range"))
    };
    let raw = || -> Result<Vec<u8>> {
        if let Some(h) = v.strip_prefix("hex:") {
            hex::decode(h).map_err(|e| format!("hex: {e}"))
        } else if let Some(t) = v.strip_prefix("text:") {
            Ok(t.as_bytes().to_vec())
        } else {
            Err(format!("{v:?}: expected hex:<…> or text:<…>"))
        }
    };
    match ty {
        Ty::U8 => out.push(u8::try_from(uint(u8::MAX.into())?).map_err(|e| e.to_string())?),
        Ty::U16 => out.extend_from_slice(&u16::try_from(uint(u16::MAX.into())?).map_err(|e| e.to_string())?.to_le_bytes()),
        Ty::U32 => out.extend_from_slice(&u32::try_from(uint(u32::MAX.into())?).map_err(|e| e.to_string())?.to_le_bytes()),
        Ty::U64 => out.extend_from_slice(&uint(u64::MAX)?.to_le_bytes()),
        Ty::Bool => out.push(match v {
            "true" => 1,
            "false" => 0,
            _ => return Err(format!("{v:?}: expected true or false")),
        }),
        Ty::Id => out.extend_from_slice(&id(v)?),
        Ty::Bytes(n) => {
            let b = raw()?;
            let len = u8::try_from(b.len()).ok().filter(|l| usize::from(*l) <= n).ok_or_else(|| format!("{} bytes, at most {n}", b.len()))?;
            out.push(len);
            out.extend_from_slice(&b);
        }
        Ty::Array(n) => {
            let b = raw()?;
            if b.len() != n {
                return Err(format!("{} bytes, expected exactly {n}", b.len()));
            }
            out.extend_from_slice(&b);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    const TOKEN: &str = include_str!("../../../contracts/examples/token/token.idl.json");

    fn hexid(s: &str) -> Result<[u8; 32]> {
        hex::decode(s).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| "bad id".into())
    }

    fn args(kv: &[(&str, &str)]) -> Vec<(String, String)> {
        kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn token_vector_parses_and_encodes() {
        assert!(!TOKEN.ends_with('\n'), "canonical form has no trailing newline");
        let idl = Idl::parse(TOKEN).unwrap();
        assert_eq!((idl.name.as_str(), idl.instructions.len(), idl.events.len()), ("bombyx-example-token", 5, 3));
        let t = idl.instruction("transfer").unwrap();
        assert_eq!((t.tag, t.accounts.iter().map(|a| a.writable).collect::<Vec<_>>()), (3, vec![true, true]));
        let enc = idl.encode("transfer", &args(&[("amount", "258")]), &hexid).unwrap();
        assert_eq!(enc, [3, 2, 1, 0, 0, 0, 0, 0, 0]);
        let auth = "ab".repeat(32);
        let enc = idl.encode("init_mint", &args(&[("decimals", "8"), ("tag", "text:SILK"), ("authority", &auth)]), &hexid).unwrap();
        let mut want = vec![0, 4];
        want.extend_from_slice(b"SILK");
        want.extend_from_slice(&[0xab; 32]);
        want.push(8);
        assert_eq!(enc, want);

        let mut log = b"EVTtransfer".to_vec();
        log.extend_from_slice(&[1; 32]);
        log.extend_from_slice(&[2; 32]);
        log.extend_from_slice(&7u64.to_le_bytes());
        let (n, f) = idl.decode_event(&log).unwrap();
        assert_eq!((n, f[2].clone()), ("transfer", ("amount", "7".to_string())));
        assert!(idl.decode_event(&log[..log.len() - 1]).is_none(), "length mismatch");
        assert!(idl.decode_event(b"EVTnope\0\0").is_none());
    }

    #[test]
    fn encode_rejects_bad_values() {
        let idl = Idl::parse(TOKEN).unwrap();
        let bad = |ix: &str, kv: &[(&str, &str)]| idl.encode(ix, &args(kv), &hexid).unwrap_err();
        bad("transfer", &[]);
        bad("transfer", &[("amount", "1"), ("x", "1")]);
        bad("transfer", &[("amount", "1"), ("amount", "2")]);
        for v in ["-1", "+1", "01", "", "18446744073709551616", "0x10"] {
            bad("transfer", &[("amount", v)]);
        }
        let auth = "00".repeat(32);
        bad("init_mint", &[("tag", &format!("text:{}", "x".repeat(33))), ("authority", &auth), ("decimals", "1")]);
        bad("init_mint", &[("tag", "SILK"), ("authority", &auth), ("decimals", "1")]);
        bad("init_mint", &[("tag", "text:a"), ("authority", &auth), ("decimals", "256")]);
        bad("nope", &[]);
    }

    #[test]
    fn parse_rejects_malformed() {
        let ok = Idl::parse(TOKEN).unwrap();
        let mutate = |from: &str, to: &str| {
            assert!(TOKEN.contains(from), "{from}");
            Idl::parse(&TOKEN.replacen(from, to, 1)).unwrap_err()
        };
        mutate(r#""bombyx_idl":1"#, r#""bombyx_idl":2"#);
        mutate(r#""tag":1,"#, r#""tag":0,"#);
        mutate(r#""name":"burn","accounts""#, r#""name":"mint_to","accounts""#);
        mutate(r#""type":"bytes(32)""#, r#""type":"bytes(256)""#);
        mutate(r#""type":"bytes(32)""#, r#""type":"bytes(032)""#);
        mutate(r#""type":"u8""#, r#""type":"i8""#);
        mutate(r#""topic":"6d696e7400000000""#, r#""topic":"6d696e7400000001""#);
        mutate(r#""signer":false}"#, r#""signer":false,"x":1}"#);
        mutate(r#","signer":false}"#, "}");
        mutate(r#"{"name":"to","type":"id"}"#, r#"{"name":"to","type":"bytes(4)"}"#);
        mutate(r#""errors":[]"#, r#""errors":[{"name":"E","code":99}]"#);
        mutate(r#""errors":[]"#, r#""errors":[{"name":"E","code":100},{"name":"F","code":100}]"#);
        mutate(r#""name":"amount""#, r#""name":"9amount""#);
        assert_eq!(ok.error_name(100), None);
    }

    #[test]
    fn sections_read_and_strip() {
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        let custom = |name: &str, data: &[u8]| {
            let mut body = vec![name.len() as u8];
            body.extend_from_slice(name.as_bytes());
            body.extend_from_slice(data);
            let mut s = vec![0u8, body.len() as u8];
            s.extend(body);
            s
        };
        m.extend(custom("a", b"x"));
        m.extend(custom(SECTION, b"{}"));
        m.extend([1u8, 1, 0]);
        assert_eq!(section(&m).unwrap(), Some(&b"{}"[..]));
        let s = strip(&m).unwrap();
        assert_eq!(section(&s).unwrap(), None);
        let mut want = b"\0asm\x01\0\0\0".to_vec();
        want.extend(custom("a", b"x"));
        want.extend([1u8, 1, 0]);
        assert_eq!(s, want, "remaining bytes preserved verbatim");
        let mut two = m.clone();
        two.extend(custom(SECTION, b"{}"));
        assert!(section(&two).is_err());
        assert!(section(&m[..m.len() - 1]).is_err());
        assert!(section(b"\0asm\x02\0\0\0").is_err());
    }
}
