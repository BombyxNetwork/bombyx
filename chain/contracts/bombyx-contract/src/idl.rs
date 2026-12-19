//! Contract IDL (`docs/specs/contract-idl.md`): description types and compile-time JSON generation.
//!
//! Contracts usually do not use this module directly but write [`instructions!`](crate::instructions): the macro translates the
//! declarations into an [`Idl`], which the const fns here validate and serialize to canonical JSON at compile time, written to the wasm custom section [`SECTION`].
//! All functions are const fns; a validation failure `panic!`s, which surfaces as a compile error during constant evaluation.

use crate::MAX_EVENT_DATA;

/// Name of the wasm custom section.
pub const SECTION: &str = "bombyx.idl";
/// Maximum IDL JSON length.
pub const MAX_LEN: usize = 16 * 1024;
/// Format version (JSON key `bombyx_idl`).
pub const VERSION: u32 = 2;
/// Maximum name length.
pub const MAX_NAME: usize = 64;
/// Maximum N for `bytes(N)` and `array(N)`.
pub const MAX_BYTES: usize = 255;
pub const MAX_ARRAY: usize = 1024;
/// Maximum event name length (= topic length).
pub const TOPIC_LEN: usize = 8;

/// Field type (see the IDL specification for encodings).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ty {
    U8,
    U16,
    U32,
    U64,
    Bool,
    Id,
    /// `len:u8 ‖ bytes`, len ≤ N.
    Bytes(usize),
    /// N raw bytes.
    Array(usize),
}

impl Ty {
    /// Encoded length of a fixed-size type; `bytes(N)` is variable-length and returns `None`.
    pub const fn fixed_len(self) -> Option<usize> {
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

pub struct Field {
    pub name: &'static str,
    pub ty: Ty,
}

pub struct AccountSpec {
    pub name: &'static str,
    pub writable: bool,
    pub signer: bool,
}

impl AccountSpec {
    /// Builds from the annotations passed by the macro (`mut` / `signer`); unknown or duplicate annotations are a compile error.
    pub const fn new(name: &'static str, flags: &[&str]) -> Self {
        let (mut writable, mut signer) = (false, false);
        let mut i = 0;
        while i < flags.len() {
            if eq(flags[i], "mut") && !writable {
                writable = true;
            } else if eq(flags[i], "signer") && !signer {
                signer = true;
            } else {
                panic!("account flag must be `mut` or `signer`, each at most once");
            }
            i += 1;
        }
        Self { name, writable, signer }
    }

    /// Check bits: 1 = writable, 2 = signer ([`check_accounts`]).
    pub const fn bits(&self) -> u8 {
        (self.writable as u8) | ((self.signer as u8) << 1)
    }
}

/// Called by macro-generated dispatch code: requires account count ≥ `req.len()` (otherwise `BAD_INSTRUCTION`), then checks
/// each account's annotations in order (writable → `NOT_WRITABLE`, signer → `MISSING_SIGNER`). Not inlined: each instruction costs only one extra call.
#[doc(hidden)]
#[inline(never)]
pub fn check_accounts(ctx: &crate::Ctx, req: &[u8]) -> crate::Result {
    crate::require!(req.len() <= usize::from(ctx.account_count()), crate::Error::BAD_INSTRUCTION);
    for (i, &r) in req.iter().enumerate() {
        let a = crate::Acc(i as u8);
        if r & 1 != 0 {
            a.expect_writable()?;
        }
        if r & 2 != 0 {
            crate::require!(a.is_signer(), crate::Error::MISSING_SIGNER);
        }
    }
    Ok(())
}

pub struct InstructionSpec {
    pub tag: u8,
    pub name: &'static str,
    pub accounts: &'static [AccountSpec],
    pub args: &'static [Field],
}

/// Account data layout from `#[state]`.
#[derive(Clone, Copy)]
pub struct StateSpec {
    pub name: &'static str,
    pub tag: Option<u8>,
    pub trailing: bool,
    pub fields: &'static [Field],
}

pub struct EventSpec {
    pub name: &'static str,
    pub fields: &'static [Field],
}

pub struct ErrorSpec {
    pub name: &'static str,
    pub code: i32,
}

pub struct Idl {
    pub name: &'static str,
    pub version: &'static str,
    pub instructions: &'static [InstructionSpec],
    /// Candidate states, in order; the IDL keeps the first of each name.
    pub states: &'static [&'static [Option<StateSpec>]],
    pub events: &'static [EventSpec],
    pub errors: &'static [ErrorSpec],
}

/// Event topic: the ASCII name zero-padded to 8 bytes.
pub const fn topic(name: &str) -> [u8; TOPIC_LEN] {
    let b = name.as_bytes();
    assert!(b.len() <= TOPIC_LEN, "event name longer than 8 bytes");
    let mut t = [0u8; TOPIC_LEN];
    let mut i = 0;
    while i < b.len() {
        t[i] = b[i];
        i += 1;
    }
    t
}

/// JSON length after validation (panics if validation fails). The macro uses it to size the array.
pub const fn checked_len(idl: &Idl) -> usize {
    check(idl);
    let n = write(idl, &mut []);
    assert!(n <= MAX_LEN, "IDL longer than 16 KiB");
    n
}

/// Canonical JSON (`N` must equal [`checked_len`]).
pub const fn json<const N: usize>(idl: &Idl) -> [u8; N] {
    let mut out = [0u8; N];
    assert!(write(idl, &mut out) == N);
    out
}

const fn eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// `[A-Za-z_][A-Za-z0-9_]*`, 1..=64 bytes.
const fn ident(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > MAX_NAME || b[0].is_ascii_digit() {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if !(b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

/// Package name and version: `[A-Za-z0-9._+-]`, 1..=64 bytes.
const fn pkg(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > MAX_NAME {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if !(c.is_ascii_alphanumeric() || c == b'.' || c == b'_' || c == b'+' || c == b'-') {
            return false;
        }
        i += 1;
    }
    true
}

const fn check_ty(ty: Ty) {
    match ty {
        Ty::Bytes(n) => assert!(n >= 1 && n <= MAX_BYTES, "bytes(N) requires 1 <= N <= 255"),
        Ty::Array(n) => assert!(n >= 1 && n <= MAX_ARRAY, "array(N) requires 1 <= N <= 1024"),
        _ => {}
    }
}

const fn check(idl: &Idl) {
    assert!(pkg(idl.name) && pkg(idl.version), "package name/version must match [A-Za-z0-9._+-] (1 to 64 bytes)");
    let ix = idl.instructions;
    let mut i = 0;
    while i < ix.len() {
        assert!(ident(ix[i].name), "instruction name must match [A-Za-z_][A-Za-z0-9_]* (at most 64 bytes)");
        let mut j = 0;
        while j < i {
            assert!(ix[j].tag != ix[i].tag, "duplicate instruction tag");
            assert!(!eq(ix[j].name, ix[i].name), "duplicate instruction name");
            j += 1;
        }
        let (acc, args) = (ix[i].accounts, ix[i].args);
        let mut a = 0;
        while a < acc.len() + args.len() {
            let name = if a < acc.len() { acc[a].name } else { args[a - acc.len()].name };
            assert!(ident(name), "account/arg name must match [A-Za-z_][A-Za-z0-9_]* (at most 64 bytes)");
            if a >= acc.len() {
                check_ty(args[a - acc.len()].ty);
            }
            let mut b = 0;
            while b < a {
                let other = if b < acc.len() { acc[b].name } else { args[b - acc.len()].name };
                assert!(!eq(name, other), "duplicate account/arg name in an instruction");
                b += 1;
            }
            a += 1;
        }
        i += 1;
    }
    let mut i = 0;
    while i < idl.states.len() {
        let mut j = 0;
        while j < idl.states[i].len() {
            if let Some(st) = idl.states[i][j] {
                match earlier_state(idl, i, j, st.name) {
                    Some(prev) => assert!(same_state(&prev, &st), "two different states share a name"),
                    None => check_state(&st),
                }
            }
            j += 1;
        }
        i += 1;
    }
    let ev = idl.events;
    let mut i = 0;
    while i < ev.len() {
        assert!(ident(ev[i].name) && ev[i].name.len() <= TOPIC_LEN, "event name must be an identifier of at most 8 bytes");
        let mut j = 0;
        while j < i {
            assert!(!eq(ev[j].name, ev[i].name), "duplicate event name");
            j += 1;
        }
        let f = ev[i].fields;
        let mut total = 0;
        let mut a = 0;
        while a < f.len() {
            assert!(ident(f[a].name), "event field name must match [A-Za-z_][A-Za-z0-9_]* (at most 64 bytes)");
            check_ty(f[a].ty);
            match f[a].ty.fixed_len() {
                Some(n) => total += n,
                None => panic!("event fields must be fixed-size (bytes(N) is not allowed)"),
            }
            let mut b = 0;
            while b < a {
                assert!(!eq(f[a].name, f[b].name), "duplicate event field name");
                b += 1;
            }
            a += 1;
        }
        assert!(total <= MAX_EVENT_DATA, "event data longer than MAX_EVENT_DATA");
        i += 1;
    }
    let er = idl.errors;
    let mut i = 0;
    while i < er.len() {
        assert!(ident(er[i].name), "error name must match [A-Za-z_][A-Za-z0-9_]* (at most 64 bytes)");
        assert!(er[i].code >= crate::Error::CUSTOM_BASE, "custom error code below 100");
        let mut j = 0;
        while j < i {
            assert!(!eq(er[j].name, er[i].name), "duplicate error name");
            assert!(er[j].code != er[i].code, "duplicate error code");
            j += 1;
        }
        i += 1;
    }
}

const fn check_state(st: &StateSpec) {
    assert!(ident(st.name), "state name must match [A-Za-z_][A-Za-z0-9_]* (at most 64 bytes)");
    let f = st.fields;
    let mut a = 0;
    while a < f.len() {
        assert!(ident(f[a].name), "state field name must match [A-Za-z_][A-Za-z0-9_]* (at most 64 bytes)");
        check_ty(f[a].ty);
        let mut b = 0;
        while b < a {
            assert!(!eq(f[a].name, f[b].name), "duplicate state field name");
            b += 1;
        }
        a += 1;
    }
}

const fn same_state(a: &StateSpec, b: &StateSpec) -> bool {
    let tag = match (a.tag, b.tag) {
        (None, None) => true,
        (Some(x), Some(y)) => x == y,
        _ => false,
    };
    if !tag || a.trailing != b.trailing || a.fields.len() != b.fields.len() {
        return false;
    }
    let mut i = 0;
    while i < a.fields.len() {
        if !eq(a.fields[i].name, b.fields[i].name) || !same_ty(a.fields[i].ty, b.fields[i].ty) {
            return false;
        }
        i += 1;
    }
    true
}

const fn same_ty(a: Ty, b: Ty) -> bool {
    match (a, b) {
        (Ty::Bytes(x), Ty::Bytes(y)) | (Ty::Array(x), Ty::Array(y)) => x == y,
        (Ty::U8, Ty::U8) | (Ty::U16, Ty::U16) | (Ty::U32, Ty::U32) | (Ty::U64, Ty::U64) | (Ty::Bool, Ty::Bool) | (Ty::Id, Ty::Id) => true,
        _ => false,
    }
}

/// The first state named `name` before position (`i`, `j`).
const fn earlier_state(idl: &Idl, i: usize, j: usize, name: &str) -> Option<StateSpec> {
    let mut a = 0;
    while a <= i {
        let g = idl.states[a];
        let end = if a == i { j } else { g.len() };
        let mut b = 0;
        while b < end {
            if let Some(st) = g[b] {
                if eq(st.name, name) {
                    return Some(st);
                }
            }
            b += 1;
        }
        a += 1;
    }
    None
}

struct W<'a> {
    buf: &'a mut [u8],
    n: usize,
}

impl W<'_> {
    const fn b(&mut self, s: &[u8]) {
        let mut i = 0;
        while i < s.len() {
            if self.n < self.buf.len() {
                self.buf[self.n] = s[i];
            }
            self.n += 1;
            i += 1;
        }
    }

    const fn s(&mut self, s: &str) {
        self.b(s.as_bytes());
    }

    /// `"s"`. Names are already validated to use characters that need no escaping.
    const fn q(&mut self, s: &str) {
        self.b(b"\"");
        self.s(s);
        self.b(b"\"");
    }

    const fn num(&mut self, v: u64) {
        let mut d = [0u8; 20];
        let mut k = d.len();
        let mut x = v;
        loop {
            k -= 1;
            d[k] = b'0' + (x % 10) as u8;
            x /= 10;
            if x == 0 {
                break;
            }
        }
        while k < d.len() {
            self.b(&[d[k]]);
            k += 1;
        }
    }

    const fn boolean(&mut self, v: bool) {
        self.s(if v { "true" } else { "false" });
    }

    const fn sep(&mut self, i: usize) {
        if i > 0 {
            self.b(b",");
        }
    }

    const fn ty(&mut self, t: Ty) {
        match t {
            Ty::U8 => self.q("u8"),
            Ty::U16 => self.q("u16"),
            Ty::U32 => self.q("u32"),
            Ty::U64 => self.q("u64"),
            Ty::Bool => self.q("bool"),
            Ty::Id => self.q("id"),
            Ty::Bytes(n) => {
                self.s("\"bytes(");
                self.num(n as u64);
                self.s(")\"");
            }
            Ty::Array(n) => {
                self.s("\"array(");
                self.num(n as u64);
                self.s(")\"");
            }
        }
    }

    const fn fields(&mut self, f: &[Field]) {
        self.b(b"[");
        let mut i = 0;
        while i < f.len() {
            self.sep(i);
            self.s("{\"name\":");
            self.q(f[i].name);
            self.s(",\"type\":");
            self.ty(f[i].ty);
            self.b(b"}");
            i += 1;
        }
        self.b(b"]");
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Writes into `out` (anything that does not fit is dropped) and returns the full length.
const fn write(idl: &Idl, out: &mut [u8]) -> usize {
    let mut w = W { buf: out, n: 0 };
    w.s("{\"bombyx_idl\":");
    w.num(VERSION as u64);
    w.s(",\"name\":");
    w.q(idl.name);
    w.s(",\"version\":");
    w.q(idl.version);
    w.s(",\"instructions\":[");
    let ix = idl.instructions;
    let mut i = 0;
    while i < ix.len() {
        w.sep(i);
        w.s("{\"tag\":");
        w.num(ix[i].tag as u64);
        w.s(",\"name\":");
        w.q(ix[i].name);
        w.s(",\"accounts\":[");
        let acc = ix[i].accounts;
        let mut a = 0;
        while a < acc.len() {
            w.sep(a);
            w.s("{\"name\":");
            w.q(acc[a].name);
            w.s(",\"writable\":");
            w.boolean(acc[a].writable);
            w.s(",\"signer\":");
            w.boolean(acc[a].signer);
            w.b(b"}");
            a += 1;
        }
        w.s("],\"args\":");
        w.fields(ix[i].args);
        w.b(b"}");
        i += 1;
    }
    w.s("],\"accounts\":[");
    let mut n = 0;
    let mut i = 0;
    while i < idl.states.len() {
        let mut j = 0;
        while j < idl.states[i].len() {
            if let Some(st) = idl.states[i][j] {
                if earlier_state(idl, i, j, st.name).is_none() {
                    w.sep(n);
                    w.s("{\"name\":");
                    w.q(st.name);
                    w.s(",\"tag\":");
                    match st.tag {
                        Some(t) => w.num(t as u64),
                        None => w.s("null"),
                    }
                    w.s(",\"trailing\":");
                    w.boolean(st.trailing);
                    w.s(",\"fields\":");
                    w.fields(st.fields);
                    w.b(b"}");
                    n += 1;
                }
            }
            j += 1;
        }
        i += 1;
    }
    w.s("],\"events\":[");
    let ev = idl.events;
    let mut i = 0;
    while i < ev.len() {
        w.sep(i);
        w.s("{\"name\":");
        w.q(ev[i].name);
        w.s(",\"topic\":\"");
        let t = topic(ev[i].name);
        let mut k = 0;
        while k < t.len() {
            w.b(&[HEX[(t[k] >> 4) as usize], HEX[(t[k] & 15) as usize]]);
            k += 1;
        }
        w.s("\",\"fields\":");
        w.fields(ev[i].fields);
        w.b(b"}");
        i += 1;
    }
    w.s("],\"errors\":[");
    let er = idl.errors;
    let mut i = 0;
    while i < er.len() {
        w.sep(i);
        w.s("{\"name\":");
        w.q(er[i].name);
        w.s(",\"code\":");
        w.num(er[i].code as u64);
        w.b(b"}");
        i += 1;
    }
    w.s("]}");
    w.n
}

/// IDL type token → [`Ty`].
#[doc(hidden)]
#[macro_export]
macro_rules! __bx_ty {
    (u8) => { $crate::idl::Ty::U8 };
    (u16) => { $crate::idl::Ty::U16 };
    (u32) => { $crate::idl::Ty::U32 };
    (u64) => { $crate::idl::Ty::U64 };
    (bool) => { $crate::idl::Ty::Bool };
    (id) => { $crate::idl::Ty::Id };
    (bytes($n:literal)) => { $crate::idl::Ty::Bytes($n) };
    (array($n:literal)) => { $crate::idl::Ty::Array($n) };
    ($($t:tt)*) => { ::core::compile_error!(::core::concat!("unknown IDL type `", ::core::stringify!($($t)*), "`; expected u8 u16 u32 u64 bool id bytes(N) array(N)")) };
}

/// Decodes one argument from a [`Reader`](crate::Reader) (`return Err` on failure).
#[doc(hidden)]
#[macro_export]
macro_rules! __bx_read {
    ($r:ident, u8) => { $r.u8()? };
    ($r:ident, u16) => { $r.u16()? };
    ($r:ident, u32) => { $r.u32()? };
    ($r:ident, u64) => { $r.u64()? };
    ($r:ident, bool) => { $r.bool()? };
    ($r:ident, id) => { $r.id()? };
    ($r:ident, bytes($n:literal)) => { $r.short_bytes($n)? };
    ($r:ident, array($n:literal)) => { $r.array::<$n>()? };
    ($r:ident, $($t:tt)*) => { $crate::__bx_ty!($($t)*) };
}

/// Parameter type of an event field.
#[doc(hidden)]
#[macro_export]
macro_rules! __bx_ev_ty {
    (u8) => { u8 };
    (u16) => { u16 };
    (u32) => { u32 };
    (u64) => { u64 };
    (bool) => { bool };
    (id) => { &$crate::Id };
    (array($n:literal)) => { &[u8; $n] };
    ($($t:tt)*) => { ::core::compile_error!(::core::concat!("event fields must be fixed-size; got `", ::core::stringify!($($t)*), "`")) };
}

/// Event field encoding (one `&[u8]` part).
#[doc(hidden)]
#[macro_export]
macro_rules! __bx_ev_enc {
    (u8, $v:ident) => { &[$v] };
    (bool, $v:ident) => { &[$v as u8] };
    (id, $v:ident) => { $v };
    (array($n:literal), $v:ident) => { $v };
    ($t:ident, $v:ident) => { &$v.to_le_bytes() };
}
