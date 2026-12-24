pub mod account;
pub mod contract;
pub mod action;
pub mod auth;
pub mod authorize;
pub mod hd;
pub mod idl;
pub mod keystore;
pub mod multisig;
pub mod http;
pub mod open;
pub mod rpc;
pub mod service;
pub mod signer;
pub mod vote_keystore;

use std::path::Path;

use bombyx_crypto::{Address, Keypair, NetClass, SpendPolicy};
use bombyx_primitives::{ATOMS_PER_BOMX, Amount, Hash32, Hash48};
use bombyx_tx::TxOut;
use bombyx_tx::codec::{Reader, Writer};

pub type Result<T> = std::result::Result<T, String>;

pub use account::load_key;

pub fn address_of(k: &Keypair) -> Address {
    SpendPolicy::MlDsa65(k.public_key().clone()).address()
}

pub fn parse_address_hex(s: &str) -> Result<Address> {
    Ok(Address(parse_id(s)?))
}

pub fn parse_user_address(s: &str, net: NetClass) -> Result<Address> {
    let (got, a) = parse_user_address_any(s)?;
    match got {
        Some(g) if g != net => Err(format!("address is for the {} network, expected {} ({}1…)", g.name(), net.name(), net.hrp())),
        None if net == NetClass::Main => Err(format!("give the address as {}1… text; hex addresses are not accepted on mainnet", net.hrp())),
        _ => Ok(a),
    }
}

pub fn parse_user_address_any(s: &str) -> Result<(Option<NetClass>, Address)> {
    let s = s.trim();
    if s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Ok((None, parse_address_hex(s)?));
    }
    Address::from_text(s).map(|(n, a)| (Some(n), a))
}

pub fn parse_bomx(s: &str) -> Result<Amount> {
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if int.is_empty() && frac.is_empty() || frac.len() > 8 || !(int.chars().chain(frac.chars())).all(|c| c.is_ascii_digit()) {
        return Err(format!("invalid amount {s:?}"));
    }
    let i: u64 = if int.is_empty() { 0 } else { int.parse().map_err(|_| format!("invalid amount {s:?}"))? };
    let f: u64 = format!("{frac:0<8}").parse().map_err(|_| format!("invalid amount {s:?}"))?;
    let atoms = i.checked_mul(ATOMS_PER_BOMX).and_then(|v| v.checked_add(f)).ok_or("amount overflow")?;
    Amount::from_atoms(atoms).map_err(|e| e.to_string())
}

pub fn atoms(v: u64) -> Result<Amount> {
    Amount::from_atoms(v).map_err(|e| e.to_string())
}

pub fn push_pay(out: &mut Vec<TxOut>, v: Amount, a: Address) {
    if v > Amount::ZERO {
        out.push(TxOut::pay(v, a));
    }
}

pub fn parse_hash(s: &str) -> Result<Hash48> {
    let b = hex::decode(s.trim()).map_err(|e| format!("hex: {e}"))?;
    Ok(Hash48(b.try_into().map_err(|_| "expected 48 bytes (96 hex chars)".to_string())?))
}

pub fn parse_id(s: &str) -> Result<Hash32> {
    let b = hex::decode(s.trim()).map_err(|e| format!("hex: {e}"))?;
    Ok(Hash32(b.try_into().map_err(|_| "expected 32 bytes (64 hex chars)".to_string())?))
}

pub fn hex_bytes(s: &str) -> Result<Vec<u8>> {
    hex::decode(s.trim()).map_err(|e| format!("hex: {e}"))
}

pub fn txout_bytes(o: &TxOut) -> Vec<u8> {
    let mut w = Writer::new();
    o.write(&mut w);
    w.into_bytes()
}

pub fn txout_from(b: &[u8]) -> Result<TxOut> {
    let mut r = Reader::new(b);
    let o = TxOut::read(&mut r).map_err(|e| e.to_string())?;
    r.finish().map_err(|e| e.to_string())?;
    Ok(o)
}

pub fn canonical(mut tx: bombyx_tx::Transaction, registered: &std::collections::HashSet<Address>) -> bombyx_tx::Transaction {
    let Ok(()) = bombyx_tx::canonicalize(std::slice::from_mut(&mut tx), |a| Ok::<_, std::convert::Infallible>(registered.contains(a)));
    tx
}

pub fn read_file(p: &Path) -> Result<String> {
    std::fs::read_to_string(p).map_err(|e| format!("read {}: {e}", p.display()))
}

pub fn write_new(p: &Path, s: &str) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(p)
        .map_err(|e| format!("create {}: {e}", p.display()))?;
    f.write_all(s.as_bytes()).map_err(|e| e.to_string())
}

pub fn write_secret(p: &Path, s: &str) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(p).map_err(|e| format!("create {}: {e}", p.display()))?;
    f.write_all(s.as_bytes()).map_err(|e| e.to_string())
}


#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_bomx_integer_only() {
        assert_eq!(parse_bomx("1.5").unwrap().atoms(), 150_000_000);
        assert_eq!(parse_bomx("0.00000001").unwrap().atoms(), 1);
        assert_eq!(parse_bomx("10").unwrap().atoms(), 1_000_000_000);
        assert_eq!(parse_bomx(".5").unwrap().atoms(), 50_000_000);
        for bad in ["", ".", "1.000000001", "-1", "1e3", "abc", "1.2.3"] {
            assert!(parse_bomx(bad).is_err(), "{bad}");
        }
    }
}
