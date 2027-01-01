use std::collections::HashSet;
use std::path::{Path, PathBuf};

use bombyx_crypto::{Address, Keypair, SEED_LEN};
use bombyx_primitives::Amount;
use bombyx_tx::{ChainId, OutPoint, Transaction, TxOut, build_signed_transfer};
use zeroize::Zeroizing;

use crate::hd::{MasterSeed, NetClass};
use crate::keystore::{Keystore, looks_like_keystore};
use crate::rpc::{Rpc, addresses_used, select, spendable};
use crate::{Result, address_of, canonical};

pub const ENV_PASSWORD: &str = "BOMBYX_WALLET_PASSWORD";
pub const ENV_PASSWORD_FILE: &str = "BOMBYX_WALLET_PASSWORD_FILE";
const MAX_KEY_FILE: u64 = 4096;
pub const DEFAULT_GAP: u32 = 20;
pub const FEE_PER_BYTE: u64 = 2;

pub fn password(prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(v) = std::env::var(ENV_PASSWORD) {
        return Ok(Zeroizing::new(v));
    }
    if let Ok(f) = std::env::var(ENV_PASSWORD_FILE) {
        let s = Zeroizing::new(crate::read_file(Path::new(&f))?);
        return Ok(Zeroizing::new(s.lines().next().unwrap_or("").to_string()));
    }
    rpassword::prompt_password(prompt).map(Zeroizing::new).map_err(|e| format!("read password: {e}"))
}

pub fn new_password(prompt: &str) -> Result<Zeroizing<String>> {
    if std::env::var(ENV_PASSWORD).is_ok() || std::env::var(ENV_PASSWORD_FILE).is_ok() {
        return password(prompt);
    }
    let a = password(prompt)?;
    let b = password("repeat password: ")?;
    if *a != *b {
        return Err("passwords do not match".into());
    }
    Ok(a)
}

pub fn split_spec(p: &Path) -> Result<(PathBuf, Option<u32>)> {
    if p.exists() {
        return Ok((p.to_path_buf(), None));
    }
    let s = p.to_string_lossy();
    if let Some((file, idx)) = s.rsplit_once(':')
        && let Ok(i) = idx.parse::<u32>()
        && Path::new(file).exists()
    {
        return Ok((PathBuf::from(file), Some(i)));
    }
    Err(format!("key file {} not found", p.display()))
}

fn read_small(p: &Path) -> Result<Zeroizing<String>> {
    let len = std::fs::metadata(p).map_err(|e| format!("read {}: {e}", p.display()))?.len();
    if len > MAX_KEY_FILE {
        return Err(format!("{} is too large for a key file", p.display()));
    }
    Ok(Zeroizing::new(crate::read_file(p)?))
}

pub fn load_key(spec: &Path) -> Result<Keypair> {
    load_key_with(spec, password)
}

pub fn load_key_with(spec: &Path, pw: impl FnOnce(&str) -> Result<Zeroizing<String>>) -> Result<Keypair> {
    key_source_with(spec, pw).map(|k| k())
}

pub type KeySource = std::sync::Arc<dyn Fn() -> Keypair + Send + Sync>;

pub fn key_source(spec: &Path) -> Result<KeySource> {
    key_source_with(spec, password)
}

fn key_source_with(spec: &Path, pw: impl FnOnce(&str) -> Result<Zeroizing<String>>) -> Result<KeySource> {
    let (p, index) = split_spec(spec)?;
    let s = read_small(&p)?;
    if looks_like_keystore(&s) {
        let ks = Keystore::from_json(&s)?;
        let pw = pw(&format!("password for {}: ", p.display()))?;
        let (seed, net, i) = (ks.unlock(&pw)?.seed, ks.net, index.unwrap_or(0));
        return Ok(std::sync::Arc::new(move || seed.keypair(net, 0, i)));
    }
    if index.is_some() {
        return Err(format!("{} is a raw seed file; it has no derivation index", p.display()));
    }
    let b = Zeroizing::new(hex::decode(s.trim()).map_err(|e| format!("key hex: {e}"))?);
    let seed: Zeroizing<[u8; SEED_LEN]> =
        Zeroizing::new(b.as_slice().try_into().map_err(|_| "key must be 32 bytes".to_string())?);
    Ok(std::sync::Arc::new(move || Keypair::from_seed(&seed)))
}

pub struct Slot {
    pub index: u32,
    pub key: Keypair,
    pub address: Address,
}

pub fn slot(seed: &MasterSeed, net: NetClass, index: u32) -> Slot {
    let key = seed.keypair(net, 0, index);
    let address = address_of(&key);
    Slot { index, key, address }
}

pub struct Scan {
    pub slots: Vec<Slot>,
    pub coins: Vec<(usize, OutPoint, TxOut)>,
    pub next_index: u32,
}

impl Scan {
    pub fn total(&self) -> Result<Amount> {
        self.coins.iter().try_fold(Amount::ZERO, |a, (_, _, o)| a.checked_add(o.value).map_err(|e| e.to_string()))
    }
}

pub fn scan_with(
    seed: &MasterSeed,
    net: NetClass,
    next_index: u32,
    gap: u32,
    mut used: impl FnMut(&[Address]) -> Result<Vec<bool>>,
    mut coins: impl FnMut(Address) -> Result<Vec<(OutPoint, TxOut)>>,
) -> Result<Scan> {
    const BATCH: u32 = 256;
    let mut slots = Vec::new();
    let mut found = Vec::new();
    let mut new_next = next_index;
    let mut empty_run = 0u32;
    let mut i = 0u32;
    while i < next_index || empty_run < gap {
        let want = next_index.saturating_sub(i).max(gap.saturating_sub(empty_run)).clamp(1, BATCH);
        let batch: Vec<Slot> = (0..want).map(|k| i.checked_add(k).ok_or_else(|| "index overflow".to_string()).map(|j| slot(seed, net, j))).collect::<Result<_>>()?;
        let flags = used(&batch.iter().map(|s| s.address).collect::<Vec<_>>())?;
        if flags.len() != batch.len() {
            return Err(format!("addressesused: {} answers for {} addresses", flags.len(), batch.len()));
        }
        for (s, u) in batch.into_iter().zip(flags) {
            if !(i < next_index || empty_run < gap) {
                break;
            }
            if u {
                empty_run = 0;
                new_next = new_next.max(i.checked_add(1).ok_or("index overflow")?);
                let k = slots.len();
                found.extend(coins(s.address)?.into_iter().map(|(op, o)| (k, op, o)));
            } else if i >= next_index {
                empty_run = empty_run.saturating_add(1);
            }
            slots.push(s);
            i = i.checked_add(1).ok_or("index overflow")?;
        }
    }
    found.sort_by_key(|(_, _, o)| std::cmp::Reverse(o.value));
    Ok(Scan { slots, coins: found, next_index: new_next })
}

pub fn scan(rpc: &Rpc, seed: &MasterSeed, net: NetClass, next_index: u32, gap: u32) -> Result<Scan> {
    scan_with(seed, net, next_index, gap, |a| addresses_used(rpc, a), |a| spendable(rpc, a))
}

pub fn build_payment(
    chain: &ChainId,
    coins: &[(OutPoint, TxOut, &Keypair)],
    registered: &HashSet<Address>,
    to: Address,
    amount: Amount,
    fee: Option<Amount>,
    change: Address,
) -> Result<(Transaction, Amount)> {
    build_payment_many(chain, coins, registered, &[(to, amount)], fee, change)
}

pub fn build_payment_many(
    chain: &ChainId,
    coins: &[(OutPoint, TxOut, &Keypair)],
    registered: &HashSet<Address>,
    pays: &[(Address, Amount)],
    fee: Option<Amount>,
    change: Address,
) -> Result<(Transaction, Amount)> {
    if pays.is_empty() {
        return Err("payment has no recipients".into());
    }
    let amount = pays.iter().try_fold(Amount::ZERO, |a, (_, v)| a.checked_add(*v)).map_err(|e| e.to_string())?;
    let plain: Vec<(OutPoint, TxOut)> = coins.iter().map(|(op, o, _)| (*op, o.clone())).collect();
    let build = |fee: Amount| -> Result<Transaction> {
        let need = amount.checked_add(fee).map_err(|e| e.to_string())?;
        let (picked, total) = select(&plain, need)?;
        let spends: Vec<_> = coins[..picked.len()].iter().map(|(op, o, k)| (*op, o.clone(), *k)).collect();
        let mut outs: Vec<TxOut> = pays.iter().map(|(a, v)| TxOut::pay(*v, *a)).collect();
        let rest = total.checked_sub(need).map_err(|e| e.to_string())?;
        if rest > Amount::ZERO {
            outs.push(TxOut::pay(rest, change));
        }
        build_signed_transfer(chain, &spends, outs).map(|tx| canonical(tx, registered)).map_err(|e| e.to_string())
    };
    if let Some(f) = fee {
        return Ok((build(f)?, f));
    }
    let mut f = Amount::ZERO;
    for _ in 0..4 {
        let tx = build(f)?;
        let size = u64::try_from(tx.encode().len()).map_err(|_| "tx size")?;
        let want = Amount::from_atoms(size.checked_mul(FEE_PER_BYTE).ok_or("fee overflow")?).map_err(|e| e.to_string())?;
        if want <= f {
            return Ok((tx, f));
        }
        f = want;
    }
    Err("fee did not converge".into())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::keystore::KDF_MIN;
    use bombyx_primitives::Hash48;

    fn amt(a: u64) -> Amount {
        Amount::from_atoms(a).unwrap()
    }
    fn op(i: u8) -> OutPoint {
        OutPoint { txid: Hash48([i; 48]), index: 0 }
    }

    #[test]
    fn scan_respects_next_index_and_gap() {
        let seed = MasterSeed::from_entropy(&[3; 32], "");
        let net = NetClass::Dev;
        let at = |i: u32| slot(&seed, net, i).address;
        let (funded2, spent5, funded9) = (at(2), at(5), at(9));
        let coins = |a: Address| -> Result<Vec<(OutPoint, TxOut)>> {
            Ok(if a == funded2 { vec![(op(1), TxOut::pay(amt(5), a))] } else if a == funded9 { vec![(op(2), TxOut::pay(amt(7), a))] } else { vec![] })
        };
        let batches = std::cell::RefCell::new(Vec::new());
        let used = |l: &[Address]| -> Result<Vec<bool>> {
            batches.borrow_mut().push(l.len());
            Ok(l.iter().map(|a| [funded2, spent5, funded9].contains(a)).collect())
        };
        let s = scan_with(&seed, net, 0, 4, used, coins).unwrap();
        assert_eq!((s.slots.len(), s.next_index), (14, 10));
        assert_eq!(s.total().unwrap(), amt(12));
        assert_eq!(s.slots[s.coins[0].0].index, 9, "sorted by value, descending");
        assert!(batches.borrow().iter().all(|&n| (1..=256).contains(&n)));
        let s = scan_with(&seed, net, 0, 3, used, coins).unwrap();
        assert_eq!((s.slots.len(), s.next_index, s.total().unwrap()), (9, 6, amt(5)));
        batches.borrow_mut().clear();
        let s = scan_with(&seed, net, 300, 2, used, coins).unwrap();
        assert_eq!((s.slots.len(), s.next_index), (302, 300));
        assert_eq!(batches.borrow().iter().sum::<usize>(), 302);
        assert!(batches.borrow().iter().all(|&n| n <= 256));
        assert!(scan_with(&seed, net, 0, 2, |_| Ok(vec![true]), coins).is_err());
    }

    #[test]
    fn payment_spends_from_several_keys_with_change() {
        let chain = ChainId::from_network("bombyx-devnet");
        let seed = MasterSeed::from_entropy(&[4; 32], "");
        let (a, b, c) = (slot(&seed, NetClass::Dev, 0), slot(&seed, NetClass::Dev, 1), slot(&seed, NetClass::Dev, 2));
        let m = 1_000_000;
        let coins = vec![(op(1), TxOut::pay(amt(600 * m), a.address), &a.key), (op(2), TxOut::pay(amt(500 * m), b.address), &b.key)];
        let to = slot(&seed, NetClass::Dev, 9).address;
        let (tx, fee) = build_payment(&chain, &coins, &HashSet::new(), to, amt(700 * m), Some(amt(30)), c.address).unwrap();
        assert_eq!(fee, amt(30));
        let Transaction::Transfer { inputs, outputs } = &tx else { panic!() };
        assert_eq!(inputs.len(), 2);
        assert_eq!(outputs, &vec![TxOut::pay(amt(700 * m), to), TxOut::pay(amt(400 * m - 30), c.address)]);
        let (tx, _) = build_payment(&chain, &coins, &HashSet::new(), to, amt(m), Some(amt(30)), c.address).unwrap();
        let Transaction::Transfer { inputs, .. } = &tx else { panic!() };
        assert_eq!((inputs.len(), inputs[0].prev), (1, op(1)));
        let (tx, fee) = build_payment(&chain, &coins, &HashSet::new(), to, amt(100 * m), None, c.address).unwrap();
        assert_eq!(fee.atoms(), 2 * tx.encode().len() as u64);
        assert!(build_payment(&chain, &coins, &HashSet::new(), to, amt(1_100 * m), Some(amt(1)), c.address).is_err());
        let reg = HashSet::from([b.address]);
        let (tx, _) = build_payment(&chain, &coins, &reg, to, amt(700 * m), Some(amt(30)), c.address).unwrap();
        let forms: Vec<bool> = tx.signed_inputs().iter().map(|i| i.witness.is_reference()).collect();
        assert_eq!(forms, [false, true]);
    }

    #[test]
    fn key_spec_resolution() {
        let dir = std::env::temp_dir().join(format!("bombyx-spec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let raw = dir.join("raw.key");
        crate::write_secret(&raw, &hex::encode([5u8; 32])).unwrap();
        assert_eq!(load_key(&raw).unwrap().public_key(), Keypair::from_seed(&[5; 32]).public_key());
        assert!(load_key(Path::new(&format!("{}:1", raw.display()))).err().unwrap().contains("no derivation index"));

        let ks = dir.join("w.json");
        Keystore::create(NetClass::Dev, &[6; 32], "", "pw", KDF_MIN).unwrap().save_new(&ks).unwrap();
        let seed = MasterSeed::from_entropy(&[6; 32], "");
        let pw = |p: &'static str| move |_: &str| Ok(Zeroizing::new(p.to_string()));
        assert_eq!(load_key_with(&ks, pw("pw")).unwrap().public_key(), seed.keypair(NetClass::Dev, 0, 0).public_key());
        let k3 = load_key_with(Path::new(&format!("{}:3", ks.display())), pw("pw")).unwrap();
        assert_eq!(k3.public_key(), seed.keypair(NetClass::Dev, 0, 3).public_key());
        assert!(load_key_with(&ks, pw("bad")).is_err());
        assert!(split_spec(Path::new(&format!("{}:x", ks.display()))).is_err());
        assert!(split_spec(&dir.join("missing:1")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
