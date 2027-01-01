use bombyx_crypto::{Address, Keypair, MAX_KEYS, NetClass, PublicKey, Signature, SpendPolicy, Threshold, multisig_commitment};
use bombyx_primitives::{Amount, Hash48};
use bombyx_tx::{
    ChainId, Lock, OutPoint, Transaction, TxIn, TxOut, cosign, placeholder_threshold_witness, sighash,
};
use serde_json::{Value, json};

use crate::account::FEE_PER_BYTE;
use crate::rpc::select;
use crate::{Result, hex_bytes, txout_bytes, txout_from};

pub const POLICY_FORMAT: &str = "bombyx-multisig/1";
pub const DRAFT_FORMAT: &str = "bombyx-multisig-draft/1";

fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k).and_then(Value::as_str).ok_or_else(|| format!("{k} must be a string"))
}

fn format_is(v: &Value, want: &str) -> Result<()> {
    if s(v, "format")? != want {
        return Err(format!("not a {want} file"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub threshold: Threshold,
    pub net: NetClass,
}

impl Policy {
    pub fn new(m: u8, keys: Vec<PublicKey>, net: NetClass) -> Result<Self> {
        Ok(Self { threshold: Threshold::new(m, keys).map_err(|e| e.to_string())?, net })
    }

    pub fn create(m: u8, commitments: &[Hash48], keys: Vec<PublicKey>, net: NetClass) -> Result<Self> {
        check_commitments(commitments)?;
        let policy = Self::new(m, keys, net)?;
        let keys = policy.threshold.keys();
        if keys.len() != commitments.len() {
            return Err(format!("{} commitments but {} public keys", commitments.len(), keys.len()));
        }
        for k in keys {
            let c = multisig_commitment(k);
            if !commitments.contains(&c) {
                return Err(format!("a public key does not match any commitment (its commitment is {c})"));
            }
        }
        Ok(policy)
    }

    pub fn spend_policy(&self) -> SpendPolicy {
        SpendPolicy::Threshold(self.threshold.clone())
    }

    pub fn address(&self) -> Address {
        self.spend_policy().address()
    }

    pub fn to_json(&self) -> String {
        let keys: Vec<String> = self.threshold.keys().iter().map(|k| hex::encode(k.as_bytes())).collect();
        let v = json!({
            "format": POLICY_FORMAT,
            "network": self.net.name(),
            "m": self.threshold.m(),
            "n": keys.len(),
            "keys": keys,
            "address": self.address().to_text(self.net),
        });
        format!("{v:#}\n")
    }

    pub fn from_json(text: &str, net: NetClass) -> Result<Self> {
        let v: Value = serde_json::from_str(text).map_err(|e| format!("policy file: {e}"))?;
        format_is(&v, POLICY_FORMAT)?;
        if s(&v, "network")? != net.name() {
            return Err(format!("policy is for the {} network, expected {}", s(&v, "network")?, net.name()));
        }
        let m = v.get("m").and_then(Value::as_u64).and_then(|m| u8::try_from(m).ok()).ok_or("m must be a small integer")?;
        let keys = v
            .get("keys")
            .and_then(Value::as_array)
            .ok_or("keys must be an array")?
            .iter()
            .map(|k| parse_public_key(k.as_str().ok_or("keys must be hex strings")?))
            .collect::<Result<Vec<_>>>()?;
        let p = Self::new(m, keys, net)?;
        if Address::from_text_for(s(&v, "address")?, net)? != p.address() {
            return Err("policy file address does not match its keys".into());
        }
        Ok(p)
    }
}

pub fn check_commitments(commitments: &[Hash48]) -> Result<()> {
    if !(2..=MAX_KEYS).contains(&commitments.len()) {
        return Err(format!("a multisig needs 2 to {MAX_KEYS} commitments, got {}", commitments.len()));
    }
    if commitments.iter().enumerate().any(|(i, c)| commitments[..i].contains(c)) {
        return Err("duplicate commitment".into());
    }
    Ok(())
}

pub fn reveal(key: &PublicKey, commitments: &[Hash48]) -> Result<String> {
    check_commitments(commitments)?;
    if !commitments.contains(&multisig_commitment(key)) {
        return Err("this key's commitment is not in the list; public key not revealed".into());
    }
    Ok(hex::encode(key.as_bytes()))
}

pub fn parse_commitment(hex_text: &str) -> Result<Hash48> {
    let b = hex_bytes(hex_text)?;
    Ok(Hash48(b.try_into().map_err(|_| "a commitment is 48 bytes (96 hex digits)")?))
}

pub fn parse_public_key(hex_text: &str) -> Result<PublicKey> {
    PublicKey::from_bytes(&hex_bytes(hex_text)?).map_err(|e| e.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    pub policy: Policy,
    pub tx: Transaction,
    pub spent: Vec<TxOut>,
    pub sigs: Vec<Vec<(u8, Signature)>>,
}

impl Draft {
    pub fn payment(
        policy: &Policy,
        coins: &[(OutPoint, TxOut)],
        pays: &[(Address, Amount)],
        fee: Option<Amount>,
    ) -> Result<(Self, Amount)> {
        if pays.is_empty() {
            return Err("payment has no recipients".into());
        }
        let me = policy.address();
        if coins.iter().any(|(_, o)| o.lock.signer() != Some(me)) {
            return Err("every coin must belong to the multisig address".into());
        }
        let amount = pays.iter().try_fold(Amount::ZERO, |a, (_, v)| a.checked_add(*v)).map_err(|e| e.to_string())?;
        let witness = placeholder_threshold_witness(&policy.threshold).map_err(|e| e.to_string())?;
        let build = |fee: Amount| -> Result<Self> {
            let need = amount.checked_add(fee).map_err(|e| e.to_string())?;
            let (picked, total) = select(coins, need)?;
            let mut outputs: Vec<TxOut> = pays.iter().map(|(a, v)| TxOut::pay(*v, *a)).collect();
            let rest = total.checked_sub(need).map_err(|e| e.to_string())?;
            if rest > Amount::ZERO {
                outputs.push(TxOut::pay(rest, me));
            }
            let inputs = picked.iter().map(|(op, _)| TxIn { prev: *op, witness: witness.clone() }).collect();
            let spent: Vec<TxOut> = picked.into_iter().map(|(_, o)| o).collect();
            let sigs = vec![Vec::new(); spent.len()];
            Ok(Self { policy: policy.clone(), tx: Transaction::Transfer { inputs, outputs }, spent, sigs })
        };
        if let Some(f) = fee {
            return Ok((build(f)?, f));
        }
        let mut f = Amount::ZERO;
        for _ in 0..4 {
            let draft = build(f)?;
            let size = u64::try_from(draft.tx.encode().len()).map_err(|_| "tx size")?;
            let want = Amount::from_atoms(size.checked_mul(FEE_PER_BYTE).ok_or("fee overflow")?).map_err(|e| e.to_string())?;
            if want <= f {
                return Ok((draft, f));
            }
            f = want;
        }
        Err("fee did not converge".into())
    }

    pub fn check(&self) -> Result<()> {
        let Transaction::Transfer { inputs, .. } = &self.tx else {
            return Err("multisig drafts are plain transfers".into());
        };
        if inputs.len() != self.spent.len() || inputs.len() != self.sigs.len() || inputs.is_empty() {
            return Err("draft inputs, spent outputs and signature lists differ in length".into());
        }
        let (policy, me) = (self.policy.spend_policy(), self.policy.address());
        let n = self.policy.threshold.keys().len();
        for (i, ((inp, out), sigs)) in inputs.iter().zip(&self.spent).zip(&self.sigs).enumerate() {
            if inp.witness.policy.as_ref() != Some(&policy) || out.lock.signer() != Some(me) {
                return Err(format!("input {i} does not spend the multisig address"));
            }
            if sigs.windows(2).any(|w| w[0].0 >= w[1].0) || sigs.iter().any(|(k, _)| usize::from(*k) >= n) {
                return Err(format!("input {i}: signature indices must be increasing and below n"));
            }
        }
        for (i, o) in self.tx.outputs().iter().enumerate() {
            if !matches!(o.lock, Lock::Pay(_)) {
                return Err(format!("output {i}: multisig drafts only pay to plain addresses"));
            }
        }
        Ok(())
    }

    pub fn fee(&self) -> Result<Amount> {
        let ins = sum(self.spent.iter().map(|o| o.value))?;
        let outs = sum(self.tx.outputs().iter().map(|o| o.value))?;
        ins.checked_sub(outs).map_err(|_| "outputs exceed spent amounts".to_string())
    }

    pub fn summary(&self) -> Result<Vec<String>> {
        let me = self.policy.address();
        let mut lines = vec![format!(
            "spend from {}-of-{} multisig {}",
            self.policy.threshold.m(),
            self.policy.threshold.keys().len(),
            me.to_text(self.policy.net)
        )];
        for o in self.tx.outputs() {
            let Lock::Pay(to) = o.lock else {
                return Err("multisig drafts only pay to plain addresses".into());
            };
            let tag = if to == me { "  (change back to the multisig)" } else { "" };
            lines.push(format!("pay {} to {}{tag}", o.value, to.to_text(self.policy.net)));
        }
        lines.push(format!("fee {}", self.fee()?));
        Ok(lines)
    }

    pub fn sign(&mut self, chain: &ChainId, kp: &Keypair) -> Result<u8> {
        self.check()?;
        let mut idx = None;
        for i in 0..self.sigs.len() {
            let (k, sig) = cosign(chain, &self.tx, &self.spent, i, kp).map_err(|_| "this key is not a member of the multisig")?;
            insert(&mut self.sigs[i], k, sig);
            idx = Some(k);
        }
        idx.ok_or_else(|| "draft has no inputs".into())
    }

    pub fn merge(&mut self, other: &Draft) -> Result<()> {
        if other.policy != self.policy || other.tx.txid() != self.tx.txid() || other.spent != self.spent {
            return Err("drafts are for different transactions".into());
        }
        for (mine, theirs) in self.sigs.iter_mut().zip(&other.sigs) {
            for (k, sig) in theirs {
                insert(mine, *k, sig.clone());
            }
        }
        Ok(())
    }

    pub fn finalize(&self, chain: &ChainId) -> Result<Transaction> {
        self.check()?;
        let policy = self.policy.spend_policy();
        let m = usize::from(self.policy.threshold.m());
        let mut tx = self.tx.clone();
        for i in 0..self.sigs.len() {
            let digest = sighash(chain, &tx, &self.spent, i).map_err(|e| e.to_string())?;
            let keys = self.policy.threshold.keys();
            let valid: Vec<(u8, Signature)> = self.sigs[i]
                .iter()
                .filter(|(k, sig)| keys.get(usize::from(*k)).is_some_and(|pk| bombyx_crypto::mldsa::verify(pk, &digest, sig) == Ok(true)))
                .take(m)
                .cloned()
                .collect();
            if valid.len() < m {
                return Err(format!("input {i} has {} of {m} valid signatures", valid.len()));
            }
            if policy.authorizes_spend(&digest, &valid) != Ok(true) {
                return Err(format!("input {i}: witness does not authorize the spend"));
            }
            tx.signed_inputs_mut()[i].witness.sigs = valid;
        }
        Ok(tx)
    }

    pub fn to_json(&self, chain: &ChainId) -> String {
        let sigs: Vec<Value> = self
            .sigs
            .iter()
            .map(|xs| Value::Array(xs.iter().map(|(k, sig)| json!({ "index": k, "signature": hex::encode(sig.as_bytes()) })).collect()))
            .collect();
        let v = json!({
            "format": DRAFT_FORMAT,
            "network": self.policy.net.name(),
            "chain_id": chain.0.to_string(),
            "policy": serde_json::from_str::<Value>(&self.policy.to_json()).unwrap_or(Value::Null),
            "tx": hex::encode(self.tx.encode()),
            "spent": self.spent.iter().map(|o| hex::encode(txout_bytes(o))).collect::<Vec<_>>(),
            "sigs": sigs,
        });
        format!("{v:#}\n")
    }

    pub fn from_json(text: &str, chain: &ChainId, net: NetClass) -> Result<Self> {
        let v: Value = serde_json::from_str(text).map_err(|e| format!("draft file: {e}"))?;
        format_is(&v, DRAFT_FORMAT)?;
        if s(&v, "chain_id")? != chain.0.to_string() {
            return Err("draft is for a different chain".into());
        }
        let policy = Policy::from_json(&v.get("policy").ok_or("policy missing")?.to_string(), net)?;
        let tx = Transaction::decode(&hex_bytes(s(&v, "tx")?)?).map_err(|e| e.to_string())?;
        let arr = |k: &str| v.get(k).and_then(Value::as_array).ok_or_else(|| format!("{k} must be an array"));
        let spent = arr("spent")?
            .iter()
            .map(|o| txout_from(&hex_bytes(o.as_str().ok_or("spent must be hex strings")?)?))
            .collect::<Result<Vec<_>>>()?;
        let sigs = arr("sigs")?
            .iter()
            .map(|xs| {
                xs.as_array()
                    .ok_or("sigs must be arrays")?
                    .iter()
                    .map(|x| {
                        let k = x.get("index").and_then(Value::as_u64).and_then(|k| u8::try_from(k).ok()).ok_or("bad signature index")?;
                        let sig = Signature::from_bytes(&hex_bytes(s(x, "signature")?)?).map_err(|e| e.to_string())?;
                        Ok((k, sig))
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        let d = Self { policy, tx, spent, sigs };
        d.check()?;
        Ok(d)
    }
}

fn sum(xs: impl Iterator<Item = Amount>) -> Result<Amount> {
    xs.into_iter().try_fold(Amount::ZERO, |a, v| a.checked_add(v)).map_err(|e| e.to_string())
}

fn insert(xs: &mut Vec<(u8, Signature)>, k: u8, sig: Signature) {
    match xs.binary_search_by_key(&k, |(i, _)| *i) {
        Ok(pos) => xs[pos].1 = sig,
        Err(pos) => xs.insert(pos, (k, sig)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use bombyx_crypto::SEED_LEN;

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; SEED_LEN])
    }
    fn amt(a: u64) -> Amount {
        Amount::from_atoms(a).unwrap()
    }
    fn setup() -> (Policy, [Keypair; 3], ChainId, Vec<(OutPoint, TxOut)>) {
        let ks = [kp(31), kp(32), kp(33)];
        let p = Policy::new(2, ks.iter().map(|k| k.public_key().clone()).collect(), NetClass::Dev).unwrap();
        let coins = vec![
            (OutPoint { txid: Hash48([1; 48]), index: 0 }, TxOut::pay(amt(600_000_000), p.address())),
            (OutPoint { txid: Hash48([2; 48]), index: 3 }, TxOut::pay(amt(500_000_000), p.address())),
        ];
        (p, ks, ChainId::from_network("devnet"), coins)
    }

    #[test]
    fn policy_file_roundtrip_and_tamper() {
        let (p, ks, _, _) = setup();
        let text = p.to_json();
        assert_eq!(Policy::from_json(&text, NetClass::Dev).unwrap(), p);
        assert!(Policy::from_json(&text, NetClass::Test).is_err(), "wrong network");
        let other = hex::encode(kp(34).public_key().as_bytes());
        let first = hex::encode(p.threshold.keys()[0].as_bytes());
        assert!(Policy::from_json(&text.replace(&first, &other), NetClass::Dev).unwrap_err().contains("does not match"));
        assert!(Policy::new(1, vec![ks[0].public_key().clone()], NetClass::Dev).is_err(), "n = 1");
    }

    #[test]
    fn commit_then_reveal() {
        let ks = [kp(31), kp(32), kp(33)];
        let pk = |i: usize| ks[i].public_key().clone();
        let cs: Vec<Hash48> = ks.iter().map(|k| multisig_commitment(k.public_key())).collect();
        let all = || vec![pk(2), pk(0), pk(1)];
        let net = NetClass::Dev;

        assert_eq!(parse_public_key(&reveal(&pk(0), &cs).unwrap()).unwrap(), pk(0));
        assert!(reveal(&pk(0), &cs[1..]).unwrap_err().contains("not in the list"));
        assert!(reveal(&pk(0), &cs[..1]).unwrap_err().contains("2 to 7"));
        assert!(reveal(&pk(0), &[cs[0], cs[1], cs[0]]).unwrap_err().contains("duplicate"));
        assert!(reveal(&pk(0), &[cs[0]; 8]).unwrap_err().contains("2 to 7"));

        let p = Policy::create(2, &cs, all(), net).unwrap();
        assert_eq!(p, Policy::new(2, all(), net).unwrap());
        assert_eq!(Policy::create(2, &[cs[2], cs[0], cs[1]], all(), net).unwrap(), p);
        let swapped = vec![pk(0), pk(1), kp(34).public_key().clone()];
        assert!(Policy::create(2, &cs, swapped, net).unwrap_err().contains("does not match any commitment"));
        assert!(Policy::create(2, &cs, vec![pk(0), pk(1)], net).unwrap_err().contains("3 commitments but 2"));
        assert!(Policy::create(2, &cs[..2], all(), net).unwrap_err().contains("2 commitments but 3"));
        assert!(Policy::create(2, &[cs[0], cs[0], cs[1]], all(), net).unwrap_err().contains("duplicate"));
        assert!(Policy::create(4, &cs, all(), net).is_err());

        assert_eq!(parse_commitment(&cs[0].to_string()).unwrap(), cs[0]);
        assert!(parse_commitment(&"00".repeat(32)).is_err());
    }

    #[test]
    fn sign_merge_finalize() {
        let (p, ks, chain, coins) = setup();
        let to = crate::address_of(&kp(40));
        let (d, fee) = Draft::payment(&p, &coins, &[(to, amt(700_000_000))], None).unwrap();
        assert_eq!(d.spent.len(), 2);
        assert_eq!(d.fee().unwrap(), fee);
        assert_eq!(u64::try_from(d.tx.encode().len()).unwrap() * FEE_PER_BYTE, fee.atoms());
        let lines = d.summary().unwrap();
        assert!(lines[1].starts_with("pay 7.00000000 BOMX to dbx1"), "{lines:?}");
        assert!(lines[2].ends_with("(change back to the multisig)"));

        let mut a = Draft::from_json(&d.to_json(&chain), &chain, NetClass::Dev).unwrap();
        assert_eq!(a, d);
        a.sign(&chain, &ks[2]).unwrap();
        assert!(a.finalize(&chain).unwrap_err().contains("1 of 2"));
        assert!(a.clone().sign(&chain, &kp(41)).is_err(), "non-member");
        let mut b = d.clone();
        b.sign(&chain, &ks[0]).unwrap();
        a.merge(&b).unwrap();
        let tx = a.finalize(&chain).unwrap();
        for (i, inp) in tx.signed_inputs().iter().enumerate() {
            let m = sighash(&chain, &tx, &d.spent, i).unwrap();
            assert_eq!(inp.witness.policy.as_ref().unwrap().authorizes_spend(&m, &inp.witness.sigs), Ok(true));
        }
        assert_eq!(Transaction::decode(&tx.encode()).unwrap(), tx);
        let mut c = a.clone();
        c.sigs[0][0].1 = ks[0].sign(&Hash48([9; 48])).unwrap();
        assert!(c.finalize(&chain).unwrap_err().contains("input 0 has 1 of 2"));
        let (other, _) = Draft::payment(&p, &coins, &[(to, amt(1))], None).unwrap();
        assert!(a.merge(&other).is_err());
        assert!(Draft::from_json(&d.to_json(&chain), &ChainId::from_network("testnet"), NetClass::Dev).is_err());
    }

    #[test]
    fn rejects_foreign_coins() {
        let (p, _, _, mut coins) = setup();
        coins.push((OutPoint { txid: Hash48([3; 48]), index: 0 }, TxOut::pay(amt(1), crate::address_of(&kp(1)))));
        assert!(Draft::payment(&p, &coins, &[(p.address(), amt(1))], None).is_err());
    }

    #[test]
    fn rejects_non_pay_outputs_in_draft() {
        let (p, ks, chain, coins) = setup();
        let to = crate::address_of(&kp(40));
        let (mut d, _) = Draft::payment(&p, &coins, &[(to, amt(100_000_000))], None).unwrap();
        let Transaction::Transfer { outputs, .. } = &mut d.tx else { panic!() };
        outputs[0].lock = Lock::Timed(bombyx_tx::TimedLock { address: to, unlock: 999_999 });
        assert!(d.check().is_err());
        assert!(d.summary().is_err());
        assert!(d.sign(&chain, &ks[0]).is_err());
        assert!(Draft::from_json(&d.to_json(&chain), &chain, NetClass::Dev).is_err());
    }
}
