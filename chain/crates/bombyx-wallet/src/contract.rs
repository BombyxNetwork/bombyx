use std::collections::HashSet;

use bombyx_crypto::{Address, Keypair};
use bombyx_primitives::{Amount, Hash32, Hash48};
use bombyx_tx::contract::{MIN_GAS_PRICE, deploy_gas};
use bombyx_tx::{AccountMeta, CallBody, ChainId, Deposit, OutPoint, Salt, Transaction, TxIn, TxOut, placeholder_witness, sign_inputs};
use bombyx_vm::{LoaderIx, deploy_deposit, loader_id, program_meta_id, validate_code};

use crate::Result;
use crate::account::FEE_PER_BYTE;
use crate::rpc::{Rpc, registered, spendable};
use crate::{address_of, canonical, parse_hash};

pub type Coin<'a> = (OutPoint, TxOut, &'a Keypair);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeePolicy {
    Fixed(u64),
    PerByte(u64),
}

impl Default for FeePolicy {
    fn default() -> Self {
        Self::PerByte(FEE_PER_BYTE)
    }
}

pub fn build_deploy(
    chain: &ChainId,
    coins: &[Coin<'_>],
    registered: &HashSet<Address>,
    change: Address,
    code: Vec<u8>,
    salt: Option<Hash32>,
    fee: FeePolicy,
) -> Result<(Transaction, u64)> {
    validate_code(&code).map_err(|e| format!("code rejected: {e}"))?;
    let locked = deploy_deposit(code.len());
    let gas_fee = deploy_gas(code.len()).checked_mul(MIN_GAS_PRICE).ok_or("gas fee overflow")?;
    let authority = coins.first().and_then(|(_, o, _)| o.lock.signer()).unwrap_or(change);
    fund(chain, coins, &[], registered, change, locked, gas_fee, fee, |funding, outputs| Transaction::Deploy {
        funding,
        code: code.clone(),
        salt: salt.map(|salt| Salt { authority, salt }),
        outputs,
    })
}

pub fn build_call(
    chain: &ChainId,
    coins: &[Coin<'_>],
    cosigners: &[Coin<'_>],
    registered: &HashSet<Address>,
    change: Address,
    body: CallBody,
    fee: FeePolicy,
) -> Result<(Transaction, u64)> {
    let locked = body.deposit_amount().atoms();
    let gas_fee = body.gas_limit.checked_mul(body.gas_price).ok_or("gas fee overflow")?;
    fund(chain, coins, cosigners, registered, change, locked, gas_fee, fee, |funding, outputs| Transaction::Call { funding, call: body.clone(), outputs })
}

#[allow(clippy::too_many_arguments)]
fn fund(
    chain: &ChainId,
    coins: &[Coin<'_>],
    cosigners: &[Coin<'_>],
    registered: &HashSet<Address>,
    change: Address,
    locked: u64,
    gas_fee: u64,
    fee: FeePolicy,
    make: impl Fn(Vec<TxIn>, Vec<TxOut>) -> Transaction,
) -> Result<(Transaction, u64)> {
    let owner = |o: &TxOut| o.lock.signer().ok_or_else(|| "funding coins must be plain payments".to_string());
    let payers = coins.iter().map(|(_, o, _)| owner(o)).collect::<Result<Vec<_>>>()?;
    let mut seen = Vec::new();
    for (_, o, _) in cosigners {
        let a = owner(o)?;
        if payers.contains(&a) || seen.contains(&a) {
            return Err("cosigners must differ from the payers and from each other".into());
        }
        seen.push(a);
    }
    let build = |fee: u64| -> Result<Transaction> {
        let need = locked.checked_add(fee).ok_or("amount overflow")?;
        let mut spends: Vec<&Coin<'_>> = Vec::new();
        let mut total = 0u64;
        for c in coins {
            if total >= need && !spends.is_empty() {
                break;
            }
            total = total.checked_add(c.1.value.atoms()).ok_or("amount overflow")?;
            spends.push(c);
        }
        if total < need || spends.is_empty() {
            return Err(format!("insufficient funds: need {need} atoms, have {total}"));
        }
        let mut outputs: Vec<TxOut> = cosigners.iter().map(|(_, o, _)| o.clone()).collect();
        spends.extend(cosigners.iter());
        let rest = total - need;
        if rest > 0 {
            outputs.push(TxOut::pay(Amount::from_atoms(rest).map_err(|e| e.to_string())?, change));
        }
        let funding = spends.iter().map(|(op, _, k)| Ok(TxIn { prev: *op, witness: placeholder_witness(k).map_err(|e| e.to_string())? })).collect::<Result<Vec<_>>>()?;
        let mut tx = make(funding, outputs);
        let spent: Vec<TxOut> = spends.iter().map(|(_, o, _)| o.clone()).collect();
        let keys: Vec<&Keypair> = spends.iter().map(|(_, _, k)| *k).collect();
        sign_inputs(chain, &mut tx, &spent, &keys).map_err(|e| e.to_string())?;
        Ok(canonical(tx, registered))
    };
    let rate = match fee {
        FeePolicy::Fixed(f) => return Ok((build(f)?, f)),
        FeePolicy::PerByte(r) => r,
    };
    let byte_fee = |tx: &Transaction| -> Result<u64> {
        u64::try_from(tx.encode().len()).ok().and_then(|n| n.checked_mul(rate)).ok_or_else(|| "fee overflow".to_string())
    };
    let mut fee = gas_fee;
    for _ in 0..4 {
        let tx = build(fee)?;
        let want = gas_fee.checked_add(byte_fee(&tx)?).ok_or("fee overflow")?;
        if want <= fee {
            return Ok((tx, fee));
        }
        fee = want;
    }
    Err("fee did not converge".into())
}

pub fn deploy_tx(rpc: &Rpc, chain: &ChainId, payer: &Keypair, code: Vec<u8>, salt: Option<Hash32>, fee: Option<u64>) -> Result<(Transaction, u64)> {
    let coins = payer_coins(rpc, payer)?;
    let reg = registered(rpc, [address_of(payer)])?;
    build_deploy(chain, &coins, &reg, address_of(payer), code, salt, fee_policy(fee))
}

pub fn call_tx(
    rpc: &Rpc,
    chain: &ChainId,
    payer: &Keypair,
    cosigners: &[&Keypair],
    body: CallBody,
    fee: Option<u64>,
) -> Result<(Transaction, u64)> {
    let coins = payer_coins(rpc, payer)?;
    let mut cos = Vec::new();
    for k in cosigners {
        let a = address_of(k);
        if a == address_of(payer) {
            return Err("cosigners must differ from the payer and from each other".into());
        }
        let (op, o) = spendable(rpc, a)?.pop().ok_or_else(|| format!("cosigner {} has no spendable coin", a.0))?;
        cos.push((op, o, *k));
    }
    let reg = registered(rpc, std::iter::once(address_of(payer)).chain(cos.iter().map(|(_, _, k)| address_of(k))))?;
    build_call(chain, &coins, &cos, &reg, address_of(payer), body, fee_policy(fee))
}

pub fn loader_body(ix: &LoaderIx, deposit: u64) -> Result<CallBody> {
    Ok(CallBody {
        program: loader_id(),
        accounts: vec![AccountMeta { id: program_meta_id(ix.program()), writable: true }],
        data: ix.encode(),
        deposit: (deposit > 0).then(|| Amount::from_atoms(deposit).map(|amount| Deposit { account: 0, amount })).transpose().map_err(|e| e.to_string())?,
        gas_limit: 0,
        gas_price: bombyx_tx::contract::MIN_GAS_PRICE,
    })
}

fn payer_coins<'a>(rpc: &Rpc, payer: &'a Keypair) -> Result<Vec<Coin<'a>>> {
    Ok(spendable(rpc, address_of(payer))?.into_iter().map(|(op, o)| (op, o, payer)).collect())
}

fn fee_policy(fee: Option<u64>) -> FeePolicy {
    fee.map_or(FeePolicy::default(), FeePolicy::Fixed)
}

pub fn simulate(rpc: &Rpc, body: &CallBody, signers: &[bombyx_crypto::Address]) -> Result<serde_json::Value> {
    use serde_json::json;
    let accounts: Vec<_> = body.accounts.iter().map(|m| json!({ "id": m.id.to_string(), "writable": m.writable })).collect();
    let mut p = json!({
        "program": body.program.to_string(),
        "accounts": accounts,
        "data_hex": hex::encode(&body.data),
        "gas": body.gas_limit,
        "signers": signers.iter().map(|a| a.0.to_string()).collect::<Vec<_>>(),
    });
    if let Some(d) = &body.deposit {
        p["deposit"] = json!({ "account": d.account, "amount": d.amount.atoms().to_string() });
    }
    rpc.call("simulatecall", p)
}

pub fn fit_gas(rpc: &Rpc, body: &mut CallBody, signers: &[bombyx_crypto::Address], max: u64) -> Result<serde_json::Value> {
    body.gas_limit = max;
    let sim = simulate(rpc, body, signers)?;
    if sim.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
        let used = sim.get("gas_used").and_then(serde_json::Value::as_u64).unwrap_or(max);
        body.gas_limit = used.saturating_mul(3).div_ceil(2).saturating_add(10_000).min(max);
    } else {
        body.gas_limit = max.min(1_000_000);
    }
    Ok(sim)
}

pub struct Logs {
    pub block: Hash48,
    pub height: serde_json::Value,
    pub called: Option<Hash32>,
    pub receipt: crate::rpc::Receipt,
}

pub fn logs(rpc: &Rpc, txid: &Hash48) -> Result<Logs> {
    let t = rpc.call("gettx", serde_json::json!([txid.to_string()]))?;
    if t.is_null() {
        return Err(format!("tx {txid} is not on the best chain"));
    }
    let block = parse_hash(t["block"].as_str().ok_or("gettx: missing block")?)?;
    let called = match Transaction::decode(&hex::decode(t["hex"].as_str().ok_or("gettx: missing hex")?).map_err(|e| format!("gettx hex: {e}"))?) {
        Ok(Transaction::Call { call, .. }) => Some(call.program),
        _ => None,
    };
    let index = t["index"].as_u64().ok_or("gettx: missing index")?;
    let rs = crate::rpc::receipts(rpc, block)?.ok_or_else(|| format!("block {block} left the best chain; retry"))?;
    let receipt = rs.into_iter().find(|r| u64::from(r.tx) == index).ok_or_else(|| format!("tx {txid} has no contract receipt (not a contract call)"))?;
    let height = t["height"].clone();
    Ok(Logs { block, height, called, receipt })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use bombyx_primitives::{Hash32, Hash48};
    use bombyx_tx::AccountMeta;

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; 32])
    }

    fn coin<'a>(i: u8, v: u64, k: &'a Keypair) -> Coin<'a> {
        (OutPoint { txid: Hash48([i; 48]), index: 0 }, TxOut::pay(Amount::from_atoms(v).unwrap(), crate::address_of(k)), k)
    }

    fn body(deposit: u64) -> CallBody {
        CallBody {
            program: Hash32([7; 32]),
            accounts: vec![AccountMeta { id: Hash32([8; 32]), writable: true }],
            data: vec![1, 2, 3],
            gas_limit: 100_000,
            gas_price: MIN_GAS_PRICE,
            deposit: (deposit > 0).then(|| bombyx_tx::Deposit { account: 0, amount: Amount::from_atoms(deposit).unwrap() }),
        }
    }

    #[test]
    fn call_funding_order_change_and_fee() {
        let chain = ChainId::from_network("bombyx-devnet");
        let (a, b, c) = (kp(1), kp(2), kp(3));
        let coins = [coin(1, 300_000, &a), coin(2, 2_000_000, &b)];
        let cos = [coin(3, 5_000, &c)];
        let change = crate::address_of(&b);
        let (tx, fee) = build_call(&chain, &coins, &cos, &HashSet::new(), change, body(250_000), FeePolicy::PerByte(3)).unwrap();
        let Transaction::Call { funding, outputs, .. } = &tx else { panic!() };
        assert_eq!(funding.iter().map(|i| i.prev.txid.0[0]).collect::<Vec<_>>(), vec![1, 2, 3]);
        assert_eq!(outputs[0], cos[0].1);
        let size = u64::try_from(tx.encode().len()).unwrap();
        assert!(fee >= 100_000 * MIN_GAS_PRICE + size * 3);
        assert_eq!(outputs[1], TxOut::pay(Amount::from_atoms(2_300_000 - 250_000 - fee).unwrap(), change));
        let (_, f) = build_call(&chain, &coins, &[], &HashSet::new(), change, body(0), FeePolicy::Fixed(400_000)).unwrap();
        assert_eq!(f, 400_000);
        assert!(build_call(&chain, &coins, &[], &HashSet::new(), change, body(2_300_000), FeePolicy::default()).is_err());
        assert!(build_call(&chain, &coins, &[coin(9, 1, &a)], &HashSet::new(), change, body(0), FeePolicy::default()).is_err());
    }
}
