use bombyx_tx::order::order_id;
use bombyx_tx::{BondLock, ChainId, EscrowLock, Lock, OrderTerms, Transaction, TxIn, TxOut, placeholder_witness, sign_input};

use bombyx_crypto::Keypair;
use bombyx_primitives::{Amount, Hash48};

use crate::rpc::{Rpc, select, spendable};
use crate::{Result, address_of, atoms, hex_bytes, push_pay, txout_bytes, txout_from};

pub const OPEN_FEE_PER_BYTE: u64 = 2;

#[derive(Debug)]
pub struct Draft {
    pub tx: Transaction,
    pub spent: Vec<TxOut>,
}

impl Draft {
    pub fn encode(&self) -> String {
        let mut s = format!("bombyx-open-draft v1\ntx {}\n", hex::encode(self.tx.encode()));
        for o in &self.spent {
            s.push_str(&format!("spent {}\n", hex::encode(txout_bytes(o))));
        }
        s
    }

    pub fn decode(text: &str) -> Result<Self> {
        let mut lines = text.lines();
        if lines.next() != Some("bombyx-open-draft v1") {
            return Err("not a bombyx open draft".into());
        }
        let mut tx = None;
        let mut spent = Vec::new();
        for l in lines {
            match l.split_once(' ') {
                Some(("tx", h)) => tx = Some(Transaction::decode(&hex_bytes(h)?).map_err(|e| e.to_string())?),
                Some(("spent", h)) => spent.push(txout_from(&hex_bytes(h)?)?),
                _ => return Err(format!("bad draft line {l:?}")),
            }
        }
        let tx = tx.ok_or("draft has no tx")?;
        if !matches!(tx, Transaction::Transfer { .. }) || tx.signed_inputs().len() != spent.len() {
            return Err("draft tx must be a transfer with one spent output per input".into());
        }
        Ok(Self { tx, spent })
    }

    pub fn escrow(&self) -> Result<EscrowLock> {
        let mut it = self.tx.outputs().iter().filter_map(|o| match &o.lock {
            Lock::Escrow(e) => Some(**e),
            _ => None,
        });
        match (it.next(), it.next()) {
            (Some(e), None) => Ok(e),
            _ => Err("draft must contain exactly one escrow output".into()),
        }
    }

    pub fn order_id(&self) -> Result<Hash48> {
        Ok(self.escrow()?.order_id)
    }

    pub fn outputs_mut(&mut self) -> &mut Vec<TxOut> {
        match &mut self.tx {
            Transaction::Transfer { outputs, .. } => outputs,
            _ => unreachable!("checked in decode"),
        }
    }
}

pub fn propose(rpc: &Rpc, cust: &Keypair, terms: OrderTerms) -> Result<Draft> {
    let me = terms.customer;
    let (picked, total) = select(&spendable(rpc, me)?, terms.budget)?;
    let first = picked.first().ok_or("no inputs")?.0;
    let oid = order_id(&terms, &first);
    let escrow = EscrowLock {
        order_id: oid,
        terms,
        settled: Amount::ZERO,
        seq: 0,
        penalty: Amount::ZERO,
        closing: None,
        pending: None,
    };
    let mut outputs = vec![TxOut { value: terms.budget, lock: Lock::escrow(escrow) }];
    push_pay(&mut outputs, total.checked_sub(terms.budget).map_err(|e| e.to_string())?, me);
    let inputs = picked
        .iter()
        .map(|(op, _)| Ok(TxIn { prev: *op, witness: placeholder_witness(cust).map_err(|e| e.to_string())? }))
        .collect::<Result<Vec<_>>>()?;
    let spent = picked.into_iter().map(|(_, o)| o).collect();
    Ok(Draft { tx: Transaction::Transfer { inputs, outputs }, spent })
}

pub fn accept(rpc: &Rpc, chain: &ChainId, prov: &Keypair, d: Draft) -> Result<Draft> {
    accept_from(spendable(rpc, address_of(prov))?, chain, prov, d)
}

pub fn accept_from(coins: Vec<(bombyx_tx::OutPoint, TxOut)>, chain: &ChainId, prov: &Keypair, mut d: Draft) -> Result<Draft> {
    const MAX_CUSTOMER_INPUTS: usize = 16;
    const MAX_OPEN_FEE_ATOMS: u64 = 500_000;
    let me = address_of(prov);
    let e = d.escrow()?;
    let t = e.terms;
    if t.provider != me {
        return Err(format!("draft names provider {}, not this key ({})", t.provider.0, me.0));
    }
    if d.tx.outputs().iter().any(|o| matches!(o.lock, Lock::Bond(_))) || d.spent.iter().any(|o| o.lock.signer() == Some(me)) {
        return Err("draft already contains provider inputs or a bond".into());
    }
    if d.spent.is_empty() || d.spent.len() > MAX_CUSTOMER_INPUTS {
        return Err(format!("customer draft has {} inputs (allowed 1..={MAX_CUSTOMER_INPUTS})", d.spent.len()));
    }
    // Verify the customer funds their own escrow + change outputs and attaches no third-party payouts
    // that would siphon BOMX from the provider's bond/fee inputs.
    if d.tx.outputs().len() > 2 {
        return Err("customer draft may contain only the escrow and optional customer change output".into());
    }
    for o in d.tx.outputs() {
        match &o.lock {
            Lock::Escrow(es) if **es == e && o.value == t.budget => {}
            Lock::Pay(to) if *to == t.customer => {}
            _ => return Err("customer draft contains an unexpected output lock or amount".into()),
        }
    }
    let cust_in = d.spent.iter().try_fold(Amount::ZERO, |a, o| a.checked_add(o.value)).map_err(|e| e.to_string())?;
    let cust_out = d.tx.outputs().iter().try_fold(Amount::ZERO, |a, o| a.checked_add(o.value)).map_err(|e| e.to_string())?;
    if cust_in < cust_out {
        return Err("customer inputs do not cover customer outputs".into());
    }
    eprintln!("{}", describe_terms(&e));
    let bond = TxOut { value: t.bond_required, lock: Lock::Bond(BondLock { provider: me, order: Some(e.order_id) }) };
    let n_cust = d.spent.len();
    let build = |fee: Amount| -> Result<Draft> {
        let need = t.bond_required.checked_add(fee).map_err(|e| e.to_string())?;
        let (picked, total) = select(&coins, need)?;
        let mut nd = Draft { tx: d.tx.clone(), spent: d.spent.clone() };
        nd.outputs_mut().insert(1, bond.clone());
        push_pay(nd.outputs_mut(), total.checked_sub(need).map_err(|e| e.to_string())?, me);
        if let Transaction::Transfer { inputs, .. } = &mut nd.tx {
            for (op, _) in &picked {
                inputs.push(TxIn { prev: *op, witness: placeholder_witness(prov).map_err(|e| e.to_string())? });
            }
        }
        nd.spent.extend(picked.into_iter().map(|(_, o)| o));
        Ok(nd)
    };
    let mut fee = Amount::ZERO;
    let mut built = None;
    for _ in 0..4 {
        let cand = build(fee)?;
        let size = u64::try_from(cand.tx.encode().len()).map_err(|_| "tx size")?;
        let fee_atoms = size.checked_mul(OPEN_FEE_PER_BYTE).ok_or("fee overflow")?;
        if fee_atoms > MAX_OPEN_FEE_ATOMS {
            return Err(format!("open transaction fee {fee_atoms} exceeds safety cap {MAX_OPEN_FEE_ATOMS} atoms"));
        }
        let want = atoms(fee_atoms)?;
        if want <= fee {
            built = Some(cand);
            break;
        }
        fee = want;
    }
    d = built.ok_or("open transaction fee did not converge")?;
    d.tx.check_sanity().map_err(|e| e.to_string())?;
    for i in n_cust..d.spent.len() {
        sign_input(chain, &mut d.tx, &d.spent, i, prov).map_err(|e| e.to_string())?;
    }
    bombyx_orders::check_open(&d.tx, &d.spent).map_err(|e| e.to_string())?;
    eprintln!("open fee {} atoms ({fee}) size {}", fee.atoms(), d.tx.encode().len());
    Ok(d)
}

pub fn finish_open(chain: &ChainId, cust: &Keypair, mut d: Draft) -> Result<Transaction> {
    let me = address_of(cust);
    let e = d.escrow()?;
    if e.terms.customer != me {
        return Err(format!("draft names customer {}, not this key ({})", e.terms.customer.0, me.0));
    }
    let mine: Vec<usize> = (0..d.spent.len()).filter(|&i| d.spent[i].lock.signer() == Some(me)).collect();
    let paid = Amount::sum(mine.iter().map(|&i| d.spent[i].value)).map_err(|e| e.to_string())?;
    let back = Amount::sum(d.tx.outputs().iter().filter(|o| o.lock == Lock::Pay(me)).map(|o| o.value)).map_err(|e| e.to_string())?;
    if paid.checked_sub(back).map_err(|e| e.to_string())? != e.terms.budget {
        return Err(format!("draft spends {paid} of yours and returns {back}; expected to pay exactly the budget {}", e.terms.budget));
    }
    bombyx_orders::check_open(&d.tx, &d.spent).map_err(|e| e.to_string())?;
    eprintln!("{}", describe_terms(&e));
    for i in mine {
        sign_input(chain, &mut d.tx, &d.spent, i, cust).map_err(|e| e.to_string())?;
    }
    Ok(d.tx)
}

pub fn term_warnings(t: &OrderTerms) -> Vec<String> {
    let mut w = Vec::new();
    for (role, a) in [("gateway", t.gateway), ("arbitrator", t.arbitrator)] {
        for (party, p) in [("customer", t.customer), ("provider", t.provider)] {
            if a == p {
                w.push(format!("{role} is the {party}: the {party} decides this order's {role} actions alone"));
            }
        }
    }
    w
}

pub fn describe_terms(e: &EscrowLock) -> String {
    let t = &e.terms;
    let mut s = describe_terms_plain(e);
    for w in term_warnings(t) {
        s.push_str("\n  warning: ");
        s.push_str(&w);
    }
    s
}

fn describe_terms_plain(e: &EscrowLock) -> String {
    let t = &e.terms;
    format!(
        "order {}\n  customer   {}\n  provider   {}\n  gateway    {}\n  arbitrator {}\n  budget {} bond {} deposit {} max_penalty {}\n  windows (blocks): challenge {} review {} arbitration {}",
        e.order_id,
        t.customer.0,
        t.provider.0,
        t.gateway.0,
        t.arbitrator.0,
        t.budget,
        t.bond_required,
        t.dispute_deposit,
        t.max_penalty,
        t.challenge_blocks,
        t.review_blocks,
        t.arb_blocks
    )
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warns_when_gateway_or_arbitrator_is_a_party() {
        let k = |i: u8| address_of(&Keypair::from_seed(&[i; 32]));
        let t = OrderTerms {
            customer: k(1),
            provider: k(2),
            gateway: k(3),
            arbitrator: k(4),
            budget: Amount::ZERO,
            bond_required: Amount::ZERO,
            dispute_deposit: Amount::ZERO,
            max_penalty: Amount::ZERO,
            challenge_blocks: 1,
            review_blocks: 1,
            arb_blocks: 1,
        };
        assert!(term_warnings(&t).is_empty());
        let w = term_warnings(&OrderTerms { gateway: k(2), arbitrator: k(1), ..t });
        assert_eq!(w.len(), 2);
        assert!(w[0].starts_with("gateway is the provider"));
        assert!(w[1].starts_with("arbitrator is the customer"));
        let e = EscrowLock { order_id: Hash48([0; 48]), terms: OrderTerms { arbitrator: k(2), ..t }, settled: Amount::ZERO, seq: 0, penalty: Amount::ZERO, closing: None, pending: None };
        assert!(describe_terms(&e).ends_with("warning: arbitrator is the provider: the provider decides this order's arbitrator actions alone"));
    }
}
