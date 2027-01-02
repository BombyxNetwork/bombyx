use std::collections::BTreeMap;

use bombyx_primitives::{Amount, Hash32, MAX_AMOUNT};
use bombyx_tx::{CallBody, Transaction, TxOut};
use bombyx_crypto::Address;
use bombyx_vm::{
    Account, Call, Env, ExecutionTrace, Failure, Meta, Slot, deploy_deposit, execute, execute_traced, loader_id,
    min_balance, program_meta_id,
};
use redb::{ReadableTable, WriteTransaction};

use crate::chain::ChainError;
use crate::state::{self, StateChanges};
use crate::store::{ContractReceipt, UtxoEntry};

fn internal(m: &str) -> ChainError {
    ChainError::Store(format!("contract execution: {m}"))
}

pub(crate) trait Accounts {
    fn load(&mut self, id: &Hash32) -> Result<Option<Account>, ChainError>;
    fn put(&mut self, id: Hash32, a: Option<Account>);
}

pub(crate) struct Overlay<'t> {
    txn: &'t WriteTransaction,
    before: BTreeMap<Hash32, Option<Account>>,
    now: BTreeMap<Hash32, Option<Account>>,
}

impl<'t> Overlay<'t> {
    pub(crate) fn new(txn: &'t WriteTransaction) -> Self {
        Self { txn, before: BTreeMap::new(), now: BTreeMap::new() }
    }

    pub(crate) fn into_changes(self) -> StateChanges {
        let before = self.before;
        self.now.into_iter().filter(|(id, a)| before.get(id) != Some(a)).collect()
    }
}

impl Accounts for Overlay<'_> {
    fn load(&mut self, id: &Hash32) -> Result<Option<Account>, ChainError> {
        if let Some(a) = self.now.get(id) {
            return Ok(a.clone());
        }
        let a = state::account(self.txn, id)?;
        self.before.insert(*id, a.clone());
        self.now.insert(*id, a.clone());
        Ok(a)
    }

    fn put(&mut self, id: Hash32, a: Option<Account>) {
        self.now.insert(id, a);
    }
}

pub(crate) struct Snapshot<'t> {
    table: &'t redb::ReadOnlyTable<&'static [u8], &'static [u8]>,
    before: BTreeMap<Hash32, Option<Account>>,
    now: BTreeMap<Hash32, Option<Account>>,
}

impl<'t> Snapshot<'t> {
    pub(crate) fn new(table: &'t redb::ReadOnlyTable<&'static [u8], &'static [u8]>) -> Self {
        Self { table, before: BTreeMap::new(), now: BTreeMap::new() }
    }

    pub(crate) fn into_changes(self) -> StateChanges {
        let before = self.before;
        self.now.into_iter().filter(|(id, a)| before.get(id) != Some(a)).collect()
    }
}

impl Accounts for Snapshot<'_> {
    fn load(&mut self, id: &Hash32) -> Result<Option<Account>, ChainError> {
        if let Some(a) = self.now.get(id) {
            return Ok(a.clone());
        }
        let v = self.table.get(id.as_bytes().as_slice()).map_err(|e| ChainError::Store(e.to_string()))?;
        let a = v.map(|g| Account::decode(g.value()).map_err(|e| ChainError::Store(e.to_string()))).transpose()?;
        self.before.insert(*id, a.clone());
        self.now.insert(*id, a.clone());
        Ok(a)
    }

    fn put(&mut self, id: Hash32, a: Option<Account>) {
        self.now.insert(id, a);
    }
}

fn pay(atoms: u64, to: Address) -> Result<TxOut, ChainError> {
    Ok(TxOut::pay(Amount::from_atoms(atoms).map_err(|_| internal("amount"))?, to))
}

pub(crate) fn run(ov: &mut Overlay<'_>, ti: usize, tx: &Transaction, spent: &[UtxoEntry], env: Env) -> Result<(ContractReceipt, u64), ChainError> {
    let tx_index = u32::try_from(ti).map_err(|_| internal("tx index"))?;
    let receipt = |ok, gas_used, appended, logs| ContractReceipt {
        tx: tx_index,
        ok,
        gas_used,
        exit_code: 0,
        error: None,
        return_data: vec![],
        appended,
        logs,
    };
    match tx {
        Transaction::Deploy { code, .. } => {
            let authority = spent.first().and_then(|e| e.out.lock.signer());
            let id = tx.deployed_program().ok_or_else(|| internal("deploy id"))?;
            if deploy(ov, id, code, authority)? {
                return Ok((receipt(true, 0, vec![], vec![]), 0));
            }
            let refund = spent.first().and_then(|e| e.out.lock.signer()).ok_or_else(|| internal("refund address"))?;
            let mut rc = receipt(false, 0, vec![pay(deploy_deposit(code.len()), refund)?], vec![]);
            rc.error = Some(DEPLOY_OCCUPIED.to_string());
            Ok((rc, 0))
        }
        Transaction::Call { call: body, .. } => {
            let mut signers: Vec<Hash32> = spent.iter().filter_map(|e| e.out.lock.signer()).map(|a| a.0).collect();
            signers.sort_unstable();
            signers.dedup();
            let refund = spent.first().and_then(|e| e.out.lock.signer());
            let r = call(ov, body, signers, refund, env)?;
            let mut rc = receipt(r.ok(), r.outcome.gas_used, r.appended(), r.outcome.logs);
            rc.return_data = r.outcome.return_data;
            if let Err(f) = &r.outcome.result {
                rc.error = Some(crate::store::receipt_error(f));
                if let bombyx_vm::Failure::Exit(c) | bombyx_vm::Failure::Abort(c) = f {
                    rc.exit_code = *c;
                }
            }
            Ok((rc, r.fee_refund))
        }
        _ => Err(internal("not a contract transaction")),
    }
}

pub(crate) const DEPLOY_OCCUPIED: &str = "deploy: program id occupied";

pub(crate) fn deploy(ov: &mut impl Accounts, id: Hash32, code: &[u8], authority: Option<Address>) -> Result<bool, ChainError> {
    let program = Account { owner: loader_id(), balance: min_balance(code.len()), data: code.to_vec(), executable: true };
    let meta = Meta { authority, idl: Vec::new() }.account();
    let mut plan = Vec::with_capacity(2);
    for (key, mut acc) in [(id, program), (program_meta_id(&id), meta)] {
        let extra = match ov.load(&key)? {
            None => 0,
            Some(a) if a.is_unowned() => a.balance,
            Some(_) => return Ok(false),
        };
        acc.balance = acc.balance.checked_add(extra).filter(|b| *b <= MAX_AMOUNT).ok_or_else(|| internal("balance"))?;
        plan.push((key, acc));
    }
    for (key, acc) in plan {
        ov.put(key, Some(acc));
    }
    Ok(true)
}

pub(crate) struct Called {
    pub outcome: bombyx_vm::Outcome,
    pub trace: Option<ExecutionTrace>,
    pub withdrawals: Vec<TxOut>,
    pub refund: Option<TxOut>,
    pub returned: u64,
    pub fee_refund: u64,
}

impl Called {
    pub(crate) fn appended(&self) -> Vec<TxOut> {
        self.withdrawals.iter().chain(&self.refund).cloned().collect()
    }

    pub(crate) fn ok(&self) -> bool {
        self.outcome.result.is_ok()
    }

    pub(crate) fn failure(&self) -> Option<Failure> {
        self.outcome.result.clone().err()
    }
}

pub(crate) fn call(ov: &mut impl Accounts, body: &CallBody, signers: Vec<Hash32>, refund: Option<Address>, env: Env) -> Result<Called, ChainError> {
    call_inner(ov, body, signers, refund, env, false)
}

pub(crate) fn call_traced(
    ov: &mut impl Accounts,
    body: &CallBody,
    signers: Vec<Hash32>,
    refund: Option<Address>,
    env: Env,
    capture_trace: bool,
) -> Result<Called, ChainError> {
    call_inner(ov, body, signers, refund, env, capture_trace)
}

fn call_inner(
    ov: &mut impl Accounts,
    body: &CallBody,
    signers: Vec<Hash32>,
    refund: Option<Address>,
    env: Env,
    capture_trace: bool,
) -> Result<Called, ChainError> {
    let mut slots = Vec::with_capacity(1 + body.accounts.len());
    slots.push(Slot { id: body.program, account: ov.load(&body.program)?, writable: false });
    for m in &body.accounts {
        slots.push(Slot { id: m.id, account: ov.load(&m.id)?, writable: m.writable });
    }
    let deposit = body.deposit.map(|d| (1 + usize::from(d.account), d.amount.atoms()));
    let vm_call = Call { slots, program: 0, input: body.data.clone(), signers, deposit, gas_limit: body.gas_limit, env };
    let (outcome, trace) = if capture_trace {
        let (o, t) = execute_traced(vm_call);
        (o, Some(t))
    } else {
        (execute(vm_call), None)
    };
    let unused = body.gas_limit.checked_sub(outcome.gas_used).ok_or_else(|| internal("gas used"))?;
    let fee_refund = unused.checked_mul(body.gas_price).ok_or_else(|| internal("fee refund"))?;
    let (withdrawals, returned) = if outcome.result.is_ok() {
        for s in &outcome.slots {
            ov.put(s.id, s.account.clone());
        }
        (outcome.withdrawals.iter().map(|(to, x)| pay(*x, *to)).collect::<Result<Vec<_>, _>>()?, 0)
    } else {
        (vec![], body.deposit.map_or(0, |d| d.amount.atoms()))
    };
    let back = fee_refund.checked_add(returned).ok_or_else(|| internal("refund"))?;
    let refund = match refund {
        Some(to) if back > 0 => Some(pay(back, to)?),
        None if returned > 0 => return Err(internal("refund address")),
        _ => None,
    };
    Ok(Called { outcome, trace, withdrawals, refund, returned, fee_refund })
}
