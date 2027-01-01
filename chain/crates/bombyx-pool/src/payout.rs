use bombyx_crypto::Keypair;
use bombyx_primitives::Amount;
use std::collections::BTreeSet;
use bombyx_wallet::Result;
use bombyx_wallet::account::{FEE_PER_BYTE, build_payment_many};
use bombyx_wallet::rpc::{TxCheck, address_txs, chain_tx, spendable, submit_tx, test_tx, tx_check};

use bombyx_crypto::Address;
use bombyx_tx::tx::{MAX_INPUTS, MAX_TX_BYTES};
use bombyx_tx::{ChainId, OutPoint, Transaction, TxOut};
use bombyx_wallet::rpc::Rpc;

use crate::pool::{Pool, node_heights};
use crate::store::{Payout, PayoutStatus, PayoutUpdate, Store};

pub const SCAN_MARGIN: u64 = 100;

#[derive(Clone, Copy, Debug)]
pub struct PayoutConfig {
    pub min_payout: Amount,
    pub max_outputs: usize,
}

impl PayoutConfig {
    pub fn check(&self) -> Result<()> {
        if self.min_payout == Amount::ZERO {
            return Err("min_payout must be > 0".into());
        }
        if self.max_outputs == 0 || self.max_outputs > crate::store::MAX_PAYOUT_ENTRIES {
            return Err(format!("max_outputs must be in 1..={}", crate::store::MAX_PAYOUT_ENTRIES));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Idle,
    Created { id: u64, status: PayoutStatus, total: Amount, fee: Amount, outputs: usize },
    Advanced { id: u64, status: PayoutStatus },
    Insolvent { balance: Amount, need: Amount },
}

pub struct HotWallet<'a> {
    pub rpc: Rpc,
    pub chain: &'a ChainId,
    pub address: Address,
    pub key: &'a Keypair,
}

pub fn step(pool: &Pool, key: &Keypair, pc: &PayoutConfig, now: u64) -> Result<Step> {
    let w = HotWallet { rpc: pool.cfg.rpc.clone(), chain: &pool.chain, address: pool.cfg.address, key };
    step_store(&pool.store, &w, pc, now)
}

pub fn step_store(store: &Store, w: &HotWallet<'_>, pc: &PayoutConfig, now: u64) -> Result<Step> {
    let (tip, final_height) = node_heights(&w.rpc)?;
    let mut last = Step::Idle;
    for p in store.open_payouts()? {
        last = advance(store, w, p, tip, final_height)?;
    }
    if matches!(last, Step::Advanced { status, .. } if status.is_final()) {
        return Ok(last);
    }
    match create(store, w, pc, tip, now)? {
        Step::Idle => Ok(last),
        other => Ok(other),
    }
}

fn advance(store: &Store, w: &HotWallet<'_>, p: Payout, tip: u64, final_height: u64) -> Result<Step> {
    let rpc = &w.rpc;
    let tx = p.transaction()?;
    let mut u = PayoutUpdate { status: p.status, seen_height: p.seen_height, conflict_since: 0 };
    match tx_check(rpc, &tx)? {
        TxCheck::Mempool => {
            u.status = PayoutStatus::Broadcast;
            u.seen_height = 0;
        }
        TxCheck::Confirmed { height, finalized } => {
            u.seen_height = height;
            u.status = if finalized { PayoutStatus::Confirmed } else { PayoutStatus::Broadcast };
        }
        TxCheck::Missing => {
            u.seen_height = 0;
            match submit_tx(rpc, &tx) {
                Ok(_) => u.status = PayoutStatus::Broadcast,
                Err(e) => eprintln!("[pool] payout {} rebroadcast rejected (kept): {e}", p.id),
            }
        }
        TxCheck::Conflicted => {
            u.seen_height = 0;
            u.conflict_since = if p.conflict_since == 0 { tip.max(1) } else { p.conflict_since };
            if final_height >= u.conflict_since && final_conflict(w, &p, final_height)? {
                u.status = PayoutStatus::Dropped;
            }
        }
    }
    if u == (PayoutUpdate { status: p.status, seen_height: p.seen_height, conflict_since: p.conflict_since }) {
        return Ok(Step::Advanced { id: p.id, status: p.status });
    }
    let p = store.update_payout(p.id, u)?;
    Ok(Step::Advanced { id: p.id, status: p.status })
}

pub struct Available {
    pub coins: Vec<(OutPoint, TxOut)>,
    pub pending: bool,
    pub pending_change: Amount,
}

pub fn available(store: &Store, rpc: &Rpc, address: Address) -> Result<Available> {
    let mut inputs = BTreeSet::new();
    let mut pending = BTreeSet::new();
    let mut pending_change = Amount::ZERO;
    for p in store.open_payouts()? {
        let tx = p.transaction()?;
        inputs.extend(tx.signed_inputs().iter().map(|i| i.prev));
        if p.conflict_since == 0 && let Some(change) = tx.outputs().get(p.entries.len())
            && change.lock.signer() == Some(address)
        {
            pending_change = pending_change.checked_add(change.value).map_err(|e| e.to_string())?;
        }
        pending.insert(p.txid);
    }
    let mut coins = spendable(rpc, address)?;
    coins.retain(|(op, _)| !inputs.contains(op) && !pending.contains(&op.txid));
    Ok(Available { coins, pending_change, pending: !pending.is_empty() })
}

fn final_conflict(w: &HotWallet<'_>, p: &Payout, final_height: u64) -> Result<bool> {
    let inputs = p.transaction()?.spent_outpoints();
    // If an input's parent tx no longer exists on the canonical chain after `final_height >= p.conflict_since`,
    // that input was orphaned on a reorged branch and can never become valid again -> safely drop the payout.
    for op in &inputs {
        if chain_tx(&w.rpc, op.txid)?.is_none() {
            return Ok(true);
        }
    }
    let mut cursor = None;
    loop {
        let (page, next) = address_txs(&w.rpc, w.address, cursor.as_deref(), 100)?;
        for row in page {
            if row.height < p.scan_from {
                return Ok(false);
            }
            if row.height <= final_height && row.txid != p.txid
                && let Some(other) = chain_tx(&w.rpc, row.txid)?
                && other.finalized
                && other.tx.spent_outpoints().iter().any(|op| inputs.contains(op))
            {
                return Ok(true);
            }
        }
        if next.is_none() {
            return Ok(false);
        }
        cursor = next;
    }
}

fn create(store: &Store, w: &HotWallet<'_>, pc: &PayoutConfig, tip: u64, now: u64) -> Result<Step> {
    let rpc = &w.rpc;
    let owed = store.owed()?;
    let liabilities = owed.iter().try_fold(Amount::ZERO, |a, (_, x)| a.checked_add(*x)).map_err(|e| e.to_string())?;
    let mut due: Vec<_> = owed.into_iter().filter(|(_, x)| *x >= pc.min_payout).collect();
    if due.is_empty() {
        return Ok(Step::Idle);
    }
    due.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    due.truncate(pc.max_outputs);

    let Available { coins, pending, pending_change } = available(store, rpc, w.address)?;
    let balance = coins.iter().try_fold(pending_change, |a, (_, o)| a.checked_add(o.value)).map_err(|e| e.to_string())?;
    let insolvent = |need| if !pending { Step::Insolvent { balance, need } } else { Step::Idle };
    if balance <= liabilities {
        return Ok(insolvent(liabilities));
    }
    let reg = bombyx_wallet::rpc::registered(rpc, [w.address])?;
    let Some(Batch { tx, fee, pays: due }) = build_batch(w.chain, w.key, &reg, w.address, coins, &due, pc.min_payout)? else {
        return Ok(insolvent(liabilities));
    };
    let need = liabilities.checked_add(fee).map_err(|e| e.to_string())?;
    if balance < need {
        return Ok(insolvent(need));
    }
    test_tx(rpc, &tx)?;
    let total = due.iter().try_fold(Amount::ZERO, |a, (_, x)| a.checked_add(*x)).map_err(|e| e.to_string())?;
    let mut p = Payout {
        id: 0,
        status: PayoutStatus::Prepared,
        created: now,
        scan_from: tip.saturating_sub(SCAN_MARGIN),
        fee,
        txid: tx.txid(),
        seen_height: 0,
        conflict_since: 0,
        entries: due,
        raw: tx.encode(),
    };
    let id = store.create_payout(&mut p)?;
    let status = match submit_tx(rpc, &tx) {
        Ok(_) => store.update_payout(id, PayoutUpdate { status: PayoutStatus::Broadcast, seen_height: 0, conflict_since: 0 })?.status,
        Err(e) => {
            eprintln!("[pool] payout {id} submit failed: {e}");
            PayoutStatus::Prepared
        }
    };
    Ok(Step::Created { id, status, total, fee, outputs: p.entries.len() })
}

#[derive(Debug, PartialEq, Eq)]
pub struct Batch {
    pub tx: Transaction,
    pub fee: Amount,
    pub pays: Vec<(Address, Amount)>,
}

pub fn build_batch(
    chain: &ChainId,
    key: &Keypair,
    registered: &std::collections::HashSet<Address>,
    change: Address,
    mut coins: Vec<(OutPoint, TxOut)>,
    due: &[(Address, Amount)],
    min: Amount,
) -> Result<Option<Batch>> {
    // Filter out uneconomical dust UTXOs (costing more in ML-DSA witness bytes than their value)
    // so an attacker cannot dust-spray the public pool address to drain fees or wedge payouts.
    const PER_INPUT_FEE: u64 = 5_500 * FEE_PER_BYTE;
    coins.retain(|(_, o)| o.value.atoms() > PER_INPUT_FEE);
    if coins.is_empty() {
        return Ok(None);
    }
    coins.sort_by(|a, b| b.1.value.cmp(&a.1.value).then(a.0.cmp(&b.0)));
    let max_limit = coins.len().min(MAX_INPUTS);
    let due_sum = due.iter().try_fold(Amount::ZERO, |a, (_, x)| a.checked_add(*x)).map_err(|e| e.to_string())?;
    // Select only the minimal descending prefix needed to cover `due_sum + est_fee` rather than
    // greedily sweeping all `MAX_INPUTS` UTXOs on every payout cycle.
    let mut limit = 0usize;
    let mut running = Amount::ZERO;
    for (_, o) in coins.iter().take(max_limit) {
        limit += 1;
        running = running.checked_add(o.value).map_err(|e| e.to_string())?;
        let est_bytes = limit
            .saturating_mul(5_500)
            .saturating_add(due.len().saturating_add(1).saturating_mul(41))
            .saturating_add(256)
            .min(MAX_TX_BYTES);
        let est_fee = Amount::from_atoms((est_bytes as u64).saturating_mul(FEE_PER_BYTE)).map_err(|e| e.to_string())?;
        if let Ok(need) = due_sum.checked_add(est_fee)
            && running >= need
        {
            break;
        }
    }
    loop {
        let used = &coins[..limit];
        let total = used.iter().try_fold(Amount::ZERO, |a, (_, o)| a.checked_add(o.value)).map_err(|e| e.to_string())?;
        // Size-aware upper bound for `limit` inputs + `due.len() + 1` outputs so small-surplus hot wallets
        // are never falsely marked insolvent by a worst-case 1 MiB fee reserve.
        let est_bytes = limit
            .saturating_mul(5_500)
            .saturating_add(due.len().saturating_add(1).saturating_mul(41))
            .saturating_add(256)
            .min(MAX_TX_BYTES);
        let fee_bound = Amount::from_atoms((est_bytes as u64).saturating_mul(FEE_PER_BYTE)).map_err(|e| e.to_string())?;
        let pays = fill(due, total.checked_sub(fee_bound).unwrap_or(Amount::ZERO), min);
        if pays.is_empty() {
            if limit == coins.len() {
                return Ok(None);
            }
            return Err(format!("hot wallet too fragmented: its {limit} largest coins hold {total}, short of the minimum payout {min} plus fees"));
        }
        let with_key: Vec<_> = used.iter().map(|(op, o)| (*op, o.clone(), key)).collect();
        let size = build_payment_many(chain, &with_key, registered, &pays, Some(fee_bound), change)?.0.encode().len();
        if size <= MAX_TX_BYTES {
            let fee = Amount::from_atoms((size as u64).saturating_mul(FEE_PER_BYTE)).map_err(|e| e.to_string())?;
            let (tx, fee) = build_payment_many(chain, &with_key, registered, &pays, Some(fee), change)?;
            let final_size = tx.encode().len();
            if final_size <= MAX_TX_BYTES {
                return Ok(Some(Batch { tx, fee, pays }));
            }
            if limit == 1 {
                return Err(format!("payout transaction is {final_size} bytes with a single input"));
            }
            limit = (limit * MAX_TX_BYTES / final_size).clamp(1, limit - 1);
            continue;
        }
        if limit == 1 {
            return Err(format!("payout transaction is {size} bytes with a single input"));
        }
        limit = (limit * MAX_TX_BYTES / size).clamp(1, limit - 1);
    }
}

fn fill(due: &[(Address, Amount)], cap: Amount, min: Amount) -> Vec<(Address, Amount)> {
    let mut left = cap;
    let mut out = Vec::new();
    for &(a, x) in due {
        let take = x.min(left);
        if take == Amount::ZERO || take < min {
            break;
        }
        out.push((a, take));
        left = left.checked_sub(take).unwrap_or(Amount::ZERO);
        if take < x {
            break;
        }
    }
    out
}
