use bombyx_crypto::Keypair;
use bombyx_primitives::Amount;
use bombyx_tx::Transaction;
use bombyx_wallet::Result;
use bombyx_wallet::account::build_payment_many;
use bombyx_wallet::rpc::{TxCheck, spendable, submit_tx, tx_check};

use bombyx_crypto::Address;
use bombyx_tx::ChainId;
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
    match store.open_payout()? {
        Some(p) => advance(store, w, p, tip, final_height),
        None => create(store, w, pc, tip, now),
    }
}

fn advance(store: &Store, w: &HotWallet<'_>, p: Payout, tip: u64, final_height: u64) -> Result<Step> {
    let rpc = &w.rpc;
    let tx = Transaction::decode(&p.raw).map_err(|e| format!("payout {}: stored tx: {e}", p.id))?;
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
                Err(e) if p.status == PayoutStatus::Prepared && tx_check(rpc, &tx)? == TxCheck::Missing => {
                    eprintln!("[pool] payout {} rejected by node, aborting: {e}", p.id);
                    u.status = PayoutStatus::Aborted;
                }
                Err(e) => eprintln!("[pool] payout {} rebroadcast rejected (kept): {e}", p.id),
            }
        }
        TxCheck::Conflicted => {
            u.seen_height = 0;
            u.conflict_since = if p.conflict_since == 0 { tip.max(1) } else { p.conflict_since };
            if final_height >= u.conflict_since {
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

    let coins = spendable(rpc, w.address)?;
    let balance = coins.iter().try_fold(Amount::ZERO, |a, (_, o)| a.checked_add(o.value)).map_err(|e| e.to_string())?;
    if balance <= liabilities {
        return Ok(Step::Insolvent { balance, need: liabilities });
    }
    let with_key: Vec<_> = coins.iter().map(|(op, o)| (*op, o.clone(), w.key)).collect();
    let (tx, fee) = match build_payment_many(w.chain, &with_key, &due, None, w.address) {
        Ok(v) => v,
        Err(e) if e.starts_with("insufficient spendable funds") => return Ok(Step::Insolvent { balance, need: liabilities }),
        Err(e) => return Err(e),
    };
    let need = liabilities.checked_add(fee).map_err(|e| e.to_string())?;
    if balance < need {
        return Ok(Step::Insolvent { balance, need });
    }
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
