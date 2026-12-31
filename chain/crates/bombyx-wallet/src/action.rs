use bombyx_orders::{OrderContext, Transition, transition};
use bombyx_tx::{ChainId, OrderAction, Transaction, TxIn, placeholder_witness, sign_input};

use bombyx_crypto::{Address, Keypair};
use bombyx_primitives::{Amount, Hash48};

use crate::rpc::{Rpc, select, spendable, state};
use crate::{Result, address_of, push_pay};

pub fn anchored(action: &OrderAction, h: u64) -> (OrderAction, bool) {
    let mut a = action.clone();
    let has = match &mut a {
        OrderAction::StartClose { anchor, .. } | OrderAction::Deliver { anchor, .. } | OrderAction::Dispute { anchor, .. } => {
            *anchor = h;
            true
        }
        _ => false,
    };
    (a, has)
}

pub fn build_action(
    rpc: &Rpc,
    chain: &ChainId,
    dev_fund: Address,
    order: &Hash48,
    action: &OrderAction,
    funder: Option<&Keypair>,
) -> Result<(Transaction, u64, Amount)> {
    build_action_with_fee(rpc, chain, dev_fund, order, action, funder, Amount::ZERO)
}

pub fn build_action_with_fee(
    rpc: &Rpc,
    chain: &ChainId,
    dev_fund: Address,
    order: &Hash48,
    action: &OrderAction,
    funder: Option<&Keypair>,
    extra_fee: Amount,
) -> Result<(Transaction, u64, Amount)> {
    let s = state(rpc, order)?;
    let (escrow_in, escrow) = s.escrow.ok_or("order has no live escrow (closed or unknown)")?;
    if s.pending_in_mempool {
        return Err("another action on this order is already in the mempool".into());
    }
    let with_bond = matches!(action, OrderAction::CoopClose { .. } | OrderAction::Finalize);
    let (bond_in, bond) = match (&s.bond, with_bond) {
        (Some((op, o)), true) => (Some(*op), Some(o)),
        (None, true) => return Err("order has no bound bond".into()),
        (_, false) => (None, None),
    };
    let height = s.mining_height;
    let (action, _) = anchored(action, height);
    let action = &action;
    let ctx = OrderContext { chain, dev_fund, height };
    let Transition { mut prefix, miner } = transition(&ctx, action, &escrow, bond).map_err(|e| e.to_string())?;
    let total_miner = miner.checked_add(extra_fee).map_err(|e| e.to_string())?;
    let need = Amount::sum(prefix.iter().map(|o| o.value)).and_then(|v| v.checked_add(total_miner)).map_err(|e| e.to_string())?;
    let have = Amount::sum([escrow.value, bond.map_or(Amount::ZERO, |b| b.value)]).map_err(|e| e.to_string())?;
    let mut funding = Vec::new();
    let mut funding_spent = Vec::new();
    if need > have {
        let kp = funder.ok_or("this action needs a funding input (--key)")?;
        let me = address_of(kp);
        let short = need.checked_sub(have).map_err(|e| e.to_string())?;
        let (picked, total) = select(&spendable(rpc, me)?, short)?;
        for (op, o) in picked {
            funding.push(TxIn { prev: op, witness: placeholder_witness(kp).map_err(|e| e.to_string())? });
            funding_spent.push(o);
        }
        push_pay(&mut prefix, total.checked_sub(short).map_err(|e| e.to_string())?, me);
    } else if need < have {
        return Err(format!("internal: inputs {have} exceed required outputs + miner share {need}"));
    }
    let mut tx = Transaction::Order { escrow_in, bond_in, action: action.clone(), funding, outputs: prefix };
    if let Some(kp) = funder.filter(|_| !funding_spent.is_empty()) {
        for i in 0..funding_spent.len() {
            sign_input(chain, &mut tx, &funding_spent, i, kp).map_err(|e| e.to_string())?;
        }
    }
    Ok((tx, height, total_miner))
}

