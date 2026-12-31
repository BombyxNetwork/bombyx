#![cfg_attr(test, allow(clippy::unwrap_used, clippy::cast_possible_truncation))]

use bombyx_crypto::{Address, SpendPolicy};
use bombyx_primitives::{Amount, AmountError, Hash48};
use bombyx_tx::order::{
    avail_msg, batch_msg, challenge_msg, checkpoint_msg, close_msg, deliver_msg, dispute_msg, order_id, receipt_msg,
    ruling_msg, start_msg,
};
use bombyx_tx::{
    Authorization, BondLock, ChainId, Closing, EscrowLock, Lock, OrderAction, Party, Pending,
    Receipt, Transaction, TxOut,
};

pub const MAX_WINDOW_BLOCKS: u32 = 21_600;

pub const ANCHOR_WINDOW_BLOCKS: u64 = 30;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Customer,
    Provider,
    Gateway,
    Arbitrator,
}

impl From<Party> for Role {
    fn from(p: Party) -> Self {
        match p {
            Party::Customer => Self::Customer,
            Party::Provider => Self::Provider,
        }
    }
}

pub struct OrderContext<'a> {
    pub chain: &'a ChainId,
    pub dev_fund: Address,
    pub height: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OrderError {
    #[error("amount: {0}")]
    Amount(#[from] AmountError),
    #[error("open: {0}")]
    Open(&'static str),
    #[error("escrow input is not an order escrow")]
    NotEscrow,
    #[error("bond input missing, unexpected, or not bound to this order")]
    Bond,
    #[error("escrow value does not equal budget − settled (+ dispute deposit)")]
    Invariant,
    #[error("authorization does not match {0:?}")]
    Auth(Role),
    #[error("invalid signature")]
    Signature,
    #[error("receipt sequence must increase")]
    ReceiptSeq,
    #[error("customer cannot attach a receipt to start_close")]
    CustomerReceipt,
    #[error("cumulative amount out of range")]
    Cumulative,
    #[error("order is closing")]
    Closing,
    #[error("order is not closing")]
    NotClosing,
    #[error("challenge period has ended")]
    ChallengeEnded,
    #[error("challenge period has not ended")]
    ChallengeOpen,
    #[error("a batch is pending")]
    Pending,
    #[error("no batch is pending")]
    NoPending,
    #[error("pending batch is already disputed")]
    Disputed,
    #[error("pending batch is not disputed")]
    NotDisputed,
    #[error("review window has ended")]
    ReviewEnded,
    #[error("review window has not ended")]
    ReviewOpen,
    #[error("arbitration window has ended")]
    ArbitrationEnded,
    #[error("arbitration window has not ended")]
    ArbitrationOpen,
    #[error("penalty not allowed or exceeds remaining cap")]
    Penalty,
    #[error("batch authorization expired")]
    DeliveryLate,
    #[error("height overflow")]
    Height,
    #[error("anchor height outside the validity range")]
    Anchor,
    #[error("outputs do not match the required transition")]
    Outputs,
    #[error("not an order transaction")]
    NotOrderTx,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Split {
    pub provider: Amount,
    pub dev: Amount,
    pub miner: Amount,
}

fn miner_total(c: Amount) -> u64 {
    u64::try_from((u128::from(c.atoms()) * 2).div_ceil(100)).unwrap_or(u64::MAX)
}

fn dev_total(c: Amount) -> u64 {
    c.atoms() / 100
}

pub fn fee_split(prev: Amount, new: Amount) -> Result<Split, OrderError> {
    let delta = new.checked_sub(prev)?;
    let miner = Amount::from_atoms(miner_total(new) - miner_total(prev))?;
    let dev = Amount::from_atoms(dev_total(new) - dev_total(prev))?;
    let provider = delta.checked_sub(miner)?.checked_sub(dev)?;
    Ok(Split { provider, dev, miner })
}

fn check_auth(auth: &Authorization, who: Address, role: Role, msg: &Hash48) -> Result<(), OrderError> {
    if auth.policy.address() != who {
        return Err(OrderError::Auth(role));
    }
    match auth.policy.authorizes(msg, &auth.signature) {
        Ok(true) => Ok(()),
        _ => Err(OrderError::Signature),
    }
}

fn check_receipt(ctx: &OrderContext<'_>, e: &EscrowLock, r: &Receipt) -> Result<(), OrderError> {
    let msg = receipt_msg(ctx.chain, &e.order_id, r.seq, r.cumulative);
    check_auth(&r.auth, e.terms.customer, Role::Customer, &msg)
}

fn anchored_deadline(ctx: &OrderContext<'_>, anchor: u64, blocks: u32) -> Result<u64, OrderError> {
    let last = anchor.checked_add(ANCHOR_WINDOW_BLOCKS).ok_or(OrderError::Anchor)?;
    if ctx.height < anchor || ctx.height > last {
        return Err(OrderError::Anchor);
    }
    last.checked_add(u64::from(blocks)).ok_or(OrderError::Height)
}

fn in_range(e: &EscrowLock, c: Amount) -> Result<(), OrderError> {
    if c < e.settled || c > e.terms.budget {
        return Err(OrderError::Cumulative);
    }
    Ok(())
}

pub fn creates_order_outputs(tx: &Transaction) -> bool {
    tx.outputs().iter().any(|o| match o.lock {
        Lock::Escrow(_) => true,
        Lock::Bond(b) => b.order.is_some(),
        Lock::Pay(_) | Lock::Timed(_) => false,
    })
}

pub fn check_open(tx: &Transaction, spent: &[TxOut]) -> Result<(), OrderError> {
    let policies: Vec<Option<&SpendPolicy>> = tx.signed_inputs().iter().map(|i| i.witness.policy.as_ref()).collect();
    check_open_with(tx, spent, &policies)
}

pub fn check_open_with(tx: &Transaction, spent: &[TxOut], policies: &[Option<&SpendPolicy>]) -> Result<(), OrderError> {
    let Transaction::Transfer { inputs, outputs } = tx else {
        return Err(OrderError::Open("must be a transfer"));
    };
    let mut escrows = outputs.iter().filter_map(|o| match &o.lock {
        Lock::Escrow(e) => Some((o.value, **e)),
        _ => None,
    });
    let (value, e) = escrows.next().ok_or(OrderError::Open("no escrow output"))?;
    if escrows.next().is_some() {
        return Err(OrderError::Open("more than one escrow output"));
    }
    let mut bonds = outputs.iter().filter_map(|o| match o.lock {
        Lock::Bond(b @ BondLock { order: Some(_), .. }) => Some((o.value, b)),
        _ => None,
    });
    let (bond_value, bond) = bonds.next().ok_or(OrderError::Open("no bound bond output"))?;
    if bonds.next().is_some() {
        return Err(OrderError::Open("more than one bound bond output"));
    }

    let t = &e.terms;
    if e.settled != Amount::ZERO || e.seq != 0 || e.penalty != Amount::ZERO || e.closing.is_some() || e.pending.is_some() {
        return Err(OrderError::Open("escrow must start empty"));
    }
    if value != t.budget || t.budget == Amount::ZERO {
        return Err(OrderError::Open("escrow value must equal a non-zero budget"));
    }
    let window = |b: u32| (1..=MAX_WINDOW_BLOCKS).contains(&b);
    if !window(t.challenge_blocks) {
        return Err(OrderError::Open("challenge period out of range"));
    }
    if !window(t.review_blocks) {
        return Err(OrderError::Open("review window out of range"));
    }
    if !window(t.arb_blocks) {
        return Err(OrderError::Open("arbitration window out of range"));
    }
    if t.max_penalty > t.bond_required {
        return Err(OrderError::Open("max penalty exceeds bond requirement"));
    }
    if t.dispute_deposit > t.budget {
        return Err(OrderError::Open("dispute deposit exceeds budget"));
    }
    let first = inputs.first().ok_or(OrderError::Open("no inputs"))?.prev;
    if e.order_id != order_id(t, &first) {
        return Err(OrderError::Open("order id mismatch"));
    }
    if bond.order != Some(e.order_id) || bond.provider != t.provider || bond_value < t.bond_required {
        return Err(OrderError::Open("bond does not match terms"));
    }
    let signers: Vec<Address> = spent.iter().filter_map(|o| o.lock.signer()).collect();
    if !signers.contains(&t.customer) {
        return Err(OrderError::Open("customer did not sign"));
    }
    if !signers.contains(&t.provider) {
        return Err(OrderError::Open("provider did not sign"));
    }
    let single = |who: &Address| {
        spent.iter().zip(policies).any(|(o, p)| o.lock.signer() == Some(*who) && p.is_some_and(SpendPolicy::is_single_key))
    };
    if !single(&t.customer) {
        return Err(OrderError::Open("customer must sign with a single-key policy"));
    }
    if !single(&t.provider) {
        return Err(OrderError::Open("provider must sign with a single-key policy"));
    }
    Ok(())
}

fn pay(v: Amount, a: Address, out: &mut Vec<TxOut>) {
    if v > Amount::ZERO {
        out.push(TxOut::pay(v, a));
    }
}

fn settle_all(
    ctx: &OrderContext<'_>,
    e: &EscrowLock,
    cumulative: Amount,
    bond: &TxOut,
) -> Result<(Vec<TxOut>, Amount), OrderError> {
    in_range(e, cumulative)?;
    let s = fee_split(e.settled, cumulative)?;
    let mut out = Vec::with_capacity(4);
    pay(s.provider, e.terms.provider, &mut out);
    pay(s.dev, ctx.dev_fund, &mut out);
    pay(e.terms.budget.checked_sub(cumulative)?, e.terms.customer, &mut out);
    pay(e.penalty, e.terms.customer, &mut out);
    pay(bond.value.checked_sub(e.penalty)?, e.terms.provider, &mut out);
    Ok((out, s.miner))
}

fn resolve(
    ctx: &OrderContext<'_>,
    e: &EscrowLock,
    p: &Pending,
    accept: bool,
    penalty: Amount,
    deposit_to: Option<Address>,
) -> Result<(Vec<TxOut>, Amount), OrderError> {
    let mut next = EscrowLock { pending: None, penalty: e.penalty.checked_add(penalty)?, ..*e };
    let mut pays = Vec::with_capacity(3);
    let mut miner = Amount::ZERO;
    match (e.closing, accept) {
        (Some(c), true) => next.closing = Some(Closing { cumulative: p.cumulative, seq: p.seq, deadline: c.deadline }),
        (Some(c), false) => next.closing = Some(Closing { seq: p.seq, ..c }),
        (None, true) => {
            let s = fee_split(e.settled, p.cumulative)?;
            next.settled = p.cumulative;
            next.seq = p.seq;
            pay(s.provider, e.terms.provider, &mut pays);
            pay(s.dev, ctx.dev_fund, &mut pays);
            miner = s.miner;
        }
        (None, false) => next.seq = p.seq,
    }
    let mut out = vec![escrow_out(e.terms.budget.checked_sub(next.settled)?, next)];
    out.extend(pays);
    if let Some(a) = deposit_to {
        pay(e.terms.dispute_deposit, a, &mut out);
    }
    Ok((out, miner))
}

struct Applied {
    escrow: EscrowLock,
    pays: Vec<TxOut>,
    miner: Amount,
}

fn checkpoint(ctx: &OrderContext<'_>, e: &EscrowLock, r: &Receipt) -> Result<Applied, OrderError> {
    if e.closing.is_some() {
        return Err(OrderError::Closing);
    }
    check_receipt(ctx, e, r)?;
    if r.seq == 0 {
        return Err(OrderError::ReceiptSeq);
    }
    let c = r.cumulative;
    if c <= e.settled || c >= e.terms.budget {
        return Err(OrderError::Cumulative);
    }
    let s = fee_split(e.settled, c)?;
    let mut pays = Vec::with_capacity(2);
    pay(s.provider, e.terms.provider, &mut pays);
    pay(s.dev, ctx.dev_fund, &mut pays);
    // Receipts are ordered strictly by cumulative amount; do not let receipt.seq advance e.seq (the batch watermark).
    Ok(Applied { escrow: EscrowLock { settled: c, ..*e }, pays, miner: s.miner })
}

fn challenge(ctx: &OrderContext<'_>, e: &EscrowLock, r: &Receipt) -> Result<EscrowLock, OrderError> {
    let c = e.closing.ok_or(OrderError::NotClosing)?;
    if ctx.height > c.deadline {
        return Err(OrderError::ChallengeEnded);
    }
    check_receipt(ctx, e, r)?;
    if r.seq == 0 {
        return Err(OrderError::ReceiptSeq);
    }
    if r.cumulative <= c.cumulative || r.cumulative > e.terms.budget {
        return Err(OrderError::Cumulative);
    }
    // Challenges win strictly by higher cumulative amount regardless of receipt.seq; keep c.seq as the batch watermark.
    Ok(EscrowLock { closing: Some(Closing { cumulative: r.cumulative, seq: c.seq, deadline: c.deadline }), ..*e })
}

fn escrow_out(value: Amount, e: EscrowLock) -> TxOut {
    TxOut { value, lock: Lock::escrow(e) }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Transition {
    pub prefix: Vec<TxOut>,
    pub miner: Amount,
}

pub fn check_action(
    ctx: &OrderContext<'_>,
    tx: &Transaction,
    escrow: &TxOut,
    bond: Option<&TxOut>,
) -> Result<Amount, OrderError> {
    let Transaction::Order { action, outputs, .. } = tx else {
        return Err(OrderError::NotOrderTx);
    };
    let Transition { prefix, miner } = transition(ctx, action, escrow, bond)?;
    if outputs.len() < prefix.len() || outputs[..prefix.len()] != prefix[..] {
        return Err(OrderError::Outputs);
    }
    if !outputs[prefix.len()..].iter().all(|o| o.lock.is_pay()) {
        return Err(OrderError::Outputs);
    }
    Ok(miner)
}

pub fn transition(
    ctx: &OrderContext<'_>,
    action: &OrderAction,
    escrow: &TxOut,
    bond: Option<&TxOut>,
) -> Result<Transition, OrderError> {
    let Lock::Escrow(e) = &escrow.lock else {
        return Err(OrderError::NotEscrow);
    };
    let e: EscrowLock = **e;
    let locked_deposit = match e.pending {
        Some(Pending { arb_deadline: Some(_), .. }) => e.terms.dispute_deposit,
        _ => Amount::ZERO,
    };
    if escrow.value != e.terms.budget.checked_sub(e.settled)?.checked_add(locked_deposit)? {
        return Err(OrderError::Invariant);
    }
    let idle = || if e.pending.is_some() { Err(OrderError::Pending) } else { Ok(()) };
    let bound_bond = |b: Option<&TxOut>| -> Result<TxOut, OrderError> {
        match b {
            Some(o) if o.lock == Lock::Bond(BondLock { provider: e.terms.provider, order: Some(e.order_id) }) => Ok(o.clone()),
            _ => Err(OrderError::Bond),
        }
    };
    let no_bond = |b: Option<&TxOut>| if b.is_some() { Err(OrderError::Bond) } else { Ok(()) };

    let (prefix, miner) = match action {
        OrderAction::Checkpoint { receipt, provider } => {
            no_bond(bond)?;
            idle()?;
            let r = checkpoint(ctx, &e, receipt)?;
            let msg = checkpoint_msg(ctx.chain, &e.order_id, receipt.seq, receipt.cumulative);
            check_auth(provider, e.terms.provider, Role::Provider, &msg)?;
            let mut out = vec![escrow_out(r.escrow.terms.budget.checked_sub(r.escrow.settled)?, r.escrow)];
            out.extend(r.pays);
            (out, r.miner)
        }
        OrderAction::CoopClose { cumulative, customer, provider } => {
            let b = bound_bond(bond)?;
            idle()?;
            let msg = close_msg(ctx.chain, &e.order_id, *cumulative);
            check_auth(customer, e.terms.customer, Role::Customer, &msg)?;
            check_auth(provider, e.terms.provider, Role::Provider, &msg)?;
            settle_all(ctx, &e, *cumulative, &b)?
        }
        OrderAction::StartClose { initiator, auth, receipt, anchor } => {
            no_bond(bond)?;
            idle()?;
            if e.closing.is_some() {
                return Err(OrderError::Closing);
            }
            if *initiator == Party::Customer && receipt.is_some() {
                return Err(OrderError::CustomerReceipt);
            }
            let who = match initiator {
                Party::Customer => e.terms.customer,
                Party::Provider => e.terms.provider,
            };
            let bound = receipt.as_ref().map(|r| (r.seq, r.cumulative));
            check_auth(auth, who, (*initiator).into(), &start_msg(ctx.chain, &e.order_id, bound))?;
            let (cumulative, seq) = match receipt {
                None => (e.settled, e.seq),
                Some(r) => {
                    check_receipt(ctx, &e, r)?;
                    if r.seq == 0 {
                        return Err(OrderError::ReceiptSeq);
                    }
                    if r.cumulative <= e.settled || r.cumulative > e.terms.budget {
                        return Err(OrderError::Cumulative);
                    }
                    // Keep e.seq as the batch watermark so a receipt's seq cannot block Deliver or Challenge.
                    (r.cumulative, e.seq)
                }
            };
            let closing = Some(Closing { cumulative, seq, deadline: anchored_deadline(ctx, *anchor, e.terms.challenge_blocks)? });
            (vec![escrow_out(escrow.value, EscrowLock { closing, ..e })], Amount::ZERO)
        }
        OrderAction::Challenge { receipt, provider } => {
            no_bond(bond)?;
            idle()?;
            let next = challenge(ctx, &e, receipt)?;
            let msg = challenge_msg(ctx.chain, &e.order_id, receipt.seq, receipt.cumulative);
            check_auth(provider, e.terms.provider, Role::Provider, &msg)?;
            (vec![escrow_out(escrow.value, next)], Amount::ZERO)
        }
        OrderAction::Finalize => {
            let b = bound_bond(bond)?;
            idle()?;
            let c = e.closing.ok_or(OrderError::NotClosing)?;
            if ctx.height <= c.deadline {
                return Err(OrderError::ChallengeOpen);
            }
            settle_all(ctx, &e, c.cumulative, &b)?
        }
        OrderAction::Deliver { batch, result_commitment, gateway, provider, receipt, anchor } => {
            no_bond(bond)?;
            idle()?;
            let bound = receipt.as_ref().map(|r| (r.seq, r.cumulative));
            let pmsg = deliver_msg(
                ctx.chain,
                &e.order_id,
                batch.seq,
                batch.cumulative,
                batch.price,
                batch.deliver_by,
                &batch.input_commitment,
                result_commitment,
                bound,
            );
            check_auth(provider, e.terms.provider, Role::Provider, &pmsg)?;
            let applied = match receipt {
                None => Applied { escrow: e, pays: Vec::new(), miner: Amount::ZERO },
                Some(r) if e.closing.is_some() => Applied { escrow: challenge(ctx, &e, r)?, pays: Vec::new(), miner: Amount::ZERO },
                Some(r) => checkpoint(ctx, &e, r)?,
            };
            let e = applied.escrow;
            let (base, last_seq) = match e.closing {
                Some(c) if ctx.height > c.deadline => return Err(OrderError::ChallengeEnded),
                Some(c) => (c.cumulative, c.seq),
                None => (e.settled, e.seq),
            };
            let msg = batch_msg(
                ctx.chain,
                &e.order_id,
                batch.seq,
                batch.cumulative,
                batch.price,
                batch.deliver_by,
                &batch.input_commitment,
            );
            check_auth(&batch.auth, e.terms.customer, Role::Customer, &msg)?;
            if ctx.height > batch.deliver_by {
                return Err(OrderError::DeliveryLate);
            }
            let msg = avail_msg(ctx.chain, &e.order_id, batch.seq, result_commitment);
            check_auth(gateway, e.terms.gateway, Role::Gateway, &msg)?;
            if batch.seq <= last_seq || receipt.as_ref().is_some_and(|r| r.seq == batch.seq) {
                return Err(OrderError::ReceiptSeq);
            }
            if batch.price == Amount::ZERO || batch.cumulative != base.checked_add(batch.price)? {
                return Err(OrderError::Cumulative);
            }
            let cap_ok = if e.closing.is_some() { batch.cumulative <= e.terms.budget } else { batch.cumulative < e.terms.budget };
            if !cap_ok {
                return Err(OrderError::Cumulative);
            }
            let review_deadline = anchored_deadline(ctx, *anchor, e.terms.review_blocks)?;
            let closing = match e.closing {
                Some(c) => {
                    let floor = review_deadline.checked_add(u64::from(e.terms.challenge_blocks)).ok_or(OrderError::Height)?;
                    Some(Closing { deadline: c.deadline.max(floor), ..c })
                }
                None => None,
            };
            let pending = Pending {
                seq: batch.seq,
                cumulative: batch.cumulative,
                price: batch.price,
                input_commitment: batch.input_commitment,
                result_commitment: *result_commitment,
                review_deadline,
                arb_deadline: None,
            };
            let mut out = vec![escrow_out(e.terms.budget.checked_sub(e.settled)?, EscrowLock { closing, pending: Some(pending), ..e })];
            out.extend(applied.pays);
            (out, applied.miner)
        }
        OrderAction::Dispute { auth, anchor } => {
            no_bond(bond)?;
            let p = e.pending.ok_or(OrderError::NoPending)?;
            if p.arb_deadline.is_some() {
                return Err(OrderError::Disputed);
            }
            if ctx.height >= p.review_deadline {
                return Err(OrderError::ReviewEnded);
            }
            check_auth(auth, e.terms.customer, Role::Customer, &dispute_msg(ctx.chain, &e.order_id, p.seq))?;
            let arb_deadline = anchored_deadline(ctx, *anchor, e.terms.arb_blocks)?;
            let closing = match e.closing {
                Some(c) => {
                    let floor = arb_deadline.checked_add(u64::from(e.terms.challenge_blocks)).ok_or(OrderError::Height)?;
                    Some(Closing { deadline: c.deadline.max(floor), ..c })
                }
                None => None,
            };
            let p = Pending { arb_deadline: Some(arb_deadline), ..p };
            let value = escrow.value.checked_add(e.terms.dispute_deposit)?;
            (vec![escrow_out(value, EscrowLock { closing, pending: Some(p), ..e })], Amount::ZERO)
        }
        OrderAction::Ruling { for_provider, penalty, auth } => {
            no_bond(bond)?;
            let p = e.pending.ok_or(OrderError::NoPending)?;
            let d = p.arb_deadline.ok_or(OrderError::NotDisputed)?;
            if ctx.height >= d {
                return Err(OrderError::ArbitrationEnded);
            }
            let msg = ruling_msg(ctx.chain, &e.order_id, p.seq, *for_provider, *penalty);
            check_auth(auth, e.terms.arbitrator, Role::Arbitrator, &msg)?;
            if *for_provider {
                if *penalty != Amount::ZERO {
                    return Err(OrderError::Penalty);
                }
                resolve(ctx, &e, &p, true, Amount::ZERO, Some(e.terms.provider))?
            } else {
                if *penalty > e.terms.max_penalty.checked_sub(e.penalty)? {
                    return Err(OrderError::Penalty);
                }
                resolve(ctx, &e, &p, false, *penalty, Some(e.terms.customer))?
            }
        }
        OrderAction::Expire => {
            no_bond(bond)?;
            let p = e.pending.ok_or(OrderError::NoPending)?;
            match p.arb_deadline {
                None if ctx.height < p.review_deadline => return Err(OrderError::ReviewOpen),
                None => resolve(ctx, &e, &p, true, Amount::ZERO, None)?,
                Some(d) if ctx.height < d => return Err(OrderError::ArbitrationOpen),
                Some(_) => resolve(ctx, &e, &p, false, Amount::ZERO, Some(e.terms.customer))?,
            }
        }
    };
    Ok(Transition { prefix, miner })
}

#[cfg(test)]
mod transition_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: u64) -> Amount {
        Amount::from_atoms(v).unwrap()
    }

    #[test]
    fn split_basic() {
        let s = fee_split(a(0), a(100)).unwrap();
        assert_eq!((s.provider, s.dev, s.miner), (a(97), a(1), a(2)));
        let s = fee_split(a(0), a(1_000_000)).unwrap();
        assert_eq!((s.provider, s.dev, s.miner), (a(970_000), a(10_000), a(20_000)));
    }

    #[test]
    fn split_is_path_independent() {
        let total = 12_345u64;
        let mut acc = (0u64, 0u64, 0u64);
        for c in 1..=total {
            let s = fee_split(a(c - 1), a(c)).unwrap();
            acc.0 += s.provider.atoms();
            acc.1 += s.dev.atoms();
            acc.2 += s.miner.atoms();
        }
        let one = fee_split(a(0), a(total)).unwrap();
        assert_eq!(acc, (one.provider.atoms(), one.dev.atoms(), one.miner.atoms()));
        assert_eq!(acc.0 + acc.1 + acc.2, total);
    }

    #[test]
    fn split_never_negative_and_miner_gets_two_percent() {
        for (p, n) in [(0u64, 1u64), (99, 101), (33, 34), (1_000, 1_000), (0, 1_000_000_000_000)] {
            let s = fee_split(a(p), a(n)).unwrap();
            assert_eq!(s.provider.atoms() + s.dev.atoms() + s.miner.atoms(), n - p);
            assert!(s.miner.atoms() * 100 + 100 >= (n - p) * 2, "{p}->{n}");
        }
        assert!(fee_split(a(5), a(4)).is_err());
        for c in 0..=100_000u64 {
            assert!(fee_split(a(0), a(c)).unwrap().miner.atoms() * 100 >= c * 2);
        }
    }
}
