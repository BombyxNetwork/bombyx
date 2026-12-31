use bombyx_crypto::{Keypair, SpendPolicy};
use bombyx_tx::{BatchAuth, OrderTerms, OutPoint, TxIn, authorize, placeholder_witness};

use super::*;

const H: u64 = 100;
const K: u64 = ANCHOR_WINDOW_BLOCKS;
const BUDGET: u64 = 1_000_000;
const BOND: u64 = 200_000;
const DEP: u64 = 50_000;
const MAXP: u64 = 100_000;
const CHALLENGE: u32 = 5;
const REVIEW: u32 = 3;
const ARB: u32 = 4;
const INPUT: Hash48 = Hash48([0x1A; 48]);
const RESULT: Hash48 = Hash48([0xEE; 48]);

fn a(v: u64) -> Amount {
    Amount::from_atoms(v).unwrap()
}

fn addr(k: &Keypair) -> Address {
    SpendPolicy::MlDsa65(k.public_key().clone()).address()
}

struct F {
    chain: ChainId,
    cust: Keypair,
    prov: Keypair,
    gw: Keypair,
    arb: Keypair,
    other: Keypair,
    dev: Address,
}

impl F {
    fn new() -> Self {
        Self {
            chain: ChainId::from_network("devnet"),
            cust: Keypair::from_seed(&[1; 32]),
            prov: Keypair::from_seed(&[2; 32]),
            gw: Keypair::from_seed(&[4; 32]),
            arb: Keypair::from_seed(&[5; 32]),
            other: Keypair::from_seed(&[9; 32]),
            dev: addr(&Keypair::from_seed(&[6; 32])),
        }
    }

    fn ctx(&self, height: u64) -> OrderContext<'_> {
        OrderContext { chain: &self.chain, dev_fund: self.dev, height }
    }

    fn terms(&self) -> OrderTerms {
        OrderTerms {
            customer: addr(&self.cust),
            provider: addr(&self.prov),
            gateway: addr(&self.gw),
            arbitrator: addr(&self.arb),
            budget: a(BUDGET),
            bond_required: a(BOND),
            dispute_deposit: a(DEP),
            max_penalty: a(MAXP),
            challenge_blocks: CHALLENGE,
            review_blocks: REVIEW,
            arb_blocks: ARB,
        }
    }

    fn open(&self) -> EscrowLock {
        EscrowLock {
            order_id: Hash48([0x0D; 48]),
            terms: self.terms(),
            settled: Amount::ZERO,
            seq: 0,
            penalty: Amount::ZERO,
            closing: None,
            pending: None,
        }
    }

    fn out(e: EscrowLock) -> TxOut {
        let mut v = e.terms.budget.checked_sub(e.settled).unwrap();
        if matches!(e.pending, Some(Pending { arb_deadline: Some(_), .. })) {
            v = v.checked_add(e.terms.dispute_deposit).unwrap();
        }
        escrow_out(v, e)
    }

    fn bond(e: &EscrowLock) -> TxOut {
        TxOut { value: a(BOND), lock: Lock::Bond(BondLock { provider: e.terms.provider, order: Some(e.order_id) }) }
    }

    fn sign(k: &Keypair, msg: &Hash48) -> Authorization {
        authorize(k, msg).unwrap()
    }

    fn receipt(&self, k: &Keypair, e: &EscrowLock, seq: u64, cum: u64) -> Receipt {
        Receipt { seq, cumulative: a(cum), auth: Self::sign(k, &receipt_msg(&self.chain, &e.order_id, seq, a(cum))) }
    }

    fn checkpoint_action(&self, ck: &Keypair, pk: &Keypair, e: &EscrowLock, seq: u64, cum: u64) -> OrderAction {
        let receipt = self.receipt(ck, e, seq, cum);
        let provider = Self::sign(pk, &checkpoint_msg(&self.chain, &e.order_id, seq, a(cum)));
        OrderAction::Checkpoint { receipt, provider }
    }

    fn challenge_action(&self, ck: &Keypair, pk: &Keypair, e: &EscrowLock, seq: u64, cum: u64) -> OrderAction {
        let receipt = self.receipt(ck, e, seq, cum);
        let provider = Self::sign(pk, &challenge_msg(&self.chain, &e.order_id, seq, a(cum)));
        OrderAction::Challenge { receipt, provider }
    }

    fn batch(&self, k: &Keypair, e: &EscrowLock, seq: u64, cum: Amount, price: Amount, deliver_by: u64) -> BatchAuth {
        let msg = batch_msg(&self.chain, &e.order_id, seq, cum, price, deliver_by, &INPUT);
        BatchAuth { seq, cumulative: cum, price, deliver_by, input_commitment: INPUT, auth: Self::sign(k, &msg) }
    }

    fn deliver(&self, e: &EscrowLock, seq: u64, price: u64, receipt: Option<Receipt>) -> OrderAction {
        let base = receipt.as_ref().map_or_else(|| e.closing.map_or(e.settled, |c| c.cumulative), |r| r.cumulative);
        let cum = base.checked_add(a(price)).unwrap();
        let batch = self.batch(&self.cust, e, seq, cum, a(price), H + 10);
        let gateway = Self::sign(&self.gw, &avail_msg(&self.chain, &e.order_id, seq, &RESULT));
        let bound = receipt.as_ref().map(|r| (r.seq, r.cumulative));
        let provider = Self::sign(
            &self.prov,
            &deliver_msg(&self.chain, &e.order_id, seq, cum, a(price), H + 10, &INPUT, &RESULT, bound),
        );
        OrderAction::Deliver { batch, result_commitment: RESULT, gateway, provider, receipt, anchor: H }
    }

    fn run(&self, h: u64, e: &EscrowLock, action: &OrderAction, bond: Option<&TxOut>) -> Result<Transition, OrderError> {
        transition(&self.ctx(h), action, &Self::out(*e), bond)
    }

    fn pending(&self, e: &EscrowLock) -> EscrowLock {
        next(&self.run(H, e, &self.deliver(e, 1, 100_000, None), None).unwrap())
    }

    fn disputed(&self, e: &EscrowLock) -> EscrowLock {
        let p = e.pending.unwrap();
        let auth = Self::sign(&self.cust, &dispute_msg(&self.chain, &e.order_id, p.seq));
        next(&self.run(H + 1, e, &OrderAction::Dispute { auth, anchor: H + 1 }, None).unwrap())
    }

    fn ruling(&self, k: &Keypair, e: &EscrowLock, for_provider: bool, penalty: u64) -> OrderAction {
        let seq = e.pending.unwrap().seq;
        let auth = Self::sign(k, &ruling_msg(&self.chain, &e.order_id, seq, for_provider, a(penalty)));
        OrderAction::Ruling { for_provider, penalty: a(penalty), auth }
    }

    fn close_action(&self, ck: &Keypair, pk: &Keypair, e: &EscrowLock, cum: u64) -> OrderAction {
        let msg = close_msg(&self.chain, &e.order_id, a(cum));
        OrderAction::CoopClose { cumulative: a(cum), customer: Self::sign(ck, &msg), provider: Self::sign(pk, &msg) }
    }

    fn start(&self, k: &Keypair, who: Party, e: &EscrowLock, receipt: Option<Receipt>, anchor: u64) -> OrderAction {
        let bound = receipt.as_ref().map(|r| (r.seq, r.cumulative));
        OrderAction::StartClose {
            initiator: who,
            auth: Self::sign(k, &start_msg(&self.chain, &e.order_id, bound)),
            receipt,
            anchor,
        }
    }
}

fn next(t: &Transition) -> EscrowLock {
    match &t.prefix[0].lock {
        Lock::Escrow(e) => **e,
        _ => panic!("prefix[0] is not an escrow"),
    }
}

fn closing(e: &EscrowLock, cum: u64, seq: u64, deadline: u64) -> EscrowLock {
    EscrowLock { closing: Some(Closing { cumulative: a(cum), seq, deadline }), ..*e }
}

fn err(r: Result<Transition, OrderError>) -> OrderError {
    r.unwrap_err()
}

#[test]
fn checkpoint_settles_and_splits() {
    let f = F::new();
    let e = f.open();
    let t = f.run(H, &e, &f.checkpoint_action(&f.cust, &f.prov, &e, 1, 400_000), None).unwrap();
    assert_eq!(
        t.prefix,
        vec![
            escrow_out(a(600_000), EscrowLock { settled: a(400_000), seq: 0, ..e }),
            TxOut::pay(a(388_000), e.terms.provider),
            TxOut::pay(a(4_000), f.dev),
        ]
    );
    assert_eq!(t.miner, a(8_000));
}

#[test]
fn checkpoint_rejects_wrong_signer_and_forged_signature() {
    let f = F::new();
    let e = f.open();
    let by_provider = f.checkpoint_action(&f.prov, &f.prov, &e, 1, 400_000);
    assert_eq!(err(f.run(H, &e, &by_provider, None)), OrderError::Auth(Role::Customer));
    let by_customer_as_provider = f.checkpoint_action(&f.cust, &f.cust, &e, 1, 400_000);
    assert_eq!(err(f.run(H, &e, &by_customer_as_provider, None)), OrderError::Auth(Role::Provider));
    let mut r = f.receipt(&f.cust, &e, 1, 500_000);
    r.cumulative = a(400_000);
    let prov = F::sign(&f.prov, &checkpoint_msg(&f.chain, &e.order_id, 1, a(400_000)));
    assert_eq!(err(f.run(H, &e, &OrderAction::Checkpoint { receipt: r, provider: prov }, None)), OrderError::Signature);
    // Provider auth over a different (seq, cumulative) cannot be reused to substitute receipt.
    let receipt = f.receipt(&f.cust, &e, 1, 400_000);
    let wrong_prov = F::sign(&f.prov, &checkpoint_msg(&f.chain, &e.order_id, 1, a(500_000)));
    assert_eq!(
        err(f.run(H, &e, &OrderAction::Checkpoint { receipt, provider: wrong_prov }, None)),
        OrderError::Signature
    );
}

#[test]
fn checkpoint_rejects_zero_seq_and_orders_by_cumulative() {
    let f = F::new();
    let e = EscrowLock { settled: a(100_000), seq: 3, ..f.open() };
    assert_eq!(err(f.run(H, &e, &f.checkpoint_action(&f.cust, &f.prov, &e, 0, 400_000), None)), OrderError::ReceiptSeq);
    // Finding 9 Addendum: a receipt with lower seq but higher cumulative succeeds and does NOT overwrite e.seq.
    let t = f.run(H, &e, &f.checkpoint_action(&f.cust, &f.prov, &e, 2, 400_000), None).unwrap();
    let n = next(&t);
    assert_eq!((n.settled, n.seq), (a(400_000), 3));
    // Even after a seq = u64::MAX tiny-cumulative checkpoint, higher-cumulative receipts and Deliver remain unblocked.
    let e_max = next(&f.run(H, &e, &f.checkpoint_action(&f.cust, &f.prov, &e, u64::MAX, 100_100), None).unwrap());
    assert_eq!((e_max.settled, e_max.seq), (a(100_100), 3));
    let n2 = next(&f.run(H, &e_max, &f.checkpoint_action(&f.cust, &f.prov, &e_max, 1, 500_000), None).unwrap());
    assert_eq!((n2.settled, n2.seq), (a(500_000), 3));
    assert!(f.run(H, &e_max, &f.deliver(&e_max, 4, 100_000, None), None).is_ok());
}

#[test]
fn checkpoint_rejects_cumulative_out_of_range() {
    let f = F::new();
    let e = EscrowLock { settled: a(100_000), seq: 3, ..f.open() };
    for cum in [BUDGET, 100_000, 50_000] {
        assert_eq!(
            err(f.run(H, &e, &f.checkpoint_action(&f.cust, &f.prov, &e, 4, cum), None)),
            OrderError::Cumulative,
            "{cum}"
        );
    }
}

#[test]
fn checkpoint_rejects_bond_input_and_closing_order() {
    let f = F::new();
    let e = f.open();
    let act = f.checkpoint_action(&f.cust, &f.prov, &e, 1, 400_000);
    assert_eq!(err(f.run(H, &e, &act, Some(&F::bond(&e)))), OrderError::Bond);
    assert_eq!(err(f.run(H, &closing(&e, 0, 0, H + 5), &act, None)), OrderError::Closing);
}

#[test]
fn coop_close_settles_everything() {
    let f = F::new();
    let e = f.open();
    let t = f.run(H, &e, &f.close_action(&f.cust, &f.prov, &e, 400_000), Some(&F::bond(&e))).unwrap();
    assert_eq!(
        t.prefix,
        vec![
            TxOut::pay(a(388_000), e.terms.provider),
            TxOut::pay(a(4_000), f.dev),
            TxOut::pay(a(600_000), e.terms.customer),
            TxOut::pay(a(BOND), e.terms.provider),
        ]
    );
    assert_eq!(t.miner, a(8_000));
}

#[test]
fn coop_close_requires_both_signatures() {
    let f = F::new();
    let e = f.open();
    let bond = F::bond(&e);
    assert_eq!(err(f.run(H, &e, &f.close_action(&f.cust, &f.cust, &e, 400_000), Some(&bond))), OrderError::Auth(Role::Provider));
    assert_eq!(err(f.run(H, &e, &f.close_action(&f.other, &f.prov, &e, 400_000), Some(&bond))), OrderError::Auth(Role::Customer));
}

#[test]
fn coop_close_requires_this_orders_bond() {
    let f = F::new();
    let e = f.open();
    let act = f.close_action(&f.cust, &f.prov, &e, 400_000);
    assert_eq!(err(f.run(H, &e, &act, None)), OrderError::Bond);
    for order in [Some(Hash48([9; 48])), None] {
        let b = TxOut { value: a(BOND), lock: Lock::Bond(BondLock { provider: e.terms.provider, order }) };
        assert_eq!(err(f.run(H, &e, &act, Some(&b))), OrderError::Bond);
    }
    let b = TxOut { value: a(BOND), lock: Lock::Bond(BondLock { provider: e.terms.customer, order: Some(e.order_id) }) };
    assert_eq!(err(f.run(H, &e, &act, Some(&b))), OrderError::Bond);
}

#[test]
fn coop_close_pays_penalty_from_bond_and_rejects_over_budget() {
    let f = F::new();
    let e = EscrowLock { penalty: a(30_000), ..f.open() };
    let t = f.run(H, &e, &f.close_action(&f.cust, &f.prov, &e, 0), Some(&F::bond(&e))).unwrap();
    assert_eq!(
        t.prefix,
        vec![
            TxOut::pay(a(BUDGET), e.terms.customer),
            TxOut::pay(a(30_000), e.terms.customer),
            TxOut::pay(a(170_000), e.terms.provider),
        ]
    );
    assert_eq!(t.miner, Amount::ZERO);
    let over = f.close_action(&f.cust, &f.prov, &e, BUDGET + 1);
    assert_eq!(err(f.run(H, &e, &over, Some(&F::bond(&e)))), OrderError::Cumulative);
}

#[test]
fn start_close_without_receipt_sets_anchored_deadline() {
    let f = F::new();
    let e = f.open();
    let t = f.run(H, &e, &f.start(&f.cust, Party::Customer, &e, None, H), None).unwrap();
    assert_eq!(t.prefix, vec![escrow_out(a(BUDGET), closing(&e, 0, 0, H + K + u64::from(CHALLENGE)))]);
    assert_eq!(t.miner, Amount::ZERO);
    let t = f.run(H, &e, &f.start(&f.cust, Party::Customer, &e, None, H - K), None).unwrap();
    assert_eq!(next(&t).closing.unwrap().deadline, H + u64::from(CHALLENGE));
}

#[test]
fn start_close_by_provider_with_receipt() {
    let f = F::new();
    let e = EscrowLock { settled: a(100_000), seq: 1, ..f.open() };
    let act = f.start(&f.prov, Party::Provider, &e, Some(f.receipt(&f.cust, &e, 2, 300_000)), H);
    let t = f.run(H, &e, &act, None).unwrap();
    // Receipt advances closing.cumulative while keeping closing.seq at e.seq (the batch watermark).
    assert_eq!(t.prefix, vec![escrow_out(a(900_000), closing(&e, 300_000, 1, H + K + u64::from(CHALLENGE)))]);
    let zero_seq = f.start(&f.prov, Party::Provider, &e, Some(f.receipt(&f.cust, &e, 0, 300_000)), H);
    assert_eq!(err(f.run(H, &e, &zero_seq, None)), OrderError::ReceiptSeq);
    let low_cum = f.start(&f.prov, Party::Provider, &e, Some(f.receipt(&f.cust, &e, 2, 100_000)), H);
    assert_eq!(err(f.run(H, &e, &low_cum, None)), OrderError::Cumulative);
}

#[test]
fn start_close_rejects_second_close_and_wrong_initiator_key() {
    let f = F::new();
    let e = f.open();
    let c = closing(&e, 0, 0, H + 5);
    assert_eq!(err(f.run(H, &c, &f.start(&f.cust, Party::Customer, &c, None, H), None)), OrderError::Closing);
    assert_eq!(err(f.run(H, &e, &f.start(&f.cust, Party::Provider, &e, None, H), None)), OrderError::Auth(Role::Provider));
    assert_eq!(err(f.run(H, &e, &f.start(&f.cust, Party::Customer, &e, None, H), Some(&F::bond(&e)))), OrderError::Bond);
}

#[test]
fn start_close_rejects_anchor_outside_validity() {
    let f = F::new();
    let e = f.open();
    for anchor in [H + 1, H - K - 1, u64::MAX] {
        assert_eq!(err(f.run(H, &e, &f.start(&f.cust, Party::Customer, &e, None, anchor), None)), OrderError::Anchor, "{anchor}");
    }
}

#[test]
fn challenge_updates_closing_without_extending_deadline() {
    let f = F::new();
    let e = closing(&f.open(), 100_000, 1, H + 5);
    let t = f.run(H + 5, &e, &f.challenge_action(&f.cust, &f.prov, &e, 2, 300_000), None).unwrap();
    assert_eq!(t.prefix, vec![escrow_out(a(BUDGET), closing(&e, 300_000, 1, H + 5))]);
    assert_eq!(t.miner, Amount::ZERO);
    // Finding 9: a higher-cumulative receipt wins Challenge even when closing.seq == u64::MAX.
    let e_max = closing(&f.open(), 100_000, u64::MAX, H + 5);
    let t2 = f.run(H + 5, &e_max, &f.challenge_action(&f.cust, &f.prov, &e_max, 1, 480_000), None).unwrap();
    assert_eq!(t2.prefix, vec![escrow_out(a(BUDGET), closing(&e_max, 480_000, u64::MAX, H + 5))]);
}

#[test]
fn challenge_rejections() {
    let f = F::new();
    let e = closing(&f.open(), 100_000, 1, H + 5);
    let ok = f.challenge_action(&f.cust, &f.prov, &e, 2, 300_000);
    assert_eq!(err(f.run(H + 6, &e, &ok, None)), OrderError::ChallengeEnded);
    assert_eq!(err(f.run(H, &f.open(), &ok, None)), OrderError::NotClosing);
    let zero_seq = f.challenge_action(&f.cust, &f.prov, &e, 0, 300_000);
    assert_eq!(err(f.run(H, &e, &zero_seq, None)), OrderError::ReceiptSeq);
    for bad_cum in [0, 50_000, 100_000, BUDGET + 1] {
        let bad = f.challenge_action(&f.cust, &f.prov, &e, 2, bad_cum);
        assert_eq!(err(f.run(H, &e, &bad, None)), OrderError::Cumulative, "{bad_cum}");
    }
    let forged = f.challenge_action(&f.prov, &f.prov, &e, 2, 300_000);
    assert_eq!(err(f.run(H, &e, &forged, None)), OrderError::Auth(Role::Customer));
    let no_provider = f.challenge_action(&f.cust, &f.cust, &e, 2, 300_000);
    assert_eq!(err(f.run(H, &e, &no_provider, None)), OrderError::Auth(Role::Provider));
}

#[test]
fn security_poc_customer_cannot_downgrade_or_poison_order_close_and_escrow() {
    let f = F::new();
    let e = f.open();

    // PoC 1: Customer tries to downgrade closing.cumulative back to e.settled via Challenge.
    let c = closing(&e, 800_000, 10, H + 50);
    let downgrade_cust = f.challenge_action(&f.cust, &f.cust, &c, 11, 0);
    assert_eq!(err(f.run(H + 5, &c, &downgrade_cust, None)), OrderError::Cumulative);
    // Even if provider somehow co-signed a lower/equal cumulative receipt, consensus still rejects downgrade.
    let downgrade_both = f.challenge_action(&f.cust, &f.prov, &c, 11, 0);
    assert_eq!(err(f.run(H + 5, &c, &downgrade_both, None)), OrderError::Cumulative);
    let equal_both = f.challenge_action(&f.cust, &f.prov, &c, 11, 800_000);
    assert_eq!(err(f.run(H + 5, &c, &equal_both, None)), OrderError::Cumulative);

    // PoC 2A: Customer tries zero-cost StartClose with seq = u64::MAX, cumulative = e.settled to block Challenge/Deliver.
    let poison_start = f.start(&f.cust, Party::Customer, &e, Some(f.receipt(&f.cust, &e, u64::MAX, 0)), H);
    assert_eq!(err(f.run(H, &e, &poison_start, None)), OrderError::CustomerReceipt);

    // PoC 2B: Customer tries 1-atom Challenge seq = u64::MAX poisoning without provider authorization.
    let c0 = closing(&e, 0, 0, H + 50);
    let poison_challenge = f.challenge_action(&f.cust, &f.cust, &c0, u64::MAX, 1);
    assert_eq!(err(f.run(H + 1, &c0, &poison_challenge, None)), OrderError::Auth(Role::Provider));

    // PoC 2C: Customer tries 1-atom Checkpoint seq/settled poisoning without provider authorization.
    let poison_checkpoint = f.checkpoint_action(&f.cust, &f.cust, &e, u64::MAX, 1);
    assert_eq!(err(f.run(H, &e, &poison_checkpoint, None)), OrderError::Auth(Role::Provider));

    // PoC 2D: Mempool attacker copies Provider's StartClose auth and substitutes/injects a poisoned receipt.
    let good_rc = f.receipt(&f.cust, &e, 5, 500_000);
    let prov_start = f.start(&f.prov, Party::Provider, &e, Some(good_rc), H);
    let OrderAction::StartClose { auth: prov_auth, .. } = prov_start else { unreachable!() };
    let substituted = OrderAction::StartClose {
        initiator: Party::Provider,
        auth: prov_auth.clone(),
        receipt: Some(f.receipt(&f.cust, &e, u64::MAX, 1)),
        anchor: H,
    };
    assert_eq!(err(f.run(H, &e, &substituted, None)), OrderError::Signature);
    let stripped = OrderAction::StartClose { initiator: Party::Provider, auth: prov_auth, receipt: None, anchor: H };
    assert_eq!(err(f.run(H, &e, &stripped, None)), OrderError::Signature);

    let prov_start_none = f.start(&f.prov, Party::Provider, &e, None, H);
    let OrderAction::StartClose { auth: prov_auth_none, .. } = prov_start_none else { unreachable!() };
    let injected = OrderAction::StartClose {
        initiator: Party::Provider,
        auth: prov_auth_none,
        receipt: Some(f.receipt(&f.cust, &e, u64::MAX, 1)),
        anchor: H,
    };
    assert_eq!(err(f.run(H, &e, &injected, None)), OrderError::Signature);

    // Provider StartClose with a zero-delta receipt (cumulative == e.settled) is also rejected.
    let noop_start = f.start(&f.prov, Party::Provider, &e, Some(f.receipt(&f.cust, &e, 1, 0)), H);
    assert_eq!(err(f.run(H, &e, &noop_start, None)), OrderError::Cumulative);

    // PoC 1 (via Deliver while closing): attached receipt cannot downgrade closing.cumulative.
    let deliver_downgrade = f.deliver(&c, 12, 100_000, Some(f.receipt(&f.cust, &c, 11, 200_000)));
    assert_eq!(err(f.run(H + 5, &c, &deliver_downgrade, None)), OrderError::Cumulative);

    // Cross-domain separation: even if customer == provider, receipt_msg sig cannot serve as checkpoint/challenge provider auth.
    let mut self_order = e;
    self_order.terms.provider = self_order.terms.customer;
    let rc = f.receipt(&f.cust, &self_order, 1, 400_000);
    let reused_cp = OrderAction::Checkpoint { receipt: rc.clone(), provider: rc.auth.clone() };
    assert_eq!(err(f.run(H, &self_order, &reused_cp, None)), OrderError::Signature);
    let self_closing = closing(&self_order, 0, 0, H + 50);
    let reused_ch = OrderAction::Challenge { receipt: rc.clone(), provider: rc.auth };
    assert_eq!(err(f.run(H, &self_closing, &reused_ch, None)), OrderError::Signature);
}

#[test]
fn finalize_after_challenge_period_settles() {
    let f = F::new();
    let e = closing(&EscrowLock { settled: a(100_000), seq: 1, ..f.open() }, 300_000, 2, H);
    let t = f.run(H + 1, &e, &OrderAction::Finalize, Some(&F::bond(&e))).unwrap();
    assert_eq!(
        t.prefix,
        vec![
            TxOut::pay(a(194_000), e.terms.provider),
            TxOut::pay(a(2_000), f.dev),
            TxOut::pay(a(700_000), e.terms.customer),
            TxOut::pay(a(BOND), e.terms.provider),
        ]
    );
    assert_eq!(t.miner, a(4_000));
}

#[test]
fn finalize_rejections() {
    let f = F::new();
    let e = closing(&f.open(), 300_000, 2, H);
    assert_eq!(err(f.run(H, &e, &OrderAction::Finalize, Some(&F::bond(&e)))), OrderError::ChallengeOpen);
    assert_eq!(err(f.run(H + 1, &e, &OrderAction::Finalize, None)), OrderError::Bond);
    let o = f.open();
    assert_eq!(err(f.run(H + 1, &o, &OrderAction::Finalize, Some(&F::bond(&o)))), OrderError::NotClosing);
}

#[test]
fn deliver_opens_review_window() {
    let f = F::new();
    let e = f.open();
    let t = f.run(H, &e, &f.deliver(&e, 1, 100_000, None), None).unwrap();
    let p = Pending {
        seq: 1,
        cumulative: a(100_000),
        price: a(100_000),
        input_commitment: INPUT,
        result_commitment: RESULT,
        review_deadline: H + K + u64::from(REVIEW),
        arb_deadline: None,
    };
    assert_eq!(t.prefix, vec![escrow_out(a(BUDGET), EscrowLock { pending: Some(p), ..e })]);
    assert_eq!(t.miner, Amount::ZERO);
}

#[test]
fn deliver_rejects_late_and_wrong_signers() {
    let f = F::new();
    let e = f.open();
    let prov = F::sign(&f.prov, &deliver_msg(&f.chain, &e.order_id, 1, a(100_000), a(100_000), H + 10, &INPUT, &RESULT, None));
    let with = |batch: BatchAuth, gateway: Authorization, provider: Authorization| OrderAction::Deliver {
        batch,
        result_commitment: RESULT,
        gateway,
        provider,
        receipt: None,
        anchor: H,
    };
    let gw = F::sign(&f.gw, &avail_msg(&f.chain, &e.order_id, 1, &RESULT));
    let late = f.batch(&f.cust, &e, 1, a(100_000), a(100_000), H - 1);
    let late_prov = F::sign(&f.prov, &deliver_msg(&f.chain, &e.order_id, 1, a(100_000), a(100_000), H - 1, &INPUT, &RESULT, None));
    assert_eq!(err(f.run(H, &e, &with(late, gw.clone(), late_prov), None)), OrderError::DeliveryLate);
    let by_prov = f.batch(&f.prov, &e, 1, a(100_000), a(100_000), H + 10);
    assert_eq!(err(f.run(H, &e, &with(by_prov, gw.clone(), prov.clone()), None)), OrderError::Auth(Role::Customer));
    let ok = f.batch(&f.cust, &e, 1, a(100_000), a(100_000), H + 10);
    let bad_gw = F::sign(&f.other, &avail_msg(&f.chain, &e.order_id, 1, &RESULT));
    assert_eq!(err(f.run(H, &e, &with(ok.clone(), bad_gw, prov.clone()), None)), OrderError::Auth(Role::Gateway));
    let bad_prov = F::sign(&f.cust, &deliver_msg(&f.chain, &e.order_id, 1, a(100_000), a(100_000), H + 10, &INPUT, &RESULT, None));
    assert_eq!(err(f.run(H, &e, &with(ok.clone(), gw.clone(), bad_prov), None)), OrderError::Auth(Role::Provider));
    let wrong_msg_prov = F::sign(&f.prov, &deliver_msg(&f.chain, &e.order_id, 1, a(200_000), a(100_000), H + 10, &INPUT, &RESULT, None));
    assert_eq!(err(f.run(H, &e, &with(ok.clone(), gw.clone(), wrong_msg_prov), None)), OrderError::Signature);
    // Swapping batch.input_commitment with a customer-forged batch must be rejected by provider deliver_msg binding.
    let mut swapped = ok;
    swapped.input_commitment = Hash48([0x99; 48]);
    swapped.auth = F::sign(&f.cust, &batch_msg(&f.chain, &e.order_id, swapped.seq, swapped.cumulative, swapped.price, swapped.deliver_by, &swapped.input_commitment));
    assert_eq!(err(f.run(H, &e, &with(swapped, gw, prov), None)), OrderError::Signature);
}

#[test]
fn deliver_rejects_inconsistent_cumulative_and_full_budget_while_open() {
    let f = F::new();
    let e = f.open();
    let gw = F::sign(&f.gw, &avail_msg(&f.chain, &e.order_id, 1, &RESULT));
    let with = |batch: BatchAuth| {
        let provider = F::sign(
            &f.prov,
            &deliver_msg(
                &f.chain,
                &e.order_id,
                batch.seq,
                batch.cumulative,
                batch.price,
                batch.deliver_by,
                &batch.input_commitment,
                &RESULT,
                None,
            ),
        );
        OrderAction::Deliver { batch, result_commitment: RESULT, gateway: gw.clone(), provider, receipt: None, anchor: H }
    };
    for (cum, price) in [(150_000, 100_000), (0, 0)] {
        let b = f.batch(&f.cust, &e, 1, a(cum), a(price), H + 10);
        assert_eq!(err(f.run(H, &e, &with(b), None)), OrderError::Cumulative, "{cum}/{price}");
    }
    assert_eq!(err(f.run(H, &e, &f.deliver(&e, 1, BUDGET, None), None)), OrderError::Cumulative);
    let c = closing(&e, 0, 0, H + 5);
    assert!(f.run(H, &c, &f.deliver(&c, 1, BUDGET, None), None).is_ok());
    assert_eq!(err(f.run(H, &c, &f.deliver(&c, 1, BUDGET + 1, None), None)), OrderError::Cumulative);
}

#[test]
fn deliver_rejects_stale_sequence_and_after_challenge_period() {
    let f = F::new();
    let e = EscrowLock { settled: a(100_000), seq: 3, ..f.open() };
    assert_eq!(err(f.run(H, &e, &f.deliver(&e, 3, 100_000, None), None)), OrderError::ReceiptSeq);
    let c = closing(&f.open(), 0, 0, H - 1);
    assert_eq!(err(f.run(H, &c, &f.deliver(&c, 1, 100_000, None), None)), OrderError::ChallengeEnded);
}

#[test]
fn deliver_with_receipt_checkpoints_first() {
    let f = F::new();
    let e = f.open();
    let t = f.run(H, &e, &f.deliver(&e, 2, 100_000, Some(f.receipt(&f.cust, &e, 1, 400_000))), None).unwrap();
    let n = next(&t);
    assert_eq!((n.settled, n.seq), (a(400_000), 0));
    let p = n.pending.unwrap();
    assert_eq!((p.seq, p.cumulative, p.price), (2, a(500_000), a(100_000)));
    assert_eq!(t.prefix[0].value, a(600_000));
    assert_eq!(t.prefix[1..], [TxOut::pay(a(388_000), e.terms.provider), TxOut::pay(a(4_000), f.dev)]);
    assert_eq!(t.miner, a(8_000));
    let same = f.deliver(&e, 1, 100_000, Some(f.receipt(&f.cust, &e, 1, 400_000)));
    assert_eq!(err(f.run(H, &e, &same, None)), OrderError::ReceiptSeq);
}

#[test]
fn pending_batch_freezes_every_other_action() {
    let f = F::new();
    let e = f.pending(&f.open());
    let bond = F::bond(&e);
    let cases = [
        (f.checkpoint_action(&f.cust, &f.prov, &e, 2, 400_000), None),
        (f.start(&f.cust, Party::Customer, &e, None, H), None),
        (f.challenge_action(&f.cust, &f.prov, &e, 2, 400_000), None),
        (f.deliver(&e, 2, 100_000, None), None),
        (f.close_action(&f.cust, &f.prov, &e, 400_000), Some(&bond)),
        (OrderAction::Finalize, Some(&bond)),
    ];
    for (act, b) in cases {
        assert_eq!(err(f.run(H, &e, &act, b)), OrderError::Pending, "{act:?}");
    }
}

#[test]
fn dispute_locks_deposit_and_fixes_arbitration_deadline() {
    let f = F::new();
    let e = f.pending(&f.open());
    let auth = F::sign(&f.cust, &dispute_msg(&f.chain, &e.order_id, 1));
    let t = f.run(H + 1, &e, &OrderAction::Dispute { auth, anchor: H + 1 }, None).unwrap();
    let p = Pending { arb_deadline: Some(H + 1 + K + u64::from(ARB)), ..e.pending.unwrap() };
    assert_eq!(t.prefix, vec![escrow_out(a(BUDGET + DEP), EscrowLock { pending: Some(p), ..e })]);
    assert_eq!(t.miner, Amount::ZERO);
}

#[test]
fn dispute_rejections() {
    let f = F::new();
    let e = f.pending(&f.open());
    let auth = F::sign(&f.cust, &dispute_msg(&f.chain, &e.order_id, 1));
    let review_end = e.pending.unwrap().review_deadline;
    let act = |anchor| OrderAction::Dispute { auth: auth.clone(), anchor };
    assert_eq!(err(f.run(review_end, &e, &act(review_end), None)), OrderError::ReviewEnded);
    assert_eq!(err(f.run(H + 1, &f.disputed(&e), &act(H + 1), None)), OrderError::Disputed);
    assert_eq!(err(f.run(H + 1, &f.open(), &act(H + 1), None)), OrderError::NoPending);
    let by_prov = OrderAction::Dispute { auth: F::sign(&f.prov, &dispute_msg(&f.chain, &e.order_id, 1)), anchor: H + 1 };
    assert_eq!(err(f.run(H + 1, &e, &by_prov, None)), OrderError::Auth(Role::Customer));
    assert_eq!(err(f.run(H + 1, &e, &act(H + 1), Some(&F::bond(&e)))), OrderError::Bond);
}

#[test]
fn ruling_for_provider_settles_batch_and_pays_deposit_to_provider() {
    let f = F::new();
    let e = f.disputed(&f.pending(&f.open()));
    let d = e.pending.unwrap().arb_deadline.unwrap();
    let t = f.run(d - 1, &e, &f.ruling(&f.arb, &e, true, 0), None).unwrap();
    assert_eq!(
        t.prefix,
        vec![
            escrow_out(a(900_000), EscrowLock { settled: a(100_000), seq: 1, pending: None, ..e }),
            TxOut::pay(a(97_000), e.terms.provider),
            TxOut::pay(a(1_000), f.dev),
            TxOut::pay(a(DEP), e.terms.provider),
        ]
    );
    assert_eq!(t.miner, a(2_000));
}

#[test]
fn ruling_for_customer_applies_penalty_within_cap() {
    let f = F::new();
    let e = f.disputed(&f.pending(&f.open()));
    let t = f.run(H + 2, &e, &f.ruling(&f.arb, &e, false, MAXP), None).unwrap();
    assert_eq!(
        t.prefix,
        vec![
            escrow_out(a(BUDGET), EscrowLock { seq: 1, penalty: a(MAXP), pending: None, ..e }),
            TxOut::pay(a(DEP), e.terms.customer),
        ]
    );
    assert_eq!(t.miner, Amount::ZERO);
    assert_eq!(err(f.run(H + 2, &e, &f.ruling(&f.arb, &e, false, MAXP + 1), None)), OrderError::Penalty);
    assert_eq!(err(f.run(H + 2, &e, &f.ruling(&f.arb, &e, true, 1), None)), OrderError::Penalty);
    let used = EscrowLock { penalty: a(60_000), ..e };
    assert_eq!(err(f.run(H + 2, &used, &f.ruling(&f.arb, &used, false, 40_001), None)), OrderError::Penalty);
    assert!(f.run(H + 2, &used, &f.ruling(&f.arb, &used, false, 40_000), None).is_ok());
}

#[test]
fn ruling_rejections() {
    let f = F::new();
    let p = f.pending(&f.open());
    let e = f.disputed(&p);
    let d = e.pending.unwrap().arb_deadline.unwrap();
    assert_eq!(err(f.run(H + 2, &e, &f.ruling(&f.cust, &e, false, 0), None)), OrderError::Auth(Role::Arbitrator));
    assert_eq!(err(f.run(d, &e, &f.ruling(&f.arb, &e, true, 0), None)), OrderError::ArbitrationEnded);
    assert_eq!(err(f.run(H + 2, &p, &f.ruling(&f.arb, &p, true, 0), None)), OrderError::NotDisputed);
    let auth = F::sign(&f.arb, &ruling_msg(&f.chain, &e.order_id, 1, true, Amount::ZERO));
    let act = OrderAction::Ruling { for_provider: true, penalty: Amount::ZERO, auth };
    assert_eq!(err(f.run(H + 2, &f.open(), &act, None)), OrderError::NoPending);
}

#[test]
fn expire_after_review_accepts_batch() {
    let f = F::new();
    let e = f.pending(&f.open());
    let r = e.pending.unwrap().review_deadline;
    assert_eq!(err(f.run(r - 1, &e, &OrderAction::Expire, None)), OrderError::ReviewOpen);
    let t = f.run(r, &e, &OrderAction::Expire, None).unwrap();
    assert_eq!(
        t.prefix,
        vec![
            escrow_out(a(900_000), EscrowLock { settled: a(100_000), seq: 1, pending: None, ..e }),
            TxOut::pay(a(97_000), e.terms.provider),
            TxOut::pay(a(1_000), f.dev),
        ]
    );
    assert_eq!(t.miner, a(2_000));
}

#[test]
fn expire_after_arbitration_timeout_refunds_without_penalty() {
    let f = F::new();
    let e = f.disputed(&f.pending(&f.open()));
    let d = e.pending.unwrap().arb_deadline.unwrap();
    assert_eq!(err(f.run(d - 1, &e, &OrderAction::Expire, None)), OrderError::ArbitrationOpen);
    let t = f.run(d, &e, &OrderAction::Expire, None).unwrap();
    assert_eq!(
        t.prefix,
        vec![escrow_out(a(BUDGET), EscrowLock { seq: 1, pending: None, ..e }), TxOut::pay(a(DEP), e.terms.customer)]
    );
    assert_eq!(t.miner, Amount::ZERO);
}

#[test]
fn expire_rejects_without_pending_or_with_bond() {
    let f = F::new();
    assert_eq!(err(f.run(H, &f.open(), &OrderAction::Expire, None)), OrderError::NoPending);
    let e = f.pending(&f.open());
    let r = e.pending.unwrap().review_deadline;
    assert_eq!(err(f.run(r, &e, &OrderAction::Expire, Some(&F::bond(&e)))), OrderError::Bond);
}

#[test]
fn resolving_while_closing_updates_closing_state_only() {
    let f = F::new();
    let c = closing(&f.open(), 0, 0, H + 50);
    let e = f.pending(&c);
    let r = e.pending.unwrap().review_deadline;
    let t = f.run(r, &e, &OrderAction::Expire, None).unwrap();
    assert_eq!(t.prefix, vec![escrow_out(a(BUDGET), EscrowLock { pending: None, ..closing(&c, 100_000, 1, H + 50) })]);
    assert_eq!(t.miner, Amount::ZERO);
    let d = f.disputed(&e);
    let t = f.run(H + 2, &d, &f.ruling(&f.arb, &d, false, 10_000), None).unwrap();
    assert_eq!(
        t.prefix,
        vec![
            escrow_out(a(BUDGET), EscrowLock { pending: None, penalty: a(10_000), ..closing(&c, 0, 1, H + 50) }),
            TxOut::pay(a(DEP), e.terms.customer),
        ]
    );
}

#[test]
fn escrow_input_must_be_an_escrow_holding_the_invariant_amount() {
    let f = F::new();
    let e = f.open();
    let act = f.checkpoint_action(&f.cust, &f.prov, &e, 1, 400_000);
    assert_eq!(transition(&f.ctx(H), &act, &escrow_out(a(BUDGET - 1), e), None).unwrap_err(), OrderError::Invariant);
    let d = f.disputed(&f.pending(&e));
    assert_eq!(transition(&f.ctx(H), &OrderAction::Expire, &escrow_out(a(BUDGET), d), None).unwrap_err(), OrderError::Invariant);
    let not_escrow = TxOut::pay(a(BUDGET), e.terms.customer);
    assert_eq!(transition(&f.ctx(H), &act, &not_escrow, None).unwrap_err(), OrderError::NotEscrow);
}

#[test]
fn check_action_requires_exact_prefix_then_pay_only_change() {
    let f = F::new();
    let e = f.open();
    let action = f.checkpoint_action(&f.cust, &f.prov, &e, 1, 400_000);
    let prefix = f.run(H, &e, &action, None).unwrap().prefix;
    let tx = |outputs: Vec<TxOut>| Transaction::Order {
        escrow_in: OutPoint { txid: Hash48([3; 48]), index: 0 },
        bond_in: None,
        action: action.clone(),
        funding: vec![],
        outputs,
    };
    let esc = F::out(e);
    let ctx = f.ctx(H);
    let mut ok = prefix.clone();
    ok.push(TxOut::pay(a(5), e.terms.customer));
    assert_eq!(check_action(&ctx, &tx(ok), &esc, None), Ok(a(8_000)));
    assert_eq!(check_action(&ctx, &tx(prefix[..2].to_vec()), &esc, None), Err(OrderError::Outputs));
    let mut swapped = prefix.clone();
    swapped.swap(1, 2);
    assert_eq!(check_action(&ctx, &tx(swapped), &esc, None), Err(OrderError::Outputs));
    let mut bad_tail = prefix.clone();
    bad_tail.push(TxOut { value: a(5), lock: Lock::Bond(BondLock { provider: e.terms.provider, order: None }) });
    assert_eq!(check_action(&ctx, &tx(bad_tail), &esc, None), Err(OrderError::Outputs));
    let transfer = Transaction::Transfer { inputs: vec![], outputs: vec![] };
    assert_eq!(check_action(&ctx, &transfer, &esc, None), Err(OrderError::NotOrderTx));
}

fn open_parts(f: &F, terms: OrderTerms) -> (Vec<TxIn>, Vec<TxOut>, Vec<TxOut>) {
    let first = OutPoint { txid: Hash48([0x11; 48]), index: 0 };
    let second = OutPoint { txid: Hash48([0x22; 48]), index: 1 };
    let oid = order_id(&terms, &first);
    let e = EscrowLock { order_id: oid, terms, settled: Amount::ZERO, seq: 0, penalty: Amount::ZERO, closing: None, pending: None };
    let inputs = vec![
        TxIn { prev: first, witness: placeholder_witness(&f.cust).unwrap() },
        TxIn { prev: second, witness: placeholder_witness(&f.prov).unwrap() },
    ];
    let outputs = vec![
        TxOut { value: terms.budget, lock: Lock::escrow(e) },
        TxOut { value: terms.bond_required, lock: Lock::Bond(BondLock { provider: terms.provider, order: Some(oid) }) },
        TxOut::pay(a(1), terms.customer),
    ];
    let spent = vec![TxOut::pay(a(2 * BUDGET), terms.customer), TxOut::pay(a(BOND), terms.provider)];
    (inputs, outputs, spent)
}

fn open_check(inputs: Vec<TxIn>, outputs: Vec<TxOut>, spent: &[TxOut]) -> Result<(), OrderError> {
    check_open(&Transaction::Transfer { inputs, outputs }, spent)
}

fn set_escrow(outputs: &mut [TxOut], f: impl FnOnce(&mut EscrowLock)) {
    if let Lock::Escrow(e) = &mut outputs[0].lock {
        f(e);
    }
}

#[test]
fn open_accepts_valid_transfer() {
    let f = F::new();
    let (i, o, s) = open_parts(&f, f.terms());
    assert_eq!(open_check(i, o, &s), Ok(()));
}

#[test]
fn open_rejects_structural_errors() {
    let f = F::new();
    let t = f.terms();
    let open = |msg| Err(OrderError::Open(msg));

    let (i, mut o, s) = open_parts(&f, t);
    o.remove(0);
    assert_eq!(open_check(i, o, &s), open("no escrow output"));
    let (i, mut o, s) = open_parts(&f, t);
    o.push(o[0].clone());
    assert_eq!(open_check(i, o, &s), open("more than one escrow output"));
    let (i, mut o, s) = open_parts(&f, t);
    o.remove(1);
    assert_eq!(open_check(i, o, &s), open("no bound bond output"));
    let (i, mut o, s) = open_parts(&f, t);
    o.push(o[1].clone());
    assert_eq!(open_check(i, o, &s), open("more than one bound bond output"));
    let (i, mut o, s) = open_parts(&f, t);
    set_escrow(&mut o, |e| e.seq = 1);
    assert_eq!(open_check(i, o, &s), open("escrow must start empty"));
    let (i, mut o, s) = open_parts(&f, t);
    o[0].value = a(BUDGET - 1);
    assert_eq!(open_check(i, o, &s), open("escrow value must equal a non-zero budget"));
    let (i, mut o, s) = open_parts(&f, t);
    set_escrow(&mut o, |e| e.order_id = Hash48([7; 48]));
    assert_eq!(open_check(i, o, &s), open("order id mismatch"));
    let (mut i, o, s) = open_parts(&f, t);
    i.swap(0, 1);
    assert_eq!(open_check(i, o, &s), open("order id mismatch"));
    let order = Transaction::Order {
        escrow_in: OutPoint { txid: Hash48([3; 48]), index: 0 },
        bond_in: None,
        action: OrderAction::Expire,
        funding: vec![],
        outputs: vec![],
    };
    assert_eq!(check_open(&order, &[]), open("must be a transfer"));
}

#[test]
fn open_rejects_bad_terms() {
    let f = F::new();
    let t = f.terms();
    let open = |msg| Err(OrderError::Open(msg));
    let cases = [
        (OrderTerms { budget: Amount::ZERO, dispute_deposit: Amount::ZERO, ..t }, "escrow value must equal a non-zero budget"),
        (OrderTerms { challenge_blocks: 0, ..t }, "challenge period out of range"),
        (OrderTerms { review_blocks: MAX_WINDOW_BLOCKS + 1, ..t }, "review window out of range"),
        (OrderTerms { arb_blocks: 0, ..t }, "arbitration window out of range"),
        (OrderTerms { max_penalty: a(BOND + 1), ..t }, "max penalty exceeds bond requirement"),
        (OrderTerms { dispute_deposit: a(BUDGET + 1), ..t }, "dispute deposit exceeds budget"),
    ];
    for (terms, msg) in cases {
        let (i, o, s) = open_parts(&f, terms);
        assert_eq!(open_check(i, o, &s), open(msg), "{msg}");
    }
    let (i, o, s) = open_parts(&f, OrderTerms { challenge_blocks: MAX_WINDOW_BLOCKS, review_blocks: 1, ..t });
    assert_eq!(open_check(i, o, &s), Ok(()));
}

#[test]
fn open_rejects_bond_mismatch_and_missing_signers() {
    let f = F::new();
    let t = f.terms();
    let open = |msg| Err(OrderError::Open(msg));
    let (i, mut o, s) = open_parts(&f, t);
    o[1].value = a(BOND - 1);
    assert_eq!(open_check(i, o, &s), open("bond does not match terms"));
    let (i, mut o, s) = open_parts(&f, t);
    if let Lock::Bond(b) = &mut o[1].lock {
        b.provider = t.customer;
    }
    assert_eq!(open_check(i, o, &s), open("bond does not match terms"));
    let (i, o, mut s) = open_parts(&f, t);
    s[0] = TxOut::pay(a(2 * BUDGET), t.gateway);
    assert_eq!(open_check(i, o, &s), open("customer did not sign"));
    let (i, o, mut s) = open_parts(&f, t);
    s[1] = TxOut::pay(a(BOND), t.arbitrator);
    assert_eq!(open_check(i, o, &s), open("provider did not sign"));
}

#[test]
fn open_dispute_deposit_bounds_and_shared_addresses() {
    let f = F::new();
    let t = f.terms();
    for dep in [0, 1, BUDGET] {
        let (i, o, s) = open_parts(&f, OrderTerms { dispute_deposit: a(dep), ..t });
        assert_eq!(open_check(i, o, &s), Ok(()), "{dep}");
    }
    let (i, o, s) = open_parts(&f, OrderTerms { dispute_deposit: a(BUDGET + 1), ..t });
    assert_eq!(open_check(i, o, &s), Err(OrderError::Open("dispute deposit exceeds budget")));
    let shared = OrderTerms { gateway: t.provider, arbitrator: t.customer, ..t };
    let (i, o, s) = open_parts(&f, shared);
    assert_eq!(open_check(i, o, &s), Ok(()));
    let same = OrderTerms { provider: t.customer, gateway: t.customer, arbitrator: t.customer, ..t };
    let (i, o, s) = open_parts(&f, same);
    assert_eq!(open_check(i, o, &s), Ok(()));
}

#[test]
fn deliver_and_dispute_while_closing_extend_challenge_deadline() {
    let f = F::new();
    // Customer chooses short challenge window (20) and long review (360) + arb (360).
    let mut e = f.open();
    e.terms.challenge_blocks = 20;
    e.terms.review_blocks = 360;
    e.terms.arb_blocks = 360;
    let c = next(&f.run(H, &e, &f.start(&f.cust, Party::Customer, &e, None, H), None).unwrap());
    let orig_deadline = c.closing.unwrap().deadline;
    assert_eq!(orig_deadline, H + K + 20);

    // Deliver during closing pushes closing.deadline past review_deadline + challenge_blocks.
    let d = next(&f.run(H, &c, &f.deliver(&c, 1, 100_000, None), None).unwrap());
    let p = d.pending.unwrap();
    assert_eq!(p.review_deadline, H + K + 360);
    assert_eq!(d.closing.unwrap().deadline, p.review_deadline + 20);

    // Dispute during closing pushes closing.deadline past arb_deadline + challenge_blocks.
    let disp_auth = F::sign(&f.cust, &dispute_msg(&f.chain, &e.order_id, p.seq));
    let d2 = next(&f.run(H + 1, &d, &OrderAction::Dispute { auth: disp_auth, anchor: H + 1 }, None).unwrap());
    let arb_dl = d2.pending.unwrap().arb_deadline.unwrap();
    assert_eq!(arb_dl, H + 1 + K + 360);
    assert_eq!(d2.closing.unwrap().deadline, arb_dl + 20);

    // After arbitration expires, provider still has a full challenge window to submit a higher receipt.
    let after_exp = next(&f.run(arb_dl, &d2, &OrderAction::Expire, None).unwrap());
    assert!(after_exp.pending.is_none());
    let challenged = next(&f.run(arb_dl + 10, &after_exp, &f.challenge_action(&f.cust, &f.prov, &after_exp, 5, 480_000), None).unwrap());
    assert_eq!(challenged.closing.unwrap().cumulative, a(480_000));
}
