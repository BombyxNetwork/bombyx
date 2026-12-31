use bombyx_consensus::SignedTBlock;
use bombyx_crypto::{Address, Keypair, SpendPolicy};
use bombyx_orders::{ANCHOR_WINDOW_BLOCKS as K, OrderError, Role, fee_split};
use bombyx_primitives::{ATOMS_PER_BOMX, Amount, Hash48};
use bombyx_tx::order::{
    avail_msg, batch_msg, challenge_msg, checkpoint_msg, close_msg, deliver_msg, dispute_msg, order_id, receipt_msg,
    ruling_msg, start_msg,
};
use bombyx_tx::{
    BatchAuth, BondLock, Closing, EscrowLock, Lock, OrderAction, OrderTerms, OutPoint, Party, Pending,
    Receipt, Transaction, TxIn, TxOut, authorize, build_signed_transfer, placeholder_witness, sign_inputs,
};

use crate::{AcceptOutcome, Chain, ChainError};

const NOW: u64 = 4_000_000_000;
const CHALLENGE: u32 = 5;
const REVIEW: u32 = 3;
const ARB: u32 = 4;

fn kp(i: u8) -> Keypair {
    Keypair::from_seed(&[i; 32])
}
fn addr(k: &Keypair) -> Address {
    SpendPolicy::MlDsa65(k.public_key().clone()).address()
}
fn bomx(v: u64) -> Amount {
    Amount::from_atoms(v * ATOMS_PER_BOMX).unwrap()
}
fn amt(v: u64) -> Amount {
    Amount::from_atoms(v).unwrap()
}
fn out0(tx: &Transaction) -> OutPoint {
    OutPoint { txid: tx.txid(), index: 0 }
}
fn fresh(order_id: Hash48, terms: OrderTerms) -> Lock {
    Lock::escrow(EscrowLock { order_id, terms, settled: Amount::ZERO, seq: 0, penalty: Amount::ZERO, closing: None, pending: None })
}

struct Env {
    c: Chain,
    cust: Keypair,
    prov: Keypair,
    miner: Keypair,
    gw: Keypair,
    arb: Keypair,
}

impl Env {
    fn new() -> Self {
        let c = crate::testkit::chain();
        let env = Self { c, cust: kp(1), prov: kp(2), miner: kp(3), gw: kp(4), arb: kp(5) };
        env.block(&addr(&env.cust), vec![]).unwrap();
        env.block(&addr(&env.prov), vec![]).unwrap();
        for _ in 0..100 {
            env.mine(vec![]);
        }
        env
    }

    fn height(&self) -> u64 {
        self.c.tip().unwrap().1.mining_height
    }

    fn block(&self, payee: &Address, txs: Vec<Transaction>) -> Result<SignedTBlock, ChainError> {
        let m = crate::testkit::mine_m(&self.c, payee);
        let b = crate::testkit::next_t(&self.c, vec![m], txs)?;
        assert!(matches!(self.c.accept_tblock(&b, NOW)?, AcceptOutcome::NewTip { .. }));
        Ok(b)
    }

    fn mine(&self, txs: Vec<Transaction>) -> SignedTBlock {
        self.block(&addr(&self.miner), txs).unwrap()
    }

    fn try_tx(&self, tx: Transaction) -> Result<SignedTBlock, ChainError> {
        self.block(&addr(&self.miner), vec![tx])
    }

    fn coin(&self, k: &Keypair) -> (OutPoint, TxOut) {
        let (op, e) = self.c.spendable(&addr(k), self.height() + 1).unwrap().into_iter().max_by_key(|(_, e)| e.out.value).unwrap();
        (op, e.out)
    }

    fn pay_balance(&self, a: &Address) -> u64 {
        self.c.utxos_for(a).unwrap().iter().map(|(_, e)| e.out.value.atoms()).sum()
    }

    fn terms(&self) -> OrderTerms {
        OrderTerms {
            customer: addr(&self.cust),
            provider: addr(&self.prov),
            gateway: addr(&self.gw),
            arbitrator: addr(&self.arb),
            budget: bomx(5),
            bond_required: bomx(2),
            dispute_deposit: bomx(1),
            max_penalty: bomx(1),
            challenge_blocks: CHALLENGE,
            review_blocks: REVIEW,
            arb_blocks: ARB,
        }
    }

    fn open_tx(&self, terms: OrderTerms, bond_value: Amount) -> (Transaction, Hash48) {
        let (cop, cout) = self.coin(&self.cust);
        let (pop, pout) = self.coin(&self.prov);
        let oid = order_id(&terms, &cop);
        let outputs = vec![
            TxOut { value: terms.budget, lock: fresh(oid, terms) },
            TxOut { value: bond_value, lock: Lock::Bond(BondLock { provider: terms.provider, order: Some(oid) }) },
            TxOut::pay(cout.value.checked_sub(terms.budget).unwrap(), addr(&self.cust)),
            TxOut::pay(pout.value.checked_sub(bond_value).unwrap(), addr(&self.prov)),
        ];
        let chain = self.c.params().chain_id;
        let tx = build_signed_transfer(&chain, &[(cop, cout, &self.cust), (pop, pout, &self.prov)], outputs).unwrap();
        (tx, oid)
    }

    fn open(&self) -> (Hash48, OutPoint, OutPoint) {
        let (tx, oid) = self.open_tx(self.terms(), bomx(2));
        let txid = tx.txid();
        self.mine(vec![tx]);
        (oid, OutPoint { txid, index: 0 }, OutPoint { txid, index: 1 })
    }

    fn receipt(&self, signer: &Keypair, oid: &Hash48, seq: u64, cum: Amount) -> Receipt {
        let msg = receipt_msg(&self.c.params().chain_id, oid, seq, cum);
        Receipt { seq, cumulative: cum, auth: authorize(signer, &msg).unwrap() }
    }

    fn checkpoint_action(&self, oid: &Hash48, r: Receipt) -> OrderAction {
        let msg = checkpoint_msg(&self.c.params().chain_id, oid, r.seq, r.cumulative);
        OrderAction::Checkpoint { receipt: r, provider: authorize(&self.prov, &msg).unwrap() }
    }

    fn challenge_action(&self, oid: &Hash48, r: Receipt) -> OrderAction {
        let msg = challenge_msg(&self.c.params().chain_id, oid, r.seq, r.cumulative);
        OrderAction::Challenge { receipt: r, provider: authorize(&self.prov, &msg).unwrap() }
    }

    fn escrow(&self, op: &OutPoint) -> (TxOut, EscrowLock) {
        let e = self.c.utxo(op).unwrap().expect("escrow utxo");
        match e.out.lock {
            Lock::Escrow(ref l) => (e.out.clone(), **l),
            _ => panic!("not escrow"),
        }
    }

    fn order_tx(&self, escrow_in: OutPoint, bond_in: Option<OutPoint>, action: OrderAction, outputs: Vec<TxOut>) -> Transaction {
        Transaction::Order { escrow_in, bond_in, action, funding: vec![], outputs }
    }

    fn dev_fund(&self) -> Address {
        self.c.params().dev_fund
    }

    fn checkpoint_outputs(&self, e: &EscrowLock, r: &Receipt) -> Vec<TxOut> {
        let s = fee_split(e.settled, r.cumulative).unwrap();
        vec![
            TxOut {
                value: e.terms.budget.checked_sub(r.cumulative).unwrap(),
                lock: Lock::escrow(EscrowLock { settled: r.cumulative, ..*e }),
            },
            TxOut::pay(s.provider, e.terms.provider),
            TxOut::pay(s.dev, self.dev_fund()),
        ]
    }

    fn settle_outputs(&self, e: &EscrowLock, cum: Amount, bond: Amount) -> Vec<TxOut> {
        let s = fee_split(e.settled, cum).unwrap();
        let refund = e.terms.budget.checked_sub(cum).unwrap();
        let rest = bond.checked_sub(e.penalty).unwrap_or(Amount::ZERO);
        [
            (s.provider, e.terms.provider),
            (s.dev, self.dev_fund()),
            (refund, e.terms.customer),
            (e.penalty, e.terms.customer),
            (rest, e.terms.provider),
        ]
            .into_iter()
            .filter(|(v, _)| *v > Amount::ZERO)
            .map(|(v, a)| TxOut::pay(v, a))
            .collect()
    }
}

fn order_err(r: Result<SignedTBlock, ChainError>) -> OrderError {
    match r {
        Err(ChainError::Order { err, .. }) => err,
        other => panic!("expected order error, got {other:?}"),
    }
}

#[test]
fn open_checkpoint_coop_close() {
    let env = Env::new();
    let (oid, esc0, bond_op) = env.open();
    let parties = [&env.cust, &env.prov, &env.gw, &env.arb].map(addr);
    for p in &parties {
        assert_eq!(env.c.orders_of(p).unwrap().iter().map(|(op, _)| *op).collect::<Vec<_>>(), vec![esc0]);
    }
    assert!(env.c.orders_of(&addr(&env.miner)).unwrap().is_empty());
    let cust0 = env.pay_balance(&addr(&env.cust));
    let prov0 = env.pay_balance(&addr(&env.prov));
    assert_eq!(cust0, bomx(5).atoms());
    assert_eq!(prov0, bomx(8).atoms());

    let (_, e) = env.escrow(&esc0);
    let r1 = env.receipt(&env.cust, &oid, 1, bomx(1));
    let tx = env.order_tx(esc0, None, env.checkpoint_action(&oid, r1.clone()), env.checkpoint_outputs(&e, &r1));
    let esc1 = OutPoint { txid: tx.txid(), index: 0 };
    let blk = env.mine(vec![tx]);
    assert_eq!(env.c.orders_of(&parties[3]).unwrap()[0].0, esc1);
    assert_eq!(env.c.tindex(&blk.id()).unwrap().unwrap().fees, 2_000_000);
    let (v1, e1) = env.escrow(&esc1);
    assert_eq!((v1.value, e1.settled, e1.seq), (bomx(4), bomx(1), 0));
    assert_eq!(env.pay_balance(&addr(&env.prov)), prov0 + 97_000_000);
    assert_eq!(env.pay_balance(&env.dev_fund()), 1_000_000);

    let cum = bomx(3);
    let msg = close_msg(&env.c.params().chain_id, &oid, cum);
    let action = OrderAction::CoopClose {
        cumulative: cum,
        customer: authorize(&env.cust, &msg).unwrap(),
        provider: authorize(&env.prov, &msg).unwrap(),
    };
    let tx = env.order_tx(esc1, Some(bond_op), action, env.settle_outputs(&e1, cum, bomx(2)));
    env.mine(vec![tx]);

    assert_eq!(env.pay_balance(&addr(&env.prov)), prov0 + 291_000_000 + bomx(2).atoms());
    assert_eq!(env.pay_balance(&env.dev_fund()), 3_000_000);
    assert_eq!(env.pay_balance(&addr(&env.cust)), cust0 + bomx(2).atoms());
    assert!(env.c.utxo(&esc1).unwrap().is_none());
    assert!(env.c.utxo(&bond_op).unwrap().is_none());
    for p in &parties {
        assert!(env.c.orders_of(p).unwrap().is_empty(), "no longer listed once settled");
    }
}

#[test]
fn party_index_dedups_shared_addresses() {
    let mut env = Env::new();
    env.gw = kp(2);
    env.arb = kp(2);
    let fork = env.c.tip().unwrap();
    let (_, esc0, _) = env.open();
    assert_eq!(env.c.orders_of(&addr(&env.prov)).unwrap().len(), 1);
    let (live, rebuilt) = (env.c.index_snapshot(false), env.c.index_snapshot(true));
    assert_eq!(live, rebuilt);
    for b in crate::testkit::side_branch(&env.c, &fork.0, 2, &addr(&kp(9))) {
        env.c.accept_tblock(&b, NOW).unwrap();
    }
    assert!(env.c.utxo(&esc0).unwrap().is_none());
    assert!(env.c.orders_of(&addr(&env.prov)).unwrap().is_empty());
    assert_eq!(env.c.index_snapshot(false), env.c.index_snapshot(true));
}

#[test]
fn unilateral_close_challenge_and_finalize() {
    let env = Env::new();
    let (oid, esc0, bond_op) = env.open();
    let prov0 = env.pay_balance(&addr(&env.prov));
    let (v, e) = env.escrow(&esc0);

    let r1 = env.receipt(&env.cust, &oid, 1, bomx(1));
    let start = OrderAction::StartClose {
        initiator: Party::Provider,
        auth: authorize(&env.prov, &start_msg(&env.c.params().chain_id, &oid, Some((r1.seq, r1.cumulative)))).unwrap(),
        receipt: Some(r1),
        anchor: env.height() + 1,
    };
    let h_start = env.height() + 1;
    let deadline = h_start + K + u64::from(CHALLENGE);
    let closing = Closing { cumulative: bomx(1), seq: 0, deadline };
    let out = TxOut { value: v.value, lock: Lock::escrow(EscrowLock { closing: Some(closing), ..e }) };
    let tx = env.order_tx(esc0, None, start, vec![out]);
    let esc1 = OutPoint { txid: tx.txid(), index: 0 };
    env.mine(vec![tx]);

    let (_, e1) = env.escrow(&esc1);
    let early = env.order_tx(esc1, Some(bond_op), OrderAction::Finalize, env.settle_outputs(&e1, bomx(1), bomx(2)));
    assert_eq!(order_err(env.try_tx(early)), OrderError::ChallengeOpen);

    let r3 = env.receipt(&env.cust, &oid, 3, bomx(3));
    let closing3 = Closing { cumulative: bomx(3), seq: 0, deadline };
    let out = TxOut { value: v.value, lock: Lock::escrow(EscrowLock { closing: Some(closing3), ..e }) };
    let tx = env.order_tx(esc1, None, env.challenge_action(&oid, r3), vec![out]);
    let esc2 = OutPoint { txid: tx.txid(), index: 0 };
    env.mine(vec![tx]);

    let (v2, e2) = env.escrow(&esc2);
    let r0 = env.receipt(&env.cust, &oid, 0, bomx(4));
    let zero_seq = env.order_tx(esc2, None, env.challenge_action(&oid, r0), vec![v2.clone()]);
    assert_eq!(order_err(env.try_tx(zero_seq)), OrderError::ReceiptSeq);

    // Downgrading closing.cumulative back to 0 via Challenge is rejected on chain.
    let downgrade_r = env.receipt(&env.cust, &oid, 4, Amount::ZERO);
    let downgrade_out = TxOut { value: v.value, lock: Lock::escrow(EscrowLock { closing: Some(Closing { cumulative: Amount::ZERO, seq: 4, deadline }), ..e }) };
    let downgrade = env.order_tx(esc2, None, env.challenge_action(&oid, downgrade_r), vec![downgrade_out]);
    assert_eq!(order_err(env.try_tx(downgrade)), OrderError::Cumulative);

    // Customer cannot unilaterally submit a 1-atom Challenge with seq = u64::MAX without provider auth.
    let poison_r = env.receipt(&env.cust, &oid, u64::MAX, amt(bomx(3).atoms() + 1));
    let poison_auth = authorize(&env.cust, &challenge_msg(&env.chain_id(), &oid, u64::MAX, amt(bomx(3).atoms() + 1))).unwrap();
    let poison_out = TxOut { value: v.value, lock: Lock::escrow(EscrowLock { closing: Some(Closing { cumulative: amt(bomx(3).atoms() + 1), seq: u64::MAX, deadline }), ..e }) };
    let poison = env.order_tx(esc2, None, OrderAction::Challenge { receipt: poison_r, provider: poison_auth }, vec![poison_out]);
    assert_eq!(order_err(env.try_tx(poison)), OrderError::Auth(Role::Provider));

    while env.height() < deadline {
        env.mine(vec![]);
    }
    let r9 = env.receipt(&env.cust, &oid, 9, bomx(5));
    let late = env.order_tx(esc2, None, env.challenge_action(&oid, r9), vec![v2]);
    assert_eq!(order_err(env.try_tx(late)), OrderError::ChallengeEnded);

    let fin = env.order_tx(esc2, Some(bond_op), OrderAction::Finalize, env.settle_outputs(&e2, bomx(3), bomx(2)));
    env.mine(vec![fin]);
    assert_eq!(env.pay_balance(&addr(&env.prov)), prov0 + 291_000_000 + bomx(2).atoms());
}

#[test]
fn receipt_and_signature_attacks() {
    let env = Env::new();
    let (oid, esc0, bond_op) = env.open();
    let (_, e) = env.escrow(&esc0);
    let chain = env.c.params().chain_id;

    let forged = env.receipt(&env.prov, &oid, 1, bomx(4));
    let tx = env.order_tx(esc0, None, env.checkpoint_action(&oid, forged.clone()), env.checkpoint_outputs(&e, &forged));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Auth(Role::Customer));

    // Customer cannot unilaterally checkpoint with seq = u64::MAX and 1 atom to front-run Deliver.
    let poison_cp = env.receipt(&env.cust, &oid, u64::MAX, amt(1));
    let poison_cp_auth = authorize(&env.cust, &checkpoint_msg(&chain, &oid, u64::MAX, amt(1))).unwrap();
    let tx = env.order_tx(
        esc0,
        None,
        OrderAction::Checkpoint { receipt: poison_cp.clone(), provider: poison_cp_auth },
        env.checkpoint_outputs(&e, &poison_cp),
    );
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Auth(Role::Provider));

    // Customer cannot attach a receipt to StartClose (zero-cost seq = u64::MAX poisoning).
    let zero_rc = env.receipt(&env.cust, &oid, u64::MAX, Amount::ZERO);
    let poison_start = OrderAction::StartClose {
        initiator: Party::Customer,
        auth: authorize(&env.cust, &start_msg(&chain, &oid, Some((u64::MAX, Amount::ZERO)))).unwrap(),
        receipt: Some(zero_rc),
        anchor: env.height() + 1,
    };
    let closing_poison = Closing { cumulative: Amount::ZERO, seq: u64::MAX, deadline: env.height() + 1 + K + u64::from(CHALLENGE) };
    let poison_start_tx = env.order_tx(
        esc0,
        None,
        poison_start,
        vec![TxOut { value: bomx(5), lock: Lock::escrow(EscrowLock { closing: Some(closing_poison), ..e }) }],
    );
    assert_eq!(order_err(env.try_tx(poison_start_tx)), OrderError::CustomerReceipt);

    let other = bombyx_tx::ChainId::from_network("other");
    let mut r = env.receipt(&env.cust, &oid, 1, bomx(1));
    r.auth = authorize(&env.cust, &receipt_msg(&other, &oid, 1, bomx(1))).unwrap();
    let tx = env.order_tx(esc0, None, env.checkpoint_action(&oid, r.clone()), env.checkpoint_outputs(&e, &r));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Signature);

    let r1 = env.receipt(&env.cust, &oid, 1, bomx(1));
    let mut outs = env.checkpoint_outputs(&e, &r1);
    outs[1].value = amt(outs[1].value.atoms() + 1);
    let tx = env.order_tx(esc0, None, env.checkpoint_action(&oid, r1.clone()), outs);
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Outputs);

    let mut outs = env.checkpoint_outputs(&e, &r1);
    let (_, ev) = (0, e);
    outs[1].value = amt(outs[1].value.atoms() - 1);
    outs.push(TxOut { value: amt(1), lock: Lock::escrow(ev) });
    let tx = env.order_tx(esc0, None, env.checkpoint_action(&oid, r1.clone()), outs);
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Outputs);

    let r5 = env.receipt(&env.cust, &oid, 1, bomx(5));
    let tx = env.order_tx(esc0, None, env.checkpoint_action(&oid, r5), vec![TxOut::pay(amt(1), addr(&env.cust))]);
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Cumulative);

    let tx = env.order_tx(esc0, None, env.checkpoint_action(&oid, r1.clone()), env.checkpoint_outputs(&e, &r1));
    let esc1 = OutPoint { txid: tx.txid(), index: 0 };
    env.mine(vec![tx]);
    let (_, e1) = env.escrow(&esc1);
    let zero_seq = env.receipt(&env.cust, &oid, 0, bomx(2));
    let tx = env.order_tx(esc1, None, env.checkpoint_action(&oid, zero_seq.clone()), env.checkpoint_outputs(&e1, &zero_seq));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::ReceiptSeq);
    // Replaying the same cumulative is rejected even with a higher seq.
    let same_cum = env.receipt(&env.cust, &oid, 2, bomx(1));
    let tx = env.order_tx(esc1, None, env.checkpoint_action(&oid, same_cum.clone()), vec![TxOut { value: bomx(4), lock: Lock::escrow(e1) }]);
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Cumulative);

    let msg = close_msg(&chain, &oid, bomx(1));
    let action = OrderAction::CoopClose {
        cumulative: bomx(1),
        customer: authorize(&env.cust, &msg).unwrap(),
        provider: authorize(&env.cust, &msg).unwrap(),
    };
    let tx = env.order_tx(esc1, Some(bond_op), action, env.settle_outputs(&e1, bomx(1), bomx(2)));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Auth(Role::Provider));

    let action = OrderAction::CoopClose {
        cumulative: bomx(1),
        customer: authorize(&env.cust, &msg).unwrap(),
        provider: authorize(&env.prov, &msg).unwrap(),
    };
    let tx = env.order_tx(esc1, None, action, env.settle_outputs(&e1, bomx(1), Amount::ZERO));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Bond);
}

#[test]
fn locked_outputs_cannot_be_spent_by_transfer() {
    let env = Env::new();
    let (_, esc0, bond_op) = env.open();
    let chain = env.c.params().chain_id;
    for (op, k) in [(esc0, &env.cust), (bond_op, &env.prov)] {
        let out = env.c.utxo(&op).unwrap().unwrap().out;
        let tx = build_signed_transfer(&chain, &[(op, out, k)], vec![TxOut::pay(amt(1), addr(k))]).unwrap();
        assert_eq!(env.try_tx(tx), Err(ChainError::LockedInput { tx: 1, input: 0 }));
    }
}

#[test]
fn open_rejects_multisig_parties() {
    use bombyx_crypto::{SpendPolicy, Threshold};
    use bombyx_tx::{TxIn, cosign, placeholder_threshold_witness};
    let env = Env::new();
    let chain = env.c.params().chain_id;
    let ks = [kp(21), kp(22)];
    let t = Threshold::new(1, ks.iter().map(|k| k.public_key().clone()).collect()).unwrap();
    let ms = SpendPolicy::Threshold(t.clone());
    let (cop, cout) = env.coin(&env.cust);
    let fund = build_signed_transfer(&chain, &[(cop, cout.clone(), &env.cust)], vec![
        TxOut::pay(bomx(6), ms.address()),
        TxOut::pay(cout.value.checked_sub(bomx(6)).unwrap(), addr(&env.cust)),
    ]).unwrap();
    let mop = OutPoint { txid: fund.txid(), index: 0 };
    env.mine(vec![fund]);
    let mout = env.c.utxo(&mop).unwrap().unwrap().out;

    let terms = OrderTerms { customer: ms.address(), ..env.terms() };
    let (pop, pout) = env.coin(&env.prov);
    let oid = order_id(&terms, &mop);
    let outputs = vec![
        TxOut { value: terms.budget, lock: fresh(oid, terms) },
        TxOut { value: bomx(2), lock: Lock::Bond(BondLock { provider: terms.provider, order: Some(oid) }) },
        TxOut::pay(bomx(1), ms.address()),
        TxOut::pay(pout.value.checked_sub(bomx(2)).unwrap(), addr(&env.prov)),
    ];
    let mut tx = Transaction::Transfer {
        inputs: vec![
            TxIn { prev: mop, witness: placeholder_threshold_witness(&t).unwrap() },
            TxIn { prev: pop, witness: bombyx_tx::placeholder_witness(&env.prov).unwrap() },
        ],
        outputs,
    };
    let spent = [mout, pout];
    let s = cosign(&chain, &tx, &spent, 0, &ks[0]).unwrap();
    tx.signed_inputs_mut()[0].witness.sigs = vec![s];
    bombyx_tx::sign_input(&chain, &mut tx, &spent, 1, &env.prov).unwrap();
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Open("customer must sign with a single-key policy"));
}

#[test]
fn open_rules() {
    let env = Env::new();
    let chain = env.c.params().chain_id;

    let terms = env.terms();
    let (cop, cout) = env.coin(&env.cust);
    let oid = order_id(&terms, &cop);
    let outputs = vec![
        TxOut { value: terms.budget, lock: fresh(oid, terms) },
        TxOut { value: bomx(2), lock: Lock::Bond(BondLock { provider: terms.provider, order: Some(oid) }) },
        TxOut::pay(bomx(3), addr(&env.cust)),
    ];
    let tx = build_signed_transfer(&chain, &[(cop, cout, &env.cust)], outputs).unwrap();
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Open("provider did not sign"));

    let (tx, _) = env.open_tx(terms, bomx(1));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Open("bond does not match terms"));

    let (tx, _) = env.open_tx(OrderTerms { challenge_blocks: 0, ..terms }, bomx(2));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Open("challenge period out of range"));

    let (pop, pout) = env.coin(&env.prov);
    let slice = TxOut { value: bomx(3), lock: Lock::Bond(BondLock { provider: addr(&env.prov), order: None }) };
    let tx = build_signed_transfer(&chain, &[(pop, pout, &env.prov)], vec![slice.clone(), TxOut::pay(bomx(7), addr(&env.prov))]).unwrap();
    let slice_op = OutPoint { txid: tx.txid(), index: 0 };
    env.mine(vec![tx]);
    let (cop, cout) = env.coin(&env.cust);
    let oid = order_id(&terms, &cop);
    let outputs = vec![
        TxOut { value: terms.budget, lock: fresh(oid, terms) },
        TxOut { value: bomx(3), lock: Lock::Bond(BondLock { provider: terms.provider, order: Some(oid) }) },
        TxOut::pay(bomx(5), addr(&env.cust)),
    ];
    let tx = build_signed_transfer(&chain, &[(cop, cout, &env.cust), (slice_op, slice, &env.prov)], outputs).unwrap();
    env.mine(vec![tx]);
    assert_eq!(env.c.utxos_where(|e| matches!(e.out.lock, Lock::Escrow(_))).unwrap().len(), 1);
}

#[test]
fn reorg_restores_escrow() {
    let env = Env::new();
    let (oid, esc0, _) = env.open();
    let fork = env.c.tip().unwrap();
    let (_, e) = env.escrow(&esc0);
    let r1 = env.receipt(&env.cust, &oid, 1, bomx(1));
    let tx = env.order_tx(esc0, None, env.checkpoint_action(&oid, r1.clone()), env.checkpoint_outputs(&e, &r1));
    env.mine(vec![tx]);
    assert!(env.c.utxo(&esc0).unwrap().is_none());

    let side = crate::testkit::side_branch(&env.c, &fork.0, 2, &addr(&kp(9)));
    assert_eq!(env.c.accept_tblock(&side[0], NOW).unwrap(), AcceptOutcome::SideChain);
    assert_eq!(env.c.accept_tblock(&side[1], NOW).unwrap(), AcceptOutcome::NewTip { disconnected: 1 });
    let (v, e) = env.escrow(&esc0);
    assert_eq!((v.value, e.settled), (bomx(5), Amount::ZERO));
    assert_eq!(env.pay_balance(&env.dev_fund()), 0);
}

impl Env {
    fn chain_id(&self) -> bombyx_tx::ChainId {
        self.c.params().chain_id
    }

    fn mine_until_next(&self, h: u64) {
        while self.height() + 1 < h {
            self.mine(vec![]);
        }
    }

    fn deliver_tx(&self, op: OutPoint, seq: u64, price: Amount, gw: &Keypair) -> Transaction {
        self.deliver_tx_by(op, seq, price, gw, self.height() + 10)
    }

    fn deliver_tx_by(&self, op: OutPoint, seq: u64, price: Amount, gw: &Keypair, deliver_by: u64) -> Transaction {
        let (v, e) = self.escrow(&op);
        let chain = self.chain_id();
        let base = e.closing.map_or(e.settled, |c| c.cumulative);
        let cum = base.checked_add(price).unwrap();
        let input = Hash48([seq as u8; 48]);
        let result = Hash48([0xEE; 48]);
        let batch = BatchAuth {
            seq,
            cumulative: cum,
            price,
            deliver_by,
            input_commitment: input,
            auth: authorize(&self.cust, &batch_msg(&chain, &e.order_id, seq, cum, price, deliver_by, &input)).unwrap(),
        };
        let gateway = authorize(gw, &avail_msg(&chain, &e.order_id, seq, &result)).unwrap();
        let provider = authorize(&self.prov, &deliver_msg(&chain, &e.order_id, seq, cum, price, deliver_by, &input, &result, None)).unwrap();
        let review_deadline = self.height() + 1 + K + u64::from(REVIEW);
        let p = Pending {
            seq,
            cumulative: cum,
            price,
            input_commitment: input,
            result_commitment: result,
            review_deadline,
            arb_deadline: None,
        };
        let closing = e.closing.map(|c| Closing { deadline: c.deadline.max(review_deadline + u64::from(e.terms.challenge_blocks)), ..c });
        let out = TxOut { value: v.value, lock: Lock::escrow(EscrowLock { closing, pending: Some(p), ..e }) };
        let anchor = self.height() + 1;
        self.order_tx(op, None, OrderAction::Deliver { batch, result_commitment: result, gateway, provider, receipt: None, anchor }, vec![out])
    }

    fn dispute_tx(&self, op: OutPoint) -> Transaction {
        let (v, e) = self.escrow(&op);
        let chain = self.chain_id();
        let p = e.pending.expect("pending");
        let auth = authorize(&self.cust, &dispute_msg(&chain, &e.order_id, p.seq)).unwrap();
        let anchor = self.height() + 1;
        let arb_deadline = anchor + K + u64::from(ARB);
        let p = Pending { arb_deadline: Some(arb_deadline), ..p };
        let closing = e.closing.map(|c| Closing { deadline: c.deadline.max(arb_deadline + u64::from(e.terms.challenge_blocks)), ..c });
        let dep = e.terms.dispute_deposit;
        let (cop, cout) = self.coin(&self.cust);
        let outputs = vec![
            TxOut { value: v.value.checked_add(dep).unwrap(), lock: Lock::escrow(EscrowLock { closing, pending: Some(p), ..e }) },
            TxOut::pay(cout.value.checked_sub(dep).unwrap(), addr(&self.cust)),
        ];
        let funding = vec![TxIn { prev: cop, witness: placeholder_witness(&self.cust).unwrap() }];
        let mut tx = Transaction::Order { escrow_in: op, bond_in: None, action: OrderAction::Dispute { auth, anchor }, funding, outputs };
        sign_inputs(&chain, &mut tx, &[cout], &[&self.cust]).unwrap();
        tx
    }

    fn resolve_outputs(&self, e: &EscrowLock, accept: bool, penalty: Amount, deposit_to: Option<Address>) -> Vec<TxOut> {
        let p = e.pending.unwrap();
        let mut next = EscrowLock { pending: None, penalty: e.penalty.checked_add(penalty).unwrap(), ..*e };
        let mut pays = vec![];
        match (e.closing, accept) {
            (Some(c), true) => next.closing = Some(Closing { cumulative: p.cumulative, seq: p.seq, ..c }),
            (Some(c), false) => next.closing = Some(Closing { seq: p.seq, ..c }),
            (None, true) => {
                let s = fee_split(e.settled, p.cumulative).unwrap();
                next.settled = p.cumulative;
                next.seq = p.seq;
                pays.push(TxOut::pay(s.provider, e.terms.provider));
                pays.push(TxOut::pay(s.dev, self.dev_fund()));
            }
            (None, false) => next.seq = p.seq,
        }
        let mut out = vec![TxOut { value: e.terms.budget.checked_sub(next.settled).unwrap(), lock: Lock::escrow(next) }];
        out.extend(pays);
        if let Some(a) = deposit_to {
            out.push(TxOut::pay(e.terms.dispute_deposit, a));
        }
        out
    }

    fn ruling_tx(&self, op: OutPoint, for_provider: bool, penalty: Amount, signer: &Keypair) -> Transaction {
        let (_, e) = self.escrow(&op);
        let seq = e.pending.unwrap().seq;
        let auth = authorize(signer, &ruling_msg(&self.chain_id(), &e.order_id, seq, for_provider, penalty)).unwrap();
        let to = if for_provider { e.terms.provider } else { e.terms.customer };
        let outs = self.resolve_outputs(&e, for_provider, if for_provider { Amount::ZERO } else { penalty }, Some(to));
        self.order_tx(op, None, OrderAction::Ruling { for_provider, penalty, auth }, outs)
    }

    fn expire_tx(&self, op: OutPoint) -> Transaction {
        let (_, e) = self.escrow(&op);
        let disputed = e.pending.unwrap().arb_deadline.is_some();
        let outs = self.resolve_outputs(&e, !disputed, Amount::ZERO, disputed.then_some(e.terms.customer));
        self.order_tx(op, None, OrderAction::Expire, outs)
    }

    fn step(&self, tx: Transaction) -> OutPoint {
        let op = out0(&tx);
        self.mine(vec![tx]);
        op
    }
}

#[test]
fn review_expiry_pays_provider() {
    let env = Env::new();
    let (oid, esc0, _) = env.open();
    let prov0 = env.pay_balance(&addr(&env.prov));

    let esc1 = env.step(env.deliver_tx(esc0, 1, bomx(1), &env.gw));
    let (_, e1) = env.escrow(&esc1);
    let review_deadline = e1.pending.unwrap().review_deadline;

    let r = env.receipt(&env.cust, &oid, 2, bomx(2));
    let tx = env.order_tx(esc1, None, env.checkpoint_action(&oid, r.clone()), env.checkpoint_outputs(&e1, &r));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Pending);
    assert_eq!(order_err(env.try_tx(env.expire_tx(esc1))), OrderError::ReviewOpen);

    env.mine_until_next(review_deadline);
    let esc2 = env.step(env.expire_tx(esc1));
    let (v2, e2) = env.escrow(&esc2);
    assert_eq!((v2.value, e2.settled, e2.seq, e2.pending), (bomx(4), bomx(1), 1, None));
    assert_eq!(env.pay_balance(&addr(&env.prov)), prov0 + 97_000_000);
    assert_eq!(env.pay_balance(&env.dev_fund()), 1_000_000);
}

#[test]
fn dispute_ruled_for_customer_penalty_cap_and_replay() {
    let env = Env::new();
    let (oid, esc0, bond_op) = env.open();
    let cust0 = env.pay_balance(&addr(&env.cust));
    let prov0 = env.pay_balance(&addr(&env.prov));

    let esc1 = env.step(env.deliver_tx(esc0, 1, bomx(1), &env.gw));
    let esc2 = env.step(env.dispute_tx(esc1));
    let (v2, _) = env.escrow(&esc2);
    assert_eq!(v2.value, bomx(6), "deposit locked into escrow");
    assert_eq!(env.pay_balance(&addr(&env.cust)), cust0 - bomx(1).atoms());
    let auth = authorize(&env.cust, &dispute_msg(&env.chain_id(), &oid, 1)).unwrap();
    let tx = env.order_tx(esc2, None, OrderAction::Dispute { auth, anchor: env.height() + 1 }, vec![v2]);
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Disputed);

    assert_eq!(order_err(env.try_tx(env.ruling_tx(esc2, false, Amount::ZERO, &env.cust))), OrderError::Auth(Role::Arbitrator));
    assert_eq!(order_err(env.try_tx(env.ruling_tx(esc2, true, amt(1), &env.arb))), OrderError::Penalty);
    assert_eq!(order_err(env.try_tx(env.ruling_tx(esc2, false, amt(bomx(1).atoms() + 1), &env.arb))), OrderError::Penalty);

    let esc3 = env.step(env.ruling_tx(esc2, false, amt(60_000_000), &env.arb));
    let (v3, e3) = env.escrow(&esc3);
    assert_eq!((v3.value, e3.settled, e3.seq, e3.penalty, e3.pending), (bomx(5), Amount::ZERO, 1, amt(60_000_000), None));
    assert_eq!(env.pay_balance(&addr(&env.cust)), cust0);

    assert_eq!(order_err(env.try_tx(env.deliver_tx(esc3, 1, bomx(1), &env.gw))), OrderError::ReceiptSeq);

    let esc4 = env.step(env.deliver_tx(esc3, 2, bomx(1), &env.gw));
    let esc5 = env.step(env.dispute_tx(esc4));
    assert_eq!(order_err(env.try_tx(env.ruling_tx(esc5, false, amt(40_000_001), &env.arb))), OrderError::Penalty);
    let esc6 = env.step(env.ruling_tx(esc5, false, amt(40_000_000), &env.arb));
    let (_, e6) = env.escrow(&esc6);
    assert_eq!(e6.penalty, bomx(1));

    let msg = close_msg(&env.chain_id(), &oid, Amount::ZERO);
    let action = OrderAction::CoopClose {
        cumulative: Amount::ZERO,
        customer: authorize(&env.cust, &msg).unwrap(),
        provider: authorize(&env.prov, &msg).unwrap(),
    };
    env.mine(vec![env.order_tx(esc6, Some(bond_op), action, env.settle_outputs(&e6, Amount::ZERO, bomx(2)))]);
    assert_eq!(env.pay_balance(&addr(&env.cust)), cust0 + bomx(6).atoms());
    assert_eq!(env.pay_balance(&addr(&env.prov)), prov0 + bomx(1).atoms());
}

#[test]
fn arbitration_timeout_refunds_then_ruling_for_provider() {
    let env = Env::new();
    let (_, esc0, _) = env.open();
    let cust0 = env.pay_balance(&addr(&env.cust));
    let prov0 = env.pay_balance(&addr(&env.prov));

    let esc1 = env.step(env.deliver_tx(esc0, 1, bomx(1), &env.gw));
    let esc2 = env.step(env.dispute_tx(esc1));
    let arb_deadline = env.escrow(&esc2).1.pending.unwrap().arb_deadline.unwrap();
    assert_eq!(order_err(env.try_tx(env.expire_tx(esc2))), OrderError::ArbitrationOpen);
    env.mine_until_next(arb_deadline);
    assert_eq!(order_err(env.try_tx(env.ruling_tx(esc2, true, Amount::ZERO, &env.arb))), OrderError::ArbitrationEnded);
    let esc3 = env.step(env.expire_tx(esc2));
    let (v3, e3) = env.escrow(&esc3);
    assert_eq!((v3.value, e3.settled, e3.seq, e3.penalty), (bomx(5), Amount::ZERO, 1, Amount::ZERO));
    assert_eq!(env.pay_balance(&addr(&env.cust)), cust0);

    let esc4 = env.step(env.deliver_tx(esc3, 2, bomx(2), &env.gw));
    let esc5 = env.step(env.dispute_tx(esc4));
    let tx = env.ruling_tx(esc5, true, Amount::ZERO, &env.arb);
    let esc6 = out0(&tx);
    let blk = env.mine(vec![tx]);
    assert_eq!(env.c.tindex(&blk.id()).unwrap().unwrap().fees, 4_000_000);
    let (v6, e6) = env.escrow(&esc6);
    assert_eq!((v6.value, e6.settled, e6.seq), (bomx(3), bomx(2), 2));
    assert_eq!(env.pay_balance(&addr(&env.prov)), prov0 + 194_000_000 + bomx(1).atoms());
    assert_eq!(env.pay_balance(&addr(&env.cust)), cust0 - bomx(1).atoms());
}

#[test]
fn final_batch_through_unilateral_close() {
    let env = Env::new();
    let (oid, esc0, bond_op) = env.open();
    let prov0 = env.pay_balance(&addr(&env.prov));
    let cust0 = env.pay_balance(&addr(&env.cust));

    assert_eq!(order_err(env.try_tx(env.deliver_tx(esc0, 1, bomx(5), &env.gw))), OrderError::Cumulative);

    let (v, e) = env.escrow(&esc0);
    let deadline = env.height() + 1 + K + u64::from(CHALLENGE);
    let start = OrderAction::StartClose {
        initiator: Party::Provider,
        auth: authorize(&env.prov, &start_msg(&env.chain_id(), &oid, None)).unwrap(),
        receipt: None,
        anchor: env.height() + 1,
    };
    let closing = Closing { cumulative: Amount::ZERO, seq: 0, deadline };
    let out = TxOut { value: v.value, lock: Lock::escrow(EscrowLock { closing: Some(closing), ..e }) };
    let esc1 = env.step(env.order_tx(esc0, None, start, vec![out]));
    let esc2 = env.step(env.deliver_tx(esc1, 1, bomx(5), &env.gw));

    let (v2, e2) = env.escrow(&esc2);
    let r = env.receipt(&env.cust, &oid, 2, bomx(1));
    let tx = env.order_tx(esc2, None, env.challenge_action(&oid, r), vec![v2]);
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Pending);
    let tx = env.order_tx(esc2, Some(bond_op), OrderAction::Finalize, env.settle_outputs(&e2, bomx(5), bomx(2)));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Pending);

    env.mine_until_next(e2.pending.unwrap().review_deadline);
    let esc3 = env.step(env.expire_tx(esc2));
    let (_, e3) = env.escrow(&esc3);
    let extended = deadline.max(e2.pending.unwrap().review_deadline + u64::from(CHALLENGE));
    assert_eq!(e3.closing, Some(Closing { cumulative: bomx(5), seq: 1, deadline: extended }));

    env.mine_until_next(extended + 1);
    env.mine(vec![env.order_tx(esc3, Some(bond_op), OrderAction::Finalize, env.settle_outputs(&e3, bomx(5), bomx(2)))]);
    assert_eq!(env.pay_balance(&addr(&env.prov)), prov0 + 485_000_000 + bomx(2).atoms());
    assert_eq!(env.pay_balance(&addr(&env.cust)), cust0);
}

#[test]
fn delivery_and_open_rejections() {
    let env = Env::new();
    let (oid, esc0, _) = env.open();
    let (v0, _) = env.escrow(&esc0);

    assert_eq!(order_err(env.try_tx(env.deliver_tx(esc0, 1, bomx(1), &env.prov))), OrderError::Auth(Role::Gateway));
    assert_eq!(order_err(env.try_tx(env.deliver_tx(esc0, 1, Amount::ZERO, &env.gw))), OrderError::Cumulative);

    let auth = authorize(&env.cust, &dispute_msg(&env.chain_id(), &oid, 0)).unwrap();
    let tx = env.order_tx(esc0, None, OrderAction::Dispute { auth, anchor: env.height() + 1 }, vec![v0.clone()]);
    assert_eq!(order_err(env.try_tx(tx)), OrderError::NoPending);
    let tx = env.order_tx(esc0, None, OrderAction::Expire, vec![v0]);
    assert_eq!(order_err(env.try_tx(tx)), OrderError::NoPending);

    let esc1 = env.step(env.deliver_tx(esc0, 1, bomx(1), &env.gw));
    env.mine_until_next(env.escrow(&esc1).1.pending.unwrap().review_deadline);
    assert_eq!(order_err(env.try_tx(env.dispute_tx(esc1))), OrderError::ReviewEnded);
    let (v1, _) = env.escrow(&esc1);
    let auth = authorize(&env.arb, &ruling_msg(&env.chain_id(), &oid, 1, false, Amount::ZERO)).unwrap();
    let tx = env.order_tx(esc1, None, OrderAction::Ruling { for_provider: false, penalty: Amount::ZERO, auth }, vec![v1]);
    assert_eq!(order_err(env.try_tx(tx)), OrderError::NotDisputed);
}

#[test]
fn open_rejects_bad_dispute_terms() {
    let env = Env::new();
    let terms = env.terms();
    let (tx, _) = env.open_tx(OrderTerms { max_penalty: bomx(3), ..terms }, bomx(3));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Open("max penalty exceeds bond requirement"));
    let (tx, _) = env.open_tx(OrderTerms { review_blocks: 0, ..terms }, bomx(2));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Open("review window out of range"));
    let (tx, _) = env.open_tx(OrderTerms { arb_blocks: bombyx_orders::MAX_WINDOW_BLOCKS + 1, ..terms }, bomx(2));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Open("arbitration window out of range"));
    let over = terms.budget.checked_add(amt(1)).unwrap();
    let (tx, _) = env.open_tx(OrderTerms { dispute_deposit: over, ..terms }, bomx(2));
    assert_eq!(order_err(env.try_tx(tx)), OrderError::Open("dispute deposit exceeds budget"));
    let (tx, _) = env.open_tx(OrderTerms { dispute_deposit: terms.budget, ..terms }, bomx(2));
    env.try_tx(tx).unwrap();
}

#[test]
fn open_allows_zero_deposit_and_shared_party_addresses() {
    let env = Env::new();
    let terms = env.terms();
    let (tx, _) = env.open_tx(
        OrderTerms { dispute_deposit: Amount::ZERO, arbitrator: terms.customer, gateway: terms.provider, ..terms },
        bomx(2),
    );
    env.try_tx(tx).unwrap();
}

#[test]
fn expired_batch_authorization_rejected() {
    let env = Env::new();
    let (_, esc0, _) = env.open();
    let h = env.height();
    assert_eq!(order_err(env.try_tx(env.deliver_tx_by(esc0, 1, bomx(1), &env.gw, h))), OrderError::DeliveryLate);
    env.mine(vec![env.deliver_tx_by(esc0, 1, bomx(1), &env.gw, h + 1)]);
}

impl Env {
    fn reanchor(&self, tx: Transaction, anchor: u64) -> Transaction {
        let Transaction::Order { escrow_in, bond_in, mut action, funding, mut outputs } = tx else { panic!("order tx") };
        let Lock::Escrow(e) = &mut outputs[0].lock else { panic!("escrow output") };
        let end = anchor + K;
        match &mut action {
            OrderAction::StartClose { anchor: a, .. } => {
                *a = anchor;
                e.closing.as_mut().unwrap().deadline = end + u64::from(CHALLENGE);
            }
            OrderAction::Deliver { anchor: a, .. } => {
                *a = anchor;
                e.pending.as_mut().unwrap().review_deadline = end + u64::from(REVIEW);
            }
            OrderAction::Dispute { anchor: a, .. } => {
                *a = anchor;
                e.pending.as_mut().unwrap().arb_deadline = Some(end + u64::from(ARB));
            }
            _ => panic!("action has no anchor"),
        }
        let spent: Vec<TxOut> = funding.iter().map(|i| self.c.utxo(&i.prev).unwrap().unwrap().out).collect();
        let mut tx = Transaction::Order { escrow_in, bond_in, action, funding, outputs };
        if !spent.is_empty() {
            sign_inputs(&self.chain_id(), &mut tx, &spent, &vec![&self.cust; spent.len()]).unwrap();
        }
        tx
    }
}

#[test]
fn anchor_range_and_window_floor() {
    let env = Env::new();
    let (oid, esc0, _) = env.open();

    let h = env.height() + 1;
    let deliver = env.deliver_tx(esc0, 1, bomx(1), &env.gw);
    assert_eq!(order_err(env.try_tx(env.reanchor(deliver.clone(), h + 1))), OrderError::Anchor);
    assert_eq!(order_err(env.try_tx(env.reanchor(deliver.clone(), h - K - 1))), OrderError::Anchor);
    let esc1 = env.step(env.reanchor(deliver, h - K));
    assert_eq!(env.escrow(&esc1).1.pending.unwrap().review_deadline, h + u64::from(REVIEW));

    let h = env.height() + 1;
    let dispute = env.dispute_tx(esc1);
    assert_eq!(order_err(env.try_tx(env.reanchor(dispute.clone(), h + 1))), OrderError::Anchor);
    assert_eq!(order_err(env.try_tx(env.reanchor(dispute.clone(), h - K - 1))), OrderError::Anchor);
    let esc2 = env.step(env.reanchor(dispute, h - K));
    assert_eq!(env.escrow(&esc2).1.pending.unwrap().arb_deadline, Some(h + u64::from(ARB)));

    env.mine_until_next(h + u64::from(ARB));
    let esc3 = env.step(env.expire_tx(esc2));
    let (v, e) = env.escrow(&esc3);
    let h = env.height() + 1;
    let start = |anchor: u64| {
        let closing = Closing { cumulative: e.settled, seq: e.seq, deadline: anchor + K + u64::from(CHALLENGE) };
        env.order_tx(
            esc3,
            None,
            OrderAction::StartClose {
                initiator: Party::Provider,
                auth: authorize(&env.prov, &start_msg(&env.chain_id(), &oid, None)).unwrap(),
                receipt: None,
                anchor,
            },
            vec![TxOut { value: v.value, lock: Lock::escrow(EscrowLock { closing: Some(closing), ..e }) }],
        )
    };
    assert_eq!(order_err(env.try_tx(start(h + 1))), OrderError::Anchor);
    assert_eq!(order_err(env.try_tx(start(h - K - 1))), OrderError::Anchor);
    let esc4 = env.step(start(h - K));
    assert_eq!(env.escrow(&esc4).1.closing.unwrap().deadline, h + u64::from(CHALLENGE));
}

impl Env {
    fn deliver_rc_tx(&self, op: OutPoint, rc: Receipt, seq: u64, price: Amount) -> Transaction {
        let (v, e) = self.escrow(&op);
        let chain = self.chain_id();
        let cum = rc.cumulative.checked_add(price).unwrap();
        let deliver_by = self.height() + 10;
        let input = Hash48([seq as u8; 48]);
        let result = Hash48([0xEE; 48]);
        let batch = BatchAuth {
            seq,
            cumulative: cum,
            price,
            deliver_by,
            input_commitment: input,
            auth: authorize(&self.cust, &batch_msg(&chain, &e.order_id, seq, cum, price, deliver_by, &input)).unwrap(),
        };
        let gateway = authorize(&self.gw, &avail_msg(&chain, &e.order_id, seq, &result)).unwrap();
        let provider = authorize(
            &self.prov,
            &deliver_msg(&chain, &e.order_id, seq, cum, price, deliver_by, &input, &result, Some((rc.seq, rc.cumulative))),
        )
        .unwrap();
        let review_deadline = self.height() + 1 + K + u64::from(REVIEW);
        let pending = Some(Pending {
            seq,
            cumulative: cum,
            price,
            input_commitment: input,
            result_commitment: result,
            review_deadline,
            arb_deadline: None,
        });
        let outs = match e.closing {
            None => {
                let mut o = self.checkpoint_outputs(&e, &rc);
                let Lock::Escrow(l) = &mut o[0].lock else { unreachable!() };
                l.pending = pending;
                o.retain(|x| x.value > Amount::ZERO);
                o
            }
            Some(c) => {
                let closing = Some(Closing {
                    cumulative: rc.cumulative,
                    seq: c.seq,
                    deadline: c.deadline.max(review_deadline + u64::from(e.terms.challenge_blocks)),
                });
                vec![TxOut { value: v.value, lock: Lock::escrow(EscrowLock { closing, pending, ..e }) }]
            }
        };
        let action = OrderAction::Deliver { batch, result_commitment: result, gateway, provider, receipt: Some(rc), anchor: self.height() + 1 };
        self.order_tx(op, None, action, outs)
    }
}

#[test]
fn deliver_with_receipt_settles_then_opens_review() {
    let env = Env::new();
    let (oid, esc0, _) = env.open();
    let prov0 = env.pay_balance(&addr(&env.prov));
    let r1 = env.receipt(&env.cust, &oid, 1, bomx(1));

    let tx = env.deliver_rc_tx(esc0, r1.clone(), 2, amt(50_000_000));
    let Transaction::Order { action: OrderAction::Deliver { batch, result_commitment, gateway, anchor, .. }, outputs, .. } = &tx else {
        unreachable!()
    };
    let bare_provider = authorize(
        &env.prov,
        &deliver_msg(
            &env.chain_id(),
            &oid,
            batch.seq,
            batch.cumulative,
            batch.price,
            batch.deliver_by,
            &batch.input_commitment,
            result_commitment,
            None,
        ),
    )
    .unwrap();
    let bare = OrderAction::Deliver {
        batch: batch.clone(),
        result_commitment: *result_commitment,
        gateway: gateway.clone(),
        provider: bare_provider,
        receipt: None,
        anchor: *anchor,
    };
    let mut bare_outs = outputs[..1].to_vec();
    let Lock::Escrow(l) = &mut bare_outs[0].lock else { unreachable!() };
    (l.settled, l.seq) = (Amount::ZERO, 0);
    bare_outs[0].value = bomx(5);
    assert_eq!(order_err(env.try_tx(env.order_tx(esc0, None, bare, bare_outs))), OrderError::Cumulative);

    let forged = env.receipt(&env.prov, &oid, 1, bomx(1));
    assert_eq!(order_err(env.try_tx(env.deliver_rc_tx(esc0, forged, 2, amt(50_000_000)))), OrderError::Auth(Role::Customer));
    let r2 = env.receipt(&env.cust, &oid, 2, bomx(1));
    assert_eq!(order_err(env.try_tx(env.deliver_rc_tx(esc0, r2, 2, amt(50_000_000)))), OrderError::ReceiptSeq);
    let r_zero = env.receipt(&env.cust, &oid, 1, Amount::ZERO);
    assert_eq!(order_err(env.try_tx(env.deliver_rc_tx(esc0, r_zero, 2, amt(50_000_000)))), OrderError::Cumulative);
    let r_full = env.receipt(&env.cust, &oid, 1, bomx(5));
    assert_eq!(order_err(env.try_tx(env.deliver_rc_tx(esc0, r_full, 2, amt(1)))), OrderError::Cumulative);

    let mut tx_cheat = tx.clone();
    if let Transaction::Order { outputs, .. } = &mut tx_cheat {
        outputs.push(TxOut::pay(amt(2_000_000), addr(&env.prov)));
    }
    assert!(matches!(env.try_tx(tx_cheat), Err(ChainError::FeeTooLow { .. })));

    let esc1 = out0(&tx);
    let blk = env.mine(vec![tx]);
    assert_eq!(env.c.tindex(&blk.id()).unwrap().unwrap().fees, 2_000_000);
    let (v1, e1) = env.escrow(&esc1);
    let p = e1.pending.unwrap();
    assert_eq!((v1.value, e1.settled, e1.seq, p.seq, p.cumulative), (bomx(4), bomx(1), 0, 2, amt(150_000_000)));
    assert_eq!(env.pay_balance(&addr(&env.prov)), prov0 + 97_000_000);
    assert_eq!(env.pay_balance(&env.dev_fund()), 1_000_000);

    env.mine_until_next(p.review_deadline);
    let esc2 = env.step(env.expire_tx(esc1));
    let (v2, e2) = env.escrow(&esc2);
    assert_eq!((v2.value, e2.settled, e2.seq, e2.pending), (amt(350_000_000), amt(150_000_000), 2, None));
    let s = fee_split(Amount::ZERO, amt(150_000_000)).unwrap();
    assert_eq!(env.pay_balance(&addr(&env.prov)), prov0 + s.provider.atoms());
    assert_eq!(env.pay_balance(&env.dev_fund()), s.dev.atoms());
}

#[test]
fn deliver_with_receipt_while_closing_acts_as_challenge() {
    let env = Env::new();
    let (oid, esc0, bond_op) = env.open();
    let prov0 = env.pay_balance(&addr(&env.prov));

    let (v, e) = env.escrow(&esc0);
    let deadline = env.height() + 1 + K + u64::from(CHALLENGE);
    let start = OrderAction::StartClose {
        initiator: Party::Customer,
        auth: authorize(&env.cust, &start_msg(&env.chain_id(), &oid, None)).unwrap(),
        receipt: None,
        anchor: env.height() + 1,
    };
    let closing = Closing { cumulative: Amount::ZERO, seq: 0, deadline };
    let esc1 = env.step(env.order_tx(esc0, None, start, vec![TxOut { value: v.value, lock: Lock::escrow(EscrowLock { closing: Some(closing), ..e }) }]));

    let r1 = env.receipt(&env.cust, &oid, 1, bomx(1));
    let esc2 = env.step(env.deliver_rc_tx(esc1, r1.clone(), 2, bomx(4)));
    let (v2, e2) = env.escrow(&esc2);
    assert_eq!(v2.value, bomx(5));
    let extended = deadline.max(e2.pending.unwrap().review_deadline + u64::from(CHALLENGE));
    assert_eq!(e2.closing, Some(Closing { cumulative: bomx(1), seq: 0, deadline: extended }));
    assert_eq!(e2.pending.unwrap().cumulative, bomx(5));

    env.mine_until_next(e2.pending.unwrap().review_deadline);
    let esc3 = env.step(env.expire_tx(esc2));
    let (_, e3) = env.escrow(&esc3);
    assert_eq!(e3.closing, Some(Closing { cumulative: bomx(5), seq: 2, deadline: extended }));
    env.mine_until_next(extended + 1);
    env.mine(vec![env.order_tx(esc3, Some(bond_op), OrderAction::Finalize, env.settle_outputs(&e3, bomx(5), bomx(2)))]);
    assert_eq!(env.pay_balance(&addr(&env.prov)), prov0 + 485_000_000 + bomx(2).atoms());
}

#[test]
fn deliver_with_receipt_after_challenge_period_rejected() {
    let env = Env::new();
    let (oid, esc0, _) = env.open();
    let (v, e) = env.escrow(&esc0);
    let deadline = env.height() + 1 + K + u64::from(CHALLENGE);
    let start = OrderAction::StartClose {
        initiator: Party::Customer,
        auth: authorize(&env.cust, &start_msg(&env.chain_id(), &oid, None)).unwrap(),
        receipt: None,
        anchor: env.height() + 1,
    };
    let closing = Closing { cumulative: Amount::ZERO, seq: 0, deadline };
    let esc1 = env.step(env.order_tx(esc0, None, start, vec![TxOut { value: v.value, lock: Lock::escrow(EscrowLock { closing: Some(closing), ..e }) }]));
    env.mine_until_next(deadline + 1);
    let r1 = env.receipt(&env.cust, &oid, 1, bomx(1));
    assert_eq!(order_err(env.try_tx(env.deliver_rc_tx(esc1, r1, 2, bomx(1)))), OrderError::ChallengeEnded);
}
