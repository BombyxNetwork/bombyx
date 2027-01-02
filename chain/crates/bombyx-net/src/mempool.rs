use std::collections::HashMap;

use bombyx_chain::{Chain, ChainError, SigMemo, UtxoEntry};
use bombyx_crypto::{Address, SpendPolicy};
use bombyx_primitives::{Amount, Hash48};
use bombyx_tx::{OutPoint, Transaction, TxError};

pub const DEFAULT_MAX_BYTES: usize = 32 * 1024 * 1024;
pub const MIN_FEE_PER_BYTE: u64 = 1;
/// Minimum fee-rate bump required to replace a conflicting mempool transaction (+15%, BIP-125 style).
pub const RBF_MIN_BUMP_PCT: u128 = 115;
/// Maximum number of conflicting mempool transactions a single replacement may evict.
pub const MAX_RBF_CONFLICTS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MempoolError {
    #[error("coinbase cannot be relayed")]
    Coinbase,
    #[error("already in mempool")]
    Known,
    #[error("malformed: {0}")]
    Sanity(#[from] TxError),
    #[error("input {0:?} already spent by a mempool transaction")]
    Conflict(OutPoint),
    #[error("input {0:?} not found in confirmed UTXO set")]
    Missing(OutPoint),
    #[error("input {0:?} references a policy that is not registered")]
    UnknownPolicy(OutPoint),
    #[error("rejected by chain rules: {0}")]
    Chain(#[from] ChainError),
    #[error("fee {fee} below minimum {min} for {size} bytes")]
    FeeTooLow { fee: u64, min: u64, size: usize },
    #[error("mempool full and fee rate not high enough")]
    Full,
}

impl MempoolError {
    pub fn is_benign(&self) -> bool {
        !matches!(
            self,
            Self::Sanity(_)
                | Self::Coinbase
                | Self::Chain(
                    ChainError::BadSignature { .. }
                        | ChainError::BadCode { .. }
                        | ChainError::AddressMismatch { .. }
                        | ChainError::SaltAuthority { .. }
                        | ChainError::LockedInput { .. }
                )
        )
    }
}

struct Entry {
    tx: Transaction,
    size: usize,
    fee: Amount,
    seq: u64,
    sigs: SigMemo,
    wtxids: Vec<Hash48>,
    policies: HashMap<Address, SpendPolicy>,
    owners: Vec<Option<Address>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub txid: Hash48,
    pub fee: Amount,
    pub size: usize,
    evict: Vec<Hash48>,
    sigs: SigMemo,
    canonical: Transaction,
    policies: HashMap<Address, SpendPolicy>,
    owners: Vec<Option<Address>>,
    refs: Vec<bool>,
    zero_fee_order: Option<(Hash48, u64)>,
}

fn with_refs_from(
    canonical: &Transaction,
    refs: &[bool],
    owners: &[Option<Address>],
    policies: &HashMap<Address, SpendPolicy>,
) -> Transaction {
    let mut t = canonical.clone();
    for ((inp, r), owner) in t.signed_inputs_mut().iter_mut().zip(refs).zip(owners) {
        if *r {
            inp.witness = inp.witness.to_reference();
        } else if inp.witness.is_reference()
            && let Some(p) = owner.as_ref().and_then(|a| policies.get(a))
        {
            inp.witness.policy = Some(p.clone());
        }
    }
    t
}

fn rate_lt(a: (Amount, usize), b: (Amount, usize)) -> bool {
    u128::from(a.0.atoms()) * (b.1 as u128) < u128::from(b.0.atoms()) * (a.1 as u128)
}

pub struct Mempool {
    txs: HashMap<Hash48, Entry>,
    wtx: HashMap<Hash48, (Hash48, Vec<bool>)>,
    spends: HashMap<OutPoint, Hash48>,
    /// Tracks `(settled_atoms, count)` of under-minimum-fee `Deliver`/`Checkpoint` ops per order
    /// at the same on-chain `settled` level; automatically resets whenever `es.settled` advances.
    zero_fee_order_ops: HashMap<Hash48, (u64, u32)>,
    bytes: usize,
    max_bytes: usize,
    seq: u64,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_BYTES)
    }
}

impl Mempool {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            txs: HashMap::new(),
            wtx: HashMap::new(),
            spends: HashMap::new(),
            zero_fee_order_ops: HashMap::new(),
            bytes: 0,
            max_bytes,
            seq: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn contains(&self, txid: &Hash48) -> bool {
        self.txs.contains_key(txid)
    }

    pub fn spends(&self, op: &OutPoint) -> bool {
        self.spends.contains_key(op)
    }

    pub fn get(&self, txid: &Hash48) -> Option<&Transaction> {
        self.txs.get(txid).map(|e| &e.tx)
    }

    pub fn get_wtx(&self, wtxid: &Hash48) -> Option<Transaction> {
        let (txid, refs) = self.wtx.get(wtxid)?;
        let e = self.txs.get(txid)?;
        Some(with_refs_from(&e.tx, refs, &e.owners, &e.policies))
    }

    pub fn accept(&mut self, chain: &Chain, tx: Transaction) -> Result<Hash48, MempoolError> {
        self.accept_memo(chain, tx, None, &HashMap::new())
    }

    fn accept_memo(&mut self, chain: &Chain, tx: Transaction, memo: Option<&SigMemo>, extra: &HashMap<Address, SpendPolicy>) -> Result<Hash48, MempoolError> {
        let c = self.check_memo(chain, &tx, memo, extra)?;
        let tx = c.canonical;
        for id in &c.evict {
            self.remove(id);
        }
        for op in tx.spent_outpoints() {
            self.spends.insert(op, c.txid);
        }
        self.bytes += c.size;
        self.seq += 1;
        let n = tx.signed_inputs().len();
        let mut wtxids = Vec::with_capacity(3);
        for refs in [vec![false; n], c.refs, vec![true; n]] {
            let w = with_refs_from(&tx, &refs, &c.owners, &c.policies).wtxid();
            if !wtxids.contains(&w) {
                wtxids.push(w);
                self.wtx.insert(w, (c.txid, refs));
            }
        }
        if memo.is_none()
            && let Some((oid, settled)) = c.zero_fee_order
        {
            if self.zero_fee_order_ops.len() >= 4_096 && !self.zero_fee_order_ops.contains_key(&oid) {
                self.zero_fee_order_ops.clear();
            }
            self.zero_fee_order_ops
                .entry(oid)
                .and_modify(|(prev_settled, count)| {
                    if *prev_settled != settled {
                        *prev_settled = settled;
                        *count = 1;
                    } else {
                        *count = count.saturating_add(1);
                    }
                })
                .or_insert((settled, 1));
        }
        self.txs.insert(
            c.txid,
            Entry { tx, size: c.size, fee: c.fee, seq: self.seq, sigs: c.sigs, wtxids, policies: c.policies, owners: c.owners },
        );
        Ok(c.txid)
    }

    pub fn check(&self, chain: &Chain, tx: &Transaction) -> Result<Checked, MempoolError> {
        self.check_memo(chain, tx, None, &HashMap::new())
    }

    fn check_memo(&self, chain: &Chain, tx: &Transaction, memo: Option<&SigMemo>, extra: &HashMap<Address, SpendPolicy>) -> Result<Checked, MempoolError> {
        if tx.is_coinbase() {
            return Err(MempoolError::Coinbase);
        }
        let txid = tx.txid();
        if self.txs.contains_key(&txid) {
            return Err(MempoolError::Known);
        }
        tx.check_sanity()?;
        if tx.block_gas() > chain.params().max_block_gas {
            return Err(MempoolError::Chain(ChainError::Window));
        }
        let ops = tx.spent_outpoints();
        let mut conflicts: Vec<(OutPoint, Hash48)> = Vec::new();
        let mut conflict_ids: Vec<Hash48> = Vec::new();
        for op in &ops {
            if let Some(&cid) = self.spends.get(op) {
                conflicts.push((*op, cid));
                if !conflict_ids.contains(&cid) {
                    conflict_ids.push(cid);
                }
            }
        }
        if conflict_ids.len() > MAX_RBF_CONFLICTS {
            return Err(MempoolError::Conflict(conflicts[0].0));
        }
        let height = chain.tip()?.1.mining_height;
        let mut spent = Vec::with_capacity(ops.len());
        for op in &ops {
            spent.push(chain.utxo(op)?.ok_or(MempoolError::Missing(*op))?);
        }
        let inline = expand(chain, tx, &spent, extra)?;
        let mut policies: HashMap<Address, SpendPolicy> = HashMap::new();
        for inp in inline.signed_inputs() {
            if let Some(p) = &inp.witness.policy {
                policies.entry(p.address()).or_insert_with(|| p.clone());
            }
        }
        let mut canonical = inline;
        chain.canonicalize(std::slice::from_mut(&mut canonical))?;
        let size = canonical.encode().len();
        // A block payload carries a 4-byte tx-count header, so txs above MAX_TBLOCK_PAYLOAD - 4 can never be mined.
        let max_mineable = crate::message::MAX_TX_BYTES.saturating_sub(4);
        if size > self.max_bytes || size > max_mineable {
            return Err(MempoolError::Full);
        }
        // Pre-validate fee adequacy and mempool eviction BEFORE expensive ML-DSA-65 verification and 512 KiB
        // Wasm validate_code so zero-fee/under-priced spam cannot burn single-threaded Core CPU without bans.
        let in_sum = Amount::sum(spent.iter().map(|e| e.out.value)).map_err(ChainError::from)?;
        let out_sum = Amount::sum(canonical.outputs().iter().map(|o| o.value)).map_err(ChainError::from)?;
        let raw_fee = in_sum.checked_sub(out_sum).map_err(|_| ChainError::InsufficientInputs { tx: 0 })?;
        let pre_fee = match &canonical {
            Transaction::Deploy { code, .. } => {
                let deposit = Amount::from_atoms(bombyx_vm::deploy_deposit(code.len())).map_err(ChainError::from)?;
                raw_fee.checked_sub(deposit).map_err(|_| ChainError::InsufficientInputs { tx: 0 })?
            }
            Transaction::Call { call, .. } => {
                raw_fee.checked_sub(call.deposit_amount()).map_err(|_| ChainError::InsufficientInputs { tx: 0 })?
            }
            _ => raw_fee,
        };
        let min = (size as u64).saturating_mul(MIN_FEE_PER_BYTE);
        let bf = bombyx_chain::byte_fee(&canonical, pre_fee);
        let mut zero_fee_order = None;
        if let Some(byte_fee) = bf {
            if byte_fee < min {
                return Err(MempoolError::FeeTooLow { fee: byte_fee, min, size });
            }
        } else if let Transaction::Order { action, funding, outputs, .. } = &canonical {
            // Keep zero-fee liveness strictly for compact unfunded order transitions (no funding inputs,
            // <= 4 outputs, <= 24 KiB). Always relay customer `Dispute` and arbitrator `Ruling`
            // (including orders with `dispute_deposit == 0`), while blocking +1 atom `Checkpoint` UTXO
            // bloat, tiny-delta repeated `Challenge` loops, and infinite `Deliver -> Dispute -> Ruling(penalty=0)`
            // loops where `es.settled` never advances.
            const MAX_UNSETTLED_ZERO_FEE_OPS: u32 = 4;
            let escrow = spent.first().and_then(|e| match &e.out.lock {
                bombyx_tx::Lock::Escrow(es) => Some(es.as_ref()),
                _ => None,
            });
            let same_settled_ops = escrow
                .and_then(|es| {
                    self.zero_fee_order_ops
                        .get(&es.order_id)
                        .filter(|(s, _)| *s == es.settled.atoms())
                        .map(|(_, c)| *c)
                })
                .unwrap_or(0);
            let spam_blocked = match action {
                bombyx_tx::OrderAction::Checkpoint { receipt, .. } => {
                    escrow.is_none_or(|es| receipt.cumulative.atoms().saturating_sub(es.settled.atoms()) < 1_000)
                        || same_settled_ops >= MAX_UNSETTLED_ZERO_FEE_OPS
                }
                bombyx_tx::OrderAction::Challenge { receipt, .. } => escrow
                    .and_then(|es| {
                        es.closing.map(|c| {
                            // Always allow an unfunded first challenge (closing.cumulative == settled, even for small
                            // tool batches); require normal byte fees for repeated tiny-delta Challenge spam loops.
                            c.cumulative > es.settled
                                && receipt.cumulative.atoms().saturating_sub(c.cumulative.atoms()) < 10_000
                        })
                    })
                    .unwrap_or(false),
                bombyx_tx::OrderAction::Deliver { .. } => same_settled_ops >= MAX_UNSETTLED_ZERO_FEE_OPS,
                // Always allow customer Dispute and arbitrator Ruling at zero fee while compact.
                _ => false,
            };
            let funding_ok = match action {
                bombyx_tx::OrderAction::Dispute { .. } => funding.len() <= 2,
                _ => funding.is_empty(),
            };
            let max_outputs = match action {
                bombyx_tx::OrderAction::Finalize | bombyx_tx::OrderAction::CoopClose { .. } => 5,
                _ => 4,
            };
            let zero_fee_ok = funding_ok && outputs.len() <= max_outputs && size <= 24 * 1024 && !spam_blocked;
            if !zero_fee_ok && pre_fee.atoms() < min {
                return Err(MempoolError::FeeTooLow { fee: pre_fee.atoms(), min, size });
            }
            if zero_fee_ok
                && pre_fee.atoms() < min
                && matches!(
                    action,
                    bombyx_tx::OrderAction::Checkpoint { .. } | bombyx_tx::OrderAction::Deliver { .. }
                )
            {
                zero_fee_order = escrow.map(|es| (es.order_id, es.settled.atoms()));
            }
        }
        // Rank Call txs by their non-refundable fee (byte_fee + min_gas_limit * gas_price)
        // so refundable gas_limit inflation cannot displace transfers or starve contract slots.
        let rank_fee = match &canonical {
            Transaction::Call { call, .. } => {
                let non_refund = bf.unwrap_or(0).saturating_add(call.min_gas_limit().saturating_mul(call.gas_price));
                Amount::from_atoms(non_refund.min(pre_fee.atoms())).unwrap_or(pre_fee)
            }
            _ => pre_fee,
        };
        // Replace-By-Fee (RBF): if this tx spends inputs already claimed in the mempool, allow atomic replacement
        // ONLY when: (1) fee rate beats every conflicting tx by >= +15%, and (2) absolute fee covers all
        // displaced fees plus minimum relay fee for the replacement's own bytes.
        let mut evict = Vec::new();
        let mut freed_bytes = 0usize;
        if !conflict_ids.is_empty() {
            let mut old_fee_sum = 0u128;
            for cid in &conflict_ids {
                let Some(old) = self.txs.get(cid) else { continue };
                let lhs = u128::from(rank_fee.atoms()) * (old.size as u128) * 100;
                let rhs = u128::from(old.fee.atoms()) * (size as u128) * RBF_MIN_BUMP_PCT;
                if lhs < rhs {
                    return Err(MempoolError::Conflict(conflicts[0].0));
                }
                old_fee_sum = old_fee_sum.saturating_add(u128::from(old.fee.atoms()));
                freed_bytes = freed_bytes.saturating_add(old.size);
            }
            let min_abs = old_fee_sum.saturating_add(u128::from(min));
            if u128::from(rank_fee.atoms()) < min_abs {
                return Err(MempoolError::Conflict(conflicts[0].0));
            }
            evict.extend(conflict_ids.iter().copied());
        }
        let extra_evict = self.plan_eviction_excluding(rank_fee, size, freed_bytes, &conflict_ids)?;
        evict.extend(extra_evict);
        let (_fee, sigs) = chain.check_tx_memo(0, &canonical, &spent, height, memo)?;
        let owner_map: HashMap<OutPoint, Address> =
            ops.into_iter().zip(spent).filter_map(|(op, e)| e.out.lock.signer().map(|a| (op, a))).collect();
        let owners = canonical.signed_inputs().iter().map(|i| owner_map.get(&i.prev).copied()).collect();
        let refs = canonical.signed_inputs().iter().map(|i| i.witness.is_reference()).collect();
        Ok(Checked { txid, fee: rank_fee, size, evict, sigs, canonical, policies, owners, refs, zero_fee_order })
    }

    fn plan_eviction_excluding(&self, fee: Amount, size: usize, freed_bytes: usize, skip: &[Hash48]) -> Result<Vec<Hash48>, MempoolError> {
        if size > self.max_bytes {
            return Err(MempoolError::Full);
        }
        let effective_bytes = self.bytes.saturating_sub(freed_bytes);
        let mut need = (effective_bytes + size).saturating_sub(self.max_bytes);
        if need == 0 {
            return Ok(vec![]);
        }
        let mut cands: Vec<(&Hash48, &Entry)> = self
            .txs
            .iter()
            .filter(|(id, e)| !skip.contains(id) && rate_lt((e.fee, e.size), (fee, size)))
            .collect();
        cands.sort_by(|(_, a), (_, b)| {
            if rate_lt((a.fee, a.size), (b.fee, b.size)) {
                std::cmp::Ordering::Less
            } else if rate_lt((b.fee, b.size), (a.fee, a.size)) {
                std::cmp::Ordering::Greater
            } else {
                b.seq.cmp(&a.seq)
            }
        });
        let mut out = Vec::new();
        for (id, e) in cands {
            out.push(*id);
            need = need.saturating_sub(e.size);
            if need == 0 {
                return Ok(out);
            }
        }
        Err(MempoolError::Full)
    }

    fn remove(&mut self, txid: &Hash48) -> Option<Transaction> {
        let e = self.txs.remove(txid)?;
        for w in &e.wtxids {
            self.wtx.remove(w);
        }
        for op in e.tx.spent_outpoints() {
            self.spends.remove(&op);
        }
        self.bytes -= e.size;
        Some(e.tx)
    }

    pub fn resync(&mut self, chain: &Chain, reconnect: Vec<Transaction>) -> (usize, Vec<Hash48>) {
        let mut old: Vec<Entry> = self.txs.drain().map(|(_, e)| e).collect();
        old.sort_by_key(|e| e.seq);
        self.wtx.clear();
        self.spends.clear();
        self.bytes = 0;
        let extra: HashMap<Address, SpendPolicy> =
            reconnect.iter().flat_map(Transaction::signed_inputs).filter_map(|i| i.witness.policy.clone()).map(|p| (p.address(), p)).collect();
        let readded: Vec<Hash48> = reconnect.into_iter().filter_map(|tx| self.accept_memo(chain, tx, None, &extra).ok()).collect();
        let mut dropped = 0;
        for e in old {
            match self.accept_memo(chain, e.tx, Some(&e.sigs), &e.policies) {
                Ok(_) | Err(MempoolError::Known) => {}
                Err(_) => dropped += 1,
            }
        }
        (dropped, readded)
    }

    pub fn select(&self, max_bytes: usize, max_gas: u64) -> Vec<Transaction> {
        let mut all: Vec<&Entry> = self.txs.values().collect();
        all.sort_by(|a, b| {
            if rate_lt((b.fee, b.size), (a.fee, a.size)) {
                std::cmp::Ordering::Less
            } else if rate_lt((a.fee, a.size), (b.fee, b.size)) {
                std::cmp::Ordering::Greater
            } else {
                a.seq.cmp(&b.seq)
            }
        });
        let mut used = 0usize;
        let mut gas = 0u64;
        let mut out = Vec::new();
        for e in all {
            let f = gas.saturating_add(e.tx.block_gas());
            if used + e.size <= max_bytes && f <= max_gas {
                used += e.size;
                gas = f;
                out.push(e.tx.clone());
            }
        }
        out
    }

    pub fn txids(&self) -> Vec<Hash48> {
        self.txs.keys().copied().collect()
    }
}

fn expand(chain: &Chain, tx: &Transaction, spent: &[UtxoEntry], extra: &HashMap<Address, SpendPolicy>) -> Result<Transaction, MempoolError> {
    let owners: HashMap<OutPoint, Address> =
        tx.spent_outpoints().into_iter().zip(spent).filter_map(|(op, e)| e.out.lock.signer().map(|a| (op, a))).collect();
    let inline: HashMap<Address, SpendPolicy> =
        tx.signed_inputs().iter().filter_map(|i| i.witness.policy.clone()).map(|p| (p.address(), p)).collect();
    let mut out = tx.clone();
    for inp in out.signed_inputs_mut().iter_mut().filter(|i| i.witness.is_reference()) {
        let Some(owner) = owners.get(&inp.prev) else { continue };
        let policy = match inline.get(owner).or_else(|| extra.get(owner)) {
            Some(p) => p.clone(),
            None => chain.policy(owner)?.ok_or(MempoolError::UnknownPolicy(inp.prev))?.0,
        };
        inp.witness.policy = Some(policy);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bombyx_chain::testkit;
    use bombyx_consensus::SignedTBlock;
    use bombyx_crypto::{Address, Keypair, SpendPolicy};
    use bombyx_primitives::ATOMS_PER_BOMX;
    use bombyx_tx::order::{avail_msg, batch_msg, deliver_msg, order_id};
    use bombyx_tx::{
        BatchAuth, BondLock, EscrowLock, Lock, OrderAction, OrderTerms, Pending, TxOut, authorize, build_signed_transfer,
    };

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; 32])
    }
    fn addr(k: &Keypair) -> Address {
        SpendPolicy::MlDsa65(k.public_key().clone()).address()
    }
    fn amt(a: u64) -> Amount {
        Amount::from_atoms(a).unwrap()
    }
    fn height(c: &Chain) -> u64 {
        c.tip().unwrap().1.mining_height
    }
    fn mine(c: &Chain, txs: Vec<Transaction>) -> SignedTBlock {
        testkit::extend(c, &addr(&kp(9)), txs)
    }
    fn funded(n: u8) -> Chain {
        let c = testkit::chain();
        for i in 1..=n {
            testkit::extend(&c, &addr(&kp(i)), vec![]);
        }
        for _ in 0..c.params().coinbase_maturity {
            mine(&c, vec![]);
        }
        c
    }
    fn coin(c: &Chain, k: &Keypair) -> (OutPoint, TxOut) {
        let (op, e) = c.spendable(&addr(k), height(c)).unwrap().into_iter().max_by_key(|(_, e)| e.out.value).unwrap();
        (op, e.out)
    }
    fn pay(c: &Chain, from: &Keypair, to: &Address, fee: u64) -> Transaction {
        let (op, out) = coin(c, from);
        let change = out.value.atoms() - ATOMS_PER_BOMX - fee;
        build_signed_transfer(
            &c.params().chain_id,
            &[(op, out, from)],
            vec![TxOut::pay(amt(ATOMS_PER_BOMX), *to), TxOut::pay(amt(change), addr(from))],
        )
        .unwrap()
    }

    #[test]
    fn first_spend_with_two_inputs_references_its_own_inline_policy() {
        let c = testkit::chain();
        let (a, b) = (kp(1), kp(2));
        for _ in 0..2 {
            testkit::extend(&c, &addr(&a), vec![]);
        }
        for _ in 0..c.params().coinbase_maturity {
            mine(&c, vec![]);
        }
        let coins: Vec<(OutPoint, TxOut)> =
            c.spendable(&addr(&a), height(&c)).unwrap().into_iter().take(2).map(|(op, e)| (op, e.out)).collect();
        let total: u64 = coins.iter().map(|(_, o)| o.value.atoms()).sum();
        let spends: Vec<(OutPoint, TxOut, &Keypair)> = coins.iter().map(|(op, o)| (*op, o.clone(), &a)).collect();
        let mut tx = build_signed_transfer(
            &c.params().chain_id,
            &spends,
            vec![TxOut::pay(amt(ATOMS_PER_BOMX), addr(&b)), TxOut::pay(amt(total - ATOMS_PER_BOMX - 20_000), addr(&a))],
        )
        .unwrap();
        bombyx_tx::canonicalize(std::slice::from_mut(&mut tx), |_| Ok::<_, ()>(false)).unwrap();
        assert_eq!(tx.signed_inputs().iter().map(|i| i.witness.is_reference()).collect::<Vec<_>>(), [false, true]);
        let mut mp = Mempool::default();
        mp.accept(&c, tx.clone()).unwrap();
        assert_eq!(mp.bytes(), tx.encode().len());
        let blk = mine(&c, { let mut t = mp.select(1 << 20, u64::MAX); c.canonicalize(&mut t).unwrap(); t });
        assert_eq!(blk.txs, vec![tx]);
    }

    #[test]
    fn contract_calls_fee_policy_and_gas_budget() {
        use bombyx_tx::{CallBody, TxIn, placeholder_witness, sign_inputs};
        let c = funded(2);
        let mut mp = Mempool::default();
        let call = |k: &Keypair, fee: u64| {
            let (op, out) = coin(&c, k);
            let body = CallBody { program: bombyx_primitives::Hash32([9; 32]), accounts: vec![], data: vec![], deposit: None, gas_limit: 100_000, gas_price: 1 };
            let change = out.value.atoms() - fee;
            let mut tx = Transaction::Call {
                funding: vec![TxIn { prev: op, witness: placeholder_witness(k).unwrap() }],
                call: body,
                outputs: vec![TxOut::pay(amt(change), addr(k))],
            };
            sign_inputs(&c.params().chain_id, &mut tx, &[out], &[k]).unwrap();
            tx
        };
        let size = call(&kp(1), 0).encode().len() as u64;
        assert!(matches!(mp.accept(&c, call(&kp(1), 100_000 + size - 1)), Err(MempoolError::FeeTooLow { .. })));
        mp.accept(&c, call(&kp(1), 100_000 + size)).unwrap();
        mp.accept(&c, call(&kp(2), 100_000 + size)).unwrap();
        assert_eq!(mp.select(1 << 20, 150_000).len(), 1);
        let both = mp.select(1 << 20, 200_000);
        assert_eq!(both.len(), 2);
        let b = mine(&c, both);
        let r = c.receipts(&b.id()).unwrap().unwrap();
        assert!(r.len() == 2 && r.iter().all(|r| !r.ok), "missing program: execution fails but the tx is valid");
        mp.resync(&c, vec![]);
        assert!(mp.is_empty());
    }

    #[test]
    fn accept_rules() {
        let c = funded(2);
        let mut mp = Mempool::default();
        let (a, b) = (kp(1), kp(2));
        let tx = pay(&c, &a, &addr(&b), 20_000);
        let id = mp.accept(&c, tx.clone()).unwrap();
        assert!(mp.contains(&id) && mp.len() == 1 && mp.bytes() == tx.encode().len());
        assert_eq!(mp.accept(&c, tx.clone()), Err(MempoolError::Known));
        let dbl = pay(&c, &a, &addr(&kp(7)), 20_000);
        assert!(matches!(mp.accept(&c, dbl), Err(MempoolError::Conflict(_))));
        let low = pay(&c, &b, &addr(&a), 100);
        assert!(matches!(mp.accept(&c, low), Err(MempoolError::FeeTooLow { .. })));
        let tip = c.block_at(c.tip().unwrap().1.ledger_height).unwrap().unwrap();
        let cb = &tip.mined[0].coinbase;
        let op = OutPoint { txid: cb.txid(), index: 0 };
        let out = cb.outputs()[0].clone();
        let change = out.value.atoms() - ATOMS_PER_BOMX - 20_000;
        let unsettled = build_signed_transfer(&c.params().chain_id, &[(op, out, &kp(9))], vec![
            TxOut::pay(amt(ATOMS_PER_BOMX), addr(&a)),
            TxOut::pay(amt(change), addr(&kp(9))),
        ])
        .unwrap();
        assert!(matches!(mp.accept(&c, unsettled), Err(MempoolError::Missing(_))));
        let mut bad = pay(&c, &b, &addr(&a), 20_000);
        bad.signed_inputs_mut()[0].prev.index = 7;
        assert!(matches!(mp.accept(&c, bad), Err(MempoolError::Missing(_))));
        let mut bad = pay(&c, &b, &addr(&a), 20_000);
        let sig = &mut bad.signed_inputs_mut()[0].witness.sigs[0].1;
        let mut raw = *sig.as_bytes();
        raw[10] ^= 1;
        *sig = bombyx_crypto::Signature::from_bytes(&raw).unwrap();
        assert!(matches!(mp.accept(&c, bad), Err(MempoolError::Chain(ChainError::BadSignature { .. }))));
        let cb = c.block_at(1).unwrap().unwrap().mined[0].coinbase.clone();
        assert_eq!(mp.accept(&c, cb), Err(MempoolError::Coinbase));
        assert_eq!(mp.len(), 1);
    }

    #[test]
    fn inclusion_and_reorg_refill() {
        let c = funded(2);
        let mut mp = Mempool::default();
        let (a, b) = (kp(1), kp(2));
        let t1 = pay(&c, &a, &addr(&b), 20_000);
        let t2 = pay(&c, &b, &addr(&a), 20_000);
        mp.accept(&c, t1.clone()).unwrap();
        mp.accept(&c, t2.clone()).unwrap();
        let fork = c.tip().unwrap().0;
        let blk = mine(&c, mp.select(1 << 20, u64::MAX).into_iter().filter(|t| t.txid() == t1.txid()).collect());
        assert_eq!(mp.resync(&c, vec![]).0, 1);
        assert!(!mp.contains(&t1.txid()) && mp.contains(&t2.txid()));
        let side = testkit::side_branch(&c, &fork, 2, &addr(&kp(8)));
        assert!(matches!(c.accept_tblock(&side[0], testkit::NOW).unwrap(), bombyx_chain::AcceptOutcome::SideChain));
        assert!(matches!(c.accept_tblock(&side[1], testkit::NOW).unwrap(), bombyx_chain::AcceptOutcome::NewTip { disconnected: 1 }));
        assert_eq!(mp.resync(&c, blk.txs.clone()), (0, vec![t1.txid()]));
        assert!(mp.contains(&t1.txid()) && mp.contains(&t2.txid()));
        let txs = mp.select(1 << 20, u64::MAX);
        assert_eq!(txs.len(), 2);
        mine(&c, txs);
        assert_eq!(mp.resync(&c, vec![]).0, 2);
        assert!(mp.is_empty() && mp.bytes() == 0);
    }

    fn as_reference(mut tx: Transaction) -> Transaction {
        for i in tx.signed_inputs_mut() {
            i.witness = i.witness.to_reference();
        }
        tx
    }

    #[test]
    fn reference_witnesses_expand_and_size_by_canonical_form() {
        let c = funded(2);
        let mut mp = Mempool::default();
        let (a, b) = (kp(1), kp(2));
        let first = pay(&c, &a, &addr(&b), 20_000);
        let unknown = as_reference(first.clone());
        assert_eq!(mp.accept(&c, unknown), Err(MempoolError::UnknownPolicy(first.signed_inputs()[0].prev)));
        mp.accept(&c, first.clone()).unwrap();
        assert_eq!(mp.bytes(), first.encode().len());
        assert_eq!(mp.get_wtx(&first.wtxid()), Some(first.clone()));
        let registered_earlier_in_block = as_reference(first.clone());
        assert_eq!(mp.get_wtx(&registered_earlier_in_block.wtxid()), Some(registered_earlier_in_block));
        mine(&c, mp.select(1 << 20, u64::MAX));
        mp.resync(&c, vec![]);

        let pk = a.public_key().as_bytes().len();
        let fee = as_reference(pay(&c, &a, &addr(&b), 20_000)).encode().len() as u64;
        let cheap = pay(&c, &a, &addr(&b), fee);
        let id = mp.accept(&c, as_reference(cheap.clone())).unwrap();
        let reference = as_reference(cheap.clone());
        // Mempool::get returns canonical (reference-encoded) form so P2P relay / RPC never exceed MAX_TX_BYTES.
        assert_eq!(mp.get(&id), Some(&reference));
        assert_eq!(mp.bytes(), cheap.encode().len() - pk);
        assert_eq!(mp.get_wtx(&cheap.wtxid()), Some(cheap.clone()));
        assert_eq!(mp.get_wtx(&reference.wtxid()), Some(reference));
        assert_eq!(mp.accept(&c, cheap.clone()), Err(MempoolError::Known));

        let blk = mine(&c, { let mut t = mp.select(1 << 20, u64::MAX); c.canonicalize(&mut t).unwrap(); t });
        assert_eq!(blk.txs, vec![as_reference(cheap.clone())]);
        let rebuilt = bombyx_consensus::CompactTBlock::of(&blk)
            .rebuild(
                |m| blk.mined.iter().find(|e| e.id() == *m).cloned(),
                |w| mp.get_wtx(w),
                |v| (0..).map_while(|i| bombyx_consensus::block_vote(&blk, i)).find(|x| x.id() == *v),
            )
            .unwrap();
        assert!(matches!(rebuilt, bombyx_consensus::Rebuilt::Block(b) if b == blk));
        mp.resync(&c, vec![]);
        assert!(mp.is_empty() && mp.get_wtx(&cheap.wtxid()).is_none());
    }

    #[test]
    fn reorg_refill_expands_references_from_the_disconnected_blocks() {
        let c = funded(2);
        let mut mp = Mempool::default();
        let (a, b) = (kp(1), kp(2));
        let fork = c.tip().unwrap().0;
        let x = pay(&c, &a, &addr(&a), 20_000);
        let coin = (OutPoint { txid: x.txid(), index: 0 }, x.outputs()[0].clone(), &a);
        let y = build_signed_transfer(&c.params().chain_id, &[coin], vec![TxOut::pay(amt(ATOMS_PER_BOMX - 20_000), addr(&b))]).unwrap();
        let blk = mine(&c, vec![x.clone(), y.clone()]);
        assert!(blk.txs[1].signed_inputs()[0].witness.is_reference());
        let side = testkit::side_branch(&c, &fork, 2, &addr(&kp(8)));
        c.accept_tblock(&side[0], testkit::NOW).unwrap();
        c.accept_tblock(&side[1], testkit::NOW).unwrap();
        assert_eq!(c.policy(&addr(&a)).unwrap(), None);
        let (dropped, readded) = mp.resync(&c, blk.txs.clone());
        assert_eq!((dropped, readded), (0, vec![x.txid()]));
        assert_eq!(mp.get(&x.txid()), Some(&x));
    }

    #[test]
    fn eviction_by_fee_rate() {
        let c = funded(4);
        let ks: Vec<Keypair> = (1..=4).map(kp).collect();
        let txs: Vec<Transaction> = [20_000u64, 40_000, 30_000, 50_000]
            .iter()
            .zip(&ks)
            .map(|(f, k)| pay(&c, k, &addr(&kp(9)), *f))
            .collect();
        let size = txs[0].encode().len();
        assert!(txs.iter().all(|t| t.encode().len() == size));
        let mut mp = Mempool::new(3 * size);
        for t in &txs[..3] {
            mp.accept(&c, t.clone()).unwrap();
        }
        mp.accept(&c, txs[3].clone()).unwrap();
        assert!(!mp.contains(&txs[0].txid()) && mp.len() == 3);
        let mut mp2 = Mempool::new(3 * size);
        for t in &txs[1..] {
            mp2.accept(&c, t.clone()).unwrap();
        }
        let before = mp2.txids().len();
        assert_eq!(mp2.accept(&c, txs[0].clone()), Err(MempoolError::Full));
        assert_eq!(mp2.len(), before);
        let sel: Vec<Hash48> = mp.select(2 * size, u64::MAX).iter().map(Transaction::txid).collect();
        assert_eq!(sel, vec![txs[3].txid(), txs[1].txid()]);
    }

    #[test]
    #[ignore = "benchmark"]
    fn resync_10k_uses_sig_memo() {
        use std::time::Instant;
        const N: usize = 10_000;
        const PER_SPLIT: usize = 3_500;
        const VALUE: u64 = 20_000;
        let c = funded(3);
        let owner = kp(7);
        let mut coins = Vec::new();
        let mut splits = Vec::new();
        for i in 1..=3u8 {
            let k = kp(i);
            let (op, out) = coin(&c, &k);
            let n = PER_SPLIT.min(N - coins.len());
            let mut outs = vec![TxOut::pay(amt(VALUE), addr(&owner)); n];
            outs.push(TxOut::pay(amt(out.value.atoms() - VALUE * n as u64 - 1_000_000), addr(&k)));
            let tx = build_signed_transfer(&c.params().chain_id, &[(op, out, &k)], outs).unwrap();
            let id = tx.txid();
            coins.extend((0..n).map(|j| (OutPoint { txid: id, index: j as u16 }, TxOut::pay(amt(VALUE), addr(&owner)))));
            splits.push(tx);
        }
        assert_eq!(coins.len(), N);
        mine(&c, splits);
        let txs: Vec<Transaction> = coins
            .into_iter()
            .map(|(op, out)| {
                let outs = vec![TxOut::pay(amt(VALUE - 10_000), addr(&kp(8)))];
                build_signed_transfer(&c.params().chain_id, &[(op, out, &owner)], outs).unwrap()
            })
            .collect();
        let mut mp = Mempool::new(usize::MAX / 2);
        let t = Instant::now();
        for tx in txs {
            mp.accept(&c, tx).unwrap();
        }
        let full = t.elapsed();
        mine(&c, vec![]);
        let t = Instant::now();
        assert_eq!(mp.resync(&c, vec![]), (0, vec![]));
        let cached = t.elapsed();
        assert_eq!(mp.len(), N);
        let ratio = full.as_secs_f64() / cached.as_secs_f64();
        eprintln!("resync {N} txs: full {full:?}, memo {cached:?}, speedup {ratio:.1}x");
        assert!(ratio >= 10.0, "speedup {ratio:.1}x < 10x");
    }

    #[test]
    fn order_action_expires_by_height() {
        let c = funded(2);
        let (cust, prov, gw, arb) = (kp(1), kp(2), kp(4), kp(5));
        let bomx = |v: u64| amt(v * ATOMS_PER_BOMX);
        let terms = OrderTerms {
            customer: addr(&cust),
            provider: addr(&prov),
            gateway: addr(&gw),
            arbitrator: addr(&arb),
            budget: bomx(5),
            bond_required: bomx(2),
            dispute_deposit: bomx(1),
            max_penalty: bomx(1),
            challenge_blocks: 5,
            review_blocks: 3,
            arb_blocks: 4,
        };
        let (cop, cout) = coin(&c, &cust);
        let (pop, pout) = coin(&c, &prov);
        let oid = order_id(&terms, &cop);
        let esc = EscrowLock {
            order_id: oid,
            terms,
            settled: Amount::ZERO,
            seq: 0,
            penalty: Amount::ZERO,
            closing: None,
            pending: None,
        };
        let chain_id = c.params().chain_id;
        let open = build_signed_transfer(
            &chain_id,
            &[(cop, cout.clone(), &cust), (pop, pout.clone(), &prov)],
            vec![
                TxOut { value: terms.budget, lock: Lock::escrow(esc) },
                TxOut { value: bomx(2), lock: Lock::Bond(BondLock { provider: terms.provider, order: Some(oid) }) },
                TxOut::pay(cout.value.checked_sub(bomx(5)).unwrap(), addr(&cust)),
                TxOut::pay(pout.value.checked_sub(bomx(2)).unwrap(), addr(&prov)),
            ],
        )
        .unwrap();
        let escrow_in = OutPoint { txid: open.txid(), index: 0 };
        mine(&c, vec![open]);

        let deliver_by = height(&c);
        let (seq, price, input, result) = (1, bomx(1), Hash48([1; 48]), Hash48([0xEE; 48]));
        let batch = BatchAuth {
            seq,
            cumulative: price,
            price,
            deliver_by,
            input_commitment: input,
            auth: authorize(&cust, &batch_msg(&chain_id, &oid, seq, price, price, deliver_by, &input)).unwrap(),
        };
        let gateway = authorize(&gw, &avail_msg(&chain_id, &oid, seq, &result)).unwrap();
        let provider = authorize(&prov, &deliver_msg(&chain_id, &oid, seq, price, price, deliver_by, &input, &result, None)).unwrap();
        let pending = Pending {
            seq,
            cumulative: price,
            price,
            input_commitment: input,
            result_commitment: result,
            review_deadline: height(&c) + bombyx_orders::ANCHOR_WINDOW_BLOCKS + 3,
            arb_deadline: None,
        };
        let deliver = Transaction::Order {
            escrow_in,
            bond_in: None,
            action: OrderAction::Deliver { batch, result_commitment: result, gateway, provider, receipt: None, anchor: height(&c) },
            funding: vec![],
            outputs: vec![TxOut { value: terms.budget, lock: Lock::escrow(EscrowLock { pending: Some(pending), ..esc }) }],
        };
        let mut mp = Mempool::default();
        mp.accept(&c, deliver.clone()).unwrap();
        mine(&c, vec![]);
        assert_eq!(mp.resync(&c, vec![]).0, 1);
        assert!(mp.is_empty());
        assert!(matches!(
            mp.accept(&c, deliver),
            Err(MempoolError::Chain(ChainError::Order { err: bombyx_orders::OrderError::DeliveryLate, .. }))
        ));
    }

    #[test]
    fn replace_by_fee_enforces_bump_and_protects_honest_tx() {
        let c = funded(2);
        let (alice, bob, carol) = (kp(1), kp(2), kp(3));
        let (op, out) = coin(&c, &alice);
        let make = |to: &Keypair, fee: u64| {
            let val = out.value.atoms() - fee;
            build_signed_transfer(&c.params().chain_id, &[(op, out.clone(), &alice)], vec![TxOut::pay(amt(val), addr(to))]).unwrap()
        };

        let mut mp = Mempool::default();
        let tx_low = make(&bob, 20_000);
        let low_id = mp.accept(&c, tx_low.clone()).unwrap();
        assert_eq!(mp.len(), 1);

        // Equal fee or tiny bump (< +15%) must be rejected with Conflict, keeping tx_low intact.
        let tx_same = make(&carol, 20_000);
        assert!(matches!(mp.accept(&c, tx_same), Err(MempoolError::Conflict(_))));
        let tx_small = make(&carol, 21_500); // +7.5% < +15%
        assert!(matches!(mp.accept(&c, tx_small), Err(MempoolError::Conflict(_))));
        assert!(mp.contains(&low_id));

        // High fee bump with an INVALID signature must fail verification WITHOUT evicting tx_low!
        let mut tx_bad_sig = make(&carol, 60_000);
        if let Some(inp) = tx_bad_sig.signed_inputs_mut().first_mut() {
            let mut raw = *inp.witness.sigs[0].1.as_bytes();
            raw[0] ^= 0xff;
            inp.witness.sigs[0].1 = bombyx_crypto::Signature::from_bytes(&raw).unwrap();
        }
        assert!(matches!(mp.accept(&c, tx_bad_sig), Err(MempoolError::Chain(ChainError::BadSignature { .. }))));
        assert!(mp.contains(&low_id), "failed replacement must never evict existing mempool tx");

        // Valid replacement paying >= +15% fee rate AND covering old_fee + min_relay_fee atomically replaces tx_low.
        let tx_high = make(&carol, 60_000);
        let high_id = mp.accept(&c, tx_high).unwrap();
        assert_ne!(high_id, low_id);
        assert!(!mp.contains(&low_id));
        assert!(mp.contains(&high_id));
        assert_eq!(mp.len(), 1);
    }
}
