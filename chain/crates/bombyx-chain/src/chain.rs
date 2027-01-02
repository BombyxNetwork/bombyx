use std::path::Path;

use bombyx_consensus::ledger::{MAX_MENTRIES, MAX_TBLOCK_BYTES, MAX_TBLOCK_PAYLOAD};
use bombyx_consensus::{
    Aux, Block, BlockError, Certificate, ConsensusParams, FinalProof, Header, LedgerError, MEntry, SignedTBlock, TBlockHeader, WorkVerifier, genesis_block,
    genesis_tblock, leader_seat, mined_root, seat_fees_txid, tx_root,
};
use bombyx_crypto::{Address, SpendPolicy, VotePublicKey, VoteSignature};
use bombyx_primitives::{Amount, AmountError, Hash32, Hash48, Target, U256, asert_next_target, block_reward, block_work, tagged_hash};
use bombyx_orders::{OrderContext, OrderError, check_action, check_open_with, creates_order_outputs};
use bombyx_tx::{Lock, OutPoint, Transaction, TxOut, sighash};
use redb::{Database, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};

use crate::contract::{self, Overlay};
use crate::state;
use crate::store::{
    self, ACCOUNTS, AUXUNDO, FINALPROOFS, META_CONFLICT, TCHILDREN, EPOCHS, EpochSummary, PARTVOTES, SEATFEES, SLASHED, ACTIVE, ADDRTX, BLOCKFEES, BLOCKS, ContractReceipt, FeeSample, INDEX_VERSION, IdxKey, IndexEntry, LEDGER_FORMAT, LOCKIDX, LockKey, MACTIVE, MBLOCKS,
    META, META_FINAL, META_FORMAT, META_INDEX_VERSION, META_NEXT_SEQ, META_TIP, MINDEX, POLICIES, RECEIPTS, SMT, STATE_UNDO, Status, StateUndo, TINDEX, TIndexEntry, TXLOC, UNDO,
    UTXO, UtxoEntry, VOTEPK, addrtx_key, lock_keys, lockidx_key, outpoint_key,
};

mod finality;
mod produce;

use finality::{AuxUndo, Own};

struct Signed {
    sighashes: Vec<Hash48>,
    policies: Vec<SpendPolicy>,
    fresh: Vec<(Address, SpendPolicy)>,
}

type Registered<'a> = dyn Fn(&Address) -> Result<Option<SpendPolicy>, ChainError> + 'a;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigMemo {
    pub wtxid: Hash48,
    pub sighashes: Vec<Hash48>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("storage: {0}")]
    Store(String),
    #[error("simulate: {0}")]
    BadSimulation(String),
    #[error("mined block: {0}")]
    Block(#[from] BlockError),
    #[error("tblock: {0}")]
    Ledger(#[from] LedgerError),
    #[error("block is known invalid")]
    KnownInvalid,
    #[error("unknown parent")]
    UnknownParent,
    #[error("parent is invalid")]
    InvalidParent,
    #[error("block does not descend from the final block")]
    NotAfterFinal,
    #[error("unknown block")]
    UnknownBlock,
    #[error("block conflicts with the final block")]
    FinalConflict,
    #[error("height {got}, expected {expected}")]
    Height { got: u64, expected: u64 },
    #[error("target does not match difficulty adjustment")]
    Target,
    #[error("timestamp not after median time past")]
    TimeTooOld,
    #[error("timestamp too far in the future")]
    TimeTooNew,
    #[error("slot not after parent slot")]
    Slot,
    #[error("mined coinbase must pay exactly the block reward")]
    CoinbaseAmount,
    #[error("mined entry {0}: not an accepted mined block")]
    MinedUnknown(usize),
    #[error("mined entry {0}: does not extend the ledger's mining chain")]
    MinedLink(usize),
    #[error("mined entry {0}: coinbase or vote key does not match the header")]
    MinedContent(usize),
    #[error("mined entry {0}: timestamp ahead of the tblock")]
    MinedTime(usize),
    #[error("mined entry {0}: crosses a second epoch boundary")]
    MinedEpochs(usize),
    #[error("mined entry {0}: anchor is not an ancestor")]
    Anchor(usize),
    #[error("leader key is not eligible for this slot")]
    Leader,
    #[error("invalid leader signature")]
    LeaderSig,
    #[error("final_epochs {got}, expected {expected}")]
    FinalEpochs { got: u64, expected: u64 },
    #[error("final proof: {0}")]
    FinalProof(&'static str),
    #[error("participation vote {vote}: {reason}")]
    Participation { vote: usize, reason: &'static str },
    #[error("evidence {0}: invalid or already recorded")]
    Evidence(usize),
    #[error("rolling window limit exceeded")]
    Window,
    #[error("tx {tx}: missing input {input:?}")]
    MissingInput { tx: usize, input: OutPoint },
    #[error("tx {tx}: spends immature coinbase")]
    Immature { tx: usize },
    #[error("tx {tx}: deploy salt authority is not the first funding input's owner")]
    SaltAuthority { tx: usize },
    #[error("tx {tx}: spends an output locked until a later mining height")]
    Locked { tx: usize },
    #[error("tx {tx} input {input}: output is locked by an order and needs an order transaction")]
    LockedInput { tx: usize, input: usize },
    #[error("tx {tx}: fee below required miner share")]
    FeeTooLow { tx: usize },
    #[error("tx {tx}: order rule: {err}")]
    Order { tx: usize, err: OrderError },
    #[error("tx {tx} input {input}: policy does not match locked address")]
    AddressMismatch { tx: usize, input: usize },
    #[error("tx {tx} input {input}: invalid signature")]
    BadSignature { tx: usize, input: usize },
    #[error("tx {tx} input {input}: witness must inline an unregistered policy and reference a registered one")]
    WitnessForm { tx: usize, input: usize },
    #[error("tx {tx}: outputs exceed inputs")]
    InsufficientInputs { tx: usize },
    #[error("tx {tx}: output already exists")]
    DuplicateOutput { tx: usize },
    #[error("state root mismatch")]
    StateRoot,
    #[error("tx {tx}: invalid program code: {err}")]
    BadCode { tx: usize, err: String },
    #[error("amount: {0}")]
    Amount(#[from] AmountError),
}

fn st<E: std::fmt::Display>(e: E) -> ChainError {
    ChainError::Store(e.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptOutcome {
    AlreadyKnown,
    SideChain,
    NewTip { disconnected: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeatResult {
    pub paid: bool,
    pub fees: u64,
}

pub type SeatRecord = (Hash48, Option<SeatResult>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settlement {
    pub mining_height: u64,
    pub mblock_id: Hash48,
    pub paid: bool,
    pub reward: u64,
    pub fees: u64,
    pub outputs: Vec<(OutPoint, TxOut)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinedOutcome {
    AlreadyKnown,
    Accepted,
}

type BytesTable = TableDefinition<'static, &'static [u8], &'static [u8]>;

fn get(txn: &WriteTransaction, def: BytesTable, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
    let t = txn.open_table(def).map_err(st)?;
    Ok(t.get(key).map_err(st)?.map(|g| g.value().to_vec()))
}

fn put(txn: &WriteTransaction, def: BytesTable, key: &[u8], val: &[u8]) -> Result<(), ChainError> {
    txn.open_table(def).map_err(st)?.insert(key, val).map_err(st)?;
    Ok(())
}

fn del(txn: &WriteTransaction, def: BytesTable, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
    let mut t = txn.open_table(def).map_err(st)?;
    let v = t.remove(key).map_err(st)?.map(|g| g.value().to_vec());
    Ok(v)
}

fn rget(txn: &ReadTransaction, def: BytesTable, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
    let t = txn.open_table(def).map_err(st)?;
    Ok(t.get(key).map_err(st)?.map(|g| g.value().to_vec()))
}

fn utxo_put(txn: &WriteTransaction, op: &OutPoint, e: &UtxoEntry) -> Result<(), ChainError> {
    put(txn, UTXO, &outpoint_key(op), &e.encode())?;
    let mut t = txn.open_table(LOCKIDX).map_err(st)?;
    for (tag, key) in lock_keys(&e.out.lock) {
        t.insert(lockidx_key(tag, &key, op).as_slice(), [].as_slice()).map_err(st)?;
    }
    Ok(())
}

fn utxo_del(txn: &WriteTransaction, op: &OutPoint) -> Result<Option<UtxoEntry>, ChainError> {
    let Some(raw) = del(txn, UTXO, &outpoint_key(op))? else {
        return Ok(None);
    };
    let e = UtxoEntry::decode(&raw).map_err(st)?;
    let mut t = txn.open_table(LOCKIDX).map_err(st)?;
    for (tag, key) in lock_keys(&e.out.lock) {
        t.remove(lockidx_key(tag, &key, op).as_slice()).map_err(st)?.ok_or_else(|| st("lockidx entry missing"))?;
    }
    Ok(Some(e))
}

fn pay_addrs<'a>(spent: impl IntoIterator<Item = &'a TxOut>, created: impl IntoIterator<Item = &'a TxOut>) -> Vec<Hash32> {
    let mut v: Vec<Hash32> = spent
        .into_iter()
        .chain(created)
        .filter_map(|o| o.lock.owner().map(|a| a.0))
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn first_pay(cb: &Transaction) -> Option<Hash32> {
    cb.outputs().iter().find_map(|o| match &o.lock {
        Lock::Pay(a) => Some(a.0),
        _ => None,
    })
}

fn addrtx_put(txn: &WriteTransaction, addrs: &[Hash32], height: u64, index: usize, txid: &Hash48) -> Result<(), ChainError> {
    let index = u32::try_from(index).map_err(st)?;
    let mut t = txn.open_table(ADDRTX).map_err(st)?;
    for a in addrs {
        t.insert(addrtx_key(a, height, index).as_slice(), txid.as_bytes().as_slice()).map_err(st)?;
    }
    Ok(())
}

fn txloc_put(txn: &WriteTransaction, txid: &Hash48, height: u64, index: usize) -> Result<(), ChainError> {
    let loc = store::encode_txloc(height, u32::try_from(index).map_err(st)?);
    put(txn, TXLOC, txid.as_bytes(), &loc)
}

fn ledger_txs(b: &SignedTBlock) -> impl Iterator<Item = &Transaction> {
    b.mined.iter().map(|m| &m.coinbase).chain(&b.txs)
}

fn to_hash(b: &[u8]) -> Result<Hash48, ChainError> {
    let a: [u8; 48] = b.try_into().map_err(|_| st("bad hash length"))?;
    Ok(Hash48(a))
}

fn tindex_w(txn: &WriteTransaction, id: &Hash48) -> Result<Option<TIndexEntry>, ChainError> {
    get(txn, TINDEX, id.as_bytes())?.map(|b| TIndexEntry::decode(&b).map_err(st)).transpose()
}

fn tindex_of(txn: &WriteTransaction, id: &Hash48) -> Result<TIndexEntry, ChainError> {
    tindex_w(txn, id)?.ok_or_else(|| st("tblock not indexed"))
}

fn mindex_w(txn: &WriteTransaction, id: &Hash48) -> Result<Option<IndexEntry>, ChainError> {
    get(txn, MINDEX, id.as_bytes())?.map(|b| IndexEntry::decode(&b).map_err(st)).transpose()
}

fn active_w(txn: &WriteTransaction, height: u64) -> Result<Option<Hash48>, ChainError> {
    let t = txn.open_table(ACTIVE).map_err(st)?;
    let v = t.get(height).map_err(st)?.map(|g| to_hash(g.value()));
    v.transpose()
}

fn mactive_w(txn: &WriteTransaction, height: u64) -> Result<Option<(Hash48, u64)>, ChainError> {
    let t = txn.open_table(MACTIVE).map_err(st)?;
    let v = t.get(height).map_err(st)?.map(|g| store::decode_mactive(g.value()).map_err(st));
    v.transpose()
}

fn meta_hash(txn: &WriteTransaction, key: &str) -> Result<Hash48, ChainError> {
    let t = txn.open_table(META).map_err(st)?;
    let v = t.get(key).map_err(st)?.ok_or_else(|| st("meta key missing"))?;
    to_hash(v.value())
}

fn set_meta(txn: &WriteTransaction, key: &str, val: &[u8]) -> Result<(), ChainError> {
    txn.open_table(META).map_err(st)?.insert(key, val).map_err(st)?;
    Ok(())
}

fn tip_w(txn: &WriteTransaction) -> Result<Hash48, ChainError> {
    meta_hash(txn, META_TIP)
}

fn next_seq(txn: &WriteTransaction) -> Result<u64, ChainError> {
    let seq = {
        let t = txn.open_table(META).map_err(st)?;
        let v = t.get(META_NEXT_SEQ).map_err(st)?.ok_or_else(|| st("no next_seq"))?;
        u64::from_be_bytes(v.value().try_into().map_err(st)?)
    };
    set_meta(txn, META_NEXT_SEQ, &seq.checked_add(1).ok_or_else(|| st("seq overflow"))?.to_be_bytes())?;
    Ok(seq)
}

fn mark_invalid_in(txn: &WriteTransaction, ids: &[Hash48]) -> Result<(), ChainError> {
    for id in ids {
        if let Some(mut e) = tindex_w(txn, id)? {
            e.status = Status::Invalid;
            put(txn, TINDEX, id.as_bytes(), &e.encode())?;
        }
    }
    Ok(())
}

fn load_tblock(txn: &WriteTransaction, id: &Hash48) -> Result<SignedTBlock, ChainError> {
    let b = get(txn, BLOCKS, id.as_bytes())?.ok_or_else(|| st("missing tblock"))?;
    SignedTBlock::decode(&b).map_err(st)
}

fn load_tblock_header(txn: &WriteTransaction, id: &Hash48) -> Result<TBlockHeader, ChainError> {
    let b = get(txn, BLOCKS, id.as_bytes())?.ok_or_else(|| st("missing tblock"))?;
    let mut r = bombyx_tx::codec::Reader::new(&b);
    TBlockHeader::read(&mut r).map_err(st)
}

fn load_mblock(txn: &WriteTransaction, id: &Hash48, max: usize) -> Result<Block, ChainError> {
    let b = get(txn, MBLOCKS, id.as_bytes())?.ok_or_else(|| st("missing mined block"))?;
    Block::decode(&b, max).map_err(st)
}

type Rank = (u64, bombyx_primitives::U256, u64);

const CHECKPOINTS_CAP: usize = 4_096;

#[derive(Default)]
struct Checkpoints {
    map: std::collections::HashMap<Hash48, u64>,
    base: u64,
}

fn child_key(parent: &Hash48, child: &Hash48) -> [u8; 96] {
    let mut k = [0u8; 96];
    k[..48].copy_from_slice(parent.as_bytes());
    k[48..].copy_from_slice(child.as_bytes());
    k
}

fn children(txn: &WriteTransaction, parent: &Hash48) -> Result<Vec<Hash48>, ChainError> {
    let t = txn.open_table(TCHILDREN).map_err(st)?;
    let lo = child_key(parent, &Hash48::ZERO);
    let hi = child_key(parent, &Hash48([0xff; 48]));
    t.range(lo.as_slice()..=hi.as_slice()).map_err(st)?.map(|item| to_hash(&item.map_err(st)?.0.value()[48..])).collect()
}

fn store_tblock(txn: &WriteTransaction, id: &Hash48, encoded: &[u8], entry: &TIndexEntry) -> Result<(), ChainError> {
    put(txn, BLOCKS, id.as_bytes(), encoded)?;
    put(txn, TINDEX, id.as_bytes(), &entry.encode())?;
    txn.open_table(TCHILDREN).map_err(st)?.insert(child_key(&entry.parent, id).as_slice(), ()).map_err(st)?;
    Ok(())
}

const REJECT_CACHE_TAG: &[u8] = b"bombyx/local/rejected-block";
const REJECT_CACHE_CAP: usize = 4_096;

type RejectKey = (Hash48, Hash48);

#[derive(Default)]
struct RejectCache(std::sync::Mutex<RejectState>);

#[derive(Default)]
struct RejectState {
    map: std::collections::HashMap<RejectKey, ChainError>,
    order: std::collections::VecDeque<RejectKey>,
}

impl RejectCache {
    fn get(&self, key: &RejectKey) -> Option<ChainError> {
        self.0.lock().ok()?.map.get(key).cloned()
    }

    fn insert(&self, key: RejectKey, err: ChainError) {
        let Ok(mut g) = self.0.lock() else { return };
        if g.map.insert(key, err).is_none() {
            g.order.push_back(key);
            if g.order.len() > REJECT_CACHE_CAP
                && let Some(old) = g.order.pop_front()
            {
                g.map.remove(&old);
            }
        }
    }
}

enum Activation {
    Done(usize),
    Failed { invalid: Vec<Hash48>, err: ChainError },
}

pub const LOCATOR_MAX: usize = 64;
pub const FEE_SAMPLE_BLOCKS: u64 = 1_800;

struct Applied {
    fees: Amount,
    gas: u64,
    undo: Vec<(OutPoint, UtxoEntry)>,
    root: Hash48,
    state_undo: StateUndo,
    receipts: Vec<ContractReceipt>,
    tx_fees: Vec<FeeSample>,
    aux_undo: AuxUndo,
    summary: Option<EpochSummary>,
}

pub fn byte_fee(tx: &Transaction, fee: Amount) -> Option<u64> {
    match tx {
        Transaction::Transfer { .. } => Some(fee.atoms()),
        Transaction::Call { call, .. } => Some(fee.atoms().saturating_sub(call.min_fee().unwrap_or(u64::MAX))),
        Transaction::Deploy { code, .. } => Some(
            fee.atoms()
                .saturating_sub(bombyx_tx::contract::deploy_gas(code.len()).saturating_mul(bombyx_tx::contract::MIN_GAS_PRICE)),
        ),
        Transaction::Order { .. } | Transaction::Coinbase { .. } => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddrTx {
    pub height: u64,
    pub index: u32,
    pub txid: Hash48,
}

#[derive(Debug)]
pub struct Simulated {
    pub tip: Hash48,
    pub height: u64,
    pub failure: Option<bombyx_vm::Failure>,
    pub gas_used: u64,
    pub logs: Vec<bombyx_vm::Log>,
    pub return_data: Vec<u8>,
    pub withdrawals: Vec<TxOut>,
    pub appended: Vec<TxOut>,
    pub changed: crate::StateChanges,
}

pub struct StateSnapshot {
    txn: ReadTransaction,
    max_block_gas: u64,
    genesis_timestamp: u64,
    slot_secs: u64,
}

impl StateSnapshot {
    /// Batch-loads up to `ids.len()` accounts from a single MVCC read snapshot,
    /// deduplicating repeated IDs and enforcing a hard cumulative raw-data byte cap.
    pub fn accounts(&self, ids: &[Hash32], max_data_bytes: usize) -> Result<Vec<Option<bombyx_vm::Account>>, ChainError> {
        let t = self.txn.open_table(ACCOUNTS).map_err(st)?;
        let mut cache: std::collections::HashMap<Hash32, Option<bombyx_vm::Account>> = std::collections::HashMap::new();
        let mut out = Vec::with_capacity(ids.len());
        let mut total_bytes = 0usize;
        for id in ids {
            let acc = if let Some(hit) = cache.get(id) {
                hit.clone()
            } else {
                let loaded = t
                    .get(id.as_bytes().as_slice())
                    .map_err(st)?
                    .map(|g| bombyx_vm::Account::decode(g.value()).map_err(st))
                    .transpose()?;
                cache.insert(*id, loaded.clone());
                loaded
            };
            if let Some(a) = &acc {
                total_bytes = total_bytes.saturating_add(a.data.len());
                if total_bytes > max_data_bytes {
                    return Err(ChainError::Store("response account data exceeds size cap".into()));
                }
            }
            out.push(acc);
        }
        Ok(out)
    }

    /// Scans accounts owned by `program` from this MVCC snapshot with optional `prefix`, exact `data_size`,
    /// key cursor `after`, result page `limit`, hard `max_scan` cap, and cumulative `max_data_bytes` cap
    /// to prevent unbounded table scans or memory amplification (e.g. querying `LOADER_ID`).
    /// Returns `(matches, next_cursor, scan_truncated)`.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    pub fn program_accounts(
        &self,
        program: &Hash32,
        prefix: &[u8],
        data_size: Option<usize>,
        after: Option<&Hash32>,
        limit: usize,
        max_scan: usize,
        max_data_bytes: usize,
    ) -> Result<(Vec<(Hash32, bombyx_vm::Account)>, Option<Hash32>, bool), ChainError> {
        use std::ops::Bound;
        let t = self.txn.open_table(ACCOUNTS).map_err(st)?;
        let iter = match after {
            Some(cur) => t.range((Bound::Excluded(cur.as_bytes().as_slice()), Bound::Unbounded::<&[u8]>)),
            None => t.range(..),
        }
        .map_err(st)?;
        let mut out = Vec::with_capacity(limit.min(128));
        let mut last_seen: Option<Hash32> = None;
        let mut total_bytes = 0usize;
        let mut truncated = false;
        for (scanned, entry) in iter.enumerate() {
            if scanned >= max_scan {
                truncated = true;
                break;
            }
            let (k, v) = entry.map_err(st)?;
            let id = Hash32(k.value().try_into().map_err(|_| st("bad account key"))?);
            // Zero-copy pre-filter directly on raw redb bytes before decoding/copying up to 512 KiB of data.
            let raw = v.value();
            if raw.len() < bombyx_vm::ACCOUNT_FIXED_LEN || &raw[..32] != program.as_bytes() {
                last_seen = Some(id);
                continue;
            }
            let raw_data = &raw[bombyx_vm::ACCOUNT_FIXED_LEN..];
            if let Some(sz) = data_size
                && raw_data.len() != sz
            {
                last_seen = Some(id);
                continue;
            }
            if !prefix.is_empty() && !raw_data.starts_with(prefix) {
                last_seen = Some(id);
                continue;
            }
            if !out.is_empty() && total_bytes.saturating_add(raw_data.len()) > max_data_bytes {
                truncated = true;
                break;
            }
            let acc = bombyx_vm::Account::decode(raw).map_err(st)?;
            total_bytes = total_bytes.saturating_add(acc.data.len());
            last_seen = Some(id);
            out.push((id, acc));
            if out.len() >= limit {
                return Ok((out, Some(id), false));
            }
        }
        let next = if truncated { last_seen } else { None };
        Ok((out, next, truncated))
    }

    pub fn simulate_call(&self, body: &bombyx_tx::CallBody, signers: &[Address]) -> Result<Simulated, ChainError> {
        let bad = |m: String| ChainError::BadSimulation(m);
        use bombyx_tx::contract::{MAX_CALL_ACCOUNTS, MAX_CALL_DATA};
        if body.accounts.len() > MAX_CALL_ACCOUNTS || body.data.len() > MAX_CALL_DATA {
            return Err(bad(format!("call: more than {MAX_CALL_ACCOUNTS} accounts or {MAX_CALL_DATA} bytes of data")));
        }
        body.check().map_err(|e| bad(format!("call: {e}")))?;
        if body.gas_limit > self.max_block_gas {
            return Err(bad(format!("gas_limit {} > max_block_gas {}", body.gas_limit, self.max_block_gas)));
        }
        if body.deposit.is_some() && signers.is_empty() {
            return Err(bad("deposit needs a signer (refund address)".into()));
        }
        let tip = {
            let t = self.txn.open_table(META).map_err(st)?;
            let v = t.get(META_TIP).map_err(st)?.ok_or_else(|| st("no tip"))?;
            to_hash(v.value())?
        };
        let raw = rget(&self.txn, TINDEX, tip.as_bytes())?.ok_or_else(|| st("tip not indexed"))?;
        let entry = TIndexEntry::decode(&raw).map_err(st)?;
        let height = entry.ledger_height.checked_add(1).ok_or_else(|| st("height"))?;
        let time = slot_time(self.genesis_timestamp, self.slot_secs, entry.slot)?;
        let accounts = self.txn.open_table(ACCOUNTS).map_err(st)?;
        let mut snap = contract::Snapshot::new(&accounts);
        let ids = signers.iter().map(|a| a.0).collect();
        let env = bombyx_vm::Env { height, mining_height: entry.mining_height, time };
        let called = contract::call(&mut snap, body, ids, signers.first().copied(), env)?;
        let appended = called.appended();
        Ok(Simulated {
            tip,
            height,
            failure: called.failure(),
            gas_used: called.outcome.gas_used,
            logs: called.outcome.logs,
            return_data: called.outcome.return_data,
            withdrawals: called.withdrawals,
            appended,
            changed: snap.into_changes(),
        })
    }
}

fn slot_time(genesis: u64, slot_secs: u64, slot: u64) -> Result<u64, ChainError> {
    slot.checked_mul(slot_secs).and_then(|s| s.checked_add(genesis)).ok_or(ChainError::TimeTooNew)
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TBlockTemplate {
    pub header: TBlockHeader,
    pub mined: Vec<MEntry>,
    pub txs: Vec<Transaction>,
    pub aux: Aux,
}

impl TBlockTemplate {
    pub fn sign(self, leader_sig: VoteSignature) -> SignedTBlock {
        SignedTBlock { header: self.header, leader_sig, mined: self.mined, txs: self.txs, aux: self.aux }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Leaders {
    pub primary: Option<Hash48>,
    pub backup_allowed: bool,
}

struct Seat {
    key: Hash48,
    id: Hash48,
}

#[derive(Default)]
struct SideCaps {
    mined_per_parent_key: std::collections::HashMap<(Hash48, Hash48), (u64, u16)>,
    mined_per_height_key: std::collections::HashMap<(u64, Hash48), u16>,
    mined_per_parent: std::collections::HashMap<Hash48, (u64, Vec<U256>)>,
    /// Tracks top chainworks accepted at each unfinalized side mined height so higher-work honest forks
    /// always displace cheaper attacker spam instead of hitting a blind global cap.
    mined_per_height: std::collections::HashMap<u64, Vec<U256>>,
    /// Tracks non-empty side-chain tblocks per `(leader_key, last_mined)`: `(ledger_height, count)`,
    /// bounding empty-parent fan-out and exponential `2^d` reuse of an existing mined block.
    nonempty_side_by_key_mined: std::collections::HashMap<(Hash48, Hash48), (u64, usize)>,
    /// Tracks non-linear / over-run unfinalized empty-mined side-chain blocks per leader key: `(ledger_height, payload_bytes)`.
    empty_side_by_key: std::collections::HashMap<Hash48, Vec<(u64, usize)>>,
    /// Tracks per-key linear empty-mined side-branch progress monotonically:
    /// `(ledger_height, max_work, stale_work_empty_run, total_bytes)`.
    linear_side_by_key: std::collections::HashMap<Hash48, (u64, U256, usize, usize)>,
}

pub struct Chain {
    db: Database,
    params: ConsensusParams,
    work: Box<dyn WorkVerifier>,
    genesis: Hash48,
    rejected: RejectCache,
    checkpoints: std::sync::Mutex<Checkpoints>,
    side_caps: std::sync::Mutex<SideCaps>,
    deferred: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(crate) fail_before_activate: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalizeOutcome {
    AlreadyFinal,
    Advanced { disconnected: usize },
}

impl Chain {
    pub fn open(path: &Path, params: ConsensusParams, work: Box<dyn WorkVerifier>) -> Result<Self, ChainError> {
        Self::init(Database::create(path).map_err(st)?, params, work)
    }

    pub fn set_deferred_durability(&self, on: bool) -> Result<(), ChainError> {
        if !self.deferred.swap(on, std::sync::atomic::Ordering::Relaxed) || on {
            return Ok(());
        }
        self.flush()
    }

    pub fn flush(&self) -> Result<(), ChainError> {
        let mut txn = self.db.begin_write().map_err(st)?;
        txn.set_durability(redb::Durability::Immediate).map_err(st)?;
        txn.commit().map_err(st)
    }

    fn begin_write(&self) -> Result<WriteTransaction, ChainError> {
        let mut txn = self.db.begin_write().map_err(st)?;
        if self.deferred.load(std::sync::atomic::Ordering::Relaxed) {
            txn.set_durability(redb::Durability::None).map_err(st)?;
        }
        Ok(txn)
    }

    pub fn open_in_memory(params: ConsensusParams, work: Box<dyn WorkVerifier>) -> Result<Self, ChainError> {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(st)?;
        Self::init(db, params, work)
    }

    fn init(db: Database, params: ConsensusParams, work: Box<dyn WorkVerifier>) -> Result<Self, ChainError> {
        let lp = params.ledger;
        if lp.final_depth == 0 || lp.epoch_len == 0 || lp.committee_size == 0 || lp.window_blocks == 0 || lp.slot_secs == 0 {
            return Err(st("ledger parameters must be positive"));
        }
        let txn = db.begin_write().map_err(st)?;
        if lp.final_threshold == 0 || lp.relaxed_threshold == 0 || lp.final_threshold > lp.committee_size || lp.relaxed_threshold > lp.final_threshold {
            return Err(st("finality thresholds must be within the committee size"));
        }
        if params.coinbase_maturity <= (finality::PARTICIPATION_LAG + 1).saturating_mul(lp.epoch_len) {
            return Err(st("coinbase maturity must exceed the participation inclusion window"));
        }
        for def in [
            MBLOCKS, MINDEX, VOTEPK, BLOCKS, TINDEX, UTXO, UNDO, ACCOUNTS, SMT, STATE_UNDO, RECEIPTS, LOCKIDX, TXLOC, ADDRTX, BLOCKFEES, EPOCHS, PARTVOTES, SEATFEES, SLASHED,
            store::VOIDED, AUXUNDO, POLICIES,
        ] {
            txn.open_table(def).map_err(st)?;
        }
        txn.open_table(ACTIVE).map_err(st)?;
        txn.open_table(MACTIVE).map_err(st)?;
        txn.open_table(TCHILDREN).map_err(st)?;
        txn.open_table(FINALPROOFS).map_err(st)?;
        txn.open_table(store::SEATS).map_err(st)?;
        let (has_tip, fmt) = {
            let t = txn.open_table(META).map_err(st)?;
            let has_tip = t.get(META_TIP).map_err(st)?.is_some();
            let fmt = t.get(META_FORMAT).map_err(st)?.map(|g| g.value().to_vec());
            (has_tip, fmt)
        };
        let mg = genesis_block(&params);
        let mid = mg.id();
        let tg = genesis_tblock(&params);
        let tid = tg.id();
        if has_tip {
            if fmt.as_deref() != Some([LEDGER_FORMAT].as_slice()) {
                return Err(st("database uses an old format; delete the data directory and resync"));
            }
            if active_w(&txn, 0)? != Some(tid) {
                return Err(st("database belongs to a different genesis"));
            }
        } else {
            set_meta(&txn, META_FORMAT, &[LEDGER_FORMAT])?;
            put(&txn, MBLOCKS, mid.as_bytes(), &mg.encode())?;
            let m = IndexEntry {
                height: 0,
                parent: Hash48::ZERO,
                timestamp: mg.header.timestamp,
                target: mg.header.target,
                chainwork: block_work(mg.header.target),
                status: Status::Valid,
            };
            put(&txn, MINDEX, mid.as_bytes(), &m.encode())?;
            let t = TIndexEntry {
                ledger_height: 0,
                slot: 0,
                parent: Hash48::ZERO,
                last_mined: mid,
                mining_height: 0,
                work: m.chainwork,
                final_epochs: 0,
                fees: 0,
                seat: Hash48::ZERO,
                pay_bytes: 0,
                gas: 0,
                seq: 0,
                status: Status::Valid,
            };
            put(&txn, TINDEX, tid.as_bytes(), &t.encode())?;
            txn.open_table(ACTIVE).map_err(st)?.insert(0u64, tid.as_bytes().as_slice()).map_err(st)?;
            txn.open_table(MACTIVE).map_err(st)?.insert(0u64, store::encode_mactive(&mid, 0).as_slice()).map_err(st)?;
            put(&txn, RECEIPTS, tid.as_bytes(), &store::encode_receipts(&[]))?;
            let system: state::StateChanges = bombyx_vm::system::genesis_accounts().into_iter().map(|(id, a)| (id, Some(a))).collect();
            let (root, _) = state::apply(&txn, &system)?;
            if root != tg.state_root {
                return Err(st("genesis state root mismatch"));
            }
            let cb = &mg.txs[0];
            let cbid = cb.txid();
            for (k, o) in cb.outputs().iter().enumerate() {
                let op = OutPoint { txid: cbid, index: u16::try_from(k).map_err(st)? };
                utxo_put(&txn, &op, &UtxoEntry { out: o.clone(), height: 0, coinbase: false })?;
            }
            if !cb.outputs().is_empty() {
                addrtx_put(&txn, &pay_addrs([], cb.outputs()), 0, 0, &cbid)?;
                txloc_put(&txn, &cbid, 0, 0)?;
            }
            set_meta(&txn, META_TIP, tid.as_bytes())?;
            set_meta(&txn, META_FINAL, tid.as_bytes())?;
            set_meta(&txn, META_NEXT_SEQ, &1u64.to_be_bytes())?;
        }
        let chain = Self {
            db,
            params,
            work,
            genesis: tid,
            rejected: RejectCache::default(),
            checkpoints: std::sync::Mutex::default(),
            side_caps: std::sync::Mutex::default(),
            deferred: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_before_activate: std::sync::atomic::AtomicBool::new(false),
        };
        let index_version = txn.open_table(META).map_err(st)?.get(META_INDEX_VERSION).map_err(st)?.map(|g| g.value().to_vec());
        if index_version.as_deref() != Some([INDEX_VERSION].as_slice()) {
            chain.rebuild_indexes(&txn)?;
        }
        txn.commit().map_err(st)?;
        Ok(chain)
    }

    fn rebuild_indexes(&self, txn: &WriteTransaction) -> Result<(), ChainError> {
        const PAY_TMP: TableDefinition<&[u8], &[u8]> = TableDefinition::new("rebuild_pay_tmp");
        txn.delete_table(LOCKIDX).map_err(st)?;
        txn.delete_table(TXLOC).map_err(st)?;
        txn.delete_table(ADDRTX).map_err(st)?;
        txn.delete_table(PAY_TMP).map_err(st)?;
        {
            let utxo = txn.open_table(UTXO).map_err(st)?;
            let mut idx = txn.open_table(LOCKIDX).map_err(st)?;
            for item in utxo.iter().map_err(st)? {
                let (k, v) = item.map_err(st)?;
                let op = store::outpoint_from_key(k.value()).map_err(st)?;
                for (tag, key) in lock_keys(&UtxoEntry::decode(v.value()).map_err(st)?.out.lock) {
                    idx.insert(lockidx_key(tag, &key, &op).as_slice(), [].as_slice()).map_err(st)?;
                }
            }
        }
        let remember = |txid: Hash48, outs: &mut dyn Iterator<Item = &TxOut>| -> Result<(), ChainError> {
            let mut tmp = txn.open_table(PAY_TMP).map_err(st)?;
            for (k, o) in outs.enumerate() {
                if let Some(a) = o.lock.owner() {
                    let op = OutPoint { txid, index: u16::try_from(k).map_err(st)? };
                    tmp.insert(outpoint_key(&op).as_slice(), a.0.as_bytes().as_slice()).map_err(st)?;
                }
            }
            Ok(())
        };
        let genesis = genesis_block(&self.params).txs.swap_remove(0);
        if !genesis.outputs().is_empty() {
            let txid = genesis.txid();
            txloc_put(txn, &txid, 0, 0)?;
            remember(txid, &mut genesis.outputs().iter())?;
            addrtx_put(txn, &pay_addrs([], genesis.outputs()), 0, 0, &txid)?;
        }
        let tip = tindex_of(txn, &tip_w(txn)?)?.ledger_height;
        for h in 1..=tip {
            let id = active_w(txn, h)?.ok_or_else(|| st("active chain gap"))?;
            let block = load_tblock(txn, &id)?;
            let entry = tindex_of(txn, &id)?;
            let parent = tindex_of(txn, &entry.parent)?;
            let mat = self.params.coinbase_maturity;
            if let Some(hi) = entry.mining_height.checked_sub(mat) {
                for m in (parent.mining_height + 1).saturating_sub(mat).max(1)..=hi {
                    let (mid, _) = mactive_w(txn, m)?.ok_or_else(|| st("mactive gap"))?;
                    let cb = load_mblock(txn, &mid, self.params.max_block_bytes)?.txs.into_iter().next().ok_or_else(|| st("mined block without coinbase"))?;
                    if let Some(a) = first_pay(&cb) {
                        remember(seat_fees_txid(&mid), &mut std::iter::once(&TxOut::pay(Amount::ZERO, Address(a))))?;
                    }
                }
            }
            let raw = get(txn, RECEIPTS, id.as_bytes())?.ok_or_else(|| st("rebuild: missing receipts"))?;
            let mut appended: std::collections::HashMap<usize, Vec<TxOut>> = std::collections::HashMap::new();
            for r in store::decode_receipts(&raw).map_err(st)? {
                appended.insert(usize::try_from(r.tx).map_err(st)?, r.appended);
            }
            for (pos, tx) in ledger_txs(&block).enumerate() {
                let txid = tx.txid();
                txloc_put(txn, &txid, h, pos)?;
                let mut spent = Vec::new();
                if !tx.is_coinbase() {
                    let mut tmp = txn.open_table(PAY_TMP).map_err(st)?;
                    for op in tx.spent_outpoints() {
                        if let Some(a) = tmp.remove(outpoint_key(&op).as_slice()).map_err(st)? {
                            let a: [u8; 32] = a.value().try_into().map_err(st)?;
                            spent.push(TxOut::pay(Amount::ZERO, Address(Hash32(a))));
                        }
                    }
                }
                remember(txid, &mut tx.outputs().iter().chain(appended.get(&pos).into_iter().flatten()))?;
                let created = tx.outputs().iter().chain(appended.get(&pos).into_iter().flatten());
                addrtx_put(txn, &pay_addrs(&spent, created), h, pos, &txid)?;
            }
        }
        txn.delete_table(PAY_TMP).map_err(st)?;
        set_meta(txn, META_INDEX_VERSION, &[INDEX_VERSION])?;
        Ok(())
    }

    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub(crate) fn index_snapshot(&self, rebuild: bool) -> (Vec<Vec<u8>>, Vec<(Vec<u8>, Vec<u8>)>, Vec<(Vec<u8>, Vec<u8>)>) {
        let txn = self.db.begin_write().unwrap();
        if rebuild {
            self.rebuild_indexes(&txn).unwrap();
        }
        let snap = {
            let li = txn.open_table(LOCKIDX).unwrap();
            let kv = |d: TableDefinition<&[u8], &[u8]>| -> Vec<(Vec<u8>, Vec<u8>)> {
                let t = txn.open_table(d).unwrap();
                t.iter().unwrap().map(|r| r.unwrap()).map(|(k, v)| (k.value().to_vec(), v.value().to_vec())).collect()
            };
            let keys = li.iter().unwrap().map(|r| r.unwrap().0.value().to_vec()).collect();
            (keys, kv(TXLOC), kv(ADDRTX))
        };
        txn.abort().unwrap();
        snap
    }

    #[cfg(test)]
    pub(crate) fn remove_meta(&self, key: &str) {
        let txn = self.db.begin_write().unwrap();
        txn.open_table(META).unwrap().remove(key).unwrap();
        txn.commit().unwrap();
    }

    #[cfg(test)]
    pub(crate) fn drop_indexes(&self) {
        let txn = self.db.begin_write().unwrap();
        txn.delete_table(LOCKIDX).unwrap();
        txn.delete_table(TXLOC).unwrap();
        txn.delete_table(ADDRTX).unwrap();
        txn.open_table(META).unwrap().remove(META_INDEX_VERSION).unwrap();
        txn.commit().unwrap();
    }

    #[cfg(test)]
    pub(crate) fn undo_counts(&self) -> (u64, u64) {
        use redb::ReadableTableMetadata;
        let r = self.db.begin_read().unwrap();
        let n = |d| r.open_table(d).unwrap().len().unwrap();
        (n(UNDO), n(STATE_UNDO))
    }

    pub fn params(&self) -> &ConsensusParams {
        &self.params
    }

    pub fn genesis_id(&self) -> Hash48 {
        self.genesis
    }

    pub fn tip(&self) -> Result<(Hash48, TIndexEntry), ChainError> {
        self.meta_entry(META_TIP)
    }

    pub fn final_block(&self) -> Result<(Hash48, TIndexEntry), ChainError> {
        self.meta_entry(META_FINAL)
    }

    fn meta_entry(&self, key: &str) -> Result<(Hash48, TIndexEntry), ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let id = {
            let t = txn.open_table(META).map_err(st)?;
            let v = t.get(key).map_err(st)?.ok_or_else(|| st("meta key missing"))?;
            to_hash(v.value())?
        };
        let raw = rget(&txn, TINDEX, id.as_bytes())?.ok_or_else(|| st("not indexed"))?;
        Ok((id, TIndexEntry::decode(&raw).map_err(st)?))
    }

    pub fn tindex(&self, id: &Hash48) -> Result<Option<TIndexEntry>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        rget(&txn, TINDEX, id.as_bytes())?.map(|b| TIndexEntry::decode(&b).map_err(st)).transpose()
    }

    pub fn mindex(&self, id: &Hash48) -> Result<Option<IndexEntry>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        rget(&txn, MINDEX, id.as_bytes())?.map(|b| IndexEntry::decode(&b).map_err(st)).transpose()
    }

    pub fn mined(&self, id: &Hash48) -> Result<Option<(MEntry, Certificate)>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let Some(raw) = rget(&txn, MBLOCKS, id.as_bytes())? else {
            return Ok(None);
        };
        let b = Block::decode(&raw, self.params.max_block_bytes).map_err(st)?;
        let pk = rget(&txn, VOTEPK, b.header.vote_key.as_bytes())?.ok_or_else(|| st("missing vote key"))?;
        let vote_pk = VotePublicKey::from_bytes(&pk).map_err(st)?;
        let coinbase = b.txs.into_iter().next().ok_or_else(|| st("mined block without coinbase"))?;
        Ok(Some((MEntry { header: b.header, coinbase, vote_pk }, b.certificate)))
    }

    pub fn mined_at(&self, mining_height: u64) -> Result<Option<(Hash48, u64)>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let t = txn.open_table(MACTIVE).map_err(st)?;
        t.get(mining_height).map_err(st)?.map(|g| store::decode_mactive(g.value()).map_err(st)).transpose()
    }

    pub fn vote_pk(&self, key: &Hash48) -> Result<Option<VotePublicKey>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        rget(&txn, VOTEPK, key.as_bytes())?.map(|b| VotePublicKey::from_bytes(&b).map_err(st)).transpose()
    }

    pub fn block_bytes(&self, id: &Hash48) -> Result<Option<Vec<u8>>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        rget(&txn, BLOCKS, id.as_bytes())
    }

    pub fn block(&self, id: &Hash48) -> Result<Option<SignedTBlock>, ChainError> {
        self.block_bytes(id)?.map(|b| SignedTBlock::decode(&b).map_err(st)).transpose()
    }

    pub fn header(&self, id: &Hash48) -> Result<Option<TBlockHeader>, ChainError> {
        if *id == self.genesis {
            return Ok(Some(genesis_tblock(&self.params)));
        }
        let Some(b) = self.block_bytes(id)? else {
            return Ok(None);
        };
        Ok(Some(TBlockHeader::read(&mut bombyx_tx::codec::Reader::new(&b)).map_err(st)?))
    }

    pub fn block_at(&self, height: u64) -> Result<Option<SignedTBlock>, ChainError> {
        match self.active_id(height)? {
            None => Ok(None),
            Some(id) => self.block(&id),
        }
    }

    pub fn active_id(&self, height: u64) -> Result<Option<Hash48>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let t = txn.open_table(ACTIVE).map_err(st)?;
        t.get(height).map_err(st)?.map(|g| to_hash(g.value())).transpose()
    }

    pub fn locator(&self) -> Result<Vec<Hash48>, ChainError> {
        let (tip, e) = self.tip()?;
        let mut out = vec![tip];
        let mut h = e.ledger_height;
        let mut step = 1u64;
        while h > 0 && out.len() < LOCATOR_MAX - 1 {
            h = h.saturating_sub(step);
            out.push(self.active_id(h)?.ok_or_else(|| st("active chain gap"))?);
            if out.len() >= 10 {
                step = step.saturating_mul(2);
            }
        }
        if e.ledger_height > 0 && h > 0 {
            out.push(self.genesis);
        }
        Ok(out)
    }

    /// Builds a block locator starting from an arbitrary known block `start` (including a SideChain tip),
    /// stepping exponentially back along `start`'s ancestors until reaching the active chain (then along ACTIVE).
    /// Prevents P2P sync deadlocks on deep reorgs exceeding `MAX_INV` (500 ledger blocks).
    pub fn locator_from(&self, start: &Hash48) -> Result<Vec<Hash48>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let tindex = txn.open_table(TINDEX).map_err(st)?;
        let active = txn.open_table(ACTIVE).map_err(st)?;
        let Some(raw) = tindex.get(start.as_bytes().as_slice()).map_err(st)? else {
            drop(tindex);
            drop(active);
            drop(txn);
            return self.locator();
        };
        let mut cur_id = *start;
        let mut cur = TIndexEntry::decode(raw.value()).map_err(st)?;
        let mut out = vec![cur_id];
        let mut step = 1u64;
        while cur.ledger_height > 0 && out.len() < LOCATOR_MAX - 1 {
            let on_active = active.get(cur.ledger_height).map_err(st)?.is_some_and(|g| g.value() == cur_id.as_bytes());
            if on_active {
                let mut h = cur.ledger_height;
                while h > 0 && out.len() < LOCATOR_MAX - 1 {
                    h = h.saturating_sub(step);
                    let g = active.get(h).map_err(st)?.ok_or_else(|| st("active chain gap"))?;
                    out.push(to_hash(g.value())?);
                    if out.len() >= 10 {
                        step = step.saturating_mul(2);
                    }
                }
                if h > 0 {
                    out.push(self.genesis);
                }
                return Ok(out);
            }
            for _ in 0..step {
                if cur.ledger_height == 0 {
                    break;
                }
                cur_id = cur.parent;
                let praw = tindex.get(cur_id.as_bytes().as_slice()).map_err(st)?.ok_or_else(|| st("tblock not indexed"))?;
                cur = TIndexEntry::decode(praw.value()).map_err(st)?;
            }
            out.push(cur_id);
            if out.len() >= 10 {
                step = step.saturating_mul(2);
            }
        }
        if cur.ledger_height > 0 {
            out.push(self.genesis);
        }
        Ok(out)
    }

    pub fn ids_after_locator(&self, locator: &[Hash48], max: usize) -> Result<Vec<Hash48>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let tindex = txn.open_table(TINDEX).map_err(st)?;
        let active = txn.open_table(ACTIVE).map_err(st)?;
        let meta = txn.open_table(META).map_err(st)?;
        let mut start = 0u64;
        for id in locator {
            if let Some(raw) = tindex.get(id.as_bytes().as_slice()).map_err(st)? {
                let e = TIndexEntry::decode(raw.value()).map_err(st)?;
                if active.get(e.ledger_height).map_err(st)?.is_some_and(|g| g.value() == id.as_bytes()) {
                    start = e.ledger_height;
                    break;
                }
            }
        }
        let tip_id = to_hash(meta.get(META_TIP).map_err(st)?.ok_or_else(|| st("meta key missing"))?.value())?;
        let tip_raw = tindex.get(tip_id.as_bytes().as_slice()).map_err(st)?.ok_or_else(|| st("tblock not indexed"))?;
        let tip_h = TIndexEntry::decode(tip_raw.value()).map_err(st)?.ledger_height;
        let mut out = Vec::with_capacity(max.min(usize::try_from(tip_h.saturating_sub(start)).unwrap_or(max)));
        let mut h = start + 1;
        while h <= tip_h && out.len() < max {
            let g = active.get(h).map_err(st)?.ok_or_else(|| st("active chain gap"))?;
            out.push(to_hash(g.value())?);
            h += 1;
        }
        Ok(out)
    }

    pub fn utxos_where(&self, pred: impl Fn(&UtxoEntry) -> bool) -> Result<Vec<(OutPoint, UtxoEntry)>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let t = txn.open_table(UTXO).map_err(st)?;
        let mut out = Vec::new();
        for item in t.iter().map_err(st)? {
            let (k, v) = item.map_err(st)?;
            let e = UtxoEntry::decode(v.value()).map_err(st)?;
            if pred(&e) {
                out.push((store::outpoint_from_key(k.value()).map_err(st)?, e));
            }
        }
        Ok(out)
    }

    fn utxos_indexed(&self, tag: LockKey, key: &IdxKey) -> Result<Vec<(OutPoint, UtxoEntry)>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let idx = txn.open_table(LOCKIDX).map_err(st)?;
        let utxo = txn.open_table(UTXO).map_err(st)?;
        let lo = lockidx_key(tag, key, &OutPoint { txid: Hash48::ZERO, index: 0 });
        let hi = lockidx_key(tag, key, &OutPoint { txid: Hash48([0xff; 48]), index: u16::MAX });
        let mut out = Vec::new();
        for item in idx.range(lo.as_slice()..=hi.as_slice()).map_err(st)? {
            let (k, _) = item.map_err(st)?;
            let opk = &k.value()[1 + key.as_bytes().len()..];
            let op = store::outpoint_from_key(opk).map_err(st)?;
            let v = utxo.get(opk).map_err(st)?.ok_or_else(|| st("lockidx points to missing utxo"))?;
            out.push((op, UtxoEntry::decode(v.value()).map_err(st)?));
        }
        Ok(out)
    }

    pub fn utxos_for(&self, addr: &Address) -> Result<Vec<(OutPoint, UtxoEntry)>, ChainError> {
        self.utxos_indexed(LockKey::Pay, &IdxKey::Addr(addr.0))
    }

    pub fn timed_for(&self, addr: &Address) -> Result<Vec<(OutPoint, UtxoEntry)>, ChainError> {
        self.utxos_indexed(LockKey::Timed, &IdxKey::Addr(addr.0))
    }

    pub fn utxos_of_order(&self, order_id: &Hash48) -> Result<Vec<(OutPoint, UtxoEntry)>, ChainError> {
        self.utxos_indexed(LockKey::Order, &IdxKey::Order(*order_id))
    }

    pub fn bonds_of(&self, provider: &Address) -> Result<Vec<(OutPoint, UtxoEntry)>, ChainError> {
        self.utxos_indexed(LockKey::Provider, &IdxKey::Addr(provider.0))
    }

    pub fn orders_of(&self, addr: &Address) -> Result<Vec<(OutPoint, UtxoEntry)>, ChainError> {
        self.utxos_indexed(LockKey::Party, &IdxKey::Addr(addr.0))
    }

    pub fn addr_txs(&self, addr: &Address, before: Option<(u64, u32)>, limit: usize) -> Result<Vec<AddrTx>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let t = txn.open_table(ADDRTX).map_err(st)?;
        let lo = addrtx_key(&addr.0, 0, 0);
        use std::ops::Bound;
        let hi = before.map_or(addrtx_key(&addr.0, u64::MAX, u32::MAX), |(h, i)| addrtx_key(&addr.0, h, i));
        let end = if before.is_some() { Bound::Excluded(hi.as_slice()) } else { Bound::Included(hi.as_slice()) };
        let rows = t.range((Bound::Included(lo.as_slice()), end)).map_err(st)?;
        let mut out = Vec::new();
        for item in rows.rev().take(limit) {
            let (k, v) = item.map_err(st)?;
            let (height, index) = store::addrtx_pos(k.value()).map_err(st)?;
            let txid: [u8; 48] = v.value().try_into().map_err(st)?;
            out.push(AddrTx { height, index, txid: Hash48(txid) });
        }
        Ok(out)
    }

    pub fn addrs_used(&self, addrs: &[Address]) -> Result<Vec<bool>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let t = txn.open_table(ADDRTX).map_err(st)?;
        addrs
            .iter()
            .map(|a| {
                let (lo, hi) = (addrtx_key(&a.0, 0, 0), addrtx_key(&a.0, u64::MAX, u32::MAX));
                Ok(t.range(lo.as_slice()..=hi.as_slice()).map_err(st)?.next().is_some())
            })
            .collect()
    }

    pub fn tx_location(&self, txid: &Hash48) -> Result<Option<(u64, u32)>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        rget(&txn, TXLOC, txid.as_bytes())?.map(|b| store::decode_txloc(&b).map_err(st)).transpose()
    }

    pub fn tx_by_id(&self, txid: &Hash48) -> Result<Option<(Transaction, u64)>, ChainError> {
        let Some((height, i)) = self.tx_location(txid)? else {
            return Ok(None);
        };
        if height == 0 {
            let g = genesis_block(&self.params).txs.swap_remove(0);
            return Ok((g.txid() == *txid).then_some((g, 0)));
        }
        let Some(block) = self.block_at(height)? else {
            return Ok(None);
        };
        let tx = usize::try_from(i).ok().and_then(|i| ledger_txs(&block).nth(i).cloned());
        Ok(tx.filter(|t| t.txid() == *txid).map(|t| (t, height)))
    }

    pub fn account(&self, id: &Hash32) -> Result<Option<bombyx_vm::Account>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        rget(&txn, ACCOUNTS, id.as_bytes())?.map(|b| bombyx_vm::Account::decode(&b).map_err(st)).transpose()
    }

    pub fn snapshot(&self) -> Result<StateSnapshot, ChainError> {
        Ok(StateSnapshot {
            txn: self.db.begin_read().map_err(st)?,
            max_block_gas: self.params.max_block_gas,
            genesis_timestamp: self.params.genesis_timestamp,
            slot_secs: self.params.ledger.slot_secs,
        })
    }

    pub fn simulate_call(&self, body: &bombyx_tx::CallBody, signers: &[Address]) -> Result<Simulated, ChainError> {
        self.snapshot()?.simulate_call(body, signers)
    }

    pub fn receipts(&self, id: &Hash48) -> Result<Option<Vec<ContractReceipt>>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        rget(&txn, RECEIPTS, id.as_bytes())?.map(|b| store::decode_receipts(&b).map_err(st)).transpose()
    }

    pub fn block_fees(&self, id: &Hash48) -> Result<Option<Vec<FeeSample>>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        rget(&txn, BLOCKFEES, id.as_bytes())?.map(|b| store::decode_block_fees(&b).map_err(st)).transpose()
    }

    pub fn state_root(&self) -> Result<Hash48, ChainError> {
        let txn = self.begin_write()?;
        let r = state::root(&txn)?;
        txn.abort().map_err(st)?;
        Ok(r)
    }

    pub fn utxo(&self, op: &OutPoint) -> Result<Option<UtxoEntry>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        rget(&txn, UTXO, &outpoint_key(op))?.map(|b| UtxoEntry::decode(&b).map_err(st)).transpose()
    }

    pub fn spendable(&self, addr: &Address, at_mining_height: u64) -> Result<Vec<(OutPoint, UtxoEntry)>, ChainError> {
        let m = self.params.coinbase_maturity;
        Ok(self
            .utxos_for(addr)?
            .into_iter()
            .filter(|(_, e)| !e.coinbase || at_mining_height.saturating_sub(e.height) >= m)
            .collect())
    }

    pub fn seat(&self, mining_height: u64) -> Result<Option<SeatRecord>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let mactive = txn.open_table(MACTIVE).map_err(st)?;
        let Some(g) = mactive.get(mining_height).map_err(st)? else {
            return Ok(None);
        };
        let (id, _) = store::decode_mactive(g.value()).map_err(st)?;
        let seat = rget(&txn, store::SEATS, id.as_bytes())?
            .map(|b| store::decode_seat(&b).map(|(paid, fees)| SeatResult { paid, fees }).map_err(st))
            .transpose()?;
        Ok(Some((id, seat)))
    }

    pub fn seat_fees(&self, mblock_id: &Hash48) -> Result<u64, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        rget(&txn, SEATFEES, mblock_id.as_bytes())?.map_or(Ok(0), |b| finality::decode_u64(&b))
    }

    fn slot_time(&self, slot: u64) -> Result<u64, ChainError> {
        slot_time(self.params.genesis_timestamp, self.params.ledger.slot_secs, slot)
    }

    fn next_target_for(&self, parent: &IndexEntry) -> Result<Target, ChainError> {
        let dt = i64::try_from(parent.timestamp).map_err(|_| ChainError::TimeTooNew)?
            - i64::try_from(self.params.genesis_timestamp).map_err(st)?;
        Ok(asert_next_target(&self.params.asert, self.params.genesis_target, dt, parent.height))
    }

    fn median_time_past(&self, txn: &WriteTransaction, parent: &IndexEntry) -> Result<u64, ChainError> {
        let mut ts = vec![parent.timestamp];
        let mut cur = *parent;
        while ts.len() < self.params.mtp_window && cur.height > 0 {
            cur = mindex_w(txn, &cur.parent)?.ok_or_else(|| st("broken mined ancestry"))?;
            ts.push(cur.timestamp);
        }
        ts.sort_unstable();
        Ok(ts[ts.len() / 2])
    }

    fn mined_ancestor(&self, txn: &WriteTransaction, from: &Hash48, from_height: u64, height: u64) -> Result<Hash48, ChainError> {
        let mut cur = *from;
        let mut h = from_height;
        loop {
            if mactive_w(txn, h)?.map(|x| x.0) == Some(cur) {
                return mactive_w(txn, height)?.map(|x| x.0).ok_or_else(|| st("mactive gap"));
            }
            if h == height {
                return Ok(cur);
            }
            cur = mindex_w(txn, &cur)?.ok_or_else(|| st("broken mined ancestry"))?.parent;
            h -= 1;
        }
    }

    fn is_mined_ancestor(&self, txn: &WriteTransaction, anc: &Hash48, desc: &Hash48) -> Result<bool, ChainError> {
        let Some(a) = mindex_w(txn, anc)? else {
            return Ok(false);
        };
        let mut cur = *desc;
        let Some(mut e) = mindex_w(txn, &cur)? else {
            return Ok(false);
        };
        loop {
            if e.height < a.height {
                return Ok(false);
            }
            if e.height == a.height {
                return Ok(cur == *anc);
            }
            if mactive_w(txn, e.height)?.map(|x| x.0) == Some(cur) {
                return Ok(mactive_w(txn, a.height)?.map(|x| x.0) == Some(*anc));
            }
            cur = e.parent;
            e = mindex_w(txn, &cur)?.ok_or_else(|| st("broken mined ancestry"))?;
        }
    }

    fn is_ancestor(&self, txn: &WriteTransaction, anc: &Hash48, desc: &Hash48) -> Result<bool, ChainError> {
        let Some(a) = tindex_w(txn, anc)? else {
            return Ok(false);
        };
        let mut cur = *desc;
        let mut e = tindex_of(txn, &cur)?;
        loop {
            if e.ledger_height < a.ledger_height {
                return Ok(false);
            }
            if e.ledger_height == a.ledger_height {
                return Ok(cur == *anc);
            }
            if active_w(txn, e.ledger_height)? == Some(cur) {
                return Ok(active_w(txn, a.ledger_height)? == Some(*anc));
            }
            cur = e.parent;
            e = tindex_of(txn, &cur)?;
        }
    }

    fn primary_seat(&self, txn: &WriteTransaction, p: &TIndexEntry, slot: u64) -> Result<Option<Seat>, ChainError> {
        let lp = self.params.ledger;
        let epoch = p.mining_height / lp.epoch_len;
        let top = epoch.checked_mul(lp.epoch_len).ok_or_else(|| st("epoch overflow"))?;
        let Some(first) = top.checked_sub(lp.committee_size - 1) else {
            return Ok(None);
        };
        let committee = self.mined_ancestor(txn, &p.last_mined, p.mining_height, top)?;
        let seat = leader_seat(&self.params.chain_id, epoch, &committee, slot, lp.committee_size);
        let seat_id = self.mined_ancestor(txn, &p.last_mined, p.mining_height, first + seat)?;
        let key = load_mblock(txn, &seat_id, self.params.max_block_bytes)?.header.vote_key;
        Ok(Some(Seat { key, id: seat_id }))
    }

    fn backup_seats(&self, txn: &WriteTransaction, p: &TIndexEntry, mined: &[MEntry]) -> Result<Vec<Seat>, ChainError> {
        let mut out: Vec<Seat> = mined.iter().rev().map(|m| Seat { key: m.header.vote_key, id: m.id() }).collect();
        let b = load_mblock(txn, &p.last_mined, self.params.max_block_bytes)?;
        out.push(Seat { key: b.header.vote_key, id: p.last_mined });
        out.retain(|s| s.key != Hash48::ZERO);
        Ok(out)
    }

    pub fn relay_check(&self, h: &TBlockHeader, leader_sig: &VoteSignature, mined: &[Hash48], now: u64) -> Result<(), ChainError> {
        if h.chain_id != self.params.chain_id {
            return Err(ChainError::Ledger(bombyx_consensus::LedgerError::ChainId));
        }
        let txn = self.begin_write()?;
        let p = tindex_w(&txn, &h.parent)?.ok_or(ChainError::UnknownParent)?;
        if p.status == Status::Invalid {
            return Err(ChainError::InvalidParent);
        }
        if !self.is_ancestor(&txn, &meta_hash(&txn, META_FINAL)?, &h.parent)? {
            return Err(ChainError::NotAfterFinal);
        }
        if h.leader_key == Hash48::ZERO {
            return Err(ChainError::Leader);
        }
        if h.slot <= p.slot || h.ledger_height != p.ledger_height + 1 {
            return Err(ChainError::Slot);
        }
        if self.slot_time(h.slot)? > now.saturating_add(self.params.ledger.max_slot_ahead_secs) {
            return Err(ChainError::TimeTooNew);
        }
        let primary_seat = self.primary_seat(&txn, &p, h.slot)?;
        let allow_backup = primary_seat.is_none() || h.slot - p.slot >= self.params.ledger.backup_after_slots;
        let primary = primary_seat.map(|s| s.key).filter(|k| *k != Hash48::ZERO);
        if !allow_backup && primary != Some(h.leader_key) {
            return Err(ChainError::Leader);
        }
        // Verify leader signature before returning MinedUnknown whenever the leader's vote key is already known.
        if h.leader_key != Hash48::ZERO
            && let Some(raw_pk) = get(&txn, VOTEPK, h.leader_key.as_bytes())?
        {
            let pk = VotePublicKey::from_bytes(&raw_pk).map_err(st)?;
            if !h.verify_leader(&pk, leader_sig) {
                return Err(ChainError::LeaderSig);
            }
        }
        let mut backup = Vec::with_capacity(mined.len() + 1);
        for (i, id) in mined.iter().enumerate().rev() {
            if mindex_w(&txn, id)?.is_none() {
                return Err(ChainError::MinedUnknown(i));
            }
            backup.push(load_mblock(&txn, id, self.params.max_block_bytes)?.header.vote_key);
        }
        backup.push(load_mblock(&txn, &p.last_mined, self.params.max_block_bytes)?.header.vote_key);
        let ok = primary == Some(h.leader_key) || (allow_backup && h.leader_key != Hash48::ZERO && backup.contains(&h.leader_key));
        if !ok {
            return Err(ChainError::Leader);
        }
        let pk = get(&txn, VOTEPK, h.leader_key.as_bytes())?.ok_or_else(|| st("missing vote key"))?;
        txn.abort().map_err(st)?;
        let pk = VotePublicKey::from_bytes(&pk).map_err(st)?;
        if !h.verify_leader(&pk, leader_sig) {
            return Err(ChainError::LeaderSig);
        }
        Ok(())
    }

    pub fn mined_since(&self, height: u64) -> Result<Vec<(u64, Hash48)>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let t = txn.open_table(MINDEX).map_err(st)?;
        let mut out = Vec::new();
        for r in t.iter().map_err(st)? {
            let (k, v) = r.map_err(st)?;
            let e = IndexEntry::decode(v.value()).map_err(st)?;
            if e.height > height && e.status == Status::Valid {
                out.push((e.height, to_hash(k.value())?));
            }
        }
        out.sort();
        Ok(out)
    }

    pub fn leaders(&self, parent: &Hash48, slot: u64) -> Result<Leaders, ChainError> {
        let txn = self.begin_write()?;
        let p = tindex_w(&txn, parent)?.ok_or(ChainError::UnknownParent)?;
        let primary = self.primary_seat(&txn, &p, slot)?;
        txn.abort().map_err(st)?;
        let backup_allowed = primary.is_none() || slot.saturating_sub(p.slot) >= self.params.ledger.backup_after_slots;
        Ok(Leaders { primary: primary.map(|s| s.key).filter(|k| *k != Hash48::ZERO), backup_allowed })
    }

    fn window_used(&self, txn: &WriteTransaction, p: &TIndexEntry) -> Result<(u64, u64), ChainError> {
        let (mut bytes, mut gas) = (0u64, 0u64);
        let mut cur = *p;
        let mut n = 1;
        while n < self.params.ledger.window_blocks && cur.ledger_height > 0 {
            bytes = bytes.checked_add(u64::from(cur.pay_bytes)).ok_or(ChainError::Window)?;
            gas = gas.checked_add(cur.gas).ok_or(ChainError::Window)?;
            n += 1;
            cur = tindex_of(txn, &cur.parent)?;
        }
        Ok((bytes, gas))
    }

    fn depth_epochs(&self, txn: &WriteTransaction, p: &TIndexEntry, mining_height: u64) -> Result<u64, ChainError> {
        let lp = self.params.ledger;
        let Some(x) = mining_height.checked_sub(lp.final_depth) else {
            return Ok(0);
        };
        let mut k = x / lp.epoch_len;
        while k > 0 {
            let h = k * lp.epoch_len;
            let end_mh = if h > p.mining_height {
                mining_height
            } else {
                let (_, lh) = mactive_w(txn, h)?.ok_or_else(|| st("mactive gap"))?;
                let id = active_w(txn, lh)?.ok_or_else(|| st("active chain gap"))?;
                tindex_of(txn, &id)?.mining_height
            };
            if end_mh <= x {
                return Ok(k);
            }
            k -= 1;
        }
        Ok(0)
    }

    pub fn accept_mined(&self, entry: &MEntry, certificate: &Certificate, now: u64) -> Result<MinedOutcome, ChainError> {
        let id = entry.id();
        let h = &entry.header;
        let txn = self.begin_write()?;
        if mindex_w(&txn, &id)?.is_some() {
            txn.abort().map_err(st)?;
            return Ok(MinedOutcome::AlreadyKnown);
        }
        if entry.vote_pk.key_id() != h.vote_key || !matches!(entry.coinbase, Transaction::Coinbase { height, .. } if height == h.height) {
            return Err(ChainError::MinedContent(0));
        }
        let parent = mindex_w(&txn, &h.parent)?.ok_or(ChainError::UnknownParent)?;
        let expected = parent.height + 1;
        if h.height != expected {
            return Err(ChainError::Height { got: h.height, expected });
        }
        // Reject side mined blocks anchored at or behind the finalized point (or beyond final_depth before
        // finality starts), or flooding siblings / collapsing difficulty via future timestamps on a lagged parent,
        // before running expensive PoW/ZK verification or writing to disk.
        const MAX_MINED_PER_PARENT_KEY: u16 = 8;
        const MAX_MINED_PER_HEIGHT_KEY: u16 = 16;
        const MAX_MINED_PER_PARENT_GLOBAL: usize = 32;
        const MAX_MINED_PER_HEIGHT_GLOBAL: usize = 64;
        let final_entry = tindex_of(&txn, &meta_hash(&txn, META_FINAL)?)?;
        let tip_entry = tindex_of(&txn, &tip_w(&txn)?)?;
        if final_entry.mining_height > 0 {
            if h.height <= final_entry.mining_height
                || !self.is_mined_ancestor(&txn, &final_entry.last_mined, &h.parent)?
            {
                return Err(ChainError::NotAfterFinal);
            }
        } else if tip_entry.mining_height.saturating_sub(h.height) > self.params.ledger.final_depth {
            return Err(ChainError::NotAfterFinal);
        }
        if h.target != self.next_target_for(&parent)? {
            return Err(ChainError::Target);
        }
        let chainwork = parent.chainwork.checked_add(block_work(h.target)).ok_or_else(|| st("chainwork overflow"))?;
        // Only apply side-mined anti-spam caps to blocks NOT extending our current tip's mined chain.
        let is_side_mined = !self.is_mined_ancestor(&txn, &tip_entry.last_mined, &h.parent)?;
        if is_side_mined {
            // Walk back to the active-chain fork root so multi-step timestamp staircases cannot bypass
            // the 64x ASERT collapse guard, while also checking against the current tip's live ASERT target
            // so a legitimate >6h network-wide mining gap + orphan race never splits honest nodes.
            let mut root = parent;
            let mut root_id = h.parent;
            while root.height > 0 && mactive_w(&txn, root.height)?.map(|x| x.0) != Some(root_id) {
                let Some(next) = mindex_w(&txn, &root.parent)? else { break };
                root_id = root.parent;
                root = next;
            }
            let tip_m = mindex_w(&txn, &tip_entry.last_mined)?;
            let tip_next_work = match tip_m {
                Some(tm) => block_work(self.next_target_for(&tm)?).min(block_work(tm.target)),
                None => U256::zero(),
            };
            let mut side_w64 = Some(block_work(h.target));
            for _ in 0..6 {
                side_w64 = side_w64.and_then(|x| x.checked_add(x));
            }
            if side_w64.is_some_and(|w64| {
                (w64 < block_work(root.target) || w64 < block_work(parent.target)) && w64 < tip_next_work
            }) {
                return Err(ChainError::NotAfterFinal);
            }
            // During pre-finality warmup (before final_entry advances past genesis), reject trivially-easy
            // pow_limit genesis-area spam once tip is >64 blocks ahead and tip difficulty has climbed >64x.
            if final_entry.mining_height == 0
                && tip_entry.mining_height.saturating_sub(h.height) > 64
                && h.target == self.params.asert.pow_limit
                && side_w64.is_some_and(|w64| w64 < tip_next_work)
            {
                return Err(ChainError::NotAfterFinal);
            }
            if let Ok(g) = self.side_caps.lock() {
                let height_full = g.mined_per_height.get(&h.height).is_some_and(|v| {
                    v.len() >= MAX_MINED_PER_HEIGHT_GLOBAL
                        && v.iter().copied().min().is_none_or(|min_cw| chainwork <= min_cw)
                });
                let parent_full = g.mined_per_parent.get(&h.parent).is_some_and(|(_, v)| {
                    v.len() >= MAX_MINED_PER_PARENT_GLOBAL
                        && v.iter().copied().min().is_none_or(|min_cw| chainwork <= min_cw)
                });
                if g.mined_per_parent_key.get(&(h.parent, h.vote_key)).map_or(0, |v| v.1) >= MAX_MINED_PER_PARENT_KEY
                    || g.mined_per_height_key.get(&(h.height, h.vote_key)).copied().unwrap_or(0) >= MAX_MINED_PER_HEIGHT_KEY
                    || parent_full
                    || height_full
                {
                    return Err(ChainError::NotAfterFinal);
                }
            }
        }
        if h.timestamp <= self.median_time_past(&txn, &parent)? {
            return Err(ChainError::TimeTooOld);
        }
        if h.timestamp > now.saturating_add(self.params.max_future_secs) {
            return Err(ChainError::TimeTooNew);
        }
        if h.state_root != Hash48::ZERO {
            return Err(ChainError::StateRoot);
        }
        let block = Block { header: *h, certificate: certificate.clone(), txs: vec![entry.coinbase.clone()] };
        let encoded = block.encode();
        let reject_key = (id, tagged_hash(REJECT_CACHE_TAG, &encoded));
        if let Some(e) = self.rejected.get(&reject_key) {
            return Err(e);
        }
        match block.check_stateless(&self.params, self.work.as_ref()) {
            Err(e) => {
                let e = ChainError::from(e);
                self.rejected.insert(reject_key, e.clone());
                return Err(e);
            }
            Ok(total) if total != block_reward(h.height) => return Err(ChainError::CoinbaseAmount),
            Ok(_) => {}
        }
        let m = IndexEntry { height: h.height, parent: h.parent, timestamp: h.timestamp, target: h.target, chainwork, status: Status::Valid };
        put(&txn, MBLOCKS, id.as_bytes(), &encoded)?;
        put(&txn, MINDEX, id.as_bytes(), &m.encode())?;
        put(&txn, VOTEPK, h.vote_key.as_bytes(), entry.vote_pk.as_bytes())?;
        txn.commit().map_err(st)?;
        if is_side_mined && let Ok(mut g) = self.side_caps.lock() {
            if g.mined_per_parent_key.len() > 2_048 {
                g.mined_per_parent_key.retain(|_, (mh, _)| *mh > final_entry.mining_height);
            }
            if g.mined_per_height_key.len() > 2_048 {
                g.mined_per_height_key.retain(|(mh, _), _| *mh > final_entry.mining_height);
            }
            if g.mined_per_parent.len() > 2_048 {
                g.mined_per_parent.retain(|_, (mh, _)| *mh > final_entry.mining_height);
            }
            if g.mined_per_height.len() > 2_048 {
                g.mined_per_height.retain(|mh, _| *mh > final_entry.mining_height);
            }
            g.mined_per_parent_key.entry((h.parent, h.vote_key)).and_modify(|e| e.1 = e.1.saturating_add(1)).or_insert((h.height, 1));
            *g.mined_per_height_key.entry((h.height, h.vote_key)).or_insert(0) += 1;
            let pw = &mut g.mined_per_parent.entry(h.parent).or_insert_with(|| (h.height, Vec::new())).1;
            if pw.len() < MAX_MINED_PER_PARENT_GLOBAL {
                pw.push(chainwork);
            } else if let Some((idx, _)) = pw.iter().enumerate().min_by_key(|(_, cw)| **cw)
                && chainwork > pw[idx]
            {
                pw[idx] = chainwork;
            }
            let hw = g.mined_per_height.entry(h.height).or_default();
            if hw.len() < MAX_MINED_PER_HEIGHT_GLOBAL {
                hw.push(chainwork);
            } else if let Some((idx, _)) = hw.iter().enumerate().min_by_key(|(_, cw)| **cw)
                && chainwork > hw[idx]
            {
                hw[idx] = chainwork;
            }
        }
        Ok(MinedOutcome::Accepted)
    }

    pub fn accept_tblock(&self, block: &SignedTBlock, now: u64) -> Result<AcceptOutcome, ChainError> {
        let id = block.id();
        let h = &block.header;
        let txn = self.begin_write()?;
        if let Some(e) = tindex_w(&txn, &id)? {
            txn.abort().map_err(st)?;
            return match e.status {
                Status::Invalid => Err(ChainError::KnownInvalid),
                Status::Valid => Ok(AcceptOutcome::AlreadyKnown),
            };
        }
        let p = tindex_w(&txn, &h.parent)?.ok_or(ChainError::UnknownParent)?;
        if p.status == Status::Invalid {
            return Err(ChainError::InvalidParent);
        }
        if !self.is_ancestor(&txn, &meta_hash(&txn, META_FINAL)?, &h.parent)? {
            return Err(ChainError::NotAfterFinal);
        }
        let encoded = block.encode();
        let reject_key = (id, tagged_hash(REJECT_CACHE_TAG, &encoded));
        if let Some(e) = self.rejected.get(&reject_key) {
            return Err(e);
        }
        if let Err(e) = Self::check_shape(block, encoded.len(), &self.params) {
            self.rejected.insert(reject_key, e.clone());
            return Err(e);
        }
        let entry = self.check_context(&txn, block, &p, now)?;
        let entry = TIndexEntry { seq: next_seq(&txn)?, ..entry };
        store_tblock(&txn, &id, &encoded, &entry)?;
        let tip_id = tip_w(&txn)?;
        // Never cap blocks that advance chainwork (carry mined entries) or outrank the current tip,
        // and never block linear side-branch extension (no prior valid side sibling on `h.parent`) so
        // deep honest forks during partitions always sync and reorg cleanly regardless of tip ledger_height
        // or unrelated earlier side forks. Non-linear branching spam and prolonged stale-work empty runs
        // remain strictly bounded per leader key.
        const MAX_EMPTY_SIDE_PER_KEY: usize = 64;
        const MAX_EMPTY_SIDE_BYTES_PER_KEY: usize = 16 * 1024 * 1024;
        const MAX_LINEAR_BYTES_PER_WORK_KEY: usize = 64 * 1024 * 1024;
        let spacing = u64::try_from(self.params.asert.spacing_secs).unwrap_or(1);
        let slots_per_mined = (spacing / self.params.ledger.slot_secs.max(1)).max(1);
        let max_stale_work_run = usize::try_from(slots_per_mined.saturating_mul(6)).unwrap_or(384).clamp(64, 384);
        const MAX_NONEMPTY_SIDE_PER_KEY_MINED: usize = 4;
        let cand_rank = self.rank(&txn, &id)?;
        if cand_rank <= self.rank(&txn, &tip_id)? {
            let final_lh = tindex_of(&txn, &meta_hash(&txn, META_FINAL)?)?.ledger_height;
            let tip_e = tindex_of(&txn, &tip_id)?;
            let is_empty_side = block.mined.is_empty();
            let mut has_prior_side_sibling = false;
            let mut same_parent_key_sides = 0usize;
            for cid in children(&txn, &h.parent)? {
                if cid == id {
                    continue;
                }
                let ce = tindex_of(&txn, &cid)?;
                if ce.status == Status::Valid && active_w(&txn, ce.ledger_height)? != Some(cid) {
                    has_prior_side_sibling = true;
                    if load_tblock_header(&txn, &cid)?.leader_key == h.leader_key {
                        same_parent_key_sides += 1;
                    }
                }
            }
            // Cap non-empty side blocks both per (parent, leader_key) and globally per (leader_key, last_mined)
            // so an attacker cannot fan out empty parents or build a 2^d tree reusing an existing honest mined block.
            if !is_empty_side {
                let key_mined_count = self
                    .side_caps
                    .lock()
                    .ok()
                    .and_then(|g| g.nonempty_side_by_key_mined.get(&(h.leader_key, entry.last_mined)).copied())
                    .filter(|(lh, _)| *lh > final_lh)
                    .map_or(0, |(_, c)| c);
                if same_parent_key_sides >= 2 || key_mined_count >= MAX_NONEMPTY_SIDE_PER_KEY_MINED {
                    return Err(ChainError::NotAfterFinal);
                }
            }
            let mut linear_update: Option<(U256, usize, usize)> = None;
            if is_empty_side
                && let Ok(mut g) = self.side_caps.lock()
            {
                if !has_prior_side_sibling {
                    let prev = g.linear_side_by_key.get(&h.leader_key).copied().filter(|p| p.0 > final_lh);
                    // Only reset `stale_run` and `total_bytes` when chainwork strictly increases past `prev.max_work`:
                    // alternating between two work levels W1 != W2 cannot reset the cap, while honest deep forks
                    // advancing genuine PoW sync cleanly under full-block load.
                    let (max_work, advanced_work) = match prev {
                        Some(p) if entry.work > p.1 => (entry.work, true),
                        Some(p) => (p.1, false),
                        None => (entry.work, true),
                    };
                    let stale_run = if entry.work < tip_e.work {
                        if advanced_work { 1 } else { prev.map_or(1, |p| p.2.saturating_add(1)) }
                    } else {
                        0
                    };
                    let total_bytes = if advanced_work {
                        encoded.len()
                    } else {
                        prev.map_or(0, |p| p.3).saturating_add(encoded.len())
                    };
                    if stale_run > max_stale_work_run || total_bytes > MAX_LINEAR_BYTES_PER_WORK_KEY {
                        return Err(ChainError::NotAfterFinal);
                    }
                    linear_update = Some((max_work, stale_run, total_bytes));
                } else {
                    let entries = g.empty_side_by_key.entry(h.leader_key).or_default();
                    entries.retain(|(lh, _)| *lh > final_lh);
                    let total_bytes: usize = entries.iter().map(|(_, sz)| *sz).sum();
                    if entries.len() >= MAX_EMPTY_SIDE_PER_KEY
                        || total_bytes.saturating_add(encoded.len()) > MAX_EMPTY_SIDE_BYTES_PER_KEY
                    {
                        return Err(ChainError::NotAfterFinal);
                    }
                }
            }
            txn.commit().map_err(st)?;
            if let Ok(mut g) = self.side_caps.lock() {
                if is_empty_side {
                    if let Some((max_work, stale_run, total_bytes)) = linear_update {
                        if g.linear_side_by_key.len() > 2_048 {
                            g.linear_side_by_key.retain(|_, (lh, _, _, _)| *lh > final_lh);
                        }
                        if g.linear_side_by_key.len() <= 4_096 {
                            g.linear_side_by_key.insert(h.leader_key, (entry.ledger_height, max_work, stale_run, total_bytes));
                        }
                    } else {
                        if g.empty_side_by_key.len() > 2_048 {
                            g.empty_side_by_key.retain(|_, v| {
                                v.retain(|(lh, _)| *lh > final_lh);
                                !v.is_empty()
                            });
                        }
                        if g.empty_side_by_key.len() <= 4_096 {
                            g.empty_side_by_key.entry(h.leader_key).or_default().push((entry.ledger_height, encoded.len()));
                        }
                    }
                } else {
                    if g.nonempty_side_by_key_mined.len() > 2_048 {
                        g.nonempty_side_by_key_mined.retain(|_, (lh, _)| *lh > final_lh);
                    }
                    if g.nonempty_side_by_key_mined.len() <= 4_096 {
                        let e = g.nonempty_side_by_key_mined.entry((h.leader_key, entry.last_mined)).or_insert((entry.ledger_height, 0));
                        if e.0 <= final_lh {
                            *e = (entry.ledger_height, 1);
                        } else {
                            e.0 = e.0.max(entry.ledger_height);
                            e.1 = e.1.saturating_add(1);
                        }
                    }
                }
            }
            return Ok(AcceptOutcome::SideChain);
        }
        #[cfg(test)]
        if self.fail_before_activate.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(st("injected failure before activate"));
        }
        match self.activate_in(&txn, &id)? {
            Activation::Done(disconnected) => {
                self.advance_final(&txn)?;
                txn.commit().map_err(st)?;
                Ok(AcceptOutcome::NewTip { disconnected })
            }
            Activation::Failed { invalid, err } => {
                txn.abort().map_err(st)?;
                let txn = self.begin_write()?;
                // Store only the small TINDEX invalid marker — never persist up to 4 MB of invalid block payload in BLOCKS or TCHILDREN.
                let mut inv_entry = TIndexEntry { seq: next_seq(&txn)?, ..entry };
                inv_entry.status = Status::Invalid;
                put(&txn, TINDEX, id.as_bytes(), &inv_entry.encode())?;
                mark_invalid_in(&txn, &invalid)?;
                txn.commit().map_err(st)?;
                Err(err)
            }
        }
    }

    fn check_shape(b: &SignedTBlock, size: usize, params: &ConsensusParams) -> Result<(), ChainError> {
        if size > MAX_TBLOCK_BYTES {
            return Err(LedgerError::TooLarge(size).into());
        }
        if b.mined.len() > MAX_MENTRIES {
            return Err(st("too many mined entries"));
        }
        let payload = b.payload_bytes();
        if payload > MAX_TBLOCK_PAYLOAD {
            return Err(LedgerError::Payload(payload).into());
        }
        b.check_stateless(&params.chain_id)?;
        for (i, m) in b.mined.iter().enumerate() {
            let ok = m.vote_pk.key_id() == m.header.vote_key
                && matches!(m.coinbase, Transaction::Coinbase { height, .. } if height == m.header.height)
                && tx_root(std::slice::from_ref(&m.coinbase)) == m.header.tx_root;
            if !ok {
                return Err(ChainError::MinedContent(i));
            }
        }
        Ok(())
    }

    fn check_context(&self, txn: &WriteTransaction, b: &SignedTBlock, p: &TIndexEntry, now: u64) -> Result<TIndexEntry, ChainError> {
        let h = &b.header;
        let lp = self.params.ledger;
        let expected = p.ledger_height + 1;
        if h.ledger_height != expected {
            return Err(ChainError::Height { got: h.ledger_height, expected });
        }
        if h.slot <= p.slot {
            return Err(ChainError::Slot);
        }
        let time = self.slot_time(h.slot)?;
        if time > now.saturating_add(lp.max_slot_ahead_secs) {
            return Err(ChainError::TimeTooNew);
        }
        let primary = self.primary_seat(txn, p, h.slot)?;
        let backup = primary.is_none() || h.slot - p.slot >= lp.backup_after_slots;
        let seat = match primary {
            Some(s) if s.key == h.leader_key && s.key != Hash48::ZERO => s,
            _ if backup => self.backup_seats(txn, p, &b.mined)?.into_iter().find(|s| s.key == h.leader_key).ok_or(ChainError::Leader)?,
            _ => return Err(ChainError::Leader),
        };
        if let Some(raw_pk) = get(txn, VOTEPK, seat.key.as_bytes())? {
            let pk = VotePublicKey::from_bytes(&raw_pk).map_err(st)?;
            if !h.verify_leader(&pk, &b.leader_sig) {
                return Err(ChainError::LeaderSig);
            }
        } else if let Some(m) = b.mined.iter().find(|m| m.header.vote_key == seat.key) {
            if !h.verify_leader(&m.vote_pk, &b.leader_sig) {
                return Err(ChainError::LeaderSig);
            }
        } else {
            return Err(st("missing vote key"));
        }

        let mut last = p.last_mined;
        for (i, m) in b.mined.iter().enumerate() {
            let mid = m.id();
            if mindex_w(txn, &mid)?.is_none() {
                return Err(ChainError::MinedUnknown(i));
            }
            if m.header.parent != last {
                return Err(ChainError::MinedLink(i));
            }
            if m.header.timestamp > time.saturating_add(lp.max_mined_ahead_secs) {
                return Err(ChainError::MinedTime(i));
            }
            if m.header.height / lp.epoch_len > (p.mining_height / lp.epoch_len).saturating_add(1) {
                return Err(ChainError::MinedEpochs(i));
            }
            if !self.is_ancestor(txn, &m.header.anchor, &h.parent)? {
                return Err(ChainError::Anchor(i));
            }
            last = mid;
        }
        let mining_height = b.mined.last().map_or(p.mining_height, |m| m.header.height);
        let work = mindex_w(txn, &last)?.ok_or_else(|| st("mined block not indexed"))?.chainwork;

        let pay_bytes = b.payload_bytes();
        let (used_bytes, _) = self.window_used(txn, p)?;
        let bytes = used_bytes.checked_add(u64::try_from(pay_bytes).map_err(st)?).ok_or(ChainError::Window)?;
        if bytes > lp.window_bytes {
            return Err(ChainError::Window);
        }
        Ok(TIndexEntry {
            ledger_height: h.ledger_height,
            slot: h.slot,
            parent: h.parent,
            last_mined: last,
            mining_height,
            work,
            final_epochs: h.final_epochs,
            fees: 0,
            seat: seat.id,
            pay_bytes: u32::try_from(pay_bytes).map_err(st)?,
            gas: 0,
            seq: 0,
            status: Status::Valid,
        })
    }

    fn activate_in(&self, txn: &WriteTransaction, new_tip: &Hash48) -> Result<Activation, ChainError> {
        let mut branch = Vec::new();
        let mut cur = *new_tip;
        loop {
            let e = tindex_of(txn, &cur)?;
            if active_w(txn, e.ledger_height)? == Some(cur) {
                break;
            }
            branch.push(cur);
            cur = e.parent;
        }
        let fork = cur;
        let mut disconnected = 0;
        let mut t = tip_w(txn)?;
        while t != fork {
            t = self.disconnect(txn, &t)?;
            disconnected += 1;
        }
        for (pos, id) in branch.iter().enumerate().rev() {
            if let Err(err) = self.connect(txn, id) {
                return Ok(Activation::Failed { invalid: branch[..=pos].to_vec(), err });
            }
        }
        Ok(Activation::Done(disconnected))
    }

    fn advance_final(&self, txn: &WriteTransaction) -> Result<(), ChainError> {
        let tip = tindex_of(txn, &tip_w(txn)?)?;
        let depth_lh = match tip.mining_height.checked_sub(self.params.ledger.final_depth) {
            Some(t) => mactive_w(txn, t + 1)?.ok_or_else(|| st("mactive gap"))?.1 - 1,
            None => 0,
        };
        let new_lh = depth_lh.max(self.vote_final_height(txn, &tip)?);
        self.move_final(txn, new_lh)
    }

    fn move_final(&self, txn: &WriteTransaction, new_lh: u64) -> Result<(), ChainError> {
        let old_lh = tindex_of(txn, &meta_hash(txn, META_FINAL)?)?.ledger_height;
        if new_lh <= old_lh {
            return Ok(());
        }
        for lh in old_lh + 1..=new_lh {
            let id = active_w(txn, lh)?.ok_or_else(|| st("active chain gap"))?;
            del(txn, UNDO, id.as_bytes())?;
            del(txn, STATE_UNDO, id.as_bytes())?;
            del(txn, AUXUNDO, id.as_bytes())?;
            if let Some(old) = lh.checked_sub(FEE_SAMPLE_BLOCKS).filter(|h| *h > 0) {
                let old = active_w(txn, old)?.ok_or_else(|| st("active chain gap"))?;
                del(txn, BLOCKFEES, old.as_bytes())?;
            }
        }
        let id = active_w(txn, new_lh)?.ok_or_else(|| st("active chain gap"))?;
        // Prune orphaned side-chain subtrees strictly behind `new_lh - 2` (4s after finality) so finalized
        // side block payloads cannot accumulate on disk while keeping immediate post-finality lookups intact.
        let prune_from = old_lh.saturating_sub(2);
        let prune_to = new_lh.saturating_sub(2);
        let mut orphan_queue: Vec<(Hash48, Hash48)> = Vec::new();
        for lh in prune_from..prune_to {
            if let Some(anc) = active_w(txn, lh)? {
                let next_active = active_w(txn, lh + 1)?;
                for cid in children(txn, &anc)? {
                    if Some(cid) != next_active {
                        orphan_queue.push((anc, cid));
                    }
                }
            }
        }
        while let Some((parent_id, bid)) = orphan_queue.pop() {
            let mut key = [0u8; 96];
            key[..48].copy_from_slice(parent_id.as_bytes());
            key[48..].copy_from_slice(bid.as_bytes());
            txn.open_table(TCHILDREN).map_err(st)?.remove(key.as_slice()).map_err(st)?;
            for grand in children(txn, &bid)? {
                orphan_queue.push((bid, grand));
            }
            // Drop multi-MB block payloads and TCHILDREN edges (reclaiming disk and eliminating DFS stalls)
            // while keeping the compact TINDEX metadata so FinalConflict and historical vote lookups still work.
            del(txn, BLOCKS, bid.as_bytes())?;
        }
        set_meta(txn, META_FINAL, id.as_bytes())?;
        let final_mh = tindex_of(txn, &id)?.mining_height;
        self.prune(txn, final_mh)?;
        if let Ok(mut g) = self.side_caps.lock() {
            g.empty_side_by_key.retain(|_, v| {
                v.retain(|(lh, _)| *lh > new_lh);
                !v.is_empty()
            });
            g.linear_side_by_key.retain(|_, (lh, _, _, _)| *lh > new_lh);
            g.nonempty_side_by_key_mined.retain(|_, (lh, _)| *lh > new_lh);
            g.mined_per_parent_key.retain(|_, (mh, _)| *mh > final_mh);
            g.mined_per_height_key.retain(|(mh, _), _| *mh > final_mh);
            g.mined_per_parent.retain(|_, (mh, _)| *mh > final_mh);
            g.mined_per_height.retain(|mh, _| *mh > final_mh);
        }
        let lp = self.params.ledger;
        let keep = final_mh.saturating_sub(lp.final_depth) / lp.epoch_len;
        txn.open_table(FINALPROOFS).map_err(st)?.retain_in(..keep, |_, _| false).map_err(st)?;
        self.prune_checkpoints(txn, &id)
    }

    fn prune_checkpoints(&self, txn: &WriteTransaction, fin: &Hash48) -> Result<(), ChainError> {
        let mut cps = self.checkpoints.lock().map_err(st)?;
        let mut base = cps.base;
        let mut keep = std::collections::HashMap::new();
        for (b, s) in cps.map.drain() {
            if self.is_ancestor(txn, &b, fin)? {
                base = base.max(s);
            } else if self.is_ancestor(txn, fin, &b)? {
                keep.insert(b, s);
            }
        }
        cps.map = keep;
        cps.base = base;
        Ok(())
    }

    fn score(&self, txn: &WriteTransaction, id: &Hash48) -> Result<u64, ChainError> {
        let cps = self.checkpoints.lock().map_err(st)?;
        let mut best = cps.base;
        if cps.map.is_empty() {
            return Ok(best);
        }
        let mut cur = *id;
        let mut e = tindex_of(txn, &cur)?;
        while active_w(txn, e.ledger_height)? != Some(cur) {
            if let Some(&s) = cps.map.get(&cur) {
                best = best.max(s);
            }
            cur = e.parent;
            e = tindex_of(txn, &cur)?;
        }
        for (b, &s) in &cps.map {
            if s > best
                && let Some(be) = tindex_w(txn, b)?
                && be.ledger_height <= e.ledger_height
                && active_w(txn, be.ledger_height)? == Some(*b)
            {
                best = s;
            }
        }
        Ok(best)
    }

    fn rank(&self, txn: &WriteTransaction, id: &Hash48) -> Result<Rank, ChainError> {
        let e = tindex_of(txn, id)?;
        Ok((self.score(txn, id)?, e.work, e.ledger_height))
    }

    fn switch_to_best(&self, root: &Hash48, must: bool) -> Result<Option<usize>, ChainError> {
        loop {
            let txn = self.begin_write()?;
            if tindex_of(&txn, root)?.status != Status::Valid {
                txn.abort().map_err(st)?;
                return Ok(None);
            }
            let tip = tip_w(&txn)?;
            let mut best: Option<(Rank, std::cmp::Reverse<u64>, Hash48)> = None;
            let mut stack = vec![*root];
            while let Some(x) = stack.pop() {
                let mut kids = Vec::new();
                for k in children(&txn, &x)? {
                    if tindex_of(&txn, &k)?.status == Status::Valid {
                        kids.push(k);
                    }
                }
                if kids.is_empty() {
                    let cand = (self.rank(&txn, &x)?, std::cmp::Reverse(tindex_of(&txn, &x)?.seq), x);
                    if best.as_ref().is_none_or(|b| (cand.0, cand.1) > (b.0, b.1)) {
                        best = Some(cand);
                    }
                } else {
                    stack.extend(kids);
                }
            }
            let Some((rank, _, leaf)) = best else {
                txn.abort().map_err(st)?;
                return Ok(None);
            };
            let switch = leaf != tip && ((must && !self.is_ancestor(&txn, root, &tip)?) || rank > self.rank(&txn, &tip)?);
            if !switch {
                txn.abort().map_err(st)?;
                return Ok(None);
            }
            match self.activate_in(&txn, &leaf)? {
                Activation::Done(disconnected) => {
                    self.advance_final(&txn)?;
                    txn.commit().map_err(st)?;
                    return Ok(Some(disconnected));
                }
                Activation::Failed { invalid, .. } => {
                    txn.abort().map_err(st)?;
                    let txn = self.begin_write()?;
                    mark_invalid_in(&txn, &invalid)?;
                    txn.commit().map_err(st)?;
                    if let Ok(mut cps) = self.checkpoints.lock() {
                        for id in &invalid {
                            cps.map.remove(id);
                        }
                    }
                }
            }
        }
    }

    pub fn justify(&self, id: &Hash48, slot: u64) -> Result<Option<usize>, ChainError> {
        {
            let txn = self.begin_write()?;
            let ok = tindex_w(&txn, id)?.is_some_and(|e| e.status == Status::Valid) && self.is_ancestor(&txn, &meta_hash(&txn, META_FINAL)?, id)?;
            txn.abort().map_err(st)?;
            if !ok {
                return Ok(None);
            }
            let mut cps = self.checkpoints.lock().map_err(st)?;
            let s = cps.map.entry(*id).or_insert(slot);
            *s = (*s).max(slot);
            if cps.map.len() > CHECKPOINTS_CAP
                && let Some((&low, _)) = cps.map.iter().min_by_key(|(_, s)| **s)
            {
                cps.map.remove(&low);
            }
        }
        self.switch_to_best(id, false)
    }

    pub fn finalize(&self, id: &Hash48) -> Result<FinalizeOutcome, ChainError> {
        let mut disconnected = 0;
        for _ in 0..2 {
            let txn = self.begin_write()?;
            let e = tindex_w(&txn, id)?.ok_or(ChainError::UnknownBlock)?;
            let fin = meta_hash(&txn, META_FINAL)?;
            if self.is_ancestor(&txn, id, &fin)? {
                txn.abort().map_err(st)?;
                return Ok(FinalizeOutcome::AlreadyFinal);
            }
            if e.status == Status::Invalid || !self.is_ancestor(&txn, &fin, id)? {
                return Err(ChainError::FinalConflict);
            }
            if self.is_ancestor(&txn, id, &tip_w(&txn)?)? {
                self.move_final(&txn, e.ledger_height)?;
                txn.commit().map_err(st)?;
                return Ok(FinalizeOutcome::Advanced { disconnected });
            }
            txn.abort().map_err(st)?;
            disconnected = self.switch_to_best(id, true)?.unwrap_or(0);
        }
        Err(ChainError::FinalConflict)
    }

    pub fn reaches_depth(&self, id: &Hash48, depth: u64) -> Result<bool, ChainError> {
        let txn = self.begin_write()?;
        let root = tindex_w(&txn, id)?.ok_or(ChainError::UnknownBlock)?;
        if root.status != Status::Valid {
            txn.abort().map_err(st)?;
            return Ok(false);
        }
        let need = root.mining_height.saturating_add(depth);
        let mut stack = vec![*id];
        let mut found = false;
        while let Some(x) = stack.pop() {
            let e = tindex_of(&txn, &x)?;
            if e.status != Status::Valid {
                continue;
            }
            if e.mining_height >= need {
                found = true;
                break;
            }
            stack.extend(children(&txn, &x)?);
        }
        txn.abort().map_err(st)?;
        Ok(found)
    }

    pub fn is_descendant(&self, anc: &Hash48, desc: &Hash48) -> Result<bool, ChainError> {
        let txn = self.begin_write()?;
        let r = tindex_w(&txn, desc)?.is_some() && self.is_ancestor(&txn, anc, desc)?;
        txn.abort().map_err(st)?;
        Ok(r)
    }

    pub fn final_proof(&self, epoch: u64) -> Result<Option<FinalProof>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let t = txn.open_table(FINALPROOFS).map_err(st)?;
        let Some(v) = t.get(epoch).map_err(st)? else {
            return Ok(None);
        };
        Ok(Some(FinalProof::read(&mut bombyx_tx::codec::Reader::new(v.value()))?))
    }

    pub fn store_final_proof(&self, proof: &FinalProof) -> Result<bool, ChainError> {
        let txn = self.begin_write()?;
        let l = &proof.link;
        let fin = tindex_of(&txn, &meta_hash(&txn, META_FINAL)?)?;
        let ok = l.source == l.target
            && self.end_block(&txn, l.epoch)?.is_some_and(|(id, e)| id == l.source && e.ledger_height <= fin.ledger_height)
            && txn.open_table(FINALPROOFS).map_err(st)?.get(l.epoch).map_err(st)?.is_none();
        if !ok {
            txn.abort().map_err(st)?;
            return Ok(false);
        }
        txn.open_table(FINALPROOFS).map_err(st)?.insert(l.epoch, proof.encode().as_slice()).map_err(st)?;
        txn.commit().map_err(st)?;
        Ok(true)
    }

    pub fn conflict(&self) -> Result<Option<Vec<u8>>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let t = txn.open_table(META).map_err(st)?;
        Ok(t.get(META_CONFLICT).map_err(st)?.map(|g| g.value().to_vec()))
    }

    pub fn record_conflict(&self, evidence: &[u8]) -> Result<bool, ChainError> {
        let txn = self.begin_write()?;
        if txn.open_table(META).map_err(st)?.get(META_CONFLICT).map_err(st)?.is_some() {
            txn.abort().map_err(st)?;
            return Ok(false);
        }
        set_meta(&txn, META_CONFLICT, evidence)?;
        txn.commit().map_err(st)?;
        Ok(true)
    }

    pub fn clear_conflict(&self) -> Result<(), ChainError> {
        let txn = self.begin_write()?;
        txn.open_table(META).map_err(st)?.remove(META_CONFLICT).map_err(st)?;
        txn.commit().map_err(st)
    }

    fn check_signed_inputs(
        &self,
        ti: usize,
        tx: &Transaction,
        spent: &[TxOut],
        known: &[Hash48],
        registered: &Registered<'_>,
    ) -> Result<Signed, ChainError> {
        let inputs = tx.signed_inputs();
        let mut out = Signed { sighashes: Vec::with_capacity(inputs.len()), policies: Vec::with_capacity(inputs.len()), fresh: Vec::new() };
        for (ii, inp) in inputs.iter().enumerate() {
            let owner = spent[ii].lock.signer().ok_or(ChainError::LockedInput { tx: ti, input: ii })?;
            let seen = match out.fresh.iter().find(|(a, _)| *a == owner) {
                Some((_, p)) => Some(p.clone()),
                None => registered(&owner)?,
            };
            let policy = match (&inp.witness.policy, seen) {
                (Some(p), None) => {
                    if p.address() != owner {
                        return Err(ChainError::AddressMismatch { tx: ti, input: ii });
                    }
                    out.fresh.push((owner, p.clone()));
                    p.clone()
                }
                (None, Some(p)) => p,
                _ => return Err(ChainError::WitnessForm { tx: ti, input: ii }),
            };
            let m = sighash(&self.params.chain_id, tx, spent, ii).map_err(st)?;
            if known.get(ii) != Some(&m) && policy.authorizes_spend(&m, &inp.witness.sigs) != Ok(true) {
                return Err(ChainError::BadSignature { tx: ti, input: ii });
            }
            out.sighashes.push(m);
            out.policies.push(policy);
        }
        Ok(out)
    }

    pub fn policy(&self, addr: &Address) -> Result<Option<(SpendPolicy, u64)>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        rget(&txn, POLICIES, addr.0.as_bytes())?.map(|v| store::decode_policy(&v).map_err(st)).transpose()
    }

    pub fn canonicalize(&self, txs: &mut [Transaction]) -> Result<(), ChainError> {
        let registered = self.tip_registered()?;
        bombyx_tx::canonicalize(txs, |a| registered(a).map(|p| p.is_some()))
    }

    fn tip_registered(&self) -> Result<impl Fn(&Address) -> Result<Option<SpendPolicy>, ChainError>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        Ok(move |a: &Address| -> Result<Option<SpendPolicy>, ChainError> {
            rget(&txn, POLICIES, a.0.as_bytes())?.map(|v| store::decode_policy(&v).map(|(p, _)| p).map_err(st)).transpose()
        })
    }

    pub fn check_tx(&self, ti: usize, tx: &Transaction, spent: &[UtxoEntry], height: u64) -> Result<Amount, ChainError> {
        self.check_tx_inner(ti, tx, spent, height, &[], &self.tip_registered()?).map(|(fee, _)| fee)
    }

    pub fn check_tx_memo(
        &self,
        ti: usize,
        tx: &Transaction,
        spent: &[UtxoEntry],
        height: u64,
        memo: Option<&SigMemo>,
    ) -> Result<(Amount, SigMemo), ChainError> {
        let wtxid = tx.wtxid();
        let known = memo.filter(|m| m.wtxid == wtxid).map_or(&[][..], |m| &m.sighashes[..]);
        let (fee, signed) = self.check_tx_inner(ti, tx, spent, height, known, &self.tip_registered()?)?;
        Ok((fee, SigMemo { wtxid, sighashes: signed.sighashes }))
    }

    fn check_tx_inner(
        &self,
        ti: usize,
        tx: &Transaction,
        spent: &[UtxoEntry],
        height: u64,
        known: &[Hash48],
        registered: &Registered<'_>,
    ) -> Result<(Amount, Signed), ChainError> {
        if spent.len() != tx.spent_outpoints().len() {
            return Err(st("spent entries do not match inputs"));
        }
        if spent.iter().any(|e| e.coinbase && height.saturating_sub(e.height) < self.params.coinbase_maturity) {
            return Err(ChainError::Immature { tx: ti });
        }
        if spent.iter().any(|e| e.out.lock.unlock_height().is_some_and(|u| height < u)) {
            return Err(ChainError::Locked { tx: ti });
        }
        let all: Vec<TxOut> = spent.iter().map(|e| e.out.clone()).collect();
        let in_sum = Amount::sum(all.iter().map(|o| o.value))?;
        let out_sum = Amount::sum(tx.outputs().iter().map(|o| o.value))?;
        let fee = in_sum.checked_sub(out_sum).map_err(|_| ChainError::InsufficientInputs { tx: ti })?;
        let order_err = |err| ChainError::Order { tx: ti, err };
        match tx {
            Transaction::Transfer { .. } => {
                let sigs = self.check_signed_inputs(ti, tx, &all, known, registered)?;
                if creates_order_outputs(tx) {
                    let policies: Vec<Option<&SpendPolicy>> = sigs.policies.iter().map(Some).collect();
                    check_open_with(tx, &all, &policies).map_err(order_err)?;
                }
                Ok((fee, sigs))
            }
            Transaction::Order { bond_in, .. } => {
                let n_locked = 1 + usize::from(bond_in.is_some());
                let sigs = self.check_signed_inputs(ti, tx, &all[n_locked..], known, registered)?;
                let bond = bond_in.map(|_| &all[1]);
                let ctx = OrderContext { chain: &self.params.chain_id, dev_fund: self.params.dev_fund, height };
                let required = check_action(&ctx, tx, &all[0], bond).map_err(order_err)?;
                if fee < required {
                    return Err(ChainError::FeeTooLow { tx: ti });
                }
                Ok((fee, sigs))
            }
            Transaction::Deploy { code, salt, .. } => {
                if tx.block_gas() > self.params.max_block_gas {
                    return Err(ChainError::Window);
                }
                if salt.is_some_and(|s| all.first().and_then(|o| o.lock.signer()) != Some(s.authority)) {
                    return Err(ChainError::SaltAuthority { tx: ti });
                }
                let deposit = Amount::from_atoms(bombyx_vm::deploy_deposit(code.len()))?;
                let fee = fee.checked_sub(deposit).map_err(|_| ChainError::InsufficientInputs { tx: ti })?;
                let min = bombyx_tx::contract::deploy_gas(code.len()).saturating_mul(bombyx_tx::contract::MIN_GAS_PRICE);
                if fee.atoms() < min {
                    return Err(ChainError::FeeTooLow { tx: ti });
                }
                let sigs = self.check_signed_inputs(ti, tx, &all, known, registered)?;
                bombyx_vm::validate_code(code).map_err(|e| ChainError::BadCode { tx: ti, err: e.to_string() })?;
                Ok((fee, sigs))
            }
            Transaction::Call { call, .. } => {
                if tx.block_gas() > self.params.max_block_gas {
                    return Err(ChainError::Window);
                }
                let fee = fee.checked_sub(call.deposit_amount()).map_err(|_| ChainError::InsufficientInputs { tx: ti })?;
                if call.min_fee().is_none_or(|m| fee.atoms() < m) {
                    return Err(ChainError::FeeTooLow { tx: ti });
                }
                let sigs = self.check_signed_inputs(ti, tx, &all, known, registered)?;
                Ok((fee, sigs))
            }
            Transaction::Coinbase { .. } => Err(st("coinbase is not checked here")),
        }
    }


    fn execute(&self, txn: &WriteTransaction, header: &TBlockHeader, mined: &[MEntry], txs: &[Transaction], aux: &Aux, p: &TIndexEntry) -> Result<Applied, ChainError> {
        let lh = header.ledger_height;
        let mh = mined.last().map_or(p.mining_height, |m| m.header.height);
        let env = bombyx_vm::Env { height: lh, mining_height: mh, time: self.slot_time(header.slot)? };
        let mut fees = Amount::ZERO;
        let mut undo: Vec<(OutPoint, UtxoEntry)> = Vec::new();
        let mut receipts = Vec::new();
        let mut tx_fees = Vec::with_capacity(txs.len());
        let mut ov = Overlay::new(txn);
        let (_, window_gas) = self.window_used(txn, p)?;
        let room = self.params.max_block_gas.checked_sub(window_gas).ok_or(ChainError::Window)?;
        let mut gas = 0u64;

        for (pos, m) in mined.iter().enumerate() {
            let txid = m.coinbase.txid();
            addrtx_put(txn, &pay_addrs([], m.coinbase.outputs()), lh, pos, &txid)?;
            txloc_put(txn, &txid, lh, pos)?;
            txn.open_table(MACTIVE).map_err(st)?.insert(m.header.height, store::encode_mactive(&m.id(), lh).as_slice()).map_err(st)?;
        }
        let mut aux_undo = AuxUndo::default();
        self.record_aux(txn, header, aux, p, mh, &mut aux_undo)?;
        let summary = self.epoch_summary(txn, header, p, mh)?;
        self.settle(txn, p, mh, &Own { ledger_height: lh, summary: summary.as_ref() }, &mut aux_undo)?;
        for (i, tx) in txs.iter().enumerate() {
            let pos = mined.len() + i;
            let mut entries = Vec::new();
            for op in tx.spent_outpoints() {
                let e = utxo_del(txn, &op)?.ok_or(ChainError::MissingInput { tx: pos, input: op })?;
                entries.push(e.clone());
                undo.push((op, e));
            }
            let registered = |a: &Address| -> Result<Option<SpendPolicy>, ChainError> {
                get(txn, POLICIES, a.0.as_bytes())?.map(|v| store::decode_policy(&v).map(|(p, _)| p).map_err(st)).transpose()
            };
            let (fee, signed) = self.check_tx_inner(pos, tx, &entries, mh, &[], &registered)?;
            for (a, p) in &signed.fresh {
                put(txn, POLICIES, a.0.as_bytes(), &store::encode_policy(lh, p))?;
            }
            fees = fees.checked_add(fee)?;
            if let Some(byte_fee) = byte_fee(tx, fee) {
                tx_fees.push(FeeSample { byte_fee, size: u32::try_from(tx.encode().len()).map_err(st)? });
            }
            let mut outs: Vec<TxOut> = tx.outputs().to_vec();
            if matches!(tx, Transaction::Deploy { .. } | Transaction::Call { .. }) {
                if tx.block_gas() > room - gas {
                    return Err(ChainError::Window);
                }
                let (r, fee_refund) = contract::run(&mut ov, pos, tx, &entries, env)?;
                fees = fees.checked_sub(Amount::from_atoms(fee_refund)?)?;
                let used = match tx {
                    Transaction::Call { .. } => r.gas_used,
                    _ => tx.block_gas(),
                };
                gas = gas.checked_add(used).filter(|f| *f <= room).ok_or(ChainError::Window)?;
                outs.extend(r.appended.iter().cloned());
                receipts.push(r);
            }
            let txid = tx.txid();
            addrtx_put(txn, &pay_addrs(entries.iter().map(|e| &e.out), &outs), lh, pos, &txid)?;
            txloc_put(txn, &txid, lh, pos)?;
            for (k, o) in outs.into_iter().enumerate() {
                let op = OutPoint { txid, index: u16::try_from(k).map_err(st)? };
                if get(txn, UTXO, &outpoint_key(&op))?.is_some() {
                    return Err(ChainError::DuplicateOutput { tx: pos });
                }
                utxo_put(txn, &op, &UtxoEntry { out: o, height: mh, coinbase: false })?;
            }
        }
        let (root, state_undo) = state::apply(txn, &ov.into_changes())?;
        Ok(Applied { fees, gas, undo, root, state_undo, receipts, tx_fees, aux_undo, summary })
    }

    fn connect(&self, txn: &WriteTransaction, id: &Hash48) -> Result<(), ChainError> {
        let b = load_tblock(txn, id)?;
        let mut e = tindex_of(txn, id)?;
        let p = tindex_of(txn, &e.parent)?;
        let expected = self.expected_final_epochs(txn, &b.header, &b.aux, &p, e.mining_height)?;
        if b.header.final_epochs != expected {
            return Err(ChainError::FinalEpochs { got: b.header.final_epochs, expected });
        }
        let a = self.execute(txn, &b.header, &b.mined, &b.txs, &b.aux, &p)?;
        if a.root != b.header.state_root {
            return Err(ChainError::StateRoot);
        }
        e.fees = a.fees.atoms();
        e.gas = a.gas;
        put(txn, TINDEX, id.as_bytes(), &e.encode())?;
        self.add_seat_fees(txn, &e.seat, e.fees, true)?;
        if let Some(sm) = &a.summary {
            put(txn, EPOCHS, id.as_bytes(), &sm.encode())?;
        }
        put(txn, AUXUNDO, id.as_bytes(), &a.aux_undo.encode())?;
        if let Some(proof) = &b.aux.final_proof {
            txn.open_table(FINALPROOFS).map_err(st)?.insert(proof.link.epoch, proof.encode().as_slice()).map_err(st)?;
        }
        put(txn, UNDO, id.as_bytes(), &store::encode_undo(&a.undo))?;
        put(txn, STATE_UNDO, id.as_bytes(), &store::encode_state_undo(&a.state_undo))?;
        put(txn, RECEIPTS, id.as_bytes(), &store::encode_receipts(&a.receipts))?;
        put(txn, BLOCKFEES, id.as_bytes(), &store::encode_block_fees(&a.tx_fees))?;
        txn.open_table(ACTIVE).map_err(st)?.insert(e.ledger_height, id.as_bytes().as_slice()).map_err(st)?;
        set_meta(txn, META_TIP, id.as_bytes())
    }

    fn disconnect(&self, txn: &WriteTransaction, id: &Hash48) -> Result<Hash48, ChainError> {
        let b = load_tblock(txn, id)?;
        let e = tindex_of(txn, id)?;
        let lh = e.ledger_height;
        self.add_seat_fees(txn, &e.seat, e.fees, false)?;
        let raw = get(txn, UNDO, id.as_bytes())?.ok_or_else(|| st("missing undo"))?;
        let mut undo = store::decode_undo(&raw).map_err(st)?;
        let raw = get(txn, RECEIPTS, id.as_bytes())?.ok_or_else(|| st("missing receipts"))?;
        let appended: std::collections::HashMap<usize, usize> = store::decode_receipts(&raw)
            .map_err(st)?
            .iter()
            .map(|r| Ok((usize::try_from(r.tx).map_err(st)?, r.appended.len())))
            .collect::<Result<_, ChainError>>()?;
        let all: Vec<&Transaction> = ledger_txs(&b).collect();
        for p in all.iter().flat_map(|tx| tx.signed_inputs()).filter_map(|i| i.witness.policy.as_ref()) {
            let raw = del(txn, POLICIES, p.address().0.as_bytes())?.ok_or_else(|| st("disconnect: policy missing"))?;
            if store::decode_policy(&raw).map_err(st)?.1 != lh {
                return Err(st("disconnect: policy registered at another height"));
            }
        }
        for (pos, tx) in all.iter().enumerate().rev() {
            let txid = tx.txid();
            let n = tx.outputs().len() + appended.get(&pos).copied().unwrap_or(0);
            let mut touched = Vec::with_capacity(n);
            if tx.is_coinbase() {
                touched.extend(tx.outputs().iter().cloned());
            } else {
                for k in 0..n {
                    let op = OutPoint { txid, index: u16::try_from(k).map_err(st)? };
                    touched.push(utxo_del(txn, &op)?.ok_or_else(|| st("disconnect: output missing"))?.out);
                }
                for _ in tx.spent_outpoints() {
                    let (op, e) = undo.pop().ok_or_else(|| st("undo underflow"))?;
                    utxo_put(txn, &op, &e)?;
                    touched.push(e.out);
                }
            }

            let mut t = txn.open_table(ADDRTX).map_err(st)?;
            for a in pay_addrs(&touched, []) {
                let k = addrtx_key(&a, lh, u32::try_from(pos).map_err(st)?);
                t.remove(k.as_slice()).map_err(st)?.ok_or_else(|| st("disconnect: addrtx missing"))?;
            }
            drop(t);
            del(txn, TXLOC, txid.as_bytes())?.ok_or_else(|| st("disconnect: txloc missing"))?;
        }
        if !undo.is_empty() {
            return Err(st("undo not fully consumed"));
        }
        self.revert_aux(txn, id)?;
        {
            let mut t = txn.open_table(MACTIVE).map_err(st)?;
            for m in &b.mined {
                t.remove(m.header.height).map_err(st)?.ok_or_else(|| st("disconnect: mactive missing"))?;
            }
        }
        let raw = get(txn, STATE_UNDO, id.as_bytes())?.ok_or_else(|| st("missing state undo"))?;
        let root = state::revert(txn, &store::decode_state_undo(&raw).map_err(st)?)?;
        if root != self.header_w(txn, &e.parent)?.state_root {
            return Err(st("state undo did not restore parent state root"));
        }
        del(txn, UNDO, id.as_bytes())?;
        del(txn, STATE_UNDO, id.as_bytes())?;
        del(txn, RECEIPTS, id.as_bytes())?;
        del(txn, BLOCKFEES, id.as_bytes())?;
        txn.open_table(ACTIVE).map_err(st)?.remove(lh).map_err(st)?;
        set_meta(txn, META_TIP, e.parent.as_bytes())?;
        Ok(e.parent)
    }

    fn header_w(&self, txn: &WriteTransaction, id: &Hash48) -> Result<TBlockHeader, ChainError> {
        if *id == self.genesis {
            return Ok(genesis_tblock(&self.params));
        }
        let b = get(txn, BLOCKS, id.as_bytes())?.ok_or_else(|| st("missing tblock"))?;
        TBlockHeader::read(&mut bombyx_tx::codec::Reader::new(&b)).map_err(st)
    }

    pub fn mined_template(&self, anchor: &Hash48, parent: &Hash48, payee: Address, vote_key: Hash48, timestamp: u64) -> Result<(Header, Transaction), ChainError> {
        let txn = self.begin_write()?;
        let parent_id = *parent;
        let parent = mindex_w(&txn, parent)?.ok_or(ChainError::UnknownParent)?;
        let mtp = self.median_time_past(&txn, &parent)?;
        txn.abort().map_err(st)?;
        let height = parent.height + 1;
        let coinbase = Transaction::Coinbase { height, outputs: vec![TxOut::pay(block_reward(height), payee)] };
        let header = Header {
            version: bombyx_consensus::HEADER_V3,
            chain_id: self.params.chain_id,
            height,
            parent: parent_id,
            anchor: *anchor,
            tx_root: tx_root(std::slice::from_ref(&coinbase)),
            state_root: Hash48::ZERO,
            vote_key,
            timestamp: timestamp.max(mtp + 1),
            target: self.next_target_for(&parent)?,
            kernel_profile_id: self.params.kernel_profile_id,
            statement_commitment: Hash48::ZERO,
        };
        Ok((header, coinbase))
    }

    pub fn tblock_template(&self, leader_key: Hash48, slot: u64, mined: Vec<MEntry>, txs: Vec<Transaction>, aux: Aux) -> Result<TBlockTemplate, ChainError> {
        let txn = self.begin_write()?;
        let tip_id = tip_w(&txn)?;
        let p = tindex_of(&txn, &tip_id)?;
        let mh = mined.last().map_or(p.mining_height, |m| m.header.height);
        let mut header = TBlockHeader {
            version: bombyx_consensus::TBLOCK_V1,
            chain_id: self.params.chain_id,
            slot,
            ledger_height: p.ledger_height + 1,
            parent: tip_id,
            mined_root: mined_root(&mined),
            tx_root: tx_root(&txs),
            state_root: Hash48::ZERO,
            leader_key,
            final_epochs: 0,
            aux_root: aux.root(),
        };
        let applied = self.expected_final_epochs(&txn, &header, &aux, &p, mh).and_then(|fe| {
            header.final_epochs = fe;
            self.execute(&txn, &header, &mined, &txs, &aux, &p)
        });
        txn.abort().map_err(st)?;
        header.state_root = applied?.root;
        Ok(TBlockTemplate { header, mined, txs, aux })
    }

}
