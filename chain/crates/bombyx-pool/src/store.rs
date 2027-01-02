use std::path::Path;

use bombyx_crypto::Address;
use bombyx_primitives::{Amount, Hash32, Hash48, ID_LEN, U256};
use bombyx_wallet::Result;
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};

use crate::ledger::{Split, pplns};

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const SHARES: TableDefinition<u64, &[u8]> = TableDefinition::new("shares");
const SEEN: TableDefinition<&[u8], u64> = TableDefinition::new("seen");
const MINERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("miners");
const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
const CREDITS: TableDefinition<&[u8], u64> = TableDefinition::new("credits");
const MATURED: TableDefinition<&[u8], u64> = TableDefinition::new("matured");
const COMMITTED: TableDefinition<&[u8], u64> = TableDefinition::new("committed");
const PAYOUTS: TableDefinition<u64, &[u8]> = TableDefinition::new("payouts");
const RECENT: TableDefinition<&[u8], &[u8]> = TableDefinition::new("recent");

const OPEN: TableDefinition<u64, ()> = TableDefinition::new("open_payouts");
const SCHEMA: u64 = 5;
pub const HASHRATE_WINDOW_SECS: u64 = 900;
pub const HASHRATE_MIN_SPAN_SECS: u64 = 60;
pub const MAX_PAYOUT_ENTRIES: usize = 4096;

const V1: u8 = 1;
const V2: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct WorkerName {
    len: u8,
    buf: [u8; WorkerName::MAX],
}

impl WorkerName {
    pub const MAX: usize = 32;

    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        let b = s.as_bytes();
        if b.len() > Self::MAX {
            return Err(format!("worker name longer than {} bytes", Self::MAX));
        }
        if !b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')) {
            return Err("worker name may only contain A-Z a-z 0-9 . _ -".into());
        }
        let mut buf = [0u8; Self::MAX];
        buf[..b.len()].copy_from_slice(b);
        Ok(Self { len: u8::try_from(b.len()).map_err(|_| "worker name too long".to_string())?, buf })
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..usize::from(self.len)]).unwrap_or("")
    }

    fn write(&self, v: &mut Vec<u8>) {
        v.push(self.len);
        v.extend_from_slice(&self.buf[..usize::from(self.len)]);
    }

    fn read(b: &[u8], at: usize) -> Result<(Self, usize)> {
        let n = usize::from(*b.get(at).ok_or_else(corrupt)?);
        let raw = b.get(at + 1..at + 1 + n).ok_or_else(corrupt)?;
        let name = std::str::from_utf8(raw).map_err(|_| corrupt()).and_then(|s| Self::parse(s).map_err(|_| corrupt()))?;
        Ok((name, 1 + n))
    }
}

impl std::fmt::Debug for WorkerName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

fn se(e: impl std::fmt::Display) -> String {
    format!("pool store: {e}")
}

fn corrupt() -> String {
    "pool store: corrupt record".into()
}

fn u64_at(b: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(b.get(at..at + 8).ok_or_else(corrupt)?.try_into().map_err(|_| corrupt())?))
}
fn hash_at(b: &[u8], at: usize) -> Result<Hash48> {
    Ok(Hash48(b.get(at..at + 48).ok_or_else(corrupt)?.try_into().map_err(|_| corrupt())?))
}
fn addr_at(b: &[u8], at: usize) -> Result<Address> {
    Ok(Address(Hash32(b.get(at..at + ID_LEN).ok_or_else(corrupt)?.try_into().map_err(|_| corrupt())?)))
}
fn u256_at(b: &[u8], at: usize) -> Result<U256> {
    Ok(U256::from_big_endian(b.get(at..at + 32).ok_or_else(corrupt)?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub miner: Address,
    pub work: U256,
    pub time: u64,
    pub height: u64,
    pub worker: WorkerName,
}

impl Share {
    const FIXED: usize = 1 + ID_LEN + 32 + 8 + 8;
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(Self::FIXED + 1 + WorkerName::MAX);
        v.push(V2);
        v.extend_from_slice(self.miner.0.as_bytes());
        v.extend_from_slice(&self.work.to_big_endian());
        v.extend_from_slice(&self.time.to_le_bytes());
        v.extend_from_slice(&self.height.to_le_bytes());
        self.worker.write(&mut v);
        v
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let worker = match b.first() {
            Some(&V2) if b.len() > Self::FIXED => {
                let (w, n) = WorkerName::read(b, Self::FIXED)?;
                if Self::FIXED + n != b.len() {
                    return Err(corrupt());
                }
                w
            }
            _ => return Err(corrupt()),
        };
        Ok(Self { miner: addr_at(b, 1)?, work: u256_at(b, 33)?, time: u64_at(b, 65)?, height: u64_at(b, 73)?, worker })
    }
}

fn recent_key(miner: &Address, seq: u64) -> [u8; ID_LEN + 8] {
    let mut k = [0u8; ID_LEN + 8];
    k[..ID_LEN].copy_from_slice(miner.0.as_bytes());
    k[ID_LEN..].copy_from_slice(&seq.to_be_bytes());
    k
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerRate {
    pub worker: WorkerName,
    pub shares: u64,
    pub work: U256,
    pub rate: U256,
    pub last_share: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hashrate {
    pub window_secs: u64,
    pub shares: u64,
    pub work: U256,
    pub rate: U256,
    pub workers: Vec<WorkerRate>,
}

fn rate_of(work: U256, first: u64, now: u64) -> U256 {
    let span = now.saturating_sub(first).clamp(HASHRATE_MIN_SPAN_SECS, HASHRATE_WINDOW_SECS);
    work / U256::from(span)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockStatus {
    Pending = 0,
    Matured = 1,
    Orphaned = 2,
    Burned = 3,
}

impl BlockStatus {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            0 => Self::Pending,
            1 => Self::Matured,
            2 => Self::Orphaned,
            3 => Self::Burned,
            _ => return Err(corrupt()),
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Matured => "matured",
            Self::Orphaned => "orphaned",
            Self::Burned => "burned",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRecord {
    pub id: Hash48,
    pub height: u64,
    pub coinbase: Amount,
    pub seq: u64,
    pub time: u64,
    pub finder: Address,
    pub pool: Amount,
    pub status: BlockStatus,
}

impl BlockRecord {
    const LEN: usize = 1 + 48 + 8 + 8 + 8 + 8 + ID_LEN + 8 + 1;
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(Self::LEN);
        v.push(V1);
        v.extend_from_slice(self.id.as_bytes());
        for x in [self.height, self.coinbase.atoms(), self.seq, self.time] {
            v.extend_from_slice(&x.to_le_bytes());
        }
        v.extend_from_slice(self.finder.0.as_bytes());
        v.extend_from_slice(&self.pool.atoms().to_le_bytes());
        v.push(self.status as u8);
        v
    }
    fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != Self::LEN || b[0] != V1 {
            return Err(corrupt());
        }
        let amt = |at| Amount::from_atoms(u64_at(b, at)?).map_err(|_| corrupt());
        Ok(Self {
            id: hash_at(b, 1)?,
            height: u64_at(b, 49)?,
            coinbase: amt(57)?,
            seq: u64_at(b, 65)?,
            time: u64_at(b, 73)?,
            finder: addr_at(b, 81)?,
            pool: amt(113)?,
            status: BlockStatus::from_u8(b[121])?,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MinerStats {
    pub shares: u64,
    pub work: U256,
    pub pending: Amount,
    pub matured: Amount,
    pub orphaned: Amount,
    pub paid: Amount,
    pub in_flight: Amount,
    pub owed: Amount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayoutStatus {
    Prepared = 0,
    Broadcast = 1,
    Confirmed = 2,
    Dropped = 3,
    Aborted = 4,
}

impl PayoutStatus {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            0 => Self::Prepared,
            1 => Self::Broadcast,
            2 => Self::Confirmed,
            3 => Self::Dropped,
            4 => Self::Aborted,
            _ => return Err(corrupt()),
        })
    }
    pub fn is_final(self) -> bool {
        matches!(self, Self::Confirmed | Self::Dropped | Self::Aborted)
    }
    pub fn releases(self) -> bool {
        matches!(self, Self::Dropped | Self::Aborted)
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Broadcast => "broadcast",
            Self::Confirmed => "confirmed",
            Self::Dropped => "dropped",
            Self::Aborted => "aborted",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payout {
    pub id: u64,
    pub status: PayoutStatus,
    pub created: u64,
    pub scan_from: u64,
    pub fee: Amount,
    pub txid: Hash48,
    pub seen_height: u64,
    pub conflict_since: u64,
    pub entries: Vec<(Address, Amount)>,
    pub raw: Vec<u8>,
}

impl Payout {
    pub(crate) fn transaction(&self) -> Result<bombyx_tx::Transaction> {
        let tx = bombyx_tx::Transaction::decode(&self.raw).map_err(|e| format!("payout {}: stored tx: {e}", self.id))?;
        if tx.txid() != self.txid || tx.signed_inputs().is_empty() {
            return Err(corrupt());
        }
        Ok(tx)
    }

    pub fn total(&self) -> Result<Amount> {
        self.entries.iter().try_fold(Amount::ZERO, |a, (_, v)| a.checked_add(*v).map_err(|e| e.to_string()))
    }
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + 1 + 8 * 6 + 48 + 4 + self.entries.len() * (ID_LEN + 8) + 4 + self.raw.len());
        v.push(V1);
        v.push(self.status as u8);
        for x in [self.id, self.created, self.scan_from, self.fee.atoms(), self.seen_height, self.conflict_since] {
            v.extend_from_slice(&x.to_le_bytes());
        }
        v.extend_from_slice(self.txid.as_bytes());
        v.extend_from_slice(&u32::try_from(self.entries.len()).unwrap_or(u32::MAX).to_le_bytes());
        for (a, x) in &self.entries {
            v.extend_from_slice(a.0.as_bytes());
            v.extend_from_slice(&x.atoms().to_le_bytes());
        }
        v.extend_from_slice(&u32::try_from(self.raw.len()).unwrap_or(u32::MAX).to_le_bytes());
        v.extend_from_slice(&self.raw);
        v
    }
    fn decode(b: &[u8]) -> Result<Self> {
        if b.first() != Some(&V1) {
            return Err(corrupt());
        }
        let status = PayoutStatus::from_u8(*b.get(1).ok_or_else(corrupt)?)?;
        let amt = |x: u64| Amount::from_atoms(x).map_err(|_| corrupt());
        let mut at = 2;
        let mut next = || -> Result<u64> {
            let x = u64_at(b, at)?;
            at += 8;
            Ok(x)
        };
        let (id, created, scan_from, fee, seen_height, conflict_since) = (next()?, next()?, next()?, amt(next()?)?, next()?, next()?);
        let txid = hash_at(b, at)?;
        at += 48;
        let u32_at = |at: usize| -> Result<usize> {
            Ok(u32::from_le_bytes(b.get(at..at + 4).ok_or_else(corrupt)?.try_into().map_err(|_| corrupt())?) as usize)
        };
        let n = u32_at(at)?;
        at += 4;
        if n == 0 || n > MAX_PAYOUT_ENTRIES {
            return Err(corrupt());
        }
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            entries.push((addr_at(b, at)?, amt(u64_at(b, at + ID_LEN)?)?));
            at += ID_LEN + 8;
        }
        let len = u32_at(at)?;
        at += 4;
        let raw = b.get(at..).ok_or_else(corrupt)?;
        if raw.len() != len || len > bombyx_tx::tx::MAX_TX_BYTES {
            return Err(corrupt());
        }
        Ok(Self { id, status, created, scan_from, fee, txid, seen_height, conflict_since, entries, raw: raw.to_vec() })
    }
    fn decode_meta(b: &[u8]) -> Result<Self> {
        if b.first() != Some(&V1) {
            return Err(corrupt());
        }
        let status = PayoutStatus::from_u8(*b.get(1).ok_or_else(corrupt)?)?;
        let amt = |x: u64| Amount::from_atoms(x).map_err(|_| corrupt());
        let mut at = 2;
        let mut next = || -> Result<u64> {
            let x = u64_at(b, at)?;
            at += 8;
            Ok(x)
        };
        let (id, created, scan_from, fee, seen_height, conflict_since) = (next()?, next()?, next()?, amt(next()?)?, next()?, next()?);
        let txid = hash_at(b, at)?;
        at += 48;
        let u32_at = |at: usize| -> Result<usize> {
            Ok(u32::from_le_bytes(b.get(at..at + 4).ok_or_else(corrupt)?.try_into().map_err(|_| corrupt())?) as usize)
        };
        let n = u32_at(at)?;
        at += 4;
        if n == 0 || n > MAX_PAYOUT_ENTRIES {
            return Err(corrupt());
        }
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            entries.push((addr_at(b, at)?, amt(u64_at(b, at + ID_LEN)?)?));
            at += ID_LEN + 8;
        }
        let len = u32_at(at)?;
        at += 4;
        if b.len().saturating_sub(at) != len || len > bombyx_tx::tx::MAX_TX_BYTES {
            return Err(corrupt());
        }
        Ok(Self { id, status, created, scan_from, fee, txid, seen_height, conflict_since, entries, raw: Vec::new() })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayoutUpdate {
    pub status: PayoutStatus,
    pub seen_height: u64,
    pub conflict_since: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    Accepted { seq: u64 },
    Duplicate,
}

fn credit_key(block: &Hash48, miner: &Address) -> [u8; 48 + ID_LEN] {
    let mut k = [0u8; 48 + ID_LEN];
    k[..48].copy_from_slice(block.as_bytes());
    k[48..].copy_from_slice(miner.0.as_bytes());
    k
}

pub struct Store {
    db: Database,
}

fn add_to(t: &mut redb::Table<&[u8], u64>, a: &Address, x: Amount) -> Result<()> {
    let k = a.0.as_bytes().as_slice();
    let cur = t.get(k).map_err(se)?.map_or(0, |v| v.value());
    let new = cur.checked_add(x.atoms()).ok_or("pool balance overflow")?;
    Amount::from_atoms(new).map_err(|e| format!("pool balance: {e}"))?;
    t.insert(k, new).map_err(se)?;
    Ok(())
}

fn sub_from(t: &mut redb::Table<&[u8], u64>, a: &Address, x: Amount) -> Result<()> {
    let k = a.0.as_bytes().as_slice();
    let cur = t.get(k).map_err(se)?.map_or(0, |v| v.value());
    let new = cur.checked_sub(x.atoms()).ok_or_else(|| format!("pool balance underflow for {}", a.0))?;
    if new == 0 {
        t.remove(k).map_err(se)?;
    } else {
        t.insert(k, new).map_err(se)?;
    }
    Ok(())
}

fn get_atoms(t: &impl ReadableTable<&'static [u8], u64>, a: &Address) -> Result<u64> {
    Ok(t.get(a.0.as_bytes().as_slice()).map_err(se)?.map_or(0, |v| v.value()))
}

fn mature_credits(txn: &WriteTransaction, id: &Hash48) -> Result<()> {
    let credits = txn.open_table(CREDITS).map_err(se)?;
    let lo = credit_key(id, &Address(Hash32([0; 32])));
    let hi = credit_key(id, &Address(Hash32([0xff; 32])));
    let mut matured = txn.open_table(MATURED).map_err(se)?;
    for item in credits.range(lo.as_slice()..=hi.as_slice()).map_err(se)? {
        let (k, v) = item.map_err(se)?;
        add_to(&mut matured, &addr_at(k.value(), 48)?, Amount::from_atoms(v.value()).map_err(|_| corrupt())?)?;
    }
    Ok(())
}

fn check_schema(txn: &WriteTransaction) -> Result<()> {
    let mut meta = txn.open_table(META).map_err(se)?;
    let stored = meta.get("schema").map_err(se)?.map(|v| v.value());
    match stored {
        Some(SCHEMA) => Ok(()),
        Some(4) => {
            if let Some(id) = meta.remove("open_payout").map_err(se)?.map(|v| v.value()) {
                let t = txn.open_table(PAYOUTS).map_err(se)?;
                let p = Payout::decode(t.get(id).map_err(se)?.ok_or_else(corrupt)?.value())?;
                if p.id != id || p.status.is_final() {
                    return Err(corrupt());
                }
                txn.open_table(OPEN).map_err(se)?.insert(id, ()).map_err(se)?;
            }
            meta.insert("schema", SCHEMA).map_err(se)?;
            Ok(())
        }
        None if txn.open_table(SHARES).map_err(se)?.is_empty().map_err(se)? && txn.open_table(BLOCKS).map_err(se)?.is_empty().map_err(se)? => {
            meta.insert("schema", SCHEMA).map_err(se)?;
            Ok(())
        }
        Some(v) if v > SCHEMA => Err(format!("pool store schema {v} is newer than supported {SCHEMA}")),
        v => Err(format!("pool store schema {} is not supported (expected {SCHEMA}); start with a new data directory", v.unwrap_or(1))),
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Database::create(path).map_err(se)?;
        let txn = db.begin_write().map_err(se)?;
        txn.open_table(META).map_err(se)?;
        txn.open_table(SHARES).map_err(se)?;
        txn.open_table(SEEN).map_err(se)?;
        txn.open_table(MINERS).map_err(se)?;
        txn.open_table(BLOCKS).map_err(se)?;
        txn.open_table(CREDITS).map_err(se)?;
        txn.open_table(MATURED).map_err(se)?;
        txn.open_table(COMMITTED).map_err(se)?;
        txn.open_table(PAYOUTS).map_err(se)?;
        txn.open_table(RECENT).map_err(se)?;
        txn.open_table(OPEN).map_err(se)?;
        check_schema(&txn)?;
        txn.commit().map_err(se)?;
        Ok(Self { db })
    }

    fn write<T>(&self, f: impl FnOnce(&WriteTransaction) -> Result<T>) -> Result<T> {
        let txn = self.db.begin_write().map_err(se)?;
        let v = f(&txn)?;
        txn.commit().map_err(se)?;
        Ok(v)
    }

    pub fn is_seen(&self, dedup: &[u8; 96]) -> Result<bool> {
        let txn = self.db.begin_read().map_err(se)?;
        Ok(txn.open_table(SEEN).map_err(se)?.get(dedup.as_slice()).map_err(se)?.is_some())
    }

    pub fn record_share(&self, dedup: &[u8; 96], s: &Share) -> Result<Recorded> {
        self.write(|txn| {
            let mut seen = txn.open_table(SEEN).map_err(se)?;
            if seen.get(dedup.as_slice()).map_err(se)?.is_some() {
                return Ok(Recorded::Duplicate);
            }
            seen.insert(dedup.as_slice(), s.height).map_err(se)?;
            let mut meta = txn.open_table(META).map_err(se)?;
            let seq = meta.get("next_seq").map_err(se)?.map_or(0, |v| v.value());
            meta.insert("next_seq", seq.checked_add(1).ok_or("share sequence overflow")?).map_err(se)?;
            txn.open_table(SHARES).map_err(se)?.insert(seq, s.encode().as_slice()).map_err(se)?;
            let mut r = Vec::with_capacity(32 + 8 + 1 + WorkerName::MAX);
            r.extend_from_slice(&s.work.to_big_endian());
            r.extend_from_slice(&s.time.to_le_bytes());
            s.worker.write(&mut r);
            txn.open_table(RECENT).map_err(se)?.insert(recent_key(&s.miner, seq).as_slice(), r.as_slice()).map_err(se)?;
            let mut miners = txn.open_table(MINERS).map_err(se)?;
            let (n, w) = match miners.get(s.miner.0.as_bytes().as_slice()).map_err(se)? {
                Some(v) => {
                    let b = v.value();
                    (u64_at(b, 0)?, u256_at(b, 8)?)
                }
                None => (0, U256::zero()),
            };
            let mut v = Vec::with_capacity(40);
            v.extend_from_slice(&(n + 1).to_le_bytes());
            v.extend_from_slice(&w.checked_add(s.work).ok_or("miner work overflow")?.to_big_endian());
            miners.insert(s.miner.0.as_bytes().as_slice(), v.as_slice()).map_err(se)?;
            Ok(Recorded::Accepted { seq })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_block(
        &self,
        id: &Hash48,
        height: u64,
        coinbase: Amount,
        seq: u64,
        now: u64,
        finder: Address,
        window_work: U256,
        fee_bps: u64,
    ) -> Result<(BlockRecord, Split)> {
        self.write(|txn| {
            let shares = txn.open_table(SHARES).map_err(se)?;
            let mut window = Vec::new();
            let mut acc = U256::zero();
            for item in shares.range(..=seq).map_err(se)?.rev() {
                if acc >= window_work {
                    break;
                }
                let (_, v) = item.map_err(se)?;
                let s = Share::decode(v.value())?;
                acc = acc.saturating_add(s.work);
                window.push((s.miner, s.work));
            }
            drop(shares);
            let split = pplns(window, window_work, coinbase, fee_bps)?;
            let mut blocks = txn.open_table(BLOCKS).map_err(se)?;
            if let Some(v) = blocks.get(id.as_bytes().as_slice()).map_err(se)? {
                return Ok((BlockRecord::decode(v.value())?, split));
            }
            let rec = BlockRecord { id: *id, height, coinbase, seq, time: now, finder, pool: split.pool, status: BlockStatus::Pending };
            blocks.insert(id.as_bytes().as_slice(), rec.encode().as_slice()).map_err(se)?;
            let mut credits = txn.open_table(CREDITS).map_err(se)?;
            for (a, c) in &split.credits {
                credits.insert(credit_key(id, a).as_slice(), c.atoms()).map_err(se)?;
            }
            Ok((rec, split))
        })
    }

    pub fn settle(&self, id: &Hash48, status: BlockStatus) -> Result<()> {
        self.write(|txn| {
            let mut blocks = txn.open_table(BLOCKS).map_err(se)?;
            let mut rec = match blocks.get(id.as_bytes().as_slice()).map_err(se)? {
                Some(v) => BlockRecord::decode(v.value())?,
                None => return Err(format!("unknown block {id}")),
            };
            if rec.status != BlockStatus::Pending {
                return Err(format!("block {id} already {}", rec.status.name()));
            }
            rec.status = status;
            blocks.insert(id.as_bytes().as_slice(), rec.encode().as_slice()).map_err(se)?;
            drop(blocks);
            if status == BlockStatus::Matured {
                mature_credits(txn, id)?;
            }
            Ok(())
        })
    }

    pub fn credit(&self, a: &Address, x: Amount) -> Result<()> {
        if x == Amount::ZERO {
            return Err("credit must be > 0".into());
        }
        self.write(|txn| add_to(&mut txn.open_table(MATURED).map_err(se)?, a, x))
    }

    pub fn owed(&self) -> Result<Vec<(Address, Amount)>> {
        let txn = self.db.begin_read().map_err(se)?;
        let matured = txn.open_table(MATURED).map_err(se)?;
        let committed = txn.open_table(COMMITTED).map_err(se)?;
        let mut out = Vec::new();
        for item in matured.iter().map_err(se)? {
            let (k, v) = item.map_err(se)?;
            let a = addr_at(k.value(), 0)?;
            let c = get_atoms(&committed, &a)?;
            let owe = v.value().checked_sub(c).ok_or_else(|| format!("pool store: committed exceeds matured for {}", a.0))?;
            if owe > 0 {
                out.push((a, Amount::from_atoms(owe).map_err(|_| corrupt())?));
            }
        }
        Ok(out)
    }

    pub fn last_claim(&self) -> Result<u64> {
        let txn = self.db.begin_read().map_err(se)?;
        Ok(txn.open_table(META).map_err(se)?.get("last_claim").map_err(se)?.map_or(0, |v| v.value()))
    }

    pub fn credit_claim(&self, id: u64, to: &Address, amount: Amount) -> Result<()> {
        self.write(|txn| {
            let mut meta = txn.open_table(META).map_err(se)?;
            let last = meta.get("last_claim").map_err(se)?.map_or(0, |v| v.value());
            if id == 0 || amount == Amount::ZERO {
                return Err("invalid faucet claim".into());
            }
            if id == last {
                return Ok(());
            }
            if last.checked_add(1) != Some(id) {
                return Err("out-of-order faucet claim".into());
            }
            add_to(&mut txn.open_table(MATURED).map_err(se)?, to, amount)?;
            meta.insert("last_claim", id).map_err(se)?;
            Ok(())
        })
    }

    pub fn open_payouts(&self) -> Result<Vec<Payout>> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(PAYOUTS).map_err(se)?;
        let mut out = Vec::new();
        for row in txn.open_table(OPEN).map_err(se)?.iter().map_err(se)? {
            let id = row.map_err(se)?.0.value();
            let p = Payout::decode(t.get(id).map_err(se)?.ok_or_else(corrupt)?.value())?;
            if p.id != id || p.status.is_final() {
                return Err(corrupt());
            }
            out.push(p);
        }
        Ok(out)
    }

    pub fn create_payout(&self, p: &mut Payout) -> Result<u64> {
        self.write(|txn| {
            let mut meta = txn.open_table(META).map_err(se)?;
            if p.status != PayoutStatus::Prepared
                || p.entries.is_empty()
                || p.entries.len() > MAX_PAYOUT_ENTRIES
                || p.raw.len() > bombyx_tx::tx::MAX_TX_BYTES
            {
                return Err("bad payout".into());
            }
            let id = meta.get("next_payout").map_err(se)?.map_or(0, |v| v.value());
            meta.insert("next_payout", id.checked_add(1).ok_or("payout id overflow")?).map_err(se)?;
            let matured = txn.open_table(MATURED).map_err(se)?;
            let mut committed = txn.open_table(COMMITTED).map_err(se)?;
            let mut seen = std::collections::BTreeSet::new();
            for (a, x) in &p.entries {
                if !seen.insert(*a) || *x == Amount::ZERO {
                    return Err("bad payout entry".into());
                }
                let owe = get_atoms(&matured, a)?.checked_sub(get_atoms(&committed, a)?).ok_or_else(corrupt)?;
                if x.atoms() > owe {
                    return Err(format!("payout to {} exceeds owed {owe}", a.0));
                }
                add_to(&mut committed, a, *x)?;
            }
            let mut open = txn.open_table(OPEN).map_err(se)?;
            let payouts = txn.open_table(PAYOUTS).map_err(se)?;
            let tx = p.transaction()?;
            for row in open.iter().map_err(se)? {
                let other = row.map_err(se)?.0.value();
                let active = Payout::decode(payouts.get(other).map_err(se)?.ok_or_else(corrupt)?.value())?;
                let reserved = active.transaction()?;
                if tx.signed_inputs().iter().any(|input| input.prev.txid == active.txid ||
                    reserved.signed_inputs().iter().any(|i| i.prev == input.prev)) {
                    return Err("payout input already reserved".into());
                }
            }
            drop(payouts);
            open.insert(id, ()).map_err(se)?;
            p.id = id;
            txn.open_table(PAYOUTS).map_err(se)?.insert(id, p.encode().as_slice()).map_err(se)?;
            Ok(id)
        })
    }

    pub fn update_payout(&self, id: u64, u: PayoutUpdate) -> Result<Payout> {
        self.write(|txn| {
            let mut open = txn.open_table(OPEN).map_err(se)?;
            if open.get(id).map_err(se)?.is_none() {
                return Err(format!("payout {id} is not open"));
            }
            let mut t = txn.open_table(PAYOUTS).map_err(se)?;
            let mut p = Payout::decode(t.get(id).map_err(se)?.ok_or_else(corrupt)?.value())?;
            if u.status == PayoutStatus::Aborted {
                return Err(format!("payout {id} may have been broadcast and cannot be aborted"));
            }
            if u.status == PayoutStatus::Prepared && p.status != PayoutStatus::Prepared {
                return Err(format!("payout {id} cannot go back to prepared"));
            }
            p.status = u.status;
            p.seen_height = u.seen_height;
            p.conflict_since = u.conflict_since;
            t.insert(id, p.encode().as_slice()).map_err(se)?;
            if u.status.releases() {
                let mut committed = txn.open_table(COMMITTED).map_err(se)?;
                for (a, x) in &p.entries {
                    sub_from(&mut committed, a, *x)?;
                }
            }
            if u.status.is_final() {
                open.remove(id).map_err(se)?;
            }
            Ok(p)
        })
    }

    pub fn payouts(&self) -> Result<Vec<Payout>> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(PAYOUTS).map_err(se)?;
        let mut out = Vec::new();
        for item in t.iter().map_err(se)? {
            out.push(Payout::decode(item.map_err(se)?.1.value())?);
        }
        Ok(out)
    }

    pub fn payouts_before(&self, before: u64, limit: usize) -> Result<(Vec<Payout>, bool)> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(PAYOUTS).map_err(se)?;
        let mut out = Vec::with_capacity(limit.min(256));
        let mut more = false;
        for item in t.range(..before).map_err(se)?.rev() {
            if out.len() >= limit {
                more = true;
                break;
            }
            out.push(Payout::decode_meta(item.map_err(se)?.1.value())?);
        }
        Ok((out, more))
    }

    pub fn prune_seen(&self, below: u64) -> Result<u64> {
        self.write(|txn| {
            let mut seen = txn.open_table(SEEN).map_err(se)?;
            let before = seen.len().map_err(se)?;
            seen.retain(|_, h| h >= below).map_err(se)?;
            Ok(before - seen.len().map_err(se)?)
        })
    }

    pub fn blocks(&self) -> Result<Vec<BlockRecord>> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(BLOCKS).map_err(se)?;
        let mut out = Vec::new();
        for item in t.iter().map_err(se)? {
            out.push(BlockRecord::decode(item.map_err(se)?.1.value())?);
        }
        out.sort_by_key(|b| (b.height, b.seq));
        Ok(out)
    }

    pub fn credits(&self, block: &Hash48) -> Result<Vec<(Address, Amount)>> {
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(CREDITS).map_err(se)?;
        let lo = credit_key(block, &Address(Hash32([0; 32])));
        let hi = credit_key(block, &Address(Hash32([0xff; 32])));
        let mut out = Vec::new();
        for item in t.range(lo.as_slice()..=hi.as_slice()).map_err(se)? {
            let (k, v) = item.map_err(se)?;
            out.push((addr_at(k.value(), 48)?, Amount::from_atoms(v.value()).map_err(|_| corrupt())?));
        }
        Ok(out)
    }

    pub fn miner(&self, a: &Address) -> Result<MinerStats> {
        let mut st = MinerStats::default();
        let txn = self.db.begin_read().map_err(se)?;
        {
            let t = txn.open_table(MINERS).map_err(se)?;
            if let Some(v) = t.get(a.0.as_bytes().as_slice()).map_err(se)? {
                st.shares = u64_at(v.value(), 0)?;
                st.work = u256_at(v.value(), 8)?;
            }
            let matured = get_atoms(&txn.open_table(MATURED).map_err(se)?, a)?;
            let committed = get_atoms(&txn.open_table(COMMITTED).map_err(se)?, a)?;
            st.matured = Amount::from_atoms(matured).map_err(|_| corrupt())?;
            let owe = matured.checked_sub(committed).ok_or_else(|| format!("pool store: committed exceeds matured for {}", a.0))?;
            st.owed = Amount::from_atoms(owe).map_err(|_| corrupt())?;
            // Unknown/never-seen addresses cannot have block credits or payouts; avoid full-table scans.
            if st.shares == 0 && matured == 0 && committed == 0 {
                return Ok(st);
            }
        }
        {
            let blocks = txn.open_table(BLOCKS).map_err(se)?;
            let credits = txn.open_table(CREDITS).map_err(se)?;
            for item in blocks.iter().map_err(se)? {
                let (_, v) = item.map_err(se)?;
                let b = BlockRecord::decode(v.value())?;
                let slot = match b.status {
                    BlockStatus::Pending => &mut st.pending,
                    BlockStatus::Matured => continue,
                    BlockStatus::Orphaned | BlockStatus::Burned => &mut st.orphaned,
                };
                if let Some(cv) = credits.get(credit_key(&b.id, a).as_slice()).map_err(se)? {
                    let c = Amount::from_atoms(cv.value()).map_err(|_| corrupt())?;
                    *slot = slot.checked_add(c).map_err(|e| e.to_string())?;
                }
            }
        }
        {
            let payouts = txn.open_table(PAYOUTS).map_err(se)?;
            for item in payouts.iter().map_err(se)? {
                let (_, v) = item.map_err(se)?;
                let p = Payout::decode_meta(v.value())?;
                let slot = match p.status {
                    PayoutStatus::Confirmed => &mut st.paid,
                    PayoutStatus::Prepared | PayoutStatus::Broadcast => &mut st.in_flight,
                    PayoutStatus::Dropped | PayoutStatus::Aborted => continue,
                };
                for (m, x) in &p.entries {
                    if m == a {
                        *slot = slot.checked_add(*x).map_err(|e| e.to_string())?;
                    }
                }
            }
        }
        Ok(st)
    }

    pub fn prune_recent(&self, before: u64) -> Result<u64> {
        self.write(|txn| {
            let mut t = txn.open_table(RECENT).map_err(se)?;
            let n = t.len().map_err(se)?;
            t.retain(|_, v| v.get(32..40).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes).is_none_or(|time| time >= before))
                .map_err(se)?;
            Ok(n - t.len().map_err(se)?)
        })
    }

    pub fn hashrate(&self, a: &Address, now: u64) -> Result<Hashrate> {
        let since = now.saturating_sub(HASHRATE_WINDOW_SECS);
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(RECENT).map_err(se)?;
        let lo = recent_key(a, 0);
        let hi = recent_key(a, u64::MAX);
        let mut per: std::collections::BTreeMap<WorkerName, (u64, U256, u64, u64)> = std::collections::BTreeMap::new();
        for item in t.range(lo.as_slice()..=hi.as_slice()).map_err(se)? {
            let (_, v) = item.map_err(se)?;
            let b = v.value();
            let (work, time) = (u256_at(b, 0)?, u64_at(b, 32)?);
            let (worker, n) = WorkerName::read(b, 40)?;
            if 40 + n != b.len() {
                return Err(corrupt());
            }
            if time < since || time > now {
                continue;
            }
            let e = per.entry(worker).or_insert((0, U256::zero(), time, time));
            e.0 += 1;
            e.1 = e.1.checked_add(work).ok_or("hashrate overflow")?;
            e.2 = e.2.min(time);
            e.3 = e.3.max(time);
        }
        let mut h = Hashrate { window_secs: HASHRATE_WINDOW_SECS, ..Hashrate::default() };
        let mut first = u64::MAX;
        for (worker, (shares, work, lo, last)) in per {
            h.shares += shares;
            h.work = h.work.checked_add(work).ok_or("hashrate overflow")?;
            first = first.min(lo);
            h.workers.push(WorkerRate { worker, shares, work, rate: rate_of(work, lo, now), last_share: last });
        }
        if h.shares > 0 {
            h.rate = rate_of(h.work, first, now);
        }
        Ok(h)
    }

    pub fn pool_hashrate(&self, now: u64) -> Result<(u64, u64, U256, U256)> {
        let since = now.saturating_sub(HASHRATE_WINDOW_SECS);
        let txn = self.db.begin_read().map_err(se)?;
        let t = txn.open_table(RECENT).map_err(se)?;
        let (mut miners, mut shares, mut work, mut first) = (std::collections::BTreeSet::new(), 0u64, U256::zero(), u64::MAX);
        for item in t.iter().map_err(se)? {
            let (k, v) = item.map_err(se)?;
            let b = v.value();
            let time = u64_at(b, 32)?;
            if time < since || time > now {
                continue;
            }
            miners.insert(k.value().get(..ID_LEN).ok_or_else(corrupt)?.to_vec());
            shares += 1;
            work = work.checked_add(u256_at(b, 0)?).ok_or("hashrate overflow")?;
            first = first.min(time);
        }
        let rate = if shares == 0 { U256::zero() } else { rate_of(work, first, now) };
        Ok((miners.len() as u64, shares, work, rate))
    }

    pub fn share_count(&self) -> Result<u64> {
        let txn = self.db.begin_read().map_err(se)?;
        txn.open_table(SHARES).map_err(se)?.len().map_err(se)
    }
}
