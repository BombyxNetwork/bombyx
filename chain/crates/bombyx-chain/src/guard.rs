use std::path::Path;

use bombyx_consensus::{Link, TBlockHeader, Vote};
use bombyx_crypto::{VoteKeypair, VoteSignature};
use bombyx_primitives::{Hash48, tagged_hash};
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

use crate::{Chain, ChainError};

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const RECORDS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("records");
const SIGNED: TableDefinition<&[u8], &[u8]> = TableDefinition::new("signed");
const LEADER: TableDefinition<&[u8], &[u8]> = TableDefinition::new("leader");
const MIN_EPOCH: &str = "min_epoch";
const LINK_TAG: &[u8] = b"bombyx/local/guard-link";
pub const RETAIN_SECS: u64 = 3 * 3600;

fn st<E: std::fmt::Display>(e: E) -> ChainError {
    ChainError::Store(e.to_string())
}

fn key_epoch(key: &Hash48, epoch: u64) -> [u8; 56] {
    let mut k = [0u8; 56];
    k[..48].copy_from_slice(key.as_bytes());
    k[48..].copy_from_slice(&epoch.to_be_bytes());
    k
}

fn key_slot(key: &Hash48, slot: u64) -> [u8; 56] {
    key_epoch(key, slot)
}

struct Record {
    source_slot: u64,
    target_slot: u64,
    link: Hash48,
}

impl Record {
    fn encode(&self) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[..8].copy_from_slice(&self.source_slot.to_be_bytes());
        b[8..16].copy_from_slice(&self.target_slot.to_be_bytes());
        b[16..].copy_from_slice(self.link.as_bytes());
        b
    }

    fn decode(b: &[u8]) -> Result<Self, ChainError> {
        if b.len() != 64 {
            return Err(st("guard record length"));
        }
        let u = |r: std::ops::Range<usize>| u64::from_be_bytes(b[r].try_into().unwrap_or([0; 8]));
        let mut link = [0u8; 48];
        link.copy_from_slice(&b[16..]);
        Ok(Self { source_slot: u(0..8), target_slot: u(8..16), link: Hash48(link) })
    }
}

pub struct VoteGuard {
    db: Database,
    min_epoch: u64,
    retain_slots: u64,
}

impl VoteGuard {
    pub fn open(path: &Path, chain: &Chain) -> Result<Self, ChainError> {
        Self::init(Database::create(path).map_err(st)?, chain)
    }

    pub fn open_in_memory(chain: &Chain) -> Result<Self, ChainError> {
        Self::init(Database::builder().create_with_backend(redb::backends::InMemoryBackend::new()).map_err(st)?, chain)
    }

    fn init(db: Database, chain: &Chain) -> Result<Self, ChainError> {
        let lp = chain.params().ledger;
        let mut txn = db.begin_write().map_err(st)?;
        txn.set_durability(Durability::Immediate).map_err(st)?;
        txn.open_table(RECORDS).map_err(st)?;
        txn.open_table(SIGNED).map_err(st)?;
        txn.open_table(LEADER).map_err(st)?;
        let stored = txn.open_table(META).map_err(st)?.get(MIN_EPOCH).map_err(st)?.map(|g| g.value());
        let min_epoch = match stored {
            Some(e) => e,
            None => {
                let e = chain.tip()?.1.mining_height / lp.epoch_len + 1;
                txn.open_table(META).map_err(st)?.insert(MIN_EPOCH, e).map_err(st)?;
                e
            }
        };
        txn.commit().map_err(st)?;
        Ok(Self { db, min_epoch, retain_slots: RETAIN_SECS / lp.slot_secs })
    }

    pub fn min_epoch(&self) -> u64 {
        self.min_epoch
    }

    pub fn sign(&self, kp: &VoteKeypair, chain: &Chain, link: Link) -> Result<Option<Vote>, ChainError> {
        if link.epoch < self.min_epoch || link.source_slot >= link.target_slot {
            return Ok(None);
        }
        let key = kp.public_key().key_id();
        let link_id = tagged_hash(LINK_TAG, &link.encode());
        let mut txn = self.db.begin_write().map_err(st)?;
        txn.set_durability(Durability::Immediate).map_err(st)?;
        let rk = key_epoch(&key, link.epoch);
        let prev = txn.open_table(RECORDS).map_err(st)?.get(rk.as_slice()).map_err(st)?.map(|g| Record::decode(g.value())).transpose()?;
        if let Some(r) = &prev {
            let resend = r.target_slot == link.target_slot && r.link == link_id;
            if !resend && (link.target_slot <= r.target_slot || link.source_slot < r.source_slot) {
                txn.abort().map_err(st)?;
                return Ok(None);
            }
        }
        let rec = Record { source_slot: link.source_slot, target_slot: link.target_slot, link: link_id };
        txn.open_table(RECORDS).map_err(st)?.insert(rk.as_slice(), rec.encode().as_slice()).map_err(st)?;
        txn.commit().map_err(st)?;

        let vote = Vote { link, key, sig: kp.sign_deterministic(&link.vote_msg(&chain.params().chain_id)) };
        let txn = self.db.begin_write().map_err(st)?;
        {
            let mut t = txn.open_table(SIGNED).map_err(st)?;
            t.insert(key_slot(&key, link.target_slot).as_slice(), vote.encode().as_slice()).map_err(st)?;
            let floor = link.target_slot.saturating_sub(self.retain_slots);
            t.retain_in(key_slot(&key, 0).as_slice()..key_slot(&key, floor).as_slice(), |_, _| false).map_err(st)?;
        }
        txn.commit().map_err(st)?;
        Ok(Some(vote))
    }

    pub fn sign_tblock(&self, kp: &VoteKeypair, header: &TBlockHeader) -> Result<Option<VoteSignature>, ChainError> {
        let key = kp.public_key().key_id();
        if header.leader_key != key {
            return Ok(None);
        }
        let id = header.id();
        let mut rec = [0u8; 56];
        rec[..8].copy_from_slice(&header.slot.to_be_bytes());
        rec[8..].copy_from_slice(id.as_bytes());
        let mut txn = self.db.begin_write().map_err(st)?;
        txn.set_durability(Durability::Immediate).map_err(st)?;
        let prev = txn.open_table(LEADER).map_err(st)?.get(key.as_bytes().as_slice()).map_err(st)?.map(|g| g.value().to_vec());
        if let Some(prev) = prev {
            let slot = u64::from_be_bytes(prev.get(..8).and_then(|b| b.try_into().ok()).ok_or_else(|| st("guard leader record length"))?);
            if header.slot < slot || (header.slot == slot && prev[8..] != rec[8..]) {
                txn.abort().map_err(st)?;
                return Ok(None);
            }
        }
        txn.open_table(LEADER).map_err(st)?.insert(key.as_bytes().as_slice(), rec.as_slice()).map_err(st)?;
        txn.commit().map_err(st)?;
        Ok(Some(kp.sign_deterministic(&id)))
    }

    pub fn last_vote(&self, key: &Hash48) -> Result<Option<Vote>, ChainError> {
        let target_slot = {
            let txn = self.db.begin_read().map_err(st)?;
            let t = txn.open_table(RECORDS).map_err(st)?;
            let mut range = t.range(key_epoch(key, 0).as_slice()..=key_epoch(key, u64::MAX).as_slice()).map_err(st)?;
            let Some(last) = range.next_back() else {
                return Ok(None);
            };
            Record::decode(last.map_err(st)?.1.value())?.target_slot
        };
        self.signed_at(key, target_slot)
    }

    pub fn signed_at(&self, key: &Hash48, slot: u64) -> Result<Option<Vote>, ChainError> {
        let txn = self.db.begin_read().map_err(st)?;
        let t = txn.open_table(SIGNED).map_err(st)?;
        let Some(v) = t.get(key_slot(key, slot).as_slice()).map_err(st)? else {
            return Ok(None);
        };
        let mut r = bombyx_tx::codec::Reader::new(v.value());
        let vote = Vote::read(&mut r).map_err(st)?;
        r.finish().map_err(st)?;
        Ok(Some(vote))
    }
}
