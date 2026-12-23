use std::path::Path;

use bombyx_wallet::Result;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const FILES: TableDefinition<&str, &[u8]> = TableDefinition::new("files");
const BLOBS: TableDefinition<&str, &[u8]> = TableDefinition::new("blobs");
const BATCHES: TableDefinition<&str, &[u8]> = TableDefinition::new("batches");
const ORDERS: TableDefinition<&str, &[u8]> = TableDefinition::new("orders");
const IDEMPOTENCY: TableDefinition<&str, &str> = TableDefinition::new("idempotency");

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FileRec {
    pub id: String,
    pub filename: String,
    pub bytes: u64,
    pub created_at: u64,
    pub purpose: String,
    pub lines: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub start: u64,
    pub end: u64,
    pub quote: u64,
    pub seq: Option<u64>,
    pub metered: Option<u64>,
    pub succeeded: u64,
    pub failed: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Phase {
    Pending,
    Proposed { order: String, draft: String, since: u64 },
    Opening { order: String, tx: String, since: u64 },
    Ready { order: String },
    Submitting { order: String, since: u64 },
    Submitted { order: String, seq: u64, deliver_by: u64 },
    Review { order: String, seq: u64 },
    Done,
}

impl Phase {
    pub fn order(&self) -> Option<&str> {
        match self {
            Self::Proposed { order, .. }
            | Self::Opening { order, .. }
            | Self::Ready { order }
            | Self::Submitting { order, .. }
            | Self::Submitted { order, .. }
            | Self::Review { order, .. } => Some(order),
            Self::Pending | Self::Done => None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BatchError {
    pub code: String,
    pub message: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct BatchRec {
    pub id: String,
    pub input_file_id: String,
    pub endpoint: String,
    pub completion_window: String,
    pub metadata: Value,
    pub model: String,
    pub manifest: String,
    pub created_at: u64,
    pub status: String,
    pub max_price: u64,
    pub chunks: Vec<Chunk>,
    pub next: usize,
    pub phase: Phase,
    pub cancel_requested: bool,
    pub accept_requested: bool,
    pub dispute_requested: bool,
    pub output_file_id: Option<String>,
    pub error_file_id: Option<String>,
    pub errors: Vec<BatchError>,
    pub last_error: Option<String>,
    pub in_progress_at: Option<u64>,
    pub finalizing_at: Option<u64>,
    pub completed_at: Option<u64>,
    pub failed_at: Option<u64>,
    pub cancelling_at: Option<u64>,
    pub cancelled_at: Option<u64>,
}

impl BatchRec {
    pub fn terminal(&self) -> bool {
        self.phase == Phase::Done
    }
    pub fn remaining_quote(&self) -> Result<u64> {
        self.chunks[self.next..].iter().try_fold(0u64, |a, c| a.checked_add(c.quote).ok_or_else(|| "quote overflow".to_string()))
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisputeWatch {
    pub seq: u64,
    pub deliver_by: u64,
    pub submitted: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OrderRec {
    pub order: String,
    pub created_at: u64,
    pub retired: bool,
    pub dispute: Option<DisputeWatch>,
    #[serde(default)]
    pub close_requested: bool,
}

pub struct Store {
    db: Database,
}

fn se(e: impl std::fmt::Display) -> String {
    format!("client store: {e}")
}

fn enc<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(se)
}

fn dec<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    serde_json::from_slice(b).map_err(se)
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let db = Database::create(dir.join("client.redb")).map_err(se)?;
        let txn = db.begin_write().map_err(se)?;
        for t in [FILES, BLOBS, BATCHES, ORDERS] {
            txn.open_table(t).map_err(se)?;
        }
        txn.open_table(IDEMPOTENCY).map_err(se)?;
        txn.commit().map_err(se)?;
        Ok(Self { db })
    }

    fn get<T: DeserializeOwned>(&self, t: TableDefinition<&str, &[u8]>, k: &str) -> Result<Option<T>> {
        let r = self.db.begin_read().map_err(se)?;
        let tab = r.open_table(t).map_err(se)?;
        tab.get(k).map_err(se)?.map(|v| dec(v.value())).transpose()
    }

    fn all<T: DeserializeOwned>(&self, t: TableDefinition<&str, &[u8]>) -> Result<Vec<T>> {
        let r = self.db.begin_read().map_err(se)?;
        let tab = r.open_table(t).map_err(se)?;
        tab.iter().map_err(se)?.map(|it| dec(it.map_err(se)?.1.value())).collect()
    }

    fn put(&self, t: TableDefinition<&str, &[u8]>, k: &str, v: &[u8]) -> Result<()> {
        let w = self.db.begin_write().map_err(se)?;
        w.open_table(t).map_err(se)?.insert(k, v).map_err(se)?;
        w.commit().map_err(se)
    }

    pub fn put_file(&self, f: &FileRec, data: &[u8]) -> Result<()> {
        let w = self.db.begin_write().map_err(se)?;
        w.open_table(BLOBS).map_err(se)?.insert(f.id.as_str(), data).map_err(se)?;
        w.open_table(FILES).map_err(se)?.insert(f.id.as_str(), enc(f)?.as_slice()).map_err(se)?;
        w.commit().map_err(se)
    }

    pub fn file(&self, id: &str) -> Result<Option<FileRec>> {
        self.get(FILES, id)
    }

    pub fn files(&self) -> Result<Vec<FileRec>> {
        let mut v: Vec<FileRec> = self.all(FILES)?;
        v.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        Ok(v)
    }

    pub fn blob(&self, id: &str) -> Result<Option<Vec<u8>>> {
        let r = self.db.begin_read().map_err(se)?;
        let tab = r.open_table(BLOBS).map_err(se)?;
        Ok(tab.get(id).map_err(se)?.map(|v| v.value().to_vec()))
    }

    pub fn put_blob(&self, id: &str, data: &[u8]) -> Result<()> {
        self.put(BLOBS, id, data)
    }

    pub fn batch_by_key(&self, key: &str) -> Result<Option<BatchRec>> {
        let id = {
            let r = self.db.begin_read().map_err(se)?;
            let tab = r.open_table(IDEMPOTENCY).map_err(se)?;
            match tab.get(key).map_err(se)? {
                Some(v) => v.value().to_owned(),
                None => return Ok(None),
            }
        };
        self.batch(&id)?.map(Some).ok_or_else(|| format!("idempotency key maps to missing batch {id}"))
    }

    pub fn insert_batch(&self, b: &BatchRec, key: Option<&str>) -> Result<std::result::Result<(), BatchRec>> {
        let w = self.db.begin_write().map_err(se)?;
        if let Some(k) = key {
            let mut keys = w.open_table(IDEMPOTENCY).map_err(se)?;
            let prior = keys.get(k).map_err(se)?.map(|v| v.value().to_owned());
            if let Some(id) = prior {
                let tab = w.open_table(BATCHES).map_err(se)?;
                let rec = tab.get(id.as_str()).map_err(se)?.ok_or_else(|| format!("idempotency key maps to missing batch {id}"))?;
                return Ok(Err(dec(rec.value())?));
            }
            keys.insert(k, b.id.as_str()).map_err(se)?;
        }
        w.open_table(BATCHES).map_err(se)?.insert(b.id.as_str(), enc(b)?.as_slice()).map_err(se)?;
        w.commit().map_err(se)?;
        Ok(Ok(()))
    }

    pub fn batch(&self, id: &str) -> Result<Option<BatchRec>> {
        self.get(BATCHES, id)
    }

    pub fn batches(&self) -> Result<Vec<BatchRec>> {
        let mut v: Vec<BatchRec> = self.all(BATCHES)?;
        v.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        Ok(v)
    }

    pub fn update_batch(&self, id: &str, f: impl FnOnce(&mut BatchRec) -> Result<()>) -> Result<BatchRec> {
        let w = self.db.begin_write().map_err(se)?;
        let rec = {
            let mut tab = w.open_table(BATCHES).map_err(se)?;
            let mut rec: BatchRec = match tab.get(id).map_err(se)? {
                Some(v) => dec(v.value())?,
                None => return Err(format!("no such batch {id}")),
            };
            f(&mut rec)?;
            tab.insert(id, enc(&rec)?.as_slice()).map_err(se)?;
            rec
        };
        w.commit().map_err(se)?;
        Ok(rec)
    }

    pub fn put_order(&self, o: &OrderRec) -> Result<()> {
        self.put(ORDERS, &o.order, &enc(o)?)
    }

    pub fn order(&self, id: &str) -> Result<Option<OrderRec>> {
        self.get(ORDERS, id)
    }

    pub fn orders(&self) -> Result<Vec<OrderRec>> {
        let mut v: Vec<OrderRec> = self.all(ORDERS)?;
        v.sort_by(|a, b| (a.created_at, &a.order).cmp(&(b.created_at, &b.order)));
        Ok(v)
    }

    pub fn update_order(&self, id: &str, f: impl FnOnce(&mut OrderRec)) -> Result<()> {
        let w = self.db.begin_write().map_err(se)?;
        {
            let mut tab = w.open_table(ORDERS).map_err(se)?;
            let mut rec: OrderRec = match tab.get(id).map_err(se)? {
                Some(v) => dec(v.value())?,
                None => return Err(format!("no such order {id}")),
            };
            f(&mut rec);
            tab.insert(id, enc(&rec)?.as_slice()).map_err(se)?;
        }
        w.commit().map_err(se)
    }
}
