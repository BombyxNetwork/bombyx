use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bombyx_primitives::Hash48;
use serde_json::{Value, json};
use tokio::sync::Notify;

pub const MAX_STREAMS: usize = 1_024;
pub const MAX_CHUNKS_PER_STREAM: usize = 4_096;
pub const MAX_BYTES_PER_STREAM: usize = 256 * 1024;
pub const MAX_DELTA_BYTES: usize = 16 * 1024;
pub const MAX_CUSTOM_ID_BYTES: usize = 128;
pub const STREAM_TTL: Duration = Duration::from_secs(600);
pub const DEFAULT_WAIT_MS: u64 = 5_000;
pub const MAX_WAIT_MS: u64 = 15_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkItem {
    pub idx: u64,
    pub delta: String,
    pub custom_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollReply {
    pub chunks: Vec<ChunkItem>,
    pub next: u64,
    pub done: bool,
    pub result_ready: bool,
}

impl PollReply {
    pub fn to_json(&self) -> Value {
        let chunks: Vec<Value> = self
            .chunks
            .iter()
            .map(|c| match &c.custom_id {
                Some(cid) => json!({ "idx": c.idx, "delta": c.delta, "custom_id": cid }),
                None => json!({ "idx": c.idx, "delta": c.delta }),
            })
            .collect();
        json!({ "chunks": chunks, "next": self.next, "done": self.done, "result_ready": self.result_ready })
    }
}

struct StreamState {
    chunks: Vec<ChunkItem>,
    bytes: usize,
    done: bool,
    result_ready: bool,
    updated: Instant,
}

struct StreamSlot {
    state: Mutex<StreamState>,
    notify: Notify,
}

impl StreamSlot {
    fn new(now: Instant) -> Self {
        Self {
            state: Mutex::new(StreamState { chunks: Vec::new(), bytes: 0, done: false, result_ready: false, updated: now }),
            notify: Notify::new(),
        }
    }
}

#[derive(Default)]
pub struct StreamHub {
    slots: Mutex<HashMap<(Hash48, u64), Arc<StreamSlot>>>,
}

impl StreamHub {
    fn gc_locked(map: &mut HashMap<(Hash48, u64), Arc<StreamSlot>>, now: Instant) {
        map.retain(|_, slot| {
            let g = slot.state.lock().unwrap_or_else(|e| e.into_inner());
            now.saturating_duration_since(g.updated) < STREAM_TTL
        });
        while map.len() >= MAX_STREAMS {
            // Prefer evicting completed streams, then oldest updated.
            let victim = map
                .iter()
                .min_by_key(|(_, slot)| {
                    let g = slot.state.lock().unwrap_or_else(|e| e.into_inner());
                    (!g.done, g.updated)
                })
                .map(|(k, _)| *k);
            let Some(k) = victim else { break };
            map.remove(&k);
        }
    }

    fn slot(&self, order: Hash48, seq: u64) -> Arc<StreamSlot> {
        let now = Instant::now();
        let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = map.get(&(order, seq)) {
            return s.clone();
        }
        if map.len() >= MAX_STREAMS {
            Self::gc_locked(&mut map, now);
        }
        let s = Arc::new(StreamSlot::new(now));
        map.insert((order, seq), s.clone());
        s
    }

    pub fn push(&self, order: Hash48, seq: u64, delta: String, custom_id: Option<String>, done: bool) -> Result<u64, String> {
        if delta.len() > MAX_DELTA_BYTES {
            return Err(format!("delta exceeds {MAX_DELTA_BYTES} bytes"));
        }
        if let Some(ref cid) = custom_id
            && cid.len() > MAX_CUSTOM_ID_BYTES
        {
            return Err(format!("custom_id exceeds {MAX_CUSTOM_ID_BYTES} bytes"));
        }
        if delta.is_empty() && !done {
            return Err("delta cannot be empty unless done is true".into());
        }
        let slot = self.slot(order, seq);
        let idx = {
            let mut g = slot.state.lock().unwrap_or_else(|e| e.into_inner());
            if g.result_ready {
                return Err("batch result already submitted".into());
            }
            if g.done {
                return Err("stream is already closed".into());
            }
            let next_idx = g.chunks.len() as u64;
            if !delta.is_empty() {
                if g.chunks.len() >= MAX_CHUNKS_PER_STREAM {
                    return Err(format!("stream exceeds {MAX_CHUNKS_PER_STREAM} chunks"));
                }
                let add = delta.len().saturating_add(custom_id.as_ref().map_or(0, String::len));
                if g.bytes.saturating_add(add) > MAX_BYTES_PER_STREAM {
                    return Err(format!("stream buffer exceeds {MAX_BYTES_PER_STREAM} bytes"));
                }
                g.bytes += add;
                g.chunks.push(ChunkItem { idx: next_idx, delta, custom_id });
            }
            if done {
                g.done = true;
            }
            g.updated = Instant::now();
            next_idx
        };
        slot.notify.notify_waiters();
        Ok(idx)
    }

    pub fn mark_result_ready(&self, order: Hash48, seq: u64) {
        let slot = {
            let map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&(order, seq)).cloned()
        };
        if let Some(slot) = slot {
            {
                let mut g = slot.state.lock().unwrap_or_else(|e| e.into_inner());
                g.done = true;
                g.result_ready = true;
                g.updated = Instant::now();
            }
            slot.notify.notify_waiters();
        }
    }

    fn snapshot(slot: &StreamSlot, after: u64, db_result_ready: bool) -> PollReply {
        let g = slot.state.lock().unwrap_or_else(|e| e.into_inner());
        let start = usize::try_from(after).unwrap_or(usize::MAX).min(g.chunks.len());
        let chunks = g.chunks[start..].to_vec();
        let next = g.chunks.len() as u64;
        let result_ready = g.result_ready || db_result_ready;
        let done = g.done || result_ready;
        PollReply { chunks, next, done, result_ready }
    }

    pub async fn poll_wait(&self, order: Hash48, seq: u64, after: u64, wait_ms: u64, db_result_ready: bool) -> PollReply {
        let wait_ms = wait_ms.min(MAX_WAIT_MS);
        let slot = if db_result_ready {
            let map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            match map.get(&(order, seq)).cloned() {
                Some(s) => s,
                None => return PollReply { chunks: Vec::new(), next: after, done: true, result_ready: true },
            }
        } else {
            self.slot(order, seq)
        };
        let notified = slot.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let first = Self::snapshot(&slot, after, db_result_ready);
        if !first.chunks.is_empty() || first.done || wait_ms == 0 {
            return first;
        }
        let _ = tokio::time::timeout(Duration::from_millis(wait_ms), notified).await;
        Self::snapshot(&slot, after, db_result_ready)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn push_and_long_poll_wakes_immediately() {
        let hub = Arc::new(StreamHub::default());
        let oid = Hash48([1; 48]);
        let h2 = hub.clone();
        let waiter = tokio::spawn(async move { h2.poll_wait(oid, 1, 0, 5_000, false).await });
        tokio::time::sleep(Duration::from_millis(25)).await;
        let idx = hub.push(oid, 1, "hello ".into(), Some("c1".into()), false).unwrap();
        assert_eq!(idx, 0);
        let reply = waiter.await.unwrap();
        assert_eq!(reply.chunks.len(), 1);
        assert_eq!(reply.chunks[0].delta, "hello ");
        assert_eq!(reply.next, 1);
        assert!(!reply.done);
        assert!(!reply.result_ready);

        let h3 = hub.clone();
        let waiter2 = tokio::spawn(async move { h3.poll_wait(oid, 1, 1, 5_000, false).await });
        tokio::time::sleep(Duration::from_millis(25)).await;
        hub.mark_result_ready(oid, 1);
        let reply2 = waiter2.await.unwrap();
        assert!(reply2.chunks.is_empty());
        assert!(reply2.done);
        assert!(reply2.result_ready);
        assert!(hub.push(oid, 1, "late".into(), None, false).is_err());
    }

    #[test]
    fn enforces_delta_and_stream_limits() {
        let hub = StreamHub::default();
        let oid = Hash48([2; 48]);
        assert!(hub.push(oid, 1, String::new(), None, false).is_err());
        assert!(hub.push(oid, 1, "x".repeat(MAX_DELTA_BYTES + 1), None, false).is_err());
        assert!(hub.push(oid, 1, "ok".into(), Some("y".repeat(MAX_CUSTOM_ID_BYTES + 1)), false).is_err());
        // Fill up to MAX_BYTES_PER_STREAM
        let chunk = "a".repeat(MAX_DELTA_BYTES);
        for _ in 0..(MAX_BYTES_PER_STREAM / MAX_DELTA_BYTES) {
            hub.push(oid, 1, chunk.clone(), None, false).unwrap();
        }
        assert!(hub.push(oid, 1, "overflow".into(), None, false).unwrap_err().contains("buffer exceeds"));
    }
}
