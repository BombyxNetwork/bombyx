use std::collections::BTreeMap;

use bombyx_crypto::Address;
use bombyx_net::{BlockRef, NodeEvent};
use bombyx_primitives::{Hash32, Hash48, tagged_hash};
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;

use super::methods::{Params, RpcError, RpcResult};
use crate::Service;

pub const MAX_SUBS: usize = 16;
pub const MAX_ADDR_SUBS: usize = 64;
pub const ADDR_PUSH_MAX: usize = 100;
pub const LOGS_PUSH_MAX: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Topic {
    NewTip,
    NewTx,
    Addr(Address),
    Logs(Hash32),
    Account(Hash32),
}

impl Topic {
    fn parse(svc: &Service, s: &str) -> Result<Self, RpcError> {
        match s {
            "newtip" => Ok(Self::NewTip),
            "newtx" => Ok(Self::NewTx),
            _ => {
                if let Some(a) = s.strip_prefix("addr:") {
                    crate::rpc_address(&svc.node, a)
                        .map(Self::Addr)
                        .map_err(|e| RpcError::params(format!("topic: {e}")))
                } else if let Some(p) = s.strip_prefix("logs:") {
                    bombyx_wallet::parse_id(p)
                        .map(Self::Logs)
                        .map_err(|_| RpcError::params("topic: logs:<64-hex program id>"))
                } else if let Some(id) = s.strip_prefix("account:") {
                    bombyx_wallet::parse_id(id)
                        .map(Self::Account)
                        .map_err(|_| RpcError::params("topic: account:<64-hex account id>"))
                } else {
                    Err(RpcError::params(format!(
                        "unsupported topic {s:?}; expected \"newtip\", \"newtx\", \"addr:<address>\", \"logs:<program_id>\" or \"account:<account_id>\""
                    )))
                }
            }
        }
    }
}

fn account_fingerprint(a: Option<&bombyx_vm::Account>) -> Option<(Hash32, u64, bool, Hash48)> {
    a.map(|acc| (acc.owner, acc.balance, acc.executable, tagged_hash(b"bombyx/ws/acc-fp/v1", &acc.data)))
}

#[derive(Debug, Default)]
pub struct Subs {
    next: u64,
    topics: BTreeMap<String, Topic>,
    tip: Option<u64>,
    account_fp: BTreeMap<String, Option<(Hash32, u64, bool, Hash48)>>,
}

impl Subs {
    pub fn call(&mut self, svc: &Service, method: &str, params: Option<&Value>) -> RpcResult {
        if method == "subscribe" {
            let p = Params::new(params, &["topic"])?;
            let topic = Topic::parse(svc, p.req_str(0)?)?;
            let is_addr = matches!(topic, Topic::Addr(_));
            let (n, max) = if is_addr { (self.addr_count(), MAX_ADDR_SUBS) } else { (self.topics.len() - self.addr_count(), MAX_SUBS) };
            if n >= max {
                let kind = if is_addr { "addr:" } else { "newtip/newtx/logs/account" };
                return Err(RpcError::new(-32005, format!("at most {max} {kind} subscriptions per connection")));
            }
            if matches!(topic, Topic::Addr(_) | Topic::Logs(_) | Topic::Account(_)) && self.tip.is_none() {
                self.tip = Some(svc.node.info().map_err(RpcError::internal)?.height);
            }
            self.next += 1;
            let id = self.next.to_string();
            if let Topic::Account(acc_id) = topic {
                let cur = svc.node.account(acc_id).map_err(RpcError::internal)?;
                self.account_fp.insert(id.clone(), account_fingerprint(cur.as_ref()));
            }
            self.topics.insert(id.clone(), topic);
            Ok(Value::String(id))
        } else {
            let p = Params::new(params, &["subscription"])?;
            let sid = p.req_str(0)?;
            self.account_fp.remove(sid);
            Ok(Value::Bool(self.topics.remove(sid).is_some()))
        }
    }

    fn addr_count(&self) -> usize {
        self.topics.values().filter(|t| matches!(t, Topic::Addr(_))).count()
    }

    fn needs_tip_queries(&self) -> bool {
        self.topics
            .values()
            .any(|t| matches!(t, Topic::Addr(_) | Topic::Logs(_) | Topic::Account(_)))
    }

    pub fn needs_node(&self, ev: &NodeEvent) -> bool {
        matches!(ev, NodeEvent::NewTip { .. }) && self.needs_tip_queries()
    }

    pub fn notifications(&mut self, svc: &Service, ev: &NodeEvent) -> Vec<Value> {
        let frame = |id: &str, result: Value| {
            json!({ "jsonrpc": "2.0", "method": "subscription", "params": { "subscription": id, "result": result } })
        };
        let mut out = Vec::new();
        match ev {
            NodeEvent::NewTip { id, height, mining_height, disconnected } => {
                let result = json!({ "id": id.to_string(), "height": height, "mining_height": mining_height, "disconnected": disconnected });
                let fork = self.tip.map(|t| t.saturating_sub(u64::try_from(*disconnected).unwrap_or(u64::MAX)));
                let subscribed_log_progs: Vec<Hash32> = self
                    .topics
                    .values()
                    .filter_map(|t| match t {
                        Topic::Logs(p) => Some(*p),
                        _ => None,
                    })
                    .collect();
                let tip_receipts = if !subscribed_log_progs.is_empty() {
                    svc.node.receipts(*id).ok().flatten()
                } else {
                    None
                };
                let has_matching_log = tip_receipts.as_ref().is_some_and(|rs| {
                    rs.iter()
                        .any(|r| r.logs.iter().any(|l| subscribed_log_progs.contains(&l.program)))
                });
                let tip_block = if has_matching_log {
                    svc.node
                        .block(BlockRef::Id(*id))
                        .ok()
                        .flatten()
                        .and_then(|raw| bombyx_consensus::ledger::SignedTBlock::decode(&raw.bytes).ok())
                } else {
                    None
                };
                for (sid, t) in &self.topics {
                    match t {
                        Topic::NewTip => out.push(frame(sid, result.clone())),
                        Topic::Addr(a) => {
                            let Some(fork) = fork else { continue };
                            let Ok(txs) = svc.node.addr_txs(*a, None, ADDR_PUSH_MAX) else { continue };
                            for t in txs.iter().take_while(|t| t.height > fork).collect::<Vec<_>>().into_iter().rev() {
                                out.push(frame(sid, json!({ "txid": t.txid.to_string(), "height": t.height })));
                            }
                        }
                        Topic::Logs(prog) => {
                            let Some(rs) = &tip_receipts else { continue };
                            let mut pushed = 0usize;
                            'logs: for r in rs {
                                let txid = tip_block
                                    .as_ref()
                                    .and_then(|b| usize::try_from(r.tx).ok().and_then(|i| b.tx_at(i)))
                                    .map(|tx| tx.txid().to_string());
                                for l in &r.logs {
                                    if l.program == *prog {
                                        if pushed >= LOGS_PUSH_MAX {
                                            break 'logs;
                                        }
                                        pushed += 1;
                                        out.push(frame(
                                            sid,
                                            json!({
                                                "height": height,
                                                "block": id.to_string(),
                                                "tx": r.tx,
                                                "txid": txid,
                                                "program": l.program.to_string(),
                                                "data_hex": hex::encode(&l.data),
                                            }),
                                        ));
                                    }
                                }
                            }
                        }
                        Topic::Account(acc_id) => {
                            let Ok(cur) = svc.node.account(*acc_id) else { continue };
                            let fp = account_fingerprint(cur.as_ref());
                            if self.account_fp.get(sid) != Some(&fp) {
                                self.account_fp.insert(sid.clone(), fp);
                                let acc_json = cur.map(|a| {
                                    json!({
                                        "id": acc_id.to_string(),
                                        "owner": a.owner.to_string(),
                                        "balance": a.balance.to_string(),
                                        "executable": a.executable,
                                        "data_hex": hex::encode(&a.data),
                                    })
                                });
                                out.push(frame(
                                    sid,
                                    json!({
                                        "id": acc_id.to_string(),
                                        "height": height,
                                        "account": acc_json,
                                    }),
                                ));
                            }
                        }
                        Topic::NewTx => {}
                    }
                }
                if self.tip.is_some() {
                    self.tip = Some(*height);
                }
            }
            NodeEvent::NewTx { txid, addrs } => {
                for (sid, t) in &self.topics {
                    let hit = match t {
                        Topic::NewTx => true,
                        Topic::Addr(a) => addrs.binary_search(a).is_ok(),
                        Topic::NewTip | Topic::Logs(_) | Topic::Account(_) => false,
                    };
                    if hit {
                        out.push(frame(sid, json!({ "txid": txid.to_string() })));
                    }
                }
            }
        }
        out
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum EventAction {
    Push(NodeEvent),
    Close(u16, &'static str),
}

pub fn on_event(r: Result<NodeEvent, RecvError>) -> EventAction {
    match r {
        Ok(ev) => EventAction::Push(ev),
        Err(RecvError::Lagged(_)) => EventAction::Close(1008, "subscriber too slow"),
        Err(RecvError::Closed) => EventAction::Close(1001, "node stopped"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use bombyx_primitives::{Hash32, Hash48};
    use tokio::sync::broadcast;

    fn tip(h: u8) -> NodeEvent {
        NodeEvent::NewTip { id: Hash48([h; 48]), height: u64::from(h), mining_height: u64::from(h), disconnected: 0 }
    }

    fn svc() -> Service {
        let c = bombyx_chain::Chain::open_in_memory(bombyx_consensus::ConsensusParams::devnet(), Box::new(bombyx_consensus::DevHashWork)).unwrap();
        Service::new(std::sync::Arc::new(bombyx_net::start(c, bombyx_net::Config::default()).unwrap()))
    }

    fn newtx(t: u8, addrs: &[Address]) -> NodeEvent {
        NodeEvent::NewTx { txid: Hash48([t; 48]), addrs: addrs.to_vec().into() }
    }

    #[test]
    fn subscribe_unsubscribe_and_limits() {
        let svc = svc();
        let mut s = Subs::default();
        let a = s.call(&svc, "subscribe", Some(&json!(["newtip"]))).unwrap();
        let b = s.call(&svc, "subscribe", Some(&json!({"topic": "newtx"}))).unwrap();
        assert_ne!(a, b);
        for (p, code) in [(json!(["addr:x"]), -32602), (json!(["bogus"]), -32602), (json!([]), -32602), (json!([1]), -32602), (json!(["newtip", 1]), -32602)] {
            assert_eq!(s.call(&svc, "subscribe", Some(&p)).unwrap_err().code, code, "{p}");
        }
        let n = s.notifications(&svc, &tip(3));
        assert_eq!(n, vec![json!({"jsonrpc":"2.0","method":"subscription","params":{"subscription":a,"result":{
            "id": Hash48([3; 48]).to_string(), "height": 3, "mining_height": 3, "disconnected": 0}}})]);
        let n = s.notifications(&svc, &newtx(7, &[]));
        assert_eq!(n.len(), 1);
        assert_eq!(n[0]["params"]["subscription"], b);
        assert_eq!(n[0]["params"]["result"], json!({"txid": Hash48([7; 48]).to_string()}));
        assert_eq!(s.call(&svc, "unsubscribe", Some(&json!([a]))).unwrap(), json!(true));
        assert_eq!(s.call(&svc, "unsubscribe", Some(&json!({"subscription": a}))).unwrap(), json!(false));
        assert!(s.notifications(&svc, &tip(4)).is_empty());
        for _ in 1..MAX_SUBS {
            s.call(&svc, "subscribe", Some(&json!(["newtip"]))).unwrap();
        }
        assert_eq!(s.call(&svc, "subscribe", Some(&json!(["newtip"]))).unwrap_err().code, -32005);
        assert_eq!(s.notifications(&svc, &tip(5)).len(), MAX_SUBS - 1);
        s.call(&svc, "unsubscribe", Some(&json!([b]))).unwrap();
        let c = s.call(&svc, "subscribe", Some(&json!(["newtx"]))).unwrap();
        assert!(c != a && c != b);
        let addr_of = |i: u8| Address(Hash32([i; 32]));
        let first = s.call(&svc, "subscribe", Some(&json!([format!("addr:{}", addr_of(0).0)]))).unwrap();
        for i in 1..MAX_ADDR_SUBS {
            s.call(&svc, "subscribe", Some(&json!([format!("addr:{}", addr_of(u8::try_from(i).unwrap()).0)]))).unwrap();
        }
        assert_eq!(s.call(&svc, "subscribe", Some(&json!([format!("addr:{}", addr_of(200).0)]))).unwrap_err().code, -32005);
        let n = s.notifications(&svc, &newtx(9, &[addr_of(0), addr_of(250)]));
        assert_eq!(n.iter().filter(|f| f["params"]["subscription"] == first).count(), 1);
        assert_eq!(n.len(), 2, "newtx subscription + addr:0");
        assert!(s.needs_node(&tip(6)) && !s.needs_node(&newtx(1, &[])));

        // logs:<program_id> and account:<account_id> topic parsing & unsubscribe
        let brc1 = bombyx_vm::system_program_id("brc1").to_string();
        assert_eq!(s.call(&svc, "subscribe", Some(&json!(["logs:short"]))).unwrap_err().code, -32602);
        assert_eq!(s.call(&svc, "subscribe", Some(&json!(["account:short"]))).unwrap_err().code, -32602);
        let mut s2 = Subs::default();
        let lsub = s2.call(&svc, "subscribe", Some(&json!([format!("logs:{brc1}")]))).unwrap();
        let asub = s2.call(&svc, "subscribe", Some(&json!([format!("account:{brc1}")]))).unwrap();
        assert!(s2.needs_node(&tip(1)));
        // Unchanged account emits no spurious notification on tip update.
        assert!(s2.notifications(&svc, &tip(1)).is_empty());
        assert_eq!(s2.call(&svc, "unsubscribe", Some(&json!([lsub]))).unwrap(), json!(true));
        assert_eq!(s2.call(&svc, "unsubscribe", Some(&json!([asub]))).unwrap(), json!(true));
    }

    #[tokio::test]
    async fn lagging_receiver_is_closed() {
        let (tx, mut rx) = broadcast::channel(2);
        for h in 0..3 {
            tx.send(tip(h)).unwrap();
        }
        assert_eq!(on_event(rx.recv().await), EventAction::Close(1008, "subscriber too slow"));
        assert_eq!(on_event(rx.recv().await), EventAction::Push(tip(1)));
        assert_eq!(on_event(rx.recv().await), EventAction::Push(tip(2)));
        drop(tx);
        assert_eq!(on_event(rx.recv().await), EventAction::Close(1001, "node stopped"));
    }
}
