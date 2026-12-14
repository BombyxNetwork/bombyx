use std::collections::BTreeMap;

use bombyx_crypto::Address;
use bombyx_net::NodeEvent;
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;

use super::methods::{Params, RpcError, RpcResult};
use crate::Service;

pub const MAX_SUBS: usize = 16;
pub const MAX_ADDR_SUBS: usize = 64;
pub const ADDR_PUSH_MAX: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Topic {
    NewTip,
    NewTx,
    Addr(Address),
}

impl Topic {
    fn parse(svc: &Service, s: &str) -> Result<Self, RpcError> {
        match s {
            "newtip" => Ok(Self::NewTip),
            "newtx" => Ok(Self::NewTx),
            _ => match s.strip_prefix("addr:") {
                Some(a) => crate::rpc_address(&svc.node, a).map(Self::Addr).map_err(|e| RpcError::params(format!("topic: {e}"))),
                None => Err(RpcError::params(format!("unsupported topic {s:?}; expected \"newtip\", \"newtx\" or \"addr:<address>\""))),
            },
        }
    }
}

#[derive(Debug, Default)]
pub struct Subs {
    next: u64,
    topics: BTreeMap<String, Topic>,
    tip: Option<u64>,
}

impl Subs {
    pub fn call(&mut self, svc: &Service, method: &str, params: Option<&Value>) -> RpcResult {
        if method == "subscribe" {
            let p = Params::new(params, &["topic"])?;
            let topic = Topic::parse(svc, p.req_str(0)?)?;
            let is_addr = matches!(topic, Topic::Addr(_));
            let (n, max) = if is_addr { (self.addr_count(), MAX_ADDR_SUBS) } else { (self.topics.len() - self.addr_count(), MAX_SUBS) };
            if n >= max {
                let kind = if is_addr { "addr:" } else { "newtip/newtx" };
                return Err(RpcError::new(-32005, format!("at most {max} {kind} subscriptions per connection")));
            }
            if is_addr && self.tip.is_none() {
                self.tip = Some(svc.node.info().map_err(RpcError::internal)?.height);
            }
            self.next += 1;
            let id = self.next.to_string();
            self.topics.insert(id.clone(), topic);
            Ok(Value::String(id))
        } else {
            let p = Params::new(params, &["subscription"])?;
            Ok(Value::Bool(self.topics.remove(p.req_str(0)?).is_some()))
        }
    }

    fn addr_count(&self) -> usize {
        self.topics.values().filter(|t| matches!(t, Topic::Addr(_))).count()
    }

    pub fn needs_node(&self, ev: &NodeEvent) -> bool {
        matches!(ev, NodeEvent::NewTip { .. }) && self.addr_count() > 0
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
                        Topic::NewTip => false,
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
