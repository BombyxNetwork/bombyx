use std::collections::BTreeMap;
use std::path::Path;

use bombyx_crypto::{Address, Keypair};
use bombyx_primitives::{Amount, Hash48};
use bombyx_tx::{ChainId, EscrowLock, Party};
use serde_json::{Value, json};

use crate::Result;
use crate::auth::{AuthFile, AuthRequest};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthPreview {
    pub order: Hash48,
    pub kind: &'static str,
    pub role: Party,
    pub signer: Address,
    pub counterparty: Address,
    pub seq: Option<u64>,
    pub cumulative: Option<Amount>,
    pub delta: Option<Amount>,
    pub price: Option<Amount>,
    pub deliver_by: Option<u64>,
    pub input: Option<Hash48>,
    pub budget: Amount,
    pub settled: Amount,
}

impl AuthPreview {
    pub fn to_json(&self) -> Value {
        let amt = |a: Option<Amount>| a.map(|a| Value::String(a.atoms().to_string())).unwrap_or(Value::Null);
        json!({
            "order": self.order.to_string(),
            "kind": self.kind,
            "role": role_name(self.role),
            "signer": self.signer.0.to_string(),
            "counterparty": self.counterparty.0.to_string(),
            "seq": self.seq,
            "cumulative": amt(self.cumulative),
            "delta": amt(self.delta),
            "price": amt(self.price),
            "deliver_by": self.deliver_by,
            "input": self.input.map(|h| h.to_string()),
            "budget": self.budget.atoms().to_string(),
            "settled": self.settled.atoms().to_string(),
        })
    }

    pub fn request(&self) -> Result<AuthRequest> {
        let need = |v: Option<u64>, k: &str| v.ok_or_else(|| format!("preview has no {k}"));
        let amt = |v: Option<Amount>, k: &str| v.ok_or_else(|| format!("preview has no {k}"));
        Ok(match self.kind {
            "receipt" => AuthRequest::Receipt { seq: need(self.seq, "seq")?, cumulative: amt(self.cumulative, "cumulative")? },
            "checkpoint" => AuthRequest::Checkpoint { seq: need(self.seq, "seq")?, cumulative: amt(self.cumulative, "cumulative")? },
            "challenge" => AuthRequest::Challenge { seq: need(self.seq, "seq")?, cumulative: amt(self.cumulative, "cumulative")? },
            "batch" => AuthRequest::Batch {
                seq: need(self.seq, "seq")?,
                cumulative: amt(self.cumulative, "cumulative")?,
                price: amt(self.price, "price")?,
                deliver_by: need(self.deliver_by, "deliver_by")?,
                input: self.input.ok_or("preview has no input")?,
            },
            "close" => AuthRequest::Close { cumulative: amt(self.cumulative, "cumulative")? },
            "start" => AuthRequest::Start {
                party: self.role,
                receipt: match (self.seq, self.cumulative) {
                    (Some(seq), Some(c)) => Some((seq, c)),
                    (None, None) => None,
                    _ => return Err("start preview must have both seq and cumulative or neither".into()),
                },
            },
            "dispute" => AuthRequest::Dispute { seq: need(self.seq, "seq")? },
            k => return Err(format!("unknown authorization kind {k}")),
        })
    }
}

pub fn role_name(p: Party) -> &'static str {
    match p {
        Party::Customer => "customer",
        Party::Provider => "provider",
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Signed {
    pub receipt: Option<(u64, Amount)>,
    pub batch: Option<(u64, Amount)>,
}

pub fn preview(order: Hash48, escrow: &EscrowLock, signer: Address, req: &AuthRequest, signed: Signed, tip: u64) -> Result<AuthPreview> {
    if escrow.order_id != order {
        return Err("escrow does not belong to this order".into());
    }
    let t = &escrow.terms;
    let role = if signer == t.customer {
        Party::Customer
    } else if signer == t.provider {
        Party::Provider
    } else {
        return Err("this wallet is neither the customer nor the provider of the order".into());
    };
    let counterparty = if role == Party::Customer { t.provider } else { t.customer };
    let customer_only = |k: &str| -> Result<()> {
        if role == Party::Customer { Ok(()) } else { Err(format!("only the customer signs a {k}")) }
    };
    let provider_only = |k: &str| -> Result<()> {
        if role == Party::Provider { Ok(()) } else { Err(format!("only the provider signs a {k}")) }
    };
    let in_budget = |c: Amount| -> Result<()> {
        if c < escrow.settled {
            return Err(format!("cumulative {} is below the settled amount {}", c.atoms(), escrow.settled.atoms()));
        }
        if c > t.budget {
            return Err(format!("cumulative {} exceeds the budget {}", c.atoms(), t.budget.atoms()));
        }
        Ok(())
    };
    let committed = signed.receipt.map_or(escrow.settled, |(_, c)| c.max(escrow.settled));
    let delta = |c: Amount| Some(c.checked_sub(committed).unwrap_or(Amount::ZERO));
    let mut p = AuthPreview {
        order,
        kind: "",
        role,
        signer,
        counterparty,
        seq: None,
        cumulative: None,
        delta: None,
        price: None,
        deliver_by: None,
        input: None,
        budget: t.budget,
        settled: escrow.settled,
    };
    match *req {
        AuthRequest::Receipt { seq, cumulative } => {
            customer_only("receipt")?;
            in_budget(cumulative)?;
            if seq <= escrow.seq {
                return Err(format!("receipt seq {seq} is not after the settled seq {}", escrow.seq));
            }
            if let Some((s, c)) = signed.receipt
                && (seq < s || cumulative < c)
            {
                return Err(format!("this wallet already signed receipt {s} for {}; receipts only increase", c.atoms()));
            }
            (p.kind, p.seq, p.cumulative, p.delta) = ("receipt", Some(seq), Some(cumulative), delta(cumulative));
        }
        AuthRequest::Checkpoint { seq, cumulative } => {
            provider_only("checkpoint")?;
            if escrow.closing.is_some() {
                return Err("order is closing".into());
            }
            if seq <= escrow.seq {
                return Err(format!("checkpoint seq {seq} is not after the settled seq {}", escrow.seq));
            }
            if cumulative <= escrow.settled || cumulative >= t.budget {
                return Err("checkpoint cumulative must be strictly between settled and budget".into());
            }
            (p.kind, p.seq, p.cumulative, p.delta) = ("checkpoint", Some(seq), Some(cumulative), delta(cumulative));
        }
        AuthRequest::Challenge { seq, cumulative } => {
            provider_only("challenge")?;
            let Some(c) = escrow.closing else {
                return Err("order is not closing".into());
            };
            if seq <= c.seq {
                return Err(format!("challenge seq {seq} is not after closing seq {}", c.seq));
            }
            if cumulative <= c.cumulative || cumulative > t.budget {
                return Err("challenge cumulative must exceed closing cumulative and not exceed budget".into());
            }
            (p.kind, p.seq, p.cumulative, p.delta) = ("challenge", Some(seq), Some(cumulative), delta(cumulative));
        }
        AuthRequest::Batch { seq, cumulative, price, deliver_by, input } => {
            customer_only("batch authorization")?;
            in_budget(cumulative)?;
            let base = cumulative.checked_sub(price).map_err(|_| "price exceeds the cumulative amount".to_string())?;
            if base < escrow.settled {
                return Err("batch base is below the settled amount".into());
            }
            if seq <= escrow.seq {
                return Err(format!("batch seq {seq} is not after the settled seq {}", escrow.seq));
            }
            if deliver_by <= tip {
                return Err(format!("deliver_by {deliver_by} is not after the chain tip {tip}"));
            }
            (p.kind, p.seq, p.cumulative, p.price, p.deliver_by, p.input) =
                ("batch", Some(seq), Some(cumulative), Some(price), Some(deliver_by), Some(input));
            p.delta = delta(cumulative);
        }
        AuthRequest::Close { cumulative } => {
            in_budget(cumulative)?;
            (p.kind, p.cumulative, p.delta) = ("close", Some(cumulative), delta(cumulative));
        }
        AuthRequest::Start { party, receipt } => {
            if party != role {
                return Err("a unilateral close is started in the signer's own role".into());
            }
            if let Some((seq, cumulative)) = receipt {
                if party != Party::Provider {
                    return Err("only the provider may attach a receipt to start_close".into());
                }
                if seq <= escrow.seq {
                    return Err(format!("receipt seq {seq} is not after the settled seq {}", escrow.seq));
                }
                if cumulative <= escrow.settled || cumulative > t.budget {
                    return Err("start_close receipt cumulative must exceed settled and not exceed budget".into());
                }
                (p.seq, p.cumulative, p.delta) = (Some(seq), Some(cumulative), delta(cumulative));
            }
            p.kind = "start";
        }
        AuthRequest::Dispute { seq } => {
            customer_only("dispute")?;
            match escrow.pending {
                Some(x) if x.seq == seq && x.arb_deadline.is_none() => {}
                _ => return Err(format!("batch {seq} is not pending review on chain")),
            }
            (p.kind, p.seq) = ("dispute", Some(seq));
        }
        AuthRequest::Avail { .. } | AuthRequest::Deliver { .. } | AuthRequest::Ruling { .. } => {
            return Err("the wallet signs only receipts, checkpoints, challenges, batch authorizations, closes, unilateral closes and disputes".into());
        }
    }
    Ok(p)
}

pub fn sign(chain: &ChainId, kp: &Keypair, p: &AuthPreview) -> Result<AuthFile> {
    if crate::address_of(kp) != p.signer {
        return Err("key does not match the preview's signer".into());
    }
    crate::auth::sign(chain, kp, p.order, p.request()?)
}

pub struct AuthLog {
    path: std::path::PathBuf,
    map: BTreeMap<Hash48, Signed>,
}

impl AuthLog {
    pub fn open(path: &Path) -> Result<Self> {
        let mut map = BTreeMap::new();
        match std::fs::read_to_string(path) {
            Ok(s) => {
                let v: Value = serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?;
                let pair = |x: Option<&Value>| -> Result<Option<(u64, Amount)>> {
                    let Some(x) = x.filter(|x| !x.is_null()) else { return Ok(None) };
                    let seq = x.get(0).and_then(Value::as_u64).ok_or("auth log: bad seq")?;
                    let a = x.get(1).and_then(Value::as_str).and_then(|s| s.parse::<u64>().ok()).ok_or("auth log: bad amount")?;
                    Ok(Some((seq, crate::atoms(a)?)))
                };
                for (k, e) in v.as_object().ok_or("auth log: expected an object")? {
                    map.insert(crate::parse_hash(k)?, Signed { receipt: pair(e.get("receipt"))?, batch: pair(e.get("batch"))? });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
        Ok(Self { path: path.to_path_buf(), map })
    }

    pub fn get(&self, order: &Hash48) -> Signed {
        self.map.get(order).copied().unwrap_or_default()
    }

    pub fn record(&mut self, p: &AuthPreview) -> Result<()> {
        let (Some(seq), Some(c)) = (p.seq, p.cumulative) else { return Ok(()) };
        let e = self.map.entry(p.order).or_default();
        let slot = match p.kind {
            "receipt" => &mut e.receipt,
            "batch" => &mut e.batch,
            _ => return Ok(()),
        };
        if slot.is_none_or(|(s, a)| (seq, c) > (s, a)) {
            *slot = Some((seq, c));
        }
        self.save()
    }

    fn save(&self) -> Result<()> {
        let pair = |x: Option<(u64, Amount)>| x.map_or(Value::Null, |(s, a)| json!([s, a.atoms().to_string()]));
        let v: serde_json::Map<String, Value> =
            self.map.iter().map(|(k, e)| (k.to_string(), json!({ "receipt": pair(e.receipt), "batch": pair(e.batch) }))).collect();
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, Value::Object(v).to_string()).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("{}: {e}", self.path.display()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use bombyx_tx::order::{batch_msg, challenge_msg, checkpoint_msg, close_msg, dispute_msg, receipt_msg, start_msg};
    use bombyx_tx::{OrderTerms, Pending};

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; 32])
    }
    fn verifies(f: &AuthFile, msg: &Hash48, who: &Address) -> bool {
        f.auth.policy.address() == *who && f.auth.policy.authorizes(msg, &f.auth.signature) == Ok(true)
    }
    fn a(v: u64) -> Amount {
        Amount::from_atoms(v).unwrap()
    }
    fn escrow(settled: u64, seq: u64) -> EscrowLock {
        let ad = |i| crate::address_of(&kp(i));
        EscrowLock {
            order_id: Hash48([5; 48]),
            terms: OrderTerms {
                customer: ad(1),
                provider: ad(2),
                gateway: ad(3),
                arbitrator: ad(4),
                budget: a(1_000),
                bond_required: a(100),
                dispute_deposit: a(10),
                max_penalty: a(50),
                challenge_blocks: 10,
                review_blocks: 10,
                arb_blocks: 10,
            },
            settled: a(settled),
            seq,
            penalty: Amount::ZERO,
            closing: None,
            pending: None,
        }
    }

    #[test]
    fn signature_covers_exactly_the_previewed_fields() {
        let chain = ChainId::from_network("bombyx-devnet");
        let (cust, prov) = (kp(1), kp(2));
        let mut e = escrow(200, 3);
        let o = e.order_id;
        let reqs = [
            (&cust, AuthRequest::Receipt { seq: 4, cumulative: a(450) }),
            (&prov, AuthRequest::Checkpoint { seq: 4, cumulative: a(450) }),
            (&cust, AuthRequest::Batch { seq: 5, cumulative: a(600), price: a(150), deliver_by: 90, input: Hash48([9; 48]) }),
            (&prov, AuthRequest::Close { cumulative: a(450) }),
            (&prov, AuthRequest::Start { party: Party::Provider, receipt: None }),
            (&prov, AuthRequest::Start { party: Party::Provider, receipt: Some((4, a(450))) }),
        ];
        for (k, r) in reqs {
            let p = preview(o, &e, crate::address_of(k), &r, Signed::default(), 50).unwrap();
            let f = sign(&chain, k, &p).unwrap();
            let j = p.to_json();
            let n = |k: &str| j[k].as_u64().unwrap();
            let m = |k: &str| a(j[k].as_str().unwrap().parse().unwrap());
            let msg = match j["kind"].as_str().unwrap() {
                "receipt" => receipt_msg(&chain, &o, n("seq"), m("cumulative")),
                "checkpoint" => checkpoint_msg(&chain, &o, n("seq"), m("cumulative")),
                "challenge" => challenge_msg(&chain, &o, n("seq"), m("cumulative")),
                "batch" => batch_msg(&chain, &o, n("seq"), m("cumulative"), m("price"), n("deliver_by"), &crate::parse_hash(j["input"].as_str().unwrap()).unwrap()),
                "close" => close_msg(&chain, &o, m("cumulative")),
                "start" => start_msg(&chain, &o, j["seq"].as_u64().map(|s| (s, m("cumulative")))),
                k => panic!("{k}"),
            };
            assert!(verifies(&f, &msg, &p.signer), "{j}");
            assert_eq!(j["counterparty"], json!(if p.role == Party::Customer { crate::address_of(&prov).0.to_string() } else { crate::address_of(&cust).0.to_string() }));
        }
        assert_eq!(preview(o, &e, crate::address_of(&cust), &AuthRequest::Receipt { seq: 4, cumulative: a(450) }, Signed::default(), 0).unwrap().delta, Some(a(250)));
        let d = AuthRequest::Dispute { seq: 6 };
        assert!(preview(o, &e, crate::address_of(&cust), &d, Signed::default(), 0).is_err());
        e.pending = Some(Pending { seq: 6, cumulative: a(700), price: a(100), input_commitment: Hash48([1; 48]), result_commitment: Hash48([2; 48]), review_deadline: 99, arb_deadline: None });
        let p = preview(o, &e, crate::address_of(&cust), &d, Signed::default(), 0).unwrap();
        let f = sign(&chain, &cust, &p).unwrap();
        assert!(verifies(&f, &dispute_msg(&chain, &o, 6), &p.signer));
    }

    #[test]
    fn preview_rejections_and_monotonic_receipts() {
        let e = escrow(200, 3);
        let (o, cust, prov, gw) = (e.order_id, crate::address_of(&kp(1)), crate::address_of(&kp(2)), crate::address_of(&kp(3)));
        let r = |seq, c| AuthRequest::Receipt { seq, cumulative: a(c) };
        let none = Signed::default();
        for (who, req, signed, tip) in [
            (gw, r(4, 300), none, 0),
            (prov, r(4, 300), none, 0),
            (cust, r(3, 300), none, 0),
            (cust, r(4, 100), none, 0),
            (cust, r(4, 1_001), none, 0),
            (cust, r(5, 300), Signed { receipt: Some((5, a(400))), batch: None }, 0),
            (cust, r(4, 500), Signed { receipt: Some((5, a(400))), batch: None }, 0),
            (cust, AuthRequest::Batch { seq: 4, cumulative: a(300), price: a(150), deliver_by: 90, input: Hash48::ZERO }, none, 0),
            (cust, AuthRequest::Batch { seq: 4, cumulative: a(400), price: a(150), deliver_by: 90, input: Hash48::ZERO }, none, 90),
            (cust, AuthRequest::Start { party: Party::Provider, receipt: None }, none, 0),
            (cust, AuthRequest::Start { party: Party::Customer, receipt: Some((4, a(300))) }, none, 0),
            (cust, AuthRequest::Checkpoint { seq: 4, cumulative: a(300) }, none, 0),
            (cust, AuthRequest::Challenge { seq: 4, cumulative: a(300) }, none, 0),
            (cust, AuthRequest::Avail { seq: 4, result: Hash48::ZERO }, none, 0),
        ] {
            assert!(preview(o, &e, who, &req, signed, tip).is_err(), "{req:?}");
        }
        let p = preview(o, &e, cust, &r(6, 450), Signed { receipt: Some((5, a(400))), batch: None }, 0).unwrap();
        assert_eq!(p.delta, Some(a(50)));
    }

    #[test]
    fn auth_log_keeps_highest_and_persists() {
        let dir = std::env::temp_dir().join(format!("bombyx-authlog-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let e = escrow(0, 0);
        let cust = crate::address_of(&kp(1));
        let mut log = AuthLog::open(&dir).unwrap();
        for (seq, c) in [(1, 100), (2, 250), (1, 900)] {
            let p = preview(e.order_id, &e, cust, &AuthRequest::Batch { seq, cumulative: a(c), price: a(50), deliver_by: 9, input: Hash48::ZERO }, Signed::default(), 0).unwrap();
            log.record(&p).unwrap();
        }
        let p = preview(e.order_id, &e, cust, &AuthRequest::Receipt { seq: 2, cumulative: a(240) }, Signed::default(), 0).unwrap();
        log.record(&p).unwrap();
        let back = AuthLog::open(&dir).unwrap();
        assert_eq!(back.get(&e.order_id), Signed { receipt: Some((2, a(240))), batch: Some((2, a(250))) });
        assert_eq!(back.get(&Hash48::ZERO), Signed::default());
        let _ = std::fs::remove_file(&dir);
    }
}
