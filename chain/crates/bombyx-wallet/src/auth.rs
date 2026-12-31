use std::collections::BTreeMap;
use std::path::Path;

use bombyx_tx::order::{
    avail_msg, batch_msg, challenge_msg, checkpoint_msg, close_msg, deliver_msg, dispute_msg, receipt_msg, ruling_msg,
    start_msg,
};
use bombyx_tx::{Authorization, BatchAuth, ChainId, Party, Receipt, authorize};

use bombyx_crypto::Keypair;
use bombyx_primitives::{Amount, Hash48};

use crate::{Result, atoms, hex_bytes, parse_hash, read_file};

#[derive(Debug)]
pub struct AuthFile {
    pub kind: String,
    pub order: Hash48,
    pub fields: BTreeMap<String, String>,
    pub auth: Authorization,
}

impl AuthFile {
    pub fn verify(&self, chain: &ChainId, signer: &bombyx_crypto::Address, order: Hash48, req: AuthRequest) -> Result<()> {
        let (kind, fields, msg) = message(chain, order, req);
        if self.kind != kind || self.order != order || self.fields != fields {
            return Err(format!("authorization does not match the request ({} vs {kind})", self.kind));
        }
        if self.auth.policy.address() != *signer || self.auth.policy.authorizes(&msg, &self.auth.signature) != Ok(true) {
            return Err("authorization signature is not valid for the signer".into());
        }
        Ok(())
    }

    pub fn encode(&self) -> String {
        let mut s = format!("bombyx-auth v1\nkind {}\norder {}\n", self.kind, self.order);
        for (k, v) in &self.fields {
            s.push_str(&format!("{k} {v}\n"));
        }
        s.push_str(&format!("auth {}\n", hex::encode(self.auth.to_bytes())));
        s
    }

    pub fn decode(text: &str) -> Result<Self> {
        let mut lines = text.lines();
        if lines.next() != Some("bombyx-auth v1") {
            return Err("not a bombyx authorization file".into());
        }
        let mut m = BTreeMap::new();
        for l in lines {
            let (k, v) = l.split_once(' ').ok_or_else(|| format!("bad line {l:?}"))?;
            if m.insert(k.to_string(), v.to_string()).is_some() {
                return Err(format!("duplicate key {k}"));
            }
        }
        let kind = m.remove("kind").ok_or("missing kind")?;
        let order = parse_hash(&m.remove("order").ok_or("missing order")?)?;
        let auth = Authorization::from_bytes(&hex_bytes(&m.remove("auth").ok_or("missing auth")?)?).map_err(|e| e.to_string())?;
        Ok(Self { kind, order, fields: m, auth })
    }

    pub fn load(p: &Path, kind: &str, order: &Hash48) -> Result<Self> {
        let f = Self::decode(&read_file(p)?)?;
        if f.kind != kind {
            return Err(format!("{}: expected a {kind} authorization, got {}", p.display(), f.kind));
        }
        if f.order != *order {
            return Err(format!("{}: authorization is for order {}", p.display(), f.order));
        }
        Ok(f)
    }

    pub fn u64(&self, k: &str) -> Result<u64> {
        self.fields.get(k).ok_or_else(|| format!("missing {k}"))?.parse().map_err(|_| format!("bad {k}"))
    }
    pub fn amount(&self, k: &str) -> Result<Amount> {
        atoms(self.u64(k)?)
    }
    pub fn hash(&self, k: &str) -> Result<Hash48> {
        parse_hash(self.fields.get(k).ok_or_else(|| format!("missing {k}"))?)
    }
    pub fn bool(&self, k: &str) -> Result<bool> {
        match self.fields.get(k).map(String::as_str) {
            Some("1") => Ok(true),
            Some("0") => Ok(false),
            _ => Err(format!("bad {k}")),
        }
    }
    pub fn party(&self) -> Result<Party> {
        match self.fields.get("party").map(String::as_str) {
            Some("customer") => Ok(Party::Customer),
            Some("provider") => Ok(Party::Provider),
            _ => Err("bad party".into()),
        }
    }

    pub fn receipt(&self) -> Result<Receipt> {
        Ok(Receipt { seq: self.u64("seq")?, cumulative: self.amount("cumulative")?, auth: self.auth.clone() })
    }

    pub fn opt_receipt_meta(&self) -> Result<Option<(u64, Amount)>> {
        match (self.fields.contains_key("seq"), self.fields.contains_key("cumulative")) {
            (false, false) => Ok(None),
            (true, true) => Ok(Some((self.u64("seq")?, self.amount("cumulative")?))),
            _ => Err("start authorization must include both seq and cumulative, or neither".into()),
        }
    }

    pub fn opt_deliver_receipt_meta(&self) -> Result<Option<(u64, Amount)>> {
        match (self.fields.contains_key("receipt_seq"), self.fields.contains_key("receipt_cumulative")) {
            (false, false) => Ok(None),
            (true, true) => Ok(Some((self.u64("receipt_seq")?, self.amount("receipt_cumulative")?))),
            _ => Err("deliver authorization must include both receipt_seq and receipt_cumulative, or neither".into()),
        }
    }
}


impl AuthFile {
    pub fn batch(&self) -> Result<BatchAuth> {
        Ok(BatchAuth {
            seq: self.u64("seq")?,
            cumulative: self.amount("cumulative")?,
            price: self.amount("price")?,
            deliver_by: self.u64("deliver_by")?,
            input_commitment: self.hash("input")?,
            auth: self.auth.clone(),
        })
    }
}

#[derive(Clone, Debug)]
pub enum AuthRequest {
    Receipt { seq: u64, cumulative: Amount },
    Checkpoint { seq: u64, cumulative: Amount },
    Challenge { seq: u64, cumulative: Amount },
    Batch { seq: u64, cumulative: Amount, price: Amount, deliver_by: u64, input: Hash48 },
    Close { cumulative: Amount },
    Start { party: Party, receipt: Option<(u64, Amount)> },
    Avail { seq: u64, result: Hash48 },
    Deliver {
        seq: u64,
        cumulative: Amount,
        price: Amount,
        deliver_by: u64,
        input: Hash48,
        result: Hash48,
        receipt: Option<(u64, Amount)>,
    },
    Dispute { seq: u64 },
    Ruling { seq: u64, for_provider: bool, penalty: Amount },
}

pub fn message(chain: &ChainId, order: Hash48, req: AuthRequest) -> (&'static str, BTreeMap<String, String>, Hash48) {
    let mut f = BTreeMap::new();
    let mut put = |k: &str, v: String| f.insert(k.to_string(), v);
    let (kind, msg) = match req {
        AuthRequest::Receipt { seq, cumulative: c } => {
            put("seq", seq.to_string());
            put("cumulative", c.atoms().to_string());
            ("receipt", receipt_msg(chain, &order, seq, c))
        }
        AuthRequest::Checkpoint { seq, cumulative: c } => {
            put("seq", seq.to_string());
            put("cumulative", c.atoms().to_string());
            ("checkpoint", checkpoint_msg(chain, &order, seq, c))
        }
        AuthRequest::Challenge { seq, cumulative: c } => {
            put("seq", seq.to_string());
            put("cumulative", c.atoms().to_string());
            ("challenge", challenge_msg(chain, &order, seq, c))
        }
        AuthRequest::Batch { seq, cumulative: c, price: p, deliver_by, input: i } => {
            put("seq", seq.to_string());
            put("cumulative", c.atoms().to_string());
            put("price", p.atoms().to_string());
            put("deliver_by", deliver_by.to_string());
            put("input", i.to_string());
            ("batch", batch_msg(chain, &order, seq, c, p, deliver_by, &i))
        }
        AuthRequest::Close { cumulative: c } => {
            put("cumulative", c.atoms().to_string());
            ("close", close_msg(chain, &order, c))
        }
        AuthRequest::Start { party, receipt } => {
            put("party", match party { Party::Customer => "customer", Party::Provider => "provider" }.into());
            if let Some((seq, c)) = receipt {
                put("seq", seq.to_string());
                put("cumulative", c.atoms().to_string());
            }
            ("start", start_msg(chain, &order, receipt))
        }
        AuthRequest::Avail { seq, result: r } => {
            put("seq", seq.to_string());
            put("result", r.to_string());
            ("avail", avail_msg(chain, &order, seq, &r))
        }
        AuthRequest::Deliver { seq, cumulative: c, price: p, deliver_by, input: i, result: r, receipt } => {
            put("seq", seq.to_string());
            put("cumulative", c.atoms().to_string());
            put("price", p.atoms().to_string());
            put("deliver_by", deliver_by.to_string());
            put("input", i.to_string());
            put("result", r.to_string());
            if let Some((rs, rc)) = receipt {
                put("receipt_seq", rs.to_string());
                put("receipt_cumulative", rc.atoms().to_string());
            }
            ("deliver", deliver_msg(chain, &order, seq, c, p, deliver_by, &i, &r, receipt))
        }
        AuthRequest::Dispute { seq } => {
            put("seq", seq.to_string());
            ("dispute", dispute_msg(chain, &order, seq))
        }
        AuthRequest::Ruling { seq, for_provider, penalty: p } => {
            put("seq", seq.to_string());
            put("for_provider", u8::from(for_provider).to_string());
            put("penalty", p.atoms().to_string());
            ("ruling", ruling_msg(chain, &order, seq, for_provider, p))
        }
    };
    (kind, f, msg)
}

pub fn sign(chain: &ChainId, kp: &Keypair, order: Hash48, req: AuthRequest) -> Result<AuthFile> {
    let (kind, f, msg) = message(chain, order, req);
    let auth = authorize(kp, &msg).map_err(|e| e.to_string())?;
    Ok(AuthFile { kind: kind.into(), order, fields: f, auth })
}
