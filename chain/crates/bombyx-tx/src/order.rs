use bombyx_crypto::{SIGNATURE_LEN, Signature, SpendPolicy, policy::POLICY_V1_LEN};
use bombyx_primitives::{Amount, Hash48, TaggedHasher, domain};

use crate::codec::{DecodeError, Reader, Writer};
use crate::lock::{OrderTerms, read_amount, read_flag};
use crate::tx::{ChainId, OutPoint};

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Authorization {
    pub policy: SpendPolicy,
    pub signature: Signature,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Receipt {
    pub seq: u64,
    pub cumulative: Amount,
    pub auth: Authorization,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BatchAuth {
    pub seq: u64,
    pub cumulative: Amount,
    pub price: Amount,
    pub deliver_by: u64,
    pub input_commitment: Hash48,
    pub auth: Authorization,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Party {
    Customer = 0,
    Provider = 1,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum OrderAction {
    Checkpoint { receipt: Receipt, provider: Authorization },
    CoopClose { cumulative: Amount, customer: Authorization, provider: Authorization },
    StartClose { initiator: Party, auth: Authorization, receipt: Option<Receipt>, anchor: u64 },
    Challenge { receipt: Receipt, provider: Authorization },
    Finalize,
    Deliver { batch: BatchAuth, result_commitment: Hash48, gateway: Authorization, provider: Authorization, receipt: Option<Receipt>, anchor: u64 },
    Dispute { auth: Authorization, anchor: u64 },
    Ruling { for_provider: bool, penalty: Amount, auth: Authorization },
    Expire,
}

pub fn order_id(terms: &OrderTerms, first_input: &OutPoint) -> Hash48 {
    let mut h = TaggedHasher::new(domain::ORDER_ID);
    h.update(&terms.encode()).update(first_input.txid.as_bytes()).update(&first_input.index.to_le_bytes());
    h.finalize()
}

pub fn receipt_msg(chain: &ChainId, order: &Hash48, seq: u64, cumulative: Amount) -> Hash48 {
    let mut h = TaggedHasher::new(domain::RECEIPT);
    h.update(chain.0.as_bytes())
        .update(order.as_bytes())
        .update(&seq.to_le_bytes())
        .update(&cumulative.atoms().to_le_bytes());
    h.finalize()
}

fn order_msg(chain: &ChainId, order: &Hash48, tag: u8, body: &[u8]) -> Hash48 {
    let mut h = TaggedHasher::new(domain::ORDER_MSG);
    h.update(chain.0.as_bytes()).update(order.as_bytes()).update(&[tag]).update(body);
    h.finalize()
}

pub fn checkpoint_msg(chain: &ChainId, order: &Hash48, seq: u64, cumulative: Amount) -> Hash48 {
    let mut w = Writer::new();
    w.u64(seq).u64(cumulative.atoms());
    order_msg(chain, order, b'P', &w.into_bytes())
}

pub fn challenge_msg(chain: &ChainId, order: &Hash48, seq: u64, cumulative: Amount) -> Hash48 {
    let mut w = Writer::new();
    w.u64(seq).u64(cumulative.atoms());
    order_msg(chain, order, b'H', &w.into_bytes())
}

pub fn close_msg(chain: &ChainId, order: &Hash48, cumulative: Amount) -> Hash48 {
    order_msg(chain, order, b'C', &cumulative.atoms().to_le_bytes())
}

pub fn start_msg(chain: &ChainId, order: &Hash48, receipt: Option<(u64, Amount)>) -> Hash48 {
    match receipt {
        None => order_msg(chain, order, b'S', &[]),
        Some((seq, cumulative)) => {
            let mut w = Writer::new();
            w.u64(seq).u64(cumulative.atoms());
            order_msg(chain, order, b'S', &w.into_bytes())
        }
    }
}

pub fn batch_msg(
    chain: &ChainId,
    order: &Hash48,
    seq: u64,
    cumulative: Amount,
    price: Amount,
    deliver_by: u64,
    input: &Hash48,
) -> Hash48 {
    let mut w = Writer::new();
    w.u64(seq).u64(cumulative.atoms()).u64(price.atoms()).u64(deliver_by).hash(input);
    order_msg(chain, order, b'B', &w.into_bytes())
}

pub fn avail_msg(chain: &ChainId, order: &Hash48, seq: u64, result: &Hash48) -> Hash48 {
    let mut w = Writer::new();
    w.u64(seq).hash(result);
    order_msg(chain, order, b'A', &w.into_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn deliver_msg(
    chain: &ChainId,
    order: &Hash48,
    seq: u64,
    cumulative: Amount,
    price: Amount,
    deliver_by: u64,
    input: &Hash48,
    result: &Hash48,
    receipt: Option<(u64, Amount)>,
) -> Hash48 {
    let mut w = Writer::new();
    w.u64(seq).u64(cumulative.atoms()).u64(price.atoms()).u64(deliver_by).hash(input).hash(result);
    if let Some((r_seq, r_cum)) = receipt {
        w.u64(r_seq).u64(r_cum.atoms());
    }
    order_msg(chain, order, b'L', &w.into_bytes())
}

pub fn dispute_msg(chain: &ChainId, order: &Hash48, seq: u64) -> Hash48 {
    order_msg(chain, order, b'D', &seq.to_le_bytes())
}

pub fn ruling_msg(chain: &ChainId, order: &Hash48, seq: u64, for_provider: bool, penalty: Amount) -> Hash48 {
    let mut w = Writer::new();
    w.u64(seq).u8(u8::from(for_provider)).u64(penalty.atoms());
    order_msg(chain, order, b'R', &w.into_bytes())
}

const A_CHECKPOINT: u8 = 0;
const A_COOP: u8 = 1;
const A_START: u8 = 2;
const A_CHALLENGE: u8 = 3;
const A_FINALIZE: u8 = 4;
const A_DELIVER: u8 = 5;
const A_DISPUTE: u8 = 6;
const A_RULING: u8 = 7;
const A_EXPIRE: u8 = 8;

impl Authorization {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let a = Self::read(&mut r)?;
        r.finish()?;
        Ok(a)
    }
    fn write(&self, w: &mut Writer) {
        w.bytes(&self.policy.to_bytes()).bytes(self.signature.as_bytes());
    }
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let policy = SpendPolicy::from_bytes(r.bytes("policy", POLICY_V1_LEN)?)
            .ok()
            .filter(SpendPolicy::is_single_key)
            .ok_or(DecodeError::Invalid("authorization policy"))?;
        let signature = Signature::from_bytes(r.bytes("signature", SIGNATURE_LEN)?)
            .map_err(|_| DecodeError::Invalid("authorization signature"))?;
        Ok(Self { policy, signature })
    }
}

impl Receipt {
    fn write(&self, w: &mut Writer) {
        w.u64(self.seq).u64(self.cumulative.atoms());
        self.auth.write(w);
    }
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self { seq: r.u64()?, cumulative: read_amount(r)?, auth: Authorization::read(r)? })
    }
}

fn write_opt_receipt(w: &mut Writer, receipt: Option<&Receipt>) {
    match receipt {
        None => {
            w.u8(0);
        }
        Some(rc) => {
            w.u8(1);
            rc.write(w);
        }
    }
}

fn read_opt_receipt(r: &mut Reader<'_>) -> Result<Option<Receipt>, DecodeError> {
    Ok(if read_flag(r)? { Some(Receipt::read(r)?) } else { None })
}

impl BatchAuth {
    fn write(&self, w: &mut Writer) {
        w.u64(self.seq).u64(self.cumulative.atoms()).u64(self.price.atoms()).u64(self.deliver_by).hash(&self.input_commitment);
        self.auth.write(w);
    }
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            seq: r.u64()?,
            cumulative: read_amount(r)?,
            price: read_amount(r)?,
            deliver_by: r.u64()?,
            input_commitment: r.hash()?,
            auth: Authorization::read(r)?,
        })
    }
}

impl OrderAction {
    pub fn write(&self, w: &mut Writer) {
        match self {
            Self::Checkpoint { receipt, provider } => {
                w.u8(A_CHECKPOINT);
                receipt.write(w);
                provider.write(w);
            }
            Self::CoopClose { cumulative, customer, provider } => {
                w.u8(A_COOP).u64(cumulative.atoms());
                customer.write(w);
                provider.write(w);
            }
            Self::StartClose { initiator, auth, receipt, anchor } => {
                w.u8(A_START).u8(*initiator as u8);
                auth.write(w);
                write_opt_receipt(w, receipt.as_ref());
                w.u64(*anchor);
            }
            Self::Challenge { receipt, provider } => {
                w.u8(A_CHALLENGE);
                receipt.write(w);
                provider.write(w);
            }
            Self::Finalize => {
                w.u8(A_FINALIZE);
            }
            Self::Deliver { batch, result_commitment, gateway, provider, receipt, anchor } => {
                w.u8(A_DELIVER);
                batch.write(w);
                w.hash(result_commitment);
                gateway.write(w);
                provider.write(w);
                write_opt_receipt(w, receipt.as_ref());
                w.u64(*anchor);
            }
            Self::Dispute { auth, anchor } => {
                w.u8(A_DISPUTE);
                auth.write(w);
                w.u64(*anchor);
            }
            Self::Ruling { for_provider, penalty, auth } => {
                w.u8(A_RULING).u8(u8::from(*for_provider)).u64(penalty.atoms());
                auth.write(w);
            }
            Self::Expire => {
                w.u8(A_EXPIRE);
            }
        }
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            A_CHECKPOINT => Self::Checkpoint { receipt: Receipt::read(r)?, provider: Authorization::read(r)? },
            A_COOP => Self::CoopClose {
                cumulative: read_amount(r)?,
                customer: Authorization::read(r)?,
                provider: Authorization::read(r)?,
            },
            A_START => {
                let initiator = match r.u8()? {
                    0 => Party::Customer,
                    1 => Party::Provider,
                    _ => return Err(DecodeError::Invalid("party")),
                };
                let auth = Authorization::read(r)?;
                let receipt = read_opt_receipt(r)?;
                Self::StartClose { initiator, auth, receipt, anchor: r.u64()? }
            }
            A_CHALLENGE => Self::Challenge { receipt: Receipt::read(r)?, provider: Authorization::read(r)? },
            A_FINALIZE => Self::Finalize,
            A_DELIVER => Self::Deliver {
                batch: BatchAuth::read(r)?,
                result_commitment: r.hash()?,
                gateway: Authorization::read(r)?,
                provider: Authorization::read(r)?,
                receipt: read_opt_receipt(r)?,
                anchor: r.u64()?,
            },
            A_DISPUTE => Self::Dispute { auth: Authorization::read(r)?, anchor: r.u64()? },
            A_RULING => Self::Ruling {
                for_provider: read_flag(r)?,
                penalty: read_amount(r)?,
                auth: Authorization::read(r)?,
            },
            A_EXPIRE => Self::Expire,
            _ => return Err(DecodeError::Invalid("order action")),
        })
    }
}
