use bombyx_crypto::Address;
use bombyx_primitives::{Amount, Hash48};

use crate::codec::{DecodeError, Reader, Writer};

const LOCK_PAY: u8 = 0;
const LOCK_BOND: u8 = 1;
const LOCK_ESCROW: u8 = 2;
const LOCK_TIMED: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OrderTerms {
    pub customer: Address,
    pub provider: Address,
    pub gateway: Address,
    pub arbitrator: Address,
    pub budget: Amount,
    pub bond_required: Amount,
    pub dispute_deposit: Amount,
    pub max_penalty: Amount,
    pub challenge_blocks: u32,
    pub review_blocks: u32,
    pub arb_blocks: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Closing {
    pub cumulative: Amount,
    pub seq: u64,
    pub deadline: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pending {
    pub seq: u64,
    pub cumulative: Amount,
    pub price: Amount,
    pub input_commitment: Hash48,
    pub result_commitment: Hash48,
    pub review_deadline: u64,
    pub arb_deadline: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EscrowLock {
    pub order_id: Hash48,
    pub terms: OrderTerms,
    pub settled: Amount,
    pub seq: u64,
    pub penalty: Amount,
    pub closing: Option<Closing>,
    pub pending: Option<Pending>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BondLock {
    pub provider: Address,
    pub order: Option<Hash48>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Lock {
    Pay(Address),
    Bond(BondLock),
    Escrow(Box<EscrowLock>),
    Timed(TimedLock),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TimedLock {
    pub address: Address,
    pub unlock: u64,
}

impl Lock {
    pub fn escrow(e: EscrowLock) -> Self {
        Self::Escrow(Box::new(e))
    }

    pub fn signer(&self) -> Option<Address> {
        match self {
            Self::Pay(a) => Some(*a),
            Self::Bond(BondLock { provider, order: None }) => Some(*provider),
            Self::Timed(t) => Some(t.address),
            _ => None,
        }
    }

    pub fn unlock_height(&self) -> Option<u64> {
        match self {
            Self::Timed(t) => Some(t.unlock),
            _ => None,
        }
    }

    pub fn owner(&self) -> Option<Address> {
        match self {
            Self::Pay(a) | Self::Timed(TimedLock { address: a, .. }) => Some(*a),
            _ => None,
        }
    }

    pub fn is_pay(&self) -> bool {
        matches!(self, Self::Pay(_))
    }

    pub fn write(&self, w: &mut Writer) {
        match self {
            Self::Pay(a) => {
                w.u8(LOCK_PAY).id(&a.0);
            }
            Self::Bond(b) => {
                w.u8(LOCK_BOND).id(&b.provider.0);
                write_opt_hash(w, b.order.as_ref());
            }
            Self::Timed(t) => {
                w.u8(LOCK_TIMED).id(&t.address.0).u64(t.unlock);
            }
            Self::Escrow(e) => {
                w.u8(LOCK_ESCROW).hash(&e.order_id);
                e.terms.write(w);
                w.u64(e.settled.atoms()).u64(e.seq).u64(e.penalty.atoms());
                match &e.closing {
                    None => {
                        w.u8(0);
                    }
                    Some(c) => {
                        w.u8(1).u64(c.cumulative.atoms()).u64(c.seq).u64(c.deadline);
                    }
                }
                match &e.pending {
                    None => {
                        w.u8(0);
                    }
                    Some(p) => {
                        w.u8(1)
                            .u64(p.seq)
                            .u64(p.cumulative.atoms())
                            .u64(p.price.atoms())
                            .hash(&p.input_commitment)
                            .hash(&p.result_commitment)
                            .u64(p.review_deadline);
                        write_opt_u64(w, p.arb_deadline);
                    }
                }
            }
        }
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.u8()? {
            LOCK_PAY => Ok(Self::Pay(Address(r.id()?))),
            LOCK_BOND => {
                let provider = Address(r.id()?);
                let order = read_opt_hash(r)?;
                Ok(Self::Bond(BondLock { provider, order }))
            }
            LOCK_ESCROW => {
                let order_id = r.hash()?;
                let terms = OrderTerms::read(r)?;
                let settled = read_amount(r)?;
                let seq = r.u64()?;
                let penalty = read_amount(r)?;
                let closing = match read_flag(r)? {
                    false => None,
                    true => Some(Closing { cumulative: read_amount(r)?, seq: r.u64()?, deadline: r.u64()? }),
                };
                let pending = match read_flag(r)? {
                    false => None,
                    true => Some(Pending {
                        seq: r.u64()?,
                        cumulative: read_amount(r)?,
                        price: read_amount(r)?,
                        input_commitment: r.hash()?,
                        result_commitment: r.hash()?,
                        review_deadline: r.u64()?,
                        arb_deadline: read_opt_u64(r)?,
                    }),
                };
                Ok(Self::Escrow(Box::new(EscrowLock { order_id, terms, settled, seq, penalty, closing, pending })))
            }
            LOCK_TIMED => Ok(Self::Timed(TimedLock { address: Address(r.id()?), unlock: r.u64()? })),
            _ => Err(DecodeError::Invalid("lock kind")),
        }
    }
}

impl OrderTerms {
    pub fn write(&self, w: &mut Writer) {
        w.id(&self.customer.0)
            .id(&self.provider.0)
            .id(&self.gateway.0)
            .id(&self.arbitrator.0)
            .u64(self.budget.atoms())
            .u64(self.bond_required.atoms())
            .u64(self.dispute_deposit.atoms())
            .u64(self.max_penalty.atoms())
            .u32(self.challenge_blocks)
            .u32(self.review_blocks)
            .u32(self.arb_blocks);
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            customer: Address(r.id()?),
            provider: Address(r.id()?),
            gateway: Address(r.id()?),
            arbitrator: Address(r.id()?),
            budget: read_amount(r)?,
            bond_required: read_amount(r)?,
            dispute_deposit: read_amount(r)?,
            max_penalty: read_amount(r)?,
            challenge_blocks: r.u32()?,
            review_blocks: r.u32()?,
            arb_blocks: r.u32()?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }
}

pub(crate) fn read_amount(r: &mut Reader<'_>) -> Result<Amount, DecodeError> {
    Amount::from_atoms(r.u64()?).map_err(|_| DecodeError::Invalid("amount"))
}

pub(crate) fn read_flag(r: &mut Reader<'_>) -> Result<bool, DecodeError> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(DecodeError::Invalid("flag")),
    }
}

pub(crate) fn write_opt_hash(w: &mut Writer, h: Option<&Hash48>) {
    match h {
        None => {
            w.u8(0);
        }
        Some(h) => {
            w.u8(1).hash(h);
        }
    }
}

pub(crate) fn read_opt_hash(r: &mut Reader<'_>) -> Result<Option<Hash48>, DecodeError> {
    Ok(if read_flag(r)? { Some(r.hash()?) } else { None })
}

fn write_opt_u64(w: &mut Writer, v: Option<u64>) {
    match v {
        None => {
            w.u8(0);
        }
        Some(v) => {
            w.u8(1).u64(v);
        }
    }
}

fn read_opt_u64(r: &mut Reader<'_>) -> Result<Option<u64>, DecodeError> {
    Ok(if read_flag(r)? { Some(r.u64()?) } else { None })
}
