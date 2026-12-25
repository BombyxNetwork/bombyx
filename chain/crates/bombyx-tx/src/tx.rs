use std::collections::HashSet;

use bombyx_crypto::{Address, SIGNATURE_LEN, Signature, SpendPolicy, policy::{MAX_KEYS, MAX_POLICY_LEN}};
use bombyx_primitives::{Amount, AmountError, Hash32, Hash48, domain, tagged_hash};

use crate::codec::{DecodeError, Reader, Writer};
use crate::contract::{CallBody, MAX_CODE_BYTES};
use crate::lock::{Lock, read_amount, read_flag};
use crate::order::OrderAction;

pub const TX_V1: u8 = 1;
const KIND_COINBASE: u8 = 0;
const KIND_TRANSFER: u8 = 1;
const KIND_ORDER: u8 = 2;
const KIND_DEPLOY: u8 = 3;
const KIND_CALL: u8 = 4;

pub const MAX_TX_BYTES: usize = 1 << 20;
pub const MAX_INPUTS: usize = 1_000;
pub const MAX_OUTPUTS: usize = 4_000;
pub const MAX_COINBASE_OUTPUTS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ChainId(pub Hash48);

impl ChainId {
    pub fn from_network(name: &str) -> Self {
        Self(tagged_hash(domain::CHAIN_ID, name.as_bytes()))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct OutPoint {
    pub txid: Hash48,
    pub index: u16,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxOut {
    pub value: Amount,
    pub lock: Lock,
}

impl TxOut {
    pub fn pay(value: Amount, address: Address) -> Self {
        Self { value, lock: Lock::Pay(address) }
    }

    pub fn write(&self, w: &mut Writer) {
        w.u64(self.value.atoms());
        self.lock.write(w);
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self { value: read_amount(r)?, lock: Lock::read(r)? })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Witness {
    pub policy: Option<SpendPolicy>,
    pub sigs: Vec<(u8, Signature)>,
}

impl Witness {
    pub fn single(policy: SpendPolicy, signature: Signature) -> Self {
        Self { policy: Some(policy), sigs: vec![(0, signature)] }
    }

    pub fn inline(policy: SpendPolicy, sigs: Vec<(u8, Signature)>) -> Self {
        Self { policy: Some(policy), sigs }
    }

    pub fn reference(sigs: Vec<(u8, Signature)>) -> Self {
        Self { policy: None, sigs }
    }

    pub fn is_reference(&self) -> bool {
        self.policy.is_none()
    }

    pub fn to_reference(&self) -> Self {
        Self::reference(self.sigs.clone())
    }

    fn write(&self, w: &mut Writer) {
        let Some(policy) = &self.policy else {
            w.bytes(&[]).u8(u8::try_from(self.sigs.len()).unwrap_or(0));
            for (i, s) in &self.sigs {
                w.u8(*i).bytes(s.as_bytes());
            }
            return;
        };
        w.bytes(&policy.to_bytes());
        for (i, s) in &self.sigs {
            if !policy.is_single_key() {
                w.u8(*i);
            }
            w.bytes(s.as_bytes());
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, TxError> {
        let bad = |e: String| TxError::Witness(e);
        let sig = |r: &mut Reader<'_>| -> Result<Signature, TxError> {
            Signature::from_bytes(r.bytes("signature", SIGNATURE_LEN)?).map_err(|e| bad(e.to_string()))
        };
        let raw = r.bytes("policy", MAX_POLICY_LEN)?;
        if raw.is_empty() {
            let c = r.u8()?;
            if c == 0 || usize::from(c) > MAX_KEYS {
                return Err(bad(format!("reference witness signature count {c} not in 1..={MAX_KEYS}")));
            }
            let sigs = (0..c).map(|_| Ok((r.u8()?, sig(r)?))).collect::<Result<_, TxError>>()?;
            return Ok(Self::reference(sigs));
        }
        let policy = SpendPolicy::from_bytes(raw).map_err(|e| bad(e.to_string()))?;
        let sigs = match &policy {
            SpendPolicy::MlDsa65(_) => vec![(0, sig(r)?)],
            SpendPolicy::Threshold(t) => (0..t.m()).map(|_| Ok((r.u8()?, sig(r)?))).collect::<Result<_, TxError>>()?,
        };
        Ok(Self::inline(policy, sigs))
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxIn {
    pub prev: OutPoint,
    pub witness: Witness,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Salt {
    pub authority: Address,
    pub salt: Hash32,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Transaction {
    Coinbase { height: u64, outputs: Vec<TxOut> },
    Transfer { inputs: Vec<TxIn>, outputs: Vec<TxOut> },
    Order {
        escrow_in: OutPoint,
        bond_in: Option<OutPoint>,
        action: OrderAction,
        funding: Vec<TxIn>,
        outputs: Vec<TxOut>,
    },
    Deploy { funding: Vec<TxIn>, code: Vec<u8>, salt: Option<Salt>, outputs: Vec<TxOut> },
    Call { funding: Vec<TxIn>, call: CallBody, outputs: Vec<TxOut> },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TxError {
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),
    #[error("amount: {0}")]
    Amount(#[from] AmountError),
    #[error("witness: {0}")]
    Witness(String),
    #[error("transaction has no inputs")]
    NoInputs,
    #[error("transaction has no outputs")]
    NoOutputs,
    #[error("zero-value output at index {0}")]
    ZeroOutput(usize),
    #[error("duplicate input {0:?}")]
    DuplicateInput(OutPoint),
    #[error("transaction too large: {0} bytes")]
    TooLarge(usize),
    #[error("coinbase outputs must be plain payments")]
    CoinbaseLock,
    #[error("contract transaction outputs must be plain payments")]
    ContractLock,
    #[error("deploy without code")]
    EmptyCode,
    #[error("call: {0}")]
    Call(&'static str),
}

fn write_prev(w: &mut Writer, p: &OutPoint) {
    w.hash(&p.txid).u16(p.index);
}

fn read_prev(r: &mut Reader<'_>) -> Result<OutPoint, DecodeError> {
    Ok(OutPoint { txid: r.hash()?, index: r.u16()? })
}

fn write_outputs(w: &mut Writer, outs: &[TxOut]) {
    w.count(outs.len());
    for o in outs {
        o.write(w);
    }
}

fn read_outputs(r: &mut Reader<'_>, max: usize) -> Result<Vec<TxOut>, DecodeError> {
    let n = r.count("outputs", max)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(TxOut::read(r)?);
    }
    Ok(v)
}

fn read_prevs(r: &mut Reader<'_>) -> Result<Vec<OutPoint>, DecodeError> {
    let n = r.count("funding", MAX_INPUTS)?;
    let mut prevs = Vec::with_capacity(n);
    for _ in 0..n {
        prevs.push(read_prev(r)?);
    }
    Ok(prevs)
}

fn read_witnesses(r: &mut Reader<'_>, prevs: Vec<OutPoint>) -> Result<Vec<TxIn>, TxError> {
    let mut inputs = Vec::with_capacity(prevs.len());
    for prev in prevs {
        inputs.push(TxIn { prev, witness: Witness::read(r)? });
    }
    Ok(inputs)
}

impl Transaction {
    pub fn outputs(&self) -> &[TxOut] {
        match self {
            Self::Coinbase { outputs, .. }
            | Self::Transfer { outputs, .. }
            | Self::Order { outputs, .. }
            | Self::Deploy { outputs, .. }
            | Self::Call { outputs, .. } => outputs,
        }
    }

    pub fn signed_inputs(&self) -> &[TxIn] {
        match self {
            Self::Coinbase { .. } => &[],
            Self::Transfer { inputs, .. } => inputs,
            Self::Order { funding, .. } | Self::Deploy { funding, .. } | Self::Call { funding, .. } => funding,
        }
    }

    pub fn signed_inputs_mut(&mut self) -> &mut [TxIn] {
        match self {
            Self::Coinbase { .. } => &mut [],
            Self::Transfer { inputs, .. } => inputs,
            Self::Order { funding, .. } | Self::Deploy { funding, .. } | Self::Call { funding, .. } => funding,
        }
    }

    pub fn spent_outpoints(&self) -> Vec<OutPoint> {
        match self {
            Self::Coinbase { .. } => vec![],
            Self::Transfer { inputs, .. } | Self::Deploy { funding: inputs, .. } | Self::Call { funding: inputs, .. } => {
                inputs.iter().map(|i| i.prev).collect()
            }
            Self::Order { escrow_in, bond_in, funding, .. } => {
                let mut v = vec![*escrow_in];
                v.extend(bond_in.iter().copied());
                v.extend(funding.iter().map(|i| i.prev));
                v
            }
        }
    }

    pub fn is_coinbase(&self) -> bool {
        matches!(self, Self::Coinbase { .. })
    }

    pub fn block_gas(&self) -> u64 {
        match self {
            Self::Call { call, .. } => call.gas_limit,
            Self::Deploy { code, .. } => crate::contract::deploy_gas(code.len()),
            _ => 0,
        }
    }

    pub fn encode_stripped(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(TX_V1);
        match self {
            Self::Coinbase { height, outputs } => {
                w.u8(KIND_COINBASE).u64(*height);
                write_outputs(&mut w, outputs);
            }
            Self::Transfer { inputs, outputs } => {
                w.u8(KIND_TRANSFER).count(inputs.len());
                for i in inputs {
                    write_prev(&mut w, &i.prev);
                }
                write_outputs(&mut w, outputs);
            }
            Self::Order { escrow_in, bond_in, action, funding, outputs } => {
                w.u8(KIND_ORDER);
                write_prev(&mut w, escrow_in);
                match bond_in {
                    None => {
                        w.u8(0);
                    }
                    Some(b) => {
                        w.u8(1);
                        write_prev(&mut w, b);
                    }
                }
                action.write(&mut w);
                w.count(funding.len());
                for i in funding {
                    write_prev(&mut w, &i.prev);
                }
                write_outputs(&mut w, outputs);
            }
            Self::Deploy { funding, code, salt, outputs } => {
                w.u8(KIND_DEPLOY).count(funding.len());
                for i in funding {
                    write_prev(&mut w, &i.prev);
                }
                w.bytes(code);
                match salt {
                    None => {
                        w.u8(0);
                    }
                    Some(s) => {
                        w.u8(1).id(&s.authority.0).id(&s.salt);
                    }
                }
                write_outputs(&mut w, outputs);
            }
            Self::Call { funding, call, outputs } => {
                w.u8(KIND_CALL).count(funding.len());
                for i in funding {
                    write_prev(&mut w, &i.prev);
                }
                call.write(&mut w);
                write_outputs(&mut w, outputs);
            }
        }
        w.into_bytes()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.encode_stripped());
        for i in self.signed_inputs() {
            i.witness.write(&mut w);
        }
        w.into_bytes()
    }

    pub fn txid(&self) -> Hash48 {
        tagged_hash(domain::TX_ID, &self.encode_stripped())
    }

    pub fn wtxid(&self) -> Hash48 {
        tagged_hash(domain::WTX_ID, &self.encode())
    }

    pub fn decode(buf: &[u8]) -> Result<Self, TxError> {
        if buf.len() > MAX_TX_BYTES {
            return Err(TxError::TooLarge(buf.len()));
        }
        let mut r = Reader::new(buf);
        let tx = Self::read(&mut r)?;
        r.finish()?;
        Ok(tx)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, TxError> {
        if r.u8()? != TX_V1 {
            return Err(DecodeError::Invalid("tx version").into());
        }
        match r.u8()? {
            KIND_COINBASE => {
                let height = r.u64()?;
                let outputs = read_outputs(r, MAX_COINBASE_OUTPUTS)?;
                Ok(Self::Coinbase { height, outputs })
            }
            KIND_TRANSFER => {
                let n = r.count("inputs", MAX_INPUTS)?;
                let mut prevs = Vec::with_capacity(n);
                for _ in 0..n {
                    prevs.push(read_prev(r)?);
                }
                let outputs = read_outputs(r, MAX_OUTPUTS)?;
                let inputs = read_witnesses(r, prevs)?;
                Ok(Self::Transfer { inputs, outputs })
            }
            KIND_ORDER => {
                let escrow_in = read_prev(r)?;
                let bond_in = if read_flag(r)? { Some(read_prev(r)?) } else { None };
                let action = OrderAction::read(r)?;
                let n = r.count("funding", MAX_INPUTS)?;
                let mut prevs = Vec::with_capacity(n);
                for _ in 0..n {
                    prevs.push(read_prev(r)?);
                }
                let outputs = read_outputs(r, MAX_OUTPUTS)?;
                let funding = read_witnesses(r, prevs)?;
                Ok(Self::Order { escrow_in, bond_in, action, funding, outputs })
            }
            KIND_DEPLOY => {
                let prevs = read_prevs(r)?;
                let code = r.bytes("code", MAX_CODE_BYTES)?.to_vec();
                let salt = if read_flag(r)? { Some(Salt { authority: Address(r.id()?), salt: r.id()? }) } else { None };
                let outputs = read_outputs(r, MAX_OUTPUTS)?;
                Ok(Self::Deploy { funding: read_witnesses(r, prevs)?, code, salt, outputs })
            }
            KIND_CALL => {
                let prevs = read_prevs(r)?;
                let call = CallBody::read(r)?;
                let outputs = read_outputs(r, MAX_OUTPUTS)?;
                Ok(Self::Call { funding: read_witnesses(r, prevs)?, call, outputs })
            }
            _ => Err(DecodeError::Invalid("tx kind").into()),
        }
    }

    pub fn deployed_program(&self) -> Option<Hash32> {
        match self {
            Self::Deploy { salt: Some(s), code, .. } => Some(bombyx_primitives::program_id_salted(&s.authority.0, &s.salt, code)),
            Self::Deploy { salt: None, .. } => Some(bombyx_primitives::program_id(&self.txid(), 0)),
            _ => None,
        }
    }

    pub fn check_sanity(&self) -> Result<Amount, TxError> {
        let size = self.encode().len();
        if size > MAX_TX_BYTES {
            return Err(TxError::TooLarge(size));
        }
        let outs = self.outputs();
        let contract = matches!(self, Self::Deploy { .. } | Self::Call { .. });
        if outs.is_empty() && !contract {
            return Err(TxError::NoOutputs);
        }
        if let Some(i) = outs.iter().position(|o| o.value == Amount::ZERO) {
            return Err(TxError::ZeroOutput(i));
        }
        let total = Amount::sum(outs.iter().map(|o| o.value))?;
        match self {
            Self::Coinbase { height, .. } if !outs.iter().all(|o| o.lock.is_pay() || (*height == 0 && o.lock.unlock_height().is_some())) => {
                return Err(TxError::CoinbaseLock);
            }
            Self::Transfer { inputs, .. } if inputs.is_empty() => return Err(TxError::NoInputs),
            Self::Deploy { funding, .. } | Self::Call { funding, .. } if funding.is_empty() => return Err(TxError::NoInputs),
            _ if contract && !outs.iter().all(|o| o.lock.is_pay()) => return Err(TxError::ContractLock),
            Self::Deploy { code, .. } if code.is_empty() => return Err(TxError::EmptyCode),
            Self::Call { call, .. } => {
                call.check().map_err(TxError::Call)?;
                total.checked_add(call.deposit_amount())?;
            }
            _ => {}
        }
        for inp in self.signed_inputs() {
            let w = &inp.witness;
            if w.is_reference() && (w.sigs.is_empty() || w.sigs.len() > MAX_KEYS) {
                return Err(TxError::Witness(format!("reference witness signature count {} not in 1..={MAX_KEYS}", w.sigs.len())));
            }
        }
        let mut seen = HashSet::new();
        for p in self.spent_outpoints() {
            if !seen.insert(p) {
                return Err(TxError::DuplicateInput(p));
            }
        }
        Ok(total)
    }
}
