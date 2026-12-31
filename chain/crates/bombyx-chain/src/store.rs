use bombyx_crypto::SpendPolicy;
use bombyx_primitives::{Hash32, Hash48, ID_LEN, Target, U256};
use bombyx_tx::{Lock, OutPoint, TxOut};
use bombyx_tx::codec::{DecodeError, Reader, Writer};
use redb::TableDefinition;

pub const MBLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("mblocks");
pub const MINDEX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("mindex");
pub const VOTEPK: TableDefinition<&[u8], &[u8]> = TableDefinition::new("votepk");
pub const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
pub const TINDEX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tindex");
pub const ACTIVE: TableDefinition<u64, &[u8]> = TableDefinition::new("active");
pub const MACTIVE: TableDefinition<u64, &[u8]> = TableDefinition::new("mactive");
pub const UTXO: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxo");
pub const UNDO: TableDefinition<&[u8], &[u8]> = TableDefinition::new("undo");
pub const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
pub const ACCOUNTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("accounts");
pub const SMT: TableDefinition<&[u8], &[u8]> = TableDefinition::new("smt");
pub const STATE_UNDO: TableDefinition<&[u8], &[u8]> = TableDefinition::new("state_undo");
pub const RECEIPTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("receipts");
pub const LOCKIDX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("lockidx");
pub const TXLOC: TableDefinition<&[u8], &[u8]> = TableDefinition::new("txloc");
pub const ADDRTX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("addrtx");
pub const BLOCKFEES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blockfees");
pub const EPOCHS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("epochs");
pub const PARTVOTES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("partvotes");
pub const SEATFEES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("seatfees");
pub const SEATS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("seats");
pub const SLASHED: TableDefinition<&[u8], &[u8]> = TableDefinition::new("slashed");
pub const VOIDED: TableDefinition<&[u8], &[u8]> = TableDefinition::new("voided");
pub const AUXUNDO: TableDefinition<&[u8], &[u8]> = TableDefinition::new("auxundo");
pub const TCHILDREN: TableDefinition<&[u8], ()> = TableDefinition::new("tchildren");
pub const FINALPROOFS: TableDefinition<u64, &[u8]> = TableDefinition::new("finalproofs");
pub const POLICIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("policies");
pub const META_TIP: &str = "tip";
pub const META_PRUNED: &str = "pruned";
pub const META_FINAL: &str = "final";
pub const META_NEXT_SEQ: &str = "next_seq";
pub const META_INDEX_VERSION: &str = "index_version";
pub const META_FORMAT: &str = "ledger_format";
pub const META_CONFLICT: &str = "conflict";
pub const LEDGER_FORMAT: u8 = 7;
pub const INDEX_VERSION: u8 = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Valid = 1,
    Invalid = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IndexEntry {
    pub height: u64,
    pub parent: Hash48,
    pub timestamp: u64,
    pub target: Target,
    pub chainwork: U256,
    pub status: Status,
}

impl IndexEntry {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.height)
            .hash(&self.parent)
            .u64(self.timestamp)
            .raw(&self.target.to_big_endian())
            .raw(&self.chainwork.to_big_endian())
            .u8(self.status as u8);
        w.into_bytes()
    }

    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let height = r.u64()?;
        let parent = r.hash()?;
        let timestamp = r.u64()?;
        let target = read_u256(&mut r)?;
        let chainwork = read_u256(&mut r)?;
        let status = read_status(&mut r)?;
        r.finish()?;
        Ok(Self { height, parent, timestamp, target, chainwork, status })
    }
}

fn read_status(r: &mut Reader<'_>) -> Result<Status, DecodeError> {
    match r.u8()? {
        1 => Ok(Status::Valid),
        2 => Ok(Status::Invalid),
        _ => Err(DecodeError::Invalid("status")),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TIndexEntry {
    pub ledger_height: u64,
    pub slot: u64,
    pub parent: Hash48,
    pub last_mined: Hash48,
    pub mining_height: u64,
    pub work: U256,
    pub final_epochs: u64,
    pub fees: u64,
    pub seat: Hash48,
    pub pay_bytes: u32,
    pub gas: u64,
    pub seq: u64,
    pub status: Status,
}

impl TIndexEntry {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.ledger_height)
            .u64(self.slot)
            .hash(&self.parent)
            .hash(&self.last_mined)
            .u64(self.mining_height)
            .raw(&self.work.to_big_endian())
            .u64(self.final_epochs)
            .u64(self.fees)
            .hash(&self.seat)
            .u32(self.pay_bytes).u64(self.gas).u64(self.seq).u8(self.status as u8);
        w.into_bytes()
    }

    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let ledger_height = r.u64()?;
        let slot = r.u64()?;
        let parent = r.hash()?;
        let last_mined = r.hash()?;
        let mining_height = r.u64()?;
        let work = read_u256(&mut r)?;
        let final_epochs = r.u64()?;
        let fees = r.u64()?;
        let seat = r.hash()?;
        let pay_bytes = r.u32()?;
        let gas = r.u64()?;
        let seq = r.u64()?;
        let status = read_status(&mut r)?;
        r.finish()?;
        Ok(Self { ledger_height, slot, parent, last_mined, mining_height, work, final_epochs, fees, seat, pay_bytes, gas, seq, status })
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct EpochSummary {
    pub first_slot: u64,
    pub end_slot: u64,
    pub end_mining_height: u64,
    pub sample_slot: u64,
    pub voting: Vec<u64>,
    pub counted: Option<(u64, Vec<Hash48>)>,
}

impl EpochSummary {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.first_slot).u64(self.end_slot).u64(self.end_mining_height).u64(self.sample_slot);
        w.u32(u32::try_from(self.voting.len()).expect("voting list fits u32"));
        for v in &self.voting {
            w.u64(*v);
        }
        match &self.counted {
            None => {
                w.u8(0);
            }
            Some((k, keys)) => {
                w.u8(1).u64(*k).u32(u32::try_from(keys.len()).expect("counted list fits u32"));
                for key in keys {
                    w.hash(key);
                }
            }
        }
        w.into_bytes()
    }

    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let first_slot = r.u64()?;
        let end_slot = r.u64()?;
        let end_mining_height = r.u64()?;
        let sample_slot = r.u64()?;
        let n = usize::try_from(r.u32()?).map_err(|_| DecodeError::Invalid("voting len"))?;
        if n > b.len() / 8 {
            return Err(DecodeError::Invalid("voting length"));
        }
        let voting = (0..n).map(|_| r.u64()).collect::<Result<Vec<_>, _>>()?;
        let counted = match r.u8()? {
            0 => None,
            1 => {
                let k = r.u64()?;
                let n = usize::try_from(r.u32()?).map_err(|_| DecodeError::Invalid("counted len"))?;
                if n > b.len() / ID_LEN {
                    return Err(DecodeError::Invalid("counted length"));
                }
                Some((k, (0..n).map(|_| r.hash()).collect::<Result<Vec<_>, _>>()?))
            }
            _ => return Err(DecodeError::Invalid("counted flag")),
        };
        r.finish()?;
        Ok(Self { first_slot, end_slot, end_mining_height, sample_slot, voting, counted })
    }
}

pub fn partvote_key(epoch: u64, key: &Hash48) -> Vec<u8> {
    let mut k = epoch.to_be_bytes().to_vec();
    k.extend_from_slice(key.as_bytes());
    k
}

pub fn slashed_key(key: &Hash48, mining_height: u64) -> Vec<u8> {
    let mut k = key.as_bytes().to_vec();
    k.extend_from_slice(&mining_height.to_be_bytes());
    k
}

pub fn voided_key(slot: u64, key: &Hash48) -> Vec<u8> {
    let mut k = slot.to_be_bytes().to_vec();
    k.extend_from_slice(key.as_bytes());
    k
}

pub fn encode_mactive(id: &Hash48, ledger_height: u64) -> Vec<u8> {
    let mut w = Writer::new();
    w.hash(id).u64(ledger_height);
    w.into_bytes()
}

pub fn decode_mactive(b: &[u8]) -> Result<(Hash48, u64), DecodeError> {
    let mut r = Reader::new(b);
    let id = r.hash()?;
    let h = r.u64()?;
    r.finish()?;
    Ok((id, h))
}

fn read_u256(r: &mut Reader<'_>) -> Result<U256, DecodeError> {
    let mut b = [0u8; 32];
    for x in &mut b {
        *x = r.u8()?;
    }
    Ok(U256::from_big_endian(&b))
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UtxoEntry {
    pub out: TxOut,
    pub height: u64,
    pub coinbase: bool,
}

impl UtxoEntry {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.out.write(&mut w);
        w.u64(self.height).u8(u8::from(self.coinbase));
        w.into_bytes()
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let out = TxOut::read(r)?;
        let height = r.u64()?;
        let coinbase = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(DecodeError::Invalid("coinbase flag")),
        };
        Ok(Self { out, height, coinbase })
    }

    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let e = Self::read(&mut r)?;
        r.finish()?;
        Ok(e)
    }
}

pub fn outpoint_key(op: &OutPoint) -> [u8; 50] {
    let mut k = [0u8; 50];
    k[..48].copy_from_slice(op.txid.as_bytes());
    k[48..].copy_from_slice(&op.index.to_le_bytes());
    k
}

pub fn outpoint_from_key(k: &[u8]) -> Result<OutPoint, DecodeError> {
    let mut r = Reader::new(k);
    let op = OutPoint { txid: r.hash()?, index: r.u16()? };
    r.finish()?;
    Ok(op)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockKey {
    Pay = 0,
    Order = 1,
    Provider = 2,
    Party = 3,
    Timed = 4,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IdxKey {
    Addr(Hash32),
    Order(Hash48),
}

impl IdxKey {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Addr(a) => a.as_bytes(),
            Self::Order(o) => o.as_bytes(),
        }
    }
}

pub fn lock_keys(lock: &Lock) -> impl Iterator<Item = (LockKey, IdxKey)> {
    let mut keys: [Option<(LockKey, IdxKey)>; 5] = [None; 5];
    match lock {
        Lock::Pay(a) => keys[0] = Some((LockKey::Pay, IdxKey::Addr(a.0))),
        Lock::Timed(t) => keys[0] = Some((LockKey::Timed, IdxKey::Addr(t.address.0))),
        Lock::Bond(b) => {
            keys[0] = Some((LockKey::Provider, IdxKey::Addr(b.provider.0)));
            keys[1] = b.order.map(|o| (LockKey::Order, IdxKey::Order(o)));
        }
        Lock::Escrow(e) => {
            keys[0] = Some((LockKey::Order, IdxKey::Order(e.order_id)));
            let t = &e.terms;
            for (i, a) in [t.customer, t.provider, t.gateway, t.arbitrator].into_iter().enumerate() {
                let k = Some((LockKey::Party, IdxKey::Addr(a.0)));
                if !keys[1..=i].contains(&k) {
                    keys[i + 1] = k;
                }
            }
        }
    }
    keys.into_iter().flatten()
}

pub fn lockidx_key(tag: LockKey, key: &IdxKey, op: &OutPoint) -> Vec<u8> {
    let key = key.as_bytes();
    let mut k = Vec::with_capacity(1 + key.len() + 50);
    k.push(tag as u8);
    k.extend_from_slice(key);
    k.extend_from_slice(&outpoint_key(op));
    k
}

pub const ADDRTX_KEY_LEN: usize = ID_LEN + 8 + 4;

pub fn addrtx_key(addr: &Hash32, height: u64, index: u32) -> [u8; ADDRTX_KEY_LEN] {
    let mut k = [0u8; ADDRTX_KEY_LEN];
    k[..ID_LEN].copy_from_slice(addr.as_bytes());
    k[ID_LEN..ID_LEN + 8].copy_from_slice(&height.to_be_bytes());
    k[ID_LEN + 8..].copy_from_slice(&index.to_be_bytes());
    k
}

pub fn addrtx_pos(k: &[u8]) -> Result<(u64, u32), DecodeError> {
    decode_txloc(k.get(ID_LEN..).ok_or(DecodeError::Invalid("addrtx key"))?)
}

pub fn encode_txloc(height: u64, index: u32) -> [u8; 12] {
    let mut v = [0u8; 12];
    v[..8].copy_from_slice(&height.to_be_bytes());
    v[8..].copy_from_slice(&index.to_be_bytes());
    v
}

pub fn decode_txloc(b: &[u8]) -> Result<(u64, u32), DecodeError> {
    let h: [u8; 8] = b.get(..8).and_then(|x| x.try_into().ok()).ok_or(DecodeError::Invalid("txloc"))?;
    let i: [u8; 4] = b.get(8..).and_then(|x| x.try_into().ok()).ok_or(DecodeError::Invalid("txloc"))?;
    Ok((u64::from_be_bytes(h), u32::from_be_bytes(i)))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FeeSample {
    pub byte_fee: u64,
    pub size: u32,
}

pub fn encode_block_fees(fees: &[FeeSample]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u32(u32::try_from(fees.len()).expect("block fee list fits u32"));
    for f in fees {
        w.u64(f.byte_fee).u32(f.size);
    }
    w.into_bytes()
}

pub fn decode_block_fees(b: &[u8]) -> Result<Vec<FeeSample>, DecodeError> {
    let mut r = Reader::new(b);
    let n = usize::try_from(r.u32()?).map_err(|_| DecodeError::Invalid("block fees len"))?;
    if n > b.len() / 12 {
        return Err(DecodeError::Invalid("block fees length"));
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(FeeSample { byte_fee: r.u64()?, size: r.u32()? });
    }
    r.finish()?;
    Ok(v)
}

pub fn encode_policy(height: u64, policy: &SpendPolicy) -> Vec<u8> {
    let mut v = height.to_be_bytes().to_vec();
    v.extend_from_slice(&policy.to_bytes());
    v
}

pub fn decode_policy(b: &[u8]) -> Result<(SpendPolicy, u64), String> {
    let (h, p) = b.split_first_chunk::<8>().ok_or("policy entry too short")?;
    Ok((SpendPolicy::from_bytes(p).map_err(|e| e.to_string())?, u64::from_be_bytes(*h)))
}

pub fn encode_undo(spent: &[(OutPoint, UtxoEntry)]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u32(u32::try_from(spent.len()).expect("undo list fits u32"));
    for (op, e) in spent {
        w.raw(&outpoint_key(op)).raw(&e.encode());
    }
    w.into_bytes()
}

pub fn decode_undo(b: &[u8]) -> Result<Vec<(OutPoint, UtxoEntry)>, DecodeError> {
    let mut r = Reader::new(b);
    let n = usize::try_from(r.u32()?).map_err(|_| DecodeError::Invalid("undo len"))?;
    if n > b.len() / 100 {
        return Err(DecodeError::Invalid("undo length"));
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let op = OutPoint { txid: r.hash()?, index: r.u16()? };
        v.push((op, UtxoEntry::read(&mut r)?));
    }
    r.finish()?;
    Ok(v)
}

pub type StateUndo = Vec<(Hash32, Option<Vec<u8>>)>;

pub fn encode_state_undo(undo: &[(Hash32, Option<Vec<u8>>)]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u32(u32::try_from(undo.len()).expect("state undo fits u32"));
    for (id, prior) in undo {
        w.id(id);
        match prior {
            None => w.u8(0),
            Some(b) => w.u8(1).bytes(b),
        };
    }
    w.into_bytes()
}

pub fn decode_state_undo(b: &[u8]) -> Result<StateUndo, DecodeError> {
    let mut r = Reader::new(b);
    let n = usize::try_from(r.u32()?).map_err(|_| DecodeError::Invalid("state undo len"))?;
    if n > b.len() / 33 {
        return Err(DecodeError::Invalid("state undo length"));
    }
    let mut v: StateUndo = Vec::with_capacity(n);
    for _ in 0..n {
        let id = r.id()?;
        if v.last().is_some_and(|(prev, _)| *prev >= id) {
            return Err(DecodeError::Invalid("state undo order"));
        }
        let prior = match r.u8()? {
            0 => None,
            1 => Some(r.bytes("account", bombyx_vm::ACCOUNT_FIXED_LEN + bombyx_vm::MAX_CODE_BYTES)?.to_vec()),
            _ => return Err(DecodeError::Invalid("state undo flag")),
        };
        v.push((id, prior));
    }
    r.finish()?;
    Ok(v)
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ContractReceipt {
    pub tx: u32,
    pub ok: bool,
    pub gas_used: u64,
    pub exit_code: i32,
    pub error: Option<String>,
    pub return_data: Vec<u8>,
    pub appended: Vec<TxOut>,
    pub logs: Vec<bombyx_vm::Log>,
}

const RECEIPT_FIXED: usize = 29;

pub const MAX_RECEIPT_ERROR: usize = 256;

pub const RECEIPTS_FORMAT: u8 = 4;

pub fn receipt_error(f: &bombyx_vm::Failure) -> String {
    use bombyx_vm::Failure as F;
    let s = match f {
        F::OutOfGas => "out_of_gas".to_string(),
        F::BadCall(m) => format!("bad_call: {m}"),
        F::BadModule(m) => format!("bad_module: {m}"),
        F::Trap(m) => format!("trap: {m}"),
        F::Abort(_) => "abort".to_string(),
        F::Exit(_) => "exit".to_string(),
        F::Access(m) => format!("access: {m}"),
        F::Limit(m) => format!("limit: {m}"),
        F::BelowMinBalance(i) => format!("below_min_balance: {i}"),
        F::Reentrancy => "reentrancy".to_string(),
        F::Internal(m) => format!("internal: {m}"),
    };
    let mut end = s.len().min(MAX_RECEIPT_ERROR);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

const MAX_APPENDED: usize = bombyx_vm::MAX_WITHDRAWALS + 1;

pub fn encode_receipts(rs: &[ContractReceipt]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u32(u32::try_from(rs.len()).expect("receipts fit u32"));
    for r in rs {
        w.u32(r.tx)
            .u8(u8::from(r.ok))
            .u64(r.gas_used)
            .u32(u32::from_be_bytes(r.exit_code.to_be_bytes()))
            .bytes(r.error.as_deref().unwrap_or("").as_bytes())
            .bytes(&r.return_data)
            .count(r.appended.len());
        for o in &r.appended {
            o.write(&mut w);
        }
        w.count(r.logs.len());
        for l in &r.logs {
            w.id(&l.program).bytes(&l.data);
        }
    }
    w.into_bytes()
}

pub fn decode_receipts(b: &[u8]) -> Result<Vec<ContractReceipt>, DecodeError> {
    let mut r = Reader::new(b);
    let n = usize::try_from(r.u32()?).map_err(|_| DecodeError::Invalid("receipts len"))?;
    if n > b.len() / RECEIPT_FIXED {
        return Err(DecodeError::Invalid("receipts length"));
    }
    let mut v: Vec<ContractReceipt> = Vec::with_capacity(n);
    for _ in 0..n {
        let tx = r.u32()?;
        if v.last().is_some_and(|p| p.tx >= tx) {
            return Err(DecodeError::Invalid("receipts order"));
        }
        let ok = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(DecodeError::Invalid("receipt flag")),
        };
        let gas_used = r.u64()?;
        let exit_code = i32::from_be_bytes(r.u32()?.to_be_bytes());
        let error = std::str::from_utf8(r.bytes("error", MAX_RECEIPT_ERROR)?).map_err(|_| DecodeError::Invalid("receipt error utf-8"))?;
        if ok != error.is_empty() || (ok && exit_code != 0) {
            return Err(DecodeError::Invalid("receipt status"));
        }
        let error = (!ok).then(|| error.to_string());
        let return_data = r.bytes("return", bombyx_vm::MAX_RETURN)?.to_vec();
        let m = r.count("appended", MAX_APPENDED)?;
        let mut appended = Vec::with_capacity(m);
        for _ in 0..m {
            appended.push(TxOut::read(&mut r)?);
        }
        let k = r.count("logs", bombyx_vm::MAX_LOGS)?;
        let mut logs = Vec::with_capacity(k);
        for _ in 0..k {
            let program = r.id()?;
            logs.push(bombyx_vm::Log { program, data: r.bytes("log", bombyx_vm::MAX_LOG_BYTES)?.to_vec() });
        }
        v.push(ContractReceipt { tx, ok, gas_used, exit_code, error, return_data, appended, logs });
    }
    r.finish()?;
    Ok(v)
}

pub fn encode_seat(paid: bool, fees: u64) -> [u8; 9] {
    let mut b = [0u8; 9];
    b[0] = u8::from(paid);
    b[1..].copy_from_slice(&fees.to_be_bytes());
    b
}

pub fn decode_seat(b: &[u8]) -> Result<(bool, u64), DecodeError> {
    let b: &[u8; 9] = b.try_into().map_err(|_| DecodeError::Invalid("seat record length"))?;
    let paid = match b[0] {
        0 => false,
        1 => true,
        _ => return Err(DecodeError::Invalid("seat paid flag")),
    };
    Ok((paid, u64::from_be_bytes(b[1..].try_into().map_err(|_| DecodeError::Invalid("seat fees"))?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bombyx_crypto::Address;
    use bombyx_primitives::{Amount, Hash32};

    #[test]
    fn receipt_roundtrip_allows_max_withdrawals_plus_refund() {
        let appended = vec![TxOut::pay(Amount::from_atoms(1).unwrap(), Address(Hash32([7; 32]))); bombyx_vm::MAX_WITHDRAWALS + 1];
        let r = ContractReceipt {
            tx: 0,
            ok: true,
            gas_used: 123_456,
            exit_code: 0,
            error: None,
            return_data: vec![1, 2, 3],
            appended,
            logs: vec![],
        };
        let enc = encode_receipts(std::slice::from_ref(&r));
        assert_eq!(decode_receipts(&enc).unwrap(), vec![r]);
    }
}
