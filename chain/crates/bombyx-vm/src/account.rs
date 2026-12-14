use bombyx_primitives::{Hash32, Hash48, ID_LEN, MAX_AMOUNT, TaggedHasher32, domain, tagged_hash, tagged_hash32};

use crate::{MAX_ACCOUNT_DATA, MAX_CODE_BYTES, MAX_SEED_LEN, MAX_SEEDS};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub owner: Hash32,
    pub balance: u64,
    pub data: Vec<u8>,
    pub executable: bool,
}

pub const UNOWNED: Hash32 = Hash32::ZERO;

const FLAG_EXECUTABLE: u8 = 1;
pub const ACCOUNT_FIXED_LEN: usize = ID_LEN + 8 + 1 + 4;

impl Account {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(ACCOUNT_FIXED_LEN + self.data.len());
        v.extend_from_slice(self.owner.as_bytes());
        v.extend_from_slice(&self.balance.to_le_bytes());
        v.push(if self.executable { FLAG_EXECUTABLE } else { 0 });
        let len = u32::try_from(self.data.len()).expect("account data ≤ MAX_CODE_BYTES fits u32");
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(&self.data);
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self, &'static str> {
        let fixed = b.get(..ACCOUNT_FIXED_LEN).ok_or("account truncated")?;
        let (owner, rest) = fixed.split_at(ID_LEN);
        let (balance, rest) = rest.split_at(8);
        let (flags, len) = rest.split_at(1);
        let owner = Hash32(owner.try_into().map_err(|_| "owner")?);
        let balance = u64::from_le_bytes(balance.try_into().map_err(|_| "balance")?);
        if balance > MAX_AMOUNT {
            return Err("balance above MAX_AMOUNT");
        }
        let executable = match flags[0] {
            0 => false,
            FLAG_EXECUTABLE => true,
            _ => return Err("reserved account flags"),
        };
        let len = usize::try_from(u32::from_le_bytes(len.try_into().map_err(|_| "data_len")?)).map_err(|_| "data_len")?;
        let max = if executable { MAX_CODE_BYTES } else { MAX_ACCOUNT_DATA };
        if len > max {
            return Err("account data too long");
        }
        let data = &b[ACCOUNT_FIXED_LEN..];
        if data.len() != len {
            return Err(if data.len() < len { "account truncated" } else { "trailing bytes after account" });
        }
        Ok(Self { owner, balance, data: data.to_vec(), executable })
    }

    pub fn unowned(balance: u64) -> Self {
        Self { owner: UNOWNED, balance, data: Vec::new(), executable: false }
    }

    pub fn is_unowned(&self) -> bool {
        self.owner == UNOWNED && self.data.is_empty() && !self.executable
    }

    pub fn value_hash(&self) -> Hash48 {
        tagged_hash(domain::STATE_ACCOUNT, &self.encode())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub id: Hash32,
    pub account: Option<Account>,
    pub writable: bool,
}

pub fn loader_id() -> Hash32 {
    tagged_hash32(domain::LOADER, b"")
}

pub fn program_id(txid: &Hash48, index: u16) -> Hash32 {
    let mut h = TaggedHasher32::new(domain::PROGRAM_ID);
    h.update(txid.as_bytes()).update(&index.to_le_bytes());
    h.finalize()
}

pub fn encode_seeds(seeds: &[&[u8]]) -> Option<Vec<u8>> {
    if seeds.len() > MAX_SEEDS || seeds.iter().any(|s| s.len() > MAX_SEED_LEN) {
        return None;
    }
    let mut v = vec![u8::try_from(seeds.len()).ok()?];
    for s in seeds {
        v.push(u8::try_from(s.len()).ok()?);
        v.extend_from_slice(s);
    }
    Some(v)
}

pub(crate) fn seeds_len(b: &[u8]) -> Result<usize, &'static str> {
    let n = usize::from(*b.first().ok_or("empty seeds")?);
    if n > MAX_SEEDS {
        return Err("too many seeds");
    }
    let mut at = 1;
    for _ in 0..n {
        let l = usize::from(*b.get(at).ok_or("truncated seeds")?);
        if l > MAX_SEED_LEN {
            return Err("seed too long");
        }
        at += 1 + l;
        if at > b.len() {
            return Err("truncated seeds");
        }
    }
    Ok(at)
}

pub fn pda(program: &Hash32, seeds: &[u8]) -> Result<Hash32, &'static str> {
    if seeds_len(seeds)? != seeds.len() {
        return Err("trailing bytes after seeds");
    }
    let mut h = TaggedHasher32::new(domain::PDA);
    h.update(program.as_bytes()).update(seeds);
    Ok(h.finalize())
}

pub const ACCOUNT_OVERHEAD_BYTES: u64 = 400;
pub const STORAGE_ATOMS_PER_BYTE: u64 = 1_000;

pub fn min_balance(len: usize) -> u64 {
    (ACCOUNT_OVERHEAD_BYTES.saturating_add(len as u64)).saturating_mul(STORAGE_ATOMS_PER_BYTE)
}
