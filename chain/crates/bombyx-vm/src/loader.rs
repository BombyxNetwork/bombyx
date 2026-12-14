use bombyx_crypto::Address;
use bombyx_primitives::{Hash32, ID_LEN, MAX_AMOUNT, domain, tagged_hash32};

use crate::account::min_balance;
use crate::exec::{Call, Failure, Outcome};
use crate::fuel::{self, per_bytes};
use crate::{ACCOUNT_FIXED_LEN, Account, MAX_ACCOUNT_DATA, MAX_INPUT, MAX_SIGNERS, loader_id};

pub const META_HEADER: usize = 1 + ID_LEN;

pub const OP_SET_IDL: u8 = 0;
pub const OP_SET_AUTHORITY: u8 = 1;

pub fn program_meta_id(program: &Hash32) -> Hash32 {
    tagged_hash32(domain::PROGRAM_META, program.as_bytes())
}

pub fn deploy_deposit(code_len: usize) -> u64 {
    min_balance(code_len).saturating_add(min_balance(META_HEADER))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub authority: Option<Address>,
    pub idl: Vec<u8>,
}

fn take_hash(b: &[u8]) -> Option<Hash32> {
    Some(Hash32(b.try_into().ok()?))
}

fn encode_authority(v: &mut Vec<u8>, a: Option<Address>, pad: bool) {
    match a {
        Some(a) => {
            v.push(1);
            v.extend_from_slice(a.0.as_bytes());
        }
        None => {
            v.push(0);
            if pad {
                v.extend_from_slice(Hash32::ZERO.as_bytes());
            }
        }
    }
}

impl Meta {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(META_HEADER + self.idl.len());
        encode_authority(&mut v, self.authority, true);
        v.extend_from_slice(&self.idl);
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self, &'static str> {
        if b.len() > MAX_ACCOUNT_DATA {
            return Err("program metadata too long");
        }
        let head = b.get(..META_HEADER).ok_or("program metadata truncated")?;
        let key = take_hash(&head[1..]).ok_or("program metadata authority")?;
        let authority = match head[0] {
            0 if key == Hash32::ZERO => None,
            0 => return Err("renounced authority must be zero"),
            1 => Some(Address(key)),
            _ => return Err("bad authority flag"),
        };
        Ok(Self { authority, idl: b[META_HEADER..].to_vec() })
    }

    pub fn of(account: &Account) -> Option<Self> {
        if account.owner != loader_id() || account.executable {
            return None;
        }
        Self::decode(&account.data).ok()
    }

    pub fn account(&self) -> Account {
        let data = self.encode();
        Account { owner: loader_id(), balance: min_balance(data.len()), data, executable: false }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoaderIx {
    SetIdl { program: Hash32, idl: Vec<u8> },
    SetAuthority { program: Hash32, authority: Option<Address> },
}

impl LoaderIx {
    pub fn program(&self) -> &Hash32 {
        match self {
            Self::SetIdl { program, .. } | Self::SetAuthority { program, .. } => program,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        match self {
            Self::SetIdl { program, idl } => {
                v.push(OP_SET_IDL);
                v.extend_from_slice(program.as_bytes());
                v.extend_from_slice(idl);
            }
            Self::SetAuthority { program, authority } => {
                v.push(OP_SET_AUTHORITY);
                v.extend_from_slice(program.as_bytes());
                encode_authority(&mut v, *authority, false);
            }
        }
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self, &'static str> {
        let (&op, rest) = b.split_first().ok_or("empty loader instruction")?;
        let program = rest.get(..ID_LEN).and_then(take_hash).ok_or("loader instruction truncated")?;
        let payload = &rest[ID_LEN..];
        match op {
            OP_SET_IDL => Ok(Self::SetIdl { program, idl: payload.to_vec() }),
            OP_SET_AUTHORITY => {
                let authority = match payload.split_first() {
                    Some((0, [])) => None,
                    Some((1, key)) => Some(Address(take_hash(key).ok_or("bad authority length")?)),
                    Some((0, _)) => return Err("bad authority length"),
                    _ => return Err("bad authority flag"),
                };
                Ok(Self::SetAuthority { program, authority })
            }
            _ => Err("unknown loader instruction"),
        }
    }
}

pub(crate) fn run(call: Call) -> Outcome {
    let failed = |slots, f, fuel_used| Outcome {
        result: Err(f),
        fuel_used,
        slots,
        withdrawals: Vec::new(),
        logs: Vec::new(),
        return_data: Vec::new(),
    };
    let (meta_index, ix) = match shape(&call) {
        Ok(v) => v,
        Err(f) => return failed(call.slots, f, 0),
    };
    let intrinsic = call.slots.iter().fold(fuel::CALL_BASE, |acc, s| {
        acc.saturating_add(fuel::ACCOUNT_LOAD).saturating_add(per_bytes(s.account.as_ref().map_or(0, |a| a.data.len())))
    });
    if call.fuel_limit < intrinsic {
        return failed(call.slots, Failure::OutOfFuel, call.fuel_limit);
    }
    match apply(&call, meta_index, ix) {
        Ok((account, refund)) => {
            let cost = fuel::account_write(ACCOUNT_FIXED_LEN + account.data.len());
            let Some(fuel_used) = intrinsic.checked_add(cost).filter(|u| *u <= call.fuel_limit) else {
                return failed(call.slots, Failure::OutOfFuel, call.fuel_limit);
            };
            let mut slots = call.slots;
            slots[meta_index].account = Some(account);
            Outcome { result: Ok(()), fuel_used, slots, withdrawals: refund.into_iter().collect(), logs: Vec::new(), return_data: Vec::new() }
        }
        Err(f) => failed(call.slots, f, intrinsic),
    }
}

fn shape(call: &Call) -> Result<(usize, LoaderIx), Failure> {
    if call.input.len() > MAX_INPUT {
        return Err(Failure::BadCall("input too large"));
    }
    if call.signers.len() > MAX_SIGNERS {
        return Err(Failure::BadCall("too many signers"));
    }
    let ix = LoaderIx::decode(&call.input).map_err(Failure::BadCall)?;
    if call.slots.len() != 2 || call.program > 1 {
        return Err(Failure::BadCall("loader call takes exactly the program metadata account"));
    }
    let meta = 1 - call.program;
    let slot = &call.slots[meta];
    if slot.id != program_meta_id(ix.program()) || !slot.writable {
        return Err(Failure::BadCall("declared account is not the writable program metadata account"));
    }
    if let Some((i, amt)) = call.deposit {
        if i != meta {
            return Err(Failure::BadCall("loader deposit must target the program metadata account"));
        }
        if amt == 0 || amt > MAX_AMOUNT {
            return Err(Failure::BadCall("deposit amount out of range"));
        }
    }
    Ok((meta, ix))
}

fn apply(call: &Call, meta_index: usize, ix: LoaderIx) -> Result<(Account, Option<(Address, u64)>), Failure> {
    let acc = call.slots[meta_index].account.as_ref().ok_or(Failure::Access("program metadata account does not exist"))?;
    if acc.owner != loader_id() || acc.executable {
        return Err(Failure::Access("account is not a program metadata account"));
    }
    let meta = Meta::decode(&acc.data).map_err(|_| Failure::Internal("malformed program metadata"))?;
    let authority = meta.authority.ok_or(Failure::Access("program metadata authority renounced"))?;
    if !call.signers.contains(&authority.0) {
        return Err(Failure::Access("missing program metadata authority signature"));
    }
    let next = match ix {
        LoaderIx::SetIdl { idl, .. } => Meta { idl, ..meta },
        LoaderIx::SetAuthority { authority, .. } => Meta { authority, ..meta },
    };
    let data = next.encode();
    if data.len() > MAX_ACCOUNT_DATA {
        return Err(Failure::Limit("account data too large"));
    }
    let deposited = call.deposit.map_or(0, |(_, amt)| amt);
    let balance = acc.balance.checked_add(deposited).filter(|b| *b <= MAX_AMOUNT).ok_or(Failure::Limit("balance overflow"))?;
    let required = min_balance(data.len());
    let excess = balance.checked_sub(required).ok_or(Failure::BelowMinBalance(meta_index))?;
    let refund = (excess > 0).then_some((authority, excess));
    Ok((Account { owner: loader_id(), balance: required, data, executable: false }, refund))
}
