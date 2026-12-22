use bombyx_primitives::{Amount, Hash32};

use crate::codec::{DecodeError, Reader, Writer};
use crate::lock::{read_amount, read_flag};

pub const MAX_CODE_BYTES: usize = 512 * 1024;
pub const MAX_CALL_DATA: usize = 16 * 1024;
pub const MAX_CALL_ACCOUNTS: usize = 31;

pub const MIN_GAS_PRICE: u64 = 1;
pub const CALL_BASE_GAS: u64 = 10_000;
pub const ACCOUNT_LOAD_GAS: u64 = 4_000;
pub const LOAD_PER_BYTE_GAS: u64 = 28;
pub const ACCOUNT_WRITE_BASE_GAS: u64 = 120_000;
pub const ACCOUNT_WRITE_PER_BYTE_GAS: u64 = 10;
pub const ACCOUNT_FIXED_LEN: u64 = 45;

pub const PROGRAM_META_HEADER: u64 = 33;

pub fn deploy_gas(code_len: usize) -> u64 {
    let len = code_len as u64;
    let write = |n: u64| ACCOUNT_WRITE_BASE_GAS + ACCOUNT_WRITE_PER_BYTE_GAS * (ACCOUNT_FIXED_LEN + n);
    LOAD_PER_BYTE_GAS * len + write(len) + write(PROGRAM_META_HEADER)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccountMeta {
    pub id: Hash32,
    pub writable: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Deposit {
    pub account: u8,
    pub amount: Amount,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CallBody {
    pub program: Hash32,
    pub accounts: Vec<AccountMeta>,
    pub data: Vec<u8>,
    pub deposit: Option<Deposit>,
    pub gas_limit: u64,
    pub gas_price: u64,
}

impl CallBody {
    pub fn write(&self, w: &mut Writer) {
        w.id(&self.program).count(self.accounts.len());
        for a in &self.accounts {
            w.id(&a.id).u8(u8::from(a.writable));
        }
        w.bytes(&self.data);
        match &self.deposit {
            None => {
                w.u8(0);
            }
            Some(d) => {
                w.u8(1).u8(d.account).u64(d.amount.atoms());
            }
        }
        w.u64(self.gas_limit).u64(self.gas_price);
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let program = r.id()?;
        let n = r.count("accounts", MAX_CALL_ACCOUNTS)?;
        let mut accounts = Vec::with_capacity(n);
        for _ in 0..n {
            accounts.push(AccountMeta { id: r.id()?, writable: read_flag(r)? });
        }
        let data = r.bytes("call data", MAX_CALL_DATA)?.to_vec();
        let deposit = if read_flag(r)? { Some(Deposit { account: r.u8()?, amount: read_amount(r)? }) } else { None };
        Ok(Self { program, accounts, data, deposit, gas_limit: r.u64()?, gas_price: r.u64()? })
    }

    pub fn check(&self) -> Result<(), &'static str> {
        if self.gas_price < MIN_GAS_PRICE {
            return Err("gas_price below minimum");
        }
        if self.gas_limit < self.min_gas_limit() {
            return Err("gas_limit below the call's fixed cost");
        }
        let mut ids: Vec<&Hash32> = self.accounts.iter().map(|a| &a.id).collect();
        ids.push(&self.program);
        ids.sort_unstable();
        if ids.windows(2).any(|w| w[0] == w[1]) {
            return Err("duplicate account (or program declared as account)");
        }
        if let Some(d) = &self.deposit {
            if d.amount == Amount::ZERO {
                return Err("zero deposit");
            }
            if !self.accounts.get(usize::from(d.account)).is_some_and(|a| a.writable) {
                return Err("deposit target is not a writable declared account");
            }
        }
        Ok(())
    }

    pub fn deposit_amount(&self) -> Amount {
        self.deposit.map_or(Amount::ZERO, |d| d.amount)
    }

    pub fn min_gas_limit(&self) -> u64 {
        CALL_BASE_GAS + ACCOUNT_LOAD_GAS * (1 + self.accounts.len() as u64)
    }

    pub fn min_fee(&self) -> Option<u64> {
        self.gas_limit.checked_mul(self.gas_price)
    }
}
