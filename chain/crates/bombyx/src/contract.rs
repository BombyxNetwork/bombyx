//! Contract interfaces (IDL), instruction encoding, account addresses and decoded events.

use std::collections::BTreeMap;

use bombyx_crypto::Address;
use bombyx_primitives::{Amount, Hash32};
use bombyx_tx::{AccountMeta, CallBody, Deposit};

pub use bombyx_vm::{MAX_SEED_LEN, MAX_SEEDS, min_balance, program_meta_id};
pub use bombyx_wallet::idl::{AccountSpec, ErrorCode, Event, Field, Idl, Instruction, Ty};

use crate::{Error, Result};

/// Derives a program-derived account address from the program ID and up to 16 seeds of up to 32 bytes.
///
/// Contracts derive the same address with the same seeds in the same order.
pub fn pda(program: &Hash32, seeds: &[&[u8]]) -> Result<Hash32> {
    let encoded = bombyx_vm::encode_seeds(seeds)
        .ok_or_else(|| Error::Invalid(format!("at most {MAX_SEEDS} seeds of at most {MAX_SEED_LEN} bytes each")))?;
    bombyx_vm::pda(program, &encoded).map_err(|e| Error::Invalid(e.to_string()))
}

/// A value for an instruction argument. Conversions exist for integers, `bool`, IDs, addresses and byte strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arg {
    /// An unsigned integer, for `u8`, `u16`, `u32` or `u64` arguments.
    Uint(u64),
    /// A `bool` argument.
    Bool(bool),
    /// A 32-byte `id` argument: an account, program or address.
    Id(Hash32),
    /// Bytes for a `bytes(N)` or `array(N)` argument.
    Bytes(Vec<u8>),
}

macro_rules! uint_arg {
    ($($t:ty),*) => {$(impl From<$t> for Arg { fn from(v: $t) -> Self { Self::Uint(u64::from(v)) } })*};
}
uint_arg!(u8, u16, u32, u64);

impl From<bool> for Arg {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<Hash32> for Arg {
    fn from(v: Hash32) -> Self {
        Self::Id(v)
    }
}

impl From<&Hash32> for Arg {
    fn from(v: &Hash32) -> Self {
        Self::Id(*v)
    }
}

impl From<Address> for Arg {
    fn from(v: Address) -> Self {
        Self::Id(v.0)
    }
}

impl From<&Address> for Arg {
    fn from(v: &Address) -> Self {
        Self::Id(v.0)
    }
}

impl From<Vec<u8>> for Arg {
    fn from(v: Vec<u8>) -> Self {
        Self::Bytes(v)
    }
}

impl From<&[u8]> for Arg {
    fn from(v: &[u8]) -> Self {
        Self::Bytes(v.to_vec())
    }
}

impl<const N: usize> From<[u8; N]> for Arg {
    fn from(v: [u8; N]) -> Self {
        Self::Bytes(v.to_vec())
    }
}

impl From<&str> for Arg {
    fn from(v: &str) -> Self {
        Self::Bytes(v.as_bytes().to_vec())
    }
}

impl Arg {
    fn text(&self) -> String {
        match self {
            Self::Uint(n) => n.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Id(id) => id.to_string(),
            Self::Bytes(b) => format!("hex:{}", hex::encode(b)),
        }
    }
}

/// A contract call: the program, its accounts, the encoded instruction and an optional deposit.
///
/// Build one from an IDL with [`Call::builder`], or from raw parts with [`Call::raw`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub(crate) body: CallBody,
    pub(crate) fuel: Option<u64>,
    pub(crate) errors: Vec<ErrorCode>,
}

impl Call {
    /// Starts a call to `instruction` of `program`, described by `idl`.
    pub fn builder<'a>(program: Hash32, idl: &'a Idl, instruction: &str) -> CallBuilder<'a> {
        CallBuilder {
            idl,
            instruction: idl.instruction(instruction).map_err(Error::Invalid),
            program,
            args: Vec::new(),
            accounts: BTreeMap::new(),
            deposit: None,
            fuel: None,
        }
    }

    /// A call from already encoded instruction data. Each account is `(id, writable)`.
    pub fn raw(program: Hash32, accounts: &[(Hash32, bool)], data: Vec<u8>) -> Self {
        let accounts = accounts.iter().map(|&(id, writable)| AccountMeta { id, writable }).collect();
        let body = CallBody { program, accounts, data, fuel_limit: 0, fuel_price: bombyx_tx::contract::MIN_FUEL_PRICE, deposit: None };
        Self { body, fuel: None, errors: Vec::new() }
    }

    /// Deposits `amount` into the account at position `index` as part of the call.
    pub fn with_deposit(mut self, index: u8, amount: Amount) -> Self {
        self.body.deposit = (amount > Amount::ZERO).then_some(Deposit { account: index, amount });
        self
    }

    /// Uses a fixed fuel limit instead of one measured by simulation.
    pub fn with_fuel(mut self, limit: u64) -> Self {
        self.fuel = Some(limit);
        self
    }

    /// The program being called.
    pub fn program(&self) -> Hash32 {
        self.body.program
    }

    /// The encoded instruction: a one-byte tag followed by the arguments.
    pub fn data(&self) -> &[u8] {
        &self.body.data
    }

    /// The accounts passed to the program, in order, as `(id, writable)`.
    pub fn accounts(&self) -> Vec<(Hash32, bool)> {
        self.body.accounts.iter().map(|a| (a.id, a.writable)).collect()
    }

    pub(crate) fn error_name(&self, code: i32) -> Option<String> {
        self.errors.iter().find(|e| e.code == code).map(|e| e.name.clone())
    }
}

/// Builder returned by [`Call::builder`]. Supply every argument and account the instruction declares.
#[derive(Debug)]
#[must_use]
pub struct CallBuilder<'a> {
    idl: &'a Idl,
    instruction: Result<&'a Instruction>,
    program: Hash32,
    args: Vec<(String, String)>,
    accounts: BTreeMap<String, Hash32>,
    deposit: Option<(String, Amount)>,
    fuel: Option<u64>,
}

impl CallBuilder<'_> {
    /// Sets argument `name`.
    pub fn arg(mut self, name: &str, value: impl Into<Arg>) -> Self {
        self.args.push((name.to_string(), value.into().text()));
        self
    }

    /// Passes `id` as account `name`. Whether it is writable comes from the IDL.
    pub fn account(mut self, name: &str, id: impl Into<AccountId>) -> Self {
        self.accounts.insert(name.to_string(), id.into().0);
        self
    }

    /// Deposits `amount` into account `name` as part of the call, for example to fund a new account's storage.
    pub fn deposit(mut self, name: &str, amount: Amount) -> Self {
        self.deposit = Some((name.to_string(), amount));
        self
    }

    /// Deposits the minimum balance for an account of `data_len` bytes into account `name`.
    pub fn deposit_min(self, name: &str, data_len: usize) -> Result<Self> {
        let amount = Amount::from_atoms(min_balance(data_len)).map_err(|e| Error::Invalid(e.to_string()))?;
        Ok(self.deposit(name, amount))
    }

    /// Uses a fixed fuel limit instead of one measured by simulation.
    pub fn fuel(mut self, limit: u64) -> Self {
        self.fuel = Some(limit);
        self
    }

    /// Encodes the instruction and checks that every declared account was supplied.
    pub fn build(self) -> Result<Call> {
        let ix = self.instruction?;
        if let Some(name) = self.accounts.keys().find(|n| !ix.accounts.iter().any(|a| &a.name == *n)) {
            return Err(Error::Invalid(format!("{}: unknown account {name:?}", ix.name)));
        }
        let missing: Vec<&str> = ix.accounts.iter().filter(|a| !self.accounts.contains_key(&a.name)).map(|a| a.name.as_str()).collect();
        if !missing.is_empty() {
            return Err(Error::Invalid(format!("{}: missing accounts {}", ix.name, missing.join(", "))));
        }
        let accounts = ix.accounts.iter().map(|a| AccountMeta { id: self.accounts[&a.name], writable: a.writable }).collect();
        let data = self.idl.encode(&ix.name, &self.args, &|s| bombyx_wallet::parse_id(s).map(|h| h.0))?;
        let deposit = match self.deposit {
            None => None,
            Some((name, amount)) => {
                let index = ix.accounts.iter().position(|a| a.name == name)
                    .ok_or_else(|| Error::Invalid(format!("{}: unknown deposit account {name:?}", ix.name)))?;
                let account = u8::try_from(index).map_err(|_| Error::Invalid("too many accounts".into()))?;
                (amount > Amount::ZERO).then_some(Deposit { account, amount })
            }
        };
        let body = CallBody { program: self.program, accounts, data, fuel_limit: 0, fuel_price: bombyx_tx::contract::MIN_FUEL_PRICE, deposit };
        Ok(Call { body, fuel: self.fuel, errors: self.idl.errors.clone() })
    }
}

/// An account ID accepted by [`CallBuilder::account`]: a [`Hash32`] or an [`Address`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountId(pub Hash32);

impl From<Hash32> for AccountId {
    fn from(v: Hash32) -> Self {
        Self(v)
    }
}

impl From<&Hash32> for AccountId {
    fn from(v: &Hash32) -> Self {
        Self(*v)
    }
}

impl From<Address> for AccountId {
    fn from(v: Address) -> Self {
        Self(v.0)
    }
}

impl From<&Address> for AccountId {
    fn from(v: &Address) -> Self {
        Self(v.0)
    }
}

/// An event decoded with a program's IDL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedEvent {
    /// Event name from the IDL.
    pub name: String,
    /// Field names and values. Integers and booleans are decimal text, IDs and bytes are hex.
    pub fields: Vec<(String, String)>,
}

impl DecodedEvent {
    /// The value of field `name`, if the event has it.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// Decodes one log entry as an event declared in `idl`. Returns `None` for logs that are not such an event.
pub fn decode_event(idl: &Idl, log: &[u8]) -> Option<DecodedEvent> {
    let (name, fields) = idl.decode_event(log)?;
    Some(DecodedEvent { name: name.to_string(), fields: fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect() })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const IDL: &str = r#"{"bombyx_idl":1,"name":"counter","version":"0.1.0","instructions":[{"tag":0,"name":"init","accounts":[{"name":"counter","writable":true,"signer":false}],"args":[{"name":"owner","type":"id"}]},{"tag":1,"name":"bump","accounts":[{"name":"counter","writable":true,"signer":false}],"args":[{"name":"by","type":"u64"}]}],"events":[{"name":"bumped","topic":"62756d7065640000","fields":[{"name":"counter","type":"id"},{"name":"value","type":"u64"}]}],"errors":[{"name":"NOT_OWNER","code":100}]}"#;

    #[test]
    fn builds_calls_from_the_idl() {
        let idl = Idl::parse(IDL).unwrap();
        let program = Hash32([7; 32]);
        let counter = pda(&program, &[b"counter", &[9; 32]]).unwrap();
        let call = Call::builder(program, &idl, "bump").arg("by", 5u64).account("counter", counter).build().unwrap();
        assert_eq!(call.data(), &[1, 5, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(call.accounts(), vec![(counter, true)]);
        assert_eq!(call.error_name(100).as_deref(), Some("NOT_OWNER"));
        let init = Call::builder(program, &idl, "init").arg("owner", Hash32([3; 32])).account("counter", counter)
            .deposit_min("counter", 40).unwrap().build().unwrap();
        assert_eq!(init.data()[0], 0);
        assert_eq!(&init.data()[1..], &[3; 32]);
        assert_eq!(init.body.deposit.unwrap().amount.atoms(), min_balance(40));
        assert!(Call::builder(program, &idl, "bump").arg("by", 5u64).build().is_err());
        assert!(Call::builder(program, &idl, "nope").build().is_err());
        assert!(Call::builder(program, &idl, "bump").arg("by", 1u64).account("counter", counter).account("x", counter).build().is_err());
    }

    #[test]
    fn pda_rejects_long_seeds() {
        assert!(pda(&Hash32([1; 32]), &[&[0; 33]]).is_err());
        assert_ne!(pda(&Hash32([1; 32]), &[b"a"]).unwrap(), pda(&Hash32([1; 32]), &[b"b"]).unwrap());
    }
}
