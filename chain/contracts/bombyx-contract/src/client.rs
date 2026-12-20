//! Instructions built outside the VM, for tests and clients. `#[program]` generates a builder for each instruction in the
//! module `ix`: `ix::transfer(from, to, 400)` takes the instruction's account IDs in order, then its arguments.

use alloc::vec::Vec;

use crate::Id;
use crate::idl::AccountSpec;

/// An encoded instruction with its accounts and an optional deposit. The program ID is supplied when it is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    /// Tag byte followed by the encoded arguments.
    pub data: Vec<u8>,
    /// Account IDs in order, each with its writable flag.
    pub accounts: Vec<(Id, bool)>,
    /// `(account index, atoms)` added to that account before the program runs.
    pub deposit: Option<(u8, u64)>,
}

impl Instruction {
    #[doc(hidden)]
    pub fn new(tag: u8, specs: &[AccountSpec], ids: &[Id], args: &[&[u8]]) -> Self {
        assert_eq!(specs.len(), ids.len(), "instruction takes {} accounts", specs.len());
        let mut data = Vec::from([tag]);
        for a in args {
            data.extend_from_slice(a);
        }
        let accounts = ids.iter().zip(specs).map(|(id, s)| (*id, s.writable)).collect();
        Instruction { data, accounts, deposit: None }
    }

    /// Deposits `atoms` into `account`, which must be one of this instruction's writable accounts.
    ///
    /// # Panics
    /// If `account` is not a writable account of this instruction.
    pub fn deposit(mut self, account: impl Into<Id>, atoms: u64) -> Self {
        let id = account.into();
        let i = self
            .accounts
            .iter()
            .position(|(a, w)| *a == id && *w)
            .expect("the deposit account must be a writable account of this instruction");
        self.deposit = Some((u8::try_from(i).expect("at most 255 accounts"), atoms));
        self
    }
}
