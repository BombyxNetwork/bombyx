use std::collections::BTreeMap;

use bombyx_crypto::Address;
use bombyx_primitives::{Hash32, tagged_hash};
use bombyx_tx::CallBody;
use bombyx_vm::{Account, Env, Failure, program_id, validate_code};

use crate::ChainError;
use crate::contract::{self, Accounts};

#[derive(Default)]
pub struct Sandbox {
    accounts: BTreeMap<Hash32, Account>,
    pub env: Env,
    deploys: u64,
}

#[derive(Debug)]
pub struct Report {
    pub failure: Option<Failure>,
    pub gas_used: u64,
    pub logs: Vec<bombyx_vm::Log>,
    pub return_data: Vec<u8>,
    pub appended: Vec<(Address, u64)>,
    pub fee_refund: u64,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.failure.is_none()
    }
}

impl Accounts for Sandbox {
    fn load(&mut self, id: &Hash32) -> Result<Option<Account>, ChainError> {
        Ok(self.accounts.get(id).cloned())
    }

    fn put(&mut self, id: Hash32, a: Option<Account>) {
        match a {
            Some(a) => self.accounts.insert(id, a),
            None => self.accounts.remove(&id),
        };
    }
}

impl Sandbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a sandbox preloaded with the genesis system programs (`brc1`, `multisig`, `escrow`, `airdrop`, `wbomx`).
    pub fn with_system_programs() -> Self {
        let mut sb = Self::new();
        for (name, code) in bombyx_vm::system::PROGRAMS {
            let id = bombyx_vm::system_program_id(name);
            sb.deploy_at(id, code, None).expect("system program deploy");
        }
        sb
    }

    /// Advances the sandbox block environment (`height`, `mining_height`, and `time`).
    pub fn advance(&mut self, blocks: u64, secs: u64) {
        self.env.height = self.env.height.saturating_add(blocks);
        self.env.mining_height = self.env.mining_height.saturating_add(blocks);
        self.env.time = self.env.time.saturating_add(secs);
    }

    pub fn deploy(&mut self, code: &[u8]) -> Result<Hash32, Failure> {
        self.deploy_by(code, None)
    }

    pub fn deploy_by(&mut self, code: &[u8], authority: Option<Address>) -> Result<Hash32, Failure> {
        validate_code(code)?;
        self.deploys += 1;
        let id = program_id(&tagged_hash(b"bombyx/sandbox-deploy", &self.deploys.to_le_bytes()), 0);
        self.install(id, code, authority)
    }

    pub fn deploy_at(&mut self, id: Hash32, code: &[u8], authority: Option<Address>) -> Result<Hash32, Failure> {
        validate_code(code)?;
        self.install(id, code, authority)
    }

    fn install(&mut self, id: Hash32, code: &[u8], authority: Option<Address>) -> Result<Hash32, Failure> {
        match contract::deploy(self, id, code, authority) {
            Ok(true) => Ok(id),
            Ok(false) => Err(Failure::Access(contract::DEPLOY_OCCUPIED)),
            Err(_) => Err(Failure::Internal("sandbox deploy")),
        }
    }

    pub fn call(&mut self, body: &CallBody, signers: &[Address]) -> Report {
        if let Err(e) = body.check() {
            return Report { failure: Some(Failure::BadCall(e)), gas_used: 0, logs: vec![], return_data: vec![], appended: vec![], fee_refund: 0 };
        }
        let env = self.env;
        let ids = signers.iter().map(|a| a.0).collect();
        match contract::call(self, body, ids, signers.first().copied(), env) {
            Ok(c) => Report {
                failure: c.failure(),
                gas_used: c.outcome.gas_used,
                logs: c.outcome.logs,
                return_data: c.outcome.return_data,
                appended: c
                    .withdrawals
                    .iter()
                    .filter_map(|o| Some((o.lock.signer()?, o.value.atoms())))
                    .chain(signers.first().filter(|_| c.returned > 0).map(|a| (*a, c.returned)))
                    .collect(),
                fee_refund: c.fee_refund,
            },
            Err(_) => Report {
                failure: Some(Failure::Internal("sandbox call (deposit without signer?)")),
                gas_used: 0,
                logs: vec![],
                return_data: vec![],
                appended: vec![],
                fee_refund: 0,
            },
        }
    }

    pub fn account(&self, id: &Hash32) -> Option<&Account> {
        self.accounts.get(id)
    }

    pub fn airdrop(&mut self, id: Hash32, atoms: u64) {
        let a = self.accounts.entry(id).or_insert_with(|| Account::unowned(0));
        a.balance = a.balance.checked_add(atoms).expect("sandbox airdrop overflows balance");
    }

    pub fn set_account(&mut self, id: Hash32, a: Account) {
        self.accounts.insert(id, a);
    }
}
