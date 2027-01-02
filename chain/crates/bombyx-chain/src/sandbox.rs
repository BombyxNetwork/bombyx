use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::sync::Arc;

use bombyx_crypto::Address;
use bombyx_primitives::{Hash32, tagged_hash};
use bombyx_tx::CallBody;
use bombyx_vm::{Account, Env, ExecutionTrace, Failure, loader_id, min_balance, program_id, validate_code};

use crate::ChainError;
use crate::contract::{self, Accounts};

#[derive(Clone, Debug)]
enum Prank {
    Once(Vec<Address>),
    Active(Vec<Address>),
}

type AccountLoader = Arc<dyn Fn(&Hash32) -> Option<Account> + Send + Sync>;

/// Captured sandbox state that can be restored via [`Sandbox::revert`].
#[derive(Clone, Debug)]
pub struct SandboxSnapshot {
    accounts: BTreeMap<Hash32, Account>,
    fetched: HashSet<Hash32>,
    env: Env,
    deploys: u64,
    labels: HashMap<Hash32, String>,
}

pub struct Sandbox {
    accounts: BTreeMap<Hash32, Account>,
    fetched: HashSet<Hash32>,
    loader: Option<AccountLoader>,
    pub env: Env,
    deploys: u64,
    labels: HashMap<Hash32, String>,
    prank: Option<Prank>,
    verbosity: u8,
    last_trace: Option<ExecutionTrace>,
}

impl Default for Sandbox {
    fn default() -> Self {
        Self::new()
    }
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
        if let Some(a) = self.accounts.get(id) {
            return Ok(Some(a.clone()));
        }
        if !self.fetched.contains(id)
            && let Some(loader) = &self.loader
        {
            self.fetched.insert(*id);
            if let Some(a) = loader(id) {
                self.accounts.insert(*id, a.clone());
                return Ok(Some(a));
            }
        }
        Ok(None)
    }

    fn put(&mut self, id: Hash32, a: Option<Account>) {
        self.fetched.insert(id);
        match a {
            Some(a) => self.accounts.insert(id, a),
            None => self.accounts.remove(&id),
        };
    }
}

fn env_verbosity() -> u8 {
    std::env::var("REEL_TRACE")
        .ok()
        .and_then(|v| v.parse::<u8>().ok())
        .unwrap_or(0)
}

fn record_gas_if_enabled(program: &str, op: Option<u8>, gas_used: u64, ok: bool) {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Ok(path) = std::env::var("REEL_GAS_LOG") else { return };
    if path.is_empty() {
        return;
    }
    let op_str = op.map_or_else(|| "none".to_string(), |o| format!("op{o}"));
    let line = format!("{program}\t{op_str}\t{gas_used}\t{}\n", u8::from(ok));
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) else {
        return;
    };
    let _ = f.write_all(line.as_bytes());
}

impl Sandbox {
    pub fn new() -> Self {
        let mut labels = HashMap::new();
        labels.insert(loader_id(), "loader".to_string());
        Self {
            accounts: BTreeMap::new(),
            fetched: HashSet::new(),
            loader: None,
            env: Env::default(),
            deploys: 0,
            labels,
            prank: None,
            verbosity: env_verbosity(),
            last_trace: None,
        }
    }

    /// Installs a lazy remote-state loader (e.g. for live RPC forking).
    /// Accounts not yet in local state are fetched once on first access and cached locally.
    pub fn set_loader(&mut self, loader: impl Fn(&Hash32) -> Option<Account> + Send + Sync + 'static) {
        self.loader = Some(Arc::new(loader));
    }

    /// Lazily fetches account `id` via the installed loader if not already cached locally.
    pub fn fetch_account(&mut self, id: &Hash32) -> Option<&Account> {
        let _ = <Self as Accounts>::load(self, id);
        self.accounts.get(id)
    }

    /// Creates a sandbox preloaded with the genesis system programs (`brc1`, `multisig`, `escrow`, `airdrop`, `wbomx`).
    pub fn with_system_programs() -> Self {
        let mut sb = Self::new();
        for (name, code) in bombyx_vm::system::PROGRAMS {
            let id = bombyx_vm::system_program_id(name);
            sb.deploy_at(id, code, None).expect("system program deploy");
            sb.label(id, name);
        }
        sb
    }

    /// Advances the sandbox block environment (`height`, `mining_height`, and `time`).
    pub fn advance(&mut self, blocks: u64, secs: u64) {
        self.env.height = self.env.height.saturating_add(blocks);
        self.env.mining_height = self.env.mining_height.saturating_add(blocks);
        self.env.time = self.env.time.saturating_add(secs);
    }

    /// Sets the block timestamp (`env.time`) to an exact Unix timestamp (Foundry `vm.warp`).
    pub fn warp(&mut self, time: u64) {
        self.env.time = time;
    }

    /// Advances the block timestamp by `secs` seconds (Foundry `skip`).
    pub fn skip_time(&mut self, secs: u64) {
        self.env.time = self.env.time.saturating_add(secs);
    }

    /// Sets the ledger block height (`env.height`) (Foundry `vm.roll`).
    pub fn roll(&mut self, height: u64) {
        self.env.height = height;
    }

    /// Sets the mining block height (`env.mining_height`).
    pub fn roll_mining(&mut self, mining_height: u64) {
        self.env.mining_height = mining_height;
    }

    /// Assigns a human-readable label to an account or program ID for traces and gas reports (Foundry `vm.label`).
    pub fn label(&mut self, id: Hash32, name: impl Into<String>) {
        self.labels.insert(id, name.into());
    }

    /// Returns all registered account/program labels.
    pub fn labels(&self) -> &HashMap<Hash32, String> {
        &self.labels
    }

    /// Sets trace verbosity (`0` = off, `1` = headers, `2` = logs, `3` = failing CPI traces, `4` = all CPI traces + diffs).
    pub fn set_verbosity(&mut self, verbosity: u8) {
        self.verbosity = verbosity;
    }

    /// Returns the structured [`ExecutionTrace`] from the most recent call (when verbosity > 0).
    pub fn last_trace(&self) -> Option<&ExecutionTrace> {
        self.last_trace.as_ref()
    }

    /// Formats the most recent call's trace tree using this sandbox's registered account labels.
    pub fn format_last_trace(&self, verbosity: u8) -> String {
        match &self.last_trace {
            Some(t) => t.format_tree(&self.labels, verbosity),
            None => "(no trace captured; call sb.set_verbosity(4) or run with `reel test -vvvv`)\n".to_string(),
        }
    }

    /// Captures a snapshot of all accounts, environment, deploy counter, and labels (Foundry `vm.snapshot`).
    pub fn snapshot(&self) -> SandboxSnapshot {
        SandboxSnapshot {
            accounts: self.accounts.clone(),
            fetched: self.fetched.clone(),
            env: self.env,
            deploys: self.deploys,
            labels: self.labels.clone(),
        }
    }

    /// Restores the sandbox to a previously captured [`SandboxSnapshot`] (Foundry `vm.revertTo`).
    pub fn revert(&mut self, snap: SandboxSnapshot) {
        self.accounts = snap.accounts;
        self.fetched = snap.fetched;
        self.env = snap.env;
        self.deploys = snap.deploys;
        self.labels = snap.labels;
        self.prank = None;
    }

    /// Overrides the signer list for the **next** call only (Foundry `vm.prank`).
    pub fn prank(&mut self, signer: Address) {
        self.prank = Some(Prank::Once(vec![signer]));
    }

    /// Overrides the signer list with multiple signers for the **next** call only.
    pub fn prank_many(&mut self, signers: Vec<Address>) {
        self.prank = Some(Prank::Once(signers));
    }

    /// Overrides the signer list for all subsequent calls until [`Sandbox::stop_prank`] (Foundry `vm.startPrank`).
    pub fn start_prank(&mut self, signer: Address) {
        self.prank = Some(Prank::Active(vec![signer]));
    }

    /// Overrides the signer list with multiple signers until [`Sandbox::stop_prank`].
    pub fn start_prank_many(&mut self, signers: Vec<Address>) {
        self.prank = Some(Prank::Active(signers));
    }

    /// Clears any active prank signer override (Foundry `vm.stopPrank`).
    pub fn stop_prank(&mut self) {
        self.prank = None;
    }

    /// Sets an account's balance to an exact atom value, creating an unowned account if absent (Foundry `vm.deal`).
    pub fn deal(&mut self, id: Hash32, balance: u64) {
        self.fetched.insert(id);
        let a = self.accounts.entry(id).or_insert_with(|| Account::unowned(0));
        a.balance = balance;
    }

    /// Returns the balance of account `id` in atoms (0 if absent).
    pub fn balance(&self, id: &Hash32) -> u64 {
        self.accounts.get(id).map_or(0, |a| a.balance)
    }

    /// Removes an account from sandbox state.
    pub fn delete_account(&mut self, id: &Hash32) -> Option<Account> {
        self.fetched.insert(*id);
        self.accounts.remove(id)
    }

    /// Replaces the Wasm bytecode at `program_id` in place (Foundry `vm.etch`), creating or updating the executable account.
    pub fn etch(&mut self, program_id: Hash32, code: &[u8]) -> Result<(), Failure> {
        validate_code(code)?;
        self.fetched.insert(program_id);
        let balance = self.accounts.get(&program_id).map_or(0, |a| a.balance).max(min_balance(code.len()));
        self.accounts.insert(
            program_id,
            Account { owner: loader_id(), balance, data: code.to_vec(), executable: true },
        );
        Ok(())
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
        let effective_signers: Vec<Address> = match self.prank.take() {
            Some(Prank::Once(s)) => s,
            Some(Prank::Active(s)) => {
                self.prank = Some(Prank::Active(s.clone()));
                s
            }
            None => signers.to_vec(),
        };
        if let Err(e) = body.check() {
            self.last_trace = None;
            return Report {
                failure: Some(Failure::BadCall(e)),
                gas_used: 0,
                logs: vec![],
                return_data: vec![],
                appended: vec![],
                fee_refund: 0,
            };
        }
        let env = self.env;
        let capture_trace = self.verbosity > 0;
        let ids = effective_signers.iter().map(|a| a.0).collect();
        let (rep, trace) = match contract::call_traced(self, body, ids, effective_signers.first().copied(), env, capture_trace) {
            Ok(c) => (
                Report {
                    failure: c.failure(),
                    gas_used: c.outcome.gas_used,
                    logs: c.outcome.logs,
                    return_data: c.outcome.return_data,
                    appended: c
                        .withdrawals
                        .iter()
                        .filter_map(|o| Some((o.lock.signer()?, o.value.atoms())))
                        .chain(effective_signers.first().filter(|_| c.returned > 0).map(|a| (*a, c.returned)))
                        .collect(),
                    fee_refund: c.fee_refund,
                },
                c.trace,
            ),
            Err(_) => (
                Report {
                    failure: Some(Failure::Internal("sandbox call (deposit without signer?)")),
                    gas_used: 0,
                    logs: vec![],
                    return_data: vec![],
                    appended: vec![],
                    fee_refund: 0,
                },
                None,
            ),
        };
        self.last_trace = trace;
        let prog_name = self.labels.get(&body.program).cloned().unwrap_or_else(|| {
            let hex = body.program.to_string();
            format!("{}..{}", &hex[..8], &hex[hex.len() - 6..])
        });
        record_gas_if_enabled(&prog_name, body.data.first().copied(), rep.gas_used, rep.ok());
        if self.verbosity >= 4
            || (self.verbosity == 3 && !rep.ok())
            || (self.verbosity == 2 && (!rep.ok() || !rep.logs.is_empty()))
            || (self.verbosity == 1 && !rep.ok())
        {
            eprint!("{}", self.format_last_trace(self.verbosity));
        }
        rep
    }

    pub fn account(&self, id: &Hash32) -> Option<&Account> {
        self.accounts.get(id)
    }

    pub fn airdrop(&mut self, id: Hash32, atoms: u64) {
        self.fetched.insert(id);
        let a = self.accounts.entry(id).or_insert_with(|| Account::unowned(0));
        a.balance = a.balance.checked_add(atoms).expect("sandbox airdrop overflows balance");
    }

    pub fn set_account(&mut self, id: Hash32, a: Account) {
        self.fetched.insert(id);
        self.accounts.insert(id, a);
    }
}
