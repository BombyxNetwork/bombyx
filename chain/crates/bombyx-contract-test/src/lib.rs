//! Contract test framework. Add it to a contract project's `dev-dependencies` and run `cargo test` on the host. Tests import the
//! contract crate (crate types `cdylib` and `rlib`) and build calls with the `ix` module that `#[program]` generates:
//!
//! ```ignore
//! use bombyx_contract_test::*;
//! use my_counter::{Counter, ix};
//!
//! #[test]
//! fn counter() {
//!     let mut sb = Sandbox::new();
//!     let program = sb.deploy(&wasm!()).unwrap();
//!     let owner = user(1);
//!     let counter = pda_of(&program, &[b"counter", owner.0.as_bytes()]);
//!     let rep = sb.send(program, ix::init(counter, owner).deposit(counter, min_balance(Counter::LEN)), &[owner]);
//!     assert!(rep.ok(), "{:?}", rep.failure);
//!     assert_eq!(sb.state::<Counter>(counter), Some(Counter { owner: owner.into(), value: 0 }));
//! }
//! ```
//!
//! [`Sandbox`] runs **the same** deploy/call code as the node (`bombyx-chain`), so account state changes are bit-for-bit identical; only the
//! transaction envelope differs (no UTXOs, fees or signature verification; signers are supplied directly by the test).

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

pub mod fork;
pub mod fuzz;

pub use bombyx_chain::sandbox::{Report, Sandbox, SandboxSnapshot};
pub use bombyx_contract::{Error, Event, State};
pub use bombyx_contract::client::Instruction;
pub use bombyx_crypto::{Address, Keypair, SpendPolicy};
pub use bombyx_primitives::{Amount, Hash32};
pub use bombyx_tx::{AccountMeta, CallBody, Deposit};
pub use bombyx_vm::{Account, AccountDiff, Env, ExecutionTrace, Failure, FrameTrace, min_balance, system_program_id};
pub use fork::{fork, fork_rpc};
pub use fuzz::{FuzzConfig, FuzzRng, InvariantConfig, fuzz, fuzz_with, invariant, invariant_with};

use bombyx_vm::{encode_seeds, pda};

/// Builds a contract package's wasm (`cargo rustc --release --target wasm32v1-none -p <package> --lib --crate-type cdylib`; building
/// only the cdylib keeps link-time optimization when the package also lists `rlib` for tests) and reads the artifact
/// `target/wasm32v1-none/release/<package name with - replaced by _>.wasm`. Each (directory, package) is built at most once per process.
///
/// Passes an explicit `--target-dir <dir>/target`, so the artifact location stays fixed and stale artifacts are never read even when
/// the contract lives in another workspace or `build.target-dir` / `CARGO_TARGET_DIR` is set; this matches `bombyxd contract build`.
/// Also clears `RUSTFLAGS` and `CARGO_BUILD_TARGET` inherited from the outer `cargo test`.
pub fn build_wasm(dir: impl AsRef<Path>, package: &str) -> Vec<u8> {
    type Cache = HashMap<(PathBuf, String), Vec<u8>>;
    static BUILT: Mutex<Option<Cache>> = Mutex::new(None);
    let dir = dir.as_ref().to_path_buf();
    let mut cache = BUILT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let cache = cache.get_or_insert_with(HashMap::new);
    let key = (dir.clone(), package.to_string());
    if let Some(code) = cache.get(&key) {
        return code.clone();
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args(["rustc", "--release", "--target", "wasm32v1-none", "--target-dir"])
        .arg(dir.join("target"))
        .args(["-p", package, "--lib", "--crate-type", "cdylib"])
        .current_dir(&dir)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_BUILD_TARGET")
        .output()
        .expect("run cargo");
    assert!(
        out.status.success(),
        "building {} for wasm32v1-none failed (target installed? `rustup target add wasm32v1-none`):\n{}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    let path = dir.join("target/wasm32v1-none/release").join(format!("{}.wasm", package.replace('-', "_")));
    let code = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    bombyx_vm::validate_code(&code).unwrap_or_else(|e| panic!("{}: invalid wasm module: {e}", path.display()));
    cache.insert(key, code.clone());
    code
}

/// The wasm of the current contract project (the package of the call site): `build_wasm(CARGO_MANIFEST_DIR, CARGO_PKG_NAME)`.
#[macro_export]
macro_rules! wasm {
    () => {
        $crate::build_wasm(env!("CARGO_MANIFEST_DIR"), env!("CARGO_PKG_NAME"))
    };
}

/// A test keypair derived deterministically from a seed byte.
pub fn keypair(i: u8) -> Keypair {
    Keypair::from_seed(&[i; 32])
}

pub fn addr(k: &Keypair) -> Address {
    SpendPolicy::MlDsa65(k.public_key().clone()).address()
}

/// A test address (when no keypair is needed). Its 32 bytes are the signer ID seen by the contract.
pub fn user(i: u8) -> Address {
    addr(&keypair(i))
}

/// Signs `msg` with `k` for `program`, the signature `Ctx::verify_mldsa` accepts there and nowhere else.
pub fn contract_sign(program: &Hash32, k: &Keypair, msg: &[u8; 48]) -> [u8; bombyx_crypto::SIGNATURE_LEN] {
    let mut h = bombyx_primitives::TaggedHasher::new(bombyx_primitives::domain::CONTRACT_SIG);
    h.update(program.as_bytes()).update(msg);
    *k.sign(&h.finalize()).expect("ML-DSA signing").as_bytes()
}

/// The PDA of `program` under the given seeds.
pub fn pda_of(program: &Hash32, seeds: &[&[u8]]) -> Hash32 {
    pda(program, &encode_seeds(seeds).unwrap()).unwrap()
}

/// A writable account.
pub fn w(id: Hash32) -> AccountMeta {
    AccountMeta { id, writable: true }
}

/// A read-only account.
pub fn r(id: Hash32) -> AccountMeta {
    AccountMeta { id, writable: false }
}

/// A call body; `deposit = Some((account index, atoms))`. Gas limit 10 million, price 1.
pub fn call(program: Hash32, accounts: Vec<AccountMeta>, data: Vec<u8>, deposit: Option<(u8, u64)>) -> CallBody {
    CallBody {
        program,
        accounts,
        data,
        deposit: deposit.map(|(account, a)| Deposit { account, amount: Amount::from_atoms(a).unwrap() }),
        gas_limit: 10_000_000,
        gas_price: 1,
    }
}

/// Instruction encoder (little-endian integers; the counterpart of the SDK's `Reader`).
#[derive(Default)]
pub struct Ix(pub Vec<u8>);

impl Ix {
    pub fn op(op: u8) -> Self {
        Self(vec![op])
    }
    pub fn u8(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }
    pub fn u16(mut self, v: u16) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u32(mut self, v: u32) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u64(mut self, v: u64) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn bool(mut self, v: bool) -> Self {
        self.0.push(u8::from(v));
        self
    }
    pub fn id(mut self, v: &Hash32) -> Self {
        self.0.extend_from_slice(v.as_bytes());
        self
    }
    /// Appends raw bytes (fixed-size `array(N)`).
    pub fn raw(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(b);
        self
    }
    /// `u8 length ‖ bytes` (IDL `bytes(N)`).
    pub fn short(mut self, b: &[u8]) -> Self {
        self.0.push(u8::try_from(b.len()).unwrap());
        self.0.extend_from_slice(b);
        self
    }
}

/// The data parts of event logs `EVT ‖ topic:8 ‖ data` whose topic equals `name` (zero-padded to 8 bytes).
pub fn events<'a>(rep: &'a Report, name: &str) -> Vec<&'a [u8]> {
    let mut topic = [0u8; 8];
    if name.len() > topic.len() {
        return vec![];
    }
    topic[..name.len()].copy_from_slice(name.as_bytes());
    rep.logs.iter().filter_map(|l| l.data.strip_prefix(b"EVT".as_slice())?.strip_prefix(topic.as_slice())).collect()
}

/// Like [`events`], filtered to logs emitted by `program` (useful when a call performs CPIs).
pub fn events_from<'a>(rep: &'a Report, program: Hash32, name: &str) -> Vec<&'a [u8]> {
    let mut topic = [0u8; 8];
    if name.len() > topic.len() {
        return vec![];
    }
    topic[..name.len()].copy_from_slice(name.as_bytes());
    rep.logs
        .iter()
        .filter(|l| l.program == program)
        .filter_map(|l| l.data.strip_prefix(b"EVT".as_slice())?.strip_prefix(topic.as_slice()))
        .collect()
}

/// Typed calls and state on a [`Sandbox`].
pub trait SandboxExt {
    /// Calls `program` with an instruction built by the program's `ix` module, signed by `signers`. Gas limit 10 million, price 1.
    fn send(&mut self, program: Hash32, ix: Instruction, signers: &[Address]) -> Report;
    /// Like [`SandboxExt::send`] with an explicit gas limit and gas price.
    fn send_with_gas(
        &mut self,
        program: Hash32,
        ix: Instruction,
        signers: &[Address],
        gas_limit: u64,
        gas_price: u64,
    ) -> Report;
    /// Decodes account `id` as the `#[state]` type `T`; `None` if the account does not exist.
    ///
    /// # Panics
    /// If the account's data is not a `T`.
    fn state<T: State>(&self, id: impl Into<[u8; 32]>) -> Option<T>;
}

impl SandboxExt for Sandbox {
    fn send(&mut self, program: Hash32, ix: Instruction, signers: &[Address]) -> Report {
        self.send_with_gas(program, ix, signers, 10_000_000, 1)
    }

    fn send_with_gas(
        &mut self,
        program: Hash32,
        ix: Instruction,
        signers: &[Address],
        gas_limit: u64,
        gas_price: u64,
    ) -> Report {
        let accounts = ix.accounts.into_iter().map(|(id, writable)| AccountMeta { id: Hash32(id), writable }).collect();
        let mut body = call(program, accounts, ix.data, ix.deposit);
        body.gas_limit = gas_limit;
        body.gas_price = gas_price;
        self.call(&body, signers)
    }

    fn state<T: State>(&self, id: impl Into<[u8; 32]>) -> Option<T> {
        let id = Hash32(id.into());
        let a = self.account(&id)?;
        Some(T::decode(&a.data).unwrap_or_else(|e| panic!("account {id} is not a {}: {e:?}", std::any::type_name::<T>())))
    }
}

/// Typed events of a call.
pub trait ReportExt {
    /// The events of type `E` emitted by the call, in order.
    fn events<E: Event>(&self) -> Vec<E>;
    /// The events of type `E` emitted specifically by `program` (filtering out CPI callees/callers).
    fn events_from<E: Event>(&self, program: Hash32) -> Vec<E>;
}

impl ReportExt for Report {
    fn events<E: Event>(&self) -> Vec<E> {
        self.logs.iter().filter_map(|l| E::decode(&l.data)).collect()
    }

    fn events_from<E: Event>(&self, program: Hash32) -> Vec<E> {
        self.logs.iter().filter(|l| l.program == program).filter_map(|l| E::decode(&l.data)).collect()
    }
}

/// The failure of a call that returned `err`: `assert_eq!(rep.failure, fail(TokenError::InsufficientFunds))`.
pub fn fail(err: impl Into<Error>) -> Option<Failure> {
    Some(Failure::Exit(err.into().code()))
}

/// Asserts that a contract call succeeded, printing failure details and logs on error.
#[track_caller]
pub fn assert_ok(rep: &Report) {
    if !rep.ok() {
        panic!("expected call to succeed, failed with {:?} (gas={}, logs={:?})", rep.failure, rep.gas_used, rep.logs);
    }
}

/// Asserts that a contract call succeeded, printing the sandbox's formatted CPI trace on failure.
#[track_caller]
pub fn assert_ok_traced(sb: &Sandbox, rep: &Report) {
    if !rep.ok() {
        panic!("expected call to succeed (failed with {:?}):\n{}", rep.failure, sb.format_last_trace(4));
    }
}

/// Asserts that a contract call reverted/failed (Foundry `vm.expectRevert()`).
#[track_caller]
pub fn assert_revert(rep: &Report) {
    assert!(!rep.ok(), "expected call to revert, but it succeeded (gas={})", rep.gas_used);
}

/// Asserts that a contract call exited with a specific contract [`Error`] (Foundry `vm.expectRevert(err)`).
#[track_caller]
pub fn assert_revert_with(rep: &Report, expected: impl Into<Error>) {
    let want = fail(expected);
    assert_eq!(rep.failure, want, "unexpected call result (gas={})", rep.gas_used);
}

/// Asserts that a contract call failed with an exact VM [`Failure`].
#[track_caller]
pub fn assert_failure(rep: &Report, expected: Failure) {
    assert_eq!(rep.failure, Some(expected), "unexpected VM failure (gas={})", rep.gas_used);
}

/// Asserts that a call emitted at least one typed event equal to `expected` (Foundry `vm.expectEmit`).
#[track_caller]
pub fn assert_event<E: Event + PartialEq + std::fmt::Debug>(rep: &Report, expected: &E) {
    let emitted = rep.events::<E>();
    assert!(
        emitted.iter().any(|e| e == expected),
        "expected event {expected:?} not found; emitted: {emitted:?}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn airdrop_creates_then_adds_and_events_filter() {
        let mut sb = Sandbox::new();
        let id = Hash32([7; 32]);
        sb.airdrop(id, 5);
        sb.airdrop(id, 6);
        assert_eq!(sb.account(&id), Some(&Account::unowned(11)));

        let mut log = b"EVTmint\0\0\0\0".to_vec();
        log.push(9);
        let logs = [log, b"EVTburn\0\0\0\0x".to_vec(), b"plain".to_vec()].map(|data| bombyx_vm::Log { program: id, data }).to_vec();
        let rep = Report { failure: None, gas_used: 0, logs, return_data: vec![], appended: vec![], fee_refund: 0 };
        assert_eq!(events(&rep, "mint"), vec![[9u8].as_slice()]);
        assert_eq!(events_from(&rep, id, "mint"), vec![[9u8].as_slice()]);
        assert!(events_from(&rep, Hash32([8; 32]), "mint").is_empty());
        assert!(events(&rep, "transfer").is_empty());
    }

    #[test]
    fn sandbox_system_programs_and_advance() {
        let mut sb = Sandbox::with_system_programs();
        for (name, _) in bombyx_vm::system::PROGRAMS {
            let id = system_program_id(name);
            assert!(sb.account(&id).is_some_and(|a| a.executable), "missing {name}");
        }
        sb.advance(10, 600);
        assert_eq!(sb.env.height, 10);
        assert_eq!(sb.env.mining_height, 10);
        assert_eq!(sb.env.time, 600);
    }

    #[test]
    fn ix_encoding() {
        let h = Hash32([1; 32]);
        let v = Ix::op(3).u8(1).u16(2).u32(3).u64(4).bool(true).id(&h).raw(&[9, 9]).short(b"ab").0;
        let mut want = vec![3, 1, 2, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1];
        want.extend_from_slice(&[1; 32]);
        want.extend_from_slice(&[9, 9, 2, b'a', b'b']);
        assert_eq!(v, want);
    }
}
