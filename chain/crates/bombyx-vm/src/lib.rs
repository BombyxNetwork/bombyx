#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod account;
pub mod exec;
pub mod gas;
pub mod loader;
pub mod system;
pub mod trace;

pub use account::{ACCOUNT_FIXED_LEN, UNOWNED, Account, Slot, encode_seeds, loader_id, min_balance, pda, program_id, program_id_salted, system_program_id};
pub use exec::{Call, Env, Failure, Log, Outcome, execute, execute_traced, validate_code};
pub use loader::{LoaderIx, META_HEADER, Meta, deploy_deposit, program_meta_id};
pub use trace::{AccountDiff, ExecutionTrace, FrameTrace};

pub const MAX_CODE_BYTES: usize = 512 * 1024;
pub const MAX_MEMORY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RECURSION_DEPTH: usize = 1024;
pub const MAX_ACCOUNT_DATA: usize = 64 * 1024;
pub const MAX_ACCOUNTS: usize = 32;
pub const MAX_INPUT: usize = 16 * 1024;
pub const MAX_LOG_BYTES: usize = 16 * 1024;
pub const MAX_LOGS: usize = 256;
pub const MAX_RETURN: usize = 1024;
pub const MAX_CPI_DEPTH: usize = 4;
pub const MAX_WITHDRAWALS: usize = 64;
pub const MAX_SIGNERS: usize = 64;
pub const MAX_PDA_SIGNERS: usize = 8;
pub const MAX_SEEDS: usize = 16;
pub const MAX_SEED_LEN: usize = 32;
pub const MAX_HASH_DOMAIN: usize = 64;
