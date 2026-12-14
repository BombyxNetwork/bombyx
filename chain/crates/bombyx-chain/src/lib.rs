#![cfg_attr(test, allow(clippy::unwrap_used, clippy::cast_possible_truncation))]

pub mod chain;
pub mod guard;
mod contract;
pub mod sandbox;
pub mod smt;
pub mod state;
pub mod store;
pub mod votes;

pub use chain::{AcceptOutcome, AddrTx, Chain, ChainError, FEE_SAMPLE_BLOCKS, FinalizeOutcome, LOCATOR_MAX, Leaders, MinedOutcome, SeatRecord, SeatResult, Settlement, SigMemo, Simulated, StateSnapshot, TBlockTemplate, byte_fee};
pub use state::StateChanges;
pub use store::{ContractReceipt, FeeSample, IndexEntry, Status, TIndexEntry, UtxoEntry};

#[cfg(any(test, feature = "testkit"))]
#[allow(clippy::unwrap_used, clippy::missing_panics_doc)]
pub mod testkit;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod order_tests;

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod finality_tests;
#[cfg(test)]
mod local_final_tests;
#[cfg(test)]
mod votes_tests;
#[cfg(test)]
mod guard_tests;
#[cfg(test)]
mod produce_tests;
