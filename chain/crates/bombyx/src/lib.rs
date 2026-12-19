#![doc = include_str!("../README.md")]

mod client;
pub mod contract;
mod error;
pub mod explorer;
pub mod keys;
mod network;

pub use bombyx_crypto::{Address, Keypair, NetClass};
pub use bombyx_primitives::{ATOMS_PER_BOMX, Amount, Hash32, Hash48};
pub use client::{Account, Client, Confirmation, Deployment, Log, NodeInfo, Receipt, Simulation, TxStatus};
pub use contract::{Call, Idl};
pub use error::{Error, Result};
pub use explorer::Explorer;
pub use network::{LOCAL_RPC, Network, PUBLIC_DEVNET_EXPLORER, PUBLIC_DEVNET_RPC};

/// Parses a BOMX amount with up to eight decimals, such as `"1.5"`.
pub fn bomx(s: &str) -> Result<Amount> {
    bombyx_wallet::parse_bomx(s).map_err(Error::Invalid)
}

/// Parses an address in `dbx1…` text form or as 64 hex characters.
pub fn address(s: &str) -> Result<Address> {
    bombyx_wallet::parse_user_address_any(s).map(|(_, a)| a).map_err(Error::Invalid)
}

/// Parses a 32-byte ID, such as a program or account ID, from 64 hex characters.
pub fn id(s: &str) -> Result<Hash32> {
    bombyx_wallet::parse_id(s).map_err(Error::Invalid)
}

/// Parses a 48-byte transaction or block ID from 96 hex characters.
pub fn txid(s: &str) -> Result<Hash48> {
    bombyx_wallet::parse_hash(s).map_err(Error::Invalid)
}
