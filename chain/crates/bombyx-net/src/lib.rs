#![cfg_attr(test, allow(clippy::unwrap_used, clippy::cast_possible_truncation))]

#[cfg(all(feature = "faults", not(debug_assertions)))]
compile_error!("the faults feature is for tests only");

pub mod addrbook;
pub mod mempool;
pub mod message;
pub mod node;
pub mod peer;
pub use bombyx_channel::transport;

pub use mempool::{Checked, Mempool, MempoolError};
#[cfg(feature = "faults")]
pub use node::Faults;
pub use node::{BlockRaw, BlockRef, ChainTx, Config, EVENT_BACKLOG, NODE_STOPPED, Info, Metrics, NodeEvent, NodeHandle, OrderList, MinedTemplate, OrderState, PeerInfo, PeerKind, PeersInfo, TxCheck, Voter, start, start_with};
