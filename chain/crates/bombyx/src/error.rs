use bombyx_primitives::Hash48;

/// Errors returned by the SDK.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An argument, key file, address, amount or IDL could not be used as given.
    #[error("{0}")]
    Invalid(String),
    /// The node, explorer or another HTTP service could not be reached or returned an error.
    #[error("{0}")]
    Network(String),
    /// The node is on a different chain from the one the client signs for.
    #[error("node is on chain {node}, but this client signs for {expected}")]
    WrongChain {
        /// Network name reported by the node.
        node: String,
        /// Network name the client was created for.
        expected: &'static str,
    },
    /// Simulation reported that the contract call would fail, so nothing was sent.
    #[error("simulation rejected the call: exit code {exit_code}{}{}", name.as_deref().map(|n| format!(" ({n})")).unwrap_or_default(), message.as_deref().map(|m| format!(": {m}")).unwrap_or_default())]
    Rejected {
        /// Contract exit code.
        exit_code: i32,
        /// Error name from the program's IDL, when known.
        name: Option<String>,
        /// Error message reported by the executor.
        message: Option<String>,
    },
    /// The call was included in a block but failed. It still paid its fee; its state changes were discarded.
    #[error("call {} failed: exit code {}{}{}", receipt.confirmation.txid, receipt.exit_code, name.as_deref().map(|n| format!(" ({n})")).unwrap_or_default(), receipt.error.as_deref().map(|m| format!(": {m}")).unwrap_or_default())]
    Failed {
        /// The failed call's receipt.
        receipt: Box<crate::Receipt>,
        /// Error name from the program's IDL, when known.
        name: Option<String>,
    },
    /// The transaction did not reach a block before the timeout.
    #[error("transaction {0} was not confirmed in time")]
    Timeout(Hash48),
    /// The transaction can no longer be confirmed, because one of its inputs was spent elsewhere.
    #[error("transaction {0} conflicts with the chain and will not be confirmed")]
    Conflicted(Hash48),
}

impl From<String> for Error {
    fn from(e: String) -> Self {
        Self::Invalid(e)
    }
}

/// Result type used throughout the SDK.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn net(e: String) -> Error {
    Error::Network(e)
}
