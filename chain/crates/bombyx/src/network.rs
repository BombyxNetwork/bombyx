use bombyx_consensus::ConsensusParams;
use bombyx_crypto::NetClass;

/// Public devnet node RPC endpoint.
pub const PUBLIC_DEVNET_RPC: &str = "https://rpc.devnet.bombyx.network/";
/// Public devnet explorer API endpoint.
pub const PUBLIC_DEVNET_EXPLORER: &str = "https://explorer-api.devnet.bombyx.network";
/// Default RPC address of a local node started with `reel node`.
pub const LOCAL_RPC: &str = "127.0.0.1:18545";

/// The chain a client signs transactions for.
///
/// Signatures commit to the chain, so a transaction signed for one network is invalid on any other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Network {
    /// A local development chain, such as the one `reel node` starts.
    Devnet,
    /// The public devnet secured by proof of useful work.
    DevnetPouw,
}

impl Network {
    /// Short name, as used in `reel.toml`: `devnet` or `devnet-pouw`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Devnet => "devnet",
            Self::DevnetPouw => "devnet-pouw",
        }
    }

    /// Network name that nodes report, such as `bombyx-devnet-pouw`.
    pub fn node_name(self) -> &'static str {
        self.params().network
    }

    /// Address class for this network. Development networks use `dbx1…` addresses.
    pub fn address_class(self) -> NetClass {
        NetClass::Dev
    }

    pub(crate) fn params(self) -> ConsensusParams {
        match self {
            Self::Devnet => ConsensusParams::devnet(),
            Self::DevnetPouw => ConsensusParams::devnet_pouw(),
        }
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::str::FromStr for Network {
    type Err = crate::Error;

    fn from_str(s: &str) -> crate::Result<Self> {
        match s {
            "devnet" | "bombyx-devnet" => Ok(Self::Devnet),
            "devnet-pouw" | "bombyx-devnet-pouw" => Ok(Self::DevnetPouw),
            _ => Err(crate::Error::Invalid(format!("unknown network {s:?}; expected devnet or devnet-pouw"))),
        }
    }
}
