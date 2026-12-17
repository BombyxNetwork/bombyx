use crate::{Engine, Network, Result};
use bombyx_consensus::{Certificate, ConsensusParams, DevHashWork, Header, WorkVerifier};

pub struct DevEngine;

impl Engine for DevEngine {
    fn params(&self, net: Network) -> Result<ConsensusParams> {
        match net {
            Network::Devnet => Ok(ConsensusParams::devnet()),
            Network::DevnetPouw => Ok(ConsensusParams::devnet_pouw()),
            Network::Testnet => Err(
                "testnet requires real PoUW certificates (kernel profile 4); use bombyxd-pouw"
                    .into(),
            ),
        }
    }
    fn verifier(&self) -> Box<dyn WorkVerifier> {
        Box::new(DevHashWork)
    }
    fn seal(&self, header: &mut Header) -> Result<Certificate> {
        DevHashWork::mine(header, 0, u64::MAX).ok_or_else(|| "nonce space exhausted".to_string())
    }
}
