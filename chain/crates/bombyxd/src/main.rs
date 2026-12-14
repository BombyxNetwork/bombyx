use bombyx_consensus::{Certificate, ConsensusParams, DevHashWork, Header, WorkVerifier};
use bombyxd::{Engine, Network, Result};

struct DevEngine;

impl Engine for DevEngine {
    fn params(&self, net: Network) -> Result<ConsensusParams> {
        match net {
            Network::Devnet => Ok(ConsensusParams::devnet()),
            Network::Testnet => Err("testnet requires real PoUW certificates (kernel profile 4); use bombyxd-pouw".into()),
        }
    }
    fn verifier(&self) -> Box<dyn WorkVerifier> {
        Box::new(DevHashWork)
    }
    fn seal(&self, header: &mut Header) -> Result<Certificate> {
        DevHashWork::mine(header, 0, u64::MAX).ok_or_else(|| "nonce space exhausted".to_string())
    }
}

fn main() {
    bombyxd::main_with(&DevEngine);
}
