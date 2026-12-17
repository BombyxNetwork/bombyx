use bombyxd::dev::DevEngine;

fn main() {
    bombyxd::main_with(&DevEngine);
}

#[cfg(test)]
mod tests {
    use super::*;
    use bombyxd::{Engine, Network, Result};
    use clap::Parser;

    #[test]
    fn public_signing_domain_cannot_start_a_hash_node() -> Result<()> {
        let p = DevEngine.params(Network::DevnetPouw)?;
        assert_eq!(p.network, "bombyx-devnet-pouw");
        assert_ne!(p.chain_id, DevEngine.params(Network::Devnet)?.chain_id);
        let cli = bombyxd::Cli::try_parse_from(["bombyxd", "--network", "devnet-pouw", "run"]).map_err(|e| e.to_string())?;
        assert!(bombyxd::run(cli, &DevEngine).is_err_and(|e| e.contains("RPC clients only")));
        Ok(())
    }
}
