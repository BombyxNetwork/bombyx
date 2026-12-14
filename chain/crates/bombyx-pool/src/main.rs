use bombyx_consensus::{ConsensusParams, DevHashWork};

fn main() {
    bombyx_pool::cli::main_with(ConsensusParams::devnet().coinbase_maturity, || bombyx_pool::cli::Backends::work(Box::new(DevHashWork)));
}
