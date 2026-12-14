use clap::Parser;

fn main() {
    if let Err(e) = bombyx_gateway::cli::run(bombyx_gateway::cli::Cli::parse()) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
