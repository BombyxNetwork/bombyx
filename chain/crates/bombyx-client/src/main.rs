use clap::Parser;

fn main() {
    if let Err(e) = bombyx_client::cli::run(bombyx_client::cli::Cli::parse()) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
