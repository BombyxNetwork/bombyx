mod client;
mod config;
mod journal;
mod resolve;
mod script;
use bombyx_wallet::{address_of, parse_user_address};
use client::Client;
use journal::Journal;
use resolve::Call;
mod node;

use bombyx_wallet::Result;
use bombyxd::{contract, contract_gen};
use clap::{Parser, Subcommand};
use config::Settings;
use serde_json::{Value, json};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(long, global = true)]
    network: Option<String>,
    #[arg(long, global = true)]
    rpc: Option<String>,
    #[arg(long, global = true)]
    key: Option<String>,
    #[arg(long, global = true)]
    json: bool,
    #[arg(
        long,
        help = "Forget the selected network's records without sending transactions"
    )]
    reset: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(clap::Args)]
struct Resume {
    #[arg(long, help = "Explicitly sign a replacement for a recorded step")]
    restart: Option<String>,
    #[arg(long = "final", help = "Wait for finality")]
    wait_final: bool,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(about = "Validate and run an ordered deployment script")]
    Run {
        #[arg(long, default_value = "deploy.toml")]
        file: PathBuf,
        #[arg(long,conflicts_with_all=["restart","wait_final"])]
        dry_run: bool,
        #[command(flatten)]
        resume: Resume,
    },
    #[command(about = "Build, deploy and register the IDL")]
    Deploy {
        contract: Option<String>,
        #[arg(long)]
        no_idl: bool,
        #[arg(long)]
        fee: Option<u64>,
        #[command(flatten)]
        resume: Resume,
    },
    #[command(about = "Simulate and submit a contract call")]
    Call {
        #[command(flatten)]
        call: Call,
        #[command(flatten)]
        resume: Resume,
    },
    #[command(about = "Preview a call without submitting it")]
    Simulate {
        #[command(flatten)]
        call: Call,
        #[arg(long)]
        signer: Option<String>,
    },
    #[command(about = "Inspect a program or account")]
    Show { account: String },
    #[command(about = "Decode the receipt for a confirmed transaction")]
    Logs {
        txid: String,
        #[arg(long)]
        idl: Option<PathBuf>,
    },
    #[command(about = "Show a spendable balance")]
    Balance { address: Option<String> },
    #[command(about = "Send a decimal amount of BOMX")]
    Send {
        address: String,
        amount: String,
        #[command(flatten)]
        resume: Resume,
    },
    #[command(about = "Start a private loopback chain with ten public test keys")]
    Node {
        #[arg(long, default_value = "127.0.0.1")]
        host: std::net::IpAddr,
        #[arg(long, default_value_t = 18545)]
        port: u16,
        #[arg(long)]
        data: Option<PathBuf>,
    },
    #[command(about = "List public local test addresses and balances")]
    Accounts,
    #[command(about = "Create a counter project")]
    Init {
        dir: PathBuf,
        #[arg(long)]
        sdk_path: Option<PathBuf>,
    },
    #[command(about = "Compile and check deployment limits")]
    Build,
    #[command(about = "Build and run sandbox tests")]
    Test {
        #[arg(last = true)]
        args: Vec<String>,
    },
    #[command(about = "Generate a client from an IDL or built Wasm module")]
    Gen {
        #[arg(long)]
        lang: contract_gen::Lang,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        idl: Option<PathBuf>,
    },
}

fn write(path: &Path, data: &str) -> Result<()> {
    fs::write(path, data).map_err(|e| format!("{}: {e}", path.display()))
}

fn init(dir: &Path, sdk: Option<PathBuf>) -> Result<Value> {
    let name =
        contract::new_project(dir, sdk).map_err(|e| e.replace("--chain-dir", "--sdk-path"))?;
    for (file, template) in [
        ("reel.toml", include_str!("reel.toml.in")),
        ("deploy.toml", include_str!("deploy.toml.in")),
    ] {
        write(&dir.join(file), &template.replace("{{name}}", &name))?;
    }
    write(&dir.join(".gitignore"), "/target\n/.reel/\n/wallet.json\n")?;
    Ok(
        json!({"project":name,"directory":dir,"next":"Enter the project, run reel test and commit Cargo.lock."}),
    )
}

fn build(s: &Settings) -> Result<Vec<contract::Artifact>> {
    contract::build(&s.root).map_err(|e| {
        if e.starts_with("run cargo:") || e.contains("no default is configured"){
            format!("{e}. Install Rust with curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh then run rustup target add wasm32v1-none")
        }else{e}
    })
}

fn execute(cli: Cli) -> Result<Option<Value>> {
    let cwd = env::current_dir().map_err(|e| e.to_string())?;
    let load = || {
        Settings::load(
            &cwd,
            cli.network.as_deref(),
            cli.rpc.as_deref(),
            cli.key.as_deref(),
        )
    };
    if cli.reset {
        if cli.cmd.is_some() {
            return Err("Use reel --reset alone to clear this network's records.".into());
        }
        return journal::reset(&load()?).map(Some);
    }
    let cmd = cli.cmd.ok_or("Choose a command. Run reel --help.")?;
    if let Cmd::Init { dir, sdk_path } = cmd {
        return init(&dir, sdk_path).map(Some);
    }
    if let Cmd::Node { host, port, data } = cmd {
        node::run(host, port, data.as_deref(), cli.json)?;
        return Ok(None);
    }
    if matches!(cmd, Cmd::Accounts) && !cwd.ancestors().any(|p| p.join("reel.toml").is_file()) {
        if cli.network.as_deref().is_some_and(|n| n != "local") {
            return Err("Use the local network for reel accounts.".into());
        }
        node::accounts(
            "devnet",
            cli.rpc.as_deref().unwrap_or("http://127.0.0.1:18545"),
            cli.json,
        )?;
        return Ok(None);
    }
    let s = load()?;
    let v = match cmd {
        Cmd::Run {
            file,
            dry_run,
            resume,
        } => script::run(&s, &file, dry_run, resume)?,
        Cmd::Deploy {
            contract,
            no_idl,
            fee,
            resume,
        } => {
            let c = Client::new(&s)?;
            let mut j = Journal::open(&c, resume.restart, resume.wait_final)?;
            let id = contract.unwrap_or_else(|| s.name.clone());
            let mut ids = vec![id.clone()];
            if !no_idl {
                ids.push(format!("{id}.idl"))
            }
            j.check_restart(&ids)?;
            build(&s)?;
            c.deploy(&mut j, &c.payer()?, &id, &id, no_idl, fee)?
        }
        Cmd::Call { call, resume } => {
            let c = Client::new(&s)?;
            let mut j = Journal::open(&c, resume.restart, resume.wait_final)?;
            j.repeat = true;
            let id = format!("{}-{}", call.program, call.instruction);
            j.check_restart(std::slice::from_ref(&id))?;
            let key = c.payer()?;
            c.call(&mut j, &id, &call, Some(&key), address_of(&key))?
        }
        Cmd::Simulate { call, signer } => {
            let c = Client::new(&s)?;
            let mut j = Journal::open(&c, None, false)?;
            let a = match signer {
                Some(a) => parse_user_address(&a, c.net)?,
                None => address_of(&c.payer()?),
            };
            c.call(&mut j, "", &call, None, a)?
        }
        Cmd::Show { account } => {
            let c = Client::new(&s)?;
            c.show(&Journal::open(&c, None, false)?, &account)?
        }
        Cmd::Logs { txid, idl } => {
            let c = Client::new(&s)?;
            c.logs(&Journal::open(&c, None, false)?, &txid, idl.as_deref())?
        }
        Cmd::Balance { address } => Client::new(&s)?.balance(address.as_deref())?,
        Cmd::Send {
            address,
            amount,
            resume,
        } => {
            let c = Client::new(&s)?;
            let mut j = Journal::open(&c, resume.restart, resume.wait_final)?;
            j.repeat = true;
            j.check_restart(&["send".to_string()])?;
            c.send(&mut j, &address, &amount)?
        }
        Cmd::Init { .. } | Cmd::Node { .. } => unreachable!(),
        Cmd::Accounts => {
            node::accounts(&s.chain, &s.rpc, cli.json)?;
            return Ok(None);
        }
        Cmd::Build => {
            let artifacts:Vec<_>=build(&s)?.iter().map(|a|json!({"path":a.path,"bytes":a.bytes,"deposit_atoms":a.deposit.to_string()})).collect();
            json!({"artifacts":artifacts})
        }
        Cmd::Test { args } => {
            build(&s)?;
            let output = contract::test_command(&s.root, &args)
                .output()
                .map_err(|e| format!("run cargo test: {e}"))?;
            eprint!(
                "{}{}",
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout)
            );
            if !output.status.success() {
                return Err("cargo test failed. Check the diagnostics above.".into());
            }
            json!({"tests":"passed"})
        }
        Cmd::Gen { lang, out, idl } => {
            let file = idl.map_or_else(|| s.wasm(&s.name), |p| s.root.join(p));
            let idl = contract::load_idl(&file)
                .map_err(|e| format!("{e}. Run reel build or supply --idl."))?;
            let out = s.root.join(out);
            write(&out, &contract_gen::generate(&idl, lang))?;
            json!({"client":out})
        }
    };
    Ok(Some(v))
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) if e.use_stderr() && env::args_os().any(|arg| arg == "--json") => {
            println!("{}", json!({"error":e.to_string()}));
            return ExitCode::from(2);
        }
        Err(e) => e.exit(),
    };
    let json = cli.json;
    match execute(cli) {
        Ok(Some(v)) if json => println!("{v}"),
        Ok(Some(v)) => println!("{v:#}"),
        Ok(None) => (),
        Err(e) => {
            if json {
                println!("{}", json!({"error":e}))
            } else {
                eprintln!("reel: {e}")
            }
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

#[test]
fn command_arguments_are_consistent() {
    use clap::CommandFactory;
    Cli::command().debug_assert();
}
