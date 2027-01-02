mod client;
mod config;
mod gas;
mod journal;
mod resolve;
mod script;
use bombyx_wallet::{address_of, parse_id};
use client::Client;
use journal::Journal;
use resolve::Call;
mod node;

use bombyx_wallet::Result;
use bombyxd::{contract, contract_gen};
use clap::{ArgAction, Parser, Subcommand};
use config::Settings;
use serde_json::{Value, json};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{ExitCode, Stdio},
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(long, global = true)]
    network: Option<String>,
    #[arg(long, global = true)]
    rpc: Option<String>,
    #[arg(long, global = true)]
    chain: Option<String>,
    #[arg(long, global = true)]
    key: Option<String>,
    #[arg(long, global = true)]
    json: bool,
    #[arg(
        long,
        global = true,
        help = "Explicitly sign a replacement for a recorded step"
    )]
    restart: Option<String>,
    #[arg(long = "final", global = true, help = "Wait for finality")]
    wait_final: bool,
    #[arg(
        long,
        help = "Forget the selected network's records without sending transactions"
    )]
    reset: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

pub struct Resume {
    pub restart: Option<String>,
    pub wait_final: bool,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(about = "Validate and run an ordered deployment script")]
    Run {
        #[arg(long, default_value = "deploy.toml")]
        file: PathBuf,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(about = "Build, deploy and register the IDL")]
    Deploy {
        contract: Option<String>,
        #[arg(long)]
        no_idl: bool,
        #[arg(long)]
        keep_idl: bool,
        #[arg(long)]
        salt: Option<String>,
        #[arg(long)]
        fee: Option<u64>,
    },
    #[command(about = "Simulate and submit a contract call")]
    Call {
        #[command(flatten)]
        call: Call,
        #[arg(long, help = "Skip preflight simulation (requires --gas)")]
        skip_preflight: bool,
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
    #[command(about = "Derive a PDA for a program and seeds")]
    Pda {
        program: String,
        #[arg(required = true)]
        seeds: Vec<String>,
    },
    #[command(about = "Inspect, register or clear a program IDL")]
    Idl {
        program: String,
        #[arg(long, conflicts_with_all = ["clear", "raw"])]
        set: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["set", "raw"])]
        clear: bool,
        #[arg(long)]
        raw: bool,
        #[arg(long)]
        fee: Option<u64>,
    },
    #[command(about = "Show recorded deployments and steps for this network")]
    Status,
    #[command(about = "Verify local Wasm bytecode against an on-chain program")]
    Verify {
        contract: Option<String>,
        #[arg(long)]
        program: Option<String>,
    },
    #[command(about = "Decode the receipt for a confirmed transaction")]
    Logs {
        txid: String,
        #[arg(long)]
        idl: Option<PathBuf>,
    },
    #[command(about = "Show a spendable balance")]
    Balance { address: Option<String> },
    #[command(about = "Send a decimal amount of BOMX")]
    Send { address: String, amount: String },
    #[command(about = "Start a private loopback chain with ten public test keys")]
    Node {
        #[arg(long, default_value = "127.0.0.1")]
        host: std::net::IpAddr,
        #[arg(long, default_value_t = 18545)]
        port: u16,
        #[arg(long)]
        data: Option<PathBuf>,
        #[arg(long = "allow", help = "Allow RPC access from this CIDR when --host is non-loopback (repeatable)")]
        allow: Vec<bombyxd::rpc::Cidr>,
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
    #[command(about = "Build and run sandbox tests (Foundry-style verbosity, gas report, and fuzzing)")]
    Test {
        #[arg(short = 'v', long = "verbose", action = ArgAction::Count, help = "Execution trace verbosity (-v errors, -vv logs, -vvv failing CPI traces, -vvvv all traces + diffs)")]
        verbosity: u8,
        #[arg(long, help = "Print a per-instruction gas report table after tests finish")]
        gas_report: bool,
        #[arg(long, help = "Only run tests whose names match this filter")]
        match_test: Option<String>,
        #[arg(long, help = "Number of iterations for fuzz tests (sets REEL_FUZZ_RUNS)")]
        fuzz_runs: Option<usize>,
        #[arg(long, help = "Deterministic RNG seed for fuzz/invariant tests (sets REEL_FUZZ_SEED)")]
        fuzz_seed: Option<String>,
        #[arg(last = true)]
        args: Vec<String>,
    },
    #[command(about = "Record or check gas usage against .gas-snapshot")]
    Snapshot {
        #[arg(long, default_value = ".gas-snapshot", help = "Snapshot file path")]
        file: PathBuf,
        #[arg(long, conflicts_with = "diff", help = "Fail if any instruction's median gas regresses beyond --tolerance")]
        check: bool,
        #[arg(long, conflicts_with = "check", help = "Print gas diff against the existing snapshot without overwriting it")]
        diff: bool,
        #[arg(long, default_value = "0", help = "Allowed percentage gas growth before --check fails (e.g. 2.5)")]
        tolerance: String,
        #[arg(long, help = "Only run tests whose names match this filter")]
        match_test: Option<String>,
        #[arg(last = true)]
        args: Vec<String>,
    },
    #[command(about = "Generate a client from an IDL, on-chain program or built Wasm module")]
    Gen {
        #[arg(long)]
        lang: contract_gen::Lang,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, conflicts_with_all = ["program", "contract"])]
        idl: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["idl", "contract"])]
        program: Option<String>,
        #[arg(long, conflicts_with_all = ["idl", "program"])]
        contract: Option<String>,
    },
}

fn write(path: &Path, data: &str) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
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

fn reject_resume(resume: &Resume, context: &str) -> Result<()> {
    if resume.restart.is_some() || resume.wait_final {
        return Err(format!("--restart and --final are not supported with {context}."));
    }
    Ok(())
}

fn execute(cli: Cli) -> Result<Option<Value>> {
    let cwd = env::current_dir().map_err(|e| e.to_string())?;
    let resume = Resume {
        restart: cli.restart,
        wait_final: cli.wait_final,
    };
    let load = || {
        Settings::load(
            &cwd,
            cli.network.as_deref(),
            cli.rpc.as_deref(),
            cli.chain.as_deref(),
            cli.key.as_deref(),
        )
    };
    let load_standalone = || {
        Settings::load_or_standalone(
            &cwd,
            cli.network.as_deref(),
            cli.rpc.as_deref(),
            cli.chain.as_deref(),
            cli.key.as_deref(),
        )
    };
    if cli.reset {
        reject_resume(&resume, "--reset")?;
        if cli.cmd.is_some() {
            return Err("Use reel --reset alone to clear this network's records.".into());
        }
        return journal::reset(&load()?).map(Some);
    }
    let cmd = cli.cmd.ok_or("Choose a command. Run reel --help.")?;
    if let Cmd::Init { dir, sdk_path } = cmd {
        reject_resume(&resume, "reel init")?;
        return init(&dir, sdk_path).map(Some);
    }
    if let Cmd::Node { host, port, data, allow } = cmd {
        reject_resume(&resume, "reel node")?;
        node::run(host, port, data.as_deref(), &allow, cli.json)?;
        return Ok(None);
    }
    if matches!(cmd, Cmd::Accounts) && !cwd.ancestors().any(|p| p.join("reel.toml").is_file()) {
        reject_resume(&resume, "reel accounts")?;
        if cli.network.as_deref().is_some_and(|n| n != "local") {
            return Err("Use the local network for reel accounts.".into());
        }
        node::accounts(
            cli.chain.as_deref().unwrap_or("devnet"),
            cli.rpc.as_deref().unwrap_or("http://127.0.0.1:18545"),
            cli.json,
        )?;
        return Ok(None);
    }
    let allows_standalone = matches!(
        &cmd,
        Cmd::Show { .. }
            | Cmd::Pda { .. }
            | Cmd::Logs { .. }
            | Cmd::Balance { .. }
            | Cmd::Simulate { .. }
            | Cmd::Idl { set: None, clear: false, .. }
            | Cmd::Gen { idl: Some(_), .. }
            | Cmd::Gen { program: Some(_), .. }
    );
    let s = if allows_standalone {
        load_standalone()?
    } else {
        load()?
    };
    let v = match cmd {
        Cmd::Run { file, dry_run } => {
            if dry_run {
                reject_resume(&resume, "--dry-run")?;
            }
            script::run(&s, &file, dry_run, resume)?
        }
        Cmd::Deploy {
            contract,
            no_idl,
            keep_idl,
            salt,
            fee,
        } => {
            let c = Client::new(&s)?;
            let mut j = Journal::open(&c, resume.restart, resume.wait_final)?;
            let id = contract.unwrap_or_else(|| s.name.clone());
            let mut ids = vec![id.clone()];
            if !no_idl {
                ids.push(format!("{id}.idl"))
            }
            j.check_restart(&ids)?;
            let salt = salt.as_deref().map(parse_id).transpose()?;
            build(&s)?;
            c.deploy(&mut j, &c.payer()?, &id, &id, no_idl, keep_idl, salt, fee)?
        }
        Cmd::Call {
            call,
            skip_preflight,
        } => {
            let c = Client::new(&s)?;
            let mut j = Journal::open(&c, resume.restart, resume.wait_final)?;
            j.repeat = true;
            let id = format!("{}-{}", call.program, call.instruction);
            j.check_restart(std::slice::from_ref(&id))?;
            let key = c.payer()?;
            c.call(&mut j, &id, &call, Some(&key), address_of(&key), skip_preflight)?
        }
        Cmd::Simulate { call, signer } => {
            reject_resume(&resume, "reel simulate")?;
            let c = Client::new(&s)?;
            let mut j = Journal::read_only(&c)?;
            let a = match signer {
                Some(a) => crate::resolve::wallet_address(&a, c.net, (&s.chain, &s.rpc))?,
                None => address_of(&c.payer()?),
            };
            c.call(&mut j, "", &call, None, a, false)?
        }
        Cmd::Show { account } => {
            reject_resume(&resume, "reel show")?;
            let c = Client::new(&s)?;
            let j = Journal::read_only(&c)?;
            c.show(&j, &account)?
        }
        Cmd::Pda { program, seeds } => {
            reject_resume(&resume, "reel pda")?;
            let c = Client::new(&s)?;
            let j = Journal::read_only(&c)?;
            c.pda(&j, &program, &seeds)?
        }
        Cmd::Idl {
            program,
            set,
            clear,
            raw,
            fee,
        } => {
            let c = Client::new(&s)?;
            if set.is_some() || clear {
                let mut j = Journal::open(&c, resume.restart, resume.wait_final)?;
                let step_id = format!("{program}.idl");
                j.check_restart(std::slice::from_ref(&step_id))?;
                c.idl_set(&mut j, &program, set.as_deref(), clear, fee)?
            } else {
                reject_resume(&resume, "reel idl")?;
                let j = Journal::read_only(&c)?;
                c.idl_inspect(&j, &program, raw)?
            }
        }
        Cmd::Status => {
            reject_resume(&resume, "reel status")?;
            let c = Client::new(&s)?;
            let j = Journal::read_only(&c)?;
            j.status_json(&s.network, &s.rpc)
        }
        Cmd::Verify { contract, program } => {
            reject_resume(&resume, "reel verify")?;
            let c = Client::new(&s)?;
            let j = Journal::read_only(&c)?;
            c.verify(&j, contract.as_deref(), program.as_deref())?
        }
        Cmd::Logs { txid, idl } => {
            reject_resume(&resume, "reel logs")?;
            let c = Client::new(&s)?;
            let j = Journal::read_only(&c)?;
            c.logs(&j, &txid, idl.as_deref())?
        }
        Cmd::Balance { address } => {
            reject_resume(&resume, "reel balance")?;
            Client::new(&s)?.balance(address.as_deref())?
        }
        Cmd::Send { address, amount } => {
            let c = Client::new(&s)?;
            let mut j = Journal::open(&c, resume.restart, resume.wait_final)?;
            j.repeat = true;
            j.check_restart(&["send".to_string()])?;
            c.send(&mut j, &address, &amount)?
        }
        Cmd::Init { .. } | Cmd::Node { .. } => unreachable!(),
        Cmd::Accounts => {
            reject_resume(&resume, "reel accounts")?;
            node::accounts(&s.chain, &s.rpc, cli.json)?;
            return Ok(None);
        }
        Cmd::Build => {
            reject_resume(&resume, "reel build")?;
            let artifacts:Vec<_>=build(&s)?.iter().map(|a|json!({"path":a.path,"bytes":a.bytes,"deposit_atoms":a.deposit.to_string()})).collect();
            json!({"artifacts":artifacts})
        }
        Cmd::Test {
            verbosity,
            gas_report,
            match_test,
            fuzz_runs,
            fuzz_seed,
            args,
        } => {
            reject_resume(&resume, "reel test")?;
            let artifacts = build(&s)?;
            let mut cargo_args = Vec::new();
            if let Some(m) = match_test {
                cargo_args.push(m);
            }
            let has_nocapture = args.iter().any(|a| a == "--nocapture");
            cargo_args.extend(args);
            if verbosity > 0 && !has_nocapture {
                cargo_args.push("--nocapture".to_string());
            }
            let gas_file = if gas_report {
                Some(tempfile::NamedTempFile::new().map_err(|e| format!("create gas log: {e}"))?)
            } else {
                None
            };
            let mut cmd = contract::test_command(&s.root, &cargo_args);
            if verbosity > 0 {
                cmd.env("REEL_TRACE", verbosity.min(4).to_string());
            }
            if let Some(runs) = fuzz_runs {
                cmd.env("REEL_FUZZ_RUNS", runs.to_string());
            }
            if let Some(seed) = fuzz_seed {
                cmd.env("REEL_FUZZ_SEED", seed);
            }
            if let Some(f) = &gas_file {
                cmd.env("REEL_GAS_LOG", f.path());
            }
            let status = cmd
                .stdout(Stdio::from(std::io::stderr()))
                .stderr(Stdio::inherit())
                .status()
                .map_err(|e| format!("run cargo test: {e}"))?;
            if !status.success() {
                return Err("cargo test failed. Check the diagnostics above.".into());
            }
            if let Some(f) = gas_file {
                let raw = fs::read_to_string(f.path()).unwrap_or_default();
                let stats = gas::parse_gas_log(&raw);
                if !cli.json {
                    eprint!("{}", gas::render_table(&artifacts, &stats));
                }
                json!({"tests": "passed", "gas": gas::stats_to_json(&stats)})
            } else {
                json!({"tests": "passed"})
            }
        }
        Cmd::Snapshot {
            file,
            check,
            diff,
            tolerance,
            match_test,
            args,
        } => {
            reject_resume(&resume, "reel snapshot")?;
            let _artifacts = build(&s)?;
            let mut cargo_args = Vec::new();
            if let Some(m) = match_test {
                cargo_args.push(m);
            }
            cargo_args.extend(args);
            let gas_file = tempfile::NamedTempFile::new().map_err(|e| format!("create gas log: {e}"))?;
            let mut cmd = contract::test_command(&s.root, &cargo_args);
            cmd.env("REEL_GAS_LOG", gas_file.path());
            let status = cmd
                .stdout(Stdio::from(std::io::stderr()))
                .stderr(Stdio::inherit())
                .status()
                .map_err(|e| format!("run cargo test: {e}"))?;
            if !status.success() {
                return Err("cargo test failed while collecting gas snapshot.".into());
            }
            let raw = fs::read_to_string(gas_file.path()).unwrap_or_default();
            let stats = gas::parse_gas_log(&raw);
            let snap_path = s.cli_path(&file);
            if check || diff {
                let tol_bps = gas::parse_tolerance_bps(&tolerance)?;
                let baseline = gas::load_snapshot(&snap_path)?;
                let diffs = gas::compare_snapshots(&baseline, &stats, tol_bps);
                let regressions: Vec<_> = diffs.iter().filter(|d| d.regressed).collect();
                if !cli.json {
                    eprintln!("Gas snapshot diff ({}):\n{}", snap_path.display(), gas::render_diff(&diffs));
                }
                if check && !regressions.is_empty() {
                    return Err(format!(
                        "{} gas regression(s) exceeded tolerance ({tolerance}%)",
                        regressions.len()
                    ));
                }
                json!({
                    "snapshot": snap_path,
                    "entries": stats.len(),
                    "regressions": regressions.len(),
                    "gas": gas::stats_to_json(&stats),
                })
            } else {
                write(&snap_path, &gas::format_snapshot(&stats))?;
                json!({
                    "snapshot": snap_path,
                    "entries": stats.len(),
                    "gas": gas::stats_to_json(&stats),
                })
            }
        }
        Cmd::Gen {
            lang,
            out,
            idl,
            program,
            contract: target_contract,
        } => {
            reject_resume(&resume, "reel gen")?;
            let idl = if let Some(path) = idl {
                contract::load_idl(&s.cli_path(&path))
                    .map_err(|e| format!("{e}. Supply a valid IDL JSON or Wasm file."))?
            } else if let Some(prog) = program {
                let c = Client::new(&s)?;
                let j = Journal::read_only(&c)?;
                let programs = c.programs(&j)?;
                let pid = c
                    .names(&programs, bombyx_crypto::Address(bombyx_primitives::Hash32([0; 32])))
                    .program(&prog)?;
                c.idl(&j, pid, None)?
                    .ok_or_else(|| format!("No IDL found on chain for program {pid}."))?
            } else {
                let name = target_contract.as_deref().unwrap_or(&s.name);
                config::name(name)?;
                let file = s.wasm(name);
                contract::load_idl(&file)
                    .map_err(|e| format!("{e}. Run reel build or supply --idl."))?
            };
            let out = s.cli_path(&out);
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

#[test]
fn global_final_and_restart_parse_in_both_positions() {
    let a = Cli::try_parse_from(["reel", "--final", "deploy"]).expect("before subcommand");
    assert!(a.wait_final);
    let b = Cli::try_parse_from(["reel", "deploy", "--final"]).expect("after subcommand");
    assert!(b.wait_final);
    let c = Cli::try_parse_from(["reel", "--restart", "step1", "run"]).expect("restart before");
    assert_eq!(c.restart.as_deref(), Some("step1"));
    let d = Cli::try_parse_from(["reel", "run", "--restart", "step1"]).expect("restart after");
    assert_eq!(d.restart.as_deref(), Some("step1"));
}

#[test]
fn foundry_test_and_snapshot_flags_parse() {
    let t = Cli::try_parse_from([
        "reel", "test", "-vvvv", "--gas-report", "--match-test", "wbomx", "--fuzz-runs", "512", "--fuzz-seed", "42",
    ])
    .expect("reel test flags");
    match t.cmd {
        Some(Cmd::Test { verbosity, gas_report, match_test, fuzz_runs, fuzz_seed, .. }) => {
            assert_eq!(verbosity, 4);
            assert!(gas_report);
            assert_eq!(match_test.as_deref(), Some("wbomx"));
            assert_eq!(fuzz_runs, Some(512));
            assert_eq!(fuzz_seed.as_deref(), Some("42"));
        }
        _ => panic!("expected Cmd::Test"),
    }
    let s = Cli::try_parse_from(["reel", "snapshot", "--check", "--tolerance", "1.5"]).expect("reel snapshot flags");
    match s.cmd {
        Some(Cmd::Snapshot { check, diff, tolerance, .. }) => {
            assert!(check);
            assert!(!diff);
            assert_eq!(tolerance, "1.5");
        }
        _ => panic!("expected Cmd::Snapshot"),
    }
}
