use std::path::{Path, PathBuf};

use bombyx_consensus::ConsensusParams;
use bombyx_crypto::{Keypair, NetClass};
use bombyx_primitives::{Amount, Hash32, Hash48};
use bombyx_tx::{AccountMeta, CallBody, ChainId, Deposit, Transaction};
use bombyx_vm::{Account, LoaderIx, META_HEADER, Meta, encode_seeds, loader_id, min_balance, pda, program_id, program_meta_id};
use bombyx_wallet::contract as wc;
use bombyx_wallet::idl;
use bombyx_wallet::rpc::{Rpc, RpcArgs, spendable, submit_tx};
use bombyx_wallet::{address_of, hex_bytes, load_key, parse_hash, parse_id, parse_user_address};
use clap::Subcommand;

use crate::Result;

mod project;
pub use project::{Artifact, build, new_project, test_command};

#[derive(Subcommand)]
pub(crate) enum ContractCmd {
    /// Create a contract project from the counter template: contract plus Sandbox tests (docs/en/guides/contract-quickstart.md)
    New {
        /// Project directory (must not exist); its name becomes the package name
        dir: PathBuf,
        /// The `chain/` directory of the Bombyx source, used for path dependencies; default is the matching release tag on GitHub
        #[arg(long)]
        chain_dir: Option<PathBuf>,
    },
    /// Build a contract project, run pre-deploy checks, then run its Sandbox tests (`cargo test`)
    Test {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Arguments passed to `cargo test` (after `--`)
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Build a contract workspace (target wasm32v1-none) and run pre-deploy checks on the output
    Build {
        /// Contract workspace directory
        #[arg(long, default_value = "contracts")]
        dir: PathBuf,
    },
    /// Deploy a contract and print its program ID
    Deploy {
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        wasm: PathBuf,
        /// Fee in atoms; calculated automatically by default
        #[arg(long)]
        fee: Option<u64>,
        /// Keep the `bombyx.idl` custom section on chain (removed by default, because load fees and the deploy deposit depend on total code size)
        #[arg(long)]
        keep_idl: bool,
    },
    /// Register, replace or clear a program's IDL on chain; only the program's metadata authority (by default its deployer) may do this
    IdlSet {
        #[command(flatten)]
        rpc: RpcArgs,
        /// Key of the metadata authority; pays the fee and the storage deposit
        #[arg(long)]
        key: PathBuf,
        /// Program ID (64 hex digits)
        #[arg(long)]
        program: String,
        /// IDL file: JSON, or a wasm with a `bombyx.idl` section
        #[arg(long, required_unless_present = "clear", conflicts_with = "clear")]
        idl: Option<PathBuf>,
        /// Remove the registered IDL; the freed deposit is paid to the authority
        #[arg(long)]
        clear: bool,
        /// Fee in atoms; default is the fuel fee plus the byte fee
        #[arg(long)]
        fee: Option<u64>,
    },
    /// Transfer or renounce a program's metadata authority; after `none` the registered IDL can never change
    Authority {
        #[command(flatten)]
        rpc: RpcArgs,
        /// Key of the current metadata authority
        #[arg(long)]
        key: PathBuf,
        /// Program ID (64 hex digits)
        #[arg(long)]
        program: String,
        /// New authority address, or `none` to renounce
        #[arg(long)]
        to: String,
        /// Fee in atoms; default is the fuel fee plus the byte fee
        #[arg(long)]
        fee: Option<u64>,
    },
    /// Print the IDL in a contract wasm (`bombyx.idl` section, canonical JSON; docs/en/specs/contract-idl.md)
    Idl {
        #[arg(long)]
        wasm: PathBuf,
    },
    /// Encode instruction data with an IDL and print a `hex:` segment, usable as `--ix` in `call` and `simulate`
    Encode {
        /// IDL file: JSON, or a wasm with a `bombyx.idl` section
        #[arg(long)]
        idl: PathBuf,
        /// Instruction name
        #[arg(long)]
        instruction: String,
        /// Argument `<name>=<value>` (repeatable): decimal integers; true or false for bool; an address or 64 hex digits for id;
        /// `hex:<…>` or `text:<…>` for bytes and array
        #[arg(long)]
        arg: Vec<String>,
    },
    /// Generate client code from an IDL (instruction encoding, account tables, event and error decoding; does not build transactions)
    Gen {
        /// IDL file: JSON, or a wasm with a `bombyx.idl` section
        #[arg(long)]
        idl: PathBuf,
        #[arg(long, value_enum)]
        lang: crate::contract_gen::Lang,
        /// Output file
        #[arg(long)]
        out: PathBuf,
    },
    /// Call a contract
    Call {
        #[command(flatten)]
        rpc: RpcArgs,
        /// Paying key
        #[arg(long)]
        key: PathBuf,
        /// Co-signing key (repeatable): spends one coin and returns it in full, to become a signer
        #[arg(long)]
        cosigner: Vec<PathBuf>,
        /// Program ID (64 hex digits)
        #[arg(long)]
        program: String,
        /// Declared account `<ID>[:w]` (repeatable, numbered in order; `:w` means writable)
        #[arg(long)]
        account: Vec<String>,
        /// Instruction data segment (repeatable, joined in order).
        #[arg(long)]
        ix: Vec<String>,
        /// Deposit `<account index>:<atoms>` or `<account index>:min:<data length>` (storage deposit)
        #[arg(long)]
        deposit: Option<String>,
        #[arg(long)]
        fuel: Option<u64>,
        #[arg(long, default_value_t = 1)]
        fuel_price: u64,
        /// Fee in atoms; default is the fuel fee plus the byte fee
        #[arg(long)]
        fee: Option<u64>,
    },
    /// Simulate a call on a read-only snapshot of the node's tip state (RPC `simulatecall`) without signing or submitting; prints JSON
    Simulate {
        #[command(flatten)]
        rpc: RpcArgs,
        /// Program ID (64 hex digits)
        #[arg(long)]
        program: String,
        /// Declared account `<ID>[:w]` (as in `call`)
        #[arg(long)]
        account: Vec<String>,
        /// Instruction data segment (as in `call`)
        #[arg(long)]
        ix: Vec<String>,
        /// Deposit (as in `call`); needs at least one `--signer` (refund address)
        #[arg(long)]
        deposit: Option<String>,
        #[arg(long, default_value_t = 1_000_000)]
        fuel: u64,
        /// Address to treat as a signer (repeatable; the first is the refund address)
        #[arg(long)]
        signer: Vec<String>,
    },
    /// Show an account; for a program also its metadata authority and registered IDL size
    Show {
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        id: String,
    },
    /// Show a block's contract receipts
    Receipts {
        #[command(flatten)]
        rpc: RpcArgs,
        /// Block height or block ID
        #[arg(long)]
        block: String,
    },
    /// Show the receipt and logs of a confirmed contract transaction; with an IDL, decode events and error names
    Logs {
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        txid: String,
        /// IDL file: JSON, or a wasm with a `bombyx.idl` section
        #[arg(long)]
        idl: Option<PathBuf>,
    },
    /// Derive a PDA (offline)
    Pda {
        #[arg(long)]
        program: String,
        /// Seed segment (repeatable)
        #[arg(long)]
        seed: Vec<String>,
    },
}

pub(crate) fn run(cmd: ContractCmd, params: &ConsensusParams, net: NetClass) -> Result<()> {
    let chain = &params.chain_id;
    match cmd {
        ContractCmd::New { dir, chain_dir } => {
            let name = new_project(&dir, chain_dir)?;
            println!("created {} (package {name})", dir.display());
            println!("next: bombyxd contract test --dir {}", dir.display());
            Ok(())
        }
        ContractCmd::Test { dir, args } => {
            print_build(&dir)?;
            let st = test_command(&dir, &args).status().map_err(|e| format!("run cargo: {e}"))?;
            if st.success() { Ok(()) } else { Err("cargo test failed".into()) }
        }
        ContractCmd::Build { dir } => print_build(&dir),
        ContractCmd::Deploy { rpc, key, wasm, fee, keep_idl } => {
            let rpc = &rpc.require()?;
            let DeployCode { code, stripped } = deploy_code(&wasm, keep_idl)?;
            if stripped > 0 {
                println!("idl stripped {stripped} bytes (--keep-idl to deploy it)");
            }
            let (tx, fee) = deploy_tx(rpc, chain, &load_key(&key)?, code, fee)?;
            let txid = submit_tx(rpc, &tx)?;
            println!("txid {txid}\nprogram {}\nfee {fee}", program_id(&txid, 0));
            Ok(())
        }
        ContractCmd::Idl { wasm } => {
            println!("{}", wasm_idl(&wasm)?);
            Ok(())
        }
        ContractCmd::Encode { idl: path, instruction, arg } => {
            let parsed = load_idl(&path)?;
            let args = arg
                .iter()
                .map(|a| a.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).ok_or_else(|| format!("--arg {a:?}: expected <name>=<value>")))
                .collect::<Result<Vec<_>>>()?;
            let id = |v: &str| -> Result<[u8; 32]> {
                Ok(if v.len() == 64 { parse_id(v)? } else { parse_user_address(v, net)?.0 }.0)
            };
            println!("hex:{}", hex::encode(parsed.encode(&instruction, &args, &id)?));
            Ok(())
        }
        ContractCmd::Gen { idl: path, lang, out } => {
            let code = crate::contract_gen::generate(&load_idl(&path)?, lang);
            std::fs::write(&out, code).map_err(|e| format!("{}: {e}", out.display()))?;
            println!("wrote {}", out.display());
            Ok(())
        }
        ContractCmd::Call { rpc, key, cosigner, program, account, ix, deposit, fuel, fuel_price, fee } => {
            let rpc = &rpc.require()?;
            let accounts = account.iter().map(|s| parse_meta(s)).collect::<Result<Vec<_>>>()?;
            let mut body = CallBody {
                program: parse_id(&program)?,
                accounts,
                data: concat(&ix, net)?,
                deposit: deposit.as_deref().map(parse_deposit).transpose()?,
                fuel_limit: fuel.unwrap_or(params.max_block_fuel),
                fuel_price,
            };
            body.check()?;
            let payer = load_key(&key)?;
            let cos = cosigner.iter().map(|p| load_key(p)).collect::<Result<Vec<_>>>()?;
            let cos: Vec<&Keypair> = cos.iter().collect();
            if fuel.is_none() {
                checked_fuel(rpc, &mut body, &payer, &cos, params.max_block_fuel)?;
            }
            let (tx, fee) = call_tx(rpc, chain, &payer, &cos, body, fee)?;
            println!("txid {}\nfee {fee}", submit_tx(rpc, &tx)?);
            Ok(())
        }
        ContractCmd::IdlSet { rpc, key, program, idl: path, clear, fee } => {
            let idl = match path {
                Some(p) => idl_bytes(&p)?,
                None if clear => Vec::new(),
                None => return Err("--idl or --clear is required".into()),
            };
            let rpc = &rpc.require()?;
            let (tx, deposit, fee) = set_idl_tx(rpc, params, &load_key(&key)?, parse_id(&program)?, idl, fee)?;
            println!("txid {}\ndeposit {deposit}\nfee {fee}", submit_tx(rpc, &tx)?);
            Ok(())
        }
        ContractCmd::Authority { rpc, key, program, to, fee } => {
            let authority = if to == "none" { None } else { Some(parse_user_address(&to, net)?) };
            let rpc = &rpc.require()?;
            let ix = LoaderIx::SetAuthority { program: parse_id(&program)?, authority };
            let (tx, fee) = loader_tx(rpc, params, &load_key(&key)?, ix, 0, fee)?;
            println!("txid {}\nfee {fee}", submit_tx(rpc, &tx)?);
            Ok(())
        }
        ContractCmd::Simulate { rpc, program, account, ix, deposit, fuel, signer } => {
            let body = CallBody {
                program: parse_id(&program)?,
                accounts: account.iter().map(|s| parse_meta(s)).collect::<Result<Vec<_>>>()?,
                data: concat(&ix, net)?,
                deposit: deposit.as_deref().map(parse_deposit).transpose()?,
                fuel_limit: fuel,
                fuel_price: bombyx_tx::contract::MIN_FUEL_PRICE,
            };
            let signers = signer.iter().map(|s| parse_user_address(s, net)).collect::<Result<Vec<_>>>()?;
            let r = simulate(&rpc.require()?, &body, &signers)?;
            println!("{}", serde_json::to_string_pretty(&r).map_err(|e| e.to_string())?);
            Ok(())
        }
        ContractCmd::Show { rpc, id } => {
            let id = parse_id(&id)?;
            let rpc = &rpc.require()?;
            match show(rpc, &id)? {
                None => println!("none"),
                Some(view) => print!("{}", describe(&id, &view.account, view.metadata.as_ref(), net)),
            }
            Ok(())
        }
        ContractCmd::Receipts { rpc, block } => {
            let rpc = &rpc.require()?;
            let id = if block.len() == 96 {
                parse_hash(&block)?
            } else {
                let h = block.parse::<u64>().map_err(|e| format!("block height: {e}"))?;
                bombyx_wallet::rpc::block_hash(rpc, h)?.ok_or_else(|| format!("no block at height {block}"))?
            };
            for r in receipts(rpc, &id)?.ok_or_else(|| format!("block {id} is not on the best chain"))? {
                print_receipt(&r, net, None, None);
            }
            Ok(())
        }
        ContractCmd::Logs { rpc, txid, idl: path } => {
            let rpc = &rpc.require()?;
            let parsed = path.as_deref().map(load_idl).transpose()?;
            let txid = parse_hash(&txid)?;
            let Logs { block, height, called, receipt } = logs(rpc, &txid)?;
            println!("block {block} height {height}");
            print_receipt(&receipt, net, called.as_ref(), parsed.as_ref());
            Ok(())
        }
        ContractCmd::Pda { program, seed } => {
            println!("{}", pda_of(&parse_id(&program)?, &seed, net)?);
            Ok(())
        }
    }
}

fn print_build(dir: &Path) -> Result<()> {
    let (mut command, out) = project::build_command(dir)?;
    let status = command.status().map_err(|e| format!("run cargo: {e}"))?;
    if !status.success() {
        return Err(project::BUILD_ERROR.into());
    }
    project::validate_build(&out, |module, error| {
        let path = module.path.display();
        let bytes = module.bytes;
        match error {
            None => println!("{path} {bytes} B ok (deposit {} atom)", module.deposit),
            Some(e) => println!("{path} {bytes} B REJECTED: {e}"),
        }
    })?;
    Ok(())
}

pub struct DeployCode {
    pub code: Vec<u8>,
    pub stripped: usize,
}

pub fn deploy_code(path: &Path, keep_idl: bool) -> Result<DeployCode> {
    let mut code = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let before = code.len();
    if !keep_idl && idl::section(&code)?.is_some() {
        code = idl::strip(&code)?;
    }
    Ok(DeployCode { stripped: before - code.len(), code })
}

pub fn wasm_idl(path: &Path) -> Result<String> {
    let code = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let sec = idl::section(&code)?.ok_or_else(|| format!("{}: no bombyx.idl section", path.display()))?;
    let json = std::str::from_utf8(sec).map_err(|_| "bombyx.idl section is not UTF-8")?;
    idl::Idl::parse(json)?;
    Ok(json.to_string())
}

pub fn load_idl(path: &Path) -> Result<idl::Idl> {
    let b = idl_bytes(path)?;
    idl::Idl::parse(std::str::from_utf8(&b).map_err(|_| format!("{}: IDL is not UTF-8", path.display()))?)
}

pub fn idl_bytes(path: &Path) -> Result<Vec<u8>> {
    let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let json = if b.starts_with(b"\0asm") {
        idl::section(&b)?.ok_or_else(|| format!("{}: no bombyx.idl section", path.display()))?.to_vec()
    } else {
        let s = std::str::from_utf8(&b).map_err(|_| format!("{}: IDL is not UTF-8", path.display()))?;
        s.strip_prefix('\u{feff}').unwrap_or(s).trim_end().as_bytes().to_vec()
    };
    idl::Idl::parse(std::str::from_utf8(&json).map_err(|_| format!("{}: IDL is not UTF-8", path.display()))?)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(json)
}

pub fn deploy_tx(rpc: &Rpc, chain: &ChainId, payer: &Keypair, code: Vec<u8>, fee: Option<u64>) -> Result<(Transaction, u64)> {
    let coins = payer_coins(rpc, payer)?;
    wc::build_deploy(chain, &coins, address_of(payer), code, fee_policy(fee))
}

pub fn call_tx(
    rpc: &Rpc,
    chain: &ChainId,
    payer: &Keypair,
    cosigners: &[&Keypair],
    body: CallBody,
    fee: Option<u64>,
) -> Result<(Transaction, u64)> {
    let coins = payer_coins(rpc, payer)?;
    let mut cos = Vec::new();
    for k in cosigners {
        let a = address_of(k);
        if a == address_of(payer) {
            return Err("cosigners must differ from the payer and from each other".into());
        }
        let (op, o) = spendable(rpc, a)?.pop().ok_or_else(|| format!("cosigner {} has no spendable coin", a.0))?;
        cos.push((op, o, *k));
    }
    wc::build_call(chain, &coins, &cos, address_of(payer), body, fee_policy(fee))
}

pub fn checked_fuel(rpc: &Rpc, body: &mut CallBody, payer: &Keypair, cos: &[&Keypair], max: u64) -> Result<()> {
    let signers: Vec<_> = std::iter::once(payer).chain(cos.iter().copied()).map(address_of).collect();
    let sim = fit_fuel(rpc, body, &signers, max)?;
    if sim.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
        return Ok(());
    }
    let e = sim.get("error").and_then(serde_json::Value::as_str).unwrap_or("unknown");
    let code = sim.get("exit_code").and_then(serde_json::Value::as_i64).unwrap_or(0);
    Err(format!("simulation failed: {e} (exit code {code}); pass --fuel to submit anyway"))
}

pub fn loader_body(ix: &LoaderIx, deposit: u64) -> Result<CallBody> {
    Ok(CallBody {
        program: loader_id(),
        accounts: vec![AccountMeta { id: program_meta_id(ix.program()), writable: true }],
        data: ix.encode(),
        deposit: (deposit > 0).then(|| Amount::from_atoms(deposit).map(|amount| Deposit { account: 0, amount })).transpose().map_err(|e| e.to_string())?,
        fuel_limit: 0,
        fuel_price: bombyx_tx::contract::MIN_FUEL_PRICE,
    })
}

pub fn set_idl_tx(rpc: &Rpc, params: &ConsensusParams, key: &Keypair, program: Hash32, idl: Vec<u8>, fee: Option<u64>) -> Result<(Transaction, u64, u64)> {
    let meta = account(rpc, &program_meta_id(&program))?.ok_or_else(|| format!("program {program} has no metadata account"))?;
    let deposit = min_balance(META_HEADER + idl.len()).saturating_sub(meta.balance);
    let (tx, fee) = loader_tx(rpc, params, key, LoaderIx::SetIdl { program, idl }, deposit, fee)?;
    Ok((tx, deposit, fee))
}

fn loader_tx(rpc: &Rpc, params: &ConsensusParams, key: &Keypair, ix: LoaderIx, deposit: u64, fee: Option<u64>) -> Result<(Transaction, u64)> {
    let mut body = loader_body(&ix, deposit)?;
    checked_fuel(rpc, &mut body, key, &[], params.max_block_fuel).map_err(|e| e.replace("; pass --fuel to submit anyway", ""))?;
    body.check()?;
    call_tx(rpc, &params.chain_id, key, &[], body, fee)
}

fn payer_coins<'a>(rpc: &Rpc, payer: &'a Keypair) -> Result<Vec<wc::Coin<'a>>> {
    Ok(spendable(rpc, address_of(payer))?.into_iter().map(|(op, o)| (op, o, payer)).collect())
}

fn fee_policy(fee: Option<u64>) -> wc::FeePolicy {
    fee.map_or(wc::FeePolicy::default(), wc::FeePolicy::Fixed)
}

pub fn simulate(rpc: &Rpc, body: &CallBody, signers: &[bombyx_crypto::Address]) -> Result<serde_json::Value> {
    use serde_json::json;
    let accounts: Vec<_> = body.accounts.iter().map(|m| json!({ "id": m.id.to_string(), "writable": m.writable })).collect();
    let mut p = json!({
        "program": body.program.to_string(),
        "accounts": accounts,
        "data_hex": hex::encode(&body.data),
        "fuel": body.fuel_limit,
        "signers": signers.iter().map(|a| a.0.to_string()).collect::<Vec<_>>(),
    });
    if let Some(d) = &body.deposit {
        p["deposit"] = json!({ "account": d.account, "amount": d.amount.atoms().to_string() });
    }
    rpc.call("simulatecall", p)
}

pub fn fit_fuel(rpc: &Rpc, body: &mut CallBody, signers: &[bombyx_crypto::Address], max: u64) -> Result<serde_json::Value> {
    body.fuel_limit = max;
    let sim = simulate(rpc, body, signers)?;
    let used = sim.get("fuel_used").and_then(serde_json::Value::as_u64).unwrap_or(max);
    body.fuel_limit = used.saturating_mul(3).div_ceil(2).saturating_add(10_000).min(max);
    Ok(sim)
}

pub fn account(rpc: &Rpc, id: &Hash32) -> Result<Option<Account>> {
    Ok(bombyx_wallet::rpc::account(rpc, *id)?.map(|a| Account { owner: a.owner, balance: a.balance, data: a.data, executable: a.executable }))
}

pub fn receipts(rpc: &Rpc, block: &Hash48) -> Result<Option<Vec<bombyx_wallet::rpc::Receipt>>> {
    bombyx_wallet::rpc::receipts(rpc, *block)
}

pub struct AccountView {
    pub account: Account,
    pub metadata: Option<Account>,
}

pub fn show(rpc: &Rpc, id: &Hash32) -> Result<Option<AccountView>> {
    let Some(account_data) = account(rpc, id)? else { return Ok(None) };
    let metadata = if account_data.executable { account(rpc, &program_meta_id(id))? } else { None };
    Ok(Some(AccountView { account: account_data, metadata }))
}

pub struct Logs {
    pub block: Hash48,
    pub height: serde_json::Value,
    pub called: Option<Hash32>,
    pub receipt: bombyx_wallet::rpc::Receipt,
}

pub fn logs(rpc: &Rpc, txid: &Hash48) -> Result<Logs> {
    let t = rpc.call("gettx", serde_json::json!([txid.to_string()]))?;
    if t.is_null() {
        return Err(format!("tx {txid} is not on the best chain"));
    }
    let block = parse_hash(t["block"].as_str().ok_or("gettx: missing block")?)?;
    let called = match Transaction::decode(&hex::decode(t["hex"].as_str().ok_or("gettx: missing hex")?).map_err(|e| format!("gettx hex: {e}"))?) {
        Ok(Transaction::Call { call, .. }) => Some(call.program),
        _ => None,
    };
    let index = t["index"].as_u64().ok_or("gettx: missing index")?;
    let rs = receipts(rpc, &block)?.ok_or_else(|| format!("block {block} left the best chain; retry"))?;
    let receipt = rs.into_iter().find(|r| u64::from(r.tx) == index).ok_or_else(|| format!("tx {txid} has no contract receipt (not a contract call)"))?;
    let height = t["height"].clone();
    Ok(Logs { block, height, called, receipt })
}

fn print_receipt(r: &bombyx_wallet::rpc::Receipt, net: NetClass, called: Option<&Hash32>, idl: Option<&idl::Idl>) {
    println!("tx {} ok {} fuel {} appended {} logs {}", r.tx, u8::from(r.ok), r.fuel_used, r.appended.len(), r.logs.len());
    if let Some(e) = &r.error {
        let name = idl.and_then(|i| i.errors.iter().find(|x| x.code == r.exit_code)).map_or(String::new(), |x| format!(" ({})", x.name));
        println!("  error {e} code {}{name}", r.exit_code);
    }
    for (_, o) in &r.appended {
        let to = o.lock.signer().map_or_else(|| "non-pay".to_string(), |a| a.to_text(net));
        println!("  out {} {to}", o.value);
    }
    for l in &r.logs {
        println!("{}", log_line(l, called, idl));
    }
}

fn log_line(l: &bombyx_vm::Log, called: Option<&Hash32>, idl: Option<&idl::Idl>) -> String {
    let own = called == Some(&l.program);
    let from = if own { String::new() } else { format!(" from {}", l.program) };
    if let Some((name, fields)) = idl.filter(|_| own).and_then(|i| i.decode_event(&l.data)) {
        let fields: Vec<String> = fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
        return format!("  event {name} {}{from}", fields.join(" "));
    }
    match std::str::from_utf8(&l.data) {
        Ok(s) if s.chars().all(|c| !c.is_control()) => format!("  log {s:?}{from}"),
        _ => format!("  log hex:{}{from}", hex::encode(&l.data)),
    }
}

fn describe(id: &Hash32, a: &Account, program_meta: Option<&Account>, net: NetClass) -> String {
    let owner = if a.is_unowned() {
        "unowned".to_string()
    } else if a.owner == loader_id() {
        "loader".to_string()
    } else {
        a.owner.to_string()
    };
    let mut s = format!("id         {id}\nowner      {owner}\nbalance    {}\nexecutable {}\ndata_len   {}\n", a.balance, u8::from(a.executable), a.data.len());
    let authority = |m: &Meta| m.authority.map_or_else(|| "none".to_string(), |x| x.to_text(net));
    if a.executable {
        if let Some(m) = program_meta.and_then(Meta::of) {
            s.push_str(&format!("meta       {}\nauthority  {}\nidl_len    {}\n", program_meta_id(id), authority(&m), m.idl.len()));
        }
    } else if let Some(m) = Meta::of(a) {
        s.push_str(&format!("authority  {}\nidl_len    {}\n", authority(&m), m.idl.len()));
        match std::str::from_utf8(&m.idl) {
            Ok(t) if !t.is_empty() => s.push_str(&format!("idl        {t}\n")),
            Ok(_) => {}
            Err(_) => s.push_str(&format!("idl_hex    {}\n", hex::encode(&m.idl))),
        }
    } else {
        s.push_str(&format!("data       {}\n", hex::encode(&a.data)));
    }
    s
}

fn parse_meta(s: &str) -> Result<AccountMeta> {
    let (id, writable) = match s.strip_suffix(":w") {
        Some(id) => (id, true),
        None => (s, false),
    };
    Ok(AccountMeta { id: parse_id(id)?, writable })
}

pub fn parse_deposit(s: &str) -> Result<Deposit> {
    let (i, rest) = s.split_once(':').ok_or("deposit: expected <index>:<atoms> or <index>:min:<len>")?;
    let account = i.parse::<u8>().map_err(|e| format!("deposit index: {e}"))?;
    let atoms = match rest.strip_prefix("min:") {
        Some(len) => min_balance(len.parse::<usize>().map_err(|e| format!("deposit len: {e}"))?),
        None => rest.parse::<u64>().map_err(|e| format!("deposit atoms: {e}"))?,
    };
    if atoms == 0 {
        return Err("deposit must be at least 1 atom".into());
    }
    Ok(Deposit { account, amount: Amount::from_atoms(atoms).map_err(|e| e.to_string())? })
}

enum Piece {
    Bytes(Vec<u8>),
    Id(Hash32),
}

fn piece(s: &str, net: NetClass) -> Result<Piece> {
    let (k, v) = s.split_once(':').ok_or_else(|| format!("piece {s:?}: expected <type>:<value>"))?;
    let num = |max: u64| -> Result<u64> {
        let n = v.parse::<u64>().map_err(|e| format!("{s:?}: {e}"))?;
        if n > max {
            return Err(format!("{s:?}: out of range"));
        }
        Ok(n)
    };
    Ok(Piece::Bytes(match k {
        "u8" => vec![u8::try_from(num(u8::MAX.into())?).map_err(|e| e.to_string())?],
        "u16" => u16::try_from(num(u16::MAX.into())?).map_err(|e| e.to_string())?.to_le_bytes().to_vec(),
        "u32" => u32::try_from(num(u32::MAX.into())?).map_err(|e| e.to_string())?.to_le_bytes().to_vec(),
        "u64" => num(u64::MAX)?.to_le_bytes().to_vec(),
        "hex" => hex_bytes(v)?,
        "text" => v.as_bytes().to_vec(),
        "short" => {
            let mut b = vec![u8::try_from(v.len()).map_err(|_| format!("{s:?}: longer than 255 bytes"))?];
            b.extend_from_slice(v.as_bytes());
            b
        }
        "id" => return Ok(Piece::Id(if v.len() == 64 { parse_id(v)? } else { parse_user_address(v, net)?.0 })),
        _ => return Err(format!("piece {s:?}: unknown type {k:?}")),
    }))
}

pub fn concat(pieces: &[String], net: NetClass) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for p in pieces {
        match piece(p, net)? {
            Piece::Bytes(b) => out.extend_from_slice(&b),
            Piece::Id(h) => out.extend_from_slice(h.as_bytes()),
        }
    }
    Ok(out)
}

pub fn pda_of(program: &Hash32, seeds: &[String], net: NetClass) -> Result<Hash32> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for s in seeds {
        match piece(s, net)? {
            Piece::Bytes(b) => parts.push(b),
            Piece::Id(h) => parts.push(h.as_bytes().to_vec()),
        }
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let enc = encode_seeds(&refs).ok_or("too many seeds or seed longer than 32 bytes")?;
    pda(program, &enc).map_err(str::to_string)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use bombyx_crypto::{Address, SpendPolicy};

    use super::*;

    #[test]
    fn idl_decodes_only_the_called_programs_logs() {
        let idl = idl::Idl::parse(r#"{"bombyx_idl":1,"name":"p","version":"1","instructions":[],"events":[{"name":"ping","topic":"70696e6700000000","fields":[{"name":"n","type":"u8"}]}],"errors":[]}"#).unwrap();
        let (me, other) = (Hash32([1; 32]), Hash32([2; 32]));
        let data = b"EVTping\0\0\0\0\x07".to_vec();
        let own = bombyx_vm::Log { program: me, data: data.clone() };
        let cpi = bombyx_vm::Log { program: other, data };
        assert_eq!(log_line(&own, Some(&me), Some(&idl)), "  event ping n=7");
        assert_eq!(log_line(&cpi, Some(&me), Some(&idl)), format!("  log hex:{} from {other}", hex::encode(&cpi.data)));
        let text = bombyx_vm::Log { program: other, data: b"hi".to_vec() };
        assert_eq!(log_line(&text, None, Some(&idl)), format!("  log \"hi\" from {other}"));
    }

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; 32])
    }
    fn addr(k: &Keypair) -> Address {
        SpendPolicy::MlDsa87(k.public_key().clone()).address()
    }

    struct Net {
        node: crate::testnode::TestNode,
        rpc: Rpc,
        chain: ChainId,
    }

    impl Net {
        fn new(funded: &[&Keypair]) -> Self {
            let node = crate::testnode::TestNode::new("contract", &[]);
            let (rpc, chain) = (node.rpc.clone(), node.n.params().chain_id);
            let net = Self { node, rpc, chain };
            for k in funded {
                net.node.fund(addr(k));
            }
            net
        }

        fn confirm(&self, tx: &Transaction) -> Vec<bombyx_wallet::rpc::Receipt> {
            submit_tx(&self.rpc, tx).unwrap();
            receipts(&self.rpc, &self.node.confirm(tx)).unwrap().unwrap()
        }
    }

    pub(crate) fn token_wasm() -> Vec<u8> {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let st = std::process::Command::new(env!("CARGO"))
            .args(["build", "--release", "--target", "wasm32v1-none", "-p", "bombyx-example-token"])
            .current_dir(&dir)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_TARGET_DIR")
            .status()
            .unwrap();
        assert!(st.success());
        std::fs::read(dir.join("target/wasm32v1-none/release/bombyx_example_token.wasm")).unwrap()
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn deploy_mint_transfer_via_rpc() {
        let (auth, alice, bob) = (kp(1), kp(2), kp(3));
        let net = Net::new(&[&auth, &alice]);
        let dev = NetClass::Dev;

        let code = token_wasm();
        let (tx, fee) = deploy_tx(&net.rpc, &net.chain, &auth, code.clone(), None).unwrap();
        assert!(fee >= 2 * tx.encode().len() as u64);
        net.confirm(&tx);
        let prog = program_id(&tx.txid(), 0);
        let pa = account(&net.rpc, &prog).unwrap().unwrap();
        assert_eq!((pa.executable, pa.owner, pa.balance, pa.data), (true, loader_id(), min_balance(code.len()), code));

        let a_hex = addr(&auth).0.to_string();
        let mint = pda_of(&prog, &s(&["text:mint", &format!("id:{a_hex}"), "text:SILK"]), dev).unwrap();
        let call = |accounts: &[String], data: &[&str], deposit: Option<&str>| CallBody {
            program: prog,
            accounts: accounts.iter().map(|x| parse_meta(x).unwrap()).collect(),
            data: concat(&s(data), dev).unwrap(),
            deposit: deposit.map(|d| parse_deposit(d).unwrap()),
            fuel_limit: 1_000_000,
            fuel_price: 1,
        };
        let max = ConsensusParams::devnet().max_block_fuel;
        let go = |payer: &Keypair, cos: &[&Keypair], mut body: CallBody| {
            let signers: Vec<Address> = std::iter::once(payer).chain(cos.iter().copied()).map(addr).collect();
            let sim = fit_fuel(&net.rpc, &mut body, &signers, max).unwrap();
            let used = sim["fuel_used"].as_u64().unwrap();
            assert_eq!(body.fuel_limit, (used * 3).div_ceil(2) + 10_000);
            let (tx, _) = call_tx(&net.rpc, &net.chain, payer, cos, body, None).unwrap();
            let r = net.confirm(&tx);
            assert_eq!(r.len(), 1);
            let r = r[0].clone();
            assert_eq!(sim["ok"].as_bool(), Some(r.ok));
            assert_eq!(sim["fuel_used"].as_u64(), Some(r.fuel_used));
            assert_eq!(sim["exit_code"].as_i64(), Some(i64::from(r.exit_code)));
            assert_eq!(sim["error"].as_str(), r.error.as_deref());
            assert_eq!(sim["return_hex"].as_str(), Some(hex::encode(&r.return_data).as_str()));
            let logs: Vec<String> = r.logs.iter().map(|l| hex::encode(&l.data)).collect();
            assert_eq!(sim["logs_hex"], serde_json::json!(logs));
            let programs: Vec<String> = r.logs.iter().map(|l| l.program.to_string()).collect();
            assert_eq!(sim["log_programs"], serde_json::json!(programs));
            assert_eq!(sim["appended"].as_array().unwrap().len(), r.appended.len());
            let changed = sim["changed_accounts"].as_array().unwrap();
            assert_eq!(changed.is_empty(), !r.ok);
            for c in changed {
                let id = parse_id(c["id"].as_str().unwrap()).unwrap();
                let now = account(&net.rpc, &id).unwrap().unwrap();
                assert_eq!(c["account"]["data_hex"].as_str(), Some(hex::encode(&now.data).as_str()));
                assert_eq!(c["account"]["balance"].as_str(), Some(now.balance.to_string().as_str()));
            }
            r
        };

        let auth_text = addr(&auth).to_text(dev);
        let r = go(&auth, &[], call(&[format!("{mint}:w")], &["u8:0", "short:SILK", &format!("id:{auth_text}"), "u8:8"], Some("0:min:42")));
        assert!(r.ok && r.fuel_used > 0);
        assert_eq!(account(&net.rpc, &mint).unwrap().unwrap().owner, prog);

        let holder = |k: &Keypair| {
            pda_of(&prog, &s(&["text:acct", &format!("id:{mint}"), &format!("id:{}", addr(k).0)]), dev).unwrap()
        };
        let (ha, hb) = (holder(&alice), holder(&bob));
        for (h, k) in [(ha, &alice), (hb, &bob)] {
            let r = go(&alice, &[], call(&[mint.to_string(), format!("{h}:w")], &["u8:1", &format!("id:{}", addr(k).0)], Some("1:min:73")));
            assert!(r.ok);
        }
        assert!(go(&auth, &[], call(&[format!("{mint}:w"), format!("{ha}:w")], &["u8:2", "u64:1000"], None)).ok);
        assert!(go(&auth, &[&alice], call(&[format!("{ha}:w"), format!("{hb}:w")], &["u8:3", "u64:400"], None)).ok);
        let amt = |h: &Hash32| u64::from_le_bytes(account(&net.rpc, h).unwrap().unwrap().data[65..73].try_into().unwrap());
        assert_eq!((amt(&ha), amt(&hb)), (600, 400));
        let r = go(&auth, &[], call(&[format!("{ha}:w"), format!("{hb}:w")], &["u8:3", "u64:1"], None));
        assert!(!r.ok);
        assert_eq!((amt(&ha), amt(&hb)), (600, 400));
        assert!(call_tx(&net.rpc, &net.chain, &auth, &[&auth], call(&[], &["u8:9"], None), None).is_err());
    }

    #[test]
    fn idl_registry_and_authority_via_rpc() {
        let (auth, bob) = (kp(1), kp(3));
        let net = Net::new(&[&auth, &bob]);
        let params = ConsensusParams::devnet();
        let dev = NetClass::Dev;
        let wasm = token_wasm();
        let json = idl::section(&wasm).unwrap().unwrap().to_vec();
        let code = idl::strip(&wasm).unwrap();
        let (tx, _) = deploy_tx(&net.rpc, &net.chain, &auth, code.clone(), None).unwrap();
        net.confirm(&tx);
        let prog = program_id(&tx.txid(), 0);
        let mid = program_meta_id(&prog);
        let meta = || Meta::decode(&account(&net.rpc, &mid).unwrap().unwrap().data).unwrap();
        assert_eq!(meta(), Meta { authority: Some(addr(&auth)), idl: vec![] });
        let shown = describe(&prog, &account(&net.rpc, &prog).unwrap().unwrap(), account(&net.rpc, &mid).unwrap().as_ref(), dev);
        assert!(shown.contains(&format!("meta       {mid}\nauthority  {}\nidl_len    0\n", addr(&auth).to_text(dev))), "{shown}");

        let dir = std::env::temp_dir().join(format!("bombyxd-idl-set-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("token.json");
        let mut padded = b"\xef\xbb\xbf".to_vec();
        padded.extend_from_slice(&json);
        padded.extend_from_slice(b"\n\n");
        std::fs::write(&file, &padded).unwrap();
        assert_eq!(idl_bytes(&file).unwrap(), json);
        std::fs::write(dir.join("token.wasm"), &wasm).unwrap();
        assert_eq!(idl_bytes(&dir.join("token.wasm")).unwrap(), json);
        std::fs::write(dir.join("bad.json"), b"{}").unwrap();
        assert!(idl_bytes(&dir.join("bad.json")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();

        let err = set_idl_tx(&net.rpc, &params, &bob, prog, json.clone(), None).unwrap_err();
        assert!(err.contains("simulation failed") && err.contains("authority"), "{err}");

        let (tx, deposit, _) = set_idl_tx(&net.rpc, &params, &auth, prog, json.clone(), None).unwrap();
        assert_eq!(deposit, min_balance(META_HEADER + json.len()) - min_balance(META_HEADER));
        let r = net.confirm(&tx);
        assert!(r[0].ok && r[0].appended.is_empty(), "{r:?}");
        assert_eq!(meta(), Meta { authority: Some(addr(&auth)), idl: json.clone() });
        let acc = account(&net.rpc, &mid).unwrap().unwrap();
        assert_eq!(acc.balance, min_balance(META_HEADER + json.len()));
        let shown = describe(&mid, &acc, None, dev);
        assert!(shown.contains(&format!("idl        {}\n", std::str::from_utf8(&json).unwrap())), "{shown}");

        let (tx, deposit, _) = set_idl_tx(&net.rpc, &params, &auth, prog, json.clone(), None).unwrap();
        assert_eq!(deposit, 0);
        assert!(net.confirm(&tx)[0].ok);

        let (tx, _) = loader_tx(&net.rpc, &params, &auth, LoaderIx::SetAuthority { program: prog, authority: Some(addr(&bob)) }, 0, None).unwrap();
        assert!(net.confirm(&tx)[0].ok);
        assert!(set_idl_tx(&net.rpc, &params, &auth, prog, vec![], None).is_err());
        let (tx, deposit, _) = set_idl_tx(&net.rpc, &params, &bob, prog, vec![], None).unwrap();
        assert_eq!(deposit, 0);
        let r = net.confirm(&tx);
        assert!(r[0].ok);
        let freed = min_balance(META_HEADER + json.len()) - min_balance(META_HEADER);
        assert_eq!(r[0].appended.len(), 1);
        assert_eq!((r[0].appended[0].1.value.atoms(), r[0].appended[0].1.lock.signer()), (freed, Some(addr(&bob))));
        assert_eq!(meta(), Meta { authority: Some(addr(&bob)), idl: vec![] });

        let (tx, _) = loader_tx(&net.rpc, &params, &bob, LoaderIx::SetAuthority { program: prog, authority: None }, 0, None).unwrap();
        assert!(net.confirm(&tx)[0].ok);
        assert_eq!(meta().authority, None);
        let err = set_idl_tx(&net.rpc, &params, &bob, prog, json, None).unwrap_err();
        assert!(err.contains("renounced"), "{err}");
        assert!(describe(&mid, &account(&net.rpc, &mid).unwrap().unwrap(), None, dev).contains("authority  none\n"));
    }

    #[test]
    fn pieces_and_specs() {
        let dev = NetClass::Dev;
        assert_eq!(concat(&s(&["u8:1", "u16:258", "short:ab", "hex:ff"]), dev).unwrap(), vec![1, 2, 1, 2, b'a', b'b', 0xff]);
        assert!(concat(&s(&["u8:256"]), dev).is_err());
        assert!(concat(&s(&["x:1"]), dev).is_err());
        assert!(parse_meta("zz").is_err());
        assert_eq!(parse_deposit("2:min:0").unwrap().amount.atoms(), min_balance(0));
        assert!(parse_deposit("2:0").is_err());
        let p = Hash32([7; 32]);
        let id = Hash32([9; 32]);
        let a = pda_of(&p, &s(&["text:x", &format!("id:{id}")]), dev).unwrap();
        assert_eq!(a, pda(&p, &encode_seeds(&[b"x", &[9; 32]]).unwrap()).unwrap());
    }
}
