use crate::{
    Resume, build,
    client::Client,
    config::{self, Settings},
    journal::Journal,
    resolve::{Call, system_program},
};
use bombyx_crypto::Address;
use bombyx_primitives::{Hash32, tagged_hash32};
use bombyx_wallet::{Result, address_of, parse_id};
use bombyxd::contract;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Script {
    step: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    id: String,
    deploy: Option<String>,
    call: Option<String>,
    instruction: Option<String>,
    #[serde(default)]
    args: BTreeMap<String, Argument>,
    #[serde(default)]
    accounts: BTreeMap<String, String>,
    deposit: Option<String>,
    #[serde(default)]
    cosigner: Vec<String>,
    gas: Option<u64>,
    gas_price: Option<u64>,
    fee: Option<u64>,
    #[serde(default)]
    no_idl: bool,
    #[serde(default)]
    keep_idl: bool,
    salt: Option<String>,
    idl: Option<PathBuf>,
    send: Option<String>,
    amount: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Argument {
    Text(String),
    Number(u64),
    Bool(bool),
}

struct DeployStep {
    artifact: String,
    no_idl: bool,
    keep_idl: bool,
    salt: Option<Hash32>,
    fee: Option<u64>,
}

enum Action {
    Deploy(DeployStep),
    Call(Call),
    Send { to: String, amount: String },
}

fn actions(script: Script) -> Result<Vec<(String, Action)>> {
    if script.step.is_empty() {
        return Err("Provide at least one [[step]].".into());
    }
    let all_deploys: BTreeSet<String> = script
        .step
        .iter()
        .filter(|s| s.deploy.is_some())
        .map(|s| s.id.clone())
        .collect();
    let mut seen = BTreeSet::new();
    let mut deployed = BTreeSet::new();
    let mut actions = vec![];
    for s in script.step {
        let id = s.id;
        config::name(&id).map_err(|e| format!("step.id: {e}"))?;
        if !seen.insert(id.clone()) {
            return Err(format!("Duplicate step id {id:?}"));
        }
        let action = match (s.deploy, s.call, s.instruction, s.send, s.amount) {
            (Some(artifact), None, None, None, None)
                if s.args.is_empty()
                    && s.accounts.is_empty()
                    && s.deposit.is_none()
                    && s.cosigner.is_empty()
                    && s.gas.is_none()
                    && s.gas_price.is_none()
                    && s.idl.is_none() =>
            {
                config::name(&artifact).map_err(|e| format!("{id}.deploy: {e}"))?;
                let salt = s
                    .salt
                    .as_deref()
                    .map(parse_id)
                    .transpose()
                    .map_err(|e| format!("{id}.salt: {e}"))?;
                deployed.insert(id.clone());
                Action::Deploy(DeployStep {
                    artifact,
                    no_idl: s.no_idl,
                    keep_idl: s.keep_idl,
                    salt,
                    fee: s.fee,
                })
            }
            (None, Some(program), Some(instruction), None, None)
                if !s.no_idl && !s.keep_idl && s.salt.is_none() =>
            {
                if all_deploys.contains(&program) && !deployed.contains(&program) {
                    return Err(format!(
                        "{id}.call: {program:?} must be deployed in an earlier step"
                    ));
                }
                let args = s
                    .args
                    .into_iter()
                    .map(|(k, v)| match v {
                        Argument::Text(t) => format!("{k}={t}"),
                        Argument::Number(n) => format!("{k}={n}"),
                        Argument::Bool(b) => format!("{k}={b}"),
                    })
                    .collect();
                Action::Call(Call {
                    program,
                    instruction,
                    args,
                    accounts: s
                        .accounts
                        .into_iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect(),
                    deposit: s.deposit,
                    idl: s.idl,
                    cosigner: s.cosigner,
                    gas: s.gas,
                    fee: s.fee,
                    gas_price: s.gas_price.unwrap_or(1),
                })
            }
            (None, None, None, Some(to), Some(amount))
                if s.args.is_empty()
                    && s.accounts.is_empty()
                    && s.deposit.is_none()
                    && s.cosigner.is_empty()
                    && s.gas.is_none()
                    && s.gas_price.is_none()
                    && !s.no_idl
                    && !s.keep_idl
                    && s.salt.is_none()
                    && s.idl.is_none() =>
            {
                Action::Send { to, amount }
            }
            _ => {
                return Err(format!(
                    "Step {id}: specify deploy alone, call with instruction, or send with amount"
                ));
            }
        };
        actions.push((id, action));
    }
    Ok(actions)
}

fn validate(c: &Client, actions: &[(String, Action)], signer: Address) -> Result<Vec<Value>> {
    let mut programs = c.s.programs.clone();
    let mut idls = BTreeMap::new();
    let mut plan = vec![];
    for (id, action) in actions {
        match action {
            Action::Deploy(d) => {
                if c.s.programs.contains_key(id) {
                    return Err(crate::client::conflict(id));
                }
                let file = c.s.wasm(&d.artifact);
                let idl = contract::load_idl(&file).map_err(|e| format!("{id}.deploy: {e}"))?;
                idls.insert(id.clone(), idl);
                programs.insert(
                    id.clone(),
                    tagged_hash32(b"bombyx/reel/v1/plan", id.as_bytes()),
                );
                plan.push(json!({"id":id,"deploy":d.artifact,"register_idl":!d.no_idl,"keep_idl":d.keep_idl}));
            }
            Action::Call(call) => {
                if let Some(explicit) = &call.idl {
                    let idl = contract::load_idl(&c.s.cli_path(explicit))
                        .map_err(|e| format!("{id}: {e}"))?;
                    idls.insert(call.program.clone(), idl);
                } else if !idls.contains_key(&call.program) {
                    let pid = c
                        .s
                        .programs
                        .get(&call.program)
                        .copied()
                        .or_else(|| parse_id(&call.program).ok())
                        .or_else(|| system_program(&call.program))
                        .ok_or_else(|| {
                            format!(
                                "{id}.call: {:?} must be deployed in an earlier step, defined in [programs], or be a system program / 64-hex ID",
                                call.program
                            )
                        })?;
                    programs.entry(call.program.clone()).or_insert(pid);
                    let idl = c
                        .registered_idl(pid)?
                        .or(c.embedded_idl(pid)?)
                        .ok_or_else(|| {
                            format!("{id}: program {} has no registered or embedded IDL", call.program)
                        })?;
                    idls.insert(call.program.clone(), idl);
                }
                let idl = idls.get(&call.program).ok_or("Missing deployment IDL")?;
                c.names(&programs, signer)
                    .body(call, idl, c.params.max_block_gas)
                    .map_err(|e| format!("{id}: {e}"))?;
                plan.push(json!({"id":id,"call":call.program,"instruction":call.instruction,"args":call.args,"accounts":call.accounts,"deposit":call.deposit,"simulation":"not run, requires the preceding deployment and state"}));
            }
            Action::Send { to, amount } => {
                crate::resolve::wallet_address(to, c.net, (&c.s.chain, &c.s.rpc))
                    .map_err(|e| format!("{id}: {e}"))?;
                let parsed = bombyx_wallet::parse_bomx(amount).map_err(|e| format!("{id}: {e}"))?;
                if parsed == bombyx_primitives::Amount::ZERO {
                    return Err(format!("{id}: Send at least 0.00000001 BOMX."));
                }
                plan.push(json!({"id":id,"send":to,"amount":amount}));
            }
        }
    }
    Ok(plan)
}

pub fn run(s: &Settings, file: &Path, dry: bool, resume: Resume) -> Result<Value> {
    let path = s.cli_path(file);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let actions =
        actions(config::parse(&path, &text)?).map_err(|e| format!("{}: {e}", path.display()))?;
    let c = Client::new(s)?;
    let payer = c.payer()?;
    let signer = address_of(&payer);
    if actions.iter().any(|(_, a)| matches!(a, Action::Deploy(_))) {
        build(s)?;
    }
    let plan = validate(&c, &actions, signer).map_err(|e| format!("{}: {e}", path.display()))?;
    if dry {
        return Ok(json!({"dry_run":true,"steps":plan}));
    }
    let mut j = Journal::open(&c, resume.restart, resume.wait_final)?;
    let mut ids = Vec::new();
    for (id, action) in &actions {
        ids.push(id.clone());
        if let Action::Deploy(d) = action
            && !d.no_idl
        {
            ids.push(format!("{id}.idl"))
        }
    }
    j.check_restart(&ids)?;
    let mut result = vec![];
    for (id, action) in actions {
        let v = match action {
            Action::Deploy(d) => {
                c.deploy(&mut j, &payer, &id, &d.artifact, d.no_idl, d.keep_idl, d.salt, d.fee)
            }
            Action::Call(call) => c.call(&mut j, &id, &call, Some(&payer), signer, false),
            Action::Send { to, amount } => c.send_step(&mut j, &id, &to, &amount),
        }
        .map_err(|e| format!("Step {id}: {e}"))?;
        result.push(v);
    }
    Ok(json!({"steps":result}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_plans() {
        for src in [
            "[[step]]\nid='x'\ncall='y'\ninstruction='init'\n[[step]]\nid='y'\ndeploy='z'",
            "[[step]]\nid='x'\ndeploy='z'\n[[step]]\nid='x'\ndeploy='b'",
            "[[step]]\nid='x'\ndeploy='z'\nexec='false'",
            "[[step]]\nid='x'\ndeploy='z'\ninstruction='init'",
            "[[step]]\nid='x'\ndeploy='../z'",
        ] {
            assert!(
                config::parse(Path::new("deploy.toml"), src)
                    .and_then(actions)
                    .is_err(),
                "{src}"
            );
        }
    }

    #[test]
    fn bool_args_and_external_calls_parse() -> Result<()> {
        let src = r#"
[[step]]
id = "call_ext"
call = "brc1"
instruction = "transfer"
args = { amount = 10, active = true }
cosigner = ["dev:1"]
gas = 500000
"#;
        let parsed = actions(config::parse(Path::new("deploy.toml"), src)?)?;
        assert_eq!(parsed.len(), 1);
        let Action::Call(c) = &parsed[0].1 else {
            panic!("expected call");
        };
        assert_eq!(c.program, "brc1");
        assert!(c.args.iter().any(|a| a == "active=true"));
        assert!(c.args.iter().any(|a| a == "amount=10"));
        assert_eq!(c.gas, Some(500_000));
        assert_eq!(c.cosigner, vec!["dev:1"]);
        Ok(())
    }
}
