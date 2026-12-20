use crate::{
    Resume, build,
    client::Client,
    config::{self, Settings},
    journal::Journal,
    resolve::Call,
};
use bombyx_crypto::Address;
use bombyx_primitives::tagged_hash32;
use bombyx_wallet::{Result, address_of};
use bombyxd::contract;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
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
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Argument {
    Text(String),
    Number(u64),
}

enum Action {
    Deploy(String),
    Call(Call),
}

fn actions(script: Script) -> Result<Vec<(String, Action)>> {
    if script.step.is_empty() {
        return Err("Provide at least one [[step]].".into());
    }
    let mut seen = BTreeSet::new();
    let mut deployed = BTreeSet::new();
    let mut actions = vec![];
    for s in script.step {
        let id = s.id;
        config::name(&id).map_err(|e| format!("step.id: {e}"))?;
        if !seen.insert(id.clone()) {
            return Err(format!("Duplicate step id {id:?}"));
        }
        let action = match (s.deploy, s.call, s.instruction) {
            (Some(artifact), None, None)
                if s.args.is_empty() && s.accounts.is_empty() && s.deposit.is_none() =>
            {
                config::name(&artifact).map_err(|e| format!("{id}.deploy: {e}"))?;
                deployed.insert(id.clone());
                Action::Deploy(artifact)
            }
            (None, Some(program), Some(instruction)) => {
                if !deployed.contains(&program) {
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
                    idl: None,
                    cosigner: vec![],
                    fuel: None,
                    fee: None,
                    fuel_price: 1,
                })
            }
            _ => {
                return Err(format!(
                    "Step {id}: specify deploy alone or call with instruction"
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
            Action::Deploy(name) => {
                if c.s.programs.contains_key(id) {
                    return Err(crate::client::conflict(id));
                }
                let file = c.s.wasm(name);
                let idl = contract::load_idl(&file).map_err(|e| format!("{id}.deploy: {e}"))?;
                idls.insert(id.clone(), idl);
                programs.insert(
                    id.clone(),
                    tagged_hash32(b"bombyx/reel/v1/plan", id.as_bytes()),
                );
                plan.push(json!({"id":id,"deploy":name,"register_idl":true}));
            }
            Action::Call(call) => {
                if !idls.contains_key(&call.program)
                    && let Some(p) = c.s.programs.get(&call.program)
                {
                    let idl = c.registered_idl(*p)?.ok_or_else(|| {
                        format!("{id}: program {} has no registered IDL", call.program)
                    })?;
                    idls.insert(call.program.clone(), idl);
                }
                let idl = idls.get(&call.program).ok_or("Missing deployment IDL")?;
                c.names(&programs, signer)
                    .body(call, idl, c.params.max_block_fuel)
                    .map_err(|e| format!("{id}: {e}"))?;
                plan.push(json!({"id":id,"call":call.program,"instruction":call.instruction,"args":call.args,"accounts":call.accounts,"deposit":call.deposit,"simulation":"not run, requires the preceding deployment and state"}));
            }
        }
    }
    Ok(plan)
}

pub fn run(s: &Settings, file: &Path, dry: bool, resume: Resume) -> Result<Value> {
    let path = s.root.join(file);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let actions =
        actions(config::parse(&path, &text)?).map_err(|e| format!("{}: {e}", path.display()))?;
    let c = Client::new(s)?;
    let payer = c.payer()?;
    let signer = address_of(&payer);
    build(s)?;
    let plan = validate(&c, &actions, signer).map_err(|e| format!("{}: {e}", path.display()))?;
    if dry {
        return Ok(json!({"dry_run":true,"steps":plan}));
    }
    let mut j = Journal::open(&c, resume.restart, resume.wait_final)?;
    let mut ids = Vec::new();
    for (id, action) in &actions {
        ids.push(id.clone());
        if matches!(action, Action::Deploy(_)) {
            ids.push(format!("{id}.idl"))
        }
    }
    j.check_restart(&ids)?;
    let mut result = vec![];
    for (id, action) in actions {
        let v = match action {
            Action::Deploy(name) => c.deploy(&mut j, &payer, &id, &name, false, None),
            Action::Call(call) => c.call(&mut j, &id, &call, Some(&payer), signer),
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
            "[[step]]\nid='x'\ncall='y'\ninstruction='init'",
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
}
