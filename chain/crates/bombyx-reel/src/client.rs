use crate::{
    config::{self, Settings},
    journal::{Journal, digest},
    node,
    resolve::{Call, Names, Programs},
};
use bombyx_consensus::ConsensusParams;
use bombyx_crypto::{Address, Keypair, NetClass};
use bombyx_primitives::{Amount, Hash32};
use bombyx_tx::CallBody;
use bombyx_vm::{Meta, program_meta_id};
use bombyx_wallet::{
    Result, address_of,
    idl::{self, Idl},
    load_key, parse_bomx, parse_hash, parse_id, parse_user_address,
    rpc::{self, Receipt, Rpc},
};
use bombyxd::{contract, contract_gen};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub struct Client<'a> {
    pub s: &'a Settings,
    pub params: ConsensusParams,
    pub net: NetClass,
    pub rpc: Rpc,
}

pub fn conflict(name: &str) -> String {
    format!("reel.toml programs.{name}: this project also deploys a program named {name}. Rename one of them.")
}

impl<'a> Client<'a> {
    pub fn new(s: &'a Settings) -> Result<Self> {
        let params = match s.chain.as_str() {
            "devnet" => ConsensusParams::devnet(),
            "devnet-pouw" => ConsensusParams::devnet_pouw(),
            "testnet" => ConsensusParams::testnet(),
            _ => return Err("Unsupported signing chain. Check reel.toml or --chain.".into()),
        };
        rpc::sign_for(params.network, params.chain_id);
        Ok(Self {
            s,
            net: NetClass::of(params.network)?,
            params,
            rpc: node::connect(&s.rpc)?,
        })
    }

    fn key(&self, spec: &str, from_cli: bool) -> Result<Keypair> {
        if spec.starts_with("dev:") {
            node::dev_key(spec, &self.s.chain, &self.s.rpc)
        } else {
            load_key(&self.s.key_path(spec, from_cli))
        }
    }

    fn cosigner_address(&self, spec: &str, primary: Address) -> Result<Address> {
        if spec == "$signer" {
            return Ok(primary);
        }
        if spec.starts_with("dev:") {
            return Ok(address_of(&node::dev_key(spec, &self.s.chain, &self.s.rpc)?));
        }
        if let Ok(a) = parse_user_address(spec, self.net) {
            return Ok(a);
        }
        Ok(address_of(&self.key(spec, true)?))
    }

    fn wallet(&self, value: &str) -> Result<Address> {
        crate::resolve::wallet_address(value, self.net, (&self.s.chain, &self.s.rpc))
    }

    pub fn payer(&self) -> Result<Keypair> {
        self.key(&self.s.key, self.s.key_from_cli)
    }

    pub fn programs(&self, j: &Journal) -> Result<Programs> {
        let mut out = j.programs()?;
        for (name, id) in &self.s.programs {
            if out.insert(name.clone(), *id).is_some() {
                return Err(conflict(name));
            }
        }
        Ok(out)
    }

    pub fn names<'b>(&'b self, programs: &'b Programs, signer: Address) -> Names<'b> {
        Names {
            programs,
            aliases: &self.s.accounts,
            net: self.net,
            signer,
            local: (&self.s.chain, &self.s.rpc),
        }
    }

    pub fn idl(
        &self,
        j: &Journal,
        program: Hash32,
        explicit: Option<&Path>,
    ) -> Result<Option<Idl>> {
        if let Some(path) = explicit {
            return contract::load_idl(&self.s.cli_path(path)).map(Some);
        }
        if let Some(name) = j.artifact(program) {
            config::name(name)?;
            let file = self.s.wasm(name);
            if file.is_file() && contract::deploy_code(&file, false)?.stripped != 0 {
                return contract::load_idl(&file).map(Some);
            }
        }
        if let Some(idl) = self.registered_idl(program)? {
            return Ok(Some(idl));
        }
        self.embedded_idl(program)
    }

    pub fn embedded_idl(&self, program: Hash32) -> Result<Option<Idl>> {
        let Some(a) = contract::account(&self.rpc, &program)? else {
            return Ok(None);
        };
        if !a.executable {
            return Ok(None);
        }
        let Some(sec) = idl::section(&a.data)? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(sec).map_err(|_| "Embedded IDL is not UTF-8")?;
        Idl::parse(text)
            .map(Some)
            .map_err(|e| format!("Invalid embedded IDL: {e}"))
    }

    pub fn registered_idl(&self, program: Hash32) -> Result<Option<Idl>> {
        let Some(a) = contract::account(&self.rpc, &program_meta_id(&program))? else {
            return Ok(None);
        };
        let meta =
            Meta::of(&a).ok_or("Invalid on-chain program metadata. Check the program ID.")?;
        if meta.idl.is_empty() {
            return Ok(None);
        }
        let text = std::str::from_utf8(&meta.idl).map_err(|_| "On-chain IDL is not UTF-8")?;
        Idl::parse(text)
            .map(Some)
            .map_err(|e| format!("Invalid on-chain IDL: {e}. Check the registered IDL."))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn deploy(
        &self,
        j: &mut Journal,
        payer: &Keypair,
        id: &str,
        artifact: &str,
        no_idl: bool,
        keep_idl: bool,
        salt: Option<Hash32>,
        fee: Option<u64>,
    ) -> Result<Value> {
        config::name(artifact)?;
        let file = self.s.wasm(artifact);
        let bytes = if no_idl {
            None
        } else {
            Some(contract::idl_bytes(&file)?)
        };
        let code = contract::deploy_code(&file, keep_idl)?.code;
        let from = address_of(payer).to_text(self.net);
        let mut input = json!({"kind":"deploy","artifact":artifact,"wasm":digest(&code),"payer":from,"fee":fee});
        if let Some(s) = salt {
            input["salt"] = json!(s.to_string());
        }
        let mut out = j.transact(self, id, input, None, || {
            contract::deploy_tx(&self.rpc, &self.params.chain_id, payer, code, salt, fee)
        })?;
        if let Some(bytes) = bytes {
            let program = bombyx_wallet::parse_id(
                out["program"]
                    .as_str()
                    .ok_or("Missing deployed program ID")?,
            )?;
            let input = json!({"kind":"idl","program":program.to_string(),"idl":digest(&bytes),"payer":from,"fee":fee});
            out["idl"] = j.transact(self, &format!("{id}.idl"), input, None, || {
                let (tx, _, fee) =
                    contract::set_idl_tx(&self.rpc, &self.params, payer, program, bytes, fee)?;
                Ok((tx, fee))
            })?;
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn call(
        &self,
        j: &mut Journal,
        id: &str,
        call: &Call,
        payer: Option<&Keypair>,
        signer: Address,
        skip_preflight: bool,
    ) -> Result<Value> {
        let programs = self.programs(j)?;
        let names = self.names(&programs, signer);
        let program = names.program(&call.program)?;
        let idl = self
            .idl(j, program, call.idl.as_deref())?
            .ok_or("No IDL. Run reel build or supply --idl <file>.")?;
        let mut body = names.body(call, &idl, self.params.max_block_gas)?;
        let (keys, signers) = if payer.is_some() {
            let keys = call
                .cosigner
                .iter()
                .map(|k| self.key(k, true))
                .collect::<Result<Vec<_>>>()?;
            let signers: Vec<_> = std::iter::once(signer)
                .chain(keys.iter().map(address_of))
                .collect();
            (keys, signers)
        } else {
            let mut signers = vec![signer];
            for k in &call.cosigner {
                signers.push(self.cosigner_address(k, signer)?);
            }
            (Vec::new(), signers)
        };
        let simulate = |body: &mut CallBody| -> Result<Value> {
            let v = if call.gas.is_some() {
                contract::simulate(&self.rpc, body, &signers)?
            } else {
                contract::fit_gas(&self.rpc, body, &signers, self.params.max_block_gas)?
            };
            if v["ok"] != true {
                let code = v["exit_code"].as_i64().and_then(|n| i32::try_from(n).ok());
                let reason = v["error"].as_str();
                let name = code.filter(|&n| n != 0).and_then(|n| resolve_error_name(Some(&idl), n));
                let what = match (reason, name, code) {
                    (Some(err), Some(name), Some(n)) => format!("{err}: {name} (exit code {n})"),
                    (None, Some(name), Some(n)) => format!("{name} (exit code {n})"),
                    (Some(err), None, Some(n)) if n != 0 => format!("{err} (exit code {n})"),
                    (Some(err), None, _) => err.to_string(),
                    (None, None, Some(n)) if n != 0 => format!("exit code {n}"),
                    _ => "an error".to_string(),
                };
                return Err(format!(
                    "Simulation failed with {what}. Check arguments, accounts and signers."
                ));
            }
            Ok(v)
        };
        let Some(payer) = payer else {
            let mut v = simulate(&mut body)?;
            self.enrich_simulation(j, program, &idl, &mut v);
            return Ok(v);
        };
        if skip_preflight && call.gas.is_none() {
            return Err("--skip-preflight requires --gas <atoms>.".into());
        }
        let accounts: Vec<_> = body
            .accounts
            .iter()
            .map(|a| json!([a.id.to_string(), a.writable]))
            .collect();
        let input = json!({"kind":"call","program":program.to_string(),"instruction":call.instruction,"arguments":digest(&body.data),"accounts":accounts,
            "deposit":body.deposit.as_ref().map(|d|(d.account,d.amount.atoms())),"payer":signer.to_text(self.net),
            "cosigners":signers[1..].iter().map(|a|a.to_text(self.net)).collect::<Vec<_>>(),"fee":call.fee,"gas":call.gas,"gas_price":call.gas_price});
        j.transact(self, id, input, Some(&idl), || {
            if !skip_preflight {
                simulate(&mut body)?;
            }
            contract::call_tx(
                &self.rpc,
                &self.params.chain_id,
                payer,
                &keys.iter().collect::<Vec<_>>(),
                body,
                call.fee,
            )
        })
    }

    fn enrich_simulation(&self, j: &Journal, called: Hash32, idl: &Idl, sim: &mut Value) {
        let mut cpi_cache: BTreeMap<Hash32, Option<Idl>> = BTreeMap::new();
        if let (Some(hexes), Some(progs)) = (
            sim["logs_hex"].as_array(),
            sim["log_programs"].as_array(),
        ) {
            let mut decoded = Vec::with_capacity(hexes.len());
            for (h, p) in hexes.iter().zip(progs.iter()) {
                let (Some(h), Some(p_str)) = (h.as_str(), p.as_str()) else {
                    continue;
                };
                let mut entry = json!({"program": p_str, "data_hex": h});
                if let (Ok(data), Ok(pid)) = (hex::decode(h), parse_id(p_str)) {
                    let target_idl = if pid == called {
                        Some(idl)
                    } else {
                        cpi_cache
                            .entry(pid)
                            .or_insert_with(|| self.idl(j, pid, None).ok().flatten())
                            .as_ref()
                    };
                    if let Some((name, fields)) = target_idl.and_then(|i| i.decode_event(&data)) {
                        entry["event"] = json!(name);
                        entry["fields"] = json!(
                            fields
                                .into_iter()
                                .collect::<BTreeMap<_, _>>()
                        );
                    }
                }
                decoded.push(entry);
            }
            sim["logs"] = json!(decoded);
        }
        if let Some(changed) = sim.get_mut("changed_accounts").and_then(Value::as_array_mut) {
            for item in changed {
                let (Some(owner_s), Some(data_hex)) = (
                    item.get("owner").and_then(Value::as_str),
                    item.get("data_hex").and_then(Value::as_str),
                ) else {
                    continue;
                };
                if let (Ok(owner), Ok(data)) = (parse_id(owner_s), hex::decode(data_hex)) {
                    let owner_idl = if owner == called {
                        Some(idl)
                    } else {
                        cpi_cache
                            .entry(owner)
                            .or_insert_with(|| self.idl(j, owner, None).ok().flatten())
                            .as_ref()
                    };
                    if let Some((name, fields)) = owner_idl.and_then(|i| i.decode_account(&data)) {
                        let f: serde_json::Map<_, _> = fields
                            .into_iter()
                            .map(|(k, v)| (k.to_string(), json!(v)))
                            .collect();
                        item["state"] = json!({"type": name, "fields": f});
                    }
                }
            }
        }
    }

    pub fn show(&self, j: &Journal, name: &str) -> Result<Value> {
        let programs = self.programs(j)?;
        let bare = name.strip_prefix('$').unwrap_or(name);
        let id = if self.s.accounts.contains_key(bare) {
            let signer = if Names::alias_needs_signer(&self.s.accounts, bare) {
                address_of(&self.payer()?)
            } else {
                Address(Hash32([0; 32]))
            };
            self.names(&programs, signer).account(name)?
        } else if let Some(p) = programs.get(bare) {
            *p
        } else if let Some(p) = crate::resolve::system_program(bare) {
            p
        } else if let Ok(p) = bombyx_wallet::parse_id(name) {
            p
        } else if let Ok(a) = parse_user_address(name, self.net) {
            a.0
        } else if name == "$signer" || name.starts_with("dev:") {
            let signer = if name == "$signer" {
                address_of(&self.payer()?)
            } else {
                Address(Hash32([0; 32]))
            };
            self.names(&programs, signer).account(name)?
        } else {
            return Err(format!(
                "Unknown account {name:?}. Supply an ID, address, program name or define [accounts.{bare}] in reel.toml."
            ));
        };
        let view = contract::show(&self.rpc, &id)?
            .ok_or_else(|| format!("Account {id} not found. Check the ID and network."))?;
        let a = view.account;
        let meta = view
            .metadata
            .as_ref()
            .and_then(Meta::of)
            .or_else(|| Meta::of(&a));
        let state = if a.executable {
            None
        } else {
            self.idl(j, a.owner, None).ok().flatten().and_then(|idl| {
                idl.decode_account(&a.data).map(|(name, fields)| {
                    let f: serde_json::Map<_, _> = fields.into_iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
                    json!({"type": name, "fields": f})
                })
            })
        };
        let mut v = json!({"id":id.to_string(),"balance_atoms":a.balance.to_string(),"owner":a.owner.to_string(),"executable":a.executable,
            "data_hex":hex::encode(&a.data),"data_len":a.data.len(),"authority":meta.as_ref().and_then(|m|m.authority).map(|a|a.to_text(self.net)),
            "idl_len":meta.map(|m|m.idl.len())});
        if let Some(st) = state {
            v["state"] = st;
        }
        Ok(v)
    }

    pub fn pda(&self, j: &Journal, program: &str, seeds: &[String]) -> Result<Value> {
        let programs = self.programs(j)?;
        let needs_signer = seeds.iter().any(|s| {
            s.strip_prefix("id:").is_some_and(|v| {
                v == "$signer"
                    || (v.starts_with('$') && Names::alias_needs_signer(&self.s.accounts, v))
            })
        });
        let signer = if needs_signer {
            address_of(&self.payer()?)
        } else {
            Address(Hash32([0; 32]))
        };
        let names = self.names(&programs, signer);
        let prog_id = names.program(program)?;
        let derived = names.pda(program, seeds)?;
        Ok(json!({
            "program": prog_id.to_string(),
            "seeds": seeds,
            "pda": derived.to_string(),
        }))
    }

    pub fn idl_inspect(&self, j: &Journal, program: &str, raw: bool) -> Result<Value> {
        let programs = self.programs(j)?;
        let prog_id = self
            .names(&programs, Address(Hash32([0; 32])))
            .program(program)?;
        let (source, idl_text) = if let Some(a) = contract::account(&self.rpc, &program_meta_id(&prog_id))?
            && let Some(meta) = Meta::of(&a)
            && !meta.idl.is_empty()
        {
            let t = std::str::from_utf8(&meta.idl)
                .map_err(|_| "On-chain IDL is not UTF-8")?
                .to_string();
            ("registry", t)
        } else if let Some(a) = contract::account(&self.rpc, &prog_id)?
            && a.executable
            && let Some(sec) = idl::section(&a.data)?
        {
            let t = std::str::from_utf8(sec)
                .map_err(|_| "Embedded IDL is not UTF-8")?
                .to_string();
            ("chain", t)
        } else if let Some(name) = j.artifact(prog_id)
            && self.s.wasm(name).is_file()
            && let Ok(bytes) = contract::idl_bytes(&self.s.wasm(name))
        {
            let t = std::str::from_utf8(&bytes)
                .map_err(|_| "Local IDL is not UTF-8")?
                .to_string();
            ("local", t)
        } else {
            return Err(format!("No IDL found for program {prog_id}."));
        };
        if raw {
            return serde_json::from_str(&idl_text).map_err(|e| format!("Invalid IDL JSON: {e}"));
        }
        let parsed = Idl::parse(&idl_text)?;
        Ok(json!({
            "program": prog_id.to_string(),
            "source": source,
            "name": parsed.name,
            "instructions": parsed.instructions.iter().map(|ix| json!({
                "tag": ix.tag,
                "name": ix.name,
                "accounts": ix.accounts.iter().map(|a| json!({"name": a.name, "writable": a.writable, "signer": a.signer})).collect::<Vec<_>>(),
                "args": ix.args.iter().map(|a| json!({"name": a.name, "type": a.ty.to_string()})).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "accounts": parsed.states.iter().map(|st| json!({
                "tag": st.tag,
                "name": st.name,
                "trailing": st.trailing,
                "fields": st.fields.iter().map(|f| json!({"name": f.name, "type": f.ty.to_string()})).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "events": parsed.events.iter().map(|ev| json!({
                "name": ev.name,
                "fields": ev.fields.iter().map(|f| json!({"name": f.name, "type": f.ty.to_string()})).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "errors": parsed.errors.iter().map(|er| json!({"code": er.code, "name": er.name})).collect::<Vec<_>>(),
        }))
    }

    pub fn idl_set(
        &self,
        j: &mut Journal,
        program: &str,
        idl_path: Option<&Path>,
        clear: bool,
        fee: Option<u64>,
    ) -> Result<Value> {
        let programs = self.programs(j)?;
        let prog_id = self
            .names(&programs, Address(Hash32([0; 32])))
            .program(program)?;
        let bytes = match idl_path {
            Some(p) => contract::idl_bytes(&self.s.cli_path(p))?,
            None if clear => Vec::new(),
            None => return Err("Provide --set <file> or --clear.".into()),
        };
        let payer = self.payer()?;
        let from = address_of(&payer).to_text(self.net);
        let step_id = format!("{program}.idl");
        let input = json!({
            "kind": "idl",
            "program": prog_id.to_string(),
            "idl": digest(&bytes),
            "payer": from,
            "fee": fee,
        });
        j.transact(self, &step_id, input, None, || {
            let (tx, _, fee) =
                contract::set_idl_tx(&self.rpc, &self.params, &payer, prog_id, bytes, fee)?;
            Ok((tx, fee))
        })
    }

    pub fn verify(
        &self,
        j: &Journal,
        contract_name: Option<&str>,
        program: Option<&str>,
    ) -> Result<Value> {
        let artifact = contract_name.unwrap_or(&self.s.name);
        config::name(artifact)?;
        let file = self.s.wasm(artifact);
        if !file.is_file() {
            return Err(format!(
                "{} not found. Run reel build first.",
                file.display()
            ));
        }
        let local_stripped = contract::deploy_code(&file, false)?.code;
        let local_full = contract::deploy_code(&file, true)?.code;
        let programs = self.programs(j)?;
        let target = program.unwrap_or(artifact);
        let prog_id = self
            .names(&programs, Address(Hash32([0; 32])))
            .program(target)?;
        let acct = contract::account(&self.rpc, &prog_id)?
            .ok_or_else(|| format!("Program {prog_id} not found on chain."))?;
        if !acct.executable {
            return Err(format!("Account {prog_id} is not an executable program."));
        }
        let matched_stripped = acct.data == local_stripped;
        let matched_full = acct.data == local_full;
        let matched = matched_stripped || matched_full;
        Ok(json!({
            "program": prog_id.to_string(),
            "artifact": file.display().to_string(),
            "matched": matched,
            "idl_embedded_on_chain": matched_full && !matched_stripped,
            "local_bytes": local_stripped.len(),
            "onchain_bytes": acct.data.len(),
            "local_digest": digest(&local_stripped),
            "onchain_digest": digest(&acct.data),
        }))
    }

    pub fn cpi_idls(&self, j: &Journal, l: &contract::Logs) -> BTreeMap<Hash32, Idl> {
        let programs: BTreeSet<_> = l
            .receipt
            .logs
            .iter()
            .map(|e| e.program)
            .filter(|p| l.called != Some(*p))
            .collect();
        programs
            .into_iter()
            .filter_map(|p| Some((p, self.idl(j, p, None).ok().flatten()?)))
            .collect()
    }

    pub fn logs(&self, j: &Journal, txid: &str, explicit: Option<&Path>) -> Result<Value> {
        let l = contract::logs(&self.rpc, &parse_hash(txid)?)?;
        let idl = match l.called {
            Some(p) => self.idl(j, p, explicit)?,
            None => None,
        };
        let r = receipt(&l, idl.as_ref(), &self.cpi_idls(j, &l), self.net);
        Ok(json!({"txid":txid,"block":l.block.to_string(),"height":l.height,"receipt":r}))
    }

    pub fn balance(&self, address: Option<&str>) -> Result<Value> {
        let a = match address {
            Some(s) => self.wallet(s)?,
            None => address_of(&self.payer()?),
        };
        let coins = rpc::spendable(&self.rpc, a)?;
        let sum = Amount::sum(coins.iter().map(|(_, o)| o.value)).map_err(|e| e.to_string())?;
        Ok(
            json!({"address":a.to_text(self.net),"balance_atoms":sum.atoms().to_string(),"spendable":sum.to_string(),"utxos":coins.len()}),
        )
    }

    pub fn send(&self, j: &mut Journal, dest: &str, amount: &str) -> Result<Value> {
        self.send_step(j, "send", dest, amount)
    }

    pub fn send_step(
        &self,
        j: &mut Journal,
        step_id: &str,
        dest: &str,
        amount: &str,
    ) -> Result<Value> {
        let to = self.wallet(dest)?;
        let amount = parse_bomx(amount)?;
        if amount == Amount::ZERO {
            return Err("Send at least 0.00000001 BOMX.".into());
        }
        rpc::check_payee(&self.rpc, to)?;
        let payer = self.payer()?;
        let from = address_of(&payer);
        let input = json!({"kind":"send","payer":from.to_text(self.net),"to":to.to_text(self.net),"amount":amount.atoms().to_string()});
        j.transact(self, step_id, input, None, || {
            let coins: Vec<_> = rpc::spendable(&self.rpc, from)?
                .into_iter()
                .map(|(op, o)| (op, o, &payer))
                .collect();
            let reg = rpc::registered(&self.rpc, [from])?;
            let (tx, fee) = bombyx_wallet::account::build_payment(
                &self.params.chain_id,
                &coins,
                &reg,
                to,
                amount,
                None,
                from,
            )?;
            Ok((tx, fee.atoms()))
        })
    }
}

pub fn resolve_error_name(idl: Option<&Idl>, code: i32) -> Option<String> {
    idl.and_then(|i| i.error_name(code))
        .or_else(|| {
            contract_gen::BUILTIN_ERRORS
                .iter()
                .find(|e| e.0 == code)
                .map(|e| e.1)
        })
        .map(str::to_string)
}

pub fn execution_error(r: &Receipt, idl: Option<&Idl>) -> String {
    let name = if r.exit_code != 0 {
        resolve_error_name(idl, r.exit_code)
    } else {
        None
    };
    let label = name.map_or_else(String::new, |n| format!(" {n}"));
    format!(
        "On-chain execution failed: {} (exit {}{label}). Check reel logs and the contract inputs.",
        r.error.as_deref().unwrap_or("unknown"),
        r.exit_code
    )
}

pub fn receipt(
    l: &contract::Logs,
    idl: Option<&Idl>,
    cpi: &BTreeMap<Hash32, Idl>,
    net: NetClass,
) -> Value {
    let r = &l.receipt;
    let logs: Vec<_> = r
        .logs
        .iter()
        .map(|entry| {
            let mut out =
                json!({"program":entry.program.to_string(),"data_hex":hex::encode(&entry.data)});
            let idl = if l.called == Some(entry.program) {
                idl
            } else {
                cpi.get(&entry.program)
            };
            if let Some((name, fields)) = idl.and_then(|i| i.decode_event(&entry.data))
            {
                out["event"] = json!(name);
                out["fields"] = json!(
                    fields
                        .into_iter()
                        .collect::<std::collections::BTreeMap<_, _>>()
                );
            }
            out
        })
        .collect();
    let outputs:Vec<_>=r.appended.iter().map(|(n,o)|json!({"index":n,"amount_atoms":o.value.atoms().to_string(),"to":o.lock.signer().map(|a|a.to_text(net))})).collect();
    let error_name = if !r.ok && r.exit_code != 0 {
        resolve_error_name(idl, r.exit_code)
    } else {
        None
    };
    let mut out = json!({"ok":r.ok,"gas_used":r.gas_used,"exit_code":r.exit_code,"error":r.error,"return_hex":hex::encode(&r.return_data),"logs":logs,"outputs":outputs});
    if let Some(name) = error_name {
        out["error_name"] = json!(name);
    }
    out
}
