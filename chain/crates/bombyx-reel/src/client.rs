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
    idl::Idl,
    load_key, parse_bomx, parse_hash,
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
            _ => return Err("Unsupported signing chain. Check reel.toml.".into()),
        };
        rpc::sign_for(params.network, params.chain_id);
        Ok(Self {
            s,
            net: NetClass::of(params.network)?,
            params,
            rpc: node::connect(&s.rpc)?,
        })
    }

    fn key(&self, spec: &str) -> Result<Keypair> {
        if spec.starts_with("dev:") {
            node::dev_key(spec, &self.s.chain, &self.s.rpc)
        } else {
            load_key(&self.s.root.join(spec))
        }
    }

    fn wallet(&self, value: &str) -> Result<Address> {
        crate::resolve::wallet_address(value, self.net, (&self.s.chain, &self.s.rpc))
    }

    pub fn payer(&self) -> Result<Keypair> {
        self.key(&self.s.key)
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
            return contract::load_idl(&self.s.root.join(path)).map(Some);
        }
        if let Some(name) = j.artifact(program) {
            config::name(name)?;
            let file = self.s.wasm(name);
            if file.is_file() && contract::deploy_code(&file, false)?.stripped != 0 {
                return contract::load_idl(&file).map(Some);
            }
        }
        self.registered_idl(program)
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

    pub fn deploy(
        &self,
        j: &mut Journal,
        payer: &Keypair,
        id: &str,
        artifact: &str,
        no_idl: bool,
        fee: Option<u64>,
    ) -> Result<Value> {
        config::name(artifact)?;
        let file = self.s.wasm(artifact);
        let bytes = if no_idl {
            None
        } else {
            Some(contract::idl_bytes(&file)?)
        };
        let code = contract::deploy_code(&file, false)?.code;
        let from = address_of(payer).to_text(self.net);
        let input = json!({"kind":"deploy","artifact":artifact,"wasm":digest(&code),"payer":from,"fee":fee});
        let mut out = j.transact(self, id, input, None, || {
            contract::deploy_tx(&self.rpc, &self.params.chain_id, payer, code, None, fee)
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

    pub fn call(
        &self,
        j: &mut Journal,
        id: &str,
        call: &Call,
        payer: Option<&Keypair>,
        signer: Address,
    ) -> Result<Value> {
        let programs = self.programs(j)?;
        let names = self.names(&programs, signer);
        let program = names.program(&call.program)?;
        let idl = self
            .idl(j, program, call.idl.as_deref())?
            .ok_or("No IDL. Run reel build or supply --idl <file>.")?;
        let mut body = names.body(call, &idl, self.params.max_block_gas)?;
        let keys = call
            .cosigner
            .iter()
            .map(|k| self.key(k))
            .collect::<Result<Vec<_>>>()?;
        let signers: Vec<_> = std::iter::once(signer)
            .chain(keys.iter().map(address_of))
            .collect();
        let simulate = |body: &mut CallBody| -> Result<Value> {
            let v = if call.gas.is_some() {
                contract::simulate(&self.rpc, body, &signers)?
            } else {
                contract::fit_gas(&self.rpc, body, &signers, self.params.max_block_gas)?
            };
            if v["ok"] != true {
                let code = v["exit_code"].as_i64().and_then(|n| i32::try_from(n).ok());
                let name = code.and_then(|n| {
                    idl.error_name(n).or_else(|| {
                        contract_gen::BUILTIN_ERRORS.iter().find(|e| e.0 == n).map(|e| e.1)
                    })
                });
                let what = match (name, code) {
                    (Some(name), Some(n)) => format!("{name} (exit code {n})"),
                    (None, Some(n)) => format!("exit code {n}"),
                    _ => v["error"].as_str().unwrap_or("an error").to_string(),
                };
                return Err(format!(
                    "Simulation failed with {what}. Check arguments, accounts and signers."
                ));
            }
            Ok(v)
        };
        let Some(payer) = payer else {
            return simulate(&mut body);
        };
        let accounts: Vec<_> = body
            .accounts
            .iter()
            .map(|a| json!([a.id.to_string(), a.writable]))
            .collect();
        let input = json!({"kind":"call","program":program.to_string(),"instruction":call.instruction,"arguments":digest(&body.data),"accounts":accounts,
            "deposit":body.deposit.as_ref().map(|d|(d.account,d.amount.atoms())),"payer":signer.to_text(self.net),
            "cosigners":signers[1..].iter().map(|a|a.to_text(self.net)).collect::<Vec<_>>(),"fee":call.fee,"gas":call.gas,"gas_price":call.gas_price});
        j.transact(self, id, input, Some(&idl), || {
            simulate(&mut body)?;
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

    pub fn show(&self, j: &Journal, name: &str) -> Result<Value> {
        let programs = self.programs(j)?;
        let alias = self.s.accounts.contains_key(name.strip_prefix('$').unwrap_or(name));
        let id = if alias {
            self.names(&programs, address_of(&self.payer()?)).account(name)?
        } else if let Some(p) = programs.get(name) {
            *p
        } else if let Ok(p) = bombyx_wallet::parse_id(name) {
            p
        } else {
            self.names(&programs, address_of(&self.payer()?))
                .account(name)?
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
        if !l.receipt.ok {
            return Err(format!(
                "{txid}: {}. Receipt {r}",
                execution_error(&l.receipt, idl.as_ref())
            ));
        }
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
        let to = self.wallet(dest)?;
        let amount = parse_bomx(amount)?;
        if amount == Amount::ZERO {
            return Err("Send at least 0.00000001 BOMX.".into());
        }
        rpc::check_payee(&self.rpc, to)?;
        let payer = self.payer()?;
        let from = address_of(&payer);
        let input = json!({"kind":"send","payer":from.to_text(self.net),"to":to.to_text(self.net),"amount":amount.atoms().to_string()});
        j.transact(self, "send", input, None, || {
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

pub fn execution_error(r: &Receipt, idl: Option<&Idl>) -> String {
    let name = idl.and_then(|i| i.error_name(r.exit_code)).unwrap_or("");
    format!(
        "On-chain execution failed: {} (exit {} {name}). Check reel logs and the contract inputs.",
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
    json!({"ok":r.ok,"gas_used":r.gas_used,"exit_code":r.exit_code,"error":r.error,"return_hex":hex::encode(&r.return_data),"logs":logs,"outputs":outputs})
}
