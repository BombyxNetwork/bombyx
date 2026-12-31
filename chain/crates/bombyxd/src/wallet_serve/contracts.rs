use bombyx_crypto::Address;
use bombyx_primitives::Amount;
use bombyx_tx::contract::MIN_GAS_PRICE;
use bombyx_tx::{AccountMeta, CallBody, Deposit, Lock, Transaction};
use bombyx_vm::{MAX_ACCOUNTS, MAX_INPUT, Meta, deploy_deposit, loader_id, program_meta_id};
use bombyx_wallet::account::{DEFAULT_GAP, scan, slot};
use bombyx_wallet::contract::{Coin, FeePolicy, build_call, build_deploy};
use bombyx_wallet::rpc::submit_tx;
use bombyx_wallet::idl::{self, Idl};
use bombyx_wallet::{Result, parse_id};
use serde_json::{Value, json};

use super::{Action, Response, WalletServer, amount_json, err, lock, ok};

fn atoms_field(body: &Value, k: &str) -> std::result::Result<Option<u64>, String> {
    match body.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse().ok())
            .map(Some)
            .ok_or(format!("{k} must be an atom decimal string")),
    }
}

fn call_body(body: &Value) -> std::result::Result<CallBody, String> {
    let program = parse_id(body.get("program").and_then(Value::as_str).ok_or("program required")?)?;
    let list = body.get("accounts").and_then(Value::as_array).ok_or("accounts must be an array")?;
    if list.len() >= MAX_ACCOUNTS {
        return Err(format!("at most {} accounts", MAX_ACCOUNTS - 1));
    }
    let accounts = list
        .iter()
        .map(|a| {
            Ok(AccountMeta {
                id: parse_id(a.get("id").and_then(Value::as_str).ok_or("accounts[].id required")?)?,
                writable: a.get("writable").and_then(Value::as_bool).ok_or("accounts[].writable must be a boolean")?,
            })
        })
        .collect::<std::result::Result<Vec<_>, String>>()?;
    let data = hex::decode(body.get("data_hex").and_then(Value::as_str).unwrap_or("")).map_err(|e| format!("data_hex: {e}"))?;
    if data.len() > MAX_INPUT {
        return Err(format!("data_hex: at most {MAX_INPUT} bytes"));
    }
    let deposit = match body.get("deposit") {
        None | Some(Value::Null) => None,
        Some(d) => {
            let account = d.get("account").and_then(Value::as_u64).and_then(|a| u8::try_from(a).ok()).ok_or("deposit.account must be an account position")?;
            if usize::from(account) >= accounts.len() {
                return Err("deposit.account is not a listed account".into());
            }
            let amount = atoms_field(d, "amount")?.ok_or("deposit.amount required")?;
            Some(Deposit { account, amount: Amount::from_atoms(amount).map_err(|e| e.to_string())? })
        }
    };
    Ok(CallBody {
        program,
        accounts,
        data,
        deposit,
        gas_limit: body.get("gas_limit").and_then(Value::as_u64).unwrap_or(0),
        gas_price: body.get("gas_price").and_then(Value::as_u64).unwrap_or(MIN_GAS_PRICE),
    })
}

fn summarize(
    tx: &Transaction,
    change: Address,
    cosigner_returns: &[bombyx_tx::TxOut],
    locked: u64,
    value_of: impl Fn(&bombyx_tx::OutPoint) -> Option<Amount>,
) -> Result<(usize, u64, u64, u64)> {
    let mut back = 0u64;
    let mut expected_cos = cosigner_returns.to_vec();
    for o in tx.outputs() {
        if let Some(pos) = expected_cos.iter().position(|c| c == o) {
            expected_cos.swap_remove(pos);
            back = back.checked_add(o.value.atoms()).ok_or("overflow")?;
            continue;
        }
        match o.lock {
            Lock::Pay(a) if a == change => back = back.checked_add(o.value.atoms()).ok_or("overflow")?,
            _ => return Err("unexpected output in built transaction".into()),
        }
    }
    if !expected_cos.is_empty() {
        return Err("missing cosigner return output in built transaction".into());
    }
    let mut total = 0u64;
    let ins = tx.spent_outpoints();
    for op in &ins {
        total = total.checked_add(value_of(op).ok_or("input not owned by this wallet")?.atoms()).ok_or("overflow")?;
    }
    let fee = total.checked_sub(back).and_then(|x| x.checked_sub(locked)).ok_or("outputs exceed inputs")?;
    Ok((ins.len(), total, back, fee))
}

impl WalletServer {
    pub(super) fn contract_post(&self, op: &str, body: &Value) -> Response {
        if let Err(r) = self.signing() {
            return r;
        }
        match op {
            "simulate" => self.contract_simulate(body),
            "call/prepare" => self.contract_prepare(body, false),
            "deploy/prepare" => self.contract_prepare(body, true),
            "call/confirm" => self.contract_confirm(body, "call"),
            "deploy/confirm" => self.contract_confirm(body, "deploy"),
            _ => err(404, "not found"),
        }
    }

    pub(super) fn contract_idl(&self, program: &str) -> Response {
        let id = match parse_id(program) {
            Ok(h) => h,
            Err(e) => return err(400, format!("program: {e}")),
        };
        let acct = match bombyx_wallet::rpc::account(&self.rpc, id) {
            Ok(a) => a,
            Err(e) => return err(502, e),
        };
        let Some(code) = acct.filter(|a| a.executable && a.owner == loader_id()).map(|a| a.data) else {
            return err(404, "no such program");
        };
        let meta = match crate::contract::account(&self.rpc, &program_meta_id(&id)) {
            Ok(a) => a.as_ref().and_then(Meta::of),
            Err(e) => return err(502, e),
        };
        let parse = |raw: &[u8]| -> std::result::Result<Value, String> {
            let text = std::str::from_utf8(raw).map_err(|_| "IDL is not UTF-8".to_string())?;
            Idl::parse(text)?;
            serde_json::from_str(text).map_err(|e| e.to_string())
        };
        let found = match meta.as_ref().filter(|m| !m.idl.is_empty()) {
            Some(m) => parse(&m.idl).map(|v| Some((v, "registry"))),
            None => idl::section(&code).and_then(|sec| sec.map(|s| parse(s).map(|v| (v, "chain"))).transpose()),
        };
        let net = lock(&self.ks).net;
        let mut out = json!({
            "program": id.to_string(),
            "authority": meta.and_then(|m| m.authority).map(|a| a.to_text(net)),
            "idl": null,
        });
        match found {
            Ok(Some((v, source))) => {
                out["idl"] = v;
                out["idl_source"] = json!(source);
            }
            Ok(None) => {}
            Err(e) => out["idl_error"] = json!(e),
        }
        ok(out)
    }

    fn load_program_idl(&self, program: &bombyx_primitives::Hash32) -> Option<Idl> {
        if let Ok(Some(a)) = crate::contract::account(&self.rpc, &program_meta_id(program))
            && let Some(meta) = Meta::of(&a)
            && !meta.idl.is_empty()
            && let Ok(text) = std::str::from_utf8(&meta.idl)
            && let Ok(parsed) = Idl::parse(text)
        {
            return Some(parsed);
        }
        if let Ok(Some(a)) = bombyx_wallet::rpc::account(&self.rpc, *program)
            && a.executable
            && let Ok(Some(sec)) = idl::section(&a.data)
            && let Ok(text) = std::str::from_utf8(sec)
            && let Ok(parsed) = Idl::parse(text)
        {
            return Some(parsed);
        }
        None
    }

    fn simulate(&self, b: &CallBody, signers: &[Address]) -> std::result::Result<Value, Response> {
        let mut v = crate::contract::simulate(&self.rpc, b, signers)
            .map_err(|e| err(400, format!("simulation rejected: {e}")))?;
        if v.get("ok").and_then(Value::as_bool) == Some(false)
            && let Some(code) = v.get("exit_code").and_then(Value::as_i64).and_then(|c| i32::try_from(c).ok())
            && code != 0
            && let Some(name) = self
                .load_program_idl(&b.program)
                .and_then(|i| i.error_name(code).map(str::to_string))
                .or_else(|| idl::builtin_error_name(code).map(str::to_string))
        {
            v["error_name"] = json!(name);
        }
        Ok(v)
    }

    fn contract_simulate(&self, body: &Value) -> Response {
        let mut call = match call_body(body) {
            Ok(c) => c,
            Err(e) => return err(400, e),
        };
        if call.gas_limit == 0 {
            call.gas_limit = self.params.max_block_gas;
        }
        let g = match self.seed() {
            Ok(g) => g,
            Err(r) => return r,
        };
        let Some(seed) = g.as_ref() else { return err(423, "wallet is locked") };
        let (net, next) = {
            let ks = lock(&self.ks);
            (ks.net, ks.next_index)
        };
        let s = match scan(&self.rpc, seed, net, next, DEFAULT_GAP) {
            Ok(s) => s,
            Err(e) => return err(502, e),
        };
        let from = match body.get("from_index") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64().and_then(|i| u32::try_from(i).ok()) {
                Some(i) if i < s.next_index => Some(i),
                _ => return err(400, "from_index is not one of this wallet's addresses"),
            },
        };
        let mut signers = Vec::new();
        for (k, _, o) in &s.coins {
            if from.is_none_or(|i| s.slots[*k].index == i)
                && let Some(a) = o.lock.signer()
                && !signers.contains(&a)
            {
                signers.push(a);
            }
        }
        if signers.is_empty()
            && let Some(i) = from
        {
            signers.push(slot(seed, net, i).address);
        }
        if let Some(arr) = body.get("cosigner_indices").and_then(Value::as_array) {
            for v in arr {
                let Some(i) = v.as_u64().and_then(|n| u32::try_from(n).ok()).filter(|&i| i < s.next_index) else {
                    return err(400, "cosigner_indices contains an invalid wallet address index");
                };
                let a = slot(seed, net, i).address;
                if !signers.contains(&a) {
                    signers.push(a);
                }
            }
        }
        drop(g);
        match self.simulate(&call, &signers) {
            Ok(v) => ok(v),
            Err(r) => r,
        }
    }

    fn contract_prepare(&self, body: &Value, deploy: bool) -> Response {
        let fee = match atoms_field(body, "fee_atoms") {
            Ok(f) => f.map_or(FeePolicy::default(), FeePolicy::Fixed),
            Err(e) => return err(400, e),
        };
        let salt = match body.get("salt") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.is_empty() => None,
            Some(Value::String(s)) => match parse_id(s) {
                Ok(h) => Some(h),
                Err(e) => return err(400, format!("salt: {e}")),
            },
            Some(_) => return err(400, "salt must be a 64-digit hexadecimal string"),
        };
        let strip_idl = body.get("strip_idl").and_then(Value::as_bool).unwrap_or(false);
        let (mut call, code) = if deploy {
            match body.get("code_hex").and_then(Value::as_str).map(hex::decode) {
                Some(Ok(mut c)) => {
                    if strip_idl {
                        match idl::strip(&c) {
                            Ok(s) => c = s,
                            Err(e) => return err(400, format!("strip_idl: {e}")),
                        }
                    }
                    (None, c)
                }
                Some(Err(e)) => return err(400, format!("code_hex: {e}")),
                None => return err(400, "code_hex required"),
            }
        } else {
            match call_body(body) {
                Ok(c) => (Some(c), Vec::new()),
                Err(e) => return err(400, e),
            }
        };
        let g = match self.seed() {
            Ok(g) => g,
            Err(r) => return r,
        };
        let Some(seed) = g.as_ref() else { return err(423, "wallet is locked") };
        let (net, next) = {
            let ks = lock(&self.ks);
            (ks.net, ks.next_index)
        };
        let s = match scan(&self.rpc, seed, net, next, DEFAULT_GAP) {
            Ok(s) => s,
            Err(e) => return err(502, e),
        };
        let from = match body.get("from_index") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64().and_then(|i| u32::try_from(i).ok()) {
                Some(i) if i < s.next_index => Some(i),
                _ => return err(400, "from_index is not one of this wallet's addresses"),
            },
        };
        let cosigner_indices: Vec<u32> = match body.get("cosigner_indices") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for v in arr {
                    let Some(i) = v.as_u64().and_then(|n| u32::try_from(n).ok()).filter(|&i| i < s.next_index) else {
                        return err(400, "cosigner_indices contains an invalid wallet address index");
                    };
                    if Some(i) != from && !out.contains(&i) {
                        out.push(i);
                    }
                }
                out
            }
            Some(_) => return err(400, "cosigner_indices must be an array of address indices"),
        };
        let change_index = from.unwrap_or(s.next_index);
        let change = slot(seed, net, change_index).address;
        let coins: Vec<Coin<'_>> = s
            .coins
            .iter()
            .filter(|(k, _, _)| from.is_none_or(|i| s.slots[*k].index == i))
            .map(|(k, op, o)| (*op, o.clone(), &s.slots[*k].key))
            .collect();
        if coins.is_empty() {
            return err(400, if from.is_some() { "no spendable coins at from_index" } else { "no spendable coins" });
        }
        let mut cos_coins: Vec<Coin<'_>> = Vec::new();
        for idx in &cosigner_indices {
            let Some((k, op, o)) = s.coins.iter().find(|(k, _, _)| s.slots[*k].index == *idx) else {
                return err(400, format!("no spendable coins at cosigner index {idx}"));
            };
            cos_coins.push((*op, o.clone(), &s.slots[*k].key));
        }
        let mut pre_signers: Vec<Address> = Vec::new();
        for (_, o, _) in coins.iter().chain(cos_coins.iter()) {
            if let Some(a) = o.lock.signer() && !pre_signers.contains(&a) {
                pre_signers.push(a);
            }
        }
        let auto_gas = call.as_ref().is_some_and(|c| c.gas_limit == 0);
        if let Some(c) = call.as_mut()
            && auto_gas
            && let Err(e) = crate::contract::fit_gas(&self.rpc, c, &pre_signers, self.params.max_block_gas)
        {
            return err(400, format!("simulation rejected: {e}"));
        }
        let reg = match bombyx_wallet::rpc::registered(
            &self.rpc,
            coins.iter().chain(cos_coins.iter()).filter_map(|(_, o, _)| o.lock.signer()),
        ) {
            Ok(r) => r,
            Err(e) => return err(502, e),
        };
        let build_once = |call: &Option<CallBody>| match call {
            Some(c) => build_call(&self.params.chain_id, &coins, &cos_coins, &reg, change, c.clone(), fee),
            None => build_deploy(&self.params.chain_id, &coins, &reg, change, code.clone(), salt, fee),
        };
        let (mut tx, mut fee_atoms) = match build_once(&call) {
            Ok(v) => v,
            Err(e) => return err(400, e),
        };
        let tx_signers = |tx: &Transaction| -> Vec<Address> {
            let mut out = Vec::new();
            for op in tx.spent_outpoints() {
                if let Some(a) = s.coins.iter().find(|(_, o, _)| *o == op).and_then(|(_, _, t)| t.lock.signer())
                    && !out.contains(&a)
                {
                    out.push(a);
                }
            }
            out
        };
        let mut signers = tx_signers(&tx);
        if auto_gas && signers != pre_signers {
            if let Some(c) = call.as_mut()
                && let Err(e) = crate::contract::fit_gas(&self.rpc, c, &signers, self.params.max_block_gas)
            {
                return err(400, format!("simulation rejected: {e}"));
            }
            match build_once(&call) {
                Ok((t2, f2)) => {
                    tx = t2;
                    fee_atoms = f2;
                    signers = tx_signers(&tx);
                }
                Err(e) => return err(400, e),
            }
        }
        let locked = call.as_ref().map_or(deploy_deposit(code.len()), |c| c.deposit_amount().atoms());
        let cos_returns: Vec<bombyx_tx::TxOut> = cos_coins.iter().map(|(_, o, _)| o.clone()).collect();
        let value_of = |op: &bombyx_tx::OutPoint| s.coins.iter().find(|(_, o, _)| o == op).map(|(_, _, t)| t.value);
        let (inputs, inputs_total, back, real_fee) = match summarize(&tx, change, &cos_returns, locked, value_of) {
            Ok(v) => v,
            Err(e) => return err(500, e),
        };
        if real_fee != fee_atoms {
            return err(500, "internal: built transaction does not match request");
        }
        let fee = fee_atoms;
        let Some(spent) = super::spent_hex(&tx, |op| s.coins.iter().find(|(_, o, _)| o == op).map(|(_, _, t)| t)) else {
            return err(500, "internal: spent output missing");
        };
        drop(g);
        let a = |v: u64| amount_json(Amount::from_atoms(v).unwrap_or(Amount::ZERO));
        let txid = tx.txid();
        let mut shown = json!({
            "kind": if deploy { "deploy" } else { "call" },
            "txid": txid.to_string(),
            "fee": a(fee),
            "locked": a(locked),
            "change": a(back),
            "change_address": change.to_text(net),
            "from_index": from,
            "refund_address": signers.first().map(|x| x.to_text(net)),
            "signers": signers.iter().map(|x| x.to_text(net)).collect::<Vec<_>>(),
            "inputs": inputs,
            "inputs_total": a(inputs_total),
            "size": tx.encode().len(),
            "tx_hex": hex::encode(tx.encode()),
            "spent_hex": spent,
            "expires_in_secs": super::PREPARED_TTL.as_secs(),
        });
        match &call {
            Some(c) => {
                let sim = match self.simulate(c, &signers) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                shown["program"] = json!(c.program.to_string());
                shown["accounts"] = json!(c.accounts.iter().map(|m| json!({ "id": m.id.to_string(), "writable": m.writable })).collect::<Vec<_>>());
                shown["data_hex"] = json!(hex::encode(&c.data));
                shown["deposit"] = c.deposit.as_ref().map_or(Value::Null, |d| json!({ "account": d.account, "amount": a(d.amount.atoms()) }));
                shown["gas_limit"] = json!(c.gas_limit);
                shown["gas_price"] = json!(c.gas_price);
                shown["simulation"] = sim;
            }
            None => {
                shown["program_id"] = json!(tx.deployed_program().map(|p| p.to_string()));
                shown["code_bytes"] = json!(code.len());
            }
        }
        match self.stash(Action::Tx { tx, change_index, kind: if deploy { "deploy" } else { "call" } }) {
            Ok(id) => {
                shown["id"] = json!(id);
                ok(shown)
            }
            Err(r) => r,
        }
    }

    fn contract_confirm(&self, body: &Value, kind: &str) -> Response {
        let (tx, change_index) = match self.take(body) {
            Ok(Action::Tx { tx, change_index, kind: k }) if k == kind => (tx, change_index),
            Ok(_) => return err(400, format!("id is not a contract {kind}")),
            Err(r) => return r,
        };
        let Some(next) = change_index.checked_add(1) else { return err(500, "index overflow") };
        if let Err(e) = self.persist_next(next) {
            return err(500, e);
        }
        match submit_tx(&self.rpc, &tx) {
            Ok(_) => ok(json!({ "txid": tx.txid().to_string() })),
            Err(e) => err(502, format!("node refused: {e}")),
        }
    }
}
