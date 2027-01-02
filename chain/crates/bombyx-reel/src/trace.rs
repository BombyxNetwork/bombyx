//! Local replay and Foundry-style CPI tracing of confirmed on-chain contract transactions (`reel trace <txid>`).

use std::collections::HashMap;
use std::path::Path;

use bombyx_chain::sandbox::Sandbox;
use bombyx_crypto::Address;
use bombyx_primitives::Hash32;
use bombyx_tx::Transaction;
use bombyx_vm::{Account, Env};
use bombyx_wallet::Result;
use bombyx_wallet::idl::Idl;
use bombyx_wallet::rpc::{self, Rpc};
use bombyx_wallet::{hex_bytes, parse_hash};
use serde_json::{Value, json};

use crate::client::Client;
use crate::journal::Journal;

fn resolve_signers(rpc: &Rpc, tx: &Transaction) -> Result<Vec<Address>> {
    let mut out = Vec::new();
    let mut cache: HashMap<String, Transaction> = HashMap::new();
    for inp in tx.signed_inputs() {
        if let Some(p) = &inp.witness.policy {
            let a = p.address();
            if !out.contains(&a) {
                out.push(a);
            }
            continue;
        }
        let prev_key = inp.prev.txid.to_string();
        let prev_tx = if let Some(t) = cache.get(&prev_key) {
            t
        } else {
            let v = rpc.call("gettx", json!([prev_key]))?;
            let raw = hex_bytes(v["hex"].as_str().ok_or("previous transaction hex missing")?)?;
            let decoded = Transaction::decode(&raw).map_err(|e| format!("decode prev tx: {e}"))?;
            cache.insert(prev_key.clone(), decoded);
            cache.get(&prev_key).ok_or("prev tx cache")?
        };
        if let Some(a) = prev_tx
            .outputs()
            .get(usize::from(inp.prev.index))
            .and_then(|o| o.lock.signer())
            && !out.contains(&a)
        {
            out.push(a);
        }
    }
    Ok(out)
}

fn frame_to_json(f: &bombyx_vm::FrameTrace) -> Value {
    json!({
        "program": f.program.to_string(),
        "depth": f.depth,
        "gas_used": f.gas_used,
        "ok": f.result.is_ok(),
        "error": f.result.as_ref().err().map(ToString::to_string),
        "input_hex": hex::encode(&f.input),
        "return_hex": hex::encode(&f.return_data),
        "logs": f.logs.iter().map(|l| json!({"program": l.program.to_string(), "data_hex": hex::encode(&l.data)})).collect::<Vec<_>>(),
        "children": f.children.iter().map(frame_to_json).collect::<Vec<_>>(),
    })
}

/// Fetches a confirmed contract call by `txid`, replays it locally against live RPC account state,
/// and returns its structured trace + decoded events/calldata.
pub fn run(c: &Client<'_>, j: &Journal, txid_str: &str, idl_path: Option<&Path>, verbosity: u8, as_json: bool) -> Result<Value> {
    let txid = parse_hash(txid_str)?;
    let v = c.rpc.call("gettx", json!([txid.to_string()]))?;
    if v.is_null() {
        return Err(format!("transaction {txid} not found on chain (confirmed txs only)"));
    }
    let raw = hex_bytes(v["hex"].as_str().ok_or("gettx response missing hex")?)?;
    let height = v["height"].as_u64().unwrap_or(0);
    let mining_height = v["mining_height"].as_u64().unwrap_or(0);
    let tx = Transaction::decode(&raw).map_err(|e| format!("decode tx: {e}"))?;
    let Transaction::Call { call: body, .. } = &tx else {
        return Err(format!("transaction {txid} is not a contract call"));
    };
    let signers = resolve_signers(&c.rpc, &tx)?;
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut sb = Sandbox::new();
    sb.env = Env { height, mining_height, time };
    for (name, _) in bombyx_vm::system::PROGRAMS {
        sb.label(bombyx_vm::system_program_id(name), name);
    }
    if let Ok(progs) = c.programs(j) {
        for (name, id) in progs {
            sb.label(id, name);
        }
    }
    let idl: Option<Idl> = c.idl(j, body.program, idl_path).ok().flatten();
    if let Some(i) = &idl {
        sb.label(body.program, i.name.clone());
    }

    let rpc_clone = c.rpc.clone();
    sb.set_loader(move |id: &Hash32| -> Option<Account> {
        let info = rpc::account(&rpc_clone, *id).ok()??;
        Some(Account {
            owner: info.owner,
            balance: info.balance,
            data: info.data,
            executable: info.executable,
        })
    });
    sb.set_verbosity(0);
    // Re-enable tracing capture without Sandbox auto-printing so we control output formatting cleanly.
    let v_level = verbosity.clamp(1, 4);
    sb.set_verbosity(v_level);
    // Suppress duplicate stderr from Sandbox::call by formatting explicitly only when json is false?
    // Wait: Sandbox prints to stderr when verbosity >= 1; instead capture at verbosity 4 via helper or
    // keep verbosity=4 when non-json. Even cleaner: check `as_json`: if json, temporarily capture cleanly.
    if as_json {
        sb.set_verbosity(4);
    }
    let rep = sb.call(body, &signers);
    let decoded_ix = idl.as_ref().and_then(|i| i.decode_instruction(&body.data)).map(|(name, args)| {
        let map: serde_json::Map<String, Value> = args.into_iter().map(|(k, v)| (k.to_string(), Value::String(v))).collect();
        json!({ "name": name, "args": map })
    });
    let decoded_events: Vec<Value> = idl
        .as_ref()
        .map(|i| {
            rep.logs
                .iter()
                .filter_map(|l| {
                    let (ename, fields) = i.decode_event(&l.data)?;
                    let map: serde_json::Map<String, Value> =
                        fields.into_iter().map(|(k, v)| (k.to_string(), Value::String(v))).collect();
                    Some(json!({ "program": l.program.to_string(), "event": ename, "fields": map }))
                })
                .collect()
        })
        .unwrap_or_default();
    let error_name = match &rep.failure {
        Some(bombyx_vm::Failure::Exit(code) | bombyx_vm::Failure::Abort(code)) => idl
            .as_ref()
            .and_then(|i| i.error_name(*code))
            .or_else(|| bombyx_wallet::idl::builtin_error_name(*code))
            .map(ToString::to_string),
        _ => None,
    };

    Ok(json!({
        "txid": txid.to_string(),
        "height": height,
        "mining_height": mining_height,
        "program": body.program.to_string(),
        "signers": signers.iter().map(|s| s.to_text(c.net)).collect::<Vec<_>>(),
        "instruction": decoded_ix,
        "ok": rep.ok(),
        "gas_used": rep.gas_used,
        "failure": rep.failure.as_ref().map(ToString::to_string),
        "error_name": error_name,
        "return_hex": hex::encode(&rep.return_data),
        "events": decoded_events,
        "trace": sb.last_trace().and_then(|t| t.root.as_ref()).map(frame_to_json),
        "note": "Replayed against current tip account state via RPC getaccount.",
    }))
}
