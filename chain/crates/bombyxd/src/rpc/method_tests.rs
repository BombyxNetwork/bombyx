use std::collections::BTreeSet;
use std::sync::Arc;

use bombyx_chain::Chain;
use bombyx_consensus::{DevHashWork, Header};
use bombyx_crypto::{Address, Keypair, NetClass, SpendPolicy};
use bombyx_primitives::{ATOMS_PER_BOMX, Amount, Hash48};
use bombyx_tx::{Transaction, TxOut, build_signed_transfer};
use bombyx_wallet::address_of;
use serde_json::{Value, json};

use super::methods::{FEE_MIN_SAMPLES, FEE_WINDOW, METHODS, RpcError, dispatch};
use crate::Service;
use crate::testnode::{REWARD, TestNode, wait};

fn svc() -> Service {
    let c = Chain::open_in_memory(crate::testnode::params(), Box::new(DevHashWork)).unwrap();
    let v = crate::testnode::voter(&c);
    Service::new(Arc::new(bombyx_net::start_with(c, bombyx_net::Config::default(), Some(v)).unwrap()))
}

fn ok(s: &Service, m: &str, p: Value) -> Value {
    dispatch(s, m, Some(&p)).unwrap_or_else(|e| panic!("{m} {p}: {e:?}"))
}

fn err(s: &Service, m: &str, p: Value) -> RpcError {
    dispatch(s, m, Some(&p)).expect_err(&format!("{m} {p} should fail"))
}

fn keys(v: &Value) -> BTreeSet<&str> {
    v.as_object().unwrap_or_else(|| panic!("not an object: {v}")).keys().map(String::as_str).collect()
}

fn set<'a>(k: &[&'a str]) -> BTreeSet<&'a str> {
    k.iter().copied().collect()
}

fn spec_methods() -> Vec<(String, Vec<String>)> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../docs/en/specs/node-rpc.md");
    let doc = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let sec = doc.split("## 5. Methods").nth(1).unwrap().split("\n## ").next().unwrap();
    let mut out = Vec::new();
    for line in sec.lines() {
        let cells: Vec<&str> = line.split(" | ").collect();
        let Some(name) = cells.first().and_then(|c| c.strip_prefix("| `")).and_then(|c| c.strip_suffix('`')) else { continue };
        if cells.len() < 3 || name.contains(' ') {
            continue;
        }
        let params = match cells[1].trim() {
            "–" => vec![],
            p => p
                .split(", ")
                .map(|t| t.replace('`', "").split('=').next().unwrap().trim_end_matches('?').to_string())
                .collect(),
        };
        out.push((name.to_string(), params));
    }
    out
}

#[test]
fn method_table_matches_spec() {
    let spec = spec_methods();
    let (ws, spec): (Vec<_>, Vec<_>) = spec.into_iter().partition(|(m, _)| super::WS_ONLY.contains(&m.as_str()));
    let ws_names = [("subscribe", "topic"), ("unsubscribe", "subscription")];
    assert_eq!(ws, ws_names.map(|(m, p)| (m.to_string(), vec![p.to_string()])).to_vec());
    assert_eq!(spec.len(), 34, "{spec:?}");
    let ours: Vec<(String, Vec<String>)> =
        METHODS.iter().map(|(m, p, _)| (m.to_string(), p.iter().map(|x| x.to_string()).collect())).collect();
    assert_eq!(ours, spec);
}

#[test]
fn param_shape_errors() {
    let s = svc();
    for (m, names, _) in METHODS {
        let too_many = Value::Array(vec![json!(0); names.len() + 1]);
        assert_eq!(err(&s, m, too_many).code, -32602, "{m} too many");
        assert_eq!(err(&s, m, json!({"bogus": 1})).code, -32602, "{m} unknown key");
        assert_eq!(err(&s, m, json!("x")).code, -32602, "{m} scalar params");
        if names.is_empty() {
            continue;
        }
        assert_eq!(err(&s, m, json!([true])).code, -32602, "{m} wrong type");
        if *m != "estimatefee" && *m != "getrecentpriorityfees" {
            assert_eq!(err(&s, m, json!([])).code, -32602, "{m} missing");
        }
    }
    for (m, p) in [
        ("gettx", json!(["ab"])),
        ("gettx", json!(["zz".repeat(48)])),
        ("getblock", json!(["0".repeat(95)])),
        ("getblock", json!([0, 3])),
        ("sendrawtx", json!(["00"])),
        ("testtx", json!(["xyz"])),
        ("getutxos", json!(["bmx1notanaddress"])),
        ("getpolicy", json!(["bmx1notanaddress"])),
        ("getaddresstxs", json!(["0".repeat(64), "12"])),
        ("getaddresstxs", json!(["0".repeat(64), "x:1"])),
        ("getaddresstxs", json!(["0".repeat(64), null, 0])),
        ("getaddresstxs", json!(["0".repeat(64), null, 101])),
        ("addressesused", json!([[]])),
        ("addressesused", json!([vec!["0".repeat(64); 257]])),
        ("addressesused", json!([["0".repeat(64), 1]])),
        ("addressesused", json!([["nope"]])),
        ("getordersof", json!(["bmx1notanaddress"])),
        ("estimatefee", json!([0])),
        ("ban", json!(["1.2.3.4", 0])),
        ("ban", json!(["1.2.3.4", 315_360_001u64])),
        ("ban", json!(["not-ip"])),
        ("submitwork", json!(["00", 1, ""])),
        ("submitwork", json!(["00", 70_000, ""])),
        ("simulatecall", json!(["0".repeat(64), {}, "", 100_000])),
        ("simulatecall", json!(["0".repeat(64), [{"id": "0".repeat(64)}], "", 100_000])),
        ("simulatecall", json!(["0".repeat(64), vec![json!({"id": "0".repeat(64), "writable": true}); 32], "", 100_000])),
        ("simulatecall", json!(["0".repeat(64), [], "zz", 100_000])),
        ("simulatecall", json!(["0".repeat(64), [], "", 1])),
        ("simulatecall", json!(["0".repeat(64), [], "", u64::MAX])),
        ("simulatecall", json!(["0".repeat(64), [{"id": "1".repeat(64), "writable": true}], "", 100_000, {"account": 0, "amount": "5"}])),
        ("simulatecall", json!(["0".repeat(64), [{"id": "1".repeat(64), "writable": true}], "", 100_000, {"account": 0, "amount": 5}, []])),
        ("simulatecall", json!(["0".repeat(64), [], "", 100_000, null, ["nope"]])),
    ] {
        assert_eq!(err(&s, m, p.clone()).code, -32602, "{m} {p}");
    }
}

const SEND: u64 = ATOMS_PER_BOMX;

fn mine(s: &Service, payee: &str) -> (Value, u64, usize) {
    let t = ok(s, "gettemplate", json!([payee]));
    let hb = hex::decode(t["header_hex"].as_str().unwrap()).unwrap();
    let mut h = Header::read(&mut bombyx_tx::codec::Reader::new(&hb)).unwrap();
    let c = DevHashWork::mine(&mut h, 0, u64::MAX).unwrap();
    let r = ok(s, "submitwork", json!([hex::encode(h.encode()), c.version, hex::encode(&c.proof)]));
    wait("mined block in the ledger", 60, || s.node.info().unwrap().mining_height >= h.height);
    (r, h.height, c.proof.len())
}

fn pay(s: &Service, from: &Keypair, coin: usize, to: Address, fee: u64) -> Transaction {
    let coins: Vec<_> = s.node.spendable(address_of(from)).unwrap().into_iter().filter(|(_, e)| e.out.value.atoms() >= 2 * SEND).collect();
    let (op, e) = coins[coin].clone();
    let send = Amount::from_atoms(SEND).unwrap();
    let change = e.out.value.checked_sub(send).unwrap().checked_sub(Amount::from_atoms(fee).unwrap()).unwrap();
    build_signed_transfer(&s.node.params().chain_id, &[(op, e.out, from)], vec![TxOut::pay(send, to), TxOut::pay(change, address_of(from))])
        .unwrap()
}

fn next_block(s: &Service) -> u64 {
    let h = s.node.info().unwrap().height;
    wait("next ledger block", 60, || s.node.info().unwrap().height > h);
    s.node.info().unwrap().height
}

fn included(s: &Service, txid: Hash48) -> bombyx_net::ChainTx {
    wait("transaction in a ledger block", 60, || s.node.tx(txid).unwrap().is_some());
    s.node.tx(txid).unwrap().unwrap()
}

const HEADER: &[&str] =
    &["version", "chain_id", "slot", "time", "parent", "mined_root", "tx_root", "state_root", "leader_key", "final_epochs", "aux_root", "hex"];
const PLACE: &[&str] = &["id", "height", "mining_height", "active", "final"];

#[test]
fn methods_end_to_end() {
    let t = TestNode::new("rpc-methods", &[]);
    let s = Service::new(t.n.clone());
    let k = Keypair::from_seed(&[1; 32]);
    let me = address_of(&k);
    let me_hex = me.0.to_string();
    let text = me.to_text(NetClass::Dev);
    let other = address_of(&Keypair::from_seed(&[2; 32]));
    let miner = address_of(&Keypair::from_seed(&[3; 32]));

    let mh0 = s.node.info().unwrap().mining_height;
    let tpl = ok(&s, "gettemplate", json!({"payee": miner.0.to_string()}));
    assert_eq!(keys(&tpl), set(&["id", "height", "header_hex", "reward", "anchor", "vote_key"]));
    assert!(tpl["reward"].is_string());
    assert_eq!(tpl["height"].as_u64(), Some(mh0 + 1));
    assert_eq!(tpl["vote_key"].as_str().unwrap(), crate::testnode::vote_key().public_key().key_id().to_string());
    assert_eq!(ok(&s, "getblockheader", json!([tpl["anchor"]]))["active"], true);
    let (r, mh, _) = mine(&s, &miner.0.to_string());
    assert_eq!(keys(&r), set(&["block_id", "result"]));
    assert_eq!(r["result"].as_str(), Some("accepted"));
    assert_eq!(mh, mh0 + 1);
    let mut h = Header::read(&mut bombyx_tx::codec::Reader::new(&hex::decode(tpl["header_hex"].as_str().unwrap()).unwrap())).unwrap();
    h.tx_root.0[0] ^= 1;
    assert_eq!(err(&s, "submitwork", json!([hex::encode(h.encode()), 1, ""])).code, -32003);
    let (r, mh, cert_bytes) = mine(&s, &miner.to_text(NetClass::Dev));
    assert_eq!((r["result"].as_str(), mh), (Some("accepted"), mh0 + 2));
    let mblock = r["block_id"].clone();

    let tip = s.node.info().unwrap().height;
    let lh = (0..=tip)
        .rev()
        .find(|h| ok(&s, "getblock", json!([h]))["mined"].as_array().unwrap().iter().any(|e| e["id"] == mblock))
        .unwrap();
    let b0 = ok(&s, "getblock", json!([lh, 0]));
    assert!(b0.is_string());
    let b1 = ok(&s, "getblock", json!([lh]));
    assert_eq!(keys(&b1), set(&[PLACE, &["size", "header", "mined", "aux", "txids"]].concat()));
    assert_eq!(b1["size"].as_u64().unwrap() * 2, b0.as_str().unwrap().len() as u64);
    assert_eq!(keys(&b1["header"]), set(HEADER));
    assert_eq!(keys(&b1["aux"]), set(&["votes", "evidence", "final_proof"]));
    assert!(b1["aux"]["final_proof"].is_boolean());
    assert_eq!(b1["mining_height"].as_u64(), Some(mh));
    let mined = b1["mined"].as_array().unwrap();
    let entry = mined.iter().find(|e| e["id"] == mblock).unwrap();
    assert_eq!(keys(entry), set(&["id", "height", "coinbase", "cert_bytes"]));
    assert_eq!(entry["cert_bytes"], cert_bytes);
    assert_eq!(entry["height"].as_u64(), Some(mh));
    let txids = b1["txids"].as_array().unwrap();
    assert_eq!(txids[..mined.len()].iter().collect::<Vec<_>>(), mined.iter().map(|e| &e["coinbase"]).collect::<Vec<_>>());
    let id = b1["id"].as_str().unwrap().to_string();
    let b2 = ok(&s, "getblock", json!({"block": id, "verbosity": 2}));
    assert_eq!(b2["mined"], b1["mined"]);
    assert_eq!(keys(&b2), set(&[PLACE, &["size", "header", "mined", "aux", "txs"]].concat()));
    assert_eq!(keys(&b2["txs"][0]), set(&["txid", "hex"]));
    assert_eq!(&b2["txs"].as_array().unwrap().iter().map(|t| t["txid"].clone()).collect::<Vec<_>>(), txids);
    let bh = ok(&s, "getblockheader", json!([id]));
    assert_eq!(keys(&bh), set(&[PLACE, HEADER].concat()));
    assert_eq!((bh["height"].as_u64(), bh["active"].as_bool()), (Some(lh), Some(true)));
    assert_eq!(ok(&s, "getblock", json!([tip + 1_000_000])), Value::Null);
    assert_eq!(ok(&s, "getblockheader", json!(["0".repeat(96)])), Value::Null);

    let seat = ok(&s, "getseat", json!([mh]));
    assert_eq!(seat, json!({"mblock_id": mblock, "mining_height": mh, "status": "pending"}));
    assert_eq!(ok(&s, "getseat", json!([mh + 1_000])), Value::Null);

    assert_eq!(ok(&s, "getsettlement", json!([0])), json!([]));
    assert_eq!(ok(&s, "getsettlement", json!([tip + 1_000_000])), Value::Null);
    assert_eq!(ok(&s, "getsettlement", json!(["0".repeat(96)])), Value::Null);
    let (sh, settled) = (0..=tip)
        .rev()
        .map(|h| (h, ok(&s, "getsettlement", json!([h]))))
        .find(|(_, v)| !v.as_array().unwrap().is_empty())
        .unwrap();
    let sid = ok(&s, "getblockhash", json!([sh]));
    assert_eq!(ok(&s, "getsettlement", json!([sid])), settled);
    let seat0 = &settled[0];
    assert_eq!(keys(seat0), set(&["mining_height", "mblock_id", "status", "reward", "fees", "outputs"]));
    assert_eq!(ok(&s, "getseat", json!([seat0["mining_height"]]))["status"], seat0["status"]);
    if seat0["status"] == "paid" {
        let outs = seat0["outputs"].as_array().unwrap();
        let total: u64 = outs.iter().map(|o| o["amount"].as_str().unwrap().parse::<u64>().unwrap()).sum();
        let want: u64 = [&seat0["reward"], &seat0["fees"]].iter().map(|a| a.as_str().unwrap().parse::<u64>().unwrap()).sum();
        assert_eq!(total, want);
    }

    let n = FEE_MIN_SAMPLES + 2;
    let faucet_coins = s.node.spendable(address_of(&crate::testnode::faucet())).unwrap();
    let funding = t.pay_from_faucet(&vec![(me, Amount::from_atoms(2 * SEND).unwrap()); n]);
    let fund_in = funding
        .spent_outpoints()
        .iter()
        .map(|op| faucet_coins.iter().find(|(o, _)| o == op).unwrap().1.out.value.atoms())
        .sum::<u64>();
    let fund_fee = fund_in - funding.outputs().iter().map(|o| o.value.atoms()).sum::<u64>();
    t.confirm(&funding);
    let u = ok(&s, "getutxos", json!([me_hex]));
    let u = u.as_array().unwrap();
    assert_eq!(u.len(), n);
    assert_eq!(keys(&u[0]), set(&["txid", "index", "amount", "mining_height", "coinbase"]));
    let two = (2 * SEND).to_string();
    assert!(u.iter().all(|x| x["txid"] == json!(funding.txid().to_string()) && x["amount"] == json!(two) && x["coinbase"] == false));

    let tx = pay(&s, &k, 0, other, 50_000);
    let hx = hex::encode(tx.encode());
    let txid = tx.txid().to_string();
    let tt = ok(&s, "testtx", json!([hx]));
    assert_eq!(keys(&tt), set(&["ok", "txid", "fee", "size"]));
    assert_eq!((tt["ok"].as_bool(), tt["fee"].as_str(), tt["txid"].as_str()), (Some(true), Some("50000"), Some(txid.as_str())));
    assert_eq!(tt["size"].as_u64(), Some(tx.encode().len() as u64));
    assert_eq!(ok(&s, "getmempool", json!([])), json!([]));
    assert_eq!(ok(&s, "txstatus", json!([txid])), json!({"status": "unknown"}));
    assert_eq!(ok(&s, "txstatus", json!([txid, hx])), json!({"status": "missing"}));
    let cheap = pay(&s, &k, 1, other, 0);
    let tc = ok(&s, "testtx", json!([hex::encode(cheap.encode())]));
    assert_eq!(keys(&tc), set(&["ok", "txid", "error"]));
    assert_eq!(tc["ok"], false);
    assert_eq!(err(&s, "txstatus", json!([txid, hex::encode(cheap.encode())])).code, -32602);

    next_block(&s);
    assert_eq!(ok(&s, "sendrawtx", json!([hx])), json!(txid));
    let e = err(&s, "sendrawtx", json!([hx]));
    assert_eq!(e.code, -32001);
    assert!(e.data.as_ref().and_then(Value::as_str).is_some_and(|d| d.contains("already")), "{e:?}");
    let e = err(&s, "sendrawtx", json!([hex::encode(cheap.encode())]));
    assert_eq!(e.code, -32001);
    assert_eq!(ok(&s, "getmempool", json!([])), json!([txid]));
    assert_eq!(ok(&s, "getmempooltx", json!([txid])), json!(hx));
    assert_eq!(ok(&s, "getmempooltx", json!(["0".repeat(96)])), Value::Null);
    assert_eq!(ok(&s, "txstatus", json!([txid])), json!({"status": "mempool"}));
    assert_eq!(ok(&s, "txstatus", json!({"txid": txid, "hex": hx})), json!({"status": "mempool"}));
    assert_eq!(ok(&s, "getutxos", json!([me_hex])).as_array().unwrap().len(), n - 1);
    assert_eq!(ok(&s, "gettx", json!([txid])), Value::Null);

    let blk = included(&s, tx.txid()).block.to_string();
    let lb = ok(&s, "getblock", json!([blk]));
    let index = lb["txids"].as_array().unwrap().iter().position(|x| *x == json!(txid)).unwrap();
    assert!(index >= lb["mined"].as_array().unwrap().len());
    let g = ok(&s, "gettx", json!([txid]));
    assert!(g["final"].is_boolean());
    let want = json!({"hex": hx, "height": lb["height"], "mining_height": lb["mining_height"], "block": blk, "index": index, "final": g["final"]});
    assert_eq!(g, want);
    for p in [json!([txid]), json!([txid, hx])] {
        let st = ok(&s, "txstatus", p);
        assert!(st["final"].is_boolean());
        assert_eq!(st, json!({"status": "confirmed", "height": lb["height"], "final": st["final"], "block": blk}));
    }
    let pol = ok(&s, "getpolicy", json!([me_hex]));
    assert_eq!(pol, json!({"policy": hex::encode(SpendPolicy::MlDsa65(k.public_key().clone()).to_bytes()), "height": lb["height"]}));
    assert_eq!(ok(&s, "getpolicy", json!([other.0.to_string()])), Value::Null);
    let theirs = ok(&s, "getutxos", json!([other.0.to_string()]));
    let want = json!([{"txid": txid, "index": 0, "amount": SEND.to_string(), "mining_height": lb["mining_height"], "coinbase": false}]);
    assert_eq!(theirs, want);
    let h = ok(&s, "getaddresstxs", json!([other.0.to_string()]));
    assert_eq!(h, json!({"txs": [{"txid": txid, "height": lb["height"], "index": index}], "next": null}));
    assert_eq!(ok(&s, "getblockhash", json!([lb["height"]])), json!(blk));

    assert_eq!(ok(&s, "getreceipts", json!([blk])), json!([]));
    assert_eq!(ok(&s, "getreceipts", json!(["0".repeat(96)])), Value::Null);

    let ef = ok(&s, "estimatefee", json!([]));
    assert_eq!(keys(&ef), set(&["atoms_per_byte", "blocks"]));
    assert_eq!(ef["atoms_per_byte"], 1);
    assert!((1..=FEE_WINDOW).contains(&ef["blocks"].as_u64().unwrap()), "{ef}");
    let on_chain = |id: Hash48| s.node.tx(id).unwrap().unwrap().tx.encode().len() as u64;
    let mut rates = vec![fund_fee / on_chain(funding.txid()), 50_000 / on_chain(tx.txid())];
    let mut batch = Vec::new();
    for i in 0..FEE_MIN_SAMPLES {
        let size = pay(&s, &k, i, other, 0).encode().len() as u64;
        let fee = size * (10 + 7 * i as u64) + 3;
        let t = pay(&s, &k, i, other, fee);
        assert_eq!(t.encode().len() as u64, size);
        batch.push((t, fee));
    }
    for (t, _) in &batch {
        ok(&s, "sendrawtx", json!([hex::encode(t.encode())]));
    }
    for (t, fee) in &batch {
        included(&s, t.txid());
        rates.push(fee / on_chain(t.txid()));
    }
    rates.sort_unstable();
    let n_rates = rates.len();
    for (target, pct) in [(1u64, 75usize), (2, 75), (3, 50), (6, 50), (7, 25), (1000, 25)] {
        let got = ok(&s, "estimatefee", json!([target]));
        assert_eq!(got["atoms_per_byte"].as_u64(), Some(rates[(n_rates - 1) * pct / 100]), "target {target}");
        assert!((1..=FEE_WINDOW).contains(&got["blocks"].as_u64().unwrap()), "{got}");
    }

    let mut all = Vec::new();
    let mut cursor = Value::Null;
    loop {
        let page = ok(&s, "getaddresstxs", json!({"address": text, "before": cursor, "limit": 5}));
        all.extend(page["txs"].as_array().unwrap().iter().cloned());
        cursor = page["next"].clone();
        if cursor.is_null() {
            break;
        }
    }
    assert_eq!(all.len(), 2 + FEE_MIN_SAMPLES);
    let mut expect: BTreeSet<String> = batch.iter().map(|(t, _)| t.txid().to_string()).collect();
    expect.extend([txid.clone(), funding.txid().to_string()]);
    assert_eq!(all.iter().map(|t| t["txid"].as_str().unwrap().to_string()).collect::<BTreeSet<_>>(), expect);
    assert!(all.windows(2).all(|w| (w[0]["height"].as_u64(), w[0]["index"].as_u64()) > (w[1]["height"].as_u64(), w[1]["index"].as_u64())));
    let fresh = address_of(&Keypair::from_seed(&[77; 32])).0.to_string();
    assert_eq!(ok(&s, "addressesused", json!([[me_hex, other.0.to_string(), fresh]])), json!([true, true, false]));
    let of = ok(&s, "getordersof", json!([me_hex]));
    assert_eq!(keys(&of), set(&["mining_height", "orders"]));
    assert_eq!(of["mining_height"], ok(&s, "getinfo", json!([]))["mining_height"]);
    assert_eq!(of["orders"], json!([]));

    assert_eq!(ok(&s, "getaccount", json!(["0".repeat(64)])), Value::Null);
    let o = ok(&s, "getorder", json!([Hash48([9; 48]).to_string()]));
    assert_eq!(keys(&o), set(&["mining_height", "escrow", "bond", "escrow_spent_in_mempool"]));
    assert_eq!((o["escrow"].clone(), o["bond"].clone()), (Value::Null, Value::Null));

    let sim = ok(&s, "simulatecall", json!({"program": "0".repeat(64), "accounts": [], "data_hex": "", "gas": 100_000}));
    assert_eq!(
        keys(&sim),
        set(&["tip", "height", "ok", "gas_used", "exit_code", "error", "return_hex", "logs_hex", "log_programs", "withdrawals", "appended", "changed_accounts"])
    );
    let at = ok(&s, "getblockheader", json!([sim["tip"]]));
    assert_eq!(sim["height"].as_u64(), Some(at["height"].as_u64().unwrap() + 1));
    assert_eq!((sim["ok"].as_bool(), sim["changed_accounts"].clone()), (Some(false), json!([])));
    assert!(sim["error"].is_string());
    {
        let _busy = s.sim_busy.lock().unwrap();
        assert_eq!(err(&s, "simulatecall", json!(["0".repeat(64), [], "", 100_000])).code, -32006);
    }

    let v = ok(&s, "validateaddress", json!([me_hex]));
    assert_eq!(v, json!({"valid": true, "hex": me_hex}));
    let v = ok(&s, "validateaddress", json!([text]));
    assert_eq!(v, json!({"valid": true, "hex": me_hex, "network": "dev"}));
    let v = ok(&s, "validateaddress", json!([me.to_text(NetClass::Test)]));
    assert_eq!((v["valid"].as_bool(), v["network"].as_str()), (Some(false), Some("test")));
    assert!(v["error"].is_string());
    let v = ok(&s, "validateaddress", json!(["nope"]));
    assert_eq!(keys(&v), set(&["valid", "error"]));
    assert_eq!(err(&s, "getutxos", json!([me.to_text(NetClass::Test)])).code, -32602);

    let i = ok(&s, "getinfo", json!([]));
    assert_eq!(
        keys(&i),
        set(&["network", "chain_id", "height", "mining_height", "final_height", "tip", "state_root", "peers", "mempool", "orphans", "version"])
    );
    assert_eq!(keys(&i["mempool"]), set(&["txs", "bytes"]));
    assert_eq!(i["mining_height"].as_u64(), Some(mh));
    assert!(i["height"].as_u64().unwrap() >= lb["height"].as_u64().unwrap());
    assert!(i["final_height"].as_u64().unwrap() <= i["height"].as_u64().unwrap());
    let p = ok(&s, "getpeers", json!(null));
    assert_eq!(keys(&p), set(&["book", "auto_outbound", "peers"]));

    assert_eq!(ok(&s, "listbanned", json!([])), json!([]));
    assert_eq!(ok(&s, "ban", json!(["10.0.0.7", 60])), json!(true));
    assert_eq!(ok(&s, "ban", json!({"ip": "::ffff:10.0.0.8"})), json!(true));
    let l = ok(&s, "listbanned", json!([]));
    let l = l.as_array().unwrap();
    assert_eq!(l.len(), 2);
    assert_eq!(keys(&l[0]), set(&["ip", "until"]));
    assert_eq!((l[0]["ip"].as_str(), l[1]["ip"].as_str()), (Some("10.0.0.7"), Some("10.0.0.8")));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let until = l[0]["until"].as_u64().unwrap();
    assert!((now + 55..=now + 60).contains(&until), "{until} vs {now}");
    assert!(l[1]["until"].as_u64().unwrap() >= now + 86_000);
    assert_eq!(ok(&s, "unban", json!(["10.0.0.7"])), json!(true));
    assert_eq!(ok(&s, "unban", json!(["10.0.0.7"])), json!(false));
    assert_eq!(ok(&s, "listbanned", json!([])).as_array().unwrap().len(), 1);

    assert!(!s.stop.requested());
    assert_eq!(ok(&s, "stop", json!([])), json!("stopping"));
    assert!(s.stop.requested());
    s.stop.wait();
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

fn ws_server(s: Arc<Service>) -> std::net::SocketAddr {
    let cfg = super::RpcConfig { allow: vec![], creds: super::Credentials::new("u", "p").unwrap(), limits: Default::default() };
    super::spawn("127.0.0.1:0".parse().unwrap(), cfg, s).unwrap()
}

async fn ws_open(addr: std::net::SocketAddr) -> Ws {
    use base64::Engine as _;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req = format!("ws://{addr}/").into_client_request().unwrap();
    let basic = base64::engine::general_purpose::STANDARD.encode("u:p");
    req.headers_mut().insert("authorization", format!("Basic {basic}").parse().unwrap());
    tokio_tungstenite::connect_async(req).await.unwrap().0
}

async fn ws_send(ws: &mut Ws, v: Value) {
    use futures_util::SinkExt;
    ws.send(tokio_tungstenite::tungstenite::Message::Text(v.to_string().into())).await.unwrap();
}

async fn ws_recv(ws: &mut Ws) -> Value {
    use futures_util::StreamExt;
    let f = tokio::time::timeout(std::time::Duration::from_secs(30), ws.next()).await.expect("ws frame timeout");
    let Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) = f else { panic!("unexpected frame {f:?}") };
    serde_json::from_str(&t).unwrap()
}

async fn two_blocks(s: &Arc<Service>) -> u64 {
    let s = s.clone();
    tokio::task::spawn_blocking(move || {
        next_block(&s);
        next_block(&s)
    })
    .await
    .unwrap()
}

#[test]
fn websocket_push_newtip_and_newtx() {
    let k = Keypair::from_seed(&[1; 32]);
    let t = TestNode::new("rpc-ws-tip", &[(address_of(&k), Amount::from_atoms(REWARD).unwrap())]);
    let s = Arc::new(Service::new(t.n.clone()));
    let tx = pay(&s, &k, 0, address_of(&Keypair::from_seed(&[2; 32])), 20_000);
    let txid = tx.txid().to_string();
    assert_eq!(err(&s, "subscribe", json!(["newtip"])).code, -32004);
    let addr = ws_server(s.clone());

    tokio::runtime::Runtime::new().unwrap().block_on(async move {
        let mut ws = ws_open(addr).await;
        ws_send(&mut ws, json!([
            {"jsonrpc":"2.0","id":1,"method":"subscribe","params":["newtip"]},
            {"jsonrpc":"2.0","id":2,"method":"subscribe","params":{"topic":"newtx"}},
        ]))
        .await;
        let r = ws_recv(&mut ws).await;
        let (tip_sub, tx_sub) = (r[0]["result"].clone(), r[1]["result"].clone());
        assert!(tip_sub.is_string() && tx_sub.is_string() && tip_sub != tx_sub, "{r}");

        ws_send(&mut ws, json!({"jsonrpc":"2.0","id":3,"method":"sendrawtx","params":[hex::encode(tx.encode())]})).await;
        let (mut reply, mut pushed_tx, mut tips) = (None, false, 0);
        loop {
            let f = ws_recv(&mut ws).await;
            if f["id"] == 3 {
                reply = Some(f);
                continue;
            }
            assert_eq!(f["method"], "subscription", "{f}");
            let p = &f["params"];
            if p["subscription"] == tx_sub {
                assert!(!pushed_tx, "{f}");
                assert_eq!(p["result"], json!({"txid": txid}));
                pushed_tx = true;
                continue;
            }
            assert_eq!(p["subscription"], tip_sub, "{f}");
            let r = p["result"].clone();
            assert_eq!(keys(&r), set(&["id", "height", "mining_height", "disconnected"]));
            assert_eq!(r["disconnected"], 0);
            tips += 1;
            let (s2, id, h) = (s.clone(), r["id"].clone(), tx.txid());
            let (hdr, conf) = tokio::task::spawn_blocking(move || (ok(&s2, "getblockheader", json!([id])), s2.node.tx(h).unwrap())).await.unwrap();
            assert_eq!((&hdr["height"], &hdr["mining_height"]), (&r["height"], &r["mining_height"]), "{r}");
            if let Some(c) = conf {
                if r["id"] == json!(c.block.to_string()) {
                    assert!(pushed_tx);
                    break;
                }
                assert!(r["height"].as_u64().unwrap() < c.height, "{r} missed the block with the transaction");
            }
            assert!(tips < 30, "no newtip for the block with the transaction");
        }
        let reply = match reply {
            Some(r) => r,
            None => ws_recv(&mut ws).await,
        };
        assert_eq!((reply["id"].clone(), reply["result"].clone()), (json!(3), json!(txid)));

        ws_send(&mut ws, json!({"jsonrpc":"2.0","id":4,"method":"unsubscribe","params":[tip_sub]})).await;
        loop {
            let f = ws_recv(&mut ws).await;
            if f["id"] == 4 {
                assert_eq!(f["result"], json!(true));
                break;
            }
            assert_eq!(f["params"]["subscription"], tip_sub, "{f}");
        }
        let h = two_blocks(&s).await;
        ws_send(&mut ws, json!({"jsonrpc":"2.0","id":5,"method":"getinfo"})).await;
        let r = ws_recv(&mut ws).await;
        assert_eq!(r["id"], json!(5), "{r}");
        assert!(r["result"]["height"].as_u64().unwrap() >= h, "{r}");
    });
}

#[test]
fn websocket_push_addr() {
    let k = Keypair::from_seed(&[1; 32]);
    let t = TestNode::new("rpc-ws-addr", &[(address_of(&k), Amount::from_atoms(REWARD).unwrap())]);
    let s = Arc::new(Service::new(t.n.clone()));
    let bob = address_of(&Keypair::from_seed(&[2; 32]));
    let tx = pay(&s, &k, 0, bob, 20_000);
    let txid = tx.txid().to_string();
    let addr = ws_server(s.clone());

    tokio::runtime::Runtime::new().unwrap().block_on(async move {
        let mut ws = ws_open(addr).await;
        let stranger = address_of(&Keypair::from_seed(&[9; 32])).to_text(NetClass::Dev);
        ws_send(&mut ws, json!([
            {"jsonrpc":"2.0","id":1,"method":"subscribe","params":[format!("addr:{}", bob.to_text(NetClass::Dev))]},
            {"jsonrpc":"2.0","id":2,"method":"subscribe","params":[format!("addr:{stranger}")]},
        ]))
        .await;
        let r = ws_recv(&mut ws).await;
        let sub = r[0]["result"].clone();
        assert!(sub.is_string() && r[1]["result"].is_string(), "{r}");

        ws_send(&mut ws, json!({"jsonrpc":"2.0","id":3,"method":"sendrawtx","params":[hex::encode(tx.encode())]})).await;
        let mut frames = [ws_recv(&mut ws).await, ws_recv(&mut ws).await];
        frames.sort_by_key(|f| f["id"].is_null());
        assert_eq!(frames[0]["result"], json!(txid));
        assert_eq!(frames[1]["params"], json!({"subscription": sub, "result": {"txid": txid}}));

        let f = ws_recv(&mut ws).await;
        let s2 = s.clone();
        let c = tokio::task::spawn_blocking(move || s2.node.tx(tx.txid()).unwrap()).await.unwrap().expect("pushed before inclusion");
        assert_eq!(f["params"], json!({"subscription": sub, "result": {"txid": txid, "height": c.height}}));
        let h = two_blocks(&s).await;
        ws_send(&mut ws, json!({"jsonrpc":"2.0","id":4,"method":"getinfo"})).await;
        let r = ws_recv(&mut ws).await;
        assert_eq!(r["id"], json!(4), "{r}");
        assert!(r["result"]["height"].as_u64().unwrap() >= h, "{r}");
    });
}
