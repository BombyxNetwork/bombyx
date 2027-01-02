use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use bombyx_chain::Chain;
use bombyx_consensus::{ConsensusParams, DevHashWork, MEntry};
use serde_json::{Value, json};

use super::*;

const USER: &str = "alice";
const PASS: &str = "s3cret";

fn node() -> Arc<Service> {
    let c = Chain::open_in_memory(crate::testnode::params(), Box::new(DevHashWork)).unwrap();
    let v = crate::testnode::voter(&c);
    Arc::new(Service::new(Arc::new(bombyx_net::start_with(c, bombyx_net::Config::default(), Some(v)).unwrap())))
}

fn start(limits: Limits) -> SocketAddr {
    let cfg = RpcConfig { allow: vec![], creds: Credentials::new(USER, PASS).unwrap(), limits };
    spawn("127.0.0.1:0".parse().unwrap(), cfg, node()).unwrap()
}

fn auth() -> String {
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{USER}:{PASS}")))
}

fn http(addr: SocketAddr, method: &str, auth: Option<&str>, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut req = format!("{method} / HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n", body.len());
    if let Some(a) = auth {
        req.push_str(&format!("authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let _ = s.write_all(body);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text.get(9..12).and_then(|c| c.parse().ok()).unwrap_or(0);
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body)
}

fn call(addr: SocketAddr, req: &Value) -> Value {
    let (st, body) = http(addr, "POST", Some(&auth()), req.to_string().as_bytes());
    assert_eq!(st, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

fn err_code(v: &Value) -> i64 {
    v["error"]["code"].as_i64().unwrap_or_else(|| panic!("no error in {v}"))
}

#[test]
fn auth_and_http_status() {
    let a = start(Limits::default());
    let req = json!({"jsonrpc":"2.0","id":1,"method":"getinfo"}).to_string();
    let (st, _) = http(a, "POST", None, req.as_bytes());
    assert_eq!(st, 401);
    let bad = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{USER}:nope")));
    assert_eq!(http(a, "POST", Some(&bad), req.as_bytes()).0, 401);
    assert_eq!(http(a, "GET", Some(&auth()), b"").0, 405);
    assert_eq!(http(a, "PUT", Some(&auth()), req.as_bytes()).0, 405);
    let v = call(a, &json!({"jsonrpc":"2.0","id":"x","method":"getinfo"}));
    assert_eq!(v["id"], "x");
    let r = &v["result"];
    for k in ["network", "chain_id", "height", "tip", "state_root", "peers", "mempool", "orphans", "version"] {
        assert!(r.get(k).is_some(), "getinfo missing {k}");
    }
    assert_eq!(r["height"], 0);
}

#[test]
fn unauthorized_reply_survives_late_body() {
    let a = start(Limits::default());
    let body = json!({"jsonrpc":"2.0","id":1,"method":"getinfo"}).to_string();
    for _ in 0..5 {
        let mut s = TcpStream::connect(a).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let head = format!("POST / HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: {}\r\n\r\n", body.len());
        s.write_all(head.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        s.write_all(body.as_bytes()).unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).expect("response must not be reset");
        assert!(out.starts_with(b"HTTP/1.1 401"), "{}", String::from_utf8_lossy(&out));
    }
}

#[test]
fn request_shapes_and_errors() {
    let a = start(Limits::default());
    let (st, body) = http(a, "POST", Some(&auth()), b"{not json");
    assert_eq!(st, 200);
    assert_eq!(err_code(&serde_json::from_str(&body).unwrap()), -32700);
    assert_eq!(err_code(&call(a, &json!([]))), -32600);
    assert_eq!(err_code(&call(a, &json!(5))), -32600);
    assert_eq!(err_code(&call(a, &json!({"jsonrpc":"1.0","id":1,"method":"getinfo"}))), -32600);
    assert_eq!(err_code(&call(a, &json!({"jsonrpc":"2.0","method":7}))), -32600);
    assert_eq!(err_code(&call(a, &json!({"jsonrpc":"2.0","id":[1],"method":"getinfo"}))), -32600);
    assert_eq!(err_code(&call(a, &json!({"jsonrpc":"2.0","id":1,"method":"nope"}))), -32601);
    assert_eq!(err_code(&call(a, &json!({"jsonrpc":"2.0","id":1,"method":"subscribe","params":["newtip"]}))), -32004);
    for params in [json!([1, 2]), json!({"h": 1}), json!(["0"]), json!([]), json!("x")] {
        let v = call(a, &json!({"jsonrpc":"2.0","id":1,"method":"getblockhash","params":params}));
        assert_eq!(err_code(&v), -32602, "{params}");
    }
    let g = call(a, &json!({"jsonrpc":"2.0","id":1,"method":"getblockhash","params":[0]}))["result"].clone();
    assert_eq!(call(a, &json!({"jsonrpc":"2.0","id":1,"method":"getblockhash","params":{"height":0}}))["result"], g);
    assert!(g.as_str().is_some_and(|s| s.len() == 96));
    assert_eq!(call(a, &json!({"jsonrpc":"2.0","id":1,"method":"getblockhash","params":[9]}))["result"], Value::Null);
    let (st, body) = http(a, "POST", Some(&auth()), json!({"jsonrpc":"2.0","method":"getinfo"}).to_string().as_bytes());
    assert_eq!((st, body.as_str()), (204, ""));
    let v = call(
        a,
        &json!([{"jsonrpc":"2.0","id":1,"method":"getinfo"},{"jsonrpc":"2.0","method":"getinfo"},{"jsonrpc":"2.0","id":2,"method":"nope"}]),
    );
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!((arr[0]["id"].clone(), err_code(&arr[1])), (json!(1), -32601));
}

#[test]
fn batch_rejects_heavy_utxo_and_order_scans() {
    let a = start(Limits::default());
    let addr = bombyx_wallet::address_of(&bombyx_crypto::Keypair::from_seed(&[3; 32])).0.to_string();

    // Heavy state-scan methods must succeed as single requests.
    let single_utxo = call(a, &json!({"jsonrpc":"2.0","id":1,"method":"getutxos","params":[addr]}));
    assert!(single_utxo.get("result").is_some(), "single getutxos failed: {single_utxo}");
    let single_orders = call(a, &json!({"jsonrpc":"2.0","id":2,"method":"getordersof","params":[addr]}));
    assert!(single_orders.get("result").is_some(), "single getordersof failed: {single_orders}");

    // Inside a JSON-RPC batch, heavy scan methods must be rejected with -32600.
    let prog = "11".repeat(32);
    let batch = call(
        a,
        &json!([
            {"jsonrpc":"2.0","id":10,"method":"getutxos","params":[addr]},
            {"jsonrpc":"2.0","id":11,"method":"getordersof","params":[addr]},
            {"jsonrpc":"2.0","id":12,"method":"simulatecall","params":[]},
            {"jsonrpc":"2.0","id":13,"method":"getprogramaccounts","params":[prog]},
            {"jsonrpc":"2.0","id":14,"method":"getlogs","params":[prog]},
            {"jsonrpc":"2.0","id":15,"method":"getinfo"}
        ]),
    );
    let arr = batch.as_array().unwrap();
    assert_eq!(arr.len(), 6);
    assert_eq!(err_code(&arr[0]), -32600);
    assert_eq!(err_code(&arr[1]), -32600);
    assert_eq!(err_code(&arr[2]), -32600);
    assert_eq!(err_code(&arr[3]), -32600);
    assert_eq!(err_code(&arr[4]), -32600);
    assert!(arr[5].get("result").is_some());

    // Single calls to getmultipleaccounts, getprogramaccounts, getlogs, and getrecentpriorityfees succeed.
    let brc1 = bombyx_vm::system_program_id("brc1").to_string();
    let multi = call(a, &json!({"jsonrpc":"2.0","id":20,"method":"getmultipleaccounts","params":[[brc1, prog]]}));
    let marr = multi["result"].as_array().unwrap();
    assert_eq!(marr.len(), 2);
    assert!(marr[0].is_object() && marr[0]["executable"] == json!(true));
    assert!(marr[1].is_null());

    let pa = call(a, &json!({"jsonrpc":"2.0","id":21,"method":"getprogramaccounts","params":[bombyx_vm::loader_id().to_string(), null, null, null, 10]}));
    assert!(pa["result"]["accounts"].as_array().unwrap().len() >= 5, "expected genesis system programs");

    let logs = call(a, &json!({"jsonrpc":"2.0","id":22,"method":"getlogs","params":[brc1, 0, 0]}));
    assert_eq!(logs["result"]["logs"].as_array().unwrap().len(), 0);

    let pfees = call(a, &json!({"jsonrpc":"2.0","id":23,"method":"getrecentpriorityfees","params":[]}));
    assert!(pfees["result"]["byte_fee_p50"].as_u64().unwrap() >= 1);
    assert!(pfees["result"]["gas_price_p50"].as_u64().unwrap() >= 1);

    // Heavy RPCs (including getmultipleaccounts and getrecentpriorityfees) must be rejected inside batch requests.
    let batch_heavy = call(
        a,
        &json!([
            {"jsonrpc":"2.0","id":24,"method":"getmultipleaccounts","params":[[brc1]]},
            {"jsonrpc":"2.0","id":25,"method":"getrecentpriorityfees","params":[]}
        ]),
    );
    assert_eq!(err_code(&batch_heavy[0]), -32600);
    assert_eq!(err_code(&batch_heavy[1]), -32600);
}

#[test]
fn limits() {
    let a = start(Limits { max_conns: 3, max_body: 1024, max_batch: 4, read_timeout: Duration::from_millis(400) });
    let one = json!({"jsonrpc":"2.0","id":1,"method":"getinfo"});
    assert_eq!(call(a, &json!([one, one, one, one])).as_array().unwrap().len(), 4);
    assert_eq!(err_code(&call(a, &json!([one, one, one, one, one]))), -32600);
    let big = format!("[{}]", vec![one.to_string(); 40].join(","));
    assert!(big.len() > 1024);
    assert_eq!(http(a, "POST", Some(&auth()), big.as_bytes()).0, 413);
    let mut idle = TcpStream::connect(a).unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let t = Instant::now();
    let mut buf = [0u8; 256];
    let _ = idle.read(&mut buf);
    assert!(t.elapsed() < Duration::from_secs(3), "idle connection not closed: {:?}", t.elapsed());
    let mut ka = TcpStream::connect(a).unwrap();
    ka.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let body = one.to_string();
    let req = format!("POST / HTTP/1.1\r\nhost: x\r\ncontent-length: {}\r\nauthorization: {}\r\n\r\n{body}", body.len(), auth());
    ka.write_all(req.as_bytes()).unwrap();
    let n = ka.read(&mut buf).unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
    let t = Instant::now();
    let mut rest = Vec::new();
    let _ = ka.read_to_end(&mut rest);
    assert!(t.elapsed() < Duration::from_secs(3), "idle keep-alive connection not closed: {:?}", t.elapsed());
    let held: Vec<TcpStream> = (0..3).map(|_| TcpStream::connect(a).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(100));
    let (st, _) = http(a, "POST", Some(&auth()), one.to_string().as_bytes());
    assert_eq!(st, 503);
    drop(held);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(call(a, &one)["result"]["height"], 0);
}

#[test]
fn source_allowlist() {
    let c: Cidr = "10.1.0.0/16".parse().unwrap();
    assert!(c.contains("10.1.200.3".parse().unwrap()));
    assert!(c.contains("::ffff:10.1.0.1".parse().unwrap()));
    assert!(!c.contains("10.2.0.1".parse().unwrap()));
    assert!(!c.contains("fd00::1".parse().unwrap()));
    let v6: Cidr = "fd00:1::/32".parse().unwrap();
    assert!(v6.contains("fd00:1:ffff::9".parse().unwrap()));
    assert!(!v6.contains("fd00:2::1".parse().unwrap()));
    let all: Cidr = "0.0.0.0/0".parse().unwrap();
    assert!(all.contains("8.8.8.8".parse().unwrap()));
    for bad in ["10.0.0.0", "10.0.0.0/33", "::/129", "x/8"] {
        assert!(bad.parse::<Cidr>().is_err(), "{bad}");
    }
    let cfg = RpcConfig { allow: vec![c], creds: Credentials::new(USER, PASS).unwrap(), limits: Limits::default() };
    assert!(cfg.allows("127.0.0.1".parse().unwrap()) && cfg.allows("::1".parse().unwrap()));
    assert!(cfg.allows("::ffff:127.0.0.1".parse().unwrap()));
    assert!(!cfg.allows("192.168.1.1".parse().unwrap()));
    assert!(check_listen("0.0.0.0:1".parse().unwrap(), &[]).is_err());
    assert!(check_listen("0.0.0.0:1".parse().unwrap(), &[c]).is_ok());
    assert!(check_listen("[::1]:1".parse().unwrap(), &[]).is_ok());
}

#[tokio::test]
async fn websocket_requests_and_auth() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

    let a = start(Limits::default());
    let url = format!("ws://{a}/");
    assert!(tokio_tungstenite::connect_async(url.clone()).await.is_err());
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert("authorization", auth().parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let send = json!([{"jsonrpc":"2.0","id":1,"method":"getinfo"},{"jsonrpc":"2.0","id":2,"method":"getblockhash","params":[0]}]);
    ws.send(Message::Text(send.to_string().into())).await.unwrap();
    let Some(Ok(Message::Text(t))) = ws.next().await else { panic!("no reply") };
    let v: Value = serde_json::from_str(&t).unwrap();
    assert_eq!(v[0]["result"]["height"], 0);
    assert_eq!(v[1]["result"].as_str().map(str::len), Some(96));
    ws.send(Message::Binary(vec![1, 2, 3].into())).await.unwrap();
    match ws.next().await {
        Some(Ok(Message::Close(Some(f)))) => assert_eq!(u16::from(f.code), 1003),
        other => panic!("expected close, got {other:?}"),
    }
}

#[test]
fn cli_definition_is_valid() {
    <crate::Cli as clap::CommandFactory>::command().debug_assert();
    let cli = <crate::Cli as clap::Parser>::try_parse_from([
        "bombyxd", "run", "--json-rpc", "0.0.0.0:1", "--rpc-allow", "10.0.0.0/8", "--rpc-user", "u", "--rpc-password-file", "/x",
    ])
    .unwrap();
    let crate::Cmd::Run { json_rpc, .. } = cli.cmd else { panic!("not run") };
    assert_eq!(json_rpc.rpc_allow, vec!["10.0.0.0/8".parse::<Cidr>().unwrap()]);
    assert!(<crate::Cli as clap::Parser>::try_parse_from(["bombyxd", "run", "--rpc-user", "u"]).is_err());
}

#[test]
fn wallet_client_against_server() {
    use bombyx_wallet::rpc::{self as client, Rpc, TipWatch};
    let svc = node();
    let dir = std::env::temp_dir().join(format!("bombyxd-rpc-client-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cookie = dir.join("chain.cookie");
    let cfg = RpcConfig { allow: vec![], creds: Credentials::cookie(&cookie).unwrap(), limits: Limits::default() };
    let addr = spawn("127.0.0.1:0".parse().unwrap(), cfg, svc.clone()).unwrap();

    let rpc = Rpc::with_cookie(addr, &cookie).unwrap();
    let i = client::info(&rpc).unwrap();
    assert_eq!((i.height, i.network.as_str()), (0, svc.node.params().network));
    let bad = Rpc::new(addr, "__cookie__", "wrong").unwrap();
    assert!(client::info(&bad).unwrap_err().contains("unauthorized"));
    assert!(rpc.call("nosuch", json!([])).unwrap_err().starts_with("rpc -32601"));
    assert!(client::block_hash(&rpc, 5).unwrap().is_none());
    assert!(client::mempool_tx(&rpc, bombyx_primitives::Hash48::ZERO).unwrap().is_none());
    let tx = bombyx_tx::Transaction::decode(&hex::decode(sample_tx_hex()).unwrap()).unwrap();
    assert!(client::submit_tx(&rpc, &tx).unwrap_err().starts_with("rpc -32001"));

    let w = TipWatch::start(rpc.clone());
    let until = |f: &dyn Fn() -> bool| {
        let t0 = Instant::now();
        while !f() {
            assert!(t0.elapsed() < Duration::from_secs(10), "timeout");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    until(&|| w.tip() == Some(i.tip));
    assert!(!w.stale(&i.tip));
    let payee = bombyx_crypto::Address(bombyx_primitives::Hash32([3; 32]));
    let t = svc.node.mined_template(payee).unwrap();
    let mut header = t.header;
    let cert = DevHashWork::mine(&mut header, 0, u64::MAX).unwrap();
    svc.node.submit_mined(MEntry { header, coinbase: t.coinbase, vote_pk: t.vote_pk }, cert).unwrap();
    until(&|| w.tip().is_some_and(|t| t != i.tip));
    assert!(w.stale(&i.tip));
    let id = svc.node.active_id(1).unwrap().unwrap();
    let raw = client::block(&rpc, client::At::Height(1)).unwrap().unwrap();
    assert_eq!((raw.id, raw.height, raw.active), (id, 1, true));
    let _ = std::fs::remove_dir_all(&dir);
}

fn sample_tx_hex() -> String {
    let k = bombyx_crypto::Keypair::from_seed(&[9; 32]);
    let a = bombyx_wallet::address_of(&k);
    let op = bombyx_tx::OutPoint { txid: bombyx_primitives::Hash48([7; 48]), index: 0 };
    let v = bombyx_primitives::Amount::from_atoms(1_000_000).unwrap();
    let out = bombyx_tx::TxOut::pay(v, a);
    let tx = bombyx_tx::build_signed_transfer(&ConsensusParams::devnet().chain_id, &[(op, out.clone(), &k)], vec![bombyx_tx::TxOut::pay(bombyx_primitives::Amount::from_atoms(900_000).unwrap(), a)]).unwrap();
    hex::encode(tx.encode())
}
