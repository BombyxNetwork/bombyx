#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bombyx_client::bridge::{Bridge, Config, OrderPolicy};
use bombyx_client::store::Phase;
use bombyx_consensus::{ConsensusParams, DevHashWork, MEntry};
use bombyx_crypto::{Address, Keypair};
use bombyx_gateway::cli::{self as gcli, Conn};
use bombyx_gateway::client::{Client, Endpoint, http};
use bombyx_gateway::pricing::dev;
use bombyx_gateway::provider::{Policy, WorkOpts, auto_accept, committed, watch, work};
use bombyx_gateway::{api as gapi, rules, store as gstore};
use bombyx_net::NodeHandle;
use bombyx_primitives::Amount;
use bombyx_tx::{Lock, OrderAction};
use bombyx_wallet::action::build_action;
use bombyx_wallet::auth::AuthFile;
use bombyx_wallet::rpc::{Rpc, state, submit_tx};
use bombyx_wallet::{address_of, parse_hash};
use bombyxd::testnode::{self, TestNode};
use serde_json::{Value, json};

const P_IN: u64 = 1_000_000_000;
const P_OUT: u64 = 1_000_000_000;

fn kp(i: u8) -> Keypair {
    Keypair::from_seed(&[i; 32])
}
fn bomx(milli: u64) -> Amount {
    Amount::from_atoms(milli * 100_000).unwrap()
}

struct World {
    _t: TestNode,
    n: Arc<NodeHandle>,
    rpc: Rpc,
    p: ConsensusParams,
    dir: PathBuf,
    gw: SocketAddr,
    prov: Conn,
    stop: Arc<AtomicBool>,
    rts: Vec<tokio::runtime::Runtime>,
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn mine(n: &NodeHandle, to: Address) {
    let t = n.mined_template(to).unwrap();
    let mut header = t.header;
    let cert = DevHashWork::mine(&mut header, 0, u64::MAX).unwrap();
    n.submit_mined(MEntry { header, coinbase: t.coinbase, vote_pk: t.vote_pk }, cert).unwrap();
}

fn key_file(dir: &Path, i: u8) -> PathBuf {
    let p = dir.join(format!("key{i}"));
    std::fs::write(&p, hex::encode([i; 32])).unwrap();
    p
}

fn world(tag: &str) -> World {
    let mut m = dev::manifest(P_IN, P_OUT, 4);
    m.max_lines = 2;
    let model = rules::Model::new(m.encode().into_bytes(), dev::TOY_TOKENIZER.as_bytes().to_vec()).unwrap();
    m.name = "toy-2".into();
    let model2 = rules::Model::new(m.encode().into_bytes(), dev::TOY_TOKENIZER.as_bytes().to_vec()).unwrap();
    world_with(tag, vec![model, model2])
}

fn world_with(tag: &str, models: Vec<rules::Model>) -> World {
    world_with_opts(tag, models, false)
}

fn world_with_opts(tag: &str, models: Vec<rules::Model>, allow_provider_manifests: bool) -> World {
    let x = Amount::from_atoms(testnode::REWARD).unwrap();
    let funded: Vec<_> = [1, 1, 1, 2, 2, 3].into_iter().map(|i| (address_of(&kp(i)), x)).collect();
    let t = TestNode::new(&format!("client-{tag}"), &funded);
    let (n, rpc, dir) = (t.n.clone(), t.rpc.clone(), t.dir.clone());
    let p = n.params().clone();
    let stop = Arc::new(AtomicBool::new(false));
    {
        let (n, stop) = (n.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(150));
                mine(&n, address_of(&kp(3)));
            }
        });
    }
    let g = rules::Gateway::new(p.chain_id, kp(4), models, rules::Limits::default()).unwrap().with_provider_manifests(allow_provider_manifests);
    let app = gapi::App::new(gstore::Store::open(&dir.join("gw"), g).unwrap(), Box::new(gapi::RpcChain(rpc.clone())));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let gw = l.local_addr().unwrap();
    rt.spawn(gapi::serve(l, app));
    let pd = dir.join("prov");
    std::fs::create_dir_all(&pd).unwrap();
    let prov = gcli::conn(Endpoint::from(gw), &key_file(&pd, 2), &pd);
    World { _t: t, n, rpc, p, dir, gw, prov, stop, rts: vec![rt] }
}

impl World {
    fn client(&self, i: u8) -> Client {
        Client { addr: Endpoint::from(self.gw), chain: self.p.chain_id, service: address_of(&kp(4)), signer: kp(i).into() }
    }

    fn provider(&self) {
        self.provider_mode(true);
    }

    fn provider_work(&self, cmd: String) {
        let (rpc, prov, stop, dev_fund) = (self.rpc.clone(), self.prov.clone(), self.stop.clone(), self.p.dev_fund);
        let policy = Policy {
            arbitrators: vec![address_of(&kp(5))],
            min_budget: Amount::ZERO,
            max_budget: bomx(10_000),
            max_bond_ratio_permille: 500,
            max_bond_total: bomx(1_000),
            min_challenge_blocks: 1,
            max_challenge_blocks: 21_600,
            max_review_blocks: 21_600,
            max_arb_blocks: 21_600,
            min_dispute_deposit: Amount::ZERO,
        };
        let opts = move || WorkOpts { cmd: cmd.clone(), models: Vec::new(), register_manifests: false, supports_forbid_plain: true, workers: 1, once: true, interval_ms: 10, heartbeat_secs: 30, accept: Some((rpc.clone(), policy.clone())), watch: Some((rpc.clone(), dev_fund)) };
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(100));
                if let Err(e) = work(&prov, opts())
                    && !stop.load(Ordering::SeqCst)
                {
                    eprintln!("[provider] {e}");
                }
            }
        });
    }

    fn provider_mode(&self, deliver: bool) {
        let (rpc, prov, stop, dev_fund) = (self.rpc.clone(), self.prov.clone(), self.stop.clone(), self.p.dev_fund);
        let policy = Policy {
            arbitrators: vec![address_of(&kp(5))],
            min_budget: Amount::ZERO,
            max_budget: bomx(10_000),
            max_bond_ratio_permille: 500,
            max_bond_total: bomx(1_000),
            min_challenge_blocks: 1,
            max_challenge_blocks: 21_600,
            max_review_blocks: 21_600,
            max_arb_blocks: 21_600,
            min_dispute_deposit: Amount::ZERO,
        };
        let mut rejected = std::collections::HashSet::new();
        let mut round = move || -> bombyx_wallet::Result<()> {
            auto_accept(&prov, &rpc, &policy, &mut rejected)?;
            watch(&prov, &rpc, dev_fund)?;
            if !deliver {
                return Ok(());
            }
            for (o, s) in gcli::poll(&prov)? {
                gcli::submit_result(&prov, &o, s, &dev::echo(&gcli::fetch_input(&prov, &o, s)?)?)?;
            }
            Ok(())
        };
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(100));
                if let Err(e) = round()
                    && !stop.load(Ordering::SeqCst)
                {
                    eprintln!("[provider] {e}");
                }
            }
        });
    }

    fn bridge(&mut self, manual: bool) -> (Arc<Bridge>, SocketAddr, String) {
        self.bridge_with(manual, 120, 720)
    }

    fn bridge_with(&mut self, manual: bool, deliver_in: u64, challenge_blocks: u32) -> (Arc<Bridge>, SocketAddr, String) {
        let data = self.dir.join("bridge");
        let conn = Conn {
            gateway: Endpoint::from(self.gw),
            key: key_file(&self.dir, 1),
            network: "bombyx-devnet".into(),
            dir: data.join("evidence"),
            unlocked: Some(bombyx_wallet::account::key_source(&key_file(&self.dir, 1)).unwrap()),
            wallet: None,
            service: Default::default(),
        };
        let cfg = Config {
            data: data.clone(),
            conn,
            rpc: self.rpc.clone(),
            params: self.p.clone(),
            policy: OrderPolicy {
                provider: address_of(&kp(2)),
                arbitrator: address_of(&kp(5)),
                bond: bomx(1_000),
                deposit: bomx(500),
                max_penalty: bomx(500),
                challenge_blocks,
                review_blocks: 360,
                arb_blocks: 720,
                min_budget: bomx(2_000),
            },
            max_batch_price: bomx(1_000),
            deliver_in,
            manual_accept: manual,
            accept_timeout: 3600,
            open_timeout: 3600,
            submit_timeout: 600,
            explorer: None,
            origins: vec!["https://console.example".into()],
        };
        let b = Arc::new(Bridge::new(cfg).unwrap());
        bombyx_client::cli::spawn_driver(b.clone(), 100);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let addr = l.local_addr().unwrap();
        rt.spawn(bombyx_client::api::serve(l, b.clone()));
        self.rts.push(rt);
        let key = bombyx_client::keys::create(&data, "test", 0).unwrap();
        (b, addr, key)
    }
}

struct Api {
    addr: SocketAddr,
    key: String,
}

impl Api {
    fn raw(&self, method: &str, path: &str, ctype: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let h = [("Authorization", format!("Bearer {}", self.key)), ("Content-Type", ctype.to_string())];
        let r = http(Endpoint::Plain(self.addr), method, path, &h, body).unwrap();
        (r.status, r.body)
    }
    fn json(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        let (s, b) = self.raw(method, path, "application/json", body.to_string().as_bytes());
        (s, serde_json::from_slice(&b).unwrap())
    }
    fn ok(&self, method: &str, path: &str, body: Value) -> Value {
        let (s, v) = self.json(method, path, body);
        assert_eq!(s, 200, "{method} {path}: {v}");
        v
    }
    fn upload(&self, data: &str) -> String {
        let b = "XbOuNdArY";
        let body = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nbatch\r\n--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"in.jsonl\"\r\nContent-Type: application/jsonl\r\n\r\n{data}\r\n--{b}--\r\n"
        );
        let (s, v) = self.raw("POST", "/v1/files", &format!("multipart/form-data; boundary={b}"), body.as_bytes());
        let v: Value = serde_json::from_slice(&v).unwrap();
        assert_eq!(s, 200, "{v}");
        v["id"].as_str().unwrap().to_string()
    }
    fn create_keyed(&self, file: &str, meta: Value, key: &str) -> (u16, Value) {
        let h = [("Authorization", format!("Bearer {}", self.key)), ("Content-Type", "application/json".into()), ("Idempotency-Key", key.into())];
        let body = json!({ "input_file_id": file, "endpoint": "/v1/chat/completions", "completion_window": "24h", "metadata": meta });
        let r = http(Endpoint::Plain(self.addr), "POST", "/v1/batches", &h, body.to_string().as_bytes()).unwrap();
        (r.status, serde_json::from_slice(&r.body).unwrap())
    }
    fn create(&self, file: &str, meta: Value) -> (u16, Value) {
        self.json("POST", "/v1/batches", json!({ "input_file_id": file, "endpoint": "/v1/chat/completions", "completion_window": "24h", "metadata": meta }))
    }
    fn wait(&self, id: &str, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
        let t = Instant::now();
        loop {
            let v = self.ok("GET", &format!("/v1/batches/{id}"), Value::Null);
            if pred(&v) {
                return v;
            }
            assert!(t.elapsed() < Duration::from_secs(120), "timed out waiting for {what}: {v}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn input(ids: &[&str]) -> String {
    ids.iter().map(|i| dev::request(i, "toy-1", "a a", Some(4)) + "\n").collect()
}

fn atoms(v: &Value) -> u64 {
    v.as_str().unwrap().parse().unwrap()
}

fn raw_head(addr: SocketAddr, req: &str) -> String {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.to_ascii_lowercase()
}

fn browser_access(addr: SocketAddr, key: &str) {
    let ok = "https://console.example";
    let pre = |origin: &str, method: &str, headers: &str| {
        raw_head(addr, &format!(
            "OPTIONS /v1/files HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nAccess-Control-Request-Method: {method}\r\nAccess-Control-Request-Headers: {headers}\r\nAccess-Control-Request-Private-Network: true\r\nConnection: close\r\n\r\n"
        ))
    };
    let r = pre(ok, "POST", "authorization,content-type");
    assert!(r.starts_with("http/1.1 204"), "{r}");
    for h in [
        "access-control-allow-origin: https://console.example",
        "access-control-allow-methods: get, post",
        "access-control-allow-headers: authorization, content-type",
        "access-control-allow-private-network: true",
        "vary: origin",
    ] {
        assert!(r.contains(h), "{h}: {r}");
    }
    for r in [pre("https://evil.example", "POST", "authorization"), pre(ok, "DELETE", "authorization"), pre(ok, "POST", "x-other")] {
        assert!(r.starts_with("http/1.1 403") && !r.contains("access-control-allow-origin"), "{r}");
    }
    let get = |host: String, origin: &str| {
        raw_head(addr, &format!("GET /v1/models HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nAuthorization: Bearer {key}\r\nConnection: close\r\n\r\n"))
    };
    let r = get(addr.to_string(), ok);
    assert!(r.starts_with("http/1.1 200") && r.contains("access-control-allow-origin: https://console.example"), "{r}");
    let r = get(format!("localhost:{}", addr.port()), ok);
    assert!(r.starts_with("http/1.1 200"), "{r}");
    let r = get(format!("rebind.example:{}", addr.port()), ok);
    assert!(r.starts_with("http/1.1 421"), "{r}");
    let r = get(addr.to_string(), "https://evil.example");
    assert!(r.starts_with("http/1.1 403") && !r.contains("access-control-allow-origin"), "{r}");
}

#[test]
fn origins_parse() {
    use bombyx_client::api::parse_origin;
    for o in ["https://console.devnet.bombyx.network", "https://a.example:8443", "http://127.0.0.1:3000", "http://localhost:3000", "http://[::1]:3000"] {
        assert_eq!(parse_origin(o).as_deref(), Ok(o));
    }
    for o in [
        "console.example",
        "http://console.example",
        "https://console.example/",
        "https://Console.example",
        "https://console.example:443",
        "https://console.example:0",
        "https://console.example:65536",
        "https://console.example:",
        "https://[fe80::1]",
        "https://",
        "*",
        "null",
    ] {
        assert!(parse_origin(o).is_err(), "{o}");
    }
}

#[test]
fn auto_receipt_splits_reuses_order_and_bills() {
    let mut w = world("auto");
    w.provider();
    let (b, addr, key) = w.bridge(false);
    browser_access(addr, &key);
    let api = Api { addr, key };

    assert_eq!(Api { addr, key: "bx-nope".into() }.json("GET", "/v1/models", Value::Null).0, 401);
    let models = api.ok("GET", "/v1/models", Value::Null);
    assert_eq!(models["data"][0]["id"], "toy-1");

    let inp = input(&["r1", "r2", "r3", "r4", "r5"]);
    let f = api.upload(&inp);
    let q = api.ok("POST", "/v1/quotes", json!({ "input_file_id": f }));
    assert_eq!((q["lines"].as_u64(), q["micro_batches"].as_u64()), (Some(5), Some(3)));
    assert_eq!(atoms(&q["max_price"]), 5 * 14_000_000);

    assert_eq!(api.create(&f, json!({ "max_price": "20" })).0, 400);
    assert_eq!(api.create(&f, json!({ "max_price": "0.5" })).0, 400);
    assert_eq!(api.create(&f, json!({ "max_price": "0.8", "plain_shares": "no" })).0, 400);
    let (s, v) = api.create(&f, json!({ "max_price": "0.8", "plain_shares": "forbid" }));
    assert_eq!(s, 200, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    assert_eq!((v["object"].as_str(), v["status"].as_str()), (Some("batch"), Some("validating")));

    let v = api.wait(&id, "completed", |v| v["status"] == "completed");
    assert_eq!(v["request_counts"], json!({ "total": 5, "completed": 5, "failed": 0 }));
    assert!(v["error_file_id"].is_null());
    let (s, out) = api.raw("GET", &format!("/v1/files/{}/content", v["output_file_id"].as_str().unwrap()), "", b"");
    assert_eq!(s, 200);
    assert_eq!(out, dev::echo(inp.as_bytes()).unwrap());
    assert_eq!(atoms(&v["bombyx"]["metered"]), 5 * 12_000_000);
    let order = v["bombyx"]["order"].clone();
    assert!(order.is_null(), "a finished batch leases no order");
    let order = b.store.orders().unwrap()[0].order.clone();
    let view = gcli::order_view(&gcli::connect(&w.prov).unwrap(), &parse_hash(&order).unwrap()).unwrap().unwrap();
    let ps: Vec<_> = view["batches"].as_array().unwrap().iter().map(|x| x["plain_shares"].as_str().unwrap()).collect();
    assert_eq!(ps, ["forbid"; 3]);

    let f2 = api.upload(&input(&["s1", "s2"]));
    let n_before = b.store.batches().unwrap().len();
    let ids: Vec<String> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..8)
            .map(|i| {
                let (api, f2) = (&api, &f2);
                sc.spawn(move || {
                    let meta = if i % 2 == 0 { json!({ "a": "1", "b": "2" }) } else { json!({ "b": "2", "a": "1" }) };
                    let (s, v) = api.create_keyed(f2, meta, "idem-s");
                    assert_eq!(s, 200, "{v}");
                    v["id"].as_str().unwrap().to_string()
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let id2 = ids[0].clone();
    assert!(ids.iter().all(|i| *i == id2), "{ids:?}");
    assert_eq!(b.store.batches().unwrap().len(), n_before + 1);
    assert_eq!(api.create_keyed(&f2, json!({ "a": "9" }), "idem-s").0, 409);
    assert_eq!(api.create_keyed(&f, json!({ "a": "1", "b": "2" }), "idem-s").0, 409);
    assert_eq!(api.create_keyed(&f2, Value::Null, &"k".repeat(256)).0, 400);
    assert_eq!(api.create_keyed(&f2, Value::Null, "has space").0, 400);
    assert_eq!(b.store.batches().unwrap().len(), n_before + 1);
    let v2 = api.wait(&id2, "completed", |v| v["status"] == "completed");
    let (s, again) = api.create_keyed(&f2, json!({ "b": "2", "a": "1" }), "idem-s");
    assert_eq!((s, again["id"].as_str(), again["status"].as_str()), (200, Some(id2.as_str()), Some("completed")));
    assert_eq!(v2["request_counts"]["completed"], 2);
    assert_eq!(b.store.orders().unwrap().len(), 1);
    let chunks: Vec<_> = b.store.batch(&id2).unwrap().unwrap().chunks.iter().map(|c| c.seq).collect();
    assert_eq!(chunks, vec![Some(4)], "sequence continues on the reused order");
    let me = address_of(&kp(2));
    assert_eq!(committed(&w.rpc, &w.prov.dir, &me).unwrap().bonds, bomx(1_000));
    let st = w.client(2).call("GET", "/v1/provider/stats", b"").unwrap().json().unwrap();
    assert_eq!((st["orders"].as_u64(), st["receipted"].as_u64(), st["awaiting_acceptance"].as_u64()), (Some(1), Some(7 * 12_000_000), Some(0)));
    let terms = bombyx_tx::OrderTerms {
        customer: address_of(&kp(1)),
        provider: address_of(&kp(2)),
        gateway: address_of(&kp(4)),
        arbitrator: address_of(&kp(5)),
        budget: bomx(2_000),
        bond_required: bomx(1),
        dispute_deposit: bomx(500),
        max_penalty: bomx(1),
        challenge_blocks: 720,
        review_blocks: 360,
        arb_blocks: 720,
    };
    let post_as = |who: u8, budget: u64| {
        let k = kp(who);
        let d = bombyx_wallet::open::propose(&w.rpc, &k, bombyx_tx::OrderTerms { customer: address_of(&k), budget: bomx(budget), ..terms }).unwrap();
        w.client(who).call("POST", "/v1/proposals", d.encode().as_bytes()).unwrap()
    };
    post_as(1, 2_000).json().unwrap();
    // Reusing the same customer UTXO in a second concurrent proposal is rejected with 409.
    assert_eq!(post_as(1, 2_001).status, 409);
    let policy = Policy {
        arbitrators: vec![address_of(&kp(5))],
        min_budget: Amount::ZERO,
        max_budget: bomx(10_000),
        max_bond_ratio_permille: 500,
        max_bond_total: bomx(1_000),
        min_challenge_blocks: 1,
        max_challenge_blocks: 21_600,
        max_review_blocks: 21_600,
        max_arb_blocks: 21_600,
        min_dispute_deposit: Amount::ZERO,
    };
    let mut rejected = std::collections::HashSet::new();
    assert!(auto_accept(&w.prov, &w.rpc, &policy, &mut rejected).unwrap().is_empty());
    assert!(rejected.is_empty());
    assert_eq!(committed(&w.rpc, &w.prov.dir, &me).unwrap().bonds, bomx(1_000));
    post_as(3, 2_001).json().unwrap();
    let policy = Policy { max_bond_total: bomx(1_002), ..policy };
    let got = auto_accept(&w.prov, &w.rpc, &policy, &mut rejected).unwrap();
    assert_eq!(got.len(), 2);
    let c = committed(&w.rpc, &w.prov.dir, &me).unwrap();
    assert_eq!(c.bonds, bomx(1_002));
    let inputs = |o: &bombyx_primitives::Hash48| -> Vec<bombyx_tx::OutPoint> {
        let d = bombyx_wallet::open::Draft::decode(&std::fs::read_to_string(w.prov.dir.join(format!("{o}.accepted"))).unwrap()).unwrap();
        d.tx.signed_inputs().iter().zip(&d.spent).filter(|(_, s)| s.lock.signer() == Some(me)).map(|(i, _)| i.prev).collect()
    };
    let (a, b) = (inputs(&got[0]), inputs(&got[1]));
    assert!(!a.is_empty() && !b.is_empty() && a.iter().all(|x| !b.contains(x)), "{a:?} vs {b:?}");
    assert_eq!(c.reserved.len(), a.len() + b.len());

    let bill = api.ok("GET", "/v1/billing", Value::Null);
    let o = &bill["orders"][0];
    assert_eq!(o["order"], order.as_str());
    assert_eq!((atoms(&o["budget"]), atoms(&o["settled"])), (bomx(2_000).atoms(), 0));
    assert_eq!(atoms(&o["authorized_unsettled"]), 7 * 12_000_000);
    assert_eq!(atoms(&o["refundable"]), bomx(2_000).atoms() - 7 * 12_000_000);

    let l = api.ok("GET", "/v1/batches?limit=1", Value::Null);
    assert_eq!((l["data"][0]["id"].as_str(), l["has_more"].as_bool()), (Some(id2.as_str()), Some(true)));
    assert_eq!(api.json("POST", &format!("/v1/batches/{id}/cancel"), Value::Null).0, 400);
    assert_eq!(api.json("GET", "/v1/batches/batch_nope", Value::Null).0, 404);
}

fn coins(w: &World, a: Address) -> u64 {
    bombyx_wallet::rpc::spendable(&w.rpc, a).unwrap().iter().map(|(_, o)| o.value.atoms()).sum()
}

fn wait_until(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(secs), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn provider_timeout_then_unilateral_refund() {
    let mut w = world("timeout");
    w.provider_mode(false);
    let (b, addr, key) = w.bridge_with(false, 60, 10);
    let api = Api { addr, key };
    let f = api.upload(&input(&["t1", "t2"]));
    let id = api.create(&f, Value::Null).1["id"].as_str().unwrap().to_string();
    let v = api.wait(&id, "submitted", |v| v["bombyx"]["phase"] == "submitted");
    let price = 2 * 14_000_000;
    let bill = api.ok("GET", "/v1/billing", Value::Null);
    let budget = atoms(&bill["orders"][0]["budget"]);
    assert_eq!((atoms(&bill["orders"][0]["authorized_unsettled"]), atoms(&bill["orders"][0]["refundable"])), (price, budget - price), "{bill} {v}");

    let v = api.wait(&id, "failed", |v| v["status"] == "failed");
    assert_eq!(v["errors"]["data"][0]["code"], "provider_timeout", "{v}");
    assert_eq!(v["request_counts"], json!({ "total": 2, "completed": 0, "failed": 0 }));
    assert!(v["output_file_id"].is_null());
    let o = b.store.orders().unwrap()[0].clone();
    assert!(o.retired && o.dispute.is_none());
    let bill = api.ok("GET", "/v1/billing", Value::Null);
    let ob = &bill["orders"][0];
    assert_eq!((ob["retired"].as_bool(), atoms(&ob["settled"]), atoms(&ob["authorized_unsettled"]), atoms(&ob["refundable"])), (Some(true), 0, 0, budget), "{bill}");

    let oid = parse_hash(&o.order).unwrap();
    let (cust, prov) = (address_of(&kp(1)), address_of(&kp(2)));
    let st = state(&w.rpc, &oid).unwrap();
    let escrow_value = st.escrow.as_ref().unwrap().1.value.atoms();
    let bond_value = st.bond.as_ref().unwrap().1.value.atoms();
    let start = bombyx_wallet::auth::sign(&w.p.chain_id, &kp(1), oid, bombyx_wallet::auth::AuthRequest::Start { party: bombyx_tx::Party::Customer, receipt: None }).unwrap();
    let action = OrderAction::StartClose { initiator: bombyx_tx::Party::Customer, auth: start.auth, receipt: None, anchor: 0 };
    let (c0, p0) = (coins(&w, cust), coins(&w, prov));
    let (tx, _, miner1) = build_action(&w.rpc, &w.p.chain_id, w.p.dev_fund, &oid, &action, None).unwrap();
    assert_eq!(tx.outputs()[0].value.atoms(), escrow_value, "unilateral close leaves the escrow untouched");
    submit_tx(&w.rpc, &tx).unwrap();
    wait_until("start-close mined", 30, || matches!(state(&w.rpc, &oid).unwrap().escrow, Some((_, ref o)) if matches!(&o.lock, Lock::Escrow(e) if e.closing.is_some())));
    let deadline = match state(&w.rpc, &oid).unwrap().escrow.map(|(_, o)| o.lock) {
        Some(Lock::Escrow(e)) => e.closing.unwrap().deadline,
        _ => panic!("escrow gone"),
    };
    wait_until("challenge window over", 120, || state(&w.rpc, &oid).unwrap().mining_height > deadline);
    let (tx, _, miner2) = build_action(&w.rpc, &w.p.chain_id, w.p.dev_fund, &oid, &OrderAction::Finalize, None).unwrap();
    submit_tx(&w.rpc, &tx).unwrap();
    wait_until("finalized", 30, || state(&w.rpc, &oid).unwrap().escrow.is_none());
    let to = |a: Address| tx.outputs().iter().filter(|o| o.lock == Lock::Pay(a)).map(|o| o.value.atoms()).sum::<u64>();
    let (refund, bond_back) = (to(cust), to(prov));
    assert_eq!((miner1, miner2), (Amount::ZERO, Amount::ZERO));
    assert_eq!(refund, escrow_value, "no settlement: escrow fully refunded to the client");
    assert_eq!(escrow_value, budget);
    assert_eq!(bond_back, bond_value, "no penalty: bond fully returned");
    wait_until("refund spendable", 30, || coins(&w, cust) == c0 + refund);
    assert_eq!(coins(&w, prov), p0 + bond_value);
}

fn escrow(w: &World, oid: &bombyx_primitives::Hash48) -> Option<bombyx_tx::EscrowLock> {
    match state(&w.rpc, oid).unwrap().escrow.map(|(_, o)| o.lock) {
        Some(Lock::Escrow(e)) => Some(*e),
        _ => None,
    }
}

#[test]
fn bridge_refuses_a_model_its_provider_does_not_serve() {
    let mut w = world("unserved");
    let info = http(Endpoint::from(w.gw), "GET", "/v1/info", &[], b"").unwrap().json().unwrap();
    let toy2 = info["models"].as_array().unwrap().iter().find(|m| m["name"] == "toy-2").unwrap()["manifest"].clone();
    let (_b, addr, key) = w.bridge(false);
    let api = Api { addr, key };
    let available = |m: &str| api.ok("GET", &format!("/v1/models/{m}"), Value::Null)["bombyx"]["available"].clone();
    assert_eq!((available("toy-1"), available("toy-2")), (json!(false), json!(false)));
    w.client(2).call("POST", "/v1/provider/heartbeat", json!({ "workers": 1, "idle": 1, "manifests": [toy2] }).to_string().as_bytes()).unwrap().json().unwrap();
    assert_eq!((available("toy-1"), available("toy-2")), (json!(false), json!(true)));
    assert_eq!(api.json("GET", "/v1/models/nope", Value::Null).0, 404);
    let f = api.upload(&input(&["k1"]));
    let (code, v) = api.create(&f, Value::Null);
    assert_eq!(code, 400, "{v}");
    assert_eq!(v["error"]["message"], "the provider does not serve model \"toy-1\"");
    let f2 = api.upload(&format!("{}\n", dev::request("k2", "toy-2", "a a", Some(4))));
    let (code, v) = api.create(&f2, Value::Null);
    assert!((200..300).contains(&code), "{v}");
}

#[test]
fn bridge_selects_provider_self_priced_community_manifest() {
    let mut m = dev::manifest(P_IN, P_OUT, 4);
    m.max_lines = 2;
    let model = rules::Model::new(m.encode().into_bytes(), dev::TOY_TOKENIZER.as_bytes().to_vec()).unwrap();
    let mut w = world_with_opts("community-price", vec![model], true);
    let mut custom_price = dev::manifest(P_IN * 2, P_OUT * 3, 4);
    custom_price.max_lines = 2;
    let sp_body = json!({ "manifest": custom_price.encode() }).to_string();
    let reg = w.client(2).call("POST", "/v1/provider/manifests", sp_body.as_bytes()).unwrap().json().unwrap();
    let sp_hash = reg["manifest"].as_str().unwrap().to_string();
    w.client(2)
        .call("POST", "/v1/provider/heartbeat", json!({ "workers": 1, "idle": 1, "manifests": [&sp_hash] }).to_string().as_bytes())
        .unwrap()
        .json()
        .unwrap();
    let (_b, addr, key) = w.bridge(false);
    let api = Api { addr, key };
    let mv = api.ok("GET", "/v1/models/toy-1", Value::Null);
    assert_eq!(mv["bombyx"]["manifest"], sp_hash);
    assert_eq!(mv["bombyx"]["tier"], "community");
    assert_eq!(mv["bombyx"]["price_out_per_1k"], P_OUT * 3);
    assert_eq!(mv["bombyx"]["available"], true);
    let f = api.upload(&input(&["k1"]));
    let q = api.ok("POST", "/v1/quotes", json!({ "input_file_id": f }));
    assert_eq!(q["manifest"], sp_hash);
    let (code, b) = api.create(&f, Value::Null);
    assert!((200..300).contains(&code), "{b}");
    assert_eq!(b["bombyx"]["manifest"], sp_hash);
}

#[test]
fn bridge_closes_with_its_latest_receipt_and_finalizes() {
    let mut w = world("close");
    w.provider();
    let (b, addr, key) = w.bridge_with(false, 120, 20);
    let api = Api { addr, key };
    let f = api.upload(&input(&["k1", "k2"]));
    let id = api.create(&f, Value::Null).1["id"].as_str().unwrap().to_string();
    let v = api.wait(&id, "completed", |v| v["status"] == "completed");
    let metered = atoms(&v["bombyx"]["metered"]);
    let order = b.store.orders().unwrap()[0].order.clone();
    let oid = parse_hash(&order).unwrap();
    let budget = escrow(&w, &oid).unwrap().terms.budget.atoms();
    assert_eq!(api.json("POST", "/v1/orders/nope/close", Value::Null).0, 404);
    let r = api.ok("POST", &format!("/v1/orders/{order}/close"), Value::Null);
    assert_eq!(r["close_requested"], true);
    assert_eq!(api.ok("GET", "/v1/billing", Value::Null)["orders"][0]["closing"], true);
    wait_until("closing at the receipted amount", 60, || escrow(&w, &oid).and_then(|e| e.closing).is_some_and(|c| c.cumulative.atoms() == metered));
    let cust = address_of(&kp(1));
    let c0 = coins(&w, cust);
    wait_until("finalized by the bridge", 120, || state(&w.rpc, &oid).unwrap().escrow.is_none());
    wait_until("refund spendable", 30, || coins(&w, cust) == c0 + budget - metered);
    wait_until("close request cleared", 10, || !b.store.orders().unwrap()[0].close_requested);
}

#[test]
fn provider_challenges_an_under_reported_close() {
    let mut w = world("challenge");
    w.provider();
    let (b, addr, key) = w.bridge_with(false, 120, 20);
    let api = Api { addr, key };
    let f = api.upload(&input(&["c1", "c2"]));
    let id = api.create(&f, Value::Null).1["id"].as_str().unwrap().to_string();
    let v = api.wait(&id, "completed", |v| v["status"] == "completed");
    let metered = atoms(&v["bombyx"]["metered"]);
    assert!(metered > 0);
    let oid = parse_hash(&b.store.orders().unwrap()[0].order).unwrap();
    let e = escrow(&w, &oid).unwrap();
    assert_eq!((e.settled, e.closing), (Amount::ZERO, None), "the receipt is held off chain");

    let start = bombyx_wallet::auth::sign(&w.p.chain_id, &kp(1), oid, bombyx_wallet::auth::AuthRequest::Start { party: bombyx_tx::Party::Customer, receipt: None }).unwrap();
    let action = OrderAction::StartClose { initiator: bombyx_tx::Party::Customer, auth: start.auth, receipt: None, anchor: 0 };
    let (tx, _, _) = build_action(&w.rpc, &w.p.chain_id, w.p.dev_fund, &oid, &action, None).unwrap();
    submit_tx(&w.rpc, &tx).unwrap();
    wait_until("close raised to the receipt", 60, || escrow(&w, &oid).and_then(|e| e.closing).is_some_and(|c| c.cumulative.atoms() == metered));
    let close = escrow(&w, &oid).unwrap().closing.unwrap();
    assert_eq!(close.cumulative.atoms(), metered);
    assert!(w.prov.dir.join(format!("{oid}-1.receipt")).exists());

    wait_until("challenge window over", 120, || state(&w.rpc, &oid).unwrap().mining_height > close.deadline);
    let bond = state(&w.rpc, &oid).unwrap().bond.unwrap().1.value.atoms();
    let (tx, _, _) = build_action(&w.rpc, &w.p.chain_id, w.p.dev_fund, &oid, &OrderAction::Finalize, None).unwrap();
    submit_tx(&w.rpc, &tx).unwrap();
    wait_until("finalized", 30, || state(&w.rpc, &oid).unwrap().escrow.is_none());
    let to = |a: Address| tx.outputs().iter().filter(|o| o.lock == Lock::Pay(a)).map(|o| o.value.atoms()).sum::<u64>();
    assert!(to(address_of(&kp(2))) > bond, "provider is paid for the receipted work");
    wait_until("watcher marks the order closed", 30, || w.prov.dir.join(format!("{oid}.closed")).exists());
}

#[test]
fn manual_accept_then_dispute_goes_on_chain() {
    let mut w = world("manual");
    w.provider();
    let (b, addr, key) = w.bridge(true);
    let api = Api { addr, key };

    let fa = api.upload(&input(&["a1", "a2"]));
    let id = api.create(&fa, Value::Null).1["id"].as_str().unwrap().to_string();
    api.wait(&id, "review", |v| v["bombyx"]["phase"] == "review");
    let p = api.ok("GET", &format!("/v1/batches/{id}/review"), Value::Null);
    assert_eq!((p["object"].as_str(), p["micro_batch"].as_u64()), (Some("batch.review"), Some(0)));
    assert_eq!(p["request_counts"], json!({ "total": 2, "completed": 2, "failed": 0 }));
    assert_eq!(atoms(&p["metered"]), 2 * 12_000_000);
    assert_eq!(atoms(&p["receipt_cumulative"]), 2 * 12_000_000);
    assert_eq!(atoms(&p["authorized_price"]), 2 * 14_000_000);
    let (s, body) = api.raw("GET", &format!("/v1/batches/{id}/review/content"), "", b"");
    assert_eq!((s, body), (200, dev::echo(input(&["a1", "a2"]).as_bytes()).unwrap()));
    assert_eq!(api.ok("GET", &format!("/v1/batches/{id}"), Value::Null)["bombyx"]["phase"], "review", "preview does not change state");
    assert_eq!(api.json("GET", "/v1/batches/batch_nope/review", Value::Null).0, 404);
    let acc = format!("/v1/batches/{id}/accept");
    assert_eq!(api.json("POST", &acc, Value::Null).0, 400);
    assert_eq!(api.json("POST", &acc, json!({ "order": p["order"], "seq": p["seq"], "metered": p["metered"] })).0, 400);
    assert_eq!(api.json("POST", &acc, json!({ "order": p["order"], "seq": p["seq"], "metered": "1e3", "receipt_cumulative": p["receipt_cumulative"] })).0, 400);
    for (k, bad) in [("metered", json!("24000001")), ("receipt_cumulative", json!("1")), ("seq", json!(p["seq"].as_u64().unwrap() + 1)), ("order", json!("00".repeat(48)))] {
        let mut q = p.clone();
        q[k] = bad;
        let (s, e) = api.json("POST", &acc, q);
        assert_eq!(s, 409, "{k}: {e}");
        assert!(e["error"]["message"].as_str().unwrap().starts_with("review changed"), "{e}");
    }
    let r = b.store.batch(&id).unwrap().unwrap();
    assert!(!r.accept_requested && matches!(r.phase, Phase::Review { .. }), "rejected accept is not recorded");
    let v = api.ok("POST", &acc, p.clone());
    assert_eq!(v["status"], "in_progress");
    let pa = p.clone();
    let v = api.wait(&id, "completed", |v| v["status"] == "completed");
    assert_eq!(atoms(&v["bombyx"]["metered"]), atoms(&p["metered"]), "accepted amount = previewed amount");
    let (s, e) = api.json("GET", &format!("/v1/batches/{id}/review"), Value::Null);
    assert_eq!((s, e["error"]["message"].as_str()), (400, Some("no result is awaiting review")), "nothing awaits review after accept");

    let fb = api.upload(&input(&["b1", "b2"]));
    let id = api.create(&fb, Value::Null).1["id"].as_str().unwrap().to_string();
    let v = api.wait(&id, "review", |v| v["bombyx"]["phase"] == "review");
    let p = api.ok("GET", &format!("/v1/batches/{id}/review"), Value::Null);
    assert_eq!((atoms(&p["metered"]), atoms(&p["receipt_cumulative"])), (2 * 12_000_000, 4 * 12_000_000), "{p}");
    assert_eq!(v["request_counts"], json!({ "total": 2, "completed": 0, "failed": 0 }));
    let dis = format!("/v1/batches/{id}/dispute");
    for path in [format!("/v1/batches/{id}/accept"), dis.clone()] {
        let (s, e) = api.json("POST", &path, pa.clone());
        assert_eq!(s, 409, "{path}: {e}");
    }
    assert_eq!(api.json("POST", &dis, Value::Null).0, 400);
    let mut q = p.clone();
    q["receipt_cumulative"] = json!("1");
    assert_eq!(api.json("POST", &dis, q).0, 409);
    let r = b.store.batch(&id).unwrap().unwrap();
    assert!(!r.accept_requested && !r.dispute_requested && matches!(r.phase, Phase::Review { .. }), "rejected request is not recorded");
    let v = api.ok("POST", &dis, p.clone());
    assert_eq!(v["status"], "in_progress");
    let v = api.wait(&id, "failed", |v| v["status"] == "failed");
    assert_eq!(v["errors"]["data"][0]["code"], "disputed");
    assert_eq!(v["request_counts"], json!({ "total": 2, "completed": 0, "failed": 0 }));
    assert!(v["output_file_id"].is_null());
    let o = &b.store.orders().unwrap()[0];
    assert!(o.retired && o.dispute.is_some());
    assert!(b.store.batch(&id).unwrap().unwrap().phase == Phase::Done);
    let oid = parse_hash(&o.order).unwrap();

    let t = Instant::now();
    let avail = loop {
        match gcli::fetch_avail(&w.prov, &oid, 2) {
            Ok(p) => break p,
            Err(e) => assert!(e.contains("released") && t.elapsed() < Duration::from_secs(60), "{e}"),
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let rp = gcli::fetch_receipt(&w.prov, &oid, 1).unwrap();
    let load = |p: &Path, kind| AuthFile::load(p, kind, &oid).unwrap();
    let a = load(&avail, "avail");
    let batch = load(&gcli::file(&w.prov, &oid, 2, "batch"), "batch").batch().unwrap();
    let result_commitment = a.hash("result").unwrap();
    let rc = load(&rp, "receipt").receipt().unwrap();
    let prov_auth = bombyx_wallet::auth::sign(
        &w.p.chain_id,
        &kp(2),
        oid,
        bombyx_wallet::auth::AuthRequest::Deliver {
            seq: batch.seq,
            cumulative: batch.cumulative,
            price: batch.price,
            deliver_by: batch.deliver_by,
            input: batch.input_commitment,
            result: result_commitment,
            receipt: Some((rc.seq, rc.cumulative)),
        },
    )
    .unwrap();
    let action = OrderAction::Deliver {
        batch,
        result_commitment,
        gateway: a.auth,
        provider: prov_auth.auth,
        receipt: Some(rc),
        anchor: 0,
    };
    let (tx, _, _) = build_action(&w.rpc, &w.p.chain_id, w.p.dev_fund, &oid, &action, None).unwrap();
    submit_tx(&w.rpc, &tx).unwrap();

    let t = Instant::now();
    loop {
        let e = match state(&w.rpc, &oid).unwrap().escrow.map(|(_, o)| o.lock) {
            Some(Lock::Escrow(e)) => *e,
            _ => panic!("escrow gone"),
        };
        if e.pending.is_some_and(|p| p.seq == 2 && p.arb_deadline.is_some()) {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(60), "no dispute on chain: {e:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
    let t = Instant::now();
    while !b.store.orders().unwrap()[0].dispute.unwrap().submitted {
        assert!(t.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = &w.n;
}

#[test]
fn openai_python_sdk() {
    let Ok(py) = std::env::var("BOMBYX_OPENAI_PYTHON") else {
        eprintln!("skip: BOMBYX_OPENAI_PYTHON not set");
        return;
    };
    let mut w = world("openai");
    w.provider();
    let (_b, addr, key) = w.bridge(false);
    let inp = input(&["q1", "q2", "q3"]);
    let f = w.dir.join("in.jsonl");
    std::fs::write(&f, &inp).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/openai_compat.py");
    let out = std::process::Command::new(py)
        .arg("-I")
        .arg(&script)
        .args(["--base-url", &format!("http://{addr}/v1"), "--api-key", &key, "--input"])
        .arg(&f)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stdout:\n{stdout}\nstderr:\n{}", String::from_utf8_lossy(&out.stderr));
    let got: Vec<Value> = stdout.lines().filter(|l| l.starts_with('{')).map(|l| serde_json::from_str(l).unwrap()).collect();
    let want: Vec<Value> = dev::echo(inp.as_bytes()).unwrap().split(|&c| c == b'\n').filter(|l| !l.is_empty()).map(|l| serde_json::from_slice(l).unwrap()).collect();
    assert_eq!(got, want);
}

#[test]
fn upload_expands_chain_tools() {
    let w = world("tools");
    let mut w = w;
    let (_b, addr, key) = w.bridge(false);
    let api = Api { addr, key };
    let who = hex::encode(address_of(&kp(1)).0.0);
    let mut line: Value = serde_json::from_str(&dev::request("t1", "toy-1", "a a", Some(4))).unwrap();
    line["body"]["bombyx_tools"] = json!([{ "tool": "chain", "calls": [
        { "method": "getblockhash", "params": [0] },
        { "method": "getutxos", "params": { "address": who } }
    ]}]);
    let plain = dev::request("t0", "toy-1", "a a", Some(4));
    let f = api.upload(&format!("{plain}\n{line}\n"));
    let (s, body) = api.raw("GET", &format!("/v1/files/{f}/content"), "application/json", b"");
    assert_eq!(s, 200);
    let text = String::from_utf8(body).unwrap();
    let rows: Vec<&str> = text.lines().collect();
    assert_eq!(rows[0], plain, "lines without tools keep their bytes");
    let v: Value = serde_json::from_str(rows[1]).unwrap();
    assert!(v["body"].get("bombyx_tools").is_none());
    let content = v["body"]["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap().to_string();
    let (head, data) = content.split_once("\n\n[tool: chain @ height ").unwrap().1.split_once('\n').unwrap();
    let (h, tip) = head.strip_suffix(']').unwrap().split_once(" block ").unwrap();
    assert_eq!(w.rpc.call("getblockhash", json!([h.parse::<u64>().unwrap()])).unwrap(), json!(tip));
    let d: Value = serde_json::from_str(data).unwrap();
    assert_eq!(d["calls"][0]["result"], w.rpc.call("getblockhash", json!([0])).unwrap());
    assert_eq!(d["calls"][1]["method"], "getutxos");
    assert!(d["calls"][1]["result"].is_array());
    assert_eq!(rows[1], bombyx_client::tools::canonical(&v).unwrap(), "expanded line is canonical JSON");
    let (s, q) = api.json("POST", "/v1/quotes", json!({ "input_file_id": f }));
    assert_eq!(s, 200, "{q}");

    let mut bad = line.clone();
    bad["body"]["bombyx_tools"] = json!([{ "tool": "chain", "calls": [{ "method": "sendrawtx", "params": ["00"] }] }]);
    let up = |d: String| {
        let b = "XbOuNdArY";
        let body = format!("--{b}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nbatch\r\n--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"in.jsonl\"\r\n\r\n{d}\r\n--{b}--\r\n");
        api.raw("POST", "/v1/files", &format!("multipart/form-data; boundary={b}"), body.as_bytes())
    };
    let (s, e) = up(format!("{bad}\n"));
    assert_eq!(s, 400, "{}", String::from_utf8_lossy(&e));
    bad["body"]["bombyx_tools"] = json!([{ "tool": "chain", "calls": [{ "method": "gettx", "params": ["zz"] }] }]);
    let (s, e) = up(format!("{bad}\n"));
    assert_eq!(s, 400, "{}", String::from_utf8_lossy(&e));
    assert!(String::from_utf8_lossy(&e).contains("chain gettx"));
}

#[test]
fn select_rows_are_tallied_in_the_output_file() {
    let mut w = world("select");
    w.provider();
    let (_b, addr, key) = w.bridge(false);
    let api = Api { addr, key };
    let who = hex::encode(address_of(&kp(7)).0.0);
    let mut line: Value = serde_json::from_str(&dev::request("s1", "toy-1", "a a", Some(4))).unwrap();
    line["body"]["bombyx_tools"] = json!([{ "tool": "chain", "calls": [{ "method": "getutxos", "params": { "address": who } }] }]);
    line["body"]["bombyx_select"] = json!({ "tool": 0, "call": 0, "path": [], "sum": ["amount", "index"], "pick": ["txid"] });
    let plain = dev::request("s0", "toy-1", "a a", Some(4));
    let f = api.upload(&format!("{plain}\n{line}\n"));
    let (_, body) = api.raw("GET", &format!("/v1/files/{f}/content"), "", b"");
    let expanded: Value = serde_json::from_str(String::from_utf8(body).unwrap().lines().nth(1).unwrap()).unwrap();
    assert!(expanded["body"].get("bombyx_select").is_none());
    assert_eq!(expanded["body"]["response_format"]["json_schema"]["name"], "bombyx_select");
    let (s, v) = api.create(&f, json!({ "max_price": "1" }));
    assert_eq!(s, 200, "{v}");
    let v = api.wait(v["id"].as_str().unwrap(), "completed", |v| v["status"] == "completed");
    let (_, out) = api.raw("GET", &format!("/v1/files/{}/content", v["output_file_id"].as_str().unwrap()), "", b"");
    let rows: Vec<Value> = String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(rows[0].get("bombyx_select").is_none());
    assert!(rows[1]["bombyx_select"]["error"].as_str().unwrap().contains("not JSON"), "{}", rows[1]);
}

const WEIGHTS: &str = include_str!("../../bombyx-webx/tests/vectors/weights.json");
const ARTICLE: &str = r#"<html><head><title>River survey finds clearer water</title><meta name="author" content="Dana Lee"></head><body><nav><a href="/">Home</a></nav><article><h1>River survey finds clearer water</h1><p>By Dana Lee, March 14, 2026</p><p>A three-year survey of the lower river shows that water clarity has improved at nine of the twelve monitoring stations, the regional water board said on Friday.</p><p>Researchers measured turbidity every month and compared the readings with records from the previous decade.</p></article><footer>Example News</footer></body></html>"#;
const GOOD: &str = r#"{"author":"a a","date":"2026-03-14","text":"a a a","title":"a"}"#;

fn tool_line(id: &str, html: &str, escalate: bool) -> String {
    json!({ "custom_id": id, "method": "POST", "url": "/v1/bombyx/tools/extract-article", "body": { "model": "webx-1", "html": html, "url": "https://news.example.com/a", "escalate": escalate } }).to_string()
}

#[test]
fn tool_batch_through_the_bridge_settles_on_chain() {
    use bombyx_webx::tool as webx;
    let mut fm = dev::manifest(1_000, 2_000, 64);
    fm.max_input_tokens = 4096;
    let fb = rules::Model::new(fm.encode().into_bytes(), dev::TOY_TOKENIZER.as_bytes().to_vec()).unwrap();
    let tm = bombyx_gateway::pricing::ToolManifest {
        escalate_below: 1000,
        eval_suite_hash: format!("sha256:{}", "ee".repeat(32)),
        fallback_manifest_hash: bombyx_wallet::service::manifest_hash(fm.encode().as_bytes()).to_string(),
        fallback_max_input_bytes: 160,
        fallback_max_output_tokens: 32,
        features_hash: webx::features_hash(),
        max_input_bytes: 4096,
        max_lines: 8,
        model_weights_hash: webx::sha256(WEIGHTS.as_bytes()),
        name: "webx-1".into(),
        price_per_call: 7,
        runtime: webx::RUNTIME.into(),
        tool: webx::TOOL.into(),
        vectors_hash: format!("sha256:{}", "ff".repeat(32)),
    };
    let tool = rules::Model::tool(tm.encode().into_bytes(), WEIGHTS.as_bytes().to_vec(), &fb).unwrap();
    let mut w = world_with("tool", vec![fb, tool]);
    let answers = w.dir.join("answers.jsonl");
    std::fs::write(&answers, format!("{}\n", dev::ok_line("a", GOOD))).unwrap();
    let seen = w.dir.join("fallback-input.jsonl");
    w.provider_work(format!("cat > '{}'; cat '{}'", seen.display(), answers.display()));
    let (b, addr, key) = w.bridge_with(false, 120, 20);
    let api = Api { addr, key };

    let models = api.ok("GET", "/v1/models", Value::Null);
    assert!(models["data"].as_array().unwrap().iter().any(|m| m["id"] == "webx-1"), "{models}");
    let f = api.upload(&format!("{}\n{}\n", tool_line("a", ARTICLE, true), tool_line("b", "<p>x</p>", false)));
    let q = api.ok("POST", "/v1/quotes", json!({ "input_file_id": f }));
    assert_eq!(q["lines"].as_u64(), Some(2));
    let max = atoms(&q["max_price"]);
    assert!(max > 2 * 7, "{q}");
    let (code, v) = api.create(&f, Value::Null);
    assert_eq!(code, 400, "{v}");
    assert_eq!(v["error"]["message"], "model webx-1 takes endpoint /v1/bombyx/tools/extract-article");
    let (code, v) = api.json("POST", "/v1/batches", json!({ "input_file_id": f, "endpoint": "/v1/bombyx/tools/extract-article", "completion_window": "24h" }));
    assert_eq!(code, 200, "{v}");
    let id = v["id"].as_str().unwrap().to_string();

    let v = api.wait(&id, "completed", |v| v["status"] == "completed");
    assert_eq!(v["request_counts"], json!({ "total": 2, "completed": 2, "failed": 0 }));
    let (s, out) = api.raw("GET", &format!("/v1/files/{}/content", v["output_file_id"].as_str().unwrap()), "", b"");
    assert_eq!(s, 200);
    let rows: Vec<Value> = out.split(|&c| c == b'\n').filter(|l| !l.is_empty()).map(|l| serde_json::from_slice(l).unwrap()).collect();
    let body = |id: &str| rows.iter().find(|r| r["custom_id"] == id).unwrap()["response"]["body"].clone();
    let (a, bb) = (body("a"), body("b"));
    assert_eq!((a["escalated"].as_bool(), a["fallback_content"].as_str()), (Some(true), Some(GOOD)));
    assert_eq!(a["output"], serde_json::from_str::<Value>(GOOD).unwrap());
    assert_eq!((bb["escalated"].as_bool(), bb["tool"].as_str()), (Some(false), Some(webx::TOOL)));
    assert!(bb.get("fallback_content").is_none());
    let sub = std::fs::read_to_string(&seen).unwrap();
    assert_eq!(sub.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()["custom_id"].clone()).collect::<Vec<_>>(), [json!("a")]);

    let metered = atoms(&v["bombyx"]["metered"]);
    assert!(metered > 2 * 7 && metered <= max, "metered {metered}, quoted {max}");
    let order = b.store.orders().unwrap()[0].order.clone();
    let oid = parse_hash(&order).unwrap();
    let budget = escrow(&w, &oid).unwrap().terms.budget.atoms();
    api.ok("POST", &format!("/v1/orders/{order}/close"), Value::Null);
    wait_until("closing at the metered tool cost", 60, || escrow(&w, &oid).and_then(|e| e.closing).is_some_and(|c| c.cumulative.atoms() == metered));
    let cust = address_of(&kp(1));
    let c0 = coins(&w, cust);
    wait_until("finalized", 120, || state(&w.rpc, &oid).unwrap().escrow.is_none());
    wait_until("refund spendable", 30, || coins(&w, cust) == c0 + budget - metered);
}

#[test]
fn chat_completions_json_sse_streaming_and_scoped_session_keys() {
    let mut w = world("chat-stream");
    let answer = w.dir.join("chat-answer.jsonl");
    std::fs::write(&answer, format!("{}\n", dev::ok_line("chat-1", "a b c"))).unwrap();
    // Provider command emits two live incremental chunks to BOMBYX_STREAM_FILE before producing canonical stdout.
    let cmd = format!(
        r#"cat >/dev/null; if [ -n "${{BOMBYX_STREAM_FILE:-}}" ]; then printf '{{"custom_id":"chat-1","delta":"a "}}\n' >> "$BOMBYX_STREAM_FILE"; sleep 0.1; printf '{{"custom_id":"chat-1","delta":"b c"}}\n' >> "$BOMBYX_STREAM_FILE"; sleep 0.1; fi; cat '{}'"#,
        answer.display()
    );
    w.provider_work(cmd);
    let (b, addr, key) = w.bridge_with(false, 120, 20);
    let api = Api { addr, key };

    // 1. Non-streaming OpenAI chat completion (opens initial order).
    let (code, v) = api.json(
        "POST",
        "/v1/chat/completions",
        json!({
            "model": "toy-1",
            "messages": [{ "role": "user", "content": "a b" }],
            "max_tokens": 4,
            "stream": false
        }),
    );
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["object"], "chat.completion");
    assert_eq!(v["choices"][0]["message"]["content"], "a b c");
    assert_eq!(v["bombyx"]["seq"], 1);
    let first_order = v["bombyx"]["order"].as_str().unwrap().to_string();

    // 2. Streaming OpenAI chat completion (reuses open order, receives live SSE chunks).
    let req_body = serde_json::to_vec(&json!({
        "model": "toy-1",
        "messages": [{ "role": "user", "content": "a b" }],
        "max_tokens": 4,
        "stream": true
    }))
    .unwrap();
    let (code, sse_bytes) = api.raw("POST", "/v1/chat/completions", "application/json", &req_body);
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&sse_bytes));
    let sse_text = String::from_utf8(sse_bytes).unwrap();
    let mut events = Vec::new();
    let mut saw_done = false;
    for line in sse_text.lines() {
        if let Some(payload) = line.strip_prefix("data: ") {
            if payload == "[DONE]" {
                saw_done = true;
            } else {
                events.push(serde_json::from_str::<Value>(payload).unwrap());
            }
        }
    }
    assert!(saw_done, "missing [DONE] in SSE: {sse_text}");
    let combined: String = events
        .iter()
        .filter_map(|e| e["choices"][0]["delta"]["content"].as_str())
        .collect();
    assert_eq!(combined, "a b c", "events: {events:?}");
    let last = events.last().unwrap();
    assert_eq!(last["choices"][0]["finish_reason"], "stop");
    assert_eq!(last["bombyx"]["order"], first_order, "should reuse open order");
    assert_eq!(last["bombyx"]["seq"], 2);

    // 3. Scoped session keys: wrong model -> 403, spend cap -> 403, expired -> 401.
    let now = bombyx_wallet::http::now();
    let wrong_model_key = bombyx_client::keys::create_scoped(
        &b.cfg.data,
        "sess-model",
        now,
        bombyx_client::keys::KeyScope { expires_at: Some(now + 300), max_spend: None, models: vec!["other-model".into()] },
    )
    .unwrap();
    let (c1, v1) = Api { addr, key: wrong_model_key }.json(
        "POST",
        "/v1/chat/completions",
        json!({ "model": "toy-1", "messages": [{ "role": "user", "content": "a" }], "max_tokens": 4 }),
    );
    assert_eq!(c1, 403, "{v1}");

    let low_spend_key = bombyx_client::keys::create_scoped(
        &b.cfg.data,
        "sess-cap",
        now,
        bombyx_client::keys::KeyScope { expires_at: Some(now + 300), max_spend: Some(1), models: vec!["toy-1".into()] },
    )
    .unwrap();
    let (c2, v2) = Api { addr, key: low_spend_key }.json(
        "POST",
        "/v1/chat/completions",
        json!({ "model": "toy-1", "messages": [{ "role": "user", "content": "a" }], "max_tokens": 4 }),
    );
    assert_eq!(c2, 403, "{v2}");

    let expired_key = bombyx_client::keys::create_scoped(
        &b.cfg.data,
        "sess-exp",
        now - 10,
        bombyx_client::keys::KeyScope { expires_at: Some(now - 1), max_spend: None, models: Vec::new() },
    )
    .unwrap();
    let (c3, v3) = Api { addr, key: expired_key }.json("GET", "/v1/models", Value::Null);
    assert_eq!(c3, 401, "{v3}");
}

#[test]
fn embeddings_and_rerank_batch_and_online_settle_on_chain() {
    use sha2::{Digest, Sha256};
    let tok_sha = hex::encode(Sha256::digest(dev::TOY_TOKENIZER.as_bytes()));
    let em = bombyx_gateway::pricing::EmbeddingManifest {
        dimensions: 2,
        encoding_format: "float".into(),
        eval_suite_hash: format!("sha256:{}", "11".repeat(32)),
        kernel_profile: "pouw-int7-v1".into(),
        max_input_tokens: 512,
        max_lines: 16,
        model_weights_hash: format!("sha256:{}", "22".repeat(32)),
        name: "bmx-embed-1".into(),
        normalize: true,
        pooling: "mean".into(),
        price_in_per_1k: 5_000,
        quantization: "int7-per-row".into(),
        runtime: "bombyx-worker-1".into(),
        tokenizer_sha256: tok_sha.clone(),
    };
    let rm = bombyx_gateway::pricing::RerankManifest {
        eval_suite_hash: format!("sha256:{}", "33".repeat(32)),
        kernel_profile: "pouw-int7-v1".into(),
        max_documents: 16,
        max_input_tokens: 512,
        max_lines: 16,
        model_weights_hash: format!("sha256:{}", "44".repeat(32)),
        name: "bmx-rerank-1".into(),
        price_in_per_1k: 2_000,
        quantization: "int7-per-row".into(),
        runtime: "bombyx-worker-1".into(),
        scoring: "sigmoid".into(),
        tokenizer_sha256: tok_sha,
    };
    let m_embed = rules::Model::new(em.encode().into_bytes(), dev::TOY_TOKENIZER.as_bytes().to_vec()).unwrap();
    let m_rerank = rules::Model::new(rm.encode().into_bytes(), dev::TOY_TOKENIZER.as_bytes().to_vec()).unwrap();
    let mut w = world_with("retrieval", vec![m_embed, m_rerank]);

    let py_script = w.dir.join("retrieval-provider.py");
    std::fs::write(
        &py_script,
        r#"import json, sys
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    row = json.loads(raw)
    cid = row["custom_id"]
    url = row["url"]
    body = row["body"]
    if url == "/v1/embeddings":
        inp = body["input"]
        texts = [inp] if isinstance(inp, str) else inp
        data = [{"object": "embedding", "index": i, "embedding": [0.6, 0.8]} for i in range(len(texts))]
        out = {"object": "list", "model": body["model"], "data": data, "usage": {"prompt_tokens": len(texts), "total_tokens": len(texts)}}
    else:
        docs = body["documents"]
        top_n = body.get("top_n", len(docs))
        ranked = sorted([(1.0 / (i + 1.5), i) for i in range(len(docs))], key=lambda x: (-x[0], x[1]))[:top_n]
        out = {"object": "list", "model": body["model"], "results": [{"index": i, "relevance_score": round(s, 6)} for s, i in ranked], "usage": {"total_tokens": len(docs) * 5}}
    print(json.dumps({"id": f"batch_req_{cid}", "custom_id": cid, "response": {"status_code": 200, "body": out}, "error": None}))
"#,
    )
    .unwrap();
    w.provider_work(format!("python3 '{}'", py_script.display()));
    let (_b, addr, key) = w.bridge_with(false, 120, 20);
    let api = Api { addr, key };

    let models = api.ok("GET", "/v1/models", Value::Null);
    let ids: Vec<&str> = models["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str()).collect();
    assert!(ids.contains(&"bmx-embed-1") && ids.contains(&"bmx-rerank-1"), "{models}");

    let (code, emb) = api.json("POST", "/v1/embeddings", json!({ "model": "bmx-embed-1", "input": ["a b", "a"] }));
    assert_eq!(code, 200, "{emb}");
    assert_eq!(emb["data"].as_array().unwrap().len(), 2);
    assert_eq!(emb["bombyx"]["metered_atoms"], "15");
    let order = emb["bombyx"]["order"].as_str().unwrap().to_string();

    let (code, rr) = api.json(
        "POST",
        "/v1/rerank",
        json!({ "model": "bmx-rerank-1", "query": "a", "documents": ["b", "a b", "a"], "top_n": 2 }),
    );
    assert_eq!(code, 200, "{rr}");
    assert_eq!(rr["results"].as_array().unwrap().len(), 2);
    assert_eq!(rr["bombyx"]["order"], order);
    assert_eq!(rr["bombyx"]["metered_atoms"], "44");

    let batch_jsonl = format!(
        "{}\n{}\n",
        json!({"custom_id":"b1","method":"POST","url":"/v1/embeddings","body":{"model":"bmx-embed-1","input":"a b"}}),
        json!({"custom_id":"b2","method":"POST","url":"/v1/embeddings","body":{"model":"bmx-embed-1","input":"a"}}),
    );
    let fid = api.upload(&batch_jsonl);
    let (code, bad) = api.json("POST", "/v1/batches", json!({ "input_file_id": fid, "endpoint": "/v1/chat/completions", "completion_window": "24h" }));
    assert_eq!(code, 400, "{bad}");
    let (code, br) = api.json("POST", "/v1/batches", json!({ "input_file_id": fid, "endpoint": "/v1/embeddings", "completion_window": "24h" }));
    assert_eq!(code, 200, "{br}");
    let done = api.wait(br["id"].as_str().unwrap(), "completed", |v| v["status"] == "completed");
    assert_eq!(done["request_counts"], json!({ "total": 2, "completed": 2, "failed": 0 }));
    assert_eq!(done["bombyx"]["metered"], "15");

    let mdetail = api.ok("GET", "/v1/models/bmx-embed-1", Value::Null);
    assert_eq!(mdetail["bombyx"]["available"], true);
    assert_eq!(mdetail["bombyx"]["provider_supports_forbid_plain"], true);
    assert_eq!(mdetail["bombyx"]["provider_metrics"]["batches_delivered"], 3);
    assert_eq!(mdetail["bombyx"]["provider_metrics"]["success_rate_bps"], 10_000);
    assert!(mdetail["bombyx"]["provider_metrics"]["median_latency_secs"].as_u64().is_some());
}
