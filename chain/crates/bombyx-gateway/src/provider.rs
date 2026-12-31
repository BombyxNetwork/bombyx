use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use bombyx_crypto::Address;
use bombyx_primitives::{Amount, Hash48};
use bombyx_tx::order::receipt_msg;
use bombyx_tx::{EscrowLock, Lock, OrderAction, OrderTerms, OutPoint};
use bombyx_wallet::action::build_action;
use bombyx_wallet::auth::AuthFile;
use bombyx_wallet::open::{Draft, accept_from};
use bombyx_wallet::rpc::{Rpc, TxCheck, spendable, state, submit_tx, tx_check};
use bombyx_wallet::{Result, parse_hash};
use serde_json::json;

use crate::client::Client;
use crate::cli::{Conn, Task, connect, fetch_task, file, meter, model_manifest, order_view, poll, run_model_streaming, submit_result};
use crate::pricing::Pricer;

pub const DEFAULT_MIN_CHALLENGE_BLOCKS: u32 = 120;
pub const DEFAULT_MAX_REVIEW_BLOCKS: u32 = 1_440;
pub const DEFAULT_MAX_ARB_BLOCKS: u32 = 2_880;

#[derive(Clone, Debug)]
pub struct Policy {
    pub arbitrators: Vec<Address>,
    pub max_budget: Amount,
    pub max_bond_ratio_permille: u32,
    pub max_bond_total: Amount,
    pub min_challenge_blocks: u32,
    pub max_review_blocks: u32,
    pub max_arb_blocks: u32,
}

pub fn check_policy(p: &Policy, me: &Address, gateway: &Address, t: &OrderTerms, committed: Amount) -> Result<()> {
    if t.provider != *me {
        return Err("proposal names another provider".into());
    }
    if t.gateway != *gateway {
        return Err("proposal names another gateway".into());
    }
    if !p.arbitrators.contains(&t.arbitrator) {
        return Err(format!("arbitrator {} is not on the --arbitrator list", t.arbitrator.0));
    }
    if t.budget == Amount::ZERO {
        return Err("budget must be positive".into());
    }
    if t.budget > p.max_budget {
        return Err(format!("budget {} exceeds --max-budget {}", t.budget.atoms(), p.max_budget.atoms()));
    }
    if t.max_penalty > t.bond_required {
        return Err(format!("max_penalty {} exceeds bond_required {}", t.max_penalty.atoms(), t.bond_required.atoms()));
    }
    if u128::from(t.bond_required.atoms()) * 1000 > u128::from(t.budget.atoms()) * u128::from(p.max_bond_ratio_permille) {
        return Err(format!("bond {} is more than {}‰ of budget {}", t.bond_required.atoms(), p.max_bond_ratio_permille, t.budget.atoms()));
    }
    let total = committed.checked_add(t.bond_required).map_err(|e| e.to_string())?;
    if total > p.max_bond_total {
        return Err(format!("committed bonds {} + {} would exceed --max-bond-total {}", committed.atoms(), t.bond_required.atoms(), p.max_bond_total.atoms()));
    }
    if t.challenge_blocks < p.min_challenge_blocks {
        return Err(format!("challenge_blocks {} is below --min-challenge-blocks {}", t.challenge_blocks, p.min_challenge_blocks));
    }
    if t.review_blocks > p.max_review_blocks {
        return Err(format!("review_blocks {} exceeds --max-review-blocks {}", t.review_blocks, p.max_review_blocks));
    }
    if t.arb_blocks > p.max_arb_blocks {
        return Err(format!("arb_blocks {} exceeds --max-arb-blocks {}", t.arb_blocks, p.max_arb_blocks));
    }
    Ok(())
}

fn accepted_file(dir: &Path, order: &Hash48) -> PathBuf {
    dir.join(format!("{order}.accepted"))
}

#[derive(Default)]
pub struct Committed {
    pub bonds: Amount,
    pub reserved: HashSet<OutPoint>,
}

pub fn committed(rpc: &Rpc, dir: &Path, me: &Address) -> Result<Committed> {
    let mut c = Committed::default();
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(c),
        Err(e) => return Err(format!("read {}: {e}", dir.display())),
    };
    let add = |a: &mut Amount, b: Amount| -> Result<()> {
        *a = a.checked_add(b).map_err(|e| e.to_string())?;
        Ok(())
    };
    for ent in rd {
        let p = ent.map_err(|e| e.to_string())?.path();
        if p.extension().and_then(|x| x.to_str()) != Some("accepted") {
            continue;
        }
        let d = Draft::decode(&std::fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?)?;
        let e = d.escrow()?;
        match tx_check(rpc, &d.tx)? {
            TxCheck::Conflicted => {
                let done = p.with_extension("accepted.done");
                std::fs::rename(&p, &done).map_err(|e| format!("rename {}: {e}", p.display()))?;
            }
            TxCheck::Missing => {
                // Expire unbroadcast .accepted drafts older than PROPOSAL_TTL_SECS so a non-broadcasting customer
                // cannot permanently exhaust --max-bond-total or lock the provider's spendable UTXOs.
                let stale = std::fs::metadata(&p)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age.as_secs() >= crate::store::PROPOSAL_TTL_SECS);
                if stale {
                    let expired = p.with_extension("accepted.expired");
                    std::fs::rename(&p, &expired).map_err(|e| format!("rename {}: {e}", p.display()))?;
                } else {
                    add(&mut c.bonds, e.terms.bond_required)?;
                    let mine = d.tx.signed_inputs().iter().zip(&d.spent).filter(|(_, o)| o.lock.signer() == Some(*me)).map(|(i, _)| i.prev);
                    c.reserved.extend(mine);
                }
            }
            TxCheck::Mempool => add(&mut c.bonds, e.terms.bond_required)?,
            TxCheck::Confirmed { .. } => {
                if let Some((_, o)) = state(rpc, &e.order_id)?.bond {
                    add(&mut c.bonds, o.value)?;
                }
            }
        }
    }
    Ok(c)
}

pub fn auto_accept(conn: &Conn, rpc: &Rpc, p: &Policy, rejected: &mut HashSet<Hash48>) -> Result<Vec<Hash48>> {
    let c = connect(conn)?;
    let me = c.signer.address();
    let inbox = c.call("GET", "/v1/provider/proposals", b"")?.json()?;
    let mut done = Vec::new();
    for item in inbox.as_array().ok_or("bad proposals reply")? {
        let o = parse_hash(item["order"].as_str().unwrap_or(""))?;
        if rejected.contains(&o) || accepted_file(&conn.dir, &o).exists() {
            continue;
        }
        let v = c.call("GET", &format!("/v1/proposals/{o}"), b"")?.json()?;
        let d = Draft::decode(v["draft"].as_str().ok_or("bad proposal reply")?)?;
        if d.order_id()? != o {
            return Err(format!("gateway returned a draft for another order than {o}"));
        }
        let terms = d.escrow()?.terms;
        let held = committed(rpc, &conn.dir, &me)?;
        let in_sum = d.spent.iter().try_fold(Amount::ZERO, |a, o| a.checked_add(o.value)).map_err(|e| e.to_string());
        let out_sum = d.tx.outputs().iter().try_fold(Amount::ZERO, |a, o| a.checked_add(o.value)).map_err(|e| e.to_string());
        let funded_ok = matches!((in_sum, out_sum), (Ok(i), Ok(o)) if i >= o);
        if !funded_ok {
            eprintln!("[provider] skip proposal {o}: customer inputs do not cover outputs");
            let _ = c.call("DELETE", &format!("/v1/proposals/{o}"), b"");
            rejected.insert(o);
            continue;
        }
        if let Err(why) = check_policy(p, &me, &c.service, &terms, held.bonds) {
            eprintln!("[provider] skip proposal {o}: {why}");
            // Delete permanently invalid proposals from the inbox so spam cannot wedge it for 24h;
            // keep proposals that only hit the transient --max-bond-total capacity cap.
            if !why.contains("--max-bond-total") {
                let _ = c.call("DELETE", &format!("/v1/proposals/{o}"), b"");
            }
            rejected.insert(o);
            continue;
        }
        let coins = spendable(rpc, me)?.into_iter().filter(|(op, _)| !held.reserved.contains(op)).collect();
        let a = accept_from(coins, &c.chain, c.signer.keypair()?, d)?;
        std::fs::create_dir_all(&conn.dir).map_err(|e| format!("create {}: {e}", conn.dir.display()))?;
        bombyx_wallet::write_new(&accepted_file(&conn.dir, &o), &a.encode())?;
        c.call("PUT", &format!("/v1/proposals/{o}"), a.encode().as_bytes())?.json()?;
        println!("accepted {o} budget {} bond {}", terms.budget.atoms(), terms.bond_required.atoms());
        done.push(o);
    }
    Ok(done)
}

pub struct Served {
    pub manifest: Hash48,
    pub name: String,
    pub dir: PathBuf,
    pub path: PathBuf,
}

impl Served {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let name = if crate::pricing::is_tool_manifest(&bytes) {
            crate::pricing::ToolManifest::parse(&bytes).map(|m| m.name)
        } else if crate::pricing::is_embedding_manifest(&bytes) {
            crate::pricing::EmbeddingManifest::parse(&bytes).map(|m| m.name)
        } else if crate::pricing::is_rerank_manifest(&bytes) {
            crate::pricing::RerankManifest::parse(&bytes).map(|m| m.name)
        } else {
            crate::pricing::Manifest::parse(&bytes).map(|m| m.name)
        }
        .map_err(|e| format!("{}: {e}", path.display()))?;
        let path = std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let dir = path.parent().ok_or_else(|| format!("{}: no parent directory", path.display()))?.to_path_buf();
        Ok(Self { manifest: bombyx_wallet::service::manifest_hash(&bytes), name, dir, path })
    }
}

pub struct WorkOpts {
    pub cmd: String,
    pub models: Vec<Served>,
    pub register_manifests: bool,
    pub supports_forbid_plain: bool,
    pub workers: u32,
    pub once: bool,
    pub interval_ms: u64,
    pub heartbeat_secs: u64,
    pub accept: Option<(Rpc, Policy)>,
    pub watch: Option<(Rpc, Address)>,
}

const WATCH_EVERY: Duration = Duration::from_secs(60);

fn closed_file(dir: &Path, order: &Hash48) -> PathBuf {
    dir.join(format!("{order}.closed"))
}

fn sync_receipts(conn: &Conn, c: &Client, order: &Hash48, e: &EscrowLock) -> Result<()> {
    let Some(v) = order_view(c, order)? else { return Ok(()) };
    let seqs = v["batches"].as_array().ok_or("gateway order view: bad batches")?.iter().filter(|b| b["receipted"] == true).filter_map(|b| b["seq"].as_u64());
    for seq in seqs {
        let p = file(conn, order, seq, "receipt");
        if p.exists() {
            continue;
        }
        let body = match c.call("GET", &format!("/v1/orders/{order}/batches/{seq}/receipt"), b"").and_then(|r| r.text()) {
            Ok(t) => t,
            Err(err) => {
                eprintln!("watch {order}: fetch receipt {seq}: {err}");
                continue;
            }
        };
        let Ok(f) = AuthFile::decode(&body) else {
            eprintln!("watch {order}: gateway receipt {seq} is malformed");
            continue;
        };
        let Ok(r) = f.receipt() else {
            eprintln!("watch {order}: gateway receipt {seq} failed decode");
            continue;
        };
        let ok = f.kind == "receipt"
            && f.order == *order
            && r.seq >= seq
            && r.auth.policy.address() == e.terms.customer
            && r.auth.policy.authorizes(&receipt_msg(&c.chain, order, r.seq, r.cumulative), &r.auth.signature) == Ok(true);
        if !ok {
            eprintln!("watch {order}: ignoring invalid gateway receipt for batch {seq} (receipt seq {})", r.seq);
            continue;
        }
        bombyx_wallet::write_new(&p, &f.encode())?;
    }
    Ok(())
}

fn best_receipt(conn: &Conn, chain: &bombyx_tx::ChainId, order: &Hash48, e: &EscrowLock, min_seq: u64) -> Result<Option<bombyx_tx::Receipt>> {
    let prefix = format!("{order}-");
    let rd = match std::fs::read_dir(&conn.dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("read {}: {err}", conn.dir.display())),
    };
    let mut best: Option<bombyx_tx::Receipt> = None;
    for ent in rd {
        let path = ent.map_err(|err| err.to_string())?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        if !name.starts_with(&prefix) || !name.ends_with(".receipt") {
            continue;
        }
        let Ok(f) = AuthFile::load(&path, "receipt", order) else { continue };
        let Ok(r) = f.receipt() else { continue };
        if r.seq <= min_seq
            || r.cumulative > e.terms.budget
            || r.auth.policy.address() != e.terms.customer
            || r.auth.policy.authorizes(&receipt_msg(chain, order, r.seq, r.cumulative), &r.auth.signature) != Ok(true)
        {
            continue;
        }
        if best.as_ref().is_none_or(|b| (r.cumulative, r.seq) > (b.cumulative, b.seq)) {
            best = Some(r);
        }
    }
    Ok(best)
}

fn watch_order(conn: &Conn, c: &Client, rpc: &Rpc, dev_fund: Address, order: &Hash48, accepted: &Path) -> Result<Option<Hash48>> {
    let st = state(rpc, order)?;
    let Some((_, out)) = st.escrow else {
        let d = Draft::decode(&std::fs::read_to_string(accepted).map_err(|e| format!("read {}: {e}", accepted.display()))?)?;
        if matches!(tx_check(rpc, &d.tx)?, TxCheck::Confirmed { .. }) {
            bombyx_wallet::write_new(&closed_file(&conn.dir, order), "")?;
        }
        return Ok(None);
    };
    let Lock::Escrow(e) = out.lock else { return Ok(None) };
    if e.terms.provider != c.signer.address() {
        return Ok(None);
    }
    if let Err(err) = sync_receipts(conn, c, order, &e) {
        eprintln!("watch {order}: receipt sync: {err}");
    }
    let Some(close) = e.closing else { return Ok(None) };
    if st.mining_height > close.deadline || st.pending_in_mempool {
        return Ok(None);
    }
    let Some(receipt) = best_receipt(conn, &c.chain, order, &e, close.seq)? else { return Ok(None) };
    if receipt.cumulative <= close.cumulative {
        return Ok(None);
    }
    let seq = receipt.seq;
    if let Some(p) = e.pending {
        let expirable = match p.arb_deadline {
            None => st.mining_height >= p.review_deadline,
            Some(d) => st.mining_height >= d,
        };
        if expirable {
            let (tx, _, _) = build_action(rpc, &c.chain, dev_fund, order, &OrderAction::Expire, None)?;
            let id = submit_tx(rpc, &tx)?;
            println!("expired pending batch {} on closing order {order}, txid {id}", p.seq);
            return Ok(Some(id));
        }
        return Err(format!("close of {order} under-reports receipt {seq}, but batch {} is pending on chain", p.seq));
    }
    let cumulative = receipt.cumulative;
    let prov = c.signer.sign_auth(
        &c.chain,
        *order,
        bombyx_wallet::auth::AuthRequest::Challenge { seq, cumulative },
    )?;
    let (tx, _, _) = build_action(rpc, &c.chain, dev_fund, order, &OrderAction::Challenge { receipt, provider: prov.auth }, None)?;
    let id = submit_tx(rpc, &tx)?;
    println!("challenged {order}: close at {} (seq {}) raised to {} with receipt {seq}, txid {id}", close.cumulative.atoms(), close.seq, cumulative.atoms());
    Ok(Some(id))
}

pub fn watch(conn: &Conn, rpc: &Rpc, dev_fund: Address) -> Result<Vec<Hash48>> {
    let rd = match std::fs::read_dir(&conn.dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read {}: {e}", conn.dir.display())),
    };
    let mut orders = Vec::new();
    for ent in rd {
        let p = ent.map_err(|e| e.to_string())?.path();
        if p.extension().and_then(|x| x.to_str()) != Some("accepted") {
            continue;
        }
        let Some(o) = p.file_stem().and_then(|s| s.to_str()).and_then(|s| parse_hash(s).ok()) else { continue };
        if !closed_file(&conn.dir, &o).exists() {
            orders.push((o, p));
        }
    }
    if orders.is_empty() {
        return Ok(Vec::new());
    }
    let c = connect(conn)?;
    let mut sent = Vec::new();
    for (o, p) in orders {
        match watch_order(conn, &c, rpc, dev_fund, &o, &p) {
            Ok(Some(id)) => sent.push(id),
            Ok(None) => {}
            Err(e) => eprintln!("[provider] watch {o}: {e}"),
        }
    }
    Ok(sent)
}

fn heartbeat(conn: &Conn, workers: u32, idle: u32, models: &[Served], supports_forbid_plain: bool) -> Result<()> {
    let mut body = json!({ "workers": workers, "idle": idle, "supports_forbid_plain": supports_forbid_plain });
    if !models.is_empty() {
        body["manifests"] = json!(models.iter().map(|m| m.manifest.to_string()).collect::<Vec<_>>());
    }
    connect(conn)?.call("POST", "/v1/provider/heartbeat", body.to_string().as_bytes())?.json()?;
    Ok(())
}

pub fn register_manifest(conn: &Conn, manifest_path: &Path, tokenizer_path: Option<&Path>) -> Result<(Hash48, String, bool)> {
    let bytes = std::fs::read(manifest_path).map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let parsed = crate::pricing::Manifest::parse(&bytes).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let manifest_str = std::str::from_utf8(&bytes).map_err(|_| "manifest must be utf-8")?;
    let c = connect(conn)?;
    let info = c.call("GET", "/v1/info", b"")?.json()?;
    let known_tok = info["models"]
        .as_array()
        .is_some_and(|a| a.iter().any(|m| m["tokenizer_sha256"].as_str() == Some(parsed.tokenizer_sha256.as_str())));
    let mut body = json!({ "manifest": manifest_str });
    let tok_path = tokenizer_path.map(Path::to_path_buf).or_else(|| {
        let p = manifest_path.parent()?.join("tokenizer.json");
        p.exists().then_some(p)
    });
    if !known_tok {
        let tp = tok_path.ok_or_else(|| format!("tokenizer.json is required for {} (gateway does not have tokenizer_sha256 {})", parsed.name, parsed.tokenizer_sha256))?;
        let tok_text = std::fs::read_to_string(&tp).map_err(|e| format!("read {}: {e}", tp.display()))?;
        body["tokenizer"] = json!(tok_text);
    }
    let reply = c.call("POST", "/v1/provider/manifests", body.to_string().as_bytes())?.json()?;
    let hash = parse_hash(reply["manifest"].as_str().ok_or("bad register reply: missing manifest")?)?;
    let name = reply["name"].as_str().ok_or("bad register reply: missing name")?.to_string();
    let created = reply["created"].as_bool().unwrap_or(false);
    Ok((hash, name, created))
}

fn check_served(conn: &Conn, models: &[Served], auto_register: bool) -> Result<()> {
    let info = connect(conn)?.call("GET", "/v1/info", b"")?.json()?;
    let listed: Vec<&str> = info["manifests"].as_array().map(|a| a.iter().filter_map(serde_json::Value::as_str).collect()).unwrap_or_default();
    for m in models {
        if listed.contains(&m.manifest.to_string().as_str()) {
            continue;
        }
        if auto_register {
            let (h, name, created) = register_manifest(conn, &m.path, None)?;
            if h != m.manifest {
                return Err(format!("registered manifest hash {h} does not match {}", m.manifest));
            }
            eprintln!("[provider] registered community manifest {name} {h} (created={created})");
        } else {
            return Err(format!("the gateway does not serve model {} (manifest {})", m.name, m.manifest));
        }
    }
    Ok(())
}

fn serve_task(conn: &Conn, cmd: &str, models: &[Served], o: &Hash48, s: u64, i: u32) -> Result<u64> {
    let t = fetch_task(conn, o, s)?;
    let served = models.iter().find(|m| m.manifest == t.manifest);
    if served.is_none() && !models.is_empty() {
        return Err(format!("model manifest {} is not served by this provider", t.manifest));
    }
    let mb = model_manifest(conn, &t.manifest)?;
    let r = if crate::pricing::is_tool_manifest(&mb) {
        let Pricer::Tool(tm) = meter(conn, &mb)? else { return Err("tool manifest did not load as a tool".into()) };
        let fh = tm.fallback.hash;
        let fs = models.iter().find(|m| m.manifest == fh);
        if fs.is_none() && !models.is_empty() {
            return Err(format!("tool {} needs fallback model {fh}, which this provider does not serve", tm.manifest.name));
        }
        crate::toolexec::run_tool(&tm, &t.input, &mut |sub| {
            run_model_streaming(Some(conn), cmd, o, s, i, &Task { manifest: fh, input: sub.to_vec(), forbid_plain: t.forbid_plain }, fs)
        })?
    } else {
        run_model_streaming(Some(conn), cmd, o, s, i, &t, served)?
    };
    upload(conn, o, s, &r)
}

const UPLOAD_TRIES: u32 = 5;

fn upload(conn: &Conn, o: &Hash48, s: u64, r: &[u8]) -> Result<u64> {
    let mut wait = Duration::from_secs(1);
    for _ in 1..UPLOAD_TRIES {
        match submit_result(conn, o, s, r) {
            Ok(h) => return Ok(h),
            Err(e) => eprintln!("[provider] upload {o} {s}: {e}; retrying in {}s", wait.as_secs()),
        }
        std::thread::sleep(wait);
        wait *= 2;
    }
    submit_result(conn, o, s, r)
}

type Job = (Hash48, u64);

struct Shared {
    inflight: Mutex<HashSet<Job>>,
    failed: Mutex<HashSet<Job>>,
    idle: AtomicU32,
}

fn worker(i: u32, conn: Conn, cmd: String, models: Arc<Vec<Served>>, rx: Arc<Mutex<mpsc::Receiver<Job>>>, sh: Arc<Shared>) {
    loop {
        let job = match rx.lock().map(|r| r.recv()) {
            Ok(Ok(j)) => j,
            _ => return,
        };
        sh.idle.fetch_sub(1, Ordering::SeqCst);
        let (o, s) = job;
        match serve_task(&conn, &cmd, &models, &o, s, i) {
            Ok(h) => println!("done {o} {s} avail_after {h}"),
            Err(e) => {
                eprintln!("[provider] worker {i}: {o} {s}: {e}");
                sh.failed.lock().unwrap_or_else(|e| e.into_inner()).insert(job);
            }
        }
        sh.inflight.lock().unwrap_or_else(|e| e.into_inner()).remove(&job);
        sh.idle.fetch_add(1, Ordering::SeqCst);
    }
}

pub fn work(conn: &Conn, o: WorkOpts) -> Result<()> {
    if o.workers == 0 || o.workers > crate::presence::MAX_WORKERS {
        return Err(format!("--workers must be 1..={}", crate::presence::MAX_WORKERS));
    }
    let mut conn = conn.clone();
    if conn.unlocked.is_none() {
        conn.unlocked = Some(bombyx_wallet::account::key_source(&conn.key)?);
    }
    if !o.models.is_empty() {
        check_served(&conn, &o.models, o.register_manifests)?;
    }
    let models = Arc::new(o.models);
    let sh = Arc::new(Shared { inflight: Mutex::default(), failed: Mutex::default(), idle: AtomicU32::new(o.workers) });
    let (tx, rx) = mpsc::channel::<Job>();
    let rx = Arc::new(Mutex::new(rx));
    let handles: Vec<_> = (0..o.workers)
        .map(|i| {
            let (conn, cmd, models, rx, sh) = (conn.clone(), o.cmd.clone(), models.clone(), rx.clone(), sh.clone());
            std::thread::spawn(move || worker(i, conn, cmd, models, rx, sh))
        })
        .collect();
    let mut rejected = HashSet::new();
    let mut next_beat = Instant::now();
    let mut next_watch = Instant::now();
    loop {
        if let Some((rpc, dev_fund)) = &o.watch
            && Instant::now() >= next_watch
        {
            if let Err(e) = watch(&conn, rpc, *dev_fund) {
                eprintln!("[provider] watch: {e}");
            }
            next_watch = Instant::now() + WATCH_EVERY;
        }
        if Instant::now() >= next_beat {
            if let Err(e) = heartbeat(&conn, o.workers, sh.idle.load(Ordering::SeqCst), &models, o.supports_forbid_plain) {
                eprintln!("[provider] heartbeat: {e}");
            }
            next_beat = Instant::now() + Duration::from_secs(o.heartbeat_secs.max(1));
        }
        if let Some((rpc, p)) = &o.accept
            && let Err(e) = auto_accept(&conn, rpc, p, &mut rejected)
        {
            eprintln!("[provider] auto-accept: {e}");
        }
        match poll(&conn) {
            Ok(todo) => {
                let failed = sh.failed.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let mut inflight = sh.inflight.lock().unwrap_or_else(|e| e.into_inner());
                for job in todo {
                    if !failed.contains(&job) && inflight.insert(job) {
                        tx.send(job).map_err(|_| "worker pool stopped")?;
                    }
                }
            }
            Err(e) if o.once => return Err(e),
            Err(e) => eprintln!("[provider] poll: {e}"),
        }
        if o.once {
            break;
        }
        std::thread::sleep(Duration::from_millis(o.interval_ms));
    }
    drop(tx);
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn model_command_sees_plain_shares_choice() {
        let o = Hash48([7; 48]);
        let cmd = r#"printf '%s %s %s ' "$BOMBYX_PLAIN_SHARES" "$BOMBYX_SEQ" "$BOMBYX_WORKER"; cat"#;
        for (forbid, want) in [(false, "allow 3 1 in"), (true, "forbid 3 1 in")] {
            let t = crate::cli::Task { manifest: Hash48([9; 48]), input: b"in".to_vec(), forbid_plain: forbid };
            assert_eq!(crate::cli::run_model(cmd, &o, 3, 1, &t, None).unwrap(), want.as_bytes());
        }
    }

    #[test]
    fn model_command_sees_the_batch_model() {
        let (o, m) = (Hash48([7; 48]), Hash48([9; 48]));
        let cmd = r#"printf '%s|%s|%s' "$BOMBYX_MANIFEST" "${BOMBYX_MODEL-unset}" "${BOMBYX_MODEL_DIR-unset}""#;
        let t = crate::cli::Task { manifest: m, input: Vec::new(), forbid_plain: false };
        assert_eq!(crate::cli::run_model(cmd, &o, 1, 0, &t, None).unwrap(), format!("{m}|unset|unset").as_bytes());
        let s = Served { manifest: m, name: "qwen3.5-4b".into(), dir: PathBuf::from("/models/qwen3.5-4b"), path: PathBuf::from("/models/qwen3.5-4b/manifest.json") };
        assert_eq!(crate::cli::run_model(cmd, &o, 1, 0, &t, Some(&s)).unwrap(), format!("{m}|qwen3.5-4b|/models/qwen3.5-4b").as_bytes());
    }
    use bombyx_crypto::Keypair;
    use bombyx_wallet::address_of;

    fn a(i: u8) -> Address {
        address_of(&Keypair::from_seed(&[i; 32]))
    }
    fn amt(v: u64) -> Amount {
        Amount::from_atoms(v).unwrap()
    }
    fn terms() -> OrderTerms {
        OrderTerms {
            customer: a(1),
            provider: a(2),
            gateway: a(4),
            arbitrator: a(5),
            budget: amt(1_000),
            bond_required: amt(200),
            dispute_deposit: amt(100),
            max_penalty: amt(100),
            challenge_blocks: 5,
            review_blocks: 5,
            arb_blocks: 5,
        }
    }
    fn policy() -> Policy {
        Policy {
            arbitrators: vec![a(5)],
            max_budget: amt(1_000),
            max_bond_ratio_permille: 200,
            max_bond_total: amt(500),
            min_challenge_blocks: 5,
            max_review_blocks: 10,
            max_arb_blocks: 10,
        }
    }

    #[test]
    fn policy_boundaries() {
        let (p, t, me, gw) = (policy(), terms(), a(2), a(4));
        check_policy(&p, &me, &gw, &t, amt(300)).unwrap();
        assert!(check_policy(&p, &me, &gw, &t, amt(301)).unwrap_err().contains("max-bond-total"));
        assert!(check_policy(&p, &a(3), &gw, &t, Amount::ZERO).unwrap_err().contains("another provider"));
        assert!(check_policy(&p, &me, &a(3), &t, Amount::ZERO).unwrap_err().contains("another gateway"));
        let t2 = OrderTerms { arbitrator: a(1), ..t };
        assert!(check_policy(&p, &me, &gw, &t2, Amount::ZERO).unwrap_err().contains("arbitrator"));
        let t2 = OrderTerms { budget: amt(1_001), ..t };
        assert!(check_policy(&p, &me, &gw, &t2, Amount::ZERO).unwrap_err().contains("max-budget"));
        let t2 = OrderTerms { bond_required: amt(201), ..t };
        assert!(check_policy(&p, &me, &gw, &t2, Amount::ZERO).unwrap_err().contains("‰"));
        let t2 = OrderTerms { challenge_blocks: 4, ..t };
        assert!(check_policy(&p, &me, &gw, &t2, Amount::ZERO).unwrap_err().contains("min-challenge-blocks"));
        let t2 = OrderTerms { review_blocks: 11, ..t };
        assert!(check_policy(&p, &me, &gw, &t2, Amount::ZERO).unwrap_err().contains("max-review-blocks"));
        let t2 = OrderTerms { arb_blocks: 11, ..t };
        assert!(check_policy(&p, &me, &gw, &t2, Amount::ZERO).unwrap_err().contains("max-arb-blocks"));
        let big = Amount::from_atoms(bombyx_primitives::amount::MAX_AMOUNT).unwrap();
        let p2 = Policy { max_budget: big, max_bond_total: big, max_bond_ratio_permille: 1000, ..policy() };
        check_policy(&p2, &me, &gw, &OrderTerms { budget: big, bond_required: big, ..t }, Amount::ZERO).unwrap();
    }

    #[test]
    fn best_receipt_picks_highest_cumulative_and_uses_receipt_seq() {
        let cust = Keypair::from_seed(&[1; 32]);
        let chain = bombyx_tx::ChainId::from_network("devnet");
        let order = Hash48([9; 48]);
        let e = EscrowLock {
            order_id: order,
            terms: terms(),
            settled: Amount::ZERO,
            seq: 0,
            penalty: Amount::ZERO,
            closing: None,
            pending: None,
        };
        let dir = std::env::temp_dir().join(format!("bombyx-gw-best-rc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conn = Conn {
            gateway: "127.0.0.1:18470".parse().unwrap(),
            key: dir.join("unused.key"),
            network: "devnet".into(),
            dir: dir.clone(),
            unlocked: None,
            wallet: None,
            service: std::sync::Arc::new(std::sync::OnceLock::new()),
        };
        // High-paying receipt for batch 1 (saved as seq 1)
        let r_high = bombyx_wallet::auth::sign(&chain, &cust, order, bombyx_wallet::auth::AuthRequest::Receipt { seq: 1, cumulative: amt(500) }).unwrap();
        std::fs::write(file(&conn, &order, 1, "receipt"), r_high.encode()).unwrap();
        // Mismatched higher-seq low-cumulative receipt (saved under batch 2 filename with receipt.seq = 99)
        let r_low = bombyx_wallet::auth::sign(&chain, &cust, order, bombyx_wallet::auth::AuthRequest::Receipt { seq: 99, cumulative: amt(100) }).unwrap();
        std::fs::write(file(&conn, &order, 2, "receipt"), r_low.encode()).unwrap();
        // Must pick cumulative=500 (seq=1), NOT cumulative=100 (seq=99).
        let picked = best_receipt(&conn, &chain, &order, &e, 0).unwrap().unwrap();
        assert_eq!((picked.seq, picked.cumulative), (1, amt(500)));
        // When close already has seq=1, must still pick receipt.seq=99 (not filename 2).
        let picked2 = best_receipt(&conn, &chain, &order, &e, 1).unwrap().unwrap();
        assert_eq!((picked2.seq, picked2.cumulative), (99, amt(100)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
