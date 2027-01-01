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
pub const DEFAULT_MAX_CHALLENGE_BLOCKS: u32 = 2_880;
pub const DEFAULT_MAX_REVIEW_BLOCKS: u32 = 1_440;
pub const DEFAULT_MAX_ARB_BLOCKS: u32 = 2_880;
const MAX_UNBROADCAST_PER_CUSTOMER: usize = 2;
const MAX_REJECTED_CACHE: usize = 4_096;

#[derive(Clone, Debug)]
pub struct Policy {
    pub arbitrators: Vec<Address>,
    pub min_budget: Amount,
    pub max_budget: Amount,
    pub max_bond_ratio_permille: u32,
    pub max_bond_total: Amount,
    pub min_challenge_blocks: u32,
    pub max_challenge_blocks: u32,
    pub min_dispute_deposit: Amount,
    pub max_review_blocks: u32,
    pub max_arb_blocks: u32,
}

pub const DEFAULT_MIN_BUDGET_ATOMS: u64 = 10_000_000; // 0.1 BOMX floor to prevent 1-atom open-fee drain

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
    if t.budget < p.min_budget {
        return Err(format!("budget {} is below --min-budget {}", t.budget.atoms(), p.min_budget.atoms()));
    }
    if t.bond_required == Amount::ZERO {
        return Err("bond_required must be positive".into());
    }
    if t.budget > p.max_budget {
        return Err(format!("budget {} exceeds --max-budget {}", t.budget.atoms(), p.max_budget.atoms()));
    }
    if t.max_penalty > t.bond_required {
        return Err(format!("max_penalty {} exceeds bond_required {}", t.max_penalty.atoms(), t.bond_required.atoms()));
    }
    if t.dispute_deposit > t.budget {
        return Err(format!("dispute_deposit {} exceeds budget {}", t.dispute_deposit.atoms(), t.budget.atoms()));
    }
    if t.dispute_deposit < p.min_dispute_deposit {
        return Err(format!("dispute_deposit {} is below --min-dispute-deposit {}", t.dispute_deposit.atoms(), p.min_dispute_deposit.atoms()));
    }
    if u128::from(t.bond_required.atoms()) * 1000 > u128::from(t.budget.atoms()) * u128::from(p.max_bond_ratio_permille) {
        return Err(format!("bond {} is more than {}‰ of budget {}", t.bond_required.atoms(), p.max_bond_ratio_permille, t.budget.atoms()));
    }
    let total = committed.checked_add(t.bond_required).map_err(|e| e.to_string())?;
    if total > p.max_bond_total {
        return Err(format!("committed bonds {} + {} would exceed --max-bond-total {}", committed.atoms(), t.bond_required.atoms(), p.max_bond_total.atoms()));
    }
    let max_ch = p.max_challenge_blocks.min(bombyx_orders::MAX_WINDOW_BLOCKS);
    if t.challenge_blocks == 0 || t.challenge_blocks < p.min_challenge_blocks {
        return Err(format!("challenge_blocks {} is below --min-challenge-blocks {}", t.challenge_blocks, p.min_challenge_blocks));
    }
    if t.challenge_blocks > max_ch {
        return Err(format!("challenge_blocks {} exceeds --max-challenge-blocks {max_ch}", t.challenge_blocks));
    }
    if t.review_blocks == 0 || t.review_blocks > p.max_review_blocks.min(bombyx_orders::MAX_WINDOW_BLOCKS) {
        return Err(format!("review_blocks {} exceeds --max-review-blocks {}", t.review_blocks, p.max_review_blocks));
    }
    if t.arb_blocks == 0 || t.arb_blocks > p.max_arb_blocks.min(bombyx_orders::MAX_WINDOW_BLOCKS) {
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
    pub unbroadcast_by_customer: std::collections::HashMap<Address, usize>,
}

pub fn committed(rpc: &Rpc, dir: &Path, me: &Address) -> Result<Committed> {
    committed_with_revoker(rpc, dir, me, None)
}

fn try_revoke_draft(
    rpc: &Rpc,
    chain: &bombyx_tx::ChainId,
    kp: &bombyx_crypto::Keypair,
    me: Address,
    d: &Draft,
    live_spendable: &mut HashSet<OutPoint>,
) -> Result<()> {
    let prov_inputs: Vec<_> = d
        .tx
        .signed_inputs()
        .iter()
        .zip(&d.spent)
        .filter(|(_, o)| o.lock.signer() == Some(me))
        .collect();
    // Since tx_check returned Missing, all confirmed inputs still exist; if ANY provider input is absent
    // from live_spendable, a revocation/spend tx is already in the mempool invalidating this draft.
    if prov_inputs.is_empty() || prov_inputs.iter().any(|(i, _)| !live_spendable.contains(&i.prev)) {
        return Ok(());
    }
    let (inp, out) = *prov_inputs.iter().max_by_key(|(_, o)| o.value).expect("non-empty");
    let mut fee = Amount::from_atoms(12_000).map_err(|e| e.to_string())?;
    let mut change = out.value.checked_sub(fee).unwrap_or(Amount::ZERO);
    // Transfer must always carry >= 1 output (never build a 0-output tx).
    if change == Amount::ZERO {
        return Err(format!("provider input {} too small ({} atoms) to self-spend revoke", inp.prev.txid, out.value.atoms()));
    }
    let mut tx = bombyx_tx::build_signed_transfer(chain, &[(inp.prev, out.clone(), kp)], vec![bombyx_tx::TxOut::pay(change, me)])
        .map_err(|e| e.to_string())?;
    let exact_fee = Amount::from_atoms((tx.encode().len() as u64).saturating_mul(2).max(2_000)).map_err(|e| e.to_string())?;
    if exact_fee > fee {
        fee = exact_fee;
        change = out.value.checked_sub(fee).unwrap_or(Amount::ZERO);
        if change == Amount::ZERO {
            return Err(format!("provider input {} too small for exact revocation fee {}", inp.prev.txid, fee.atoms()));
        }
        tx = bombyx_tx::build_signed_transfer(chain, &[(inp.prev, out.clone(), kp)], vec![bombyx_tx::TxOut::pay(change, me)])
            .map_err(|e| e.to_string())?;
    }
    let _ = submit_tx(rpc, &tx)?;
    live_spendable.remove(&inp.prev);
    Ok(())
}

fn committed_with_revoker(
    rpc: &Rpc,
    dir: &Path,
    me: &Address,
    revoker: Option<(&bombyx_tx::ChainId, &bombyx_crypto::Keypair)>,
) -> Result<Committed> {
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
    let mut live_spendable: Option<HashSet<OutPoint>> = None;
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
                // Never release reserved UTXOs or bond quota off-chain while the signed open tx is still
                // valid on-chain (otherwise an attacker can bypass --max-bond-total or double-spend honest orders).
                // After 10 minutes unbroadcast, broadcast a self-spend revocation of one provider input so
                // tx_check transitions to TxCheck::Conflicted and cryptographically invalidates the draft.
                const UNBROADCAST_RESERVE_TTL_SECS: u64 = 600;
                let stale = std::fs::metadata(&p)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age.as_secs() >= UNBROADCAST_RESERVE_TTL_SECS);
                if stale && let Some((chain, kp)) = revoker {
                    let live = match &mut live_spendable {
                        Some(s) => s,
                        None => {
                            let s: HashSet<OutPoint> = spendable(rpc, *me)?.into_iter().map(|(op, _)| op).collect();
                            live_spendable.insert(s)
                        }
                    };
                    if let Err(err) = try_revoke_draft(rpc, chain, kp, *me, &d, live) {
                        eprintln!("[provider] revoke expired draft {}: {err}", e.order_id);
                    }
                }
                add(&mut c.bonds, e.terms.bond_required)?;
                let mine = d.tx.signed_inputs().iter().zip(&d.spent).filter(|(_, o)| o.lock.signer() == Some(*me)).map(|(i, _)| i.prev);
                c.reserved.extend(mine);
                *c.unbroadcast_by_customer.entry(e.terms.customer).or_insert(0) += 1;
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
    let kp = c.signer.keypair()?;
    // Proactively revoke any stale unbroadcast drafts once per poll even when the inbox is empty.
    let mut held = committed_with_revoker(rpc, &conn.dir, &me, Some((&c.chain, kp)))?;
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
        let in_sum = d.spent.iter().try_fold(Amount::ZERO, |a, o| a.checked_add(o.value)).map_err(|e| e.to_string());
        let out_sum = d.tx.outputs().iter().try_fold(Amount::ZERO, |a, o| a.checked_add(o.value)).map_err(|e| e.to_string());
        let funded_ok = matches!((in_sum, out_sum), (Ok(i), Ok(o)) if i >= o);
        if !funded_ok {
            eprintln!("[provider] skip proposal {o}: customer inputs do not cover outputs");
            let _ = c.call("DELETE", &format!("/v1/proposals/{o}"), b"");
            rejected.insert(o);
            continue;
        }
        let total_unbroadcast: usize = held.unbroadcast_by_customer.values().sum();
        const MAX_UNBROADCAST_TOTAL: usize = 16;
        if total_unbroadcast >= MAX_UNBROADCAST_TOTAL {
            eprintln!("[provider] defer proposal {o}: already holding {total_unbroadcast} unbroadcast accepted drafts");
            continue;
        }
        if held.unbroadcast_by_customer.get(&terms.customer).copied().unwrap_or(0) >= MAX_UNBROADCAST_PER_CUSTOMER {
            eprintln!("[provider] defer proposal {o}: customer already has {MAX_UNBROADCAST_PER_CUSTOMER} unbroadcast accepted drafts");
            continue;
        }
        if let Err(why) = check_policy(p, &me, &c.service, &terms, held.bonds) {
            eprintln!("[provider] skip proposal {o}: {why}");
            // Delete permanently invalid proposals from the inbox so spam cannot wedge it for 24h;
            // keep and do NOT permanently blacklist proposals that only hit the transient --max-bond-total cap.
            if !why.contains("--max-bond-total") {
                let _ = c.call("DELETE", &format!("/v1/proposals/{o}"), b"");
                if rejected.len() >= MAX_REJECTED_CACHE {
                    rejected.clear();
                }
                rejected.insert(o);
            }
            continue;
        }
        let coins = spendable(rpc, me)?.into_iter().filter(|(op, _)| !held.reserved.contains(op)).collect();
        let a = match accept_from(coins, &c.chain, c.signer.keypair()?, d) {
            Ok(a) => a,
            Err(why) => {
                eprintln!("[provider] reject proposal {o}: {why}");
                if !why.contains("not enough") && !why.contains("insufficient") {
                    let _ = c.call("DELETE", &format!("/v1/proposals/{o}"), b"");
                    if rejected.len() >= MAX_REJECTED_CACHE {
                        rejected.clear();
                    }
                    rejected.insert(o);
                }
                continue;
            }
        };
        std::fs::create_dir_all(&conn.dir).map_err(|e| format!("create {}: {e}", conn.dir.display()))?;
        bombyx_wallet::write_new(&accepted_file(&conn.dir, &o), &a.encode())?;
        c.call("PUT", &format!("/v1/proposals/{o}"), a.encode().as_bytes())?.json()?;
        println!("accepted {o} budget {} bond {}", terms.budget.atoms(), terms.bond_required.atoms());
        done.push(o);
        held = committed(rpc, &conn.dir, &me)?;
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

fn sync_receipts_from_view(conn: &Conn, c: &Client, order: &Hash48, e: &EscrowLock, v: &serde_json::Value) -> Result<()> {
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

fn best_receipt(conn: &Conn, chain: &bombyx_tx::ChainId, order: &Hash48, e: &EscrowLock, min_cumulative: Amount) -> Result<Option<bombyx_tx::Receipt>> {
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
        if r.seq == 0
            || r.cumulative <= min_cumulative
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

fn watch_order(conn: &Conn, c: &Client, rpc: &Rpc, dev_fund: Address, order: &Hash48, accepted: Option<&Path>) -> Result<Option<Hash48>> {
    let st = state(rpc, order)?;
    let Some((_, out)) = st.escrow else {
        if let Some(acc) = accepted {
            let d = Draft::decode(&std::fs::read_to_string(acc).map_err(|e| format!("read {}: {e}", acc.display()))?)?;
            match tx_check(rpc, &d.tx)? {
                TxCheck::Confirmed { .. } => {
                    bombyx_wallet::write_new(&closed_file(&conn.dir, order), "")?;
                }
                TxCheck::Conflicted if acc.extension().and_then(|x| x.to_str()) == Some("expired") => {
                    let _ = std::fs::remove_file(acc);
                }
                _ => {}
            }
        }
        return Ok(None);
    };
    let Lock::Escrow(e) = out.lock else { return Ok(None) };
    if e.terms.provider != c.signer.address() {
        return Ok(None);
    }
    let need_view = {
        type ViewCache = std::collections::HashMap<(PathBuf, Hash48), (u64, Instant)>;
        static LAST_VIEW: std::sync::OnceLock<Mutex<ViewCache>> = std::sync::OnceLock::new();
        let map = LAST_VIEW.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
        let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
        let key = (conn.dir.clone(), *order);
        let now = Instant::now();
        let due = e.closing.is_some()
            || g.get(&key).is_none_or(|&(h, t)| h != st.mining_height || now.duration_since(t) >= Duration::from_secs(5));
        if due {
            if g.len() >= 1024 && !g.contains_key(&key) {
                g.clear();
            }
            g.insert(key, (st.mining_height, now));
        }
        due
    };
    let view = if need_view {
        match order_view(c, order) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("watch {order}: order view: {err}");
                None
            }
        }
    } else {
        None
    };
    if let Some(ref v) = view
        && let Err(err) = sync_receipts_from_view(conn, c, order, &e, v)
    {
        eprintln!("watch {order}: receipt sync: {err}");
    }
    if st.pending_in_mempool {
        return Ok(None);
    }
    if let Some(p) = e.pending {
        // Before arb_deadline, check if the arbitrator posted a provider-favorable ruling on the gateway
        // and submit OrderAction::Ruling on-chain so the provider never loses a won dispute via Expire.
        if let Some(d) = p.arb_deadline
            && st.mining_height < d
            && let Ok(resp) = c.call("GET", &format!("/v1/orders/{order}/batches/{}/ruling", p.seq), b"")
            && resp.status == 200
            && let Ok(txt) = std::str::from_utf8(&resp.body)
            && let Ok(af) = AuthFile::decode(txt)
            && af.order == *order
            && af.kind == "ruling"
            && af.u64("seq").ok() == Some(p.seq)
            && af.bool("for_provider").ok() == Some(true)
            && af.amount("penalty").ok() == Some(Amount::ZERO)
            && af.auth.policy.address() == e.terms.arbitrator
            && af
                .auth
                .policy
                .authorizes(
                    &bombyx_tx::order::ruling_msg(&c.chain, order, p.seq, true, Amount::ZERO),
                    &af.auth.signature,
                )
                .unwrap_or(false)
        {
            let act = OrderAction::Ruling { for_provider: true, penalty: Amount::ZERO, auth: af.auth };
            match build_action(rpc, &c.chain, dev_fund, order, &act, None).and_then(|(tx, _, _)| submit_tx(rpc, &tx)) {
                Ok(id) => {
                    println!("submitted arbitrator ruling for batch {} on order {order}, txid {id}", p.seq);
                    return Ok(Some(id));
                }
                Err(err) => eprintln!("watch {order}: submit ruling for batch {}: {err}", p.seq),
            }
        }
        let expirable = match p.arb_deadline {
            None => st.mining_height >= p.review_deadline,
            Some(d) => st.mining_height >= d,
        };
        if expirable {
            let (tx, _, _) = build_action(rpc, &c.chain, dev_fund, order, &OrderAction::Expire, None)?;
            let id = submit_tx(rpc, &tx)?;
            println!("expired pending batch {} on order {order}, txid {id}", p.seq);
            return Ok(Some(id));
        }
    }
    // Check if an unreceipted completed batch needs on-chain Deliver before deliver_by or close deadline.
    if e.pending.is_none()
        && let Some(ref v) = view
        && let Some(batches) = v["batches"].as_array()
    {
        let (chain_seq, chain_base) = crate::rules::chain_view(&e);
        let close_ok = e.closing.is_none_or(|cl| st.mining_height <= cl.deadline);
        if close_ok {
            for b in batches {
                let seq = b["seq"].as_u64().unwrap_or(0);
                let receipted = b["receipted"] == true;
                let has_result = b["has_result"] == true || b["result_commitment"].is_string();
                let deliver_by = b["deliver_by"].as_u64().unwrap_or(0);
                if seq <= chain_seq || receipted || !has_result || st.mining_height > deliver_by {
                    continue;
                }
                let urgent = e.closing.is_some() || deliver_by.saturating_sub(st.mining_height) <= bombyx_orders::ANCHOR_WINDOW_BLOCKS * 2;
                if !urgent {
                    continue;
                }
                let Ok(avail_text) = c.call("GET", &format!("/v1/orders/{order}/batches/{seq}/avail"), b"").and_then(|r| r.text()) else {
                    continue;
                };
                let Ok(af) = AuthFile::decode(&avail_text) else { continue };
                if af.kind != "avail" || af.order != *order {
                    continue;
                }
                let Ok(avail_seq) = af.u64("seq") else { continue };
                let Ok(rc) = af.hash("result") else { continue };
                let gw_auth = af.auth;
                if avail_seq != seq {
                    continue;
                }
                let bf = match AuthFile::load(&file(conn, order, seq, "batch"), "batch", order) {
                    Ok(bf) => bf,
                    Err(_) => {
                        let Ok(raw) = c.call("GET", &format!("/v1/orders/{order}/batches/{seq}/auth"), b"").and_then(|r| r.text()) else {
                            continue;
                        };
                        let Ok(bf) = AuthFile::decode(&raw) else { continue };
                        if bf.kind != "batch" || bf.order != *order {
                            continue;
                        }
                        bf
                    }
                };
                let Ok(batch) = bf.batch() else { continue };
                let prior = best_receipt(conn, &c.chain, order, &e, chain_base)?
                    .filter(|r| r.seq != batch.seq && batch.cumulative == r.cumulative.checked_add(batch.price).unwrap_or(Amount::ZERO));
                let base_ok = prior.is_some() || batch.cumulative == chain_base.checked_add(batch.price).unwrap_or(Amount::ZERO);
                if !base_ok {
                    continue;
                }
                let bound = prior.as_ref().map(|r| (r.seq, r.cumulative));
                if let Ok(prov) = c.signer.sign_auth(
                    &c.chain,
                    *order,
                    bombyx_wallet::auth::AuthRequest::Deliver {
                        seq: batch.seq,
                        cumulative: batch.cumulative,
                        price: batch.price,
                        deliver_by: batch.deliver_by,
                        input: batch.input_commitment,
                        result: rc,
                        receipt: bound,
                    },
                ) {
                    let action = OrderAction::Deliver {
                        batch,
                        result_commitment: rc,
                        gateway: gw_auth,
                        provider: prov.auth,
                        receipt: prior,
                        anchor: st.mining_height,
                    };
                    if let Ok((tx, _, _)) = build_action(rpc, &c.chain, dev_fund, order, &action, None)
                        && let Ok(id) = submit_tx(rpc, &tx)
                    {
                        println!("delivered unreceipted batch {seq} on order {order}, txid {id}");
                        return Ok(Some(id));
                    }
                }
            }
        }
    }
    let Some(close) = e.closing else { return Ok(None) };
    if st.mining_height > close.deadline {
        return Ok(None);
    }
    let Some(receipt) = best_receipt(conn, &c.chain, order, &e, close.cumulative)? else { return Ok(None) };
    if receipt.cumulative <= close.cumulative {
        return Ok(None);
    }
    let seq = receipt.seq;
    if let Some(p) = e.pending {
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
    let mut orders: std::collections::BTreeMap<Hash48, Option<PathBuf>> = std::collections::BTreeMap::new();
    match std::fs::read_dir(&conn.dir) {
        Ok(rd) => {
            for ent in rd {
                let p = ent.map_err(|e| e.to_string())?.path();
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                // Watch both active `.accepted` and `.accepted.expired` drafts so a customer cannot
                // blind the watcher by broadcasting a signed open draft after 24h.
                let stem = name.strip_suffix(".accepted").or_else(|| name.strip_suffix(".accepted.expired"));
                let Some(o) = stem.and_then(|s| parse_hash(s).ok()) else { continue };
                if !closed_file(&conn.dir, &o).exists() {
                    orders.insert(o, Some(p));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("read {}: {e}", conn.dir.display())),
    }
    let c = connect(conn)?;
    // Periodically discover active orders directly from the gateway in case local draft state was rotated/expired.
    let discover_due = {
        static LAST_DISCOVER: std::sync::OnceLock<Mutex<std::collections::HashMap<PathBuf, Instant>>> = std::sync::OnceLock::new();
        let map = LAST_DISCOVER.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
        let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let due = orders.is_empty() || g.get(&conn.dir).is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(15));
        if due {
            if g.len() >= 128 && !g.contains_key(&conn.dir) {
                g.clear();
            }
            g.insert(conn.dir.clone(), now);
        }
        due
    };
    if discover_due {
        let mut after: Option<String> = None;
        for _ in 0..20 {
            let path = match &after {
                Some(a) => format!("/v1/provider/orders?limit=100&after={a}"),
                None => "/v1/provider/orders?limit=100".to_string(),
            };
            let Ok(v) = c.call("GET", &path, b"").and_then(|r| r.json()) else { break };
            let Some(arr) = v["orders"].as_array() else { break };
            for item in arr {
                if let Some(o) = item["order"].as_str().and_then(|s| parse_hash(s).ok())
                    && !closed_file(&conn.dir, &o).exists()
                {
                    orders.entry(o).or_insert(None);
                }
            }
            match v["next"].as_str() {
                Some(n) if !n.is_empty() => after = Some(n.to_string()),
                _ => break,
            }
        }
    }
    if orders.is_empty() {
        return Ok(Vec::new());
    }
    let mut sent = Vec::new();
    for (o, p) in orders {
        match watch_order(conn, &c, rpc, dev_fund, &o, p.as_deref()) {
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
    let (name_preview, tok_sha) = if crate::pricing::retrieval::is_embedding_manifest(&bytes) {
        let m = crate::pricing::retrieval::EmbeddingManifest::parse(&bytes).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
        (m.name, m.tokenizer_sha256)
    } else if crate::pricing::retrieval::is_rerank_manifest(&bytes) {
        let m = crate::pricing::retrieval::RerankManifest::parse(&bytes).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
        (m.name, m.tokenizer_sha256)
    } else {
        let m = crate::pricing::Manifest::parse(&bytes).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
        (m.name, m.tokenizer_sha256)
    };
    let manifest_str = std::str::from_utf8(&bytes).map_err(|_| "manifest must be utf-8")?;
    let c = connect(conn)?;
    let info = c.call("GET", "/v1/info", b"")?.json()?;
    let known_tok = info["models"]
        .as_array()
        .is_some_and(|a| a.iter().any(|m| m["tokenizer_sha256"].as_str() == Some(tok_sha.as_str())));
    let mut body = json!({ "manifest": manifest_str });
    let tok_path = tokenizer_path.map(Path::to_path_buf).or_else(|| {
        let p = manifest_path.parent()?.join("tokenizer.json");
        p.exists().then_some(p)
    });
    if !known_tok {
        let tp = tok_path.ok_or_else(|| format!("tokenizer.json is required for {} (gateway does not have tokenizer_sha256 {})", name_preview, tok_sha))?;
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
                let transient = e.contains("503")
                    || e.contains("502")
                    || e.contains("504")
                    || e.contains("429")
                    || e.contains("408")
                    || e.contains("busy")
                    || e.contains("timed out")
                    || e.contains("timeout")
                    || e.contains("connection");
                if !transient {
                    sh.failed.lock().unwrap_or_else(|e| e.into_inner()).insert(job);
                }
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
            min_budget: amt(100),
            max_budget: amt(1_000),
            max_bond_ratio_permille: 200,
            max_bond_total: amt(500),
            min_challenge_blocks: 5,
            max_challenge_blocks: DEFAULT_MAX_CHALLENGE_BLOCKS,
            min_dispute_deposit: Amount::ZERO,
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
        let picked = best_receipt(&conn, &chain, &order, &e, Amount::ZERO).unwrap().unwrap();
        assert_eq!((picked.seq, picked.cumulative), (1, amt(500)));
        // Even if a lower-cumulative receipt (100) was settled/closing, cumulative=500 (seq=1) still wins.
        let picked2 = best_receipt(&conn, &chain, &order, &e, amt(100)).unwrap().unwrap();
        assert_eq!((picked2.seq, picked2.cumulative), (1, amt(500)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
