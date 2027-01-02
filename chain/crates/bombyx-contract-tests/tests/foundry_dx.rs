#![allow(clippy::unwrap_used)]

use bombyx_contract_test::{
    FuzzConfig, InvariantConfig, assert_ok, assert_ok_traced, assert_revert, fuzz_with, invariant_with,
};
use bombyx_contract_tests::{Address, Hash32, Ix, Sandbox, call, min_balance, pda_of, r, standard, user, w};

const VAULT_LEN: usize = 17;
const MINT_LEN: usize = 42;
const ACCT_LEN: usize = 77;
const META_LEN: usize = 310;

struct WrappedEnv {
    sb: Sandbox,
    brc1: Hash32,
    wbomx: Hash32,
    vault: Hash32,
    mint: Hash32,
    users: [Address; 3],
    accts: [Hash32; 3],
}

impl WrappedEnv {
    fn new() -> Self {
        let mut sb = Sandbox::with_system_programs();
        let brc1 = bombyx_vm::system_program_id("brc1");
        let wbomx = bombyx_vm::system_program_id("wbomx");
        let vault = pda_of(&wbomx, &[b"vault"]);
        let auth = pda_of(&wbomx, &[b"auth"]);
        let mint = pda_of(&brc1, &[b"mint", auth.as_bytes(), b"wbomx"]);
        let meta = pda_of(&brc1, &[b"meta", mint.as_bytes()]);
        sb.label(vault, "wbomx.vault");
        sb.label(mint, "wbomx.mint");

        let dep = min_balance(VAULT_LEN) + min_balance(MINT_LEN) + min_balance(META_LEN);
        assert_ok(&sb.call(&call(wbomx, vec![w(vault), w(mint), w(meta), r(brc1)], vec![0], Some((0, dep))), &[user(9)]));

        let users = [user(1), user(2), user(3)];
        let mut accts = [Hash32::ZERO; 3];
        for (i, u) in users.iter().enumerate() {
            let id = pda_of(&brc1, &[b"acct", mint.as_bytes(), u.0.as_bytes()]);
            assert_ok(&sb.call(
                &call(brc1, vec![r(mint), w(id)], Ix::op(1).id(&u.0).0, Some((1, min_balance(ACCT_LEN)))),
                &[user(9)],
            ));
            sb.label(id, format!("user{i}.wbomx"));
            accts[i] = id;
        }
        Self { sb, brc1, wbomx, vault, mint, users, accts }
    }

    fn amount(&self, idx: usize) -> u64 {
        u64::from_le_bytes(self.sb.account(&self.accts[idx]).unwrap().data[65..73].try_into().unwrap())
    }

    fn supply(&self) -> u64 {
        u64::from_le_bytes(self.sb.account(&self.mint).unwrap().data[33..41].try_into().unwrap())
    }
}

#[test]
fn vm_trace_captures_nested_cpi_logs_and_account_diffs() {
    let mut env = WrappedEnv::new();
    let snap = env.sb.snapshot();

    // Run without tracing first, then revert and run with verbosity=4 to prove bit-for-bit identical gas & state.
    let body = call(
        env.wbomx,
        vec![w(env.vault), w(env.mint), w(env.accts[0]), r(env.brc1)],
        Ix::op(1).u64(5_000).0,
        Some((0, 5_000)),
    );
    let rep_plain = env.sb.call(&body, &[env.users[0]]);
    assert_ok(&rep_plain);
    assert!(env.sb.last_trace().is_none());

    env.sb.revert(snap);
    env.sb.set_verbosity(4);
    let rep_traced = env.sb.call(&body, &[env.users[0]]);
    assert_ok_traced(&env.sb, &rep_traced);
    assert_eq!(rep_traced.gas_used, rep_plain.gas_used, "tracing must never change gas accounting");
    assert_eq!(rep_traced.logs, rep_plain.logs);

    let trace = env.sb.last_trace().expect("trace captured at verbosity=4");
    let root = trace.root.as_ref().expect("root frame");
    assert_eq!(root.program, env.wbomx);
    assert_eq!(root.children.len(), 1, "wbomx::wrap must record 1 nested CPI into brc1");
    assert_eq!(root.children[0].program, env.brc1);
    assert!(root.children[0].gas_used > 0);
    assert!(trace.diffs.iter().any(|d| d.id == env.vault && d.after_balance > d.before_balance));
    assert!(trace.diffs.iter().any(|d| d.id == env.accts[0] && d.data_changed));

    let rendered = env.sb.format_last_trace(4);
    assert!(rendered.contains("wbomx("), "expected labeled parent program:\n{rendered}");
    assert!(rendered.contains("└─ ") && rendered.contains("brc1("), "expected nested CPI tree:\n{rendered}");
    assert!(rendered.contains("State diffs:") && rendered.contains("wbomx.vault"), "expected state diffs:\n{rendered}");
}

#[test]
fn sandbox_cheatcodes_warp_roll_deal_prank_etch_and_snapshot() {
    let mut env = WrappedEnv::new();
    env.sb.warp(1_700_000_000);
    env.sb.skip_time(120);
    env.sb.roll(500);
    env.sb.roll_mining(42);
    assert_eq!((env.sb.env.time, env.sb.env.height, env.sb.env.mining_height), (1_700_000_120, 500, 42));

    // deal + balance + delete_account
    let temp_id = Hash32([0x99; 32]);
    env.sb.deal(temp_id, 123_456);
    assert_eq!(env.sb.balance(&temp_id), 123_456);
    assert!(env.sb.delete_account(&temp_id).is_some());
    assert_eq!(env.sb.balance(&temp_id), 0);

    // Wrap 10_000 into user 0's account, then snapshot.
    assert_ok(&env.sb.call(
        &call(env.wbomx, vec![w(env.vault), w(env.mint), w(env.accts[0]), r(env.brc1)], Ix::op(1).u64(10_000).0, Some((0, 10_000))),
        &[user(9)],
    ));
    let snap = env.sb.snapshot();

    // Unwrap without signer fails; with one-shot prank(users[0]) succeeds; next call without prank fails again.
    let unwrap_ix = call(
        env.wbomx,
        vec![w(env.vault), w(env.mint), w(env.accts[0]), r(env.brc1)],
        Ix::op(2).u64(2_000).id(&env.users[0].0).0,
        None,
    );
    assert_revert(&env.sb.call(&unwrap_ix, &[env.users[1]]));

    env.sb.prank(env.users[0]);
    assert_ok(&env.sb.call(&unwrap_ix, &[env.users[1]]));
    assert_eq!(env.amount(0), 8_000);

    // One-shot prank expired: calling again as users[1] reverts.
    assert_revert(&env.sb.call(&unwrap_ix, &[env.users[1]]));

    // Persistent start_prank / stop_prank works across multiple calls.
    env.sb.start_prank(env.users[0]);
    assert_ok(&env.sb.call(&unwrap_ix, &[env.users[2]]));
    assert_ok(&env.sb.call(&unwrap_ix, &[env.users[2]]));
    assert_eq!(env.amount(0), 4_000);
    env.sb.stop_prank();
    assert_revert(&env.sb.call(&unwrap_ix, &[env.users[2]]));

    // Snapshot revert restores balances, supply, and env cleanly.
    env.sb.warp(9_999_999_999);
    env.sb.revert(snap);
    assert_eq!(env.amount(0), 10_000);
    assert_eq!(env.supply(), 10_000);
    assert_eq!(env.sb.env.time, 1_700_000_120);

    // etch replaces program bytecode in-place.
    let custom = Hash32([0x77; 32]);
    env.sb.etch(custom, &standard("wbomx")).unwrap();
    assert!(env.sb.account(&custom).is_some_and(|a| a.executable));
}

#[test]
fn fuzz_and_stateful_invariant_on_wbomx_vault_conservation() {
    // 1. Stateless fuzz: wrap then unwrap arbitrary amounts preserves exact accounting.
    let base = WrappedEnv::new();
    let base_snap = base.sb.snapshot();
    let (brc1, wbomx, vault, mint, u0, a0) = (base.brc1, base.wbomx, base.vault, base.mint, base.users[0], base.accts[0]);
    let mut sb = base.sb;

    fuzz_with("wbomx_wrap_unwrap_roundtrip", FuzzConfig { runs: 24, seed: 0xB0B_CAFE }, |rng| {
        sb.revert(base_snap.clone());
        let amt = rng.range(1..10_000_000);
        let unwrap_amt = rng.range(1..amt + 1);
        assert_ok(&sb.call(
            &call(wbomx, vec![w(vault), w(mint), w(a0), r(brc1)], Ix::op(1).u64(amt).0, Some((0, amt))),
            &[u0],
        ));
        let rep = sb.call(
            &call(wbomx, vec![w(vault), w(mint), w(a0), r(brc1)], Ix::op(2).u64(unwrap_amt).id(&u0.0).0, None),
            &[u0],
        );
        assert_ok(&rep);
        assert_eq!(rep.appended, vec![(u0, unwrap_amt)]);
        let remaining = u64::from_le_bytes(sb.account(&a0).unwrap().data[65..73].try_into().unwrap());
        assert_eq!(remaining, amt - unwrap_amt);
    });

    // 2. Stateful invariant: random sequences of Wrap, Transfer, Unwrap across 3 users must ALWAYS conserve
    //    (a) sum(user balances) == total_supply, and (b) vault.balance == min_balance(VAULT_LEN) + total_supply.
    #[derive(Clone, Debug)]
    enum Action {
        Wrap { who: usize, amount: u64 },
        Transfer { from: usize, to: usize, amount: u64 },
        Unwrap { who: usize, amount: u64 },
    }

    invariant_with(
        "wbomx_vault_conservation",
        InvariantConfig { runs: 12, depth: 20, seed: 0xDEAD_BEEF },
        WrappedEnv::new,
        |rng, env| match rng.usize(3) {
            0 => Action::Wrap { who: rng.usize(3), amount: rng.range(1..500_000) },
            1 => {
                let from = rng.usize(3);
                let to = (from + 1 + rng.usize(2)) % 3;
                let bal = env.amount(from);
                let amount = if bal == 0 { 1 } else { rng.range(1..bal + 1) };
                Action::Transfer { from, to, amount }
            }
            _ => {
                let who = rng.usize(3);
                let bal = env.amount(who);
                let amount = if bal == 0 { 1 } else { rng.range(1..bal + 1) };
                Action::Unwrap { who, amount }
            }
        },
        |env, action| match *action {
            Action::Wrap { who, amount } => {
                let _ = env.sb.call(
                    &call(env.wbomx, vec![w(env.vault), w(env.mint), w(env.accts[who]), r(env.brc1)], Ix::op(1).u64(amount).0, Some((0, amount))),
                    &[env.users[who]],
                );
            }
            Action::Transfer { from, to, amount } => {
                // brc1 op=3: transfer(amount) with [from(w), to(w)]
                let _ = env.sb.call(
                    &call(env.brc1, vec![w(env.accts[from]), w(env.accts[to])], Ix::op(3).u64(amount).0, None),
                    &[env.users[from]],
                );
            }
            Action::Unwrap { who, amount } => {
                let _ = env.sb.call(
                    &call(env.wbomx, vec![w(env.vault), w(env.mint), w(env.accts[who]), r(env.brc1)], Ix::op(2).u64(amount).id(&env.users[who].0).0, None),
                    &[env.users[who]],
                );
            }
        },
        |env| {
            let supply = env.supply();
            let sum = env.amount(0) + env.amount(1) + env.amount(2);
            if sum != supply {
                return Err(format!("user sum {sum} != supply {supply}"));
            }
            let vault_bal = env.sb.balance(&env.vault);
            let want_bal = min_balance(VAULT_LEN) + supply;
            if vault_bal != want_bal {
                return Err(format!("vault balance {vault_bal} != expected {want_bal}"));
            }
            Ok(())
        },
    );
}

#[test]
fn invariant_shrinker_reduces_counterexample_to_minimal_steps() {
    #[derive(Clone, Debug)]
    enum Step {
        Noop,
        Inc,
        TriggerBug,
    }
    let res = std::panic::catch_unwind(|| {
        invariant_with(
            "shrink_demo",
            InvariantConfig { runs: 4, depth: 15, seed: 7 },
            || (0u32, false),
            |rng, _| match rng.usize(3) {
                0 => Step::Noop,
                1 => Step::Inc,
                _ => Step::TriggerBug,
            },
            |st, step| match step {
                Step::Noop => {}
                Step::Inc => st.0 += 1,
                Step::TriggerBug => {
                    if st.0 >= 1 {
                        st.1 = true;
                    }
                }
            },
            |st| if st.1 { Err("bug triggered".into()) } else { Ok(()) },
        );
    });
    let err = res.expect_err("expected invariant violation");
    let msg = err.downcast_ref::<String>().expect("string panic");
    // Minimal sequence to trigger the bug is exactly 2 steps: [Inc, TriggerBug].
    assert!(msg.contains("Minimal sequence (2 steps):"), "expected shrunk 2-step sequence, got:\n{msg}");
    assert!(msg.contains("Inc") && msg.contains("TriggerBug"));
}

#[test]
fn lazy_fork_loader_fetches_remote_programs_and_isolates_local_writes() {
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Build a "remote" state with initialized wbomx + brc1 + user0 account.
    let remote = WrappedEnv::new();
    let brc1 = remote.brc1;
    let wbomx = remote.wbomx;
    let vault = remote.vault;
    let mint = remote.mint;
    let u0 = remote.users[0];
    let a0 = remote.accts[0];
    let remote_accounts: Arc<std::collections::HashMap<Hash32, bombyx_vm::Account>> = Arc::new(
        [brc1, wbomx, vault, mint, a0]
            .into_iter()
            .map(|id| (id, remote.sb.account(&id).unwrap().clone()))
            .collect(),
    );
    let fetches = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));

    let mut forked = Sandbox::new();
    let map = Arc::clone(&remote_accounts);
    let f_cnt = Arc::clone(&fetches);
    let s_log = Arc::clone(&seen);
    forked.set_loader(move |id| {
        f_cnt.fetch_add(1, Ordering::Relaxed);
        s_log.lock().unwrap().push(*id);
        map.get(id).cloned()
    });

    // Execute a real CPI wrap on the empty forked Sandbox: all 4 accounts + brc1 are fetched lazily on demand!
    let rep = forked.call(
        &call(wbomx, vec![w(vault), w(mint), w(a0), r(brc1)], Ix::op(1).u64(4_000).0, Some((0, 4_000))),
        &[u0],
    );
    assert_ok(&rep);
    assert_eq!(fetches.load(Ordering::Relaxed), 5, "all 5 remote accounts fetched exactly once");
    assert_eq!(u64::from_le_bytes(forked.account(&a0).unwrap().data[65..73].try_into().unwrap()), 4_000);

    // Second call uses local cache (0 extra remote fetches!).
    let rep2 = forked.call(
        &call(wbomx, vec![w(vault), w(mint), w(a0), r(brc1)], Ix::op(1).u64(1_000).0, Some((0, 1_000))),
        &[u0],
    );
    assert_ok(&rep2);
    assert_eq!(fetches.load(Ordering::Relaxed), 5, "cached accounts must not refetch");
    assert_eq!(u64::from_le_bytes(forked.account(&a0).unwrap().data[65..73].try_into().unwrap()), 5_000);
    // Remote state remains completely untouched.
    assert_eq!(remote.amount(0), 0);
}
