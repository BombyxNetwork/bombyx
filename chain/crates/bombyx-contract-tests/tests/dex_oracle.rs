#![allow(clippy::unwrap_used)]

use bombyx_contract_test::{
    Error, InvariantConfig, assert_ok, assert_ok_traced, assert_revert, assert_revert_with, events, invariant_with,
};
use bombyx_contract_tests::{Address, Hash32, Ix, Sandbox, call, example, min_balance, pda_of, r, user, w};

const MINT_LEN: usize = 42;
const ACCT_LEN: usize = 77;
const POOL_LEN: usize = 1 + 32 * 5 + 8 * 4; // tag + 5 IDs + 4 u64 = 193
const LP_LEN: usize = 1 + 32 * 2 + 8; // tag + pool + owner + shares = 73
const FEED_LEN: usize = 1 + 32 + 8 * 5 + 2; // tag + admin + 5 u64 + 2 u8 = 75
const MIN_LIQ: u64 = 1_000;

struct DexEnv {
    sb: Sandbox,
    brc1: Hash32,
    dex: Hash32,
    pool: Hash32,
    vault_a: Hash32,
    vault_b: Hash32,
    users: [Address; 3],
    tok_a: [Hash32; 3],
    tok_b: [Hash32; 3],
    lp: [Hash32; 3],
}

impl DexEnv {
    fn new(fee_bps: u64) -> Self {
        let mut sb = Sandbox::with_system_programs();
        let brc1 = bombyx_vm::system_program_id("brc1");
        let dex = sb.deploy(&example("dex")).unwrap();
        sb.label(dex, "dex");

        let admin = user(9);
        let m1 = pda_of(&brc1, &[b"mint", admin.0.as_bytes(), b"TKA"]);
        let m2 = pda_of(&brc1, &[b"mint", admin.0.as_bytes(), b"TKB"]);
        assert_ok(&sb.call(&call(brc1, vec![w(m1)], Ix::op(0).short(b"TKA").id(&admin.0).u8(6).0, Some((0, min_balance(MINT_LEN)))), &[admin]));
        assert_ok(&sb.call(&call(brc1, vec![w(m2)], Ix::op(0).short(b"TKB").id(&admin.0).u8(6).0, Some((0, min_balance(MINT_LEN)))), &[admin]));
        let (mint_a, mint_b) = if m1.0 < m2.0 { (m1, m2) } else { (m2, m1) };

        let pool = pda_of(&dex, &[b"pool", mint_a.as_bytes(), mint_b.as_bytes()]);
        let auth = pda_of(&dex, &[b"auth", pool.as_bytes()]);
        let vault_a = pda_of(&brc1, &[b"acct", mint_a.as_bytes(), auth.as_bytes()]);
        let vault_b = pda_of(&brc1, &[b"acct", mint_b.as_bytes(), auth.as_bytes()]);
        sb.label(pool, "dex.pool");
        sb.label(vault_a, "dex.vault_a");
        sb.label(vault_b, "dex.vault_b");

        // Open pool vaults owned by pool authority PDA.
        assert_ok(&sb.call(&call(brc1, vec![r(mint_a), w(vault_a)], Ix::op(1).id(&auth).0, Some((1, min_balance(ACCT_LEN)))), &[admin]));
        assert_ok(&sb.call(&call(brc1, vec![r(mint_b), w(vault_b)], Ix::op(1).id(&auth).0, Some((1, min_balance(ACCT_LEN)))), &[admin]));

        // Initialize pool (op 0).
        assert_ok(&sb.call(
            &call(
                dex,
                vec![w(pool), r(mint_a), r(mint_b), r(vault_a), r(vault_b), r(brc1)],
                Ix::op(0).u64(fee_bps).0,
                Some((0, min_balance(POOL_LEN))),
            ),
            &[admin],
        ));

        let users = [user(1), user(2), user(3)];
        let mut tok_a = [Hash32::ZERO; 3];
        let mut tok_b = [Hash32::ZERO; 3];
        let mut lp = [Hash32::ZERO; 3];
        for i in 0..3 {
            let u = users[i];
            tok_a[i] = pda_of(&brc1, &[b"acct", mint_a.as_bytes(), u.0.as_bytes()]);
            tok_b[i] = pda_of(&brc1, &[b"acct", mint_b.as_bytes(), u.0.as_bytes()]);
            lp[i] = pda_of(&dex, &[b"lp", pool.as_bytes(), u.0.as_bytes()]);
            assert_ok(&sb.call(&call(brc1, vec![r(mint_a), w(tok_a[i])], Ix::op(1).id(&u.0).0, Some((1, min_balance(ACCT_LEN)))), &[admin]));
            assert_ok(&sb.call(&call(brc1, vec![r(mint_b), w(tok_b[i])], Ix::op(1).id(&u.0).0, Some((1, min_balance(ACCT_LEN)))), &[admin]));
            assert_ok(&sb.call(&call(brc1, vec![w(mint_a), w(tok_a[i])], Ix::op(2).u64(50_000_000).0, None), &[admin]));
            assert_ok(&sb.call(&call(brc1, vec![w(mint_b), w(tok_b[i])], Ix::op(2).u64(50_000_000).0, None), &[admin]));
        }
        Self { sb, brc1, dex, pool, vault_a, vault_b, users, tok_a, tok_b, lp }
    }

    fn tok_bal(&self, acct: &Hash32) -> u64 {
        u64::from_le_bytes(self.sb.account(acct).unwrap().data[65..73].try_into().unwrap())
    }

    fn pool_stats(&self) -> (u64, u64, u64) {
        let d = &self.sb.account(&self.pool).unwrap().data;
        let ra = u64::from_le_bytes(d[169..177].try_into().unwrap());
        let rb = u64::from_le_bytes(d[177..185].try_into().unwrap());
        let total = u64::from_le_bytes(d[185..193].try_into().unwrap());
        (ra, rb, total)
    }

    fn lp_shares(&self, idx: usize) -> u64 {
        self.sb
            .account(&self.lp[idx])
            .map_or(0, |a| u64::from_le_bytes(a.data[65..73].try_into().unwrap()))
    }

    fn add_liq(&mut self, who: usize, amt_a: u64, amt_b: u64, min_lp: u64) -> bombyx_contract_test::Report {
        let dep = self.sb.account(&self.lp[who]).is_none().then_some((1u8, min_balance(LP_LEN)));
        self.sb.call(
            &call(
                self.dex,
                vec![
                    w(self.pool),
                    w(self.lp[who]),
                    r(self.users[who].0),
                    w(self.tok_a[who]),
                    w(self.tok_b[who]),
                    w(self.vault_a),
                    w(self.vault_b),
                    r(self.brc1),
                ],
                Ix::op(1).u64(amt_a).u64(amt_b).u64(min_lp).0,
                dep,
            ),
            &[self.users[who]],
        )
    }

    fn swap(&mut self, who: usize, a_to_b: bool, amt_in: u64, min_out: u64) -> bombyx_contract_test::Report {
        self.sb.call(
            &call(
                self.dex,
                vec![
                    w(self.pool),
                    r(self.users[who].0),
                    w(self.tok_a[who]),
                    w(self.tok_b[who]),
                    w(self.vault_a),
                    w(self.vault_b),
                    r(self.brc1),
                ],
                Ix::op(2).bool(a_to_b).u64(amt_in).u64(min_out).0,
                None,
            ),
            &[self.users[who]],
        )
    }

    fn remove_liq(&mut self, who: usize, burn: u64, min_a: u64, min_b: u64) -> bombyx_contract_test::Report {
        self.sb.call(
            &call(
                self.dex,
                vec![
                    w(self.pool),
                    w(self.lp[who]),
                    r(self.users[who].0),
                    w(self.tok_a[who]),
                    w(self.tok_b[who]),
                    w(self.vault_a),
                    w(self.vault_b),
                    r(self.brc1),
                ],
                Ix::op(3).u64(burn).u64(min_a).u64(min_b).0,
                None,
            ),
            &[self.users[who]],
        )
    }
}

#[test]
fn dex_cpmm_lifecycle_slippage_and_security_guards() {
    let mut env = DexEnv::new(30); // 0.30% fee

    // Inflation attack with tiny deposit (sqrt(500*500) <= MIN_LIQ) is rejected.
    assert_revert_with(&env.add_liq(0, 500, 500, 1), Error::custom(3));

    // Initial liquidity: 1_000_000 A + 1_000_000 B -> total_lp = 1_000_000, user0 gets 999_000.
    let add0 = env.add_liq(0, 1_000_000, 1_000_000, 999_000);
    assert_ok(&add0);
    assert_eq!(env.pool_stats(), (1_000_000, 1_000_000, 1_000_000));
    assert_eq!(env.lp_shares(0), 1_000_000 - MIN_LIQ);

    // Slippage check: demanding 100_000 out for 100_000 in fails with DexErr::Slippage (102).
    assert_revert_with(&env.swap(1, true, 100_000, 100_000), Error::custom(2));

    // Valid swap A -> B with trace enabled: k strictly grows due to 0.30% fee!
    let k_before = 1_000_000u128 * 1_000_000u128;
    env.sb.set_verbosity(4);
    let sw = env.swap(1, true, 100_000, 90_000);
    assert_ok_traced(&env.sb, &sw);
    assert_eq!(events(&sw, "swap").len(), 1);
    let (ra, rb, _) = env.pool_stats();
    assert!(u128::from(ra) * u128::from(rb) > k_before, "CPMM swap with fee must strictly grow k");
    assert_eq!((env.tok_bal(&env.vault_a), env.tok_bal(&env.vault_b)), (ra, rb));

    // Remove half of user0's LP position cleanly.
    env.sb.set_verbosity(0);
    let rem = env.remove_liq(0, 400_000, 1, 1);
    assert_ok(&rem);
    let (ra2, rb2, total2) = env.pool_stats();
    assert_eq!(total2, 600_000);
    assert_eq!((env.tok_bal(&env.vault_a), env.tok_bal(&env.vault_b)), (ra2, rb2));
}

#[test]
fn dex_stateful_invariant_vault_solvency_lp_conservation_and_k_monotonicity() {
    #[derive(Clone, Debug)]
    enum Action {
        Add { who: usize, a: u64, b: u64 },
        Swap { who: usize, a_to_b: bool, amount: u64 },
        Remove { who: usize, burn: u64 },
    }

    let setup = || {
        let mut e = DexEnv::new(30);
        assert_ok(&e.add_liq(0, 2_000_000, 2_000_000, 1));
        (e, true) // (env, last_swap_k_ok)
    };

    invariant_with(
        "dex_cpmm_invariants",
        InvariantConfig { runs: 10, depth: 20, seed: 0xDE_CAFE },
        setup,
        |rng, (e, _)| match rng.usize(4) {
            0 => Action::Add { who: rng.usize(3), a: rng.range(10_000..500_000), b: rng.range(10_000..500_000) },
            1 | 2 => Action::Swap { who: rng.usize(3), a_to_b: rng.bool(), amount: rng.range(1_000..250_000) },
            _ => {
                let who = rng.usize(3);
                let s = e.lp_shares(who);
                let burn = if s == 0 { 1 } else { rng.range(1..s + 1) };
                Action::Remove { who, burn }
            }
        },
        |(e, k_ok), act| match *act {
            Action::Add { who, a, b } => {
                let _ = e.add_liq(who, a, b, 1);
            }
            Action::Swap { who, a_to_b, amount } => {
                let (ra0, rb0, _) = e.pool_stats();
                let k0 = u128::from(ra0) * u128::from(rb0);
                let rep = e.swap(who, a_to_b, amount, 1);
                if rep.ok() {
                    let (ra1, rb1, _) = e.pool_stats();
                    let k1 = u128::from(ra1) * u128::from(rb1);
                    if k1 < k0 {
                        *k_ok = false;
                    }
                }
            }
            Action::Remove { who, burn } => {
                let _ = e.remove_liq(who, burn, 0, 0);
            }
        },
        |(e, k_ok)| {
            if !*k_ok {
                return Err("constant product k decreased after swap".into());
            }
            let (ra, rb, total_lp) = e.pool_stats();
            let (va, vb) = (e.tok_bal(&e.vault_a), e.tok_bal(&e.vault_b));
            if va != ra || vb != rb {
                return Err(format!("vault/reserve mismatch: vaults=({va},{vb}) reserves=({ra},{rb})"));
            }
            let lp_sum = e.lp_shares(0) + e.lp_shares(1) + e.lp_shares(2) + MIN_LIQ;
            if lp_sum != total_lp {
                return Err(format!("LP conservation broken: sum+min={lp_sum} != total={total_lp}"));
            }
            Ok(())
        },
    );
}

#[test]
fn oracle_threshold_quorum_staleness_and_warp_cheatcodes() {
    let mut sb = Sandbox::new();
    let prog = sb.deploy(&example("oracle")).unwrap();
    let admin = user(1);
    let r1 = user(2);
    let r2 = user(3);
    let r3 = user(4);
    let feed_id = 1u64;
    let feed = pda_of(&prog, &[b"feed", admin.0.as_bytes(), &feed_id.to_le_bytes()]);
    sb.warp(1_800_000_000);

    // Init 2-of-3 feed with 8 decimals and 300s staleness window.
    assert_ok(&sb.call(
        &call(prog, vec![w(feed), r(admin.0)], Ix::op(0).u64(feed_id).u8(8).u64(300).u8(2).0, Some((0, min_balance(FEED_LEN + 3 * 32)))),
        &[admin],
    ));
    // Reading before first round fails with OracleErr::StalePrice (106).
    assert_revert_with(&sb.call(&call(prog, vec![r(feed)], Ix::op(3).0, None), &[admin]), Error::custom(6));

    // Register 3 reporters (rejects duplicate & non-admin).
    assert_revert_with(&sb.call(&call(prog, vec![w(feed)], Ix::op(1).id(&r1.0).0, None), &[r1]), Error::custom(0));
    for r_addr in [r1, r2, r3] {
        assert_ok(&sb.call(&call(prog, vec![w(feed)], Ix::op(1).id(&r_addr.0).0, None), &[admin]));
    }
    assert_revert_with(&sb.call(&call(prog, vec![w(feed)], Ix::op(1).id(&r1.0).0, None), &[admin]), Error::custom(3));

    // 1-of-3 signer fails quorum (OracleErr::InsufficientQuorum = 104).
    assert_revert_with(&sb.call(&call(prog, vec![w(feed)], Ix::op(2).u64(250_000_000).0, None), &[r1]), Error::custom(4));

    // 2-of-3 signers succeed and emit PriceEvent.
    let sub = sb.call(&call(prog, vec![w(feed)], Ix::op(2).u64(250_000_000).0, None), &[r1, r3]);
    assert_ok(&sub);
    assert_eq!(events(&sub, "price").len(), 1);

    // read_price succeeds within 300s and returns [price:8 | updated_at:8 | decimals:1].
    sb.skip_time(299);
    let fresh = sb.call(&call(prog, vec![r(feed)], Ix::op(3).0, None), &[admin]);
    assert_ok(&fresh);
    assert_eq!(fresh.return_data.len(), 17);
    assert_eq!(u64::from_le_bytes(fresh.return_data[0..8].try_into().unwrap()), 250_000_000);
    assert_eq!(u64::from_le_bytes(fresh.return_data[8..16].try_into().unwrap()), 1_800_000_000);
    assert_eq!(fresh.return_data[16], 8);

    // Advancing past 300s triggers OracleErr::StalePrice (106).
    sb.skip_time(2);
    assert_revert_with(&sb.call(&call(prog, vec![r(feed)], Ix::op(3).0, None), &[admin]), Error::custom(6));
    assert_revert(&sb.call(&call(prog, vec![w(feed)], Ix::op(2).u64(0).0, None), &[r1, r2]));
}
