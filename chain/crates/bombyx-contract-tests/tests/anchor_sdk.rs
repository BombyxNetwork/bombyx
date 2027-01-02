#![allow(clippy::unwrap_used)]

use bombyx_contract_test::{Error, assert_ok, assert_ok_traced, assert_revert, assert_revert_with, events};
use bombyx_contract_tests::{Hash32, Ix, Sandbox, call, example, min_balance, pda_of, r, user, w};

const VAULT_LEN: usize = 1 + 32 + 8 + 8 + 8; // tag + owner + vault_id + total + fee_bps = 57
const MINT_LEN: usize = 42;
const ACCT_LEN: usize = 77;

#[test]
fn anchor_sdk_init_init_if_needed_realloc_close_and_std_cpi() {
    let mut sb = Sandbox::with_system_programs();
    let prog = sb.deploy(&example("anchor_vault")).unwrap();
    let brc1 = bombyx_vm::system_program_id("brc1");
    sb.label(prog, "anchor_vault");

    let alice = user(1);
    let bob = user(2);
    let v1_id: u64 = 42;
    let v1 = pda_of(&prog, &[b"vault", alice.0.as_bytes(), &v1_id.to_le_bytes()]);
    sb.label(v1, "alice.vault42");

    // 1. open_vault (op 0): #[instruction(vault_id, fee_bps)] + #[account(init, seeds = [...], constraint = fee_bps < 10_000)] + Signer
    // Invalid fee_bps >= 10_000 fails with VaultErr::BadFee (Error::custom(0) == 100).
    let bad_fee = sb.call(
        &call(prog, vec![w(v1), r(alice.0)], Ix::op(0).u64(v1_id).u64(10_000).0, Some((0, min_balance(VAULT_LEN)))),
        &[alice],
    );
    assert_revert_with(&bad_fee, Error::custom(0));

    // Missing signer fails with Error::MISSING_SIGNER (enforced automatically by `Signer`).
    let no_sig = sb.call(
        &call(prog, vec![w(v1), r(alice.0)], Ix::op(0).u64(v1_id).u64(250).0, Some((0, min_balance(VAULT_LEN)))),
        &[bob],
    );
    assert_revert_with(&no_sig, Error::MISSING_SIGNER);

    // Valid open_vault succeeds and persists state automatically via Drop.
    let open_rep = sb.call(
        &call(prog, vec![w(v1), r(alice.0)], Ix::op(0).u64(v1_id).u64(250).0, Some((0, min_balance(VAULT_LEN)))),
        &[alice],
    );
    assert_ok(&open_rep);
    let acc1 = sb.account(&v1).unwrap();
    assert_eq!(acc1.data.len(), VAULT_LEN);
    assert_eq!(acc1.data[0], b'A');
    assert_eq!(&acc1.data[1..33], alice.0.as_bytes());
    assert_eq!(u64::from_le_bytes(acc1.data[33..41].try_into().unwrap()), v1_id);
    assert_eq!(u64::from_le_bytes(acc1.data[49..57].try_into().unwrap()), 250);

    // Second open_vault on same PDA fails (init rejects already-existing PDA).
    assert_revert(&sb.call(
        &call(prog, vec![w(v1), r(alice.0)], Ix::op(0).u64(v1_id).u64(250).0, Some((0, min_balance(VAULT_LEN)))),
        &[alice],
    ));

    // 2. record_or_init (op 1): init_if_needed creates a brand-new PDA v2 AND appends to TrailingSlice<u64>!
    let v2_id: u64 = 99;
    let v2 = pda_of(&prog, &[b"vault", alice.0.as_bytes(), &v2_id.to_le_bytes()]);
    let rec1 = sb.call(
        &call(
            prog,
            vec![w(v2), r(alice.0)],
            Ix::op(1).u64(v2_id).u64(10_000).0,
            Some((0, min_balance(VAULT_LEN + 24))),
        ),
        &[alice],
    );
    assert_ok(&rec1);
    assert_eq!(events(&rec1, "entry").len(), 1);
    // 1.00% fee on 10_000 -> fee=100, net=9900; trailing slice has 1 u64 element (9900).
    let d2 = &sb.account(&v2).unwrap().data;
    assert_eq!(d2.len(), VAULT_LEN + 8);
    assert_eq!(u64::from_le_bytes(d2[41..49].try_into().unwrap()), 9_900);
    assert_eq!(u64::from_le_bytes(d2[VAULT_LEN..VAULT_LEN + 8].try_into().unwrap()), 9_900);

    // Calling record_or_init a SECOND time on v2 loads existing account via init_if_needed and pushes entry #2!
    let rec2 = sb.call(
        &call(prog, vec![w(v2), r(alice.0)], Ix::op(1).u64(v2_id).u64(20_000).0, None),
        &[alice],
    );
    assert_ok(&rec2);
    let d2 = &sb.account(&v2).unwrap().data;
    assert_eq!(d2.len(), VAULT_LEN + 16);
    assert_eq!(u64::from_le_bytes(d2[41..49].try_into().unwrap()), 29_700);
    assert_eq!(u64::from_le_bytes(d2[VAULT_LEN + 8..VAULT_LEN + 16].try_into().unwrap()), 19_800);

    // 3. grow_slots (op 2): #[account(realloc = ...)] grows trailing storage and writes last slot = 777.
    let grow = sb.call(
        &call(prog, vec![w(v2)], Ix::op(2).u64(5).0, Some((0, 32_000))),
        &[alice],
    );
    assert_ok(&grow);
    let d2 = &sb.account(&v2).unwrap().data;
    assert_eq!(d2.len(), VAULT_LEN + 40);
    assert_eq!(u64::from_le_bytes(d2[VAULT_LEN + 32..VAULT_LEN + 40].try_into().unwrap()), 777);

    // 4. close_to_wallet (op 3): #[account(close_withdraw = self.vault.owner)] automatically withdraws & deletes v1!
    let v1_bal = sb.balance(&v1);
    assert_revert_with(&sb.call(&call(prog, vec![w(v1)], Ix::op(3).0, None), &[bob]), Error::custom(2));
    let closed1 = sb.call(&call(prog, vec![w(v1)], Ix::op(3).0, None), &[alice]);
    assert_ok(&closed1);
    assert!(sb.account(&v1).is_none(), "close_withdraw must delete the closed account");
    assert_eq!(closed1.appended, vec![(alice, v1_bal)]);

    // 5. close_to_account (op 4): #[account(close = receiver)] transfers v2's full balance to receiver & deletes v2!
    let receiver = Hash32([0x55; 32]);
    sb.deal(receiver, min_balance(0));
    let before_recv = sb.balance(&receiver);
    let v2_bal = sb.balance(&v2);
    let closed2 = sb.call(&call(prog, vec![w(v2), w(receiver)], Ix::op(4).0, None), &[alice]);
    assert_ok(&closed2);
    assert!(sb.account(&v2).is_none(), "close = receiver must delete the closed account");
    assert_eq!(sb.balance(&receiver), before_recv + v2_bal);

    // 6. forward_token (op 5): MaybeAccount<LedgerVault> (uninitialized -> returns [0]) + Program + std_cpi::brc1::transfer!
    let mint = pda_of(&brc1, &[b"mint", alice.0.as_bytes(), b"demo"]);
    assert_ok(&sb.call(
        &call(brc1, vec![w(mint)], Ix::op(0).short(b"demo").id(&alice.0).u8(6).0, Some((0, min_balance(MINT_LEN)))),
        &[alice],
    ));
    let a_tok = pda_of(&brc1, &[b"acct", mint.as_bytes(), alice.0.as_bytes()]);
    let b_tok = pda_of(&brc1, &[b"acct", mint.as_bytes(), bob.0.as_bytes()]);
    assert_ok(&sb.call(&call(brc1, vec![r(mint), w(a_tok)], Ix::op(1).id(&alice.0).0, Some((1, min_balance(ACCT_LEN)))), &[alice]));
    assert_ok(&sb.call(&call(brc1, vec![r(mint), w(b_tok)], Ix::op(1).id(&bob.0).0, Some((1, min_balance(ACCT_LEN)))), &[bob]));
    assert_ok(&sb.call(&call(brc1, vec![w(mint), w(a_tok)], Ix::op(2).u64(5_000).0, None), &[alice]));

    // Passing a non-executable account as `token_prog: Program` is rejected automatically!
    assert_revert(&sb.call(
        &call(prog, vec![r(v1), r(receiver), w(a_tok), w(b_tok)], Ix::op(5).u64(1_200).0, None),
        &[alice],
    ));

    sb.set_verbosity(4);
    let fwd = sb.call(
        &call(prog, vec![r(v1), r(brc1), w(a_tok), w(b_tok)], Ix::op(5).u64(1_200).0, None),
        &[alice],
    );
    assert_ok_traced(&sb, &fwd);
    assert_eq!(fwd.return_data, vec![0], "closed v1 must load as MaybeAccount = None");
    let b_bal = u64::from_le_bytes(sb.account(&b_tok).unwrap().data[65..73].try_into().unwrap());
    assert_eq!(b_bal, 1_200, "std_cpi::brc1::transfer must move 1200 tokens");
}
