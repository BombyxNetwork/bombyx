#![allow(clippy::unwrap_used)]

//! Foundry-style & adversarial security tests for BRC-721 NFT and Timelock Governor DAO contracts.

use bombyx_contract_test::{Error, assert_ok, assert_revert_with, events};
use bombyx_contract_tests::{Ix, Sandbox, call, example, min_balance, pda_of, r, user, w};

fn has_event(rep: &bombyx_chain::sandbox::Report, topic: &str) -> bool {
    !events(rep, topic).is_empty()
}

const COL_LEN: usize = 1 + 32 + 8 * 3 + 1 + 33 + 13; // 104
const NFT_LEN: usize = 1 + 32 + 8 + 32 + 32 + 129; // 234

const DAO_LEN: usize = 1 + 32 + 8 * 7; // 89
const MEM_LEN: usize = 1 + 32 + 32 + 8 + 1; // 74
const PROP_LEN: usize = 1 + 32 + 8 + 32 + 32 + 8 * 5 + 1; // 146
const VOTE_LEN: usize = 1 + 32 + 32 + 1 + 8; // 74

#[test]
fn brc721_lifecycle_delegation_clear_burn_and_security_guards() {
    let mut sb = Sandbox::new();
    let prog = sb.deploy(&example("brc721")).unwrap();
    sb.label(prog, "brc721");

    let admin = user(1);
    let alice = user(2);
    let bob = user(3);
    let charlie = user(4);
    let eve = user(5);

    let tag = b"bombyx-genesis";
    let col = pda_of(&prog, &[b"col", admin.0.as_bytes(), tag]);

    // 1. Init collection (op 0) with max_supply = 2.
    let rep = sb.call(
        &call(
            prog,
            vec![w(col), r(admin.0)],
            Ix::op(0).short(tag).short(b"Bombyx Pioneers").short(b"BXP").u64(2).0,
            Some((0, min_balance(COL_LEN))),
        ),
        &[admin],
    );
    assert_ok(&rep);

    // 2. Non-authority cannot mint (op 1).
    let nft0 = pda_of(&prog, &[b"nft", col.as_bytes(), &0u64.to_le_bytes()]);
    let uri0 = b"ipfs://QmGenesis0";
    let bad_mint = sb.call(
        &call(
            prog,
            vec![w(col), w(nft0)],
            Ix::op(1).u64(0).id(&alice.0).short(uri0).0,
            Some((1, min_balance(NFT_LEN))),
        ),
        &[eve],
    );
    assert_revert_with(&bad_mint, Error::custom(0)); // NotAuthority

    // 3. Authority mints token #0 to Alice.
    let rep = sb.call(
        &call(
            prog,
            vec![w(col), w(nft0)],
            Ix::op(1).u64(0).id(&alice.0).short(uri0).0,
            Some((1, min_balance(NFT_LEN))),
        ),
        &[admin],
    );
    assert_ok(&rep);
    assert!(has_event(&rep, "nftmint"));

    // 4. Alice approves Bob (op 2); Bob transfers token #0 to Charlie (op 3); old approval cleared!
    assert_ok(&sb.call(&call(prog, vec![w(nft0)], Ix::op(2).id(&bob.0).0, None), &[alice]));
    let xfer = sb.call(&call(prog, vec![w(nft0)], Ix::op(3).id(&charlie.0).0, None), &[bob]);
    assert_ok(&xfer);
    assert!(has_event(&xfer, "nftxfer"));

    // Bob MUST NOT be able to transfer Charlie's token anymore (stale approval prevented).
    let stale = sb.call(&call(prog, vec![w(nft0)], Ix::op(3).id(&eve.0).0, None), &[bob]);
    assert_revert_with(&stale, Error::custom(1)); // NotOwnerOrApproved

    // 5. Transfer to zero address rejected.
    let zero_xfer = sb.call(&call(prog, vec![w(nft0)], Ix::op(3).id(&bombyx_primitives::Hash32::ZERO).0, None), &[charlie]);
    assert_revert_with(&zero_xfer, Error::custom(4)); // ZeroAddress

    // 6. Charlie burns token #0 (op 4) and reclaims 100% rent via close_withdraw.
    let burn_rep = sb.call(&call(prog, vec![w(col), w(nft0)], Ix::op(4).0, None), &[charlie]);
    assert_ok(&burn_rep);
    assert!(has_event(&burn_rep, "nftburn"));
    assert!(sb.account(&nft0).is_none(), "burned NFT PDA must be closed");
    assert_eq!(burn_rep.appended, vec![(charlie, min_balance(NFT_LEN))]);

    // 7. Mint token #1, then verify max_supply=2 cap rejects #2, then freeze collection (op 5).
    let nft1 = pda_of(&prog, &[b"nft", col.as_bytes(), &1u64.to_le_bytes()]);
    assert_ok(&sb.call(
        &call(
            prog,
            vec![w(col), w(nft1)],
            Ix::op(1).u64(1).id(&alice.0).short(uri0).0,
            Some((1, min_balance(NFT_LEN))),
        ),
        &[admin],
    ));
    let nft2 = pda_of(&prog, &[b"nft", col.as_bytes(), &2u64.to_le_bytes()]);
    let over_cap = sb.call(
        &call(
            prog,
            vec![w(col), w(nft2)],
            Ix::op(1).u64(2).id(&alice.0).short(uri0).0,
            Some((1, min_balance(NFT_LEN))),
        ),
        &[admin],
    );
    assert_revert_with(&over_cap, Error::custom(2)); // SupplyExceeded

    assert_ok(&sb.call(&call(prog, vec![w(col)], Ix::op(5).0, None), &[admin]));
    let col_data = &sb.account(&col).unwrap().data;
    assert_eq!(col_data.len(), COL_LEN);
    let minted = u64::from_le_bytes(col_data[41..49].try_into().unwrap());
    let burned = u64::from_le_bytes(col_data[49..57].try_into().unwrap());
    let frozen = col_data[57];
    assert_eq!((minted, burned, frozen), (2, 1, 1));
}

#[test]
fn governor_timelock_quorum_anti_double_vote_and_expiry_guards() {
    let mut sb = Sandbox::new();
    sb.warp(1_700_000_000);
    let prog = sb.deploy(&example("governor")).unwrap();
    sb.label(prog, "governor");

    let admin = user(10);
    let voter1 = user(11);
    let voter2 = user(12);
    let outsider = user(13);

    let dao_id = 1u64;
    let dao = pda_of(&prog, &[b"dao", admin.0.as_bytes(), &dao_id.to_le_bytes()]);
    // op 0: init_dao(dao_id=1, quorum=100, voting_period=3600, timelock_delay=1800, grace_period=3600)
    assert_ok(&sb.call(
        &call(
            prog,
            vec![w(dao), r(admin.0)],
            Ix::op(0).u64(dao_id).u64(100).u64(3_600).u64(1_800).u64(3_600).0,
            Some((0, min_balance(DAO_LEN))),
        ),
        &[admin],
    ));

    // op 1: add_member(voter, weight)
    let mem1 = pda_of(&prog, &[b"mem", dao.as_bytes(), voter1.0.as_bytes()]);
    let mem2 = pda_of(&prog, &[b"mem", dao.as_bytes(), voter2.0.as_bytes()]);
    assert_ok(&sb.call(
        &call(prog, vec![w(dao), w(mem1)], Ix::op(1).id(&voter1.0).u64(60).0, Some((1, min_balance(MEM_LEN)))),
        &[admin],
    ));
    assert_ok(&sb.call(
        &call(prog, vec![w(dao), w(mem2)], Ix::op(1).id(&voter2.0).u64(50).0, Some((1, min_balance(MEM_LEN)))),
        &[admin],
    ));

    // Non-admin cannot add members.
    let mem_bad = pda_of(&prog, &[b"mem", dao.as_bytes(), outsider.0.as_bytes()]);
    let bad_add = sb.call(
        &call(prog, vec![w(dao), w(mem_bad)], Ix::op(1).id(&outsider.0).u64(999).0, Some((1, min_balance(MEM_LEN)))),
        &[outsider],
    );
    assert_revert_with(&bad_add, Error::custom(0)); // NotAdmin

    // op 2: Voter1 creates proposal #0.
    let prop0 = pda_of(&prog, &[b"prop", dao.as_bytes(), &0u64.to_le_bytes()]);
    let action_hash = bombyx_primitives::Hash32([0xABu8; 32]);
    let p_rep = sb.call(
        &call(prog, vec![w(dao), r(mem1), w(prop0)], Ix::op(2).u64(0).id(&action_hash).0, Some((2, min_balance(PROP_LEN)))),
        &[voter1],
    );
    assert_ok(&p_rep);
    assert!(has_event(&p_rep, "propose"));

    // op 3: Voter1 casts vote FOR (weight 60), then attempts double-vote -> rejected!
    let rcpt1 = pda_of(&prog, &[b"vote", prop0.as_bytes(), voter1.0.as_bytes()]);
    let v1 = sb.call(
        &call(prog, vec![r(dao), w(prop0), r(mem1), w(rcpt1)], Ix::op(3).u8(1).0, Some((3, min_balance(VOTE_LEN)))),
        &[voter1],
    );
    assert_ok(&v1);
    assert!(has_event(&v1, "vote"));
    let dbl = sb.call(
        &call(prog, vec![r(dao), w(prop0), r(mem1), w(rcpt1)], Ix::op(3).u8(1).0, Some((3, min_balance(VOTE_LEN)))),
        &[voter1],
    );
    assert!(!dbl.ok(), "double vote must be rejected by VoteReceipt PDA init");

    // op 4: Cannot queue while voting period is still open.
    let early_q = sb.call(&call(prog, vec![r(dao), w(prop0)], Ix::op(4).0, None), &[outsider]);
    assert_revert_with(&early_q, Error::custom(5)); // VotingStillOpen

    // Voter2 casts vote FOR (weight 50 -> total 110 >= quorum 100).
    let rcpt2 = pda_of(&prog, &[b"vote", prop0.as_bytes(), voter2.0.as_bytes()]);
    assert_ok(&sb.call(
        &call(prog, vec![r(dao), w(prop0), r(mem2), w(rcpt2)], Ix::op(3).u8(1).0, Some((3, min_balance(VOTE_LEN)))),
        &[voter2],
    ));

    // Warp past voting_period -> queue succeeds!
    sb.skip_time(3_601);
    assert_ok(&sb.call(&call(prog, vec![r(dao), w(prop0)], Ix::op(4).0, None), &[outsider]));

    // op 5: Execute BEFORE timelock_delay (1800s) -> rejected!
    sb.skip_time(1_799);
    let early_exec = sb.call(&call(prog, vec![r(dao), w(prop0)], Ix::op(5).0, None), &[outsider]);
    assert_revert_with(&early_exec, Error::custom(7)); // TimelockNotReady

    // Advance 1 more second -> execute succeeds and emits ExecEvent!
    sb.skip_time(1);
    let exec_rep = sb.call(&call(prog, vec![r(dao), w(prop0)], Ix::op(5).0, None), &[outsider]);
    assert_ok(&exec_rep);
    assert!(has_event(&exec_rep, "exec"));

    // Re-execution and post-execution cancel (op 6) are both rejected!
    let re_exec = sb.call(&call(prog, vec![r(dao), w(prop0)], Ix::op(5).0, None), &[outsider]);
    assert_revert_with(&re_exec, Error::custom(9)); // BadState
    let late_cancel = sb.call(&call(prog, vec![r(dao), w(prop0)], Ix::op(6).0, None), &[admin]);
    assert_revert_with(&late_cancel, Error::custom(9)); // BadState

    // Proposal #1: verify grace_period expiry guard!
    let prop1 = pda_of(&prog, &[b"prop", dao.as_bytes(), &1u64.to_le_bytes()]);
    let action2 = bombyx_primitives::Hash32([0xCDu8; 32]);
    assert_ok(&sb.call(
        &call(prog, vec![w(dao), r(mem1), w(prop1)], Ix::op(2).u64(1).id(&action2).0, Some((2, min_balance(PROP_LEN)))),
        &[voter1],
    ));
    let r1 = pda_of(&prog, &[b"vote", prop1.as_bytes(), voter1.0.as_bytes()]);
    let r2 = pda_of(&prog, &[b"vote", prop1.as_bytes(), voter2.0.as_bytes()]);
    assert_ok(&sb.call(&call(prog, vec![r(dao), w(prop1), r(mem1), w(r1)], Ix::op(3).u8(1).0, Some((3, min_balance(VOTE_LEN)))), &[voter1]));
    assert_ok(&sb.call(&call(prog, vec![r(dao), w(prop1), r(mem2), w(r2)], Ix::op(3).u8(1).0, Some((3, min_balance(VOTE_LEN)))), &[voter2]));
    sb.skip_time(3_601);
    assert_ok(&sb.call(&call(prog, vec![r(dao), w(prop1)], Ix::op(4).0, None), &[outsider]));
    sb.skip_time(1_800 + 3_601); // past eta + grace_period
    let expired = sb.call(&call(prog, vec![r(dao), w(prop1)], Ix::op(5).0, None), &[outsider]);
    assert_revert_with(&expired, Error::custom(8)); // ProposalExpired
}
