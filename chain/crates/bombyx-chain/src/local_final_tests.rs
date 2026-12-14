use bombyx_crypto::{Address, Keypair, SpendPolicy};

use crate::testkit::{NOW, chain, chain_with, extend, params, side_branch, tip_pos};
use crate::{AcceptOutcome, ChainError, FinalizeOutcome};

fn payee(seed: u8) -> Address {
    SpendPolicy::MlDsa87(Keypair::from_seed(&[seed; 32]).public_key().clone()).address()
}

#[test]
fn timely_checkpoint_outranks_work() {
    let c = chain();
    for _ in 0..3 {
        extend(&c, &payee(1), vec![]);
    }
    let main_tip = c.tip().unwrap().0;
    let fork = c.active_id(1).unwrap().unwrap();
    let side = side_branch(&c, &fork, 1, &payee(2));
    assert_eq!(c.accept_tblock(&side[0], NOW), Ok(AcceptOutcome::SideChain));
    let s0 = side[0].id();

    assert_eq!(c.justify(&bombyx_primitives::Hash48([7; 48]), 5), Ok(None));
    assert_eq!(c.justify(&s0, side[0].header.slot + 1), Ok(Some(2)));
    assert_eq!(c.tip().unwrap().0, s0);

    let heavier = side_branch(&c, &main_tip, 1, &payee(3));
    assert_eq!(c.accept_tblock(&heavier[0], NOW), Ok(AcceptOutcome::SideChain));
    assert_eq!(c.tip().unwrap().0, s0);

    let next = side_branch(&c, &s0, 1, &payee(2));
    assert_eq!(c.accept_tblock(&next[0], NOW), Ok(AcceptOutcome::NewTip { disconnected: 0 }));

    assert_eq!(c.justify(&main_tip, side[0].header.slot), Ok(None));
    assert_eq!(c.tip().unwrap().0, next[0].id());
    assert_eq!(c.justify(&heavier[0].id(), side[0].header.slot + 2), Ok(Some(2)));
    assert_eq!(c.tip().unwrap().0, heavier[0].id());
}

#[test]
fn local_finality_reorgs_and_never_rolls_back() {
    let c = chain();
    for _ in 0..3 {
        extend(&c, &payee(1), vec![]);
    }
    let main_tip = c.tip().unwrap().0;
    let main2 = c.active_id(2).unwrap().unwrap();
    let fork = c.active_id(1).unwrap().unwrap();
    let side = side_branch(&c, &fork, 2, &payee(2));
    for b in &side {
        assert_eq!(c.accept_tblock(b, NOW), Ok(AcceptOutcome::SideChain));
    }

    assert_eq!(c.finalize(&bombyx_primitives::Hash48([9; 48])), Err(ChainError::UnknownBlock));
    assert_eq!(c.finalize(&side[0].id()), Ok(FinalizeOutcome::Advanced { disconnected: 2 }));
    assert_eq!(c.tip().unwrap().0, side[1].id());
    assert_eq!(c.final_block().unwrap().0, side[0].id());
    assert_eq!(c.finalize(&fork), Ok(FinalizeOutcome::AlreadyFinal));
    assert_eq!(c.finalize(&main2), Err(ChainError::FinalConflict));
    assert_eq!(c.final_block().unwrap().0, side[0].id());

    let late = side_branch(&c, &main_tip, 1, &payee(3));
    assert_eq!(c.accept_tblock(&late[0], NOW), Err(ChainError::NotAfterFinal));
    assert_eq!(c.justify(&main_tip, u64::MAX), Ok(None));
    assert_eq!(c.tip().unwrap().0, side[1].id());

    assert_eq!(c.finalize(&side[1].id()), Ok(FinalizeOutcome::Advanced { disconnected: 0 }));
    assert_eq!(c.final_block().unwrap().0, side[1].id());
    assert_eq!(tip_pos(&c).id, side[1].id());
}

#[test]
fn finalized_branch_with_invalid_leaf_falls_back_to_valid_leaf() {
    let mut p = params();
    p.coinbase_maturity = 100;
    let c = chain_with(p);
    for _ in 0..3 {
        extend(&c, &payee(1), vec![]);
    }
    let fork = c.active_id(1).unwrap().unwrap();
    let side = side_branch(&c, &fork, 2, &payee(2));
    let mut bad = side[1].clone();
    bad.header.state_root = bombyx_primitives::Hash48([3; 48]);
    let bad = crate::testkit::resign(bad);
    for b in [&side[0], &bad, &side[1]] {
        assert_eq!(c.accept_tblock(b, NOW), Ok(AcceptOutcome::SideChain));
    }
    assert_eq!(c.finalize(&side[0].id()), Ok(FinalizeOutcome::Advanced { disconnected: 2 }));
    assert_eq!(c.final_block().unwrap().0, side[0].id());
    assert_eq!(c.tip().unwrap().0, side[1].id());
}
