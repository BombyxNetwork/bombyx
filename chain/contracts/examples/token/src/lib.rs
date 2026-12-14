#![no_std]

use bombyx_contract::{Acc, Ctx, Error, Id, Result, instructions, require};

instructions! {
    instructions {
        0 => init_mint(mint: mut; tag: bytes(32), authority: id, decimals: u8);
        1 => init_account(mint, account: mut; owner: id);
        2 => mint_to(mint: mut, to: mut; amount: u64);
        3 => transfer(from: mut, to: mut; amount: u64);
        4 => burn(mint: mut, from: mut; amount: u64);
    }
    events {
        mint(mint: id, to: id, amount: u64);
        transfer(from: id, to: id, amount: u64);
        burn(mint: id, from: id, amount: u64);
    }
}

const MINT_LEN: usize = 1 + 32 + 8 + 1;
const ACCT_LEN: usize = 1 + 32 + 32 + 8;
const M_AUTH: usize = 1;
const M_SUPPLY: usize = 33;
const M_DECIMALS: usize = 41;
const A_MINT: usize = 1;
const A_OWNER: usize = 33;
const A_AMOUNT: usize = 65;

fn init_mint(ctx: &Ctx, mint: Acc, tag: &[u8], authority: Id, decimals: u8) -> Result {
    require!(decimals <= 18, Error::BAD_ARGUMENT);
    ctx.require_signer(&authority)?;
    mint.create_pda(&[b"mint", &authority, tag], MINT_LEN)?;
    mint.write_u8(0, b'M');
    mint.write(M_AUTH, &authority);
    mint.write_u8(M_DECIMALS, decimals);
    Ok(())
}

fn init_account(ctx: &Ctx, mint: Acc, acct: Acc, owner: Id) -> Result {
    let id = load_mint(ctx, mint)?.id();
    acct.create_pda(&[b"acct", &id, &owner], ACCT_LEN)?;
    acct.write_u8(0, b'A');
    acct.write(A_MINT, &id);
    acct.write(A_OWNER, &owner);
    Ok(())
}

fn mint_to(ctx: &Ctx, mint: Acc, to: Acc, amount: u64) -> Result {
    require!(amount > 0, Error::BAD_ARGUMENT);
    let mint = load_mint(ctx, mint)?;
    ctx.require_signer(&mint.read_id(M_AUTH))?;
    let dst = load_acct(ctx, to, &mint.id())?;
    let supply = mint.read_u64(M_SUPPLY).checked_add(amount).ok_or(Error::OVERFLOW)?;
    let bal = dst.read_u64(A_AMOUNT).checked_add(amount).ok_or(Error::OVERFLOW)?;
    mint.write_u64(M_SUPPLY, supply);
    dst.write_u64(A_AMOUNT, bal);
    events::mint(ctx, &mint.id(), &dst.id(), amount)
}

fn transfer(ctx: &Ctx, from: Acc, to: Acc, amount: u64) -> Result {
    require!(amount > 0, Error::BAD_ARGUMENT);
    let src = from.expect_owned(ctx)?;
    require!(src.read_u8(0) == b'A', Error::WRONG_ACCOUNT);
    let mint = src.read_id(A_MINT);
    let dst = load_acct(ctx, to, &mint)?;
    ctx.require_signer(&src.read_id(A_OWNER))?;
    let s = src.read_u64(A_AMOUNT).checked_sub(amount).ok_or(Error::INSUFFICIENT)?;
    let d = dst.read_u64(A_AMOUNT).checked_add(amount).ok_or(Error::OVERFLOW)?;
    src.write_u64(A_AMOUNT, s);
    dst.write_u64(A_AMOUNT, d);
    events::transfer(ctx, &src.id(), &dst.id(), amount)
}

fn burn(ctx: &Ctx, mint: Acc, from: Acc, amount: u64) -> Result {
    require!(amount > 0, Error::BAD_ARGUMENT);
    let mint = load_mint(ctx, mint)?;
    let src = load_acct(ctx, from, &mint.id())?;
    ctx.require_signer(&src.read_id(A_OWNER))?;
    let s = src.read_u64(A_AMOUNT).checked_sub(amount).ok_or(Error::INSUFFICIENT)?;
    let supply = mint.read_u64(M_SUPPLY).checked_sub(amount).ok_or(Error::OVERFLOW)?;
    src.write_u64(A_AMOUNT, s);
    mint.write_u64(M_SUPPLY, supply);
    events::burn(ctx, &mint.id(), &src.id(), amount)
}

fn load_mint(ctx: &Ctx, a: Acc) -> Result<Acc> {
    a.expect_owned(ctx)?;
    require!(a.len() == MINT_LEN && a.read_u8(0) == b'M', Error::WRONG_ACCOUNT);
    Ok(a)
}

fn load_acct(ctx: &Ctx, a: Acc, mint: &Id) -> Result<Acc> {
    a.expect_owned(ctx)?;
    require!(a.len() == ACCT_LEN && a.read_u8(0) == b'A' && a.read_id(A_MINT) == *mint, Error::WRONG_ACCOUNT);
    Ok(a)
}
