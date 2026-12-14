#![no_std]

use bombyx_contract::{Acc, Ctx, Error, Id, Result, instructions, require};

instructions! {
    instructions {
        0 => init_mint(mint: mut; tag: bytes(32), authority: id, decimals: u8);
        1 => init_account(mint, account: mut; owner: id);
        2 => mint_to(mint: mut, to: mut; amount: u64);
        3 => transfer(from: mut, to: mut; amount: u64);
        4 => burn(mint: mut, from: mut; amount: u64);
        5 => set_mint_authority(mint: mut; new_authority: id);
        6 => init_metadata(mint, meta: mut; name: bytes(32), symbol: bytes(10), uri: bytes(200));
        7 => update_metadata(meta: mut; name: bytes(32), symbol: bytes(10), uri: bytes(200));
        8 => set_metadata_authority(meta: mut; new_authority: id);
        9 => approve(account, allowance: mut; spender: id, expected: u64, amount: u64);
        10 => revoke(allowance: mut; refund_to: id);
        11 => transfer_from(allowance: mut, from: mut, to: mut; amount: u64);
        12 => burn_from(allowance: mut, mint: mut, from: mut; amount: u64);
        13 => close_account(account: mut; refund_to: id);
    }
    events {
        mint(mint: id, to: id, amount: u64);
        transfer(from: id, to: id, amount: u64);
        burn(mint: id, from: id, amount: u64);
        approve(account: id, spender: id, amount: u64);
        set_auth(target: id, new_authority: id);
        metadata(mint: id);
        close(account: id);
    }
    errors {
        RENOUNCED = 0;
        ALLOWANCE_CHANGED = 1;
        NOT_EMPTY = 2;
    }
}

const NONE: Id = [0; 32];

const MINT_LEN: usize = 42;
const M_AUTH: usize = 1;
const M_SUPPLY: usize = 33;
const M_DECIMALS: usize = 41;

const ACCT_LEN: usize = 73;
const A_MINT: usize = 1;
const A_OWNER: usize = 33;
const A_AMOUNT: usize = 65;

const META_LEN: usize = 310;
const D_MINT: usize = 1;
const D_AUTH: usize = 33;
const D_NAME: usize = 65;
const D_SYMBOL: usize = 98;
const D_URI: usize = 109;

const ALLOW_LEN: usize = 105;
const L_ACCT: usize = 1;
const L_OWNER: usize = 33;
const L_SPENDER: usize = 65;
const L_AMOUNT: usize = 97;

fn init_mint(ctx: &Ctx, mint: Acc, tag: &[u8], authority: Id, decimals: u8) -> Result {
    require!(decimals <= 18 && authority != NONE, Error::BAD_ARGUMENT);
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
    require_authority(ctx, &mint.read_id(M_AUTH))?;
    let dst = load_acct_of(ctx, to, &mint.id())?;
    add(mint, M_SUPPLY, amount)?;
    add(dst, A_AMOUNT, amount)?;
    events::mint(ctx, &mint.id(), &dst.id(), amount)
}

fn transfer(ctx: &Ctx, from: Acc, to: Acc, amount: u64) -> Result {
    let src = load_acct(ctx, from)?;
    ctx.require_signer(&src.read_id(A_OWNER))?;
    move_tokens(ctx, src, to, amount)
}

fn burn(ctx: &Ctx, mint: Acc, from: Acc, amount: u64) -> Result {
    let mint = load_mint(ctx, mint)?;
    let src = load_acct_of(ctx, from, &mint.id())?;
    ctx.require_signer(&src.read_id(A_OWNER))?;
    burn_tokens(ctx, mint, src, amount)
}

fn set_mint_authority(ctx: &Ctx, mint: Acc, new_authority: Id) -> Result {
    let mint = load_mint(ctx, mint)?;
    require_authority(ctx, &mint.read_id(M_AUTH))?;
    mint.write(M_AUTH, &new_authority);
    events::set_auth(ctx, &mint.id(), &new_authority)
}

fn close_account(ctx: &Ctx, account: Acc, refund_to: Id) -> Result {
    let acct = load_acct(ctx, account)?;
    ctx.require_signer(&acct.read_id(A_OWNER))?;
    require!(acct.read_u64(A_AMOUNT) == 0, NOT_EMPTY);
    let id = acct.id();
    acct.close_withdraw(&refund_to)?;
    events::close(ctx, &id)
}

fn init_metadata(ctx: &Ctx, mint: Acc, meta: Acc, name: &[u8], symbol: &[u8], uri: &[u8]) -> Result {
    let mint = load_mint(ctx, mint)?;
    let authority = mint.read_id(M_AUTH);
    require_authority(ctx, &authority)?;
    let id = mint.id();
    meta.create_pda(&[b"meta", &id], META_LEN)?;
    meta.write_u8(0, b'D');
    meta.write(D_MINT, &id);
    meta.write(D_AUTH, &authority);
    write_strings(meta, name, symbol, uri);
    events::metadata(ctx, &id)
}

fn update_metadata(ctx: &Ctx, meta: Acc, name: &[u8], symbol: &[u8], uri: &[u8]) -> Result {
    let meta = load_meta(ctx, meta)?;
    require_authority(ctx, &meta.read_id(D_AUTH))?;
    write_strings(meta, name, symbol, uri);
    events::metadata(ctx, &meta.read_id(D_MINT))
}

fn set_metadata_authority(ctx: &Ctx, meta: Acc, new_authority: Id) -> Result {
    let meta = load_meta(ctx, meta)?;
    require_authority(ctx, &meta.read_id(D_AUTH))?;
    meta.write(D_AUTH, &new_authority);
    events::set_auth(ctx, &meta.id(), &new_authority)
}

fn write_strings(meta: Acc, name: &[u8], symbol: &[u8], uri: &[u8]) {
    write_str::<32>(meta, D_NAME, name);
    write_str::<10>(meta, D_SYMBOL, symbol);
    write_str::<200>(meta, D_URI, uri);
}

fn write_str<const N: usize>(a: Acc, off: usize, s: &[u8]) {
    let mut field = [0u8; N];
    for (d, b) in field.iter_mut().zip(s) {
        *d = *b;
    }
    a.write_u8(off, s.len() as u8);
    a.write(off + 1, &field);
}

fn approve(ctx: &Ctx, account: Acc, allowance: Acc, spender: Id, expected: u64, amount: u64) -> Result {
    let acct = load_acct(ctx, account)?;
    let owner = acct.read_id(A_OWNER);
    ctx.require_signer(&owner)?;
    let id = acct.id();
    if allowance.owner().as_ref() == Some(ctx.program_id()) {
        let al = load_allowance(ctx, allowance)?;
        require!(al.read_id(L_ACCT) == id && al.read_id(L_SPENDER) == spender, Error::WRONG_ACCOUNT);
        require!(al.read_u64(L_AMOUNT) == expected, ALLOWANCE_CHANGED);
    } else {
        require!(expected == 0, ALLOWANCE_CHANGED);
        allowance.create_pda(&[b"allow", &id, &spender], ALLOW_LEN)?;
        allowance.write_u8(0, b'L');
        allowance.write(L_ACCT, &id);
        allowance.write(L_OWNER, &owner);
        allowance.write(L_SPENDER, &spender);
    }
    allowance.write_u64(L_AMOUNT, amount);
    events::approve(ctx, &id, &spender, amount)
}

fn revoke(ctx: &Ctx, allowance: Acc, refund_to: Id) -> Result {
    let al = load_allowance(ctx, allowance)?;
    ctx.require_signer(&al.read_id(L_OWNER))?;
    let (acct, spender) = (al.read_id(L_ACCT), al.read_id(L_SPENDER));
    al.close_withdraw(&refund_to)?;
    events::approve(ctx, &acct, &spender, 0)
}

fn transfer_from(ctx: &Ctx, allowance: Acc, from: Acc, to: Acc, amount: u64) -> Result {
    let src = spend_allowance(ctx, allowance, from, amount)?;
    move_tokens(ctx, src, to, amount)
}

fn burn_from(ctx: &Ctx, allowance: Acc, mint: Acc, from: Acc, amount: u64) -> Result {
    let mint = load_mint(ctx, mint)?;
    let src = spend_allowance(ctx, allowance, from, amount)?;
    require!(src.read_id(A_MINT) == mint.id(), Error::WRONG_ACCOUNT);
    burn_tokens(ctx, mint, src, amount)
}

fn spend_allowance(ctx: &Ctx, allowance: Acc, from: Acc, amount: u64) -> Result<Acc> {
    require!(amount > 0, Error::BAD_ARGUMENT);
    let al = load_allowance(ctx, allowance)?;
    let src = load_acct(ctx, from)?;
    require!(al.read_id(L_ACCT) == src.id(), Error::WRONG_ACCOUNT);
    let spender = al.read_id(L_SPENDER);
    ctx.require_signer(&spender)?;
    let left = al.read_u64(L_AMOUNT).checked_sub(amount).ok_or(Error::INSUFFICIENT)?;
    al.write_u64(L_AMOUNT, left);
    events::approve(ctx, &src.id(), &spender, left)?;
    Ok(src)
}

fn move_tokens(ctx: &Ctx, src: Acc, to: Acc, amount: u64) -> Result {
    require!(amount > 0, Error::BAD_ARGUMENT);
    let dst = load_acct_of(ctx, to, &src.read_id(A_MINT))?;
    sub(src, A_AMOUNT, amount)?;
    add(dst, A_AMOUNT, amount)?;
    events::transfer(ctx, &src.id(), &dst.id(), amount)
}

fn burn_tokens(ctx: &Ctx, mint: Acc, src: Acc, amount: u64) -> Result {
    require!(amount > 0, Error::BAD_ARGUMENT);
    sub(src, A_AMOUNT, amount)?;
    sub(mint, M_SUPPLY, amount).map_err(|_| Error::OVERFLOW)?;
    events::burn(ctx, &mint.id(), &src.id(), amount)
}

fn add(a: Acc, off: usize, x: u64) -> Result {
    a.write_u64(off, a.read_u64(off).checked_add(x).ok_or(Error::OVERFLOW)?);
    Ok(())
}

fn sub(a: Acc, off: usize, x: u64) -> Result {
    a.write_u64(off, a.read_u64(off).checked_sub(x).ok_or(Error::INSUFFICIENT)?);
    Ok(())
}

fn require_authority(ctx: &Ctx, authority: &Id) -> Result {
    require!(*authority != NONE, RENOUNCED);
    ctx.require_signer(authority)
}

fn load(ctx: &Ctx, a: Acc, len: usize, tag: u8) -> Result<Acc> {
    a.expect_owned(ctx)?;
    require!(a.len() == len && a.read_u8(0) == tag, Error::WRONG_ACCOUNT);
    Ok(a)
}

fn load_mint(ctx: &Ctx, a: Acc) -> Result<Acc> {
    load(ctx, a, MINT_LEN, b'M')
}

fn load_acct(ctx: &Ctx, a: Acc) -> Result<Acc> {
    load(ctx, a, ACCT_LEN, b'A')
}

fn load_acct_of(ctx: &Ctx, a: Acc, mint: &Id) -> Result<Acc> {
    let a = load_acct(ctx, a)?;
    require!(a.read_id(A_MINT) == *mint, Error::WRONG_ACCOUNT);
    Ok(a)
}

fn load_meta(ctx: &Ctx, a: Acc) -> Result<Acc> {
    load(ctx, a, META_LEN, b'D')
}

fn load_allowance(ctx: &Ctx, a: Acc) -> Result<Acc> {
    load(ctx, a, ALLOW_LEN, b'L')
}
