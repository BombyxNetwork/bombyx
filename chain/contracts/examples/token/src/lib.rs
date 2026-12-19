#![no_std]

use bombyx_contract::prelude::*;

#[program]
pub mod token {
    use super::*;

    pub fn init_mint(ctx: &Ctx, accounts: &mut InitMint, tag: Bytes<32>, authority: Id, decimals: u8) -> Result {
        require!(decimals <= 18, Error::BAD_ARGUMENT);
        ctx.require_signer(&authority)?;
        accounts.mint.init(&[b"mint", &authority, &tag], Mint { authority, supply: 0, decimals })?;
        Ok(())
    }

    pub fn init_account(_ctx: &Ctx, accounts: &mut InitAccount, owner: Id) -> Result {
        let mint = accounts.mint.id();
        accounts.account.init(&[b"acct", &mint, &owner], TokenAccount { mint, owner, amount: 0 })?;
        Ok(())
    }

    pub fn mint_to(ctx: &Ctx, accounts: &mut MintTo, amount: u64) -> Result {
        require!(amount > 0, Error::BAD_ARGUMENT);
        let MintTo { mint, to } = accounts;
        mint.supply = mint.supply.checked_add(amount).ok_or(Error::OVERFLOW)?;
        to.amount = to.amount.checked_add(amount).ok_or(Error::OVERFLOW)?;
        emit!(ctx, MintEvent { mint: mint.id(), to: to.id(), amount })
    }

    pub fn transfer(ctx: &Ctx, accounts: &mut Transfer, amount: u64) -> Result {
        require!(amount > 0, Error::BAD_ARGUMENT);
        let Transfer { from, to } = accounts;
        from.amount = from.amount.checked_sub(amount).ok_or(Error::INSUFFICIENT)?;
        to.amount = to.amount.checked_add(amount).ok_or(Error::OVERFLOW)?;
        emit!(ctx, TransferEvent { from: from.id(), to: to.id(), amount })
    }

    pub fn burn(ctx: &Ctx, accounts: &mut Burn, amount: u64) -> Result {
        require!(amount > 0, Error::BAD_ARGUMENT);
        let Burn { mint, from } = accounts;
        from.amount = from.amount.checked_sub(amount).ok_or(Error::INSUFFICIENT)?;
        mint.supply = mint.supply.checked_sub(amount).ok_or(Error::OVERFLOW)?;
        emit!(ctx, BurnEvent { mint: mint.id(), from: from.id(), amount })
    }

    #[event]
    pub struct MintEvent {
        pub mint: Id,
        pub to: Id,
        pub amount: u64,
    }

    #[event]
    pub struct TransferEvent {
        pub from: Id,
        pub to: Id,
        pub amount: u64,
    }

    #[event]
    pub struct BurnEvent {
        pub mint: Id,
        pub from: Id,
        pub amount: u64,
    }
}

#[state(tag = b'M')]
pub struct Mint {
    pub authority: Id,
    pub supply: u64,
    pub decimals: u8,
}

#[state(tag = b'A')]
pub struct TokenAccount {
    pub mint: Id,
    pub owner: Id,
    pub amount: u64,
}

#[derive(Accounts)]
pub struct InitMint {
    pub mint: Uninit<Mint>,
}

#[derive(Accounts)]
pub struct InitAccount {
    pub mint: Account<Mint>,
    pub account: Uninit<TokenAccount>,
}

#[derive(Accounts)]
pub struct MintTo {
    #[account(mut, signed_by = authority)]
    pub mint: Account<Mint>,
    #[account(mut, has_one = mint)]
    pub to: Account<TokenAccount>,
}

#[derive(Accounts)]
pub struct Transfer {
    #[account(mut, signed_by = owner)]
    pub from: Account<TokenAccount>,
    #[account(mut, constraint = to.mint == from.mint)]
    pub to: Account<TokenAccount>,
}

#[derive(Accounts)]
pub struct Burn {
    #[account(mut)]
    pub mint: Account<Mint>,
    #[account(mut, has_one = mint, signed_by = owner)]
    pub from: Account<TokenAccount>,
}
