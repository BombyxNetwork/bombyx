#![no_std]

use bombyx_contract::prelude::*;

const NONE: Id = [0; 32];

#[program]
pub mod brc1 {
    use super::*;

    pub fn init_mint(ctx: &Ctx, accounts: &mut InitMint, tag: Bytes<32>, authority: Id, decimals: u8) -> Result {
        require!(decimals <= 18 && authority != NONE, Error::BAD_ARGUMENT);
        ctx.require_signer(&authority)?;
        accounts.mint.init(&[b"mint", &authority, &tag], Mint { authority, supply: 0, decimals })?;
        Ok(())
    }

    pub fn init_account(_ctx: &Ctx, accounts: &mut InitAccount, owner: Id) -> Result {
        let mint = accounts.mint.id();
        accounts.account.init(&[b"acct", &mint, &owner], TokenAccount { mint, owner, amount: 0, allowances: 0 })?;
        Ok(())
    }

    pub fn mint_to(ctx: &Ctx, accounts: &mut MintTo, amount: u64) -> Result {
        require!(amount > 0, Error::BAD_ARGUMENT);
        let MintTo { mint, to } = accounts;
        require_authority(ctx, &mint.authority)?;
        mint.supply = mint.supply.checked_add(amount).ok_or(Error::OVERFLOW)?;
        to.amount = to.amount.checked_add(amount).ok_or(Error::OVERFLOW)?;
        emit!(ctx, MintEvent { mint: mint.id(), to: to.id(), amount })
    }

    pub fn transfer(ctx: &Ctx, accounts: &mut Transfer, amount: u64) -> Result {
        move_tokens(ctx, &mut accounts.from, &mut accounts.to, amount)
    }

    pub fn burn(ctx: &Ctx, accounts: &mut Burn, amount: u64) -> Result {
        burn_tokens(ctx, &mut accounts.mint, &mut accounts.from, amount)
    }

    pub fn set_mint_authority(ctx: &Ctx, accounts: &mut SetMintAuthority, new_authority: Id) -> Result {
        let mint = &mut accounts.mint;
        require_authority(ctx, &mint.authority)?;
        mint.authority = new_authority;
        emit!(ctx, SetAuthEvent { target: mint.id(), new_authority })
    }

    pub fn init_metadata(
        ctx: &Ctx,
        accounts: &mut InitMetadata,
        name: Bytes<32>,
        symbol: Bytes<10>,
        uri: Bytes<200>,
    ) -> Result {
        let authority = accounts.mint.authority;
        require_authority(ctx, &authority)?;
        let mint = accounts.mint.id();
        accounts.meta.init(&[b"meta", &mint], Metadata { mint, authority, name, symbol, uri })?;
        emit!(ctx, MetadataEvent { mint })
    }

    pub fn update_metadata(
        ctx: &Ctx,
        accounts: &mut UpdateMetadata,
        name: Bytes<32>,
        symbol: Bytes<10>,
        uri: Bytes<200>,
    ) -> Result {
        let meta = &mut accounts.meta;
        require_authority(ctx, &meta.authority)?;
        meta.name = name;
        meta.symbol = symbol;
        meta.uri = uri;
        emit!(ctx, MetadataEvent { mint: meta.mint })
    }

    pub fn set_metadata_authority(ctx: &Ctx, accounts: &mut SetMetadataAuthority, new_authority: Id) -> Result {
        let meta = &mut accounts.meta;
        require_authority(ctx, &meta.authority)?;
        meta.authority = new_authority;
        emit!(ctx, SetAuthEvent { target: meta.id(), new_authority })
    }

    pub fn approve(ctx: &Ctx, accounts: &mut Approve, spender: Id, expected: u64, amount: u64) -> Result {
        let Approve { account, allowance } = accounts;
        let id = account.id();
        let mut al = match Account::<Allowance>::try_load(ctx, *allowance)? {
            Some(al) => {
                require!(al.account == id && al.spender == spender, Error::WRONG_ACCOUNT);
                require!(al.amount == expected, Brc1Error::AllowanceChanged);
                al
            }
            None => {
                require!(expected == 0, Brc1Error::AllowanceChanged);
                account.allowances = account.allowances.checked_add(1).ok_or(Error::OVERFLOW)?;
                let al = Allowance { account: id, owner: account.owner, spender, amount: 0 };
                Account::create(*allowance, &[b"allow", &id, &spender], al)?
            }
        };
        al.amount = amount;
        emit!(ctx, ApproveEvent { account: id, spender, amount })
    }

    pub fn revoke(ctx: &Ctx, accounts: &mut Revoke, refund_to: Id) -> Result {
        require!(refund_to != NONE, Error::BAD_ARGUMENT);
        let Revoke { account, allowance: al } = accounts;
        account.allowances = account.allowances.saturating_sub(1);
        al.close_withdraw(&refund_to)?;
        emit!(ctx, ApproveEvent { account: al.account, spender: al.spender, amount: 0 })
    }

    pub fn transfer_from(ctx: &Ctx, accounts: &mut TransferFrom, amount: u64) -> Result {
        let TransferFrom { allowance, from, to } = accounts;
        spend_allowance(ctx, allowance, from, amount)?;
        move_tokens(ctx, from, to, amount)
    }

    pub fn burn_from(ctx: &Ctx, accounts: &mut BurnFrom, amount: u64) -> Result {
        let BurnFrom { allowance, mint, from } = accounts;
        spend_allowance(ctx, allowance, from, amount)?;
        burn_tokens(ctx, mint, from, amount)
    }

    pub fn close_account(ctx: &Ctx, accounts: &mut CloseAccount, refund_to: Id) -> Result {
        require!(refund_to != NONE, Error::BAD_ARGUMENT);
        let account = &mut accounts.account;
        require!(account.amount == 0, Brc1Error::NotEmpty);
        require!(account.allowances == 0, Brc1Error::ActiveAllowances);
        let id = account.id();
        account.close_withdraw(&refund_to)?;
        emit!(ctx, CloseEvent { account: id })
    }

    fn spend_allowance(ctx: &Ctx, al: &mut Account<Allowance>, from: &Account<TokenAccount>, amount: u64) -> Result {
        require!(amount > 0, Error::BAD_ARGUMENT);
        al.amount = al.amount.checked_sub(amount).ok_or(Error::INSUFFICIENT)?;
        emit!(ctx, ApproveEvent { account: from.id(), spender: al.spender, amount: al.amount })
    }

    fn move_tokens(ctx: &Ctx, from: &mut Account<TokenAccount>, to: &mut Account<TokenAccount>, amount: u64) -> Result {
        require!(amount > 0, Error::BAD_ARGUMENT);
        from.amount = from.amount.checked_sub(amount).ok_or(Error::INSUFFICIENT)?;
        to.amount = to.amount.checked_add(amount).ok_or(Error::OVERFLOW)?;
        emit!(ctx, TransferEvent { from: from.id(), to: to.id(), amount })
    }

    fn burn_tokens(ctx: &Ctx, mint: &mut Account<Mint>, from: &mut Account<TokenAccount>, amount: u64) -> Result {
        require!(amount > 0, Error::BAD_ARGUMENT);
        from.amount = from.amount.checked_sub(amount).ok_or(Error::INSUFFICIENT)?;
        mint.supply = mint.supply.checked_sub(amount).ok_or(Error::OVERFLOW)?;
        emit!(ctx, BurnEvent { mint: mint.id(), from: from.id(), amount })
    }

    fn require_authority(ctx: &Ctx, authority: &Id) -> Result {
        require!(*authority != NONE, Brc1Error::Renounced);
        ctx.require_signer(authority)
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

    #[event]
    pub struct ApproveEvent {
        pub account: Id,
        pub spender: Id,
        pub amount: u64,
    }

    #[event]
    pub struct SetAuthEvent {
        pub target: Id,
        pub new_authority: Id,
    }

    #[event]
    pub struct MetadataEvent {
        pub mint: Id,
    }

    #[event]
    pub struct CloseEvent {
        pub account: Id,
    }

    #[error_code]
    pub enum Brc1Error {
        Renounced,
        AllowanceChanged,
        NotEmpty,
        ActiveAllowances,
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
    pub allowances: u32,
}

#[state(tag = b'D')]
pub struct Metadata {
    pub mint: Id,
    pub authority: Id,
    pub name: Bytes<32>,
    pub symbol: Bytes<10>,
    pub uri: Bytes<200>,
}

#[state(tag = b'L')]
pub struct Allowance {
    pub account: Id,
    pub owner: Id,
    pub spender: Id,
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
    #[account(mut)]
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

#[derive(Accounts)]
pub struct SetMintAuthority {
    #[account(mut)]
    pub mint: Account<Mint>,
}

#[derive(Accounts)]
pub struct InitMetadata {
    pub mint: Account<Mint>,
    pub meta: Uninit<Metadata>,
}

#[derive(Accounts)]
pub struct UpdateMetadata {
    #[account(mut)]
    pub meta: Account<Metadata>,
}

#[derive(Accounts)]
pub struct SetMetadataAuthority {
    #[account(mut)]
    pub meta: Account<Metadata>,
}

#[derive(Accounts)]
pub struct Approve {
    #[account(mut, signed_by = owner)]
    pub account: Account<TokenAccount>,
    #[account(mut)]
    pub allowance: Acc,
}

#[derive(Accounts)]
pub struct Revoke {
    #[account(mut, constraint = allowance.account == account.id())]
    pub account: Account<TokenAccount>,
    #[account(mut, signed_by = owner)]
    pub allowance: Account<Allowance>,
}

#[derive(Accounts)]
pub struct TransferFrom {
    #[account(mut, signed_by = spender, constraint = allowance.account == from.id())]
    pub allowance: Account<Allowance>,
    #[account(mut)]
    pub from: Account<TokenAccount>,
    #[account(mut, constraint = to.mint == from.mint)]
    pub to: Account<TokenAccount>,
}

#[derive(Accounts)]
pub struct BurnFrom {
    #[account(mut, signed_by = spender, constraint = allowance.account == from.id())]
    pub allowance: Account<Allowance>,
    #[account(mut)]
    pub mint: Account<Mint>,
    #[account(mut, has_one = mint)]
    pub from: Account<TokenAccount>,
}

#[derive(Accounts)]
pub struct CloseAccount {
    #[account(mut, signed_by = owner)]
    pub account: Account<TokenAccount>,
}
