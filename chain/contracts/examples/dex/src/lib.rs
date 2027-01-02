#![cfg_attr(target_arch = "wasm32", no_std)]

//! Reference Constant-Product AMM (CPMM) DEX for Bombyx BRC-1 tokens.
//!
//! Features:
//! - Canonical pool ordering (`token_a < token_b`) preventing duplicate pools
//! - Uniswap v2 `MINIMUM_LIQUIDITY` burn preventing first-depositor inflation attacks
//! - Strict `brc1` system-program & PDA vault verification
//! - Slippage protection (`min_lp`, `min_out`, `min_a`, `min_b`)
//! - Zero-float 128-bit safe math via `bombyx_contract::math`

use bombyx_contract::math;
use bombyx_contract::prelude::*;
use bombyx_contract::std_cpi;

/// Permanently locked LP shares on initial pool funding (prevents share inflation attacks).
pub const MINIMUM_LIQUIDITY: u64 = 1_000;
/// Maximum allowed swap fee (10.00%).
pub const MAX_FEE_BPS: u64 = 1_000;

#[state(tag = b'P')]
#[derive(Default)]
pub struct Pool {
    pub brc1_prog: Id,
    pub token_a: Id,
    pub token_b: Id,
    pub vault_a: Id,
    pub vault_b: Id,
    pub fee_bps: u64,
    pub reserve_a: u64,
    pub reserve_b: u64,
    pub total_lp: u64,
}

#[state(tag = b'L')]
#[derive(Default)]
pub struct LpPosition {
    pub pool: Id,
    pub owner: Id,
    pub shares: u64,
}

#[program]
pub mod dex {
    use super::*;

    #[error_code]
    pub enum DexErr {
        UnorderedMints = 0,
        BadFee = 1,
        Slippage = 2,
        ZeroLiquidity = 3,
        InvalidVault = 4,
        WrongTokenProgram = 5,
        NotOwner = 6,
    }

    #[event]
    pub struct SwapEvent {
        pub pool: Id,
        pub a_to_b: bool,
        pub amount_in: u64,
        pub amount_out: u64,
    }

    #[event(name = "liq")]
    pub struct LiquidityEvent {
        pub pool: Id,
        pub provider: Id,
        pub amount_a: u64,
        pub amount_b: u64,
        pub lp_delta: u64,
        pub is_add: bool,
    }

    #[derive(Accounts)]
    #[instruction(fee_bps: u64)]
    pub struct InitPool {
        #[account(
            init,
            seeds = [b"pool", mint_a.id(), mint_b.id()],
            constraint = mint_a.id() < mint_b.id() @ DexErr::UnorderedMints,
            constraint = fee_bps <= MAX_FEE_BPS @ DexErr::BadFee,
        )]
        pub pool: Account<Pool>,
        pub mint_a: Acc,
        pub mint_b: Acc,
        pub vault_a: Acc,
        pub vault_b: Acc,
        pub brc1_prog: Program,
    }

    pub fn init_pool(ctx: &Ctx, accounts: &mut InitPool, fee_bps: u64) -> Result {
        let brc1 = accounts.brc1_prog.id();
        let pool_id = accounts.pool.id();
        let auth = ctx.pda(ctx.program_id(), &[b"auth", &pool_id])?;
        let mint_a = accounts.mint_a.id();
        let mint_b = accounts.mint_b.id();
        require!(accounts.mint_a.owner() == Some(brc1), DexErr::WrongTokenProgram);
        require!(accounts.mint_b.owner() == Some(brc1), DexErr::WrongTokenProgram);
        let expect_va = ctx.pda(&brc1, &[b"acct", &mint_a, &auth])?;
        let expect_vb = ctx.pda(&brc1, &[b"acct", &mint_b, &auth])?;
        require!(accounts.vault_a.id() == expect_va && accounts.vault_a.owner() == Some(brc1), DexErr::InvalidVault);
        require!(accounts.vault_b.id() == expect_vb && accounts.vault_b.owner() == Some(brc1), DexErr::InvalidVault);

        accounts.pool.brc1_prog = brc1;
        accounts.pool.token_a = mint_a;
        accounts.pool.token_b = mint_b;
        accounts.pool.vault_a = expect_va;
        accounts.pool.vault_b = expect_vb;
        accounts.pool.fee_bps = fee_bps;
        Ok(())
    }

    #[derive(Accounts)]
    pub struct AddLiquidity {
        #[account(
            mut,
            has_one = vault_a @ DexErr::InvalidVault,
            has_one = vault_b @ DexErr::InvalidVault,
            has_one = brc1_prog @ DexErr::WrongTokenProgram,
        )]
        pub pool: Account<Pool>,
        #[account(init_if_needed, seeds = [b"lp", pool.id(), provider.id()])]
        pub lp_pos: Account<LpPosition>,
        pub provider: Signer,
        #[account(mut)]
        pub user_a: Acc,
        #[account(mut)]
        pub user_b: Acc,
        #[account(mut)]
        pub vault_a: Acc,
        #[account(mut)]
        pub vault_b: Acc,
        pub brc1_prog: Program,
    }

    pub fn add_liquidity(
        ctx: &Ctx,
        accounts: &mut AddLiquidity,
        amount_a: u64,
        amount_b: u64,
        min_lp: u64,
    ) -> Result {
        require!(amount_a > 0 && amount_b > 0, DexErr::ZeroLiquidity);
        require!(
            accounts.user_a.id() != accounts.vault_a.id() && accounts.user_b.id() != accounts.vault_b.id(),
            DexErr::InvalidVault
        );
        let pool_id = accounts.pool.id();
        let provider_id = accounts.provider.id();

        let (minted_lp, total_delta) = if accounts.pool.total_lp == 0 {
            let prod = u128::from(amount_a) * u128::from(amount_b);
            let root = math::isqrt_u128(prod);
            require!(root > MINIMUM_LIQUIDITY, DexErr::ZeroLiquidity);
            (root - MINIMUM_LIQUIDITY, root)
        } else {
            let lp_a = math::mul_div_floor(amount_a, accounts.pool.total_lp, accounts.pool.reserve_a)?;
            let lp_b = math::mul_div_floor(amount_b, accounts.pool.total_lp, accounts.pool.reserve_b)?;
            let minted = if lp_a < lp_b { lp_a } else { lp_b };
            require!(minted > 0, DexErr::ZeroLiquidity);
            (minted, minted)
        };
        require!(minted_lp >= min_lp, DexErr::Slippage);

        // Checks-Effects-Interactions: commit state updates BEFORE external token CPIs.
        accounts.pool.reserve_a = math::checked_add(accounts.pool.reserve_a, amount_a)?;
        accounts.pool.reserve_b = math::checked_add(accounts.pool.reserve_b, amount_b)?;
        accounts.pool.total_lp = math::checked_add(accounts.pool.total_lp, total_delta)?;

        if accounts.lp_pos.pool == [0u8; 32] {
            accounts.lp_pos.pool = pool_id;
            accounts.lp_pos.owner = provider_id;
        }
        accounts.lp_pos.shares = math::checked_add(accounts.lp_pos.shares, minted_lp)?;
        accounts.pool.save();
        accounts.lp_pos.save();

        std_cpi::brc1::transfer(ctx, accounts.brc1_prog.acc(), accounts.user_a, accounts.vault_a, amount_a, &[])?;
        std_cpi::brc1::transfer(ctx, accounts.brc1_prog.acc(), accounts.user_b, accounts.vault_b, amount_b, &[])?;

        emit!(
            ctx,
            LiquidityEvent {
                pool: pool_id,
                provider: provider_id,
                amount_a,
                amount_b,
                lp_delta: minted_lp,
                is_add: true,
            }
        )
    }

    #[derive(Accounts)]
    pub struct Swap {
        #[account(
            mut,
            has_one = vault_a @ DexErr::InvalidVault,
            has_one = vault_b @ DexErr::InvalidVault,
            has_one = brc1_prog @ DexErr::WrongTokenProgram,
        )]
        pub pool: Account<Pool>,
        pub trader: Signer,
        #[account(mut)]
        pub user_a: Acc,
        #[account(mut)]
        pub user_b: Acc,
        #[account(mut)]
        pub vault_a: Acc,
        #[account(mut)]
        pub vault_b: Acc,
        pub brc1_prog: Program,
    }

    pub fn swap(ctx: &Ctx, accounts: &mut Swap, a_to_b: bool, amount_in: u64, min_out: u64) -> Result {
        require!(amount_in > 0, Error::BAD_ARGUMENT);
        require!(
            accounts.user_a.id() != accounts.vault_a.id() && accounts.user_b.id() != accounts.vault_b.id(),
            DexErr::InvalidVault
        );
        let pool_id = accounts.pool.id();
        let (res_in, res_out) = if a_to_b {
            (accounts.pool.reserve_a, accounts.pool.reserve_b)
        } else {
            (accounts.pool.reserve_b, accounts.pool.reserve_a)
        };
        let amount_out = math::cpmm_amount_out(amount_in, res_in, res_out, accounts.pool.fee_bps)?;
        require!(amount_out >= min_out && amount_out > 0 && amount_out < res_out, DexErr::Slippage);

        // Checks-Effects-Interactions: commit updated reserves BEFORE token CPIs.
        let auth_seeds: &[&[u8]] = &[b"auth", &pool_id];
        if a_to_b {
            accounts.pool.reserve_a = math::checked_add(accounts.pool.reserve_a, amount_in)?;
            accounts.pool.reserve_b = math::checked_sub(accounts.pool.reserve_b, amount_out)?;
            accounts.pool.save();
            std_cpi::brc1::transfer(ctx, accounts.brc1_prog.acc(), accounts.user_a, accounts.vault_a, amount_in, &[])?;
            std_cpi::brc1::transfer(
                ctx,
                accounts.brc1_prog.acc(),
                accounts.vault_b,
                accounts.user_b,
                amount_out,
                &[auth_seeds],
            )?;
        } else {
            accounts.pool.reserve_b = math::checked_add(accounts.pool.reserve_b, amount_in)?;
            accounts.pool.reserve_a = math::checked_sub(accounts.pool.reserve_a, amount_out)?;
            accounts.pool.save();
            std_cpi::brc1::transfer(ctx, accounts.brc1_prog.acc(), accounts.user_b, accounts.vault_b, amount_in, &[])?;
            std_cpi::brc1::transfer(
                ctx,
                accounts.brc1_prog.acc(),
                accounts.vault_a,
                accounts.user_a,
                amount_out,
                &[auth_seeds],
            )?;
        }
        emit!(ctx, SwapEvent { pool: pool_id, a_to_b, amount_in, amount_out })
    }

    #[derive(Accounts)]
    pub struct RemoveLiquidity {
        #[account(
            mut,
            has_one = vault_a @ DexErr::InvalidVault,
            has_one = vault_b @ DexErr::InvalidVault,
            has_one = brc1_prog @ DexErr::WrongTokenProgram,
        )]
        pub pool: Account<Pool>,
        #[account(
            mut,
            has_one = pool @ Error::WRONG_ACCOUNT,
            signed_by = owner @ DexErr::NotOwner,
        )]
        pub lp_pos: Account<LpPosition>,
        pub provider: Signer,
        #[account(mut)]
        pub user_a: Acc,
        #[account(mut)]
        pub user_b: Acc,
        #[account(mut)]
        pub vault_a: Acc,
        #[account(mut)]
        pub vault_b: Acc,
        pub brc1_prog: Program,
    }

    pub fn remove_liquidity(
        ctx: &Ctx,
        accounts: &mut RemoveLiquidity,
        lp_burn: u64,
        min_a: u64,
        min_b: u64,
    ) -> Result {
        require!(lp_burn > 0 && lp_burn <= accounts.lp_pos.shares, DexErr::ZeroLiquidity);
        require!(accounts.lp_pos.owner == accounts.provider.id(), DexErr::NotOwner);
        require!(
            accounts.user_a.id() != accounts.vault_a.id() && accounts.user_b.id() != accounts.vault_b.id(),
            DexErr::InvalidVault
        );
        let pool_id = accounts.pool.id();
        let total = accounts.pool.total_lp;
        let out_a = math::mul_div_floor(lp_burn, accounts.pool.reserve_a, total)?;
        let out_b = math::mul_div_floor(lp_burn, accounts.pool.reserve_b, total)?;
        require!(out_a > 0 || out_b > 0, DexErr::ZeroLiquidity);
        require!(out_a >= min_a && out_b >= min_b, DexErr::Slippage);

        // Checks-Effects-Interactions: burn LP shares and update reserves BEFORE token CPIs.
        accounts.lp_pos.shares = math::checked_sub(accounts.lp_pos.shares, lp_burn)?;
        accounts.pool.total_lp = math::checked_sub(accounts.pool.total_lp, lp_burn)?;
        accounts.pool.reserve_a = math::checked_sub(accounts.pool.reserve_a, out_a)?;
        accounts.pool.reserve_b = math::checked_sub(accounts.pool.reserve_b, out_b)?;
        accounts.lp_pos.save();
        accounts.pool.save();

        let auth_seeds: &[&[u8]] = &[b"auth", &pool_id];
        if out_a > 0 {
            std_cpi::brc1::transfer(ctx, accounts.brc1_prog.acc(), accounts.vault_a, accounts.user_a, out_a, &[auth_seeds])?;
        }
        if out_b > 0 {
            std_cpi::brc1::transfer(ctx, accounts.brc1_prog.acc(), accounts.vault_b, accounts.user_b, out_b, &[auth_seeds])?;
        }

        emit!(
            ctx,
            LiquidityEvent {
                pool: pool_id,
                provider: accounts.provider.id(),
                amount_a: out_a,
                amount_b: out_b,
                lp_delta: lp_burn,
                is_add: false,
            }
        )
    }
}
