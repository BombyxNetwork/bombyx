//! Typed `no_std` CPI helpers for Bombyx genesis standard contracts (`brc1`, `wbomx`).

use crate::{Acc, Ctx, Id, Result};

/// Typed CPI wrappers for the genesis `brc1` fungible token standard (`op` tags match `brc1.idl.json`).
pub mod brc1 {
    use super::*;

    /// Opens a token account PDA for `owner` (`op = 1`).
    pub fn open(ctx: &Ctx, prog: Acc, mint: Acc, account: Acc, owner: &Id, pda_signers: &[&[&[u8]]]) -> Result {
        ctx.invoke_parts(prog, &[(mint, false), (account, true)], 1, &[owner], pda_signers)
    }

    /// Mints `amount` tokens into `to` (`op = 2`).
    pub fn mint(ctx: &Ctx, prog: Acc, mint: Acc, to: Acc, amount: u64, pda_signers: &[&[&[u8]]]) -> Result {
        let amt = amount.to_le_bytes();
        ctx.invoke_parts(prog, &[(mint, true), (to, true)], 2, &[&amt], pda_signers)
    }

    /// Transfers `amount` tokens from `from` to `to` (`op = 3`).
    pub fn transfer(ctx: &Ctx, prog: Acc, from: Acc, to: Acc, amount: u64, pda_signers: &[&[&[u8]]]) -> Result {
        let amt = amount.to_le_bytes();
        ctx.invoke_parts(prog, &[(from, true), (to, true)], 3, &[&amt], pda_signers)
    }

    /// Burns `amount` tokens from `from` (`op = 4`).
    pub fn burn(ctx: &Ctx, prog: Acc, mint: Acc, from: Acc, amount: u64, pda_signers: &[&[&[u8]]]) -> Result {
        let amt = amount.to_le_bytes();
        ctx.invoke_parts(prog, &[(mint, true), (from, true)], 4, &[&amt], pda_signers)
    }

    /// Transfers `amount` tokens using an allowance PDA (`op = 6`).
    #[allow(clippy::too_many_arguments)]
    pub fn transfer_from(
        ctx: &Ctx,
        prog: Acc,
        from: Acc,
        to: Acc,
        allowance: Acc,
        amount: u64,
        pda_signers: &[&[&[u8]]],
    ) -> Result {
        let amt = amount.to_le_bytes();
        ctx.invoke_parts(prog, &[(from, true), (to, true), (allowance, true)], 6, &[&amt], pda_signers)
    }

    /// Closes an empty token account and transfers its rent to `dest` (`op = 8`).
    pub fn close(ctx: &Ctx, prog: Acc, account: Acc, dest: Acc, pda_signers: &[&[&[u8]]]) -> Result {
        ctx.invoke_parts(prog, &[(account, true), (dest, true)], 8, &[], pda_signers)
    }
}

/// Typed CPI wrappers for the genesis `wbomx` wrapped BOMX standard (`op` tags match `wbomx.idl.json`).
pub mod wbomx {
    use super::*;

    /// Wraps `amount` BOMX atoms already deposited into `vault` and mints `to` (`op = 1`).
    #[allow(clippy::too_many_arguments)]
    pub fn wrap(
        ctx: &Ctx,
        prog: Acc,
        vault: Acc,
        mint: Acc,
        to: Acc,
        brc1_prog: Acc,
        amount: u64,
        pda_signers: &[&[&[u8]]],
    ) -> Result {
        let amt = amount.to_le_bytes();
        ctx.invoke_parts(
            prog,
            &[(vault, true), (mint, true), (to, true), (brc1_prog, false)],
            1,
            &[&amt],
            pda_signers,
        )
    }

    /// Unwraps `amount` wBOMX from `from` and withdraws native BOMX to `recipient` (`op = 2`).
    #[allow(clippy::too_many_arguments)]
    pub fn unwrap(
        ctx: &Ctx,
        prog: Acc,
        vault: Acc,
        mint: Acc,
        from: Acc,
        brc1_prog: Acc,
        amount: u64,
        recipient: &Id,
        pda_signers: &[&[&[u8]]],
    ) -> Result {
        let amt = amount.to_le_bytes();
        ctx.invoke_parts(
            prog,
            &[(vault, true), (mint, true), (from, true), (brc1_prog, false)],
            2,
            &[&amt, recipient],
            pda_signers,
        )
    }
}
