#![cfg_attr(target_arch = "wasm32", no_std)]

use bombyx_contract::math;
use bombyx_contract::prelude::*;
use bombyx_contract::std_cpi;

#[state(tag = b'A', trailing)]
#[derive(Default)]
pub struct LedgerVault {
    pub owner: Id,
    pub vault_id: u64,
    pub total: u64,
    pub fee_bps: u64,
}

#[program]
pub mod anchor_vault {
    use super::*;

    #[error_code]
    pub enum VaultErr {
        BadFee = 0,
        ZeroAmount = 1,
        NotOwner = 2,
    }

    #[event]
    pub struct EntryEvent {
        pub vault_id: u64,
        pub net: u64,
        pub fee: u64,
    }

    #[derive(Accounts)]
    #[instruction(vault_id: u64, fee_bps: u64)]
    pub struct OpenVault {
        #[account(
            init,
            seeds = [b"vault", owner.id(), vault_id.to_le_bytes()],
            constraint = fee_bps < math::BPS_DENOM @ VaultErr::BadFee,
        )]
        pub vault: Account<LedgerVault>,
        pub owner: Signer,
    }

    pub fn open_vault(_ctx: &Ctx, accounts: &mut OpenVault, vault_id: u64, fee_bps: u64) -> Result {
        accounts.vault.owner = accounts.owner.id();
        accounts.vault.vault_id = vault_id;
        accounts.vault.fee_bps = fee_bps;
        Ok(())
    }

    #[derive(Accounts)]
    #[instruction(vault_id: u64, amount: u64)]
    pub struct RecordOrInit {
        #[account(
            init_if_needed,
            seeds = [b"vault", owner.id(), vault_id.to_le_bytes()],
            constraint = amount > 0 @ VaultErr::ZeroAmount,
        )]
        pub vault: Account<LedgerVault>,
        pub owner: Signer,
    }

    pub fn record_or_init(ctx: &Ctx, accounts: &mut RecordOrInit, vault_id: u64, amount: u64) -> Result {
        if accounts.vault.owner == [0u8; 32] {
            accounts.vault.owner = accounts.owner.id();
            accounts.vault.vault_id = vault_id;
            accounts.vault.fee_bps = 100; // 1.00% default
        } else {
            require!(accounts.vault.owner == accounts.owner.id(), VaultErr::NotOwner);
        }
        let fee = math::bps_mul_floor(amount, accounts.vault.fee_bps)?;
        let net = math::checked_sub(amount, fee)?;
        accounts.vault.total = math::checked_add(accounts.vault.total, net)?;
        accounts.vault.save();
        let slice = accounts.vault.trailing_slice::<u64>();
        let _ = slice.push(&net)?;
        emit!(ctx, EntryEvent { vault_id, net, fee })?;
        Ok(())
    }

    #[derive(Accounts)]
    #[instruction(slots: u64)]
    pub struct GrowSlots {
        #[account(
            mut,
            signed_by = owner @ VaultErr::NotOwner,
            realloc = usize::try_from(slots)
                .ok()
                .and_then(|n| n.checked_mul(8))
                .and_then(|b| LedgerVault::LEN.checked_add(b))
                .ok_or(Error::OVERFLOW)?,
        )]
        pub vault: Account<LedgerVault>,
    }

    pub fn grow_slots(_ctx: &Ctx, accounts: &mut GrowSlots, slots: u64) -> Result {
        let want = usize::try_from(slots).map_err(|_| Error::OVERFLOW)?;
        let slice = accounts.vault.trailing_slice::<u64>();
        require!(slice.len() == want, Error::BAD_ARGUMENT);
        if want > 0 {
            slice.set(want - 1, &777)?;
        }
        Ok(())
    }

    #[derive(Accounts)]
    pub struct CloseToWallet {
        #[account(signed_by = owner @ VaultErr::NotOwner, close_withdraw = self.vault.owner)]
        pub vault: Account<LedgerVault>,
    }

    pub fn close_to_wallet(_ctx: &Ctx, _accounts: &mut CloseToWallet) -> Result {
        Ok(())
    }

    #[derive(Accounts)]
    pub struct CloseToAccount {
        #[account(signed_by = owner @ VaultErr::NotOwner, close = receiver)]
        pub vault: Account<LedgerVault>,
        #[account(mut)]
        pub receiver: Acc,
    }

    pub fn close_to_account(_ctx: &Ctx, _accounts: &mut CloseToAccount) -> Result {
        Ok(())
    }

    #[derive(Accounts)]
    pub struct ForwardToken {
        pub maybe_vault: MaybeAccount<LedgerVault>,
        pub token_prog: Program,
        #[account(mut)]
        pub from: Acc,
        #[account(mut)]
        pub to: Acc,
    }

    pub fn forward_token(ctx: &Ctx, accounts: &mut ForwardToken, amount: u64) -> Result {
        std_cpi::brc1::transfer(ctx, accounts.token_prog.acc(), accounts.from, accounts.to, amount, &[])?;
        let tag = u8::from(accounts.maybe_vault.is_initialized());
        ctx.set_return(&[tag]);
        Ok(())
    }
}
