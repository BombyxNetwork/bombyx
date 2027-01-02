#![cfg_attr(target_arch = "wasm32", no_std)]

//! Reference Threshold Price Oracle for Bombyx DeFi protocols.
//!
//! Features:
//! - Zero-copy reporter registry stored in `#[state(trailing)]` via `TrailingSlice<Id>` (up to 16 reporters)
//! - M-of-N signer quorum enforced directly on `submit_price`
//! - Built-in staleness protection (`max_stale_secs`) on CPI-callable `read_price`

use bombyx_contract::prelude::*;

pub const MAX_REPORTERS: usize = 16;

#[state(tag = b'O', trailing)]
#[derive(Default)]
pub struct Feed {
    pub admin: Id,
    pub feed_id: u64,
    pub price: u64,
    pub updated_at: u64,
    pub round: u64,
    pub max_stale_secs: u64,
    pub decimals: u8,
    pub threshold: u8,
}

#[program]
pub mod oracle {
    use super::*;

    #[error_code]
    pub enum OracleErr {
        NotAdmin = 0,
        BadThreshold = 1,
        TooManyReporters = 2,
        DuplicateReporter = 3,
        InsufficientQuorum = 4,
        ZeroPrice = 5,
        StalePrice = 6,
    }

    #[event]
    pub struct PriceEvent {
        pub feed: Id,
        pub round: u64,
        pub price: u64,
        pub updated_at: u64,
    }

    #[derive(Accounts)]
    #[instruction(feed_id: u64, decimals: u8, max_stale_secs: u64, threshold: u8)]
    pub struct InitFeed {
        #[account(
            init,
            seeds = [b"feed", admin.id(), feed_id.to_le_bytes()],
            constraint = threshold >= 1 && (threshold as usize) <= MAX_REPORTERS @ OracleErr::BadThreshold,
            constraint = max_stale_secs > 0 @ Error::BAD_ARGUMENT,
            constraint = decimals <= 18 @ Error::BAD_ARGUMENT,
        )]
        pub feed: Account<Feed>,
        pub admin: Signer,
    }

    pub fn init_feed(
        _ctx: &Ctx,
        accounts: &mut InitFeed,
        feed_id: u64,
        decimals: u8,
        max_stale_secs: u64,
        threshold: u8,
    ) -> Result {
        accounts.feed.admin = accounts.admin.id();
        accounts.feed.feed_id = feed_id;
        accounts.feed.decimals = decimals;
        accounts.feed.max_stale_secs = max_stale_secs;
        accounts.feed.threshold = threshold;
        Ok(())
    }

    #[derive(Accounts)]
    pub struct AddReporter {
        #[account(mut, signed_by = admin @ OracleErr::NotAdmin)]
        pub feed: Account<Feed>,
    }

    pub fn add_reporter(_ctx: &Ctx, accounts: &mut AddReporter, reporter: Id) -> Result {
        require!(reporter != [0u8; 32], Error::BAD_ARGUMENT);
        let slice = accounts.feed.trailing_slice::<Id>();
        let len = slice.len();
        require!(len < MAX_REPORTERS, OracleErr::TooManyReporters);
        for i in 0..len {
            require!(slice.get(i)? != reporter, OracleErr::DuplicateReporter);
        }
        accounts.feed.save();
        let _ = slice.push(&reporter)?;
        Ok(())
    }

    #[derive(Accounts)]
    pub struct SubmitPrice {
        #[account(mut)]
        pub feed: Account<Feed>,
    }

    pub fn submit_price(ctx: &Ctx, accounts: &mut SubmitPrice, price: u64) -> Result {
        require!(price > 0, OracleErr::ZeroPrice);
        let slice = accounts.feed.trailing_slice::<Id>();
        let len = slice.len();
        let mut approvals: u8 = 0;
        for i in 0..len {
            let r = slice.get(i)?;
            if ctx.is_signer(&r) {
                approvals = approvals.saturating_add(1);
            }
        }
        require!(approvals >= accounts.feed.threshold, OracleErr::InsufficientQuorum);
        let now = ctx.time();
        require!(now >= accounts.feed.updated_at, OracleErr::StalePrice);
        accounts.feed.price = price;
        accounts.feed.updated_at = now;
        accounts.feed.round = accounts.feed.round.checked_add(1).ok_or(Error::OVERFLOW)?;
        emit!(
            ctx,
            PriceEvent {
                feed: accounts.feed.id(),
                round: accounts.feed.round,
                price,
                updated_at: now,
            }
        )
    }

    #[derive(Accounts)]
    pub struct ReadPrice {
        pub feed: Account<Feed>,
    }

    pub fn read_price(ctx: &Ctx, accounts: &mut ReadPrice) -> Result {
        require!(accounts.feed.round > 0, OracleErr::StalePrice);
        let age = ctx.time().checked_sub(accounts.feed.updated_at).ok_or(OracleErr::StalePrice)?;
        require!(age <= accounts.feed.max_stale_secs, OracleErr::StalePrice);
        let mut buf = [0u8; 17];
        buf[0..8].copy_from_slice(&accounts.feed.price.to_le_bytes());
        buf[8..16].copy_from_slice(&accounts.feed.updated_at.to_le_bytes());
        buf[16] = accounts.feed.decimals;
        ctx.set_return(&buf);
        Ok(())
    }
}
