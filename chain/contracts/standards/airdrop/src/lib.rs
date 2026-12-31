#![no_std]

use bombyx_contract::prelude::*;

const NONE: Id = [0; 32];
const MAX_DEPTH: usize = 24;
const PAGE_BITS: u32 = 4096;
const PAGE_BYTES: usize = 512;
const LEAF: &[u8] = b"bombyx/airdrop/leaf";
const NODE: &[u8] = b"bombyx/airdrop/node";

#[program]
pub mod airdrop {
    use super::*;

    pub fn create(ctx: &Ctx, accounts: &mut Create, tag: Bytes<32>, authority: Id, root: [u8; 48], count: u32, expiry: u64) -> Result {
        require!(authority != NONE && count > 0 && depth(count) <= MAX_DEPTH, Error::BAD_ARGUMENT);
        ctx.require_signer(&authority)?;
        let drop = accounts.drop.init(&[b"drop", &authority, &tag], Drop { authority, root, count, expiry, claimed: 0, tag })?;
        emit!(ctx, CreatedEvent { drop: drop.id(), authority, count })
    }

    pub fn fund(ctx: &Ctx, accounts: &mut Fund) -> Result {
        emit!(ctx, FundedEvent { drop: accounts.drop.id(), balance: accounts.drop.balance() })
    }

    pub fn claim(ctx: &Ctx, accounts: &mut Claim, index: u32, address: Id, amount: u64, proof: [u8; 48 * MAX_DEPTH]) -> Result {
        let Claim { drop, bits } = accounts;
        require!(ctx.mining_height() <= drop.expiry, Error::BAD_TIMING);
        require!(index < drop.count && amount > 0 && address != NONE, Error::BAD_ARGUMENT);
        let mut leaf = [0u8; 44];
        put(&mut leaf, 0, &index.to_le_bytes());
        put(&mut leaf, 4, &address);
        put(&mut leaf, 36, &amount.to_le_bytes());
        let mut node = ctx.sha384(LEAF, &leaf);
        let mut pair = [0u8; 96];
        for i in 0..depth(drop.count) {
            let sib = &proof[48 * i..48 * i + 48];
            if (index >> i) & 1 == 0 {
                put(&mut pair, 0, &node);
                put(&mut pair, 48, sib);
            } else {
                put(&mut pair, 0, sib);
                put(&mut pair, 48, &node);
            }
            node = ctx.sha384(NODE, &pair);
        }
        require!(node == drop.root, AirdropError::BadProof);
        let did = drop.id();
        let page = index / PAGE_BITS;
        let seeds: &[&[u8]] = &[b"bits", &did, &drop.root[..32], &page.to_le_bytes()];
        bits.expect_id(&ctx.pda(ctx.program_id(), seeds)?)?;
        if bits.owner().as_ref() != Some(ctx.program_id()) {
            bits.create_pda(seeds, PAGE_BYTES)?;
        }
        let bit = index % PAGE_BITS;
        let at = (bit / 8) as usize;
        let mask = 1u8 << (bit % 8);
        let byte = bits.read_u8(at);
        require!(byte & mask == 0, AirdropError::Claimed);
        bits.write_u8(at, byte | mask);
        drop.claimed = drop.claimed.checked_add(amount).ok_or(Error::OVERFLOW)?;
        drop.acc().withdraw(&address, amount)?;
        emit!(ctx, ClaimedEvent { drop: did, index, address, amount })
    }

    pub fn close(ctx: &Ctx, accounts: &mut Close, to: Id) -> Result {
        require!(to != NONE, Error::BAD_ARGUMENT);
        let drop = &mut accounts.drop;
        ctx.require_signer(&drop.authority)?;
        require!(ctx.mining_height() > drop.expiry, Error::BAD_TIMING);
        let did = drop.id();
        drop.close_withdraw(&to)?;
        emit!(ctx, ClosedEvent { drop: did })
    }

    pub fn close_bits(ctx: &Ctx, accounts: &mut CloseBits, page: u32, to: Id) -> Result {
        require!(to != NONE, Error::BAD_ARGUMENT);
        let CloseBits { drop, bits } = accounts;
        ctx.require_signer(&drop.authority)?;
        require!(ctx.mining_height() > drop.expiry, Error::BAD_TIMING);
        let did = drop.id();
        let seeds: &[&[u8]] = &[b"bits", &did, &drop.root[..32], &page.to_le_bytes()];
        bits.expect_id(&ctx.pda(ctx.program_id(), seeds)?)?;
        require!(bits.owner().as_ref() == Some(ctx.program_id()), Error::WRONG_ACCOUNT);
        let bal = bits.balance();
        bits.resize(0);
        if bal > 0 {
            bits.withdraw(&to, bal)?;
        }
        emit!(ctx, ReclaimEvent { drop: did, page })
    }

    fn depth(count: u32) -> usize {
        (32 - (count - 1).leading_zeros()) as usize
    }

    fn put(dst: &mut [u8], at: usize, src: &[u8]) {
        for (d, s) in dst[at..].iter_mut().zip(src) {
            *d = *s;
        }
    }

    #[event]
    pub struct CreatedEvent {
        pub drop: Id,
        pub authority: Id,
        pub count: u32,
    }

    #[event]
    pub struct FundedEvent {
        pub drop: Id,
        pub balance: u64,
    }

    #[event]
    pub struct ClaimedEvent {
        pub drop: Id,
        pub index: u32,
        pub address: Id,
        pub amount: u64,
    }

    #[event]
    pub struct ClosedEvent {
        pub drop: Id,
    }

    #[event]
    pub struct ReclaimEvent {
        pub drop: Id,
        pub page: u32,
    }

    #[error_code]
    pub enum AirdropError {
        BadProof,
        Claimed,
    }
}

#[state(tag = b'R')]
pub struct Drop {
    pub authority: Id,
    pub root: [u8; 48],
    pub count: u32,
    pub expiry: u64,
    pub claimed: u64,
    pub tag: Bytes<32>,
}

#[derive(Accounts)]
pub struct Create {
    pub drop: Uninit<Drop>,
}

#[derive(Accounts)]
pub struct Fund {
    #[account(mut)]
    pub drop: Account<Drop>,
}

#[derive(Accounts)]
pub struct Claim {
    #[account(mut)]
    pub drop: Account<Drop>,
    #[account(mut)]
    pub bits: Acc,
}

#[derive(Accounts)]
pub struct Close {
    #[account(mut)]
    pub drop: Account<Drop>,
}

#[derive(Accounts)]
pub struct CloseBits {
    pub drop: Account<Drop>,
    #[account(mut)]
    pub bits: Acc,
}
