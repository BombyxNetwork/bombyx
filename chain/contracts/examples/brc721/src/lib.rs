#![cfg_attr(target_arch = "wasm32", no_std)]

//! Reference BRC-721 Non-Fungible Token (NFT) standard contract for Bombyx.
//!
//! Features:
//! - Deterministic Collection & NFT PDAs (`[b"col", authority, tag]` / `[b"nft", collection, token_id]`)
//! - Hard supply cap (`max_supply`) & irreversible `freeze_collection`
//! - Single-token delegated `approve` that is automatically cleared on every `transfer`
//! - Rent-reclaiming `burn` via `#[account(close_withdraw = self.nft.owner)]`

use bombyx_contract::math;
use bombyx_contract::prelude::*;

#[state(tag = b'C')]
#[derive(Default)]
pub struct Collection {
    pub authority: Id,
    pub max_supply: u64,
    pub minted: u64,
    pub burned: u64,
    pub frozen: bool,
    pub name: Bytes<32>,
    pub symbol: Bytes<12>,
}

#[state(tag = b'N')]
#[derive(Default)]
pub struct Nft {
    pub collection: Id,
    pub token_id: u64,
    pub owner: Id,
    pub approved: Id,
    pub uri: Bytes<128>,
}

#[program]
pub mod brc721 {
    use super::*;

    #[error_code]
    pub enum NftErr {
        NotAuthority = 0,
        NotOwnerOrApproved = 1,
        SupplyExceeded = 2,
        CollectionFrozen = 3,
        ZeroAddress = 4,
        BadMetadata = 5,
    }

    #[event(name = "nftmint")]
    pub struct MintEvent {
        pub collection: Id,
        pub token_id: u64,
        pub to: Id,
    }

    #[event(name = "nftxfer")]
    pub struct TransferEvent {
        pub collection: Id,
        pub token_id: u64,
        pub from: Id,
        pub to: Id,
    }

    #[event(name = "nftburn")]
    pub struct BurnEvent {
        pub collection: Id,
        pub token_id: u64,
        pub owner: Id,
    }

    #[derive(Accounts)]
    #[instruction(tag: Bytes<32>, name: Bytes<32>, symbol: Bytes<12>, max_supply: u64)]
    pub struct InitCollection {
        #[account(
            init,
            seeds = [b"col", authority.id(), tag.as_slice()],
            constraint = max_supply > 0 @ NftErr::SupplyExceeded,
            constraint = !name.as_slice().is_empty() && !symbol.as_slice().is_empty() @ NftErr::BadMetadata,
        )]
        pub collection: Account<Collection>,
        pub authority: Signer,
    }

    pub fn init_collection(
        _ctx: &Ctx,
        accounts: &mut InitCollection,
        tag: Bytes<32>,
        name: Bytes<32>,
        symbol: Bytes<12>,
        max_supply: u64,
    ) -> Result {
        let _ = tag;
        accounts.collection.authority = accounts.authority.id();
        accounts.collection.max_supply = max_supply;
        accounts.collection.name = name;
        accounts.collection.symbol = symbol;
        Ok(())
    }

    #[derive(Accounts)]
    #[instruction(token_id: u64, to: Id, uri: Bytes<128>)]
    pub struct Mint {
        #[account(
            mut,
            signed_by = authority @ NftErr::NotAuthority,
            constraint = !collection.frozen @ NftErr::CollectionFrozen,
            constraint = collection.minted < collection.max_supply @ NftErr::SupplyExceeded,
        )]
        pub collection: Account<Collection>,
        #[account(
            init,
            seeds = [b"nft", collection.id(), token_id.to_le_bytes()],
            constraint = to != [0u8; 32] @ NftErr::ZeroAddress,
        )]
        pub nft: Account<Nft>,
    }

    pub fn mint(ctx: &Ctx, accounts: &mut Mint, token_id: u64, to: Id, uri: Bytes<128>) -> Result {
        accounts.collection.minted = math::checked_add(accounts.collection.minted, 1)?;
        accounts.nft.collection = accounts.collection.id();
        accounts.nft.token_id = token_id;
        accounts.nft.owner = to;
        accounts.nft.approved = [0u8; 32];
        accounts.nft.uri = uri;
        emit!(
            ctx,
            MintEvent {
                collection: accounts.collection.id(),
                token_id,
                to,
            }
        )
    }

    #[derive(Accounts)]
    pub struct Approve {
        #[account(mut, signed_by = owner @ NftErr::NotOwnerOrApproved)]
        pub nft: Account<Nft>,
    }

    pub fn approve(_ctx: &Ctx, accounts: &mut Approve, delegate: Id) -> Result {
        accounts.nft.approved = delegate;
        Ok(())
    }

    #[derive(Accounts)]
    pub struct Transfer {
        #[account(mut)]
        pub nft: Account<Nft>,
    }

    pub fn transfer(ctx: &Ctx, accounts: &mut Transfer, to: Id) -> Result {
        require!(to != [0u8; 32], NftErr::ZeroAddress);
        let owner = accounts.nft.owner;
        let approved = accounts.nft.approved;
        let authorized = ctx.is_signer(&owner) || (approved != [0u8; 32] && ctx.is_signer(&approved));
        require!(authorized, NftErr::NotOwnerOrApproved);
        accounts.nft.owner = to;
        // Always clear previous delegate approval on ownership transfer.
        accounts.nft.approved = [0u8; 32];
        emit!(
            ctx,
            TransferEvent {
                collection: accounts.nft.collection,
                token_id: accounts.nft.token_id,
                from: owner,
                to,
            }
        )
    }

    #[derive(Accounts)]
    pub struct Burn {
        #[account(mut)]
        pub collection: Account<Collection>,
        #[account(
            mut,
            has_one = collection @ Error::WRONG_ACCOUNT,
            signed_by = owner @ NftErr::NotOwnerOrApproved,
            close_withdraw = self.nft.owner,
        )]
        pub nft: Account<Nft>,
    }

    pub fn burn(ctx: &Ctx, accounts: &mut Burn) -> Result {
        accounts.collection.burned = math::checked_add(accounts.collection.burned, 1)?;
        emit!(
            ctx,
            BurnEvent {
                collection: accounts.collection.id(),
                token_id: accounts.nft.token_id,
                owner: accounts.nft.owner,
            }
        )
    }

    #[derive(Accounts)]
    pub struct FreezeCollection {
        #[account(mut, signed_by = authority @ NftErr::NotAuthority)]
        pub collection: Account<Collection>,
    }

    pub fn freeze_collection(_ctx: &Ctx, accounts: &mut FreezeCollection) -> Result {
        accounts.collection.frozen = true;
        Ok(())
    }
}
