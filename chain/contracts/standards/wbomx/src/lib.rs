#![no_std]

use bombyx_contract::prelude::*;

const BRC1: Id = [0x21, 0x9e, 0x27, 0x02, 0x15, 0x57, 0x1d, 0xf4, 0xe3, 0x45, 0x37, 0xb6, 0xac, 0x6d, 0xbe, 0x87, 0x8d, 0x00, 0x89, 0x86, 0x4d, 0x55, 0xdc, 0x03, 0x9d, 0xe9, 0x2e, 0x67, 0x90, 0xc8, 0x9a, 0x1b];
const TAG: &[u8] = b"wbomx";
const NAME: &[u8] = b"Wrapped BOMX";
const SYMBOL: &[u8] = b"WBOMX";
const DECIMALS: u8 = 8;
const MINT_MIN: u64 = (400 + Mint::LEN as u64) * 1_000;
const META_MIN: u64 = (400 + Metadata::LEN as u64) * 1_000;

const BRC1_INIT_MINT: u8 = 0;
const BRC1_MINT_TO: u8 = 2;
const BRC1_BURN: u8 = 4;
const BRC1_INIT_METADATA: u8 = 6;

#[program]
pub mod wbomx {
    use super::*;

    pub fn init(ctx: &Ctx, accounts: &mut Init) -> Result {
        let Init { vault, mint, meta, brc1 } = accounts;
        check_token(ctx, *brc1, *mint)?;
        let vault = vault.init(&[b"vault"], Vault { backing: 0, base: 0 })?;
        let auth = auth(ctx)?;
        let mut b = Buf::new(BRC1_INIT_MINT);
        b.short(TAG);
        b.put(&auth);
        b.put(&[DECIMALS]);
        ctx.invoke(*brc1, &[(*mint, true)], b.bytes(), &[&[b"auth"]])?;
        let mut b = Buf::new(BRC1_INIT_METADATA);
        b.short(NAME);
        b.short(SYMBOL);
        b.short(b"");
        ctx.invoke(*brc1, &[(*mint, false), (*meta, true)], b.bytes(), &[&[b"auth"]])?;
        vault.acc().transfer(*mint, MINT_MIN)?;
        vault.acc().transfer(*meta, META_MIN)?;
        let mut vault = vault;
        vault.base = vault.balance();
        emit!(ctx, InitEvent { mint: mint.id() })
    }

    pub fn wrap(ctx: &Ctx, accounts: &mut Wrap, amount: u64) -> Result {
        let Wrap { vault, mint, to, brc1 } = accounts;
        check_token(ctx, *brc1, *mint)?;
        require!(amount > 0, Error::BAD_ARGUMENT);
        let held = vault.balance().checked_sub(vault.base).ok_or(Error::INSUFFICIENT)?;
        let surplus = held.checked_sub(vault.backing).ok_or(Error::INSUFFICIENT)?;
        require!(surplus >= amount, Error::INSUFFICIENT);
        vault.backing = vault.backing.checked_add(amount).ok_or(Error::OVERFLOW)?;
        let mut b = Buf::new(BRC1_MINT_TO);
        b.put(&amount.to_le_bytes());
        ctx.invoke(*brc1, &[(*mint, true), (*to, true)], b.bytes(), &[&[b"auth"]])?;
        emit!(ctx, WrapEvent { to: to.id(), amount })
    }

    pub fn unwrap(ctx: &Ctx, accounts: &mut Unwrap, amount: u64, address: Id) -> Result {
        let Unwrap { vault, mint, from, brc1 } = accounts;
        check_token(ctx, *brc1, *mint)?;
        require!(amount > 0 && address != [0; 32], Error::BAD_ARGUMENT);
        let mut b = Buf::new(BRC1_BURN);
        b.put(&amount.to_le_bytes());
        ctx.invoke(*brc1, &[(*mint, true), (*from, true)], b.bytes(), &[])?;
        vault.backing = vault.backing.checked_sub(amount).ok_or(Error::INSUFFICIENT)?;
        vault.acc().withdraw(&address, amount)?;
        emit!(ctx, UnwrapEvent { from: from.id(), address, amount })
    }

    fn auth(ctx: &Ctx) -> Result<Id> {
        ctx.pda(ctx.program_id(), &[b"auth"])
    }

    fn check_token(ctx: &Ctx, brc1: Acc, mint: Acc) -> Result {
        brc1.expect_id(&BRC1)?;
        let auth = auth(ctx)?;
        mint.expect_id(&ctx.pda(&BRC1, &[b"mint", &auth, TAG])?)?;
        Ok(())
    }

    #[event]
    pub struct InitEvent {
        pub mint: Id,
    }

    #[event]
    pub struct WrapEvent {
        pub to: Id,
        pub amount: u64,
    }

    #[event]
    pub struct UnwrapEvent {
        pub from: Id,
        pub address: Id,
        pub amount: u64,
    }
}

struct Buf {
    b: [u8; 64],
    n: usize,
}

impl Buf {
    fn new(op: u8) -> Self {
        let mut b = [0u8; 64];
        b[0] = op;
        Self { b, n: 1 }
    }

    fn put(&mut self, x: &[u8]) {
        for (d, s) in self.b[self.n..].iter_mut().zip(x) {
            *d = *s;
        }
        self.n += x.len();
    }

    fn short(&mut self, x: &[u8]) {
        self.put(&[x.len() as u8]);
        self.put(x);
    }

    fn bytes(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

#[state(tag = b'W')]
pub struct Vault {
    pub backing: u64,
    pub base: u64,
}

#[state(tag = b'M')]
pub struct Mint {
    pub authority: Id,
    pub supply: u64,
    pub decimals: u8,
}

#[state(tag = b'D')]
pub struct Metadata {
    pub mint: Id,
    pub authority: Id,
    pub name: Bytes<32>,
    pub symbol: Bytes<10>,
    pub uri: Bytes<200>,
}

#[derive(Accounts)]
pub struct Init {
    pub vault: Uninit<Vault>,
    #[account(mut)]
    pub mint: Acc,
    #[account(mut)]
    pub meta: Acc,
    pub brc1: Acc,
}

#[derive(Accounts)]
pub struct Wrap {
    #[account(mut)]
    pub vault: Account<Vault>,
    #[account(mut)]
    pub mint: Acc,
    #[account(mut)]
    pub to: Acc,
    pub brc1: Acc,
}

#[derive(Accounts)]
pub struct Unwrap {
    #[account(mut)]
    pub vault: Account<Vault>,
    #[account(mut)]
    pub mint: Acc,
    #[account(mut)]
    pub from: Acc,
    pub brc1: Acc,
}
