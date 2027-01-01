#![no_std]

use bombyx_contract::prelude::*;

const BRC1: Id = [0x21, 0x9e, 0x27, 0x02, 0x15, 0x57, 0x1d, 0xf4, 0xe3, 0x45, 0x37, 0xb6, 0xac, 0x6d, 0xbe, 0x87, 0x8d, 0x00, 0x89, 0x86, 0x4d, 0x55, 0xdc, 0x03, 0x9d, 0xe9, 0x2e, 0x67, 0x90, 0xc8, 0x9a, 0x1b];
const MAX_DRIP: u64 = 10_000_000_000;

#[program]
pub mod testtokens {
    use super::*;

    pub fn init(ctx: &Ctx, accounts: &mut Init, tag: Bytes<10>, decimals: u8) -> Result {
        let Init { mint, brc1 } = accounts;
        require!(decimals == 6, Error::BAD_ARGUMENT);
        check(ctx, *brc1, *mint, &tag)?;
        let auth = ctx.pda(ctx.program_id(), &[b"auth"])?;
        let mut b = Buf::new(0);
        b.short(&tag);
        b.put(&auth);
        b.put(&[decimals]);
        ctx.invoke(*brc1, &[(*mint, true)], b.bytes(), &[&[b"auth"]])
    }

    pub fn describe(ctx: &Ctx, accounts: &mut Describe, tag: Bytes<10>) -> Result {
        let Describe { mint, meta, brc1 } = accounts;
        check(ctx, *brc1, *mint, &tag)?;
        let mut b = Buf::new(6);
        b.short(&tag);
        b.short(&tag);
        b.short(b"");
        ctx.invoke(*brc1, &[(*mint, false), (*meta, true)], b.bytes(), &[&[b"auth"]])
    }

    pub fn drip(ctx: &Ctx, accounts: &mut Drip, tag: Bytes<10>, owner: Id, amount: u64) -> Result {
        let Drip { mint, account, brc1 } = accounts;
        check(ctx, *brc1, *mint, &tag)?;
        account.expect_id(&ctx.pda(&BRC1, &[b"acct", &mint.id(), &owner])?)?;
        require!(amount > 0 && amount <= MAX_DRIP, Error::BAD_ARGUMENT);
        if account.owner() != Some(BRC1) {
            let mut b = Buf::new(1);
            b.put(&owner);
            ctx.invoke(*brc1, &[(*mint, false), (*account, true)], b.bytes(), &[])?;
        }
        let mut b = Buf::new(2);
        b.put(&amount.to_le_bytes());
        ctx.invoke(*brc1, &[(*mint, true), (*account, true)], b.bytes(), &[&[b"auth"]])
    }

    fn check(ctx: &Ctx, brc1: Acc, mint: Acc, tag: &[u8]) -> Result {
        require!(tag == b"tUSDC" || tag == b"tUSDT", Error::BAD_ARGUMENT);
        brc1.expect_id(&BRC1)?;
        let auth = ctx.pda(ctx.program_id(), &[b"auth"])?;
        mint.expect_id(&ctx.pda(&BRC1, &[b"mint", &auth, tag])?)?;
        Ok(())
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

#[derive(Accounts)]
pub struct Init {
    #[account(mut)]
    pub mint: Acc,
    pub brc1: Acc,
}

#[derive(Accounts)]
pub struct Describe {
    pub mint: Acc,
    #[account(mut)]
    pub meta: Acc,
    pub brc1: Acc,
}

#[derive(Accounts)]
pub struct Drip {
    #[account(mut)]
    pub mint: Acc,
    #[account(mut)]
    pub account: Acc,
    pub brc1: Acc,
}
