#![no_std]

use bombyx_contract::prelude::*;

const NONE: Id = [0; 32];

const WANT_BOMX: u8 = 0;
const WANT_TOKEN: u8 = 1;

const OFFER_MIN: u64 = (400 + Offer::LEN as u64) * 1_000;
const HOLDER_MIN: u64 = (400 + TokenAccount::LEN as u64) * 1_000;

const BRC1_INIT_ACCOUNT: u8 = 1;
const BRC1_TRANSFER: u8 = 3;
const BRC1_CLOSE_ACCOUNT: u8 = 13;

#[program]
pub mod escrow {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    pub fn create(
        ctx: &Ctx,
        accounts: &mut Create,
        tag: Bytes<32>,
        maker: Id,
        refund_to: Id,
        give_amount: u64,
        want_kind: u8,
        want_mint: Id,
        want_amount: u64,
        expiry: u64,
    ) -> Result {
        ctx.require_signer(&maker)?;
        require!(refund_to != NONE && give_amount > 0 && want_amount > 0 && (expiry == 0 || expiry > ctx.height()), Error::BAD_ARGUMENT);
        match want_kind {
            WANT_BOMX => require!(want_mint == NONE, Error::BAD_ARGUMENT),
            WANT_TOKEN => require!(want_mint != NONE, Error::BAD_ARGUMENT),
            _ => return Err(Error::BAD_ARGUMENT),
        }
        let Create { offer, token_program, give_mint, holder, maker_src } = accounts;
        let (program, mint) = (token_program.id(), give_mint.id());
        let data =
            Offer { maker, refund_to, program, give_mint: mint, give_amount, want_kind, want_mint, want_amount, expiry, tag };
        let offer = offer.init(&[b"offer", &maker, &tag], data)?;
        let oid = offer.id();
        holder.expect_id(&holder_id(ctx, &program, &mint, &oid)?)?;
        if holder.owner() == Some(program) {
            token_account(*holder, &program, &mint, &oid)?;
        } else {
            let mut b = Buf::new(BRC1_INIT_ACCOUNT);
            b.id(&oid);
            ctx.invoke(*token_program, &[(*give_mint, false), (*holder, true)], b.bytes(), &[])?;
            offer.acc().transfer(*holder, HOLDER_MIN)?;
        }
        brc1_transfer(ctx, *token_program, *maker_src, *holder, give_amount, None)?;
        let extra = offer.balance().saturating_sub(OFFER_MIN);
        if extra > 0 {
            offer.acc().withdraw(&refund_to, extra)?;
        }
        emit!(ctx, CreatedEvent { offer: oid, maker, give_amount, want_amount })
    }

    pub fn take(ctx: &Ctx, accounts: &mut Take, give_amount: u64, want_amount: u64) -> Result {
        let Take { offer, token_program, holder, taker_dst } = accounts;
        token_program.expect_id(&offer.program)?;
        require!(offer.expiry == 0 || ctx.height() <= offer.expiry, Error::BAD_TIMING);
        require!(offer.want_amount == want_amount, EscrowError::TermsChanged);
        if offer.want_kind == WANT_BOMX {
            let paid = offer.balance().checked_sub(OFFER_MIN).ok_or(Error::INSUFFICIENT)?;
            require!(paid >= offer.want_amount, Error::INSUFFICIENT);
        } else {
            let (src, maker_dst) = (ctx.account(4)?, ctx.account(5)?);
            token_account(maker_dst, &token_program.id(), &offer.want_mint, &offer.maker)?;
            brc1_transfer(ctx, *token_program, src, maker_dst, offer.want_amount, None)?;
        }
        let amount = settle(ctx, offer, *token_program, *holder, *taker_dst)?;
        require!(amount >= give_amount, EscrowError::TermsChanged);
        emit!(ctx, TakenEvent { offer: offer.id(), taker_dst: taker_dst.id(), amount })?;
        let refund_to = offer.refund_to;
        offer.close_withdraw(&refund_to)
    }

    pub fn cancel(ctx: &Ctx, accounts: &mut Cancel) -> Result {
        let Cancel { offer, token_program, holder, maker_dst } = accounts;
        token_program.expect_id(&offer.program)?;
        if offer.expiry == 0 || ctx.height() <= offer.expiry {
            ctx.require_signer(&offer.maker)?;
        }
        token_account(*maker_dst, &token_program.id(), &offer.give_mint, &offer.maker)?;
        let amount = settle(ctx, offer, *token_program, *holder, *maker_dst)?;
        emit!(ctx, CanceledEvent { offer: offer.id(), amount })?;
        let refund_to = offer.refund_to;
        offer.close_withdraw(&refund_to)
    }

    fn settle(ctx: &Ctx, offer: &Account<Offer>, token_program: Acc, holder: Acc, dst: Acc) -> Result<u64> {
        let oid = offer.id();
        holder.expect_id(&holder_id(ctx, &offer.program, &offer.give_mint, &oid)?)?;
        let amount = token_account(holder, &offer.program, &offer.give_mint, &oid)?.amount;
        let seeds: &[&[u8]] = &[b"offer", &offer.maker, &offer.tag];
        if amount > 0 {
            brc1_transfer(ctx, token_program, holder, dst, amount, Some(seeds))?;
        }
        let mut b = Buf::new(BRC1_CLOSE_ACCOUNT);
        b.id(&offer.refund_to);
        ctx.invoke(token_program, &[(holder, true)], b.bytes(), &[seeds])?;
        Ok(amount)
    }

    fn brc1_transfer(ctx: &Ctx, program: Acc, from: Acc, to: Acc, amount: u64, signer: Option<&[&[u8]]>) -> Result {
        let mut b = Buf::new(BRC1_TRANSFER);
        b.u64(amount);
        match signer {
            Some(s) => ctx.invoke(program, &[(from, true), (to, true)], b.bytes(), &[s]),
            None => ctx.invoke(program, &[(from, true), (to, true)], b.bytes(), &[]),
        }
    }

    fn holder_id(ctx: &Ctx, program: &Id, mint: &Id, offer: &Id) -> Result<Id> {
        ctx.pda(program, &[b"acct", mint, offer])
    }

    fn token_account(a: Acc, program: &Id, mint: &Id, owner: &Id) -> Result<TokenAccount> {
        require!(a.owner().as_ref() == Some(program), Error::WRONG_ACCOUNT);
        let t = TokenAccount::read(a)?;
        require!(t.mint == *mint && t.owner == *owner, Error::WRONG_ACCOUNT);
        Ok(t)
    }

    #[event]
    pub struct CreatedEvent {
        pub offer: Id,
        pub maker: Id,
        pub give_amount: u64,
        pub want_amount: u64,
    }

    #[event]
    pub struct TakenEvent {
        pub offer: Id,
        pub taker_dst: Id,
        pub amount: u64,
    }

    #[event]
    pub struct CanceledEvent {
        pub offer: Id,
        pub amount: u64,
    }

    #[error_code]
    pub enum EscrowError {
        TermsChanged,
    }
}

#[state(tag = b'O')]
pub struct Offer {
    pub maker: Id,
    pub refund_to: Id,
    pub program: Id,
    pub give_mint: Id,
    pub give_amount: u64,
    pub want_kind: u8,
    pub want_mint: Id,
    pub want_amount: u64,
    pub expiry: u64,
    pub tag: Bytes<32>,
}

#[state(tag = b'A')]
pub struct TokenAccount {
    pub mint: Id,
    pub owner: Id,
    pub amount: u64,
    pub allowances: u32,
}

#[derive(Accounts)]
pub struct Create {
    pub offer: Uninit<Offer>,
    #[account(constraint = token_program.is_program())]
    pub token_program: Acc,
    pub give_mint: Acc,
    #[account(mut)]
    pub holder: Acc,
    #[account(mut)]
    pub maker_src: Acc,
}

#[derive(Accounts)]
pub struct Take {
    #[account(mut)]
    pub offer: Account<Offer>,
    #[account(address = offer.program)]
    pub token_program: Acc,
    #[account(mut)]
    pub holder: Acc,
    #[account(mut)]
    pub taker_dst: Acc,
}

#[derive(Accounts)]
pub struct Cancel {
    #[account(mut)]
    pub offer: Account<Offer>,
    #[account(address = offer.program)]
    pub token_program: Acc,
    #[account(mut)]
    pub holder: Acc,
    #[account(mut)]
    pub maker_dst: Acc,
}

struct Buf {
    b: [u8; 33],
    n: usize,
}

impl Buf {
    fn new(tag: u8) -> Self {
        let mut b = [0u8; 33];
        b[0] = tag;
        Self { b, n: 1 }
    }

    fn put(&mut self, x: &[u8]) {
        for (d, s) in self.b[self.n..].iter_mut().zip(x) {
            *d = *s;
        }
        self.n += x.len();
    }

    fn id(&mut self, x: &Id) {
        self.put(x);
    }

    fn u64(&mut self, x: u64) {
        self.put(&x.to_le_bytes());
    }

    fn bytes(&self) -> &[u8] {
        &self.b[..self.n]
    }
}
