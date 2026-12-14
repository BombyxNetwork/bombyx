#![no_std]

use bombyx_contract::{Acc, Ctx, Error, Id, Result, instructions, require};

instructions! {
    instructions {
        0 => create(offer: mut, token_program, give_mint, holder: mut, maker_src: mut;
                    tag: bytes(32), maker: id, give_amount: u64, want_kind: u8, want_mint: id, want_amount: u64, expiry: u64);
        1 => take(offer: mut, token_program, holder: mut, taker_dst: mut);
        2 => cancel(offer: mut, token_program, holder: mut, maker_dst: mut);
    }
    events {
        created(offer: id, maker: id, give_amount: u64, want_amount: u64);
        taken(offer: id, taker_dst: id, amount: u64);
        canceled(offer: id, amount: u64);
    }
}

const NONE: Id = [0; 32];

const OFFER_LEN: usize = 187;
const O_MAKER: usize = 1;
const O_PROGRAM: usize = 33;
const O_GIVE_MINT: usize = 65;
const O_GIVE_AMOUNT: usize = 97;
const O_WANT_KIND: usize = 105;
const O_WANT_MINT: usize = 106;
const O_WANT_AMOUNT: usize = 138;
const O_EXPIRY: usize = 146;
const O_TAG: usize = 154;

const WANT_BOMX: u8 = 0;
const WANT_TOKEN: u8 = 1;

const OFFER_MIN: u64 = (400 + OFFER_LEN as u64) * 1_000;
const HOLDER_MIN: u64 = (400 + ACCT_LEN as u64) * 1_000;

const ACCT_LEN: usize = 73;
const A_MINT: usize = 1;
const A_OWNER: usize = 33;
const A_AMOUNT: usize = 65;
const BRC1_INIT_ACCOUNT: u8 = 1;
const BRC1_TRANSFER: u8 = 3;
const BRC1_CLOSE_ACCOUNT: u8 = 13;

#[allow(clippy::too_many_arguments)]
fn create(
    ctx: &Ctx,
    offer: Acc,
    token_program: Acc,
    give_mint: Acc,
    holder: Acc,
    maker_src: Acc,
    tag: &[u8],
    maker: Id,
    give_amount: u64,
    want_kind: u8,
    want_mint: Id,
    want_amount: u64,
    expiry: u64,
) -> Result {
    ctx.require_signer(&maker)?;
    require!(give_amount > 0 && want_amount > 0 && (expiry == 0 || expiry > ctx.height()), Error::BAD_ARGUMENT);
    match want_kind {
        WANT_BOMX => require!(want_mint == NONE, Error::BAD_ARGUMENT),
        WANT_TOKEN => require!(want_mint != NONE, Error::BAD_ARGUMENT),
        _ => return Err(Error::BAD_ARGUMENT),
    }
    require!(token_program.is_program(), Error::WRONG_ACCOUNT);
    let (prog, mint) = (token_program.id(), give_mint.id());
    offer.create_pda(&[b"offer", &maker, tag], OFFER_LEN)?;
    offer.write_u8(0, b'O');
    offer.write(O_MAKER, &maker);
    offer.write(O_PROGRAM, &prog);
    offer.write(O_GIVE_MINT, &mint);
    offer.write_u64(O_GIVE_AMOUNT, give_amount);
    offer.write_u8(O_WANT_KIND, want_kind);
    offer.write(O_WANT_MINT, &want_mint);
    offer.write_u64(O_WANT_AMOUNT, want_amount);
    offer.write_u64(O_EXPIRY, expiry);
    offer.write_u8(O_TAG, tag.len() as u8);
    offer.write(O_TAG + 1, tag);

    let oid = offer.id();
    holder.expect_id(&holder_id(ctx, &prog, &mint, &oid)?)?;
    if holder.owner() == Some(prog) {
        check_holder(holder, &prog, &mint, &oid)?;
    } else {
        let mut b = Buf::new(BRC1_INIT_ACCOUNT);
        b.id(&oid);
        ctx.invoke(token_program, &[(give_mint, false), (holder, true)], b.bytes(), &[])?;
        offer.transfer(holder, HOLDER_MIN)?;
    }
    brc1_transfer(ctx, token_program, maker_src, holder, give_amount, None)?;
    let extra = offer.balance().saturating_sub(OFFER_MIN);
    if extra > 0 {
        offer.withdraw(&maker, extra)?;
    }
    events::created(ctx, &oid, &maker, give_amount, want_amount)
}

fn take(ctx: &Ctx, offer: Acc, token_program: Acc, holder: Acc, taker_dst: Acc) -> Result {
    let o = load_offer(ctx, offer, token_program)?;
    let expiry = o.read_u64(O_EXPIRY);
    require!(expiry == 0 || ctx.height() <= expiry, Error::BAD_TIMING);
    let want = o.read_u64(O_WANT_AMOUNT);
    if o.read_u8(O_WANT_KIND) == WANT_BOMX {
        let paid = o.balance().checked_sub(OFFER_MIN).ok_or(Error::INSUFFICIENT)?;
        require!(paid >= want, Error::INSUFFICIENT);
    } else {
        let (src, maker_dst) = (ctx.account(4)?, ctx.account(5)?);
        check_maker_acct(o, token_program, maker_dst, &o.read_id(O_WANT_MINT))?;
        brc1_transfer(ctx, token_program, src, maker_dst, want, None)?;
    }
    let q = settle(ctx, o, token_program, holder, taker_dst)?;
    events::taken(ctx, &o.id(), &taker_dst.id(), q)?;
    close_offer(o)
}

fn cancel(ctx: &Ctx, offer: Acc, token_program: Acc, holder: Acc, maker_dst: Acc) -> Result {
    let o = load_offer(ctx, offer, token_program)?;
    let expiry = o.read_u64(O_EXPIRY);
    if expiry == 0 || ctx.height() <= expiry {
        ctx.require_signer(&o.read_id(O_MAKER))?;
    }
    check_maker_acct(o, token_program, maker_dst, &o.read_id(O_GIVE_MINT))?;
    let q = settle(ctx, o, token_program, holder, maker_dst)?;
    events::canceled(ctx, &o.id(), q)?;
    close_offer(o)
}

fn settle(ctx: &Ctx, o: Acc, token_program: Acc, holder: Acc, dst: Acc) -> Result<u64> {
    let (prog, oid) = (o.read_id(O_PROGRAM), o.id());
    holder.expect_id(&holder_id(ctx, &prog, &o.read_id(O_GIVE_MINT), &oid)?)?;
    check_holder(holder, &prog, &o.read_id(O_GIVE_MINT), &oid)?;
    let q = holder.read_u64(A_AMOUNT);
    let maker = o.read_id(O_MAKER);
    let mut tag = [0u8; 32];
    let tl = usize::from(o.read_u8(O_TAG));
    require!(tl <= 32, Error::WRONG_ACCOUNT);
    o.read(O_TAG + 1, &mut tag[..tl]);
    let seeds: &[&[u8]] = &[b"offer", &maker, &tag[..tl]];
    if q > 0 {
        brc1_transfer(ctx, token_program, holder, dst, q, Some(seeds))?;
    }
    let mut b = Buf::new(BRC1_CLOSE_ACCOUNT);
    b.id(&maker);
    ctx.invoke(token_program, &[(holder, true)], b.bytes(), &[seeds])?;
    Ok(q)
}

fn close_offer(o: Acc) -> Result {
    o.close_withdraw(&o.read_id(O_MAKER))
}

fn brc1_transfer(ctx: &Ctx, program: Acc, from: Acc, to: Acc, amount: u64, signer: Option<&[&[u8]]>) -> Result {
    let mut b = Buf::new(BRC1_TRANSFER);
    b.u64(amount);
    match signer {
        Some(s) => ctx.invoke(program, &[(from, true), (to, true)], b.bytes(), &[s]),
        None => ctx.invoke(program, &[(from, true), (to, true)], b.bytes(), &[]),
    }
}

fn holder_id(ctx: &Ctx, prog: &Id, mint: &Id, offer: &Id) -> Result<Id> {
    ctx.pda(prog, &[b"acct", mint, offer])
}

fn check_acct(a: Acc, prog: &Id, mint: &Id, owner: &Id) -> Result {
    require!(
        a.owner() == Some(*prog)
            && a.len() == ACCT_LEN
            && a.read_u8(0) == b'A'
            && a.read_id(A_MINT) == *mint
            && a.read_id(A_OWNER) == *owner,
        Error::WRONG_ACCOUNT
    );
    Ok(())
}

fn check_holder(holder: Acc, prog: &Id, mint: &Id, offer: &Id) -> Result {
    check_acct(holder, prog, mint, offer)
}

fn check_maker_acct(o: Acc, token_program: Acc, a: Acc, mint: &Id) -> Result {
    check_acct(a, &token_program.id(), mint, &o.read_id(O_MAKER))
}

fn load_offer(ctx: &Ctx, a: Acc, token_program: Acc) -> Result<Acc> {
    a.expect_owned(ctx)?;
    require!(a.len() == OFFER_LEN && a.read_u8(0) == b'O', Error::WRONG_ACCOUNT);
    token_program.expect_id(&a.read_id(O_PROGRAM))?;
    Ok(a)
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
