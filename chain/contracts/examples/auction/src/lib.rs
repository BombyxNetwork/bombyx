#![no_std]

use bombyx_contract::{Acc, Ctx, Error, Reader, Result, entrypoint, require};

entrypoint!(process);

const LEN: usize = 98;
const SELLER: usize = 1;
const END: usize = 33;
const RESERVE: usize = 41;
const LEADER: usize = 49;
const BEST: usize = 81;
const SETTLED: usize = 89;
const BOOK: usize = 90;

fn process(ctx: &Ctx, input: &[u8]) -> Result {
    let mut r = Reader::new(input);
    match r.u8()? {
        0 => {
            let tag = r.short_bytes(32)?;
            let seller = r.id()?;
            let end = r.u64()?;
            let reserve = r.u64()?;
            r.finish()?;
            ctx.require_signer(&seller)?;
            require!(end > ctx.height(), Error::BAD_TIMING);
            require!(reserve > 0, Error::BAD_ARGUMENT);
            let a = ctx.account(0)?;
            a.create_pda(&[b"auction", &seller, tag], LEN)?;
            a.write_u8(0, b'U');
            a.write(SELLER, &seller);
            a.write_u64(END, end);
            a.write_u64(RESERVE, reserve);
            a.write_u64(BOOK, a.balance());
            Ok(())
        }
        1 => {
            let bidder = r.id()?;
            r.finish()?;
            ctx.require_signer(&bidder)?;
            let a = load(ctx)?;
            require!(ctx.height() < a.read_u64(END), Error::BAD_TIMING);
            let bid = deposited(a)?;
            let best = a.read_u64(BEST);
            require!(bid >= a.read_u64(RESERVE) && bid > best, Error::INSUFFICIENT);
            if best > 0 {
                a.withdraw(&a.read_id(LEADER), best)?;
            }
            a.write(LEADER, &bidder);
            a.write_u64(BEST, bid);
            a.write_u64(BOOK, a.balance());
            Ok(())
        }
        2 => {
            r.finish()?;
            let a = load(ctx)?;
            require!(deposited(a)? == 0, Error::BAD_ARGUMENT);
            require!(ctx.height() >= a.read_u64(END) && a.read_u8(SETTLED) == 0, Error::BAD_TIMING);
            let best = a.read_u64(BEST);
            if best > 0 {
                a.withdraw(&a.read_id(SELLER), best)?;
            }
            a.write_u8(SETTLED, 1);
            a.write_u64(BOOK, a.balance());
            Ok(())
        }
        3 => {
            r.finish()?;
            let a = load(ctx)?;
            require!(deposited(a)? == 0, Error::BAD_ARGUMENT);
            require!(a.read_u8(SETTLED) == 1, Error::BAD_TIMING);
            let seller = a.read_id(SELLER);
            ctx.require_signer(&seller)?;
            a.close_withdraw(&seller)
        }
        _ => Err(Error::BAD_INSTRUCTION),
    }
}

fn load(ctx: &Ctx) -> Result<Acc> {
    let a = ctx.account(0)?.expect_owned(ctx)?.expect_writable()?;
    require!(a.len() == LEN && a.read_u8(0) == b'U', Error::WRONG_ACCOUNT);
    Ok(a)
}

fn deposited(a: Acc) -> Result<u64> {
    a.balance().checked_sub(a.read_u64(BOOK)).ok_or(Error::OVERFLOW)
}
