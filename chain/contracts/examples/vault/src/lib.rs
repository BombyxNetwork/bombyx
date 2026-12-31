#![no_std]

use bombyx_contract::{Acc, Ctx, Error, Reader, Result, entrypoint, require};

entrypoint!(process);

const MAX_MEMBERS: usize = 8;
const HEAD: usize = 3;

fn process(ctx: &Ctx, input: &[u8]) -> Result {
    let mut r = Reader::new(input);
    match r.u8()? {
        0 => {
            let tag = r.short_bytes(32)?;
            let threshold = r.u8()?;
            let n = usize::from(r.u8()?);
            require!((1..=MAX_MEMBERS).contains(&n) && threshold >= 1 && usize::from(threshold) <= n, Error::BAD_ARGUMENT);
            let members = r.bytes(32 * n)?;
            r.finish()?;
            for i in 0..n {
                require!(&members[32 * i..32 * i + 32] != &[0u8; 32], Error::BAD_ARGUMENT);
                for j in 0..i {
                    require!(members[32 * i..32 * i + 32] != members[32 * j..32 * j + 32], Error::BAD_ARGUMENT);
                }
            }
            let creator = &members[..32];
            let mut c = [0u8; 32];
            c.copy_from_slice(creator);
            ctx.require_signer(&c)?;
            let v = ctx.account(0)?;
            v.create_pda(&[b"vault", creator, tag], HEAD + 32 * n)?;
            v.write(0, &[b'V', threshold, n as u8]);
            v.write(HEAD, members);
            Ok(())
        }
        1 => {
            let to = r.id()?;
            let amount = r.u64()?;
            r.finish()?;
            require!(to != [0u8; 32], Error::BAD_ARGUMENT);
            let v = load(ctx)?.expect_writable()?;
            let n = usize::from(v.read_u8(2));
            let mut approvals = 0u8;
            for i in 0..n {
                if ctx.is_signer(&v.read_id(HEAD + 32 * i)) {
                    approvals += 1;
                }
            }
            require!(approvals >= v.read_u8(1), Error::MISSING_SIGNER);
            v.withdraw(&to, amount)
        }
        2 => {
            r.finish()?;
            load(ctx).map(|_| ())
        }
        _ => Err(Error::BAD_INSTRUCTION),
    }
}

fn load(ctx: &Ctx) -> Result<Acc> {
    let v = ctx.account(0)?.expect_owned(ctx)?;
    require!(v.len() >= HEAD && v.read_u8(0) == b'V', Error::WRONG_ACCOUNT);
    Ok(v)
}
