#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use bombyx_contract::{Ctx, Error, MAX_EVENT_DATA, Reader, Result, Writer, entrypoint, require};

entrypoint!(process);

fn process(ctx: &Ctx, input: &[u8]) -> Result {
    let mut r = Reader::new(input);
    let op = r.u8()?;
    let x = r.u32()?;
    r.finish()?;
    match op {
        0 => {
            let mut v = Vec::new();
            for i in 0..u64::from(x) {
                v.push(i);
            }
            let sum = v.iter().try_fold(0u64, |s, i| s.checked_add(*i)).ok_or(Error::OVERFLOW)?;
            let mut buf = [0u8; 12];
            let mut w = Writer::new(&mut buf);
            w.u32(x)?.u64(sum)?;
            ctx.set_return(w.finish());
            Ok(())
        }
        1 => {
            let mut data = [0u8; MAX_EVENT_DATA + 1];
            let n = (x as usize).min(data.len());
            for (i, b) in data.iter_mut().enumerate() {
                *b = i as u8;
            }
            let (a, b) = data[..n].split_at(n / 2);
            ctx.emit(b"sdkcheck", &[a, b])
        }
        2 => {
            require!(x != 0, Error::BAD_ARGUMENT);
            Ok(())
        }
        3 => {
            let mut v: Vec<u8> = Vec::with_capacity(x as usize);
            v.resize(x as usize, 7);
            require!(v.first() == Some(&7) && v.last() == Some(&7), Error::BAD_ARGUMENT);
            Ok(())
        }
        4 => ctx.account(0)?.create_pda(&[b"close"], x as usize),
        5 => {
            let a = ctx.account(0)?;
            match x {
                0 => a.close(ctx.account(1)?),
                1 => a.close_withdraw(&ctx.signer(0)),
                2 => a.close(a),
                _ => Err(Error::BAD_ARGUMENT),
            }
        }
        _ => Err(Error::BAD_INSTRUCTION),
    }
}
