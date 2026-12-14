#![no_std]

use bombyx_contract::{Acc, Ctx, Error, Reader, Result, entrypoint, require};

entrypoint!(process);

const PAD_LEN: usize = 448 * 1024;
const MAX_ACCOUNT_DATA: usize = 64 * 1024;

static PAD: [u8; PAD_LEN] = {
    let mut a = [0u8; PAD_LEN];
    let mut x: u32 = 0x9e37_79b9;
    let mut i = 0;
    while i < PAD_LEN {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        a[i] = x as u8 | 1;
        i += 1;
    }
    a
};

fn process(ctx: &Ctx, input: &[u8]) -> Result {
    let mut r = Reader::new(input);
    match r.u8()? {
        0 => {
            let seed = r.u32()?;
            let len = r.u32()? as usize;
            r.finish()?;
            require(len <= MAX_ACCOUNT_DATA, Error::BAD_ARGUMENT)?;
            let a = ctx.account(0)?;
            a.create_pda(&[b"big", &seed.to_le_bytes()], len)?;
            fill(a, len, seed as u8);
            Ok(())
        }
        1 => {
            let n = r.u64()?;
            let space = usize::from(r.u16()?);
            let hops = r.u8()?;
            r.finish()?;
            let p = ctx.account(0)?;
            p.create_pda(&[b"p", &n.to_le_bytes()], space)?;
            fill(p, space, n as u8);
            chew(ctx, ctx.account(1)?, 2, hops)
        }
        2 => {
            let hops = r.u8()?;
            r.finish()?;
            chew(ctx, ctx.account(0)?, 1, hops)
        }
        _ => Err(Error::BAD_INSTRUCTION),
    }
}

fn fill(a: Acc, len: usize, tag: u8) {
    let mut chunk = [0u8; 1024];
    for (i, b) in chunk.iter_mut().enumerate() {
        *b = PAD[i] ^ tag;
    }
    let mut off = 0;
    while off < len {
        let k = (len - off).min(chunk.len());
        a.write(off, &chunk[..k]);
        off += k;
    }
}

fn chew(ctx: &Ctx, big: Acc, first: u8, hops: u8) -> Result {
    let mut buf = [0u8; MAX_ACCOUNT_DATA];
    let n = big.len().min(buf.len());
    big.read(0, &mut buf[..n]);
    let h = ctx.sha384(b"stress", &buf[..n]);
    let pad = core::hint::black_box(&PAD);
    require(pad[usize::from(h[0]) * 1024] != 0, Error::custom(1))?;
    if hops == 0 {
        return Ok(());
    }
    let mut accs = [(Acc(0), false); 8];
    accs[0] = (big, false);
    let rest = usize::from(hops) - 1;
    require(rest + 1 < accs.len(), Error::BAD_ARGUMENT)?;
    for k in 0..rest {
        accs[1 + k] = (ctx.account(first + 1 + k as u8)?, false);
    }
    ctx.invoke(ctx.account(first)?, &accs[..1 + rest], &[2, hops - 1], &[])
}
