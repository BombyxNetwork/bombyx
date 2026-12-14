#![no_std]

use bombyx_contract::{Acc, Ctx, Error, Id, Result, instructions, require};

instructions! {
    instructions {
        0 => create(vault: mut; tag: bytes(32), threshold: u8, n: u8, members: array(256));
        1 => deposit(vault: mut);
        2 => propose(vault: mut, proposal: mut; proposer: id, action: u8, program: id, from: id, to: id, amount: u64, expiry: u64);
        3 => approve(vault, proposal: mut; member: id);
        4 => unapprove(vault, proposal: mut; member: id);
        5 => execute(vault: mut, proposal: mut);
        6 => cancel(vault, proposal: mut);
    }
    events {
        proposed(vault: id, seq: u64, proposer: id);
        approved(vault: id, seq: u64, member: id, approvals: u8);
        unapprov(vault: id, seq: u64, member: id, approvals: u8);
        executed(vault: id, seq: u64);
        canceled(vault: id, seq: u64);
    }
    errors {
        NOT_MEMBER = 0;
        ALREADY_APPROVED = 1;
        NOT_APPROVED = 2;
        BELOW_THRESHOLD = 3;
    }
}

const NONE: Id = [0; 32];
const MAX_MEMBERS: usize = 8;

const V_THRESHOLD: usize = 1;
const V_N: usize = 2;
const V_SEQ: usize = 3;
const V_TAG: usize = 11;
const V_MEMBERS: usize = 44;

const PROP_LEN: usize = 187;
const P_VAULT: usize = 1;
const P_SEQ: usize = 33;
const P_PROPOSER: usize = 41;
const P_EXPIRY: usize = 73;
const P_BITS: usize = 81;
const P_ACTION: usize = 82;
const P_PROGRAM: usize = 83;
const P_FROM: usize = 115;
const P_TO: usize = 147;
const P_AMOUNT: usize = 179;

const ACT_WITHDRAW: u8 = 0;
const ACT_TOKEN: u8 = 1;
const BRC1_TRANSFER: u8 = 3;

fn create(ctx: &Ctx, vault: Acc, tag: &[u8], threshold: u8, n: u8, members: [u8; 256]) -> Result {
    let n = usize::from(n);
    require!((1..=MAX_MEMBERS).contains(&n) && threshold >= 1 && usize::from(threshold) <= n, Error::BAD_ARGUMENT);
    require!(members[32 * n..].iter().all(|b| *b == 0), Error::BAD_ARGUMENT);
    for i in 0..n {
        let m = &members[32 * i..32 * i + 32];
        require!(m != NONE, Error::BAD_ARGUMENT);
        for j in 0..i {
            require!(m != &members[32 * j..32 * j + 32], Error::BAD_ARGUMENT);
        }
    }
    let creator = id_at(&members, 0);
    ctx.require_signer(&creator)?;
    vault.create_pda(&[b"msig", &creator, tag], V_MEMBERS + 32 * n)?;
    vault.write_u8(0, b'V');
    vault.write_u8(V_THRESHOLD, threshold);
    vault.write_u8(V_N, n as u8);
    vault.write_u8(V_TAG, tag.len() as u8);
    vault.write(V_TAG + 1, tag);
    vault.write(V_MEMBERS, &members[..32 * n]);
    Ok(())
}

fn deposit(ctx: &Ctx, vault: Acc) -> Result {
    load_vault(ctx, vault).map(|_| ())
}

#[allow(clippy::too_many_arguments)]
fn propose(ctx: &Ctx, vault: Acc, proposal: Acc, proposer: Id, action: u8, program: Id, from: Id, to: Id, amount: u64, expiry: u64) -> Result {
    let (vault, n) = load_vault(ctx, vault)?;
    let bit = member_bit(vault, n, &proposer)?;
    ctx.require_signer(&proposer)?;
    require!(amount > 0 && expiry > ctx.height() && to != NONE, Error::BAD_ARGUMENT);
    match action {
        ACT_WITHDRAW => require!(program == NONE && from == NONE, Error::BAD_ARGUMENT),
        ACT_TOKEN => require!(program != NONE && from != NONE, Error::BAD_ARGUMENT),
        _ => return Err(Error::BAD_ARGUMENT),
    }
    let seq = vault.read_u64(V_SEQ);
    vault.write_u64(V_SEQ, seq.checked_add(1).ok_or(Error::OVERFLOW)?);
    let vid = vault.id();
    proposal.create_pda(&[b"prop", &vid, &seq.to_le_bytes()], PROP_LEN)?;
    proposal.write_u8(0, b'P');
    proposal.write(P_VAULT, &vid);
    proposal.write_u64(P_SEQ, seq);
    proposal.write(P_PROPOSER, &proposer);
    proposal.write_u64(P_EXPIRY, expiry);
    proposal.write_u8(P_BITS, bit);
    proposal.write_u8(P_ACTION, action);
    proposal.write(P_PROGRAM, &program);
    proposal.write(P_FROM, &from);
    proposal.write(P_TO, &to);
    proposal.write_u64(P_AMOUNT, amount);
    events::proposed(ctx, &vid, seq, &proposer)
}

fn approve(ctx: &Ctx, vault: Acc, proposal: Acc, member: Id) -> Result {
    let (vault, n, prop, bit) = vote(ctx, vault, proposal, &member)?;
    let bits = prop.read_u8(P_BITS);
    require!(bits & bit == 0, ALREADY_APPROVED);
    prop.write_u8(P_BITS, bits | bit);
    events::approved(ctx, &vault.id(), prop.read_u64(P_SEQ), &member, count(bits | bit, n))
}

fn unapprove(ctx: &Ctx, vault: Acc, proposal: Acc, member: Id) -> Result {
    let (vault, n, prop, bit) = vote(ctx, vault, proposal, &member)?;
    let bits = prop.read_u8(P_BITS);
    require!(bits & bit != 0, NOT_APPROVED);
    prop.write_u8(P_BITS, bits & !bit);
    events::unapprov(ctx, &vault.id(), prop.read_u64(P_SEQ), &member, count(bits & !bit, n))
}

fn execute(ctx: &Ctx, vault: Acc, proposal: Acc) -> Result {
    let (vault, n) = load_vault(ctx, vault)?;
    let prop = load_proposal(ctx, vault, proposal)?;
    require!(ctx.height() <= prop.read_u64(P_EXPIRY), Error::BAD_TIMING);
    require!(count(prop.read_u8(P_BITS), n) >= vault.read_u8(V_THRESHOLD), BELOW_THRESHOLD);
    let (to, amount) = (prop.read_id(P_TO), prop.read_u64(P_AMOUNT));
    if prop.read_u8(P_ACTION) == ACT_WITHDRAW {
        vault.withdraw(&to, amount)?;
    } else {
        let program = ctx.account(2)?.expect_id(&prop.read_id(P_PROGRAM))?;
        let from = ctx.account(3)?.expect_id(&prop.read_id(P_FROM))?;
        let dst = ctx.account(4)?.expect_id(&to)?;
        let mut data = [BRC1_TRANSFER; 9];
        for (d, b) in data[1..].iter_mut().zip(amount.to_le_bytes()) {
            *d = b;
        }
        let mut tag = [0u8; 32];
        let tl = usize::from(vault.read_u8(V_TAG));
        require!(tl <= 32, Error::WRONG_ACCOUNT);
        vault.read(V_TAG + 1, &mut tag[..tl]);
        let creator = vault.read_id(V_MEMBERS);
        ctx.invoke(program, &[(from, true), (dst, true)], &data, &[&[b"msig", &creator, &tag[..tl]]])?;
    }
    finish(ctx, vault, prop, true)
}

fn cancel(ctx: &Ctx, vault: Acc, proposal: Acc) -> Result {
    let (vault, _) = load_vault(ctx, vault)?;
    let prop = load_proposal(ctx, vault, proposal)?;
    if ctx.height() <= prop.read_u64(P_EXPIRY) {
        ctx.require_signer(&prop.read_id(P_PROPOSER))?;
    }
    finish(ctx, vault, prop, false)
}

fn finish(ctx: &Ctx, vault: Acc, prop: Acc, executed: bool) -> Result {
    let seq = prop.read_u64(P_SEQ);
    prop.close_withdraw(&prop.read_id(P_PROPOSER))?;
    if executed { events::executed(ctx, &vault.id(), seq) } else { events::canceled(ctx, &vault.id(), seq) }
}

fn vote(ctx: &Ctx, vault: Acc, proposal: Acc, member: &Id) -> Result<(Acc, usize, Acc, u8)> {
    let (vault, n) = load_vault(ctx, vault)?;
    let bit = member_bit(vault, n, member)?;
    ctx.require_signer(member)?;
    let prop = load_proposal(ctx, vault, proposal)?;
    require!(ctx.height() <= prop.read_u64(P_EXPIRY), Error::BAD_TIMING);
    Ok((vault, n, prop, bit))
}

fn count(bits: u8, n: usize) -> u8 {
    let mask = if n >= 8 { 0xff } else { (1u8 << n) - 1 };
    (bits & mask).count_ones() as u8
}

fn member_bit(vault: Acc, n: usize, who: &Id) -> Result<u8> {
    for i in 0..n {
        if vault.read_id(V_MEMBERS + 32 * i) == *who {
            return Ok(1 << i);
        }
    }
    Err(NOT_MEMBER)
}

fn id_at(b: &[u8; 256], i: usize) -> Id {
    let mut id = [0u8; 32];
    for (d, s) in id.iter_mut().zip(&b[32 * i..32 * i + 32]) {
        *d = *s;
    }
    id
}

fn load_vault(ctx: &Ctx, a: Acc) -> Result<(Acc, usize)> {
    a.expect_owned(ctx)?;
    require!(a.len() >= V_MEMBERS && a.read_u8(0) == b'V', Error::WRONG_ACCOUNT);
    let n = usize::from(a.read_u8(V_N));
    require!(a.len() == V_MEMBERS + 32 * n, Error::WRONG_ACCOUNT);
    Ok((a, n))
}

fn load_proposal(ctx: &Ctx, vault: Acc, a: Acc) -> Result<Acc> {
    a.expect_owned(ctx)?;
    require!(a.len() == PROP_LEN && a.read_u8(0) == b'P' && a.read_id(P_VAULT) == vault.id(), Error::WRONG_ACCOUNT);
    Ok(a)
}
