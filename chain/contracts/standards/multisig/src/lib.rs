#![no_std]

use bombyx_contract::prelude::*;

const NONE: Id = [0; 32];
const MAX_MEMBERS: usize = 8;

const ACT_WITHDRAW: u8 = 0;
const ACT_TOKEN: u8 = 1;
const ACT_CONFIG: u8 = 2;
const BRC1_TRANSFER: u8 = 3;

#[program]
pub mod multisig {
    use super::*;

    pub fn create(
        ctx: &Ctx,
        accounts: &mut Create,
        tag: Bytes<32>,
        threshold: u8,
        n: u8,
        members: [u8; 256],
    ) -> Result {
        let count = usize::from(n);
        require!((1..=MAX_MEMBERS).contains(&count) && threshold >= 1 && threshold <= n, Error::BAD_ARGUMENT);
        require!(members[32 * count..].iter().all(|b| *b == 0), Error::BAD_ARGUMENT);
        for i in 0..count {
            let m = &members[32 * i..32 * i + 32];
            require!(m != NONE, Error::BAD_ARGUMENT);
            for j in 0..i {
                require!(m != &members[32 * j..32 * j + 32], Error::BAD_ARGUMENT);
            }
        }
        let creator = id_at(&members, 0);
        ctx.require_signer(&creator)?;
        let seeds: &[&[u8]] = &[b"msig", &creator, &tag];
        let data = Vault { threshold, n, seq: 0, tag, creator, since: 0 };
        let vault = accounts.vault.init_sized(seeds, data, Vault::LEN + 32 * count)?;
        vault.acc().write(Vault::LEN, &members[..32 * count]);
        Ok(())
    }

    pub fn deposit(_ctx: &Ctx, _accounts: &mut Deposit) -> Result {
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn propose(
        ctx: &Ctx,
        accounts: &mut Propose,
        proposer: Id,
        refund_to: Id,
        action: u8,
        program: Id,
        from: Id,
        to: Id,
        amount: u64,
        expiry: u64,
    ) -> Result {
        let Propose { vault, proposal } = accounts;
        let bit = member_bit(vault, &proposer)?;
        ctx.require_signer(&proposer)?;
        require!(refund_to != NONE && amount > 0 && expiry > ctx.height(), Error::BAD_ARGUMENT);
        match action {
            ACT_WITHDRAW => require!(program == NONE && from == NONE && to != NONE, Error::BAD_ARGUMENT),
            ACT_TOKEN => require!(program != NONE && from != NONE && to != NONE, Error::BAD_ARGUMENT),
            ACT_CONFIG => {
                require!(program == NONE, Error::BAD_ARGUMENT);
                new_size(vault, &from, &to, amount)?;
            }
            _ => return Err(Error::BAD_ARGUMENT),
        }
        let seq = vault.seq;
        vault.seq = seq.checked_add(1).ok_or(Error::OVERFLOW)?;
        let vid = vault.id();
        let data = Proposal { vault: vid, seq, proposer, refund_to, expiry, bits: bit, action, program, from, to, amount };
        proposal.init(&[b"prop", &vid, &seq.to_le_bytes()], data)?;
        emit!(ctx, ProposedEvent { vault: vid, seq, proposer })
    }

    pub fn approve(ctx: &Ctx, accounts: &mut Vote, member: Id) -> Result {
        let bit = vote(ctx, accounts, &member)?;
        let Vote { vault, proposal } = accounts;
        require!(proposal.bits & bit == 0, MultisigError::AlreadyApproved);
        proposal.bits |= bit;
        let approvals = count(proposal.bits, vault.n);
        emit!(ctx, ApprovedEvent { vault: vault.id(), seq: proposal.seq, member, approvals })
    }

    pub fn unapprove(ctx: &Ctx, accounts: &mut Vote, member: Id) -> Result {
        let bit = vote(ctx, accounts, &member)?;
        let Vote { vault, proposal } = accounts;
        require!(proposal.bits & bit != 0, MultisigError::NotApproved);
        proposal.bits &= !bit;
        let approvals = count(proposal.bits, vault.n);
        emit!(ctx, UnapprovedEvent { vault: vault.id(), seq: proposal.seq, member, approvals })
    }

    pub fn execute(ctx: &Ctx, accounts: &mut Execute) -> Result {
        let Execute { vault, proposal } = accounts;
        require!(ctx.height() <= proposal.expiry, Error::BAD_TIMING);
        require!(proposal.seq >= vault.since, MultisigError::Stale);
        require!(count(proposal.bits, vault.n) >= vault.threshold, MultisigError::BelowThreshold);
        if proposal.action == ACT_WITHDRAW {
            vault.acc().withdraw(&proposal.to, proposal.amount)?;
        } else if proposal.action == ACT_CONFIG {
            reconfigure(vault, &proposal.from, &proposal.to, proposal.amount)?;
        } else {
            let program = ctx.account(2)?.expect_id(&proposal.program)?;
            let from = ctx.account(3)?.expect_id(&proposal.from)?;
            let dst = ctx.account(4)?.expect_id(&proposal.to)?;
            let mut data = [BRC1_TRANSFER; 9];
            for (d, b) in data[1..].iter_mut().zip(proposal.amount.to_le_bytes()) {
                *d = b;
            }
            ctx.invoke(program, &[(from, true), (dst, true)], &data, &[&[b"msig", &vault.creator, &vault.tag]])?;
        }
        let seq = proposal.seq;
        let refund_to = proposal.refund_to;
        proposal.close_withdraw(&refund_to)?;
        emit!(ctx, ExecutedEvent { vault: vault.id(), seq })
    }

    pub fn cancel(ctx: &Ctx, accounts: &mut Cancel) -> Result {
        let Cancel { vault, proposal } = accounts;
        let (seq, proposer, refund_to) = (proposal.seq, proposal.proposer, proposal.refund_to);
        if ctx.height() <= proposal.expiry && proposal.seq >= vault.since {
            ctx.require_signer(&proposer)?;
        }
        proposal.close_withdraw(&refund_to)?;
        emit!(ctx, CanceledEvent { vault: vault.id(), seq })
    }

    fn vote(ctx: &Ctx, accounts: &Vote, member: &Id) -> Result<u8> {
        let bit = member_bit(&accounts.vault, member)?;
        ctx.require_signer(member)?;
        require!(ctx.height() <= accounts.proposal.expiry, Error::BAD_TIMING);
        require!(accounts.proposal.seq >= accounts.vault.since, MultisigError::Stale);
        Ok(bit)
    }

    fn new_size(vault: &Account<Vault>, from: &Id, to: &Id, threshold: u64) -> Result<usize> {
        require!(*from != NONE || *to != NONE, Error::BAD_ARGUMENT);
        if *from != NONE {
            member_index(vault, from)?;
        }
        if *to != NONE {
            require!(member_index(vault, to).is_err(), Error::BAD_ARGUMENT);
        }
        let n = usize::from(vault.n) + usize::from(*to != NONE) - usize::from(*from != NONE);
        require!((1..=MAX_MEMBERS).contains(&n) && threshold >= 1 && threshold <= n as u64, Error::BAD_ARGUMENT);
        Ok(n)
    }

    fn reconfigure(vault: &mut Account<Vault>, from: &Id, to: &Id, threshold: u64) -> Result {
        let new_n = new_size(vault, from, to, threshold)?;
        let n = usize::from(vault.n);
        let acc = vault.acc();
        let at = |i: usize| Vault::LEN + 32 * i;
        if new_n > n {
            acc.resize(at(new_n));
        }
        if *from == NONE {
            acc.write(at(n), to);
        } else {
            let slot = member_index(vault, from)?;
            let moved = if *to == NONE { acc.read_id(at(n - 1)) } else { *to };
            acc.write(at(slot), &moved);
        }
        if new_n < n {
            acc.resize(at(new_n));
        }
        vault.n = new_n as u8;
        vault.threshold = threshold as u8;
        vault.since = vault.seq;
        Ok(())
    }

    fn count(bits: u8, n: u8) -> u8 {
        let mask = if n >= 8 { 0xff } else { (1u8 << n) - 1 };
        (bits & mask).count_ones() as u8
    }

    fn member_bit(vault: &Account<Vault>, who: &Id) -> Result<u8> {
        Ok(1 << member_index(vault, who)?)
    }

    fn member_index(vault: &Account<Vault>, who: &Id) -> Result<usize> {
        for i in 0..usize::from(vault.n) {
            if vault.acc().read_id(Vault::LEN + 32 * i) == *who {
                return Ok(i);
            }
        }
        Err(MultisigError::NotMember.into())
    }

    fn id_at(b: &[u8; 256], i: usize) -> Id {
        let mut id = [0u8; 32];
        for (d, s) in id.iter_mut().zip(&b[32 * i..32 * i + 32]) {
            *d = *s;
        }
        id
    }

    #[event]
    pub struct ProposedEvent {
        pub vault: Id,
        pub seq: u64,
        pub proposer: Id,
    }

    #[event]
    pub struct ApprovedEvent {
        pub vault: Id,
        pub seq: u64,
        pub member: Id,
        pub approvals: u8,
    }

    #[event(name = "unapprov")]
    pub struct UnapprovedEvent {
        pub vault: Id,
        pub seq: u64,
        pub member: Id,
        pub approvals: u8,
    }

    #[event]
    pub struct ExecutedEvent {
        pub vault: Id,
        pub seq: u64,
    }

    #[event]
    pub struct CanceledEvent {
        pub vault: Id,
        pub seq: u64,
    }

    #[error_code]
    pub enum MultisigError {
        NotMember,
        AlreadyApproved,
        NotApproved,
        BelowThreshold,
        Stale,
    }
}

#[state(tag = b'V', trailing)]
pub struct Vault {
    pub threshold: u8,
    pub n: u8,
    pub seq: u64,
    pub tag: Bytes<32>,
    pub creator: Id,
    pub since: u64,
}

#[state(tag = b'P')]
pub struct Proposal {
    pub vault: Id,
    pub seq: u64,
    pub proposer: Id,
    pub refund_to: Id,
    pub expiry: u64,
    pub bits: u8,
    pub action: u8,
    pub program: Id,
    pub from: Id,
    pub to: Id,
    pub amount: u64,
}

fn members_ok(vault: &Account<Vault>) -> bool {
    vault.acc().len() == Vault::LEN + 32 * usize::from(vault.n)
}

#[derive(Accounts)]
pub struct Create {
    pub vault: Uninit<Vault>,
}

#[derive(Accounts)]
pub struct Deposit {
    #[account(mut, constraint = members_ok(vault))]
    pub vault: Account<Vault>,
}

#[derive(Accounts)]
pub struct Propose {
    #[account(mut, constraint = members_ok(vault))]
    pub vault: Account<Vault>,
    pub proposal: Uninit<Proposal>,
}

#[derive(Accounts)]
pub struct Vote {
    #[account(constraint = members_ok(vault))]
    pub vault: Account<Vault>,
    #[account(mut, has_one = vault)]
    pub proposal: Account<Proposal>,
}

#[derive(Accounts)]
pub struct Execute {
    #[account(mut, constraint = members_ok(vault))]
    pub vault: Account<Vault>,
    #[account(mut, has_one = vault)]
    pub proposal: Account<Proposal>,
}

#[derive(Accounts)]
pub struct Cancel {
    #[account(constraint = members_ok(vault))]
    pub vault: Account<Vault>,
    #[account(mut, has_one = vault)]
    pub proposal: Account<Proposal>,
}
