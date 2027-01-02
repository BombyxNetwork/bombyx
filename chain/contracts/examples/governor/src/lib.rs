#![cfg_attr(target_arch = "wasm32", no_std)]

//! Reference Timelock + On-Chain DAO Governor contract for Bombyx.
//!
//! Lifecycle: `init_dao` -> `add_member` -> `propose` -> `cast_vote` -> `queue` -> (timelock delay) -> `execute` (or `cancel`).
//! Security properties:
//! - Deterministic `VoteReceipt` PDA per `(proposal, voter)` prevents double-voting
//! - Strict voting window (`created_at..=vote_end`), quorum, and majority enforcement
//! - Mandatory timelock execution delay (`eta = now + timelock_delay`) and bounded `grace_period` expiry

use bombyx_contract::math;
use bombyx_contract::prelude::*;

pub const STATUS_ACTIVE: u8 = 0;
pub const STATUS_QUEUED: u8 = 1;
pub const STATUS_EXECUTED: u8 = 2;
pub const STATUS_CANCELED: u8 = 3;

#[state(tag = b'D')]
#[derive(Default)]
pub struct Dao {
    pub admin: Id,
    pub dao_id: u64,
    pub quorum: u64,
    pub voting_period: u64,
    pub timelock_delay: u64,
    pub grace_period: u64,
    pub member_count: u64,
    pub proposal_count: u64,
}

#[state(tag = b'M')]
#[derive(Default)]
pub struct Member {
    pub dao: Id,
    pub voter: Id,
    pub weight: u64,
    pub active: bool,
}

#[state(tag = b'P')]
#[derive(Default)]
pub struct Proposal {
    pub dao: Id,
    pub proposal_id: u64,
    pub proposer: Id,
    pub action_hash: Id,
    pub created_at: u64,
    pub vote_end: u64,
    pub eta: u64,
    pub for_votes: u64,
    pub against_votes: u64,
    pub status: u8,
}

#[state(tag = b'V')]
#[derive(Default)]
pub struct VoteReceipt {
    pub proposal: Id,
    pub voter: Id,
    pub support: bool,
    pub weight: u64,
}

#[program]
pub mod governor {
    use super::*;

    #[error_code]
    pub enum GovErr {
        NotAdmin = 0,
        NotMember = 1,
        BadParams = 2,
        WrongProposalId = 3,
        VotingClosed = 4,
        VotingStillOpen = 5,
        QuorumNotMet = 6,
        TimelockNotReady = 7,
        ProposalExpired = 8,
        BadState = 9,
        NotAuthorized = 10,
    }

    #[event(name = "propose")]
    pub struct ProposeEvent {
        pub dao: Id,
        pub proposal_id: u64,
        pub proposer: Id,
        pub action_hash: Id,
    }

    #[event(name = "vote")]
    pub struct VoteEvent {
        pub proposal: Id,
        pub voter: Id,
        pub support: bool,
        pub weight: u64,
    }

    #[event(name = "exec")]
    pub struct ExecEvent {
        pub dao: Id,
        pub proposal_id: u64,
        pub action_hash: Id,
    }

    #[derive(Accounts)]
    #[instruction(dao_id: u64, quorum: u64, voting_period: u64, timelock_delay: u64, grace_period: u64)]
    pub struct InitDao {
        #[account(
            init,
            seeds = [b"dao", admin.id(), dao_id.to_le_bytes()],
            constraint = quorum > 0 && voting_period > 0 && timelock_delay > 0 && grace_period > 0 @ GovErr::BadParams,
        )]
        pub dao: Account<Dao>,
        pub admin: Signer,
    }

    pub fn init_dao(
        _ctx: &Ctx,
        accounts: &mut InitDao,
        dao_id: u64,
        quorum: u64,
        voting_period: u64,
        timelock_delay: u64,
        grace_period: u64,
    ) -> Result {
        accounts.dao.admin = accounts.admin.id();
        accounts.dao.dao_id = dao_id;
        accounts.dao.quorum = quorum;
        accounts.dao.voting_period = voting_period;
        accounts.dao.timelock_delay = timelock_delay;
        accounts.dao.grace_period = grace_period;
        Ok(())
    }

    #[derive(Accounts)]
    #[instruction(voter: Id, weight: u64)]
    pub struct AddMember {
        #[account(mut, signed_by = admin @ GovErr::NotAdmin)]
        pub dao: Account<Dao>,
        #[account(
            init,
            seeds = [b"mem", dao.id(), voter],
            constraint = voter != [0u8; 32] && weight > 0 @ GovErr::BadParams,
        )]
        pub member: Account<Member>,
    }

    pub fn add_member(_ctx: &Ctx, accounts: &mut AddMember, voter: Id, weight: u64) -> Result {
        accounts.dao.member_count = math::checked_add(accounts.dao.member_count, 1)?;
        accounts.member.dao = accounts.dao.id();
        accounts.member.voter = voter;
        accounts.member.weight = weight;
        accounts.member.active = true;
        Ok(())
    }

    #[derive(Accounts)]
    #[instruction(proposal_id: u64, action_hash: Id)]
    pub struct Propose {
        #[account(mut, constraint = proposal_id == dao.proposal_count @ GovErr::WrongProposalId)]
        pub dao: Account<Dao>,
        #[account(
            has_one = dao @ Error::WRONG_ACCOUNT,
            signed_by = voter @ GovErr::NotMember,
            constraint = member.active && member.weight > 0 @ GovErr::NotMember,
        )]
        pub member: Account<Member>,
        #[account(
            init,
            seeds = [b"prop", dao.id(), proposal_id.to_le_bytes()],
            constraint = action_hash != [0u8; 32] @ GovErr::BadParams,
        )]
        pub proposal: Account<Proposal>,
    }

    pub fn propose(ctx: &Ctx, accounts: &mut Propose, proposal_id: u64, action_hash: Id) -> Result {
        let now = ctx.time();
        let vote_end = math::checked_add(now, accounts.dao.voting_period)?;
        accounts.dao.proposal_count = math::checked_add(accounts.dao.proposal_count, 1)?;
        accounts.proposal.dao = accounts.dao.id();
        accounts.proposal.proposal_id = proposal_id;
        accounts.proposal.proposer = accounts.member.voter;
        accounts.proposal.action_hash = action_hash;
        accounts.proposal.created_at = now;
        accounts.proposal.vote_end = vote_end;
        accounts.proposal.status = STATUS_ACTIVE;
        emit!(
            ctx,
            ProposeEvent {
                dao: accounts.dao.id(),
                proposal_id,
                proposer: accounts.member.voter,
                action_hash,
            }
        )
    }

    #[derive(Accounts)]
    pub struct CastVote {
        #[account(constraint = proposal.status == STATUS_ACTIVE @ GovErr::BadState)]
        pub dao: Account<Dao>,
        #[account(
            mut,
            has_one = dao @ Error::WRONG_ACCOUNT,
        )]
        pub proposal: Account<Proposal>,
        #[account(
            has_one = dao @ Error::WRONG_ACCOUNT,
            signed_by = voter @ GovErr::NotMember,
            constraint = member.active && member.weight > 0 @ GovErr::NotMember,
        )]
        pub member: Account<Member>,
        #[account(init, seeds = [b"vote", proposal.id(), member.voter])]
        pub receipt: Account<VoteReceipt>,
    }

    pub fn cast_vote(ctx: &Ctx, accounts: &mut CastVote, support: bool) -> Result {
        let now = ctx.time();
        require!(now >= accounts.proposal.created_at && now <= accounts.proposal.vote_end, GovErr::VotingClosed);
        let w = accounts.member.weight;
        if support {
            accounts.proposal.for_votes = math::checked_add(accounts.proposal.for_votes, w)?;
        } else {
            accounts.proposal.against_votes = math::checked_add(accounts.proposal.against_votes, w)?;
        }
        accounts.receipt.proposal = accounts.proposal.id();
        accounts.receipt.voter = accounts.member.voter;
        accounts.receipt.support = support;
        accounts.receipt.weight = w;
        emit!(
            ctx,
            VoteEvent {
                proposal: accounts.proposal.id(),
                voter: accounts.member.voter,
                support,
                weight: w,
            }
        )
    }

    #[derive(Accounts)]
    pub struct Queue {
        pub dao: Account<Dao>,
        #[account(
            mut,
            has_one = dao @ Error::WRONG_ACCOUNT,
            constraint = proposal.status == STATUS_ACTIVE @ GovErr::BadState,
        )]
        pub proposal: Account<Proposal>,
    }

    pub fn queue(ctx: &Ctx, accounts: &mut Queue) -> Result {
        let now = ctx.time();
        require!(now > accounts.proposal.vote_end, GovErr::VotingStillOpen);
        require!(
            accounts.proposal.for_votes >= accounts.dao.quorum
                && accounts.proposal.for_votes > accounts.proposal.against_votes,
            GovErr::QuorumNotMet
        );
        accounts.proposal.eta = math::checked_add(now, accounts.dao.timelock_delay)?;
        accounts.proposal.status = STATUS_QUEUED;
        Ok(())
    }

    #[derive(Accounts)]
    pub struct Execute {
        pub dao: Account<Dao>,
        #[account(
            mut,
            has_one = dao @ Error::WRONG_ACCOUNT,
            constraint = proposal.status == STATUS_QUEUED @ GovErr::BadState,
        )]
        pub proposal: Account<Proposal>,
    }

    pub fn execute(ctx: &Ctx, accounts: &mut Execute) -> Result {
        let now = ctx.time();
        require!(now >= accounts.proposal.eta, GovErr::TimelockNotReady);
        let deadline = math::checked_add(accounts.proposal.eta, accounts.dao.grace_period)?;
        require!(now <= deadline, GovErr::ProposalExpired);
        accounts.proposal.status = STATUS_EXECUTED;
        emit!(
            ctx,
            ExecEvent {
                dao: accounts.dao.id(),
                proposal_id: accounts.proposal.proposal_id,
                action_hash: accounts.proposal.action_hash,
            }
        )
    }

    #[derive(Accounts)]
    pub struct Cancel {
        pub dao: Account<Dao>,
        #[account(
            mut,
            has_one = dao @ Error::WRONG_ACCOUNT,
            constraint = proposal.status == STATUS_ACTIVE || proposal.status == STATUS_QUEUED @ GovErr::BadState,
        )]
        pub proposal: Account<Proposal>,
    }

    pub fn cancel(ctx: &Ctx, accounts: &mut Cancel) -> Result {
        let authorized = ctx.is_signer(&accounts.dao.admin) || ctx.is_signer(&accounts.proposal.proposer);
        require!(authorized, GovErr::NotAuthorized);
        accounts.proposal.status = STATUS_CANCELED;
        Ok(())
    }
}
