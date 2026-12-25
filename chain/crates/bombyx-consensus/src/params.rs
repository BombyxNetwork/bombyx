use bombyx_crypto::Address;
use bombyx_primitives::{AsertParams, Target, U256, domain, tagged_hash32};
use bombyx_primitives::Amount;
use bombyx_primitives::reward::ERA_BLOCKS;
use bombyx_tx::{ChainId, Lock, TimedLock, TxOut};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsensusParams {
    pub network: &'static str,
    pub chain_id: ChainId,
    pub asert: AsertParams,
    pub genesis_target: Target,
    pub genesis_timestamp: u64,
    pub kernel_profile_id: u32,
    pub coinbase_maturity: u64,
    pub max_block_bytes: usize,
    pub max_block_gas: u64,
    pub mtp_window: usize,
    pub max_future_secs: u64,
    pub dev_fund: Address,
    pub ledger: LedgerParams,
    pub genesis_allocation: Vec<TxOut>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerParams {
    pub slot_secs: u64,
    pub epoch_len: u64,
    pub committee_size: u64,
    pub backup_after_slots: u64,
    pub final_depth: u64,
    pub max_slot_ahead_secs: u64,
    pub max_mined_ahead_secs: u64,
    pub window_blocks: u64,
    pub window_bytes: u64,
    pub final_threshold: u64,
    pub relaxed_threshold: u64,
    pub relaxed_depth: u64,
}

impl LedgerParams {
    pub const DEFAULT: Self = Self {
        slot_secs: 2,
        epoch_len: 10,
        committee_size: 401,
        backup_after_slots: 15,
        final_depth: 720,
        max_slot_ahead_secs: 1,
        max_mined_ahead_secs: 10,
        window_blocks: 60,
        window_bytes: 60 << 20,
        final_threshold: 268,
        relaxed_threshold: 241,
        relaxed_depth: 60,
    };
}

pub const KERNEL_DEV_HASH: u32 = 0;
pub const KERNEL_POUW_V2_DEVNET: u32 = 1;
pub const KERNEL_POUW_V2_PQ_M3B: u32 = 2;
pub const KERNEL_POUW_V2_PQ_M21: u32 = 3;
pub const KERNEL_POUW_V2_PQ_DEVNET: u32 = 4;

impl ConsensusParams {
    pub fn named(network: &str) -> Option<Self> {
        [Self::devnet(), Self::devnet_pouw(), Self::testnet()].into_iter().find(|p| p.network == network)
    }

    pub fn devnet() -> Self {
        let pow_limit = U256::from(0x7f_ffffu64) << 216;
        Self {
            network: "bombyx-devnet",
            chain_id: ChainId::from_network("bombyx-devnet"),
            asert: AsertParams { spacing_secs: 120, half_life_secs: 3_600, pow_limit },
            genesis_target: pow_limit,
            genesis_timestamp: 1_796_572_800,
            kernel_profile_id: KERNEL_DEV_HASH,
            coinbase_maturity: 500,
            max_block_bytes: 4 * 1024 * 1024,
            max_block_gas: 1_000_000_000,
            mtp_window: 11,
            max_future_secs: 2 * 60 * 60,
            dev_fund: Address(tagged_hash32(domain::DEV_FUND, b"bombyx-devnet")),
            ledger: LedgerParams::DEFAULT,
            genesis_allocation: Vec::new(),
        }
    }

    pub fn devnet_pouw() -> Self {
        let base = Self::devnet();
        Self {
            network: "bombyx-devnet-pouw",
            chain_id: ChainId::from_network("bombyx-devnet-pouw"),
            kernel_profile_id: KERNEL_POUW_V2_PQ_DEVNET,
            dev_fund: Address(tagged_hash32(domain::DEV_FUND, b"bombyx-devnet-pouw")),
            ..base
        }
    }

    pub fn testnet() -> Self {
        let base = Self::devnet_pouw();
        Self {
            network: "bombyx-testnet",
            chain_id: ChainId::from_network("bombyx-testnet"),
            genesis_timestamp: 1_796_659_200,
            dev_fund: Address(tagged_hash32(domain::DEV_FUND, b"bombyx-testnet")),
            ..base
        }
    }
}

pub const VESTING_MONTH: u64 = ERA_BLOCKS / 12;

pub fn vesting(total: Amount, address: Address, cliff: u64, months: u64) -> Option<Vec<TxOut>> {
    let total = total.atoms();
    let n = usize::try_from(months).ok().filter(|n| *n > 0)?;
    let each = total / months;
    let last = each.checked_add(total % months)?;
    (1..=months)
        .map(|k| {
            let unlock = VESTING_MONTH.checked_mul(k)?.checked_add(cliff)?;
            let value = Amount::from_atoms(if k == months { last } else { each }).ok().filter(|v| *v != Amount::ZERO)?;
            Some(TxOut { value, lock: Lock::Timed(TimedLock { address, unlock }) })
        })
        .collect::<Option<Vec<_>>>()
        .filter(|v| v.len() == n)
}
