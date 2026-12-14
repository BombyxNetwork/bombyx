use crate::amount::{ATOMS_PER_BOMX, Amount};

pub const ERA_BLOCKS: u64 = 262_800;

pub const REWARD_TABLE: [u64; 11] = [
    1_000_000_000,
    800_000_000,
    640_000_000,
    512_000_000,
    409_600_000,
    327_680_000,
    262_144_000,
    209_715_200,
    167_772_160,
    134_217_728,
    107_374_182,
];

pub const TAIL_REWARD: u64 = ATOMS_PER_BOMX;

pub fn era(height: u64) -> Option<u64> {
    height.checked_sub(1).map(|h| h / ERA_BLOCKS)
}

pub fn block_reward(height: u64) -> Amount {
    let atoms = match era(height) {
        None => 0,
        Some(e) => usize::try_from(e)
            .ok()
            .and_then(|i| REWARD_TABLE.get(i).copied())
            .unwrap_or(TAIL_REWARD),
    };
    Amount::from_atoms_unchecked_const(atoms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_matches_formula() {
        for (e, &v) in REWARD_TABLE.iter().enumerate() {
            let e = e as u32;
            let formula = (1_000_000_000u128 * 4u128.pow(e) / 5u128.pow(e)) as u64;
            assert_eq!(v, formula.max(TAIL_REWARD), "era {e}");
        }
        assert!(1_000_000_000u128 * 4u128.pow(11) / 5u128.pow(11) < TAIL_REWARD as u128);
    }

    #[test]
    fn boundaries() {
        assert_eq!(block_reward(0).atoms(), 0);
        assert_eq!(block_reward(1).atoms(), 1_000_000_000);
        assert_eq!(block_reward(ERA_BLOCKS).atoms(), 1_000_000_000);
        assert_eq!(block_reward(ERA_BLOCKS + 1).atoms(), 800_000_000);
        assert_eq!(block_reward(11 * ERA_BLOCKS).atoms(), 107_374_182);
        assert_eq!(block_reward(11 * ERA_BLOCKS + 1).atoms(), TAIL_REWARD);
        assert_eq!(block_reward(u64::MAX).atoms(), TAIL_REWARD);
    }

    #[test]
    fn era_issuance_matches_doc_table() {
        assert_eq!(REWARD_TABLE[0] * ERA_BLOCKS, 2_628_000 * ATOMS_PER_BOMX);
        assert_eq!(REWARD_TABLE[10] * ERA_BLOCKS, 28_217_935_029_600);
    }
}
