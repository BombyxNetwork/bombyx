#![cfg_attr(test, allow(clippy::unwrap_used, clippy::cast_possible_truncation))]

pub mod amount;
pub mod hash;
pub mod reward;
pub mod work;

pub use amount::{ATOMS_PER_BOMX, Amount, AmountError, MAX_AMOUNT};
pub use hash::{
    HASH_LEN, Hash32, Hash48, ID_LEN, TaggedHasher, TaggedHasher32, domain, merkle_root, state_empty, state_leaf, state_root_of,
    state_node, tagged_hash, tagged_hash32, program_id, program_id_salted, system_program_id,
};
pub use primitive_types::U256;
pub use reward::block_reward;
pub use work::{
    AsertParams, Target, asert_next_target, block_work, compact_to_target, meets_target, round_to_compact,
    target_to_compact,
};
