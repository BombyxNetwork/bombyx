use wasmi::{CustomFuelCosts, OperatorCost};

pub const LOAD_PER_BYTE: u64 = 28;
pub const FRAME_BASE: u64 = 20_000;
pub const MEM_PAGE: u64 = 16_384;
pub const TABLE_ELEM: u64 = 64;
pub const CALL_BASE: u64 = 10_000;
pub const ACCOUNT_LOAD: u64 = 4_000;
pub const ACCOUNT_WRITE_BASE: u64 = 120_000;
pub const ACCOUNT_WRITE_PER_BYTE: u64 = 10;
pub const HOST_BASE: u64 = 50;
pub fn per_bytes(n: usize) -> u64 {
    (n as u64).div_ceil(4)
}
pub fn hash_bytes(n: usize) -> u64 {
    (n as u64).saturating_mul(2)
}
pub const HASH_BASE: u64 = 500;
pub const MLDSA_VERIFY: u64 = 500_000;
pub const PDA_CREATE: u64 = 2_000;

pub fn account_write(encoded_len: usize) -> u64 {
    ACCOUNT_WRITE_BASE.saturating_add(ACCOUNT_WRITE_PER_BYTE.saturating_mul(encoded_len as u64))
}

pub fn operator_costs() -> OperatorCost {
    OperatorCost { call: 5, call_indirect: 10, memory_grow: 100, ..OperatorCost::default() }
}

pub fn dynamic_costs() -> CustomFuelCosts {
    // 65_536 / 4 == 16_384 == MEM_PAGE, so wasmi charges dynamic memory.grow synchronously before allocating.
    CustomFuelCosts { bytes_copied_per_fuel: 4, fuel_per_bytes_translated: 1, fuel_per_bytes_validated: 1 }
}
