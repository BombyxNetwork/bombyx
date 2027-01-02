//! Overflow-safe fixed-point and DeFi math helpers (`no_std`, zero floats).

use crate::{Error, Result};

/// 100% expressed in basis points (1 bps = 0.01%).
pub const BPS_DENOM: u64 = 10_000;

/// Checked addition returning [`Error::OVERFLOW`].
#[inline]
pub fn checked_add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(Error::OVERFLOW)
}

/// Checked subtraction returning [`Error::INSUFFICIENT`].
#[inline]
pub fn checked_sub(a: u64, b: u64) -> Result<u64> {
    a.checked_sub(b).ok_or(Error::INSUFFICIENT)
}

/// Checked multiplication returning [`Error::OVERFLOW`].
#[inline]
pub fn checked_mul(a: u64, b: u64) -> Result<u64> {
    a.checked_mul(b).ok_or(Error::OVERFLOW)
}

/// Checked division returning [`Error::BAD_ARGUMENT`] on division by zero.
#[inline]
pub fn checked_div(a: u64, b: u64) -> Result<u64> {
    a.checked_div(b).ok_or(Error::BAD_ARGUMENT)
}

/// Computes `floor(a * b / denom)` using full `u128` intermediate precision.
#[inline]
pub fn mul_div_floor(a: u64, b: u64, denom: u64) -> Result<u64> {
    if denom == 0 {
        return Err(Error::BAD_ARGUMENT);
    }
    let num = u128::from(a).saturating_mul(u128::from(b));
    let q = num / u128::from(denom);
    u64::try_from(q).map_err(|_| Error::OVERFLOW)
}

/// Computes `ceil(a * b / denom)` using full `u128` intermediate precision.
#[inline]
pub fn mul_div_ceil(a: u64, b: u64, denom: u64) -> Result<u64> {
    if denom == 0 {
        return Err(Error::BAD_ARGUMENT);
    }
    let d = u128::from(denom);
    let num = u128::from(a).saturating_mul(u128::from(b));
    let q = num.div_ceil(d);
    u64::try_from(q).map_err(|_| Error::OVERFLOW)
}

/// Applies a basis-points fee/ratio `floor(amount * bps / 10_000)`.
#[inline]
pub fn bps_mul_floor(amount: u64, bps: u64) -> Result<u64> {
    mul_div_floor(amount, bps, BPS_DENOM)
}

/// Applies a basis-points fee/ratio `ceil(amount * bps / 10_000)`.
#[inline]
pub fn bps_mul_ceil(amount: u64, bps: u64) -> Result<u64> {
    mul_div_ceil(amount, bps, BPS_DENOM)
}

/// Integer square root `floor(sqrt(x))` for `u128` (useful for constant-product AMM LP minting).
pub fn isqrt_u128(x: u128) -> u64 {
    if x == 0 {
        return 0;
    }
    let mut r = 1u128 << (x.ilog2().div_ceil(2));
    loop {
        let next = (r + x / r) >> 1;
        if next >= r {
            return r as u64;
        }
        r = next;
    }
}

/// Constant-product AMM output (`x * y = k`) with `fee_bps` deducted from `amount_in`.
pub fn cpmm_amount_out(amount_in: u64, reserve_in: u64, reserve_out: u64, fee_bps: u64) -> Result<u64> {
    if amount_in == 0 || reserve_in == 0 || reserve_out == 0 || fee_bps >= BPS_DENOM {
        return Err(Error::BAD_ARGUMENT);
    }
    let eff_in = u128::from(amount_in) * u128::from(BPS_DENOM - fee_bps);
    let num = eff_in.checked_mul(u128::from(reserve_out)).ok_or(Error::OVERFLOW)?;
    let den = u128::from(reserve_in)
        .checked_mul(u128::from(BPS_DENOM))
        .and_then(|v| v.checked_add(eff_in))
        .ok_or(Error::OVERFLOW)?;
    u64::try_from(num / den).map_err(|_| Error::OVERFLOW)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mul_div_and_isqrt_work_at_u64_extremes() {
        assert_eq!(mul_div_floor(u64::MAX, 2, 2), Ok(u64::MAX));
        assert_eq!(mul_div_floor(10, 3, 4), Ok(7));
        assert_eq!(mul_div_ceil(10, 3, 4), Ok(8));
        assert_eq!(mul_div_floor(10, 3, 0), Err(Error::BAD_ARGUMENT));
        assert_eq!(bps_mul_floor(10_000, 30), Ok(30));
        assert_eq!(bps_mul_ceil(101, 100), Ok(2));

        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(15), 3);
        assert_eq!(isqrt_u128(16), 4);
        assert_eq!(isqrt_u128(u128::from(u64::MAX) * u128::from(u64::MAX)), u64::MAX);

        // 0.30% fee CPMM swap: 1000 into (100_000, 100_000) pool -> floor(997 * 100_000 / 100_997) = 987
        assert_eq!(cpmm_amount_out(1_000, 100_000, 100_000, 30), Ok(987));
    }
}
