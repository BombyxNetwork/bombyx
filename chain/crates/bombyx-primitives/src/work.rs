use primitive_types::U256;

pub type Target = U256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsertParams {
    pub spacing_secs: i64,
    pub half_life_secs: i64,
    pub pow_limit: Target,
}

impl AsertParams {
    pub fn validate(&self) -> bool {
        self.spacing_secs > 0
            && self.half_life_secs > 0
            && !self.pow_limit.is_zero()
            && self.pow_limit < (U256::one() << 239)
            && round_to_compact(self.pow_limit) == self.pow_limit
    }
}

fn pow2_frac(frac: u16) -> u128 {
    let f = u128::from(frac);
    let poly = 195_766_423_245_049u128 * f + 971_821_376u128 * f * f + 5_127u128 * f * f * f
        + (1u128 << 47);
    65_536 + (poly >> 48)
}

pub fn asert_next_target(
    p: &AsertParams,
    anchor_target: Target,
    time_diff: i64,
    height_diff: u64,
) -> Target {
    debug_assert!(p.validate());
    let ideal = i128::from(p.spacing_secs) * i128::from(height_diff);
    let num = (i128::from(time_diff) - ideal) * 65_536;
    let exponent = num / i128::from(p.half_life_secs);
    let mut shifts = exponent >> 16;
    let frac = u16::try_from(exponent & 0xffff).expect("masked to 16 bits");

    let factor = U256::from(pow2_frac(frac));
    let mut next = anchor_target.min(p.pow_limit) * factor;
    shifts -= 16;
    if shifts <= 0 {
        next = match usize::try_from(-shifts) {
            Ok(r) if r < 256 => next >> r,
            _ => U256::zero(),
        };
    } else {
        match u32::try_from(shifts) {
            Ok(s) if s < 256 && next.leading_zeros() >= s => next <<= s as usize,
            _ => next = p.pow_limit,
        }
    }
    if next.is_zero() {
        U256::one()
    } else {
        round_to_compact(next.min(p.pow_limit))
    }
}

pub fn target_to_compact(t: Target) -> u32 {
    let mut size = t.bits().div_ceil(8);
    let mut mantissa = if size <= 3 { t.low_u64() << (8 * (3 - size)) } else { (t >> (8 * (size - 3))).low_u64() };
    if mantissa & 0x0080_0000 != 0 {
        mantissa >>= 8;
        size += 1;
    }
    u32::try_from(mantissa | ((size as u64) << 24)).unwrap_or(u32::MAX)
}

pub fn compact_to_target(c: u32) -> Option<Target> {
    let size = c >> 24;
    let word = c & 0x007f_ffff;
    if word != 0 && (c & 0x0080_0000 != 0 || size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32)) {
        return None;
    }
    Some(if size <= 3 { U256::from(word >> (8 * (3 - size))) } else { U256::from(word) << (8 * (size - 3) as usize) })
}

pub fn round_to_compact(t: Target) -> Target {
    compact_to_target(target_to_compact(t)).unwrap_or(U256::zero())
}

pub fn block_work(target: Target) -> U256 {
    if target.is_zero() {
        return U256::MAX;
    }
    if target == U256::MAX {
        return U256::one();
    }
    (!target / (target + U256::one())) + U256::one()
}

pub fn meets_target(value_be: &[u8; 32], target: Target) -> bool {
    U256::from_big_endian(value_be) <= target
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> AsertParams {
        AsertParams {
            spacing_secs: 120,
            half_life_secs: 3_600,
            pow_limit: round_to_compact((U256::one() << 236) - U256::one()),
        }
    }

    fn anchor() -> Target {
        U256::one() << 200
    }

    #[test]
    fn pow2_frac_endpoints() {
        assert_eq!(pow2_frac(0), 65_536);
        let v = pow2_frac(u16::MAX);
        assert!((131_040..131_072).contains(&v), "{v}");
        assert_eq!(pow2_frac(32_768), 92_674);
    }

    #[test]
    fn on_schedule_keeps_target() {
        let p = params();
        for h in [0u64, 1, 10, 10_000] {
            let t = i64::try_from(h).expect("small") * p.spacing_secs;
            assert_eq!(asert_next_target(&p, anchor(), t, h), anchor(), "h={h}");
        }
    }

    #[test]
    fn one_half_life_behind_doubles_ahead_halves() {
        let p = params();
        let h = 100u64;
        let on = i64::try_from(h).expect("small") * p.spacing_secs;
        assert_eq!(asert_next_target(&p, anchor(), on + p.half_life_secs, h), anchor() << 1);
        assert_eq!(asert_next_target(&p, anchor(), on - p.half_life_secs, h), anchor() >> 1);
        assert_eq!(
            asert_next_target(&p, anchor(), on - 3 * p.half_life_secs, h),
            anchor() >> 3
        );
    }

    #[test]
    fn monotonic_in_time() {
        let p = params();
        let mut prev = U256::zero();
        for dt in (-20_000i64..20_000).step_by(37) {
            let t = asert_next_target(&p, anchor(), 12_000 + dt, 100);
            assert!(t >= prev, "dt={dt}");
            prev = t;
        }
    }

    #[test]
    fn clamps() {
        let p = params();
        assert_eq!(asert_next_target(&p, anchor(), i64::MAX / 4, 1), p.pow_limit);
        assert_eq!(asert_next_target(&p, anchor(), -(i64::MAX / 4), 1), U256::one());
    }

    #[test]
    fn compact_vectors() {
        let h = |s: &str| U256::from_str_radix(s, 16).unwrap();
        assert_eq!(compact_to_target(0x1d00_ffff), Some(h("ffff") << 208));
        assert_eq!(target_to_compact(h("ffff") << 208), 0x1d00_ffff);
        assert_eq!(compact_to_target(0x0112_3456), Some(U256::from(0x12)));
        assert_eq!(target_to_compact(U256::from(0x12)), 0x0112_0000);
        assert_eq!(compact_to_target(0x0200_8000), Some(U256::from(0x80)));
        assert_eq!(target_to_compact(U256::from(0x80)), 0x0200_8000);
        assert_eq!(compact_to_target(0x0412_3456), Some(U256::from(0x1234_5600u64)));
        assert_eq!(target_to_compact(U256::from(0x1234_5600u64)), 0x0412_3456);
        assert_eq!(compact_to_target(0x0492_3456), None, "negative");
        assert_eq!(compact_to_target(0xff12_3456), None, "overflow");
        assert_eq!((target_to_compact(U256::zero()), compact_to_target(0)), (0, Some(U256::zero())));
        let t = (U256::one() << 239) - U256::one();
        assert_eq!(target_to_compact(t), 0x1e7f_ffff);
        assert_eq!(round_to_compact(t), U256::from(0x7f_ffffu64) << 216);
        assert!(round_to_compact(t) <= t);
        for k in [1u32, 7, 23, 24, 100, 200, 238] {
            let t = (U256::one() << k) + U256::from(12_345u64);
            let r = round_to_compact(t);
            assert!(r <= t && r > t >> 1, "k={k}");
            assert_eq!(compact_to_target(target_to_compact(r)), Some(r));
        }
    }

    #[test]
    fn asert_output_is_compact_exact() {
        let p = params();
        for dt in (-20_000i64..20_000).step_by(997) {
            let t = asert_next_target(&p, anchor(), 12_000 + dt, 100);
            assert_eq!(round_to_compact(t), t, "dt={dt}");
        }
    }

    #[test]
    fn work_math() {
        assert_eq!(block_work(U256::MAX), U256::one());
        assert_eq!(block_work((U256::one() << 255) - U256::one()), U256::from(2));
        assert!(block_work(U256::one() << 100) > block_work(U256::one() << 101));
        let mut v = [0u8; 32];
        v[31] = 5;
        assert!(meets_target(&v, U256::from(5)));
        assert!(!meets_target(&v, U256::from(4)));
    }
}
