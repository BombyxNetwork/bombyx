use std::collections::BTreeMap;

use bombyx_crypto::Address;
use bombyx_primitives::{Amount, U256};
use primitive_types::U512;

pub const MAX_FEE_BPS: u64 = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Split {
    pub credits: Vec<(Address, Amount)>,
    pub pool: Amount,
    pub shares: u64,
    pub work: U256,
}

pub fn pplns(newest_first: impl IntoIterator<Item = (Address, U256)>, window_work: U256, amount: Amount, fee_bps: u64) -> Result<Split, String> {
    if fee_bps > MAX_FEE_BPS {
        return Err(format!("fee_bps {fee_bps} exceeds {MAX_FEE_BPS}"));
    }
    let mut per: BTreeMap<Address, U256> = BTreeMap::new();
    let (mut total, mut shares) = (U256::zero(), 0u64);
    for (a, w) in newest_first {
        if total >= window_work {
            break;
        }
        total = total.checked_add(w).ok_or("window work overflow")?;
        let e = per.entry(a).or_default();
        *e = e.checked_add(w).ok_or("miner work overflow")?;
        shares += 1;
    }
    let a = u128::from(amount.atoms());
    let fee = a * u128::from(fee_bps) / u128::from(MAX_FEE_BPS);
    let dist = U512::from(a - fee);
    let mut credits = Vec::new();
    let mut paid = Amount::ZERO;
    if !total.is_zero() {
        let big_total = U512::from(total);
        for (addr, w) in per {
            let c = dist * U512::from(w) / big_total;
            let c = Amount::from_atoms(c.low_u64()).map_err(|e| e.to_string())?;
            if c > Amount::ZERO {
                paid = paid.checked_add(c).map_err(|e| e.to_string())?;
                credits.push((addr, c));
            }
        }
    }
    let pool = amount.checked_sub(paid).map_err(|e| e.to_string())?;
    Ok(Split { credits, pool, shares, work: total })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use bombyx_primitives::Hash32;

    use super::*;

    fn a(i: u8) -> Address {
        Address(Hash32([i; 32]))
    }
    fn amt(v: u64) -> Amount {
        Amount::from_atoms(v).unwrap()
    }
    fn w(v: u64) -> U256 {
        U256::from(v)
    }

    #[test]
    fn proportional_with_fee_and_remainder() {
        let s = pplns([(a(1), w(10)), (a(2), w(30)), (a(1), w(40)), (a(3), w(20))], w(100), amt(1000), 100).unwrap();
        assert_eq!(s.credits, vec![(a(1), amt(495)), (a(2), amt(297)), (a(3), amt(198))]);
        assert_eq!(s.pool, amt(10));
        assert_eq!((s.shares, s.work), (4, w(100)));
        let s = pplns([(a(1), w(1)), (a(2), w(1)), (a(3), w(1))], w(3), amt(1000), 0).unwrap();
        assert_eq!(s.credits.iter().map(|c| c.1.atoms()).sum::<u64>(), 999);
        assert_eq!(s.pool, amt(1));
    }

    #[test]
    fn window_stops_after_crossing_share() {
        let s = pplns([(a(1), w(10)), (a(2), w(10)), (a(3), w(10)), (a(4), w(1000))], w(25), amt(300), 0).unwrap();
        assert_eq!(s.credits, vec![(a(1), amt(100)), (a(2), amt(100)), (a(3), amt(100))]);
        assert_eq!((s.shares, s.work), (3, w(30)));
    }

    #[test]
    fn extremes() {
        let s = pplns(std::iter::empty(), w(10), amt(500), 100).unwrap();
        assert_eq!((s.credits.len(), s.pool), (0, amt(500)));
        let s = pplns([(a(1), w(5))], w(5), amt(500), MAX_FEE_BPS).unwrap();
        assert_eq!((s.credits.len(), s.pool), (0, amt(500)));
        assert!(pplns([(a(1), w(5))], w(5), amt(500), MAX_FEE_BPS + 1).is_err());
        let big = U256::MAX >> 2;
        let max = Amount::from_atoms(21_000_000 * 100_000_000).unwrap();
        let s = pplns([(a(1), big), (a(2), big), (a(3), big)], U256::MAX, max, 37).unwrap();
        let paid: u64 = s.credits.iter().map(|c| c.1.atoms()).sum();
        assert_eq!(paid + s.pool.atoms(), max.atoms());
        assert!(s.pool.atoms() >= max.atoms() * 37 / 10_000);
        assert!(pplns([(a(1), U256::MAX - 1), (a(2), w(2))], U256::MAX, amt(1), 0).is_err());
    }
}
