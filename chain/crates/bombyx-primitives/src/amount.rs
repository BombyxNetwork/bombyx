use core::fmt;

pub const ATOMS_PER_BOMX: u64 = 100_000_000;

pub const MAX_AMOUNT: u64 = 1_000_000_000 * ATOMS_PER_BOMX;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Amount(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AmountError {
    #[error("amount {0} exceeds MAX_AMOUNT")]
    TooLarge(u64),
    #[error("amount arithmetic overflow")]
    Overflow,
    #[error("amount arithmetic underflow")]
    Underflow,
}

impl Amount {
    pub const ZERO: Self = Self(0);

    pub const fn from_atoms_unchecked_const(v: u64) -> Self {
        Self(v)
    }

    pub fn from_atoms(v: u64) -> Result<Self, AmountError> {
        if v > MAX_AMOUNT {
            Err(AmountError::TooLarge(v))
        } else {
            Ok(Self(v))
        }
    }

    pub fn atoms(self) -> u64 {
        self.0
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, AmountError> {
        let v = self.0.checked_add(rhs.0).ok_or(AmountError::Overflow)?;
        Self::from_atoms(v)
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, AmountError> {
        self.0.checked_sub(rhs.0).map(Self).ok_or(AmountError::Underflow)
    }

    pub fn sum<I: IntoIterator<Item = Amount>>(it: I) -> Result<Self, AmountError> {
        it.into_iter().try_fold(Self::ZERO, Self::checked_add)
    }
}

impl fmt::Debug for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Amount({self})")
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:08} BOMX", self.0 / ATOMS_PER_BOMX, self.0 % ATOMS_PER_BOMX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds() {
        assert!(Amount::from_atoms(MAX_AMOUNT).is_ok());
        assert_eq!(
            Amount::from_atoms(MAX_AMOUNT + 1),
            Err(AmountError::TooLarge(MAX_AMOUNT + 1))
        );
        let max = Amount::from_atoms(MAX_AMOUNT).unwrap();
        assert!(max.checked_add(Amount::from_atoms(1).unwrap()).is_err());
        assert_eq!(Amount::ZERO.checked_sub(Amount::from_atoms(1).unwrap()), Err(AmountError::Underflow));
    }

    #[test]
    fn sum_and_display() {
        let a = Amount::from_atoms(150_000_000).unwrap();
        assert_eq!(Amount::sum([a, a]).unwrap().atoms(), 300_000_000);
        assert_eq!(a.to_string(), "1.50000000 BOMX");
    }
}
