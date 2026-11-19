//! Credit-line arithmetic of SPEC 4.11, over the integers.
use crate::model::config::SECONDS_PER_DAY;
use k256::elliptic_curve::bigint::{
    NonZero,
    U256,
};

/// A rate is in parts per billion per year.
pub const RATE_SCALE: u64 = 1_000_000_000;
/// A haircut is in basis points.
pub const BASIS_POINTS: u64 = 10_000;
/// A price is base units of the quote asset per base unit of collateral, times 10^18 (4.16).
pub const PRICE_SCALE: u64 = 1_000_000_000_000_000_000;

/// Check 5: `principal + ceil(principal × rate × tenor / (10^9 × basis_days × 86400))`.
/// `None` when the result falls outside `[0, 2^128)`, which no `u128` field can equal.
pub fn repayment(
    principal: u128,
    rate_ppb: i64,
    tenor: u64,
    basis_days: u16,
) -> Option<u128> {
    // principal × |rate| × tenor < 2^(128 + 63 + 64), so it fits 256 bits.
    let num = U256::from_u128(principal)
        .wrapping_mul(&U256::from_u64(rate_ppb.unsigned_abs()))
        .wrapping_mul(&U256::from_u64(tenor));
    let den = U256::from_u64(RATE_SCALE * u64::from(basis_days) * SECONDS_PER_DAY);
    let den = Option::<NonZero<U256>>::from(NonZero::new(den))?;
    let (q, r) = num.div_rem(&den);
    let q = u128_of(&q)?;
    if rate_ppb >= 0 {
        let interest = q.checked_add(u128::from(r != U256::ZERO))?;
        principal.checked_add(interest)
    } else {
        // ceil of a negative quotient is minus the floor of its magnitude.
        principal.checked_sub(q)
    }
}

fn u128_of(x: &U256) -> Option<u128> {
    let words = x.to_words();
    if words[2] != 0 || words[3] != 0 {
        return None;
    }
    Some(u128::from(words[0]) | (u128::from(words[1]) << 64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_example() {
        // 4.11: 10,000,000 at 5.3% for 4 hours on a 360-day basis.
        assert_eq!(
            repayment(10_000_000, 53_000_000, 14_400, 360),
            Some(10_000_246)
        );
    }

    #[test]
    fn exact_division_has_no_rounding() {
        // 10^9 ppb (100%) for one 365-day year doubles the principal.
        assert_eq!(
            repayment(1_000, 1_000_000_000, 365 * 86_400, 365),
            Some(2_000)
        );
    }

    #[test]
    fn negative_rate_rounds_toward_positive_infinity() {
        // interest = ceil(-245.37) = -245
        assert_eq!(
            repayment(10_000_000, -53_000_000, 14_400, 360),
            Some(10_000_000 - 245)
        );
        assert_eq!(
            repayment(10, -2_000_000_000, 360 * 86_400, 360),
            None,
            "below zero"
        );
    }

    #[test]
    fn overflow_is_none() {
        assert_eq!(repayment(u128::MAX, 1, 86_400, 360), None);
        assert_eq!(repayment(u128::MAX, 0, 86_400, 360), Some(u128::MAX));
    }
}
