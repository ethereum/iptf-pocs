//! Byte sizes of the formats a rule reads (SPEC 4.7 to 4.10). `zone_core::primitives::sizes`
//! re-exports them.

pub const HASH: usize = 32;
pub const ADDRESS: usize = 20;
/// 4.7: `asset ‖ u128(amount) ‖ owner ‖ data ‖ rho ‖ rseed`.
pub const NOTE: usize = HASH + 16 + HASH + HASH + HASH + HASH;
/// 4.8 rule 5: `token ‖ u128(amount) ‖ to`.
pub const WITHDRAWAL: usize = ADDRESS + 16 + ADDRESS;
/// 4.10: `vkey_0 ‖ vkey_1 ‖ body`.
pub const BODY: usize = 512;
pub const TERMS: usize = HASH + HASH + BODY;
/// 4.9: a place is a record and the `ak` of two readers.
pub const PLACE: usize = NOTE + 2 * HASH;
pub const SLOTS: usize = 4;
/// 4.9: `salt ‖ terms ‖` four consumed and four created places.
pub const LEG_PLAINTEXT: usize = HASH + TERMS + 2 * SLOTS * PLACE;
/// 4.8: `u8(index) ‖ u64(a_t) ‖ u64(a_z) ‖ withdrawal ‖` the leg plaintext.
pub const RULE_INPUT: usize = 1 + 8 + 8 + WITHDRAWAL + LEG_PLAINTEXT;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_spec() {
        assert_eq!(NOTE, 176, "4.7");
        assert_eq!(PLACE, 240, "4.9");
        assert_eq!(LEG_PLAINTEXT, 2528, "4.9");
        assert_eq!(WITHDRAWAL, 56, "4.8");
        assert_eq!(RULE_INPUT, 2601, "4.8");
    }
}
