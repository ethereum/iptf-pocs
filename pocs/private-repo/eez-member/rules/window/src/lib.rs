//! A second example rule, written outside the zone's crates: a leg is valid only when its
//! anchor's batch time lies in `[not_before, not_after]`. `body = u64(not_before) ‖
//! u64(not_after)`, zero-padded.
#![no_std]

use zone_rule::{
    RuleInput,
    sizes::BODY,
};

pub fn body(not_before: u64, not_after: u64) -> [u8; BODY] {
    let mut b = [0u8; BODY];
    b[..8].copy_from_slice(&not_before.to_be_bytes());
    b[8..16].copy_from_slice(&not_after.to_be_bytes());
    b
}

/// It takes no private inputs.
pub fn holds(input: &RuleInput<'_>, _private: &[u8]) -> bool {
    let (from, rest) = input.body().split_first_chunk::<8>().expect("sized");
    let (to, _) = rest.split_first_chunk::<8>().expect("sized");
    (u64::from_be_bytes(*from)..=u64::from_be_bytes(*to)).contains(&input.batch_time())
}
