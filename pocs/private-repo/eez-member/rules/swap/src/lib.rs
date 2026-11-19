//! An example external rule (SPEC 5.2): a swap of two assets between two member owners in
//! one match. `body = (asset ‖ u128(amount) ‖ to)` for leg 0, then for leg 1, zero-padded.
//! Leg `i` creates a note of asset `i`, amount `i`, for owner `to_i`. Both legs carry this
//! rule, so neither settles without the other's payment.
#![no_std]

use zone_rule::{
    RuleInput,
    sizes::{
        BODY,
        HASH,
    },
};

/// `asset ‖ u128(amount) ‖ to`: what leg `i` pays.
const PAYMENT: usize = HASH + 16 + HASH;

/// What one leg of the swap creates: `amount` of `asset` for the member owner `to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payment {
    pub asset: [u8; HASH],
    pub amount: u128,
    pub to: [u8; HASH],
}

impl Payment {
    fn decode(b: &[u8; PAYMENT]) -> Self {
        let (asset, rest) = b.split_first_chunk::<HASH>().expect("sized");
        let (amount, to) = rest.split_first_chunk::<16>().expect("sized");
        Self {
            asset: *asset,
            amount: u128::from_be_bytes(*amount),
            to: to.try_into().expect("sized"),
        }
    }
}

/// The body of a swap: leg 0's payment, then leg 1's.
pub fn body(payments: [Payment; 2]) -> [u8; BODY] {
    let mut b = [0u8; BODY];
    for (out, p) in b.chunks_exact_mut(PAYMENT).zip(payments) {
        out[..HASH].copy_from_slice(&p.asset);
        out[HASH..HASH + 16].copy_from_slice(&p.amount.to_be_bytes());
        out[HASH + 16..].copy_from_slice(&p.to);
    }
    b
}

/// The rule: both legs carry it, and this leg creates the payment the body gives its index.
/// It takes no private inputs.
pub fn holds(input: &RuleInput<'_>, _private: &[u8]) -> bool {
    let [v0, v1] = input.vkeys();
    let i = input.index() as usize;
    let want = Payment::decode(
        input.body()[i * PAYMENT..(i + 1) * PAYMENT]
            .try_into()
            .expect("sized"),
    );
    v0 == v1
        && input.created().any(|p| {
            *p.asset() == want.asset && p.amount() == want.amount && *p.owner() == want.to
        })
}
