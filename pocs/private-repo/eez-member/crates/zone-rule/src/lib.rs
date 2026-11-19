//! What an external rule (SPEC 5.2) sees: typed views of its 2601-byte public input (4.8),
//! and, with the `guest` feature, the guest's entry point.
//!
//! A rule is a RISC Zero program, identified by its vkey (its image ID). The leg statement
//! verifies its receipt over the input; a host sees only the ELF and the input bytes.
#![cfg_attr(not(feature = "guest"), no_std)]

pub mod sizes;

use sizes::{
    ADDRESS,
    BODY,
    HASH,
    LEG_PLAINTEXT,
    NOTE,
    PLACE,
    RULE_INPUT,
    SLOTS,
    TERMS,
    WITHDRAWAL,
};

/// A program key: the image ID of a leg, rule or batch program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Vkey(pub [u8; HASH]);

/// The bytes `[o, o + N)` of `b`, which the caller has sized.
fn at<const N: usize>(b: &[u8], o: usize) -> &[u8; N] {
    b[o..o + N].try_into().expect("in bounds")
}

/// `u8(index) ‖ u64(a_t) ‖ u64(a_z) ‖ withdrawal ‖` the leg plaintext of 4.9.
#[derive(Clone, Copy)]
pub struct RuleInput<'a>(&'a [u8; RULE_INPUT]);

const WITHDRAWAL_AT: usize = 1 + 8 + 8;
const PLAINTEXT_AT: usize = WITHDRAWAL_AT + WITHDRAWAL;
const TERMS_AT: usize = PLAINTEXT_AT + HASH;
const BODY_AT: usize = TERMS_AT + 2 * HASH;
const CONSUMED_AT: usize = TERMS_AT + TERMS;
const CREATED_AT: usize = CONSUMED_AT + SLOTS * PLACE;
const _: () = assert!(PLAINTEXT_AT + LEG_PLAINTEXT == RULE_INPUT);

impl<'a> RuleInput<'a> {
    /// The input, if `b` has the length of 4.8 and a leg index of 0 or 1.
    pub fn parse(b: &'a [u8]) -> Option<Self> {
        let b: &[u8; RULE_INPUT] = b.try_into().ok()?;
        (b[0] <= 1).then_some(Self(b))
    }

    pub fn as_bytes(&self) -> &'a [u8; RULE_INPUT] {
        self.0
    }

    /// The leg's index in its match: 0 or 1.
    pub fn index(&self) -> u8 {
        self.0[0]
    }

    /// `a_t`: the batch time of the leg's anchor.
    pub fn batch_time(&self) -> u64 {
        u64::from_be_bytes(*at(self.0, 1))
    }

    /// `a_z`: the zone time of the leg's anchor.
    pub fn zone_time(&self) -> u64 {
        u64::from_be_bytes(*at(self.0, 9))
    }

    /// The leg's withdrawal record, or `None` for `0^56`.
    pub fn withdrawal(&self) -> Option<Withdrawal<'a>> {
        let w: &[u8; WITHDRAWAL] = at(self.0, WITHDRAWAL_AT);
        (*w != [0; WITHDRAWAL]).then_some(Withdrawal(w))
    }

    /// The salt the members of the match share.
    pub fn salt(&self) -> &'a [u8; HASH] {
        at(self.0, PLAINTEXT_AT)
    }

    /// `vkey_0` and `vkey_1` of the terms.
    pub fn vkeys(&self) -> [Vkey; 2] {
        [0, 1].map(|i| Vkey(*at(self.0, TERMS_AT + i * HASH)))
    }

    /// The body of the terms: the rule's content of the deal, shared by both legs.
    pub fn body(&self) -> &'a [u8; BODY] {
        at(self.0, BODY_AT)
    }

    /// The places the leg consumes, in nullifier slot order, without the unused ones.
    pub fn consumed(&self) -> impl Iterator<Item = Place<'a>> + 'a {
        places(self.0, CONSUMED_AT)
    }

    /// The places the leg creates, in commitment slot order, without the unused ones.
    pub fn created(&self) -> impl Iterator<Item = Place<'a>> + 'a {
        places(self.0, CREATED_AT)
    }
}

fn places(b: &[u8; RULE_INPUT], from: usize) -> impl Iterator<Item = Place<'_>> {
    (0..SLOTS)
        .map(move |j| Place(at(b, from + j * PLACE)))
        .filter(|p| *p.0 != [0; PLACE])
}

/// A withdrawal record, `token ‖ u128(amount) ‖ to`.
#[derive(Clone, Copy)]
pub struct Withdrawal<'a>(&'a [u8; WITHDRAWAL]);

impl<'a> Withdrawal<'a> {
    pub fn token(&self) -> &'a [u8; ADDRESS] {
        at(self.0, 0)
    }

    pub fn amount(&self) -> u128 {
        u128::from_be_bytes(*at(self.0, ADDRESS))
    }

    pub fn to(&self) -> &'a [u8; ADDRESS] {
        at(self.0, ADDRESS + 16)
    }
}

/// A place of the leg plaintext: a note or a deposit voucher, then the `ak` of its readers.
#[derive(Clone, Copy)]
pub struct Place<'a>(&'a [u8; PLACE]);

impl<'a> Place<'a> {
    /// The 176-byte record, in the note layout of 4.7.
    pub fn record(&self) -> &'a [u8; NOTE] {
        at(self.0, 0)
    }

    pub fn asset(&self) -> &'a [u8; HASH] {
        at(self.0, 0)
    }

    pub fn amount(&self) -> u128 {
        u128::from_be_bytes(*at(self.0, HASH))
    }

    /// The owner; a voucher's lock.
    pub fn owner(&self) -> &'a [u8; HASH] {
        at(self.0, HASH + 16)
    }

    /// The note's rule data, or zero bytes.
    pub fn data(&self) -> &'a [u8; HASH] {
        at(self.0, 2 * HASH + 16)
    }

    /// The `ak` of the first and second readers, zero where there is none.
    pub fn readers(&self) -> [&'a [u8; HASH]; 2] {
        [at(self.0, NOTE), at(self.0, NOTE + HASH)]
    }

    /// A voucher's place has both reader fields zero; a note's has a nonzero first reader.
    pub fn is_voucher(&self) -> bool {
        *self.readers()[0] == [0; HASH]
    }
}

/// A rule guest's `main`: reads the 2601-byte input, then the rule's private inputs (SPEC
/// 5.2) to the end of stdin, and commits the input as the journal when `holds` accepts.
#[cfg(feature = "guest")]
pub fn run(holds: fn(&RuleInput<'_>, &[u8]) -> bool) {
    use risc0_zkvm::guest::env;
    use std::io::Read;

    let mut buf = Vec::new();
    env::stdin()
        .read_to_end(&mut buf)
        .expect("the zkVM's stdin reads to its end");
    assert!(buf.len() >= RULE_INPUT, "rule input");
    let (input, private) = buf.split_at(RULE_INPUT);
    let input = RuleInput::parse(input).expect("rule input");
    assert!(holds(&input, private), "rule");
    env::commit_slice(input.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn views_read_their_fields() {
        let mut b = [0u8; RULE_INPUT];
        b[0] = 1;
        b[1..9].copy_from_slice(&7u64.to_be_bytes());
        b[9..17].copy_from_slice(&5u64.to_be_bytes());
        b[BODY_AT] = 0xbb;
        let created = CREATED_AT + PLACE;
        b[created] = 0xaa;
        b[created + HASH..created + HASH + 16].copy_from_slice(&9u128.to_be_bytes());
        b[created + NOTE] = 1;
        let i = RuleInput::parse(&b).expect("well formed");
        assert_eq!((i.index(), i.batch_time(), i.zone_time()), (1, 7, 5));
        assert!(i.withdrawal().is_none());
        assert_eq!(i.body()[0], 0xbb);
        assert_eq!(i.consumed().count(), 0);
        let p = i.created().next().expect("one created place");
        assert_eq!((p.asset()[0], p.amount(), p.is_voucher()), (0xaa, 9, false));
        b[0] = 2;
        assert!(RuleInput::parse(&b).is_none());
        assert!(RuleInput::parse(&b[1..]).is_none());
    }
}
