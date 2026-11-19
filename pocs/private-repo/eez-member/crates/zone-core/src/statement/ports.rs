//! What the statements need from where they run. The guests verify proofs, which adds an
//! assumption to the receipt; a host checks the claim natively or skips it.
use zone_rule::{
    RuleInput,
    Vkey,
};

/// Checks the proof of an external rule over its public input (SPEC 4.8). `false` makes the
/// leg invalid.
pub trait RuleVerifier {
    fn verify(&mut self, vkey: &Vkey, input: &RuleInput<'_>) -> bool;
}

/// Checks the proof of a leg that a batch settles (SPEC 4.10) against the leg program key.
pub trait LegVerifier {
    fn verify(&mut self, leg: &[u8]);
}
