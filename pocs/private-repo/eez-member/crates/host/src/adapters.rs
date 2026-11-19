//! The host's adapters for the statements' ports (`zone_core::statement::ports`). The guests
//! verify receipts there; the host checks claims natively, or skips what it checks elsewhere.
use crate::prove::RuleProof;
use zone_core::statement::ports::{
    LegVerifier,
    RuleVerifier,
};
use zone_rule::{
    RuleInput,
    Vkey,
};

/// For legs that name no external rule: any rule check fails.
pub struct NoRule;

impl RuleVerifier for NoRule {
    fn verify(&mut self, _: &Vkey, _: &RuleInput<'_>) -> bool {
        false
    }
}

/// A rule run natively from its source: `holds` is the predicate the rule's guest runs.
pub struct NativeRule<'a> {
    pub vkey: Vkey,
    pub holds: fn(&RuleInput<'_>, &[u8]) -> bool,
    pub private: &'a [u8],
}

impl RuleVerifier for NativeRule<'_> {
    fn verify(&mut self, vkey: &Vkey, input: &RuleInput<'_>) -> bool {
        *vkey == self.vkey && (self.holds)(input, self.private)
    }
}

/// A rule proved or executed before the leg: its claim must be of the leg's vkey and input.
pub(crate) struct ProvenRule<'a>(pub Option<&'a RuleProof>);

impl RuleVerifier for ProvenRule<'_> {
    fn verify(&mut self, vkey: &Vkey, input: &RuleInput<'_>) -> bool {
        self.0
            .is_some_and(|p| p.vkey == *vkey && p.input[..] == input.as_bytes()[..])
    }
}

/// Takes the leg's rule input and accepts it, for the prover of the rule.
#[derive(Default)]
pub(crate) struct CaptureRule(pub Option<Vec<u8>>);

impl RuleVerifier for CaptureRule {
    fn verify(&mut self, _: &Vkey, input: &RuleInput<'_>) -> bool {
        self.0 = Some(input.as_bytes().to_vec());
        true
    }
}

/// Leaves leg proofs unchecked. A host checks each leg's receipt when it receives the match
/// (`Prover::check_match`), and a follower applies batches that EEZ already verified.
pub struct Unverified;

impl LegVerifier for Unverified {
    fn verify(&mut self, _: &[u8]) {}
}
