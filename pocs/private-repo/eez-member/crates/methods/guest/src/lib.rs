//! The leg statement (SPEC 5.1) as a guest. Each zone's `leg_*` binary fixes its own config.
//! The journal is the leg data of 4.10, then the partner's zone ID for a cross-zone leg.
use risc0_zkvm::{
    Digest,
    guest::env,
};
use std::io::Read;
use zone_core::{
    model::config::LegConfig,
    statement::{
        leg::{
            leg,
            witness::LegWitness,
        },
        ports::RuleVerifier,
    },
};
use zone_rule::{
    RuleInput,
    Vkey,
};

/// Verifies a rule's receipt by adding an assumption: the leg's receipt holds only with a
/// receipt of `vkey` over `input`.
struct GuestRules;

impl RuleVerifier for GuestRules {
    fn verify(&mut self, vkey: &Vkey, input: &RuleInput<'_>) -> bool {
        let Ok(()) = env::verify(Digest::from_bytes(vkey.0), input.as_bytes());
        true
    }
}

pub fn prove_leg(cfg: &'static LegConfig) {
    let mut buf = Vec::new();
    env::stdin()
        .read_to_end(&mut buf)
        .expect("the zkVM's stdin reads to its end");
    let w: LegWitness = borsh::from_slice(&buf).expect("witness");
    let d = leg(cfg, &w, &mut GuestRules).unwrap_or_else(|e| panic!("invalid leg: {e}"));
    env::commit_slice(&d.journal(w.partner.as_ref()));
}
