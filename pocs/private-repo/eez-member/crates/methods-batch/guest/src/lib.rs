//! The batch statement (SPEC 5.3) as a guest. Each zone's `batch_*` binary fixes its own
//! config and leg program key. The journal is the 32-byte public inputs hash.
use risc0_zkvm::{
    Digest,
    guest::env,
};
use std::io::Read;
use zone_core::{
    Hash,
    ZoneHasher,
    statement::{
        batch::{
            BatchWitness,
            hints::Replay,
        },
        binding::statement,
        ports::LegVerifier,
    },
};

/// Verifies a leg's receipt by adding an assumption under the zone's leg program key.
struct GuestLegs(Digest);

impl LegVerifier for GuestLegs {
    fn verify(&mut self, leg: &[u8]) {
        let Ok(()) = env::verify(self.0, leg);
    }
}

/// `fixed` is a static: its hasher tables are computed once, at compile time.
pub fn prove_batch(fixed: &'static deploy::Fixed, leg_key: Hash) {
    let cfg = &fixed.batch(leg_key);
    let mut buf = Vec::new();
    env::stdin()
        .read_to_end(&mut buf)
        .expect("the zkVM's stdin reads to its end");
    let w: BatchWitness = borsh::from_slice(&buf).expect("witness");
    let zh: ZoneHasher = fixed.leg.zh;
    let mut st = Replay::open(
        &zh,
        &w.pre_root,
        w.nf_root,
        w.history,
        w.cm,
        w.registry_root,
        w.tape.into_iter(),
    )
    .expect("zone root before the batch");
    let mut legs = GuestLegs(Digest::from_bytes(cfg.leg_key));
    let (pih, _) = statement(cfg, &mut st, w.rollup_id, &w.input, &mut legs)
    .unwrap_or_else(|e| panic!("invalid batch: {e}"));
    env::commit_slice(&pih);
}
