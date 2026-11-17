//! Alice proves her key is on the allowlist and deposits; Mallory reuses that proof
//! for her own key and the bridge refuses it. The mock verifier accepts any seal, so
//! the refusal holds only against the real verifier, and the test runs only then.

mod common;

use common::{trace::Phase, ProofMode, Scenario, Stage, Who, ALICE_DEPOSIT};

#[tokio::test(flavor = "multi_thread")]
async fn validium_allowlisted_deposit() {
    if ProofMode::detect() != ProofMode::Groth16 {
        eprintln!("skipped: the mock verifier accepts a reused proof; run with --release --features groth16");
        return;
    }
    let mut stage = Stage::open(Scenario {
        title: "Allowlisted deposit",
        summary: "Alice proves her account key is on the operator's allowlist and deposits 12 MTK. Mallory tries to reuse Alice's proof for her own key, and the bridge refuses the deposit.",
        extra_cast: &[Who::Mallory],
        caveats: &[],
    })
    .await;
    stage.fund(Who::Alice, ALICE_DEPOSIT).await;
    let proof = stage.deposit(Who::Alice, Phase::Flow).await;
    stage.deposit_reusing_proof(Who::Mallory, &proof).await;
    stage.finish();
}
