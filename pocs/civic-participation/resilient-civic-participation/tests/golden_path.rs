//! End-to-end golden path against anvil with real verifiers, blobs, and Honk proofs.
//!
//! Full lifecycle: register -> 6 signers sign -> relayer publishes one
//! batch -> anvil advances past `closeAtBlock + RESOLUTION_DEADLINE_BLOCKS` ->
//! resolver reconstructs leaves, builds resolution SNARK, submits.

mod anvil_harness;
mod petition;
mod trace;

use petition::Stage;
use trace::{
    ALL_TERMS,
    RESOLVER_COPY,
    Scenario,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn golden_path_anvil_real() {
    let scenario = Scenario {
        name: "petition_signed_and_resolved",
        source: "tests/golden_path.rs",
        title: "Six people sign a petition counted by class",
        summary: "Six enrolled people sign a petition that counts two classes, 826 and 840, against a target of three signatures each. A relayer posts the six signatures in one transaction, and after the dispute window a resolver proves that both classes met their targets and collects the 1,000 mUSDC bounty.",
        simplifications: &[RESOLVER_COPY],
        terms: ALL_TERMS,
    };
    let mut stage = Stage::open(scenario, [3, 3]).await;
    stage.sign_all().await;
    stage.publish().await;
    stage.mine_to(stage.resolution_opens()).await;
    let resolution = stage.prove_resolution();
    stage.resolve(&resolution).await;
    stage.finish();
}
