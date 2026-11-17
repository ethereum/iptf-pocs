//! The relayer sends its batch after `closeAtBlock`; `publishBatch` refuses it with
//! `InvalidState`, so signatures cannot be added once signing has closed.

mod anvil_harness;
mod petition;
mod trace;

use petition::Stage;
use trace::{
    Scenario,
    WALLET_SIMULATES,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_batch_refused() {
    let scenario = Scenario {
        name: "petition_late_batch_refused",
        source: "tests/petition_late_batch_refused.rs",
        title: "Signatures posted after the deadline are refused",
        summary: "Six enrolled people sign a petition, but the relayer tries to post their signatures only after the signing period has ended. The petition contract refuses the batch, so none of the six signatures count.",
        simplifications: &[WALLET_SIMULATES],
        terms: &["class", "credential issuer", "relayer", "petition contract"],
    };
    let mut stage = Stage::open(scenario, [3, 3]).await;
    stage.sign_all().await;
    stage.mine_to(stage.close_at_block).await;
    stage.publish_late().await;
    stage.finish();
}
