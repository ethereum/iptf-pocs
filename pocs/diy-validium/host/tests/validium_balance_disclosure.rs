//! Alice proves to an auditor that her balance meets a threshold, and the auditor
//! checks the proof on-chain.

mod common;

use common::{trace::Phase, Caveat, Scenario, Stage, Who, ALICE_DEPOSIT, MTK};

#[tokio::test(flavor = "multi_thread")]
async fn validium_balance_disclosure() {
    let mut stage = Stage::open(Scenario {
        title: "Balance disclosure to an auditor",
        summary: "Alice deposits 12 MTK and proves to an auditor that her balance is at least 10 MTK without showing it. The auditor checks the proof on the chain.",
        extra_cast: &[Who::Auditor],
        caveats: &[Caveat::DisclosureRootFixed],
    })
    .await;
    stage.fund(Who::Alice, ALICE_DEPOSIT).await;
    stage.deposit(Who::Alice, Phase::Setup).await;
    stage.disclose(Who::Alice, 10 * MTK).await;
    stage.finish();
}
