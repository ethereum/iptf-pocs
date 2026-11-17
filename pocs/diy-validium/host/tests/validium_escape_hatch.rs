//! The operator goes quiet, the bridge freezes, and Alice reclaims her balance
//! herself; Mallory's copy of Alice's claim is refused.

mod common;

use common::{trace::Phase, Caveat, Scenario, Stage, Who, ALICE_DEPOSIT};

#[tokio::test(flavor = "multi_thread")]
async fn validium_escape_hatch() {
    let mut stage = Stage::open(Scenario {
        title: "Escape after operator inactivity",
        summary: "Alice deposits 12 MTK, and the operator then posts nothing for seven days. Alice freezes the bridge and reclaims her 12 MTK by revealing her account record; Mallory's copy of that claim is refused.",
        extra_cast: &[Who::Mallory],
        caveats: &[Caveat::ClockWarp],
    })
    .await;
    stage.fund(Who::Alice, ALICE_DEPOSIT).await;
    stage.deposit(Who::Alice, Phase::Setup).await;
    stage.freeze_after_inactivity(Who::Alice).await;
    stage.escape(Who::Mallory, Who::Alice).await;
    stage.escape(Who::Alice, Who::Alice).await;
    stage.finish();
}
