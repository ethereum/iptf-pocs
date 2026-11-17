//! Alice asks the bridge directly for a withdrawal, the operator lets the deadline
//! pass, the bridge freezes, and Alice reclaims her balance.

mod common;

use common::{trace::Phase, Caveat, Scenario, Stage, Who, ALICE_DEPOSIT, MTK};

#[tokio::test(flavor = "multi_thread")]
async fn validium_forced_withdrawal() {
    let mut stage = Stage::open(Scenario {
        title: "Forced withdrawal the operator ignores",
        summary: "Alice deposits 12 MTK and asks the bridge directly for 4 MTK. The operator does not pay within a day, so Alice freezes the bridge and reclaims her full 12 MTK.",
        extra_cast: &[],
        caveats: &[Caveat::ClockWarp],
    })
    .await;
    stage.fund(Who::Alice, ALICE_DEPOSIT).await;
    stage.deposit(Who::Alice, Phase::Setup).await;
    let request = stage.request_forced_withdrawal(Who::Alice, 4 * MTK).await;
    stage.freeze_on_expired_request(Who::Alice, request).await;
    stage.escape(Who::Alice, Who::Alice).await;
    stage.finish();
}
