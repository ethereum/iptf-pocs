//! Alice pays Bob; Mallory replays the same transfer proof and it is refused.

mod common;

use common::{trace::Phase, Caveat, Scenario, Stage, Who, ALICE_DEPOSIT, MTK};

#[tokio::test(flavor = "multi_thread")]
async fn validium_stale_root_replay() {
    let mut stage = Stage::open(Scenario {
        title: "Transfer replay refused",
        summary: "Alice deposits 12 MTK and pays Bob 5 MTK. Mallory tries to resubmit the proof of that payment, and the chain refuses it because the account root has moved on.",
        extra_cast: &[Who::Mallory],
        caveats: &[Caveat::TwoRoots],
    })
    .await;
    stage.fund(Who::Alice, ALICE_DEPOSIT).await;
    stage.deposit(Who::Alice, Phase::Setup).await;
    let proof = stage.transfer(Who::Alice, Who::Bob, 5 * MTK).await;
    stage.replay_transfer(Who::Mallory, &proof).await;
    stage.finish();
}
