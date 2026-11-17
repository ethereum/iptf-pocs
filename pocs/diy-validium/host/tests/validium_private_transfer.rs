//! Alice pays Bob inside the private ledger; the chain sees only the root move.

mod common;

use common::{trace::Phase, Caveat, Scenario, Stage, Who, ALICE_DEPOSIT, MTK};

#[tokio::test(flavor = "multi_thread")]
async fn validium_private_transfer() {
    let mut stage = Stage::open(Scenario {
        title: "Private transfer",
        summary: "Alice deposits 12 MTK and pays Bob 5 MTK inside the operator's private ledger. The chain records only the change of account root.",
        extra_cast: &[],
        caveats: &[Caveat::TwoRoots],
    })
    .await;
    stage.fund(Who::Alice, ALICE_DEPOSIT).await;
    stage.deposit(Who::Alice, Phase::Setup).await;
    stage.transfer(Who::Alice, Who::Bob, 5 * MTK).await;
    stage.finish();
}
