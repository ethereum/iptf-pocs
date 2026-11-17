//! Alice withdraws part of her balance to her own address.

mod common;

use common::{trace::Phase, Scenario, Stage, Who, ALICE_DEPOSIT, MTK};

#[tokio::test(flavor = "multi_thread")]
async fn validium_withdrawal() {
    let mut stage = Stage::open(Scenario {
        title: "Withdrawal",
        summary: "Alice deposits 12 MTK and withdraws 4 MTK to her own address. The bridge pays out after it checks a proof that her account holds enough.",
        extra_cast: &[],
        caveats: &[],
    })
    .await;
    stage.fund(Who::Alice, ALICE_DEPOSIT).await;
    stage.deposit(Who::Alice, Phase::Setup).await;
    stage.withdraw(Who::Alice, 4 * MTK).await;
    stage.finish();
}
