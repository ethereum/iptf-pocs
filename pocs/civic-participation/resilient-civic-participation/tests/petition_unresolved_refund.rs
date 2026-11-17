//! No one resolves the petition. The organizer's `markUnresolved` inside the
//! resolver's grace period is refused with `TooEarly`; after it, the registry
//! tombstones the petition and refunds the bounty.

mod anvil_harness;
mod petition;
mod trace;

use petition::Stage;
use trace::{
    ALL_TERMS,
    Scenario,
    WALLET_SIMULATES,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unresolved_refund() {
    let scenario = Scenario {
        name: "petition_unresolved_refund",
        source: "tests/petition_unresolved_refund.rs",
        title: "An unsettled petition returns its bounty",
        summary: "Six enrolled people sign a petition and a relayer posts their signatures, but no resolver settles the result. The organizer cannot take the bounty back during the resolver's grace hour; after it, the petition closes without an outcome and the 1,000 mUSDC bounty returns to the organizer.",
        simplifications: &[WALLET_SIMULATES],
        terms: ALL_TERMS,
    };
    let mut stage = Stage::open(scenario, [3, 3]).await;
    stage.sign_all().await;
    stage.publish().await;
    stage.mine_to(stage.resolution_opens()).await;
    stage.mark_unresolved_early().await;
    stage.mine_to(stage.unresolved_opens()).await;
    stage.mark_unresolved().await;
    stage.finish();
}
