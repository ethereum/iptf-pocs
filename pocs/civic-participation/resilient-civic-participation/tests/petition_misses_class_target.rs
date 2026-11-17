//! A petition whose class 826 target is four signatures gets three; the resolution
//! SNARK proves `b = false`, and the resolver is still paid for settling it.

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
async fn misses_class_target() {
    let scenario = Scenario {
        name: "petition_misses_class_target",
        source: "tests/petition_misses_class_target.rs",
        title: "A petition that misses one class target fails",
        summary: "Six enrolled people sign a petition that needs four signatures in class 826 and three in class 840, and each class gets three. After the dispute window the resolver proves that class 826 fell short, so the petition fails, and collects the 1,000 mUSDC bounty for settling it.",
        simplifications: &[RESOLVER_COPY],
        terms: ALL_TERMS,
    };
    let mut stage = Stage::open(scenario, [4, 3]).await;
    stage.sign_all().await;
    stage.publish().await;
    stage.mine_to(stage.resolution_opens()).await;
    let resolution = stage.prove_resolution();
    stage.resolve(&resolution).await;
    stage.finish();
}
