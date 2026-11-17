//! A deposit for a key the operator never attested: the depositor proves membership
//! of an attestation tree she built, the pool checks the proof against the
//! registry's root instead, and the verifier refuses it. Records
//! `traces/shielded_pool_unattested_deposit_refused.jsonl`.
//!
//! ```bash
//! cargo test --test unattested_deposit_refused -- --nocapture
//! ```

mod common;

use common::{
    Scenario,
    Stage,
    musdc,
    trace::{
        ALICE,
        BOB,
        CAROL,
    },
};

static SCENARIO: Scenario = Scenario {
    name: "shielded_pool_unattested_deposit_refused",
    source: "tests/unattested_deposit_refused.rs",
    title: "An unapproved account cannot deposit",
    summary: "The operator approves Alice and Bob but not Carol. Carol's deposit of 1,000 mUSDC, proved against an approval list she built herself, is refused.",
    transactors: &[&ALICE, &BOB, &CAROL],
    payouts: &[],
    refuses: true,
    crowd: None,
};

#[tokio::test]
async fn unattested_deposit_refused() {
    let mut stage = Stage::open(&SCENARIO).await;
    stage.onboard([&ALICE, &BOB]).await;
    stage.fund(musdc(1_000)).await;
    stage.deposit_unattested(&CAROL, musdc(1_000)).await;
    stage.finish().await;
}
