//! A withdraw sent twice: the pool records each spent nullifier, so the copy is
//! refused and pays nothing. Records `traces/shielded_pool_withdraw_replay_refused.jsonl`.
//!
//! ```bash
//! cargo test --test withdraw_replay_refused -- --nocapture
//! ```

mod common;

use common::{
    Scenario,
    Stage,
    musdc,
    trace::{
        ALICE,
        ALICE_PUBLIC,
        BOB,
    },
};

static SCENARIO: Scenario = Scenario {
    name: "shielded_pool_withdraw_replay_refused",
    source: "tests/withdraw_replay_refused.rs",
    title: "Alice's withdrawal cannot be paid twice",
    summary: "Alice deposits 1,000 mUSDC and withdraws it to her public account. The same withdrawal sent again is refused, because the pool has recorded that balance as spent.",
    transactors: &[&ALICE, &BOB],
    payouts: &[ALICE_PUBLIC],
    refuses: true,
    crowd: Some(
        "The pool holds one note and two attested keys in this run, so the withdraw proof hides its owner between two candidates, and its public amount matches the only deposit.",
    ),
};

#[tokio::test]
async fn withdraw_replay_refused() {
    let mut stage = Stage::open(&SCENARIO).await;
    let [alice_attestation, _] = stage.onboard([&ALICE, &BOB]).await;
    stage.fund(musdc(1_000)).await;
    let note = stage
        .deposit(&ALICE, &alice_attestation, musdc(1_000))
        .await;
    let withdrawal = stage.withdraw(&ALICE, &note, 0, &ALICE_PUBLIC).await;
    stage.replay(&withdrawal).await;
    stage.finish().await;
}
