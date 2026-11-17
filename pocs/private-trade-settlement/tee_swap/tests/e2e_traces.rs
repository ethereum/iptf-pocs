//! The four `cargo run --bin e2e` scenarios, run as tests so that every run records and
//! checks their demo traces. The binary's source is included as is, so the traces
//! show exactly what the binary does.

#[allow(dead_code, reason = "`main` is the binary's entry point")]
#[path = "../src/bin/e2e.rs"]
mod e2e;
mod trace;

use e2e::Scenario;
use tokio::sync::Mutex;

/// All four scenarios deploy to chain ids 31337 and 31338 through the same forge config
/// and cache paths, so they run one at a time.
static CHAINS: Mutex<()> = Mutex::const_new(());

#[tokio::test(flavor = "multi_thread")]
async fn tee_swap_settles() {
    let _chains = CHAINS.lock().await;
    let harness = e2e::run(Scenario::HappyPath)
        .await
        .expect("the happy path runs");
    trace::finish(
        "tee_swap_settles",
        "Alice and Bob swap USD for BOND across two chains",
        "Alice locks 1,000 USD on chain A and Bob locks 50 BOND on chain B. The TEE checks both sides and releases the keys for both in one message, and each side collects the other's note.",
        &harness,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tee_swap_refund_after_tee_crash() {
    let _chains = CHAINS.lock().await;
    let harness = e2e::run(Scenario::Refund)
        .await
        .expect("the refund path runs");
    trace::finish(
        "tee_swap_refund_after_tee_crash",
        "The TEE fails and both sides take their money back",
        "Alice locks 1,000 USD on chain A and Bob locks 50 BOND on chain B. The TEE stops after Alice's submission, so after the deadline Alice takes back her 1,000 USD and Bob his 50 BOND.",
        &harness,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tee_swap_early_refund_refused() {
    let _chains = CHAINS.lock().await;
    let harness = e2e::run(Scenario::EarlyRefund)
        .await
        .expect("the early refund path runs");
    trace::finish(
        "tee_swap_early_refund_refused",
        "Alice cannot take back her side before the deadline",
        "Alice locks 1,000 USD and Bob locks 50 BOND, and the TEE releases both keys. Alice collects the 50 BOND and then tries to take back her 1,000 USD before the deadline; the contract refuses, and Bob collects the 1,000 USD.",
        &harness,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tee_swap_refund_after_claim_refused() {
    let _chains = CHAINS.lock().await;
    let harness = e2e::run(Scenario::RefundAfterClaim)
        .await
        .expect("the refund after claim path runs");
    trace::finish(
        "tee_swap_refund_after_claim_refused",
        "Alice cannot take back what Bob collected",
        "Alice and Bob swap 1,000 USD for 50 BOND and both collect. After the deadline, Alice tries to take back the 1,000 USD that Bob already collected, and the contract refuses.",
        &harness,
    )
    .await;
}
