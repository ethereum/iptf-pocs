//! Scenario 6: proof-stealing rejected.
//!
//! Cohort 1. Relay A (owner 0) builds the card's claim. Relay B (owner 1)
//! submits the same calldata (proof + public inputs) first. The claim
//! contract asserts `claimPublicInputs.relaySubmitter == msg.sender`; B's
//! EOA differs from A's, so the contract reverts with `BadRelaySubmitter`.
//! Relay A then submits its own claim, and the funds go to the card's
//! destination, never to B.

mod common;

use alloy::primitives::U256;
use common::*;
use resilient_disbursement_rails::types::U256Be;
use x25519_dalek::PublicKey as X25519PublicKey;

use crate::common::{
    proof_backend::TestBackend,
    trace::{
        Extra,
        TraceSetup,
    },
};

#[tokio::test(flavor = "multi_thread")]
async fn proof_stealing_rejected() {
    let backend = TestBackend::from_env();
    let use_mock = matches!(&backend, TestBackend::Mock(_));

    let harness = AnvilHarness::start(use_mock);
    let dep = harness.deploy_all();

    let cohort_size: u64 = 1;
    let (mut cards, m_pubs, pre_keys) = make_cohort(cohort_size as usize);

    let relay_seed = [0xe4u8; 32];
    harness
        .begin_trace(
            &dep,
            TraceSetup {
                scenario: "disbursement_copied_claim_refused",
                title: "Another relay cannot submit a copied claim",
                summary: "The funder puts 1 mUSDC into the shielded pool for a cohort of 1 smartcard. A second relay that submits a copy of the relay's claim is refused, and then the relay's own submission pays 1 mUSDC to Recipient 1 at a one-time address.",
                cohort: &m_pubs,
                extras: &[Extra::SecondRelay { owner: 1 }],
                relay_key: relay_seed,
                simplifications: &[],
                differs_under_mock: false,
            },
        )
        .await;

    let (_reg, cohort_root_be, cohort_root_fr) = build_cohort_tree(&m_pubs);
    publish_cohort_on_chain(&harness, dep.registry, cohort_root_fr, &m_pubs).await;

    let per_recipient = U256Be::from_u64(1_000_000);
    let close_time: u64 = 2_000_000_000;
    let chain_id_be = U256Be::from_u64(harness.chain_id);
    let round_id = round_id_from_u64(0xe04);

    let (header, commitments, funder_sig) = publish_round(
        &harness,
        &dep,
        1,
        cohort_root_be,
        cohort_size,
        per_recipient,
        close_time,
        chain_id_be,
        round_id,
        &m_pubs,
    )
    .await;

    let funder = build_funder_with_multisig(&dep, &harness);
    let relay_secret = relay_secret_from_seed(relay_seed);
    let relay_pub = X25519PublicKey::from(&relay_secret);
    let signed_at_unix = harness_now_unix();
    let signed_roster = build_signed_relay_roster(&funder, &relay_pub, signed_at_unix);
    let funder_owners = build_funder_owners();

    // Build a bundle that pins relay A (owner 0) as the relaySubmitter.
    let relay_a = ANVIL_OWNER_PKS[0]
        .parse::<alloy::signers::local::PrivateKeySigner>()
        .unwrap()
        .address();
    let bundle = build_claim_for_card(
        &backend,
        &mut cards[0],
        pre_keys[0],
        1,
        &m_pubs,
        0,
        0,
        &commitments,
        &header,
        &funder_sig,
        &signed_roster,
        &relay_secret,
        relay_a,
        &funder_owners,
        FUNDER_THRESHOLD,
    );

    // Replay from relay B (owner 1) using the same bundle. The claim
    // contract asserts relaySubmitter == msg.sender; A != B, so revert.
    // Relay B submits relay A's claim from its own account.
    submit_claim_from_owner(&harness, &dep, &bundle, 1)
        .await
        .expect_err("a claim bound to relay A is refused from relay B");

    // Relay A's own submission goes through.
    let receipt = submit_claim_from_owner(&harness, &dep, &bundle, 0)
        .await
        .expect("relay A's claim");
    assert!(receipt.status());
    let paid = IMockERC20::new(dep.mock_token, &harness.provider)
        .balanceOf(bundle.destination)
        .call()
        .await
        .unwrap();
    assert_eq!(paid, u256_be_to_alloy(&per_recipient));

    let bal = IShieldedPool::new(dep.pool, &harness.provider)
        .balance(dep.claim_contract)
        .call()
        .await
        .unwrap();
    assert_eq!(bal, U256::ZERO);
    harness.trace.finish().await;
}
