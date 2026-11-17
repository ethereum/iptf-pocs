//! Integration test for the shielded pool with real proof generation.
//!
//! This test demonstrates the full flow:
//! 1. The operator attests Alice and Bob
//! 2. Alice deposits 1,000 mUSDC
//! 3. Bob deposits 500 mUSDC
//! 4. Alice transfers 700 mUSDC to Bob, keeping 300 mUSDC as change
//! 5. Bob finds his note by decrypting the transfer's payload, and withdraws 700 mUSDC
//!
//! The test spawns its own anvil on a free port and deploys the real verifiers with
//! the forge scripts (`tests/common/mod.rs`). It records the run as the demo trace
//! `traces/shielded_pool_deposit_transfer_withdraw.jsonl` (`tests/common/trace.rs`).
//!
//! ## Architecture Note
//!
//! Clients maintain local Merkle trees (using lean-imt) and generate proofs locally.
//! The on-chain contracts only store commitment/nullifier data and verify proofs.
//! This matches the LeanIMT architecture where clients are responsible for tracking
//! tree state by listening to contract events.
//!
//! ## Prerequisites
//!
//! `anvil` and `forge` (Foundry), `nargo` 1.0.0 and `bb` 6.0.0 on PATH.
//!
//! ```bash
//! cargo test --test integration -- --nocapture
//! ```

mod common;

use alloy::primitives::Bytes;
use common::{
    Scenario,
    Stage,
    musdc,
    trace::{
        ALICE,
        BOB,
        BOB_PUBLIC,
    },
    transfer_notes,
};
use private_payment_shielded_pool::{
    adapters::merkle_tree::b256_to_bytes,
    crypto::encryption::{
        decrypt_note,
        encrypt_note,
    },
    domain::{
        encrypted::EncryptedTransferNotes,
        note::Note,
        witness::TransferWitness,
    },
    ports::{
        on_chain::OnChain,
        prover::Prover,
    },
};

static SCENARIO: Scenario = Scenario {
    name: "shielded_pool_deposit_transfer_withdraw",
    source: "tests/integration.rs",
    title: "Alice pays Bob inside the shielded pool",
    summary: "Alice deposits 1,000 mUSDC and Bob 500 mUSDC into the pool. Alice then sends Bob 700 mUSDC inside the pool and keeps 300 mUSDC as change, and Bob withdraws the 700 mUSDC to a public account.",
    transactors: &[&ALICE, &BOB],
    payouts: &[BOB_PUBLIC],
    refuses: false,
    crowd: Some(
        "The pool holds four notes and two attested keys in this run, so each proof hides its owner among very few candidates, and public amounts are easy to match.",
    ),
};

#[tokio::test]
async fn test_full_shielded_pool_flow() {
    let mut stage = Stage::open(&SCENARIO).await;
    let token = stage.deployment.token;
    let [alice_attestation, bob_attestation] = stage.onboard([&ALICE, &BOB]).await;
    stage.fund(musdc(1_000) + musdc(500)).await;
    let alice_note = stage
        .deposit(&ALICE, &alice_attestation, musdc(1_000))
        .await;
    stage.deposit(&BOB, &bob_attestation, musdc(500)).await;

    // === Alice Transfers 700 to Bob ===
    let commitment_root = stage.rpc.get_commitment_root().await.unwrap();
    let alice_commitment_proof = stage
        .commitments
        .generate_commitment_proof(0)
        .expect("Failed to generate Alice's commitment proof");

    // Create a zero note for padding (2-in-2-out). Use a fresh random salt (Note::zero) so the
    // ballast nullifier differs each transfer; a fixed zero salt makes it deterministic and, once
    // spent, blocks every later single-input transfer of the same token.
    let zero_note = Note::zero(token, ALICE.owner());
    // Zero note uses the same proof as Alice's note (index 0) since it's a dummy
    let zero_commitment_proof = stage
        .commitments
        .generate_commitment_proof(0)
        .expect("Failed to generate zero note commitment proof");

    let output_to_bob = Note::new(token, musdc(700), BOB.owner());
    let output_to_alice = Note::new(token, musdc(300), ALICE.owner());
    let encrypted_notes = Bytes::from(
        EncryptedTransferNotes::new(
            encrypt_note(&output_to_bob, &BOB.viewing_key().derive_viewing_pubkey()),
            encrypt_note(
                &output_to_alice,
                &ALICE.viewing_key().derive_viewing_pubkey(),
            ),
        )
        .to_bytes(),
    );

    let transfer_witness = TransferWitness::new(
        ALICE.spending_key(),
        [alice_note, zero_note],
        [output_to_bob.clone(), output_to_alice.clone()],
        [alice_commitment_proof, zero_commitment_proof],
        commitment_root,
        &encrypted_notes,
    );
    println!("Generating transfer proof...");
    let transfer_proof = stage
        .prover
        .prove_transfer(&transfer_witness)
        .await
        .expect("Failed to generate transfer proof");
    let transfer_receipt = stage
        .rpc
        .transfer(
            &transfer_proof,
            transfer_proof.nullifiers(),
            transfer_proof.output_commitments(),
            commitment_root,
            encrypted_notes,
        )
        .await
        .expect("Transfer failed");
    assert!(transfer_receipt.success);
    for commitment in transfer_proof.output_commitments() {
        stage.commitments.insert(&b256_to_bytes(&commitment));
    }
    assert!(
        stage
            .rpc
            .is_nullifier_spent(transfer_proof.public_inputs.nullifier_0)
            .await
            .unwrap(),
        "Alice's nullifier should be spent"
    );
    stage
        .trace
        .transfer(&ALICE, transfer_receipt.tx_hash, &transfer_proof)
        .await;

    // === Bob Withdraws ===
    // Bob never receives his note in process: he finds it by decrypting the payload
    // the Transfer event published, with nothing but his own viewing key.
    let published =
        transfer_notes(&stage.deployment.provider(), transfer_receipt.tx_hash).await;
    let bob_note = [published.note_1, published.note_2]
        .iter()
        .find_map(|envelope| decrypt_note(envelope, &BOB.viewing_key()).ok())
        .expect("Bob finds his note");
    assert_eq!(bob_note, output_to_bob);

    // Bob's note from Alice is at index 2 (0=Alice deposit, 1=Bob deposit, 2=transfer output 1, 3=transfer output 2)
    stage.withdraw(&BOB, &bob_note, 2, &BOB_PUBLIC).await;
    assert_eq!(
        stage
            .rpc
            .get_token_balance(token, BOB_PUBLIC.address)
            .await
            .unwrap(),
        musdc(700)
    );

    stage.finish().await;
}
