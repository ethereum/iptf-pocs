//! Integration test for the Resilient Private Identity PoC.
//!
//! This test demonstrates the full enrollment and verification flow:
//! 1. Deploy contracts via `forge script`
//! 2. Enroll a user (Alice) via the IdentityClient
//! 3. Submit enrollment on-chain
//! 4. Generate a membership proof
//! 5. Verify the membership proof on-chain
//!
//! ## Prerequisites
//!
//! - `anvil` (Foundry's local Ethereum node)
//! - `forge` (Foundry's build tool)
//! - `nargo` (Noir compiler) -- only if running with real proofs
//! - `bb` (Barretenberg CLI) -- only if running with real proofs
//!
//! ## Running
//!
//! ```bash
//! cargo test --test integration -- --nocapture
//! ```

mod trace;

use std::{
    path::PathBuf,
    process::Command,
};

use alloy::{
    network::EthereumWallet,
    node_bindings::{
        Anvil,
        AnvilInstance,
    },
    primitives::{
        Address,
        Bytes,
        U256,
    },
    providers::{
        DynProvider,
        Provider,
        ProviderBuilder,
    },
    rpc::types::TransactionReceipt,
    signers::local::PrivateKeySigner,
    sol,
    sol_types::SolError,
};
use ark_bn254::{
    Fr,
    G1Affine,
};
use ark_ff::{
    AdditiveGroup,
    BigInteger,
    PrimeField,
};

use resilient_private_identity::{
    adapters::{
        bb_prover::BBProver,
        lean_imt_merkle::LeanImtMerkleStore,
        mock_mpc::MockMpcNetwork,
        mock_proof::MockProofBackend,
    },
    client::IdentityClient,
    ports::{
        merkle::MerkleStore,
        mpc::MpcNetwork,
    },
    poseidon::hash_external_nullifier,
    types::{
        EnrollmentData,
        Identity,
        MembershipProofData,
        Predicate,
    },
};
use trace::{
    AgeCheck,
    Attempt,
    Contracts,
    Party,
    Proposal,
    RecordingMpc,
    Refusal,
    Scenario,
    Tracer,
};

// Contract interfaces via alloy::sol!

sol! {
    #[sol(rpc)]
    interface IIdentityTree {
        function insertLeaf(uint256 leaf, uint256 enrollmentNullifier) external;
        function isRecentRoot(uint256 root) external view returns (bool);
        function addAuthorized(address addr) external;
        function governance() external view returns (address);
        function recentRoots(uint256 index) external view returns (uint256);
        function rootIndex() external view returns (uint256);

        event LeafInserted(uint256 indexed index, uint256 leaf, uint256 enrollmentNullifier, uint256 newRoot);
        event LeafRemoved(uint256 leaf, uint256 newRoot);

        error DuplicateEnrollmentNullifier();
    }

    #[sol(rpc)]
    interface IEnrollment {
        function enroll(
            uint256 leaf,
            uint256 enrollmentNullifier,
            uint256 gIdX,
            uint256 gIdY,
            bytes calldata proof
        ) external payable;

        function unstake(uint256 leaf, uint256[] calldata siblingNodes) external;
        function proposeMPCPublicKey(uint256 x, uint256 y) external;
        function finalizeMPCPublicKey() external;
        function vetoPendingKey() external;

        function mpcPublicKey() external view returns (uint256 x, uint256 y);
        function stakeAmount() external view returns (uint256);

        event Enrolled(uint256 indexed leaf, uint256 enrollmentNullifier);
        event Unstaked(uint256 indexed leaf, address staker, uint256 amount);
        event MPCKeyProposed(uint256 x, uint256 y, uint256 activationBlock);
        event MPCKeyFinalized(uint256 x, uint256 y);
        event PendingKeyVetoed();

        error NotStaker();
        error TimelockNotExpired();
    }

    #[sol(rpc)]
    interface IIdentityVerifier {
        function verifyProof(
            bytes calldata proof,
            uint256 root,
            uint256 nullifier,
            uint256 externalNullifier,
            uint256 version,
            uint256 predicateType,
            uint256 predicateAttrIndex,
            uint256 predicateValue,
            uint256 predicateResult
        ) external;

        function usedNullifiers(uint256 nullifier) external view returns (bool);

        event ProofVerified(
            uint256 indexed nullifier,
            uint256 root,
            uint256 externalNullifier,
            uint256 version,
            uint256 predicateType,
            uint256 predicateAttrIndex,
            uint256 predicateValue,
            uint256 predicateResult
        );

        error NullifierUsed();
    }
}

// Helpers

/// Convert an Fr field element to a U256 for on-chain submission.
fn fr_to_u256(f: Fr) -> U256 {
    let bigint = f.into_bigint();
    let le_bytes = bigint.to_bytes_le();
    U256::from_le_slice(&le_bytes)
}

/// Convert a BN254 base field Fq coordinate to U256.
fn fq_to_u256(fq: ark_bn254::Fq) -> U256 {
    let bigint = fq.into_bigint();
    let le_bytes = bigint.to_bytes_le();
    U256::from_le_slice(&le_bytes)
}

enum VerifierVariant {
    Mock,
    Real,
}

/// Deploy contracts using `forge script` with Deploy.s.sol.
///
/// Returns (identity_tree_address, enrollment_address, identity_verifier_address).
fn deploy_contracts(
    anvil_endpoint: &str,
    deployer_private_key: &str,
    mpc_key_x: &U256,
    mpc_key_y: &U256,
    guardian: Address,
    verifiers: VerifierVariant,
) -> (Address, Address, Address) {
    let project_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let deployer_address = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

    // Every test deploys to chain id 31337, and concurrent `forge script` runs share
    // its broadcast recovery file and `deployments.toml`, so deploys take turns.
    static DEPLOY: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = DEPLOY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let use_mock = match verifiers {
        VerifierVariant::Mock => "true",
        VerifierVariant::Real => "false",
    };

    // Save deployments.toml before forge script (Config writes back to it)
    let deployments_path = project_root.join("deployments.toml");
    let original_deployments = std::fs::read_to_string(&deployments_path)
        .expect("Failed to read deployments.toml");

    let output = Command::new("forge")
        .args([
            "script",
            "contracts/script/Deploy.s.sol:Deploy",
            "--rpc-url",
            anvil_endpoint,
            "--private-key",
            deployer_private_key,
            "--broadcast",
        ])
        .env("USE_MOCK_VERIFIER", use_mock)
        .env("GOVERNANCE", deployer_address)
        .env("MULTISIG", deployer_address)
        .env("GUARDIAN", guardian.to_string())
        .env("MPC_KEY_X", &format!("{mpc_key_x}"))
        .env("MPC_KEY_Y", &format!("{mpc_key_y}"))
        // Dummy values for Config env var resolution (not used when deploying fresh)
        .env("IDENTITY_TREE_ADDRESS", Address::ZERO.to_string())
        .env("ENROLLMENT_ADDRESS", Address::ZERO.to_string())
        .env("IDENTITY_VERIFIER_ADDRESS", Address::ZERO.to_string())
        .env("ENROLLMENT_VERIFIER_ADDRESS", Address::ZERO.to_string())
        .env("MEMBERSHIP_VERIFIER_ADDRESS", Address::ZERO.to_string())
        .env("SEPOLIA_RPC_URL", "http://localhost:8545")
        .current_dir(&project_root)
        .output()
        .expect("Failed to run forge script");

    // Restore original deployments.toml
    std::fs::write(&deployments_path, &original_deployments)
        .expect("Failed to restore deployments.toml");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if !output.status.success() {
        panic!("forge script failed!\nstdout:\n{stdout}\nstderr:\n{stderr}");
    }

    let full_output = format!("{stdout}\n{stderr}");

    fn find_address(output: &str, label: &str) -> Address {
        for line in output.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix(label) {
                let addr_str = rest.trim();
                if let Ok(addr) = addr_str.parse::<Address>() {
                    return addr;
                }
            }
        }
        panic!("Could not find address for '{label}' in forge output:\n{output}");
    }

    let identity_tree = find_address(&full_output, "IdentityTree:");
    let enrollment = find_address(&full_output, "Enrollment:");
    let identity_verifier = find_address(&full_output, "IdentityVerifier:");

    (identity_tree, enrollment, identity_verifier)
}

// Test

#[tokio::test]
async fn test_full_enrollment_and_verification() {
    println!("=== Starting Integration Test ===\n");

    // 1. Start Anvil
    println!("Starting Anvil...");
    let anvil = Anvil::new().spawn();
    let endpoint = anvil.endpoint();
    println!("  Anvil running at: {endpoint}");

    // Anvil default private key (account 0)
    let private_key =
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    let signer: PrivateKeySigner = private_key.parse().unwrap();
    let wallet = EthereumWallet::from(signer.clone());

    let provider = ProviderBuilder::new()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url());

    // 2. Create MockMpcNetwork and get public key coordinates
    println!("Creating mock MPC network...");
    let mpc = MockMpcNetwork::new(4, 7, MockProofBackend);
    let mpc_pk = mpc.public_key();
    let mpc_key_x = fq_to_u256(mpc_pk.x);
    let mpc_key_y = fq_to_u256(mpc_pk.y);
    println!("  MPC public key x: {mpc_key_x}");
    println!("  MPC public key y: {mpc_key_y}");

    // 3. Deploy contracts via forge script
    println!("\nDeploying contracts via forge script...");
    let (identity_tree_addr, enrollment_addr, identity_verifier_addr) = deploy_contracts(
        &endpoint,
        private_key,
        &mpc_key_x,
        &mpc_key_y,
        signer.address(),
        VerifierVariant::Mock,
    );
    println!("  IdentityTree:    {identity_tree_addr}");
    println!("  Enrollment:      {enrollment_addr}");
    println!("  IdentityVerifier: {identity_verifier_addr}");

    // 4. Create contract instances
    let identity_tree = IIdentityTree::new(identity_tree_addr, &provider);
    let enrollment_contract = IEnrollment::new(enrollment_addr, &provider);
    let identity_verifier = IIdentityVerifier::new(identity_verifier_addr, &provider);

    // 5. Create IdentityClient with mock proof backend
    //    (Mock verifier on-chain accepts any proof bytes)
    println!("\nCreating IdentityClient...");
    let prover = MockProofBackend;
    let merkle = LeanImtMerkleStore::new();
    let mut client = IdentityClient::new(prover, mpc, merkle);

    // 6. Enroll Alice
    println!("\n=== Enrolling Alice ===");
    let attrs = [
        Fr::from(1u64),     // age_over_18 = true
        Fr::from(840u64),   // nationality = 840 (US)
        Fr::from(0u64),     // name_hash placeholder
        Fr::from(20178u64), // enrollment_day
    ];

    let (identity, enrollment_data, enrollment_proof_bytes) = client
        .enroll("email:alice@example.com", attrs, 1)
        .expect("Enrollment failed");

    println!(
        "  leaf:                {}",
        fr_to_u256(enrollment_data.leaf)
    );
    println!(
        "  enrollment_nullifier: {}",
        fr_to_u256(enrollment_data.enrollment_nullifier)
    );
    println!("  leaf_index:          {}", identity.leaf_index);

    // 7. Submit enrollment transaction
    println!("\nSubmitting enrollment on-chain...");
    let g_id_x = fq_to_u256(enrollment_data.g_id.x);
    let g_id_y = fq_to_u256(enrollment_data.g_id.y);

    let stake_amount = U256::from(100_000_000_000_000_000u128); // 0.1 ether
    let enroll_tx = enrollment_contract
        .enroll(
            fr_to_u256(enrollment_data.leaf),
            fr_to_u256(enrollment_data.enrollment_nullifier),
            g_id_x,
            g_id_y,
            Bytes::from(enrollment_proof_bytes),
        )
        .value(stake_amount)
        .send()
        .await
        .expect("Failed to send enrollment tx");

    let enroll_receipt = enroll_tx
        .get_receipt()
        .await
        .expect("Failed to get enrollment receipt");
    println!("  Enrollment tx: {:?}", enroll_receipt.transaction_hash);
    assert!(enroll_receipt.status(), "Enrollment transaction reverted");

    // 8. Verify the root was updated on-chain
    let root_index = identity_tree
        .rootIndex()
        .call()
        .await
        .expect("Failed to read rootIndex");
    let on_chain_root = identity_tree
        .recentRoots(root_index)
        .call()
        .await
        .expect("Failed to read recent root");
    println!("  On-chain root index: {root_index}");
    println!("  On-chain root:       {on_chain_root}");
    assert_ne!(
        on_chain_root,
        U256::ZERO,
        "Root should be nonzero after enrollment"
    );

    // 9. Generate membership proof
    println!("\n=== Generating Membership Proof ===");
    let chain_id = Fr::from(31337u64);
    let verifier_addr_fr = Fr::from(0u64); // simplified for test
    let scope = Fr::from(1u64);
    let external_nullifier = hash_external_nullifier(chain_id, verifier_addr_fr, scope);

    let predicate = Predicate {
        predicate_type: 1, // boolean
        attr_index: 0,     // age_over_18
        value: Fr::from(0u64),
    };

    let proof_data = client
        .generate_membership_proof(&identity, external_nullifier, &predicate)
        .expect("Membership proof generation failed");

    println!("  root:              {}", fr_to_u256(proof_data.root));
    println!("  nullifier:         {}", fr_to_u256(proof_data.nullifier));
    println!(
        "  external_nullifier: {}",
        fr_to_u256(proof_data.external_nullifier)
    );
    println!(
        "  predicate_result:  {}",
        fr_to_u256(proof_data.predicate_result)
    );

    // 10. Verify the local root is recognized on-chain
    let local_root_u256 = fr_to_u256(proof_data.root);
    let is_recent = identity_tree
        .isRecentRoot(local_root_u256)
        .call()
        .await
        .expect("Failed to call isRecentRoot");
    println!("  Root recognized on-chain: {is_recent}");
    assert!(is_recent, "Local Merkle root should match on-chain root");

    // 11. Submit verification on-chain
    println!("\nSubmitting verification on-chain...");
    let verify_tx = identity_verifier
        .verifyProof(
            Bytes::from(proof_data.proof_bytes.clone()),
            fr_to_u256(proof_data.root),
            fr_to_u256(proof_data.nullifier),
            fr_to_u256(proof_data.external_nullifier),
            U256::from(proof_data.version),
            U256::from(proof_data.predicate_type),
            U256::from(proof_data.predicate_attr_index),
            fr_to_u256(proof_data.predicate_value),
            fr_to_u256(proof_data.predicate_result),
        )
        .send()
        .await
        .expect("Failed to send verify tx");

    let verify_receipt = verify_tx
        .get_receipt()
        .await
        .expect("Failed to get verification receipt");
    println!("  Verification tx: {:?}", verify_receipt.transaction_hash);
    assert!(verify_receipt.status(), "Verification transaction reverted");

    // 12. Verify nullifier is spent
    let nullifier_spent = identity_verifier
        .usedNullifiers(fr_to_u256(proof_data.nullifier))
        .call()
        .await
        .expect("Failed to check nullifier");
    assert!(nullifier_spent, "Nullifier should be marked as used");
    println!("  Nullifier marked as used: true");

    // 13. Verify double-spend prevention: same proof should fail
    println!("\nVerifying double-spend prevention...");
    let double_spend_result = identity_verifier
        .verifyProof(
            Bytes::from(proof_data.proof_bytes),
            fr_to_u256(proof_data.root),
            fr_to_u256(proof_data.nullifier),
            fr_to_u256(proof_data.external_nullifier),
            U256::from(proof_data.version),
            U256::from(proof_data.predicate_type),
            U256::from(proof_data.predicate_attr_index),
            fr_to_u256(proof_data.predicate_value),
            fr_to_u256(proof_data.predicate_result),
        )
        .send()
        .await;

    // The transaction should fail (revert with NullifierUsed)
    assert!(
        double_spend_result.is_err(),
        "Double-spend should be rejected"
    );
    println!("  Double-spend correctly rejected");

    println!("\n=== Integration Test Passed ===");
    println!("Summary:");
    println!(
        "  - Deployed IdentityTree, Enrollment, IdentityVerifier (with mock verifiers)"
    );
    println!("  - Enrolled Alice with identity attributes");
    println!("  - Verified Merkle root matches between local and on-chain trees");
    println!("  - Generated and verified membership proof on-chain");
    println!("  - Confirmed double-spend protection works");
}

/// Restores files on drop that the run rewrites and git tracks: `BBProver` writes
/// each circuit's `Prover.toml`.
struct RestoreOnDrop(Vec<(PathBuf, String)>);

impl RestoreOnDrop {
    fn snapshot(paths: impl IntoIterator<Item = PathBuf>) -> Self {
        Self(
            paths
                .into_iter()
                .map(|path| {
                    let text = std::fs::read_to_string(&path)
                        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                    (path, text)
                })
                .collect(),
        )
    }
}

impl Drop for RestoreOnDrop {
    fn drop(&mut self) {
        for (path, text) in &self.0 {
            if let Err(e) = std::fs::write(path, text) {
                eprintln!("could not restore {}: {e}", path.display());
            }
        }
    }
}

const STAKE: U256 = U256::from_limbs([100_000_000_000_000_000, 0, 0, 0]); // 0.1 ether
const ALICE_USER_ID: &str = "email:alice@example.com";
const CAROL_USER_ID: &str = "email:carol@example.com";
/// age_over_18, nationality (840 = US), name_hash placeholder, enrollment_day.
const ALICE_ATTRS: [u64; 4] = [1, 840, 0, 20178];
/// Carol is also over 18, so the age check cannot tell the two holders apart.
const CAROL_ATTRS: [u64; 4] = [1, 276, 0, 20178];
const AGE_OVER_18: Predicate = Predicate {
    predicate_type: 1,
    attr_index: 0,
    value: Fr::ZERO,
};

type Mpc = RecordingMpc<MockMpcNetwork<BBProver>>;
type RealClient = IdentityClient<BBProver, Mpc, LeanImtMerkleStore>;

/// One real-proof run: a fresh Anvil node with the contracts deployed against `mpc`'s
/// key. Real-proof tests take turns, because `BBProver` shares each circuit's
/// `Prover.toml` and `target/` files; the turn ends after the files are restored.
struct Stage {
    anvil: AnvilInstance,
    contracts: Contracts,
    _prover_tomls: RestoreOnDrop,
    _turn: tokio::sync::MutexGuard<'static, ()>,
}

impl Stage {
    async fn new(mpc: &impl MpcNetwork, guardian: &Party) -> Self {
        static PROVING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let turn = PROVING.lock().await;
        let prover_tomls = RestoreOnDrop::snapshot(
            ["enrollment", "link_proof", "membership"]
                .map(|circuit| root().join("circuits").join(circuit).join("Prover.toml")),
        );
        let anvil = Anvil::new().spawn();
        let key = mpc.public_key();
        let governance = format!("0x{}", alloy::hex::encode(anvil.keys()[0].to_bytes()));
        let (identity_tree, enrollment, identity_verifier) = deploy_contracts(
            &anvil.endpoint(),
            &governance,
            &fq_to_u256(key.x),
            &fq_to_u256(key.y),
            anvil.addresses()[guardian.account.expect("the guardian has an account")],
            VerifierVariant::Real,
        );
        Self {
            anvil,
            contracts: Contracts {
                identity_tree,
                enrollment,
                identity_verifier,
            },
            _prover_tomls: prover_tomls,
            _turn: turn,
        }
    }

    /// A provider that signs as `party`.
    fn connect(&self, party: &Party) -> DynProvider {
        let key =
            self.anvil.keys()[party.account.expect("the party has an account")].clone();
        ProviderBuilder::new()
            .wallet(EthereumWallet::from(PrivateKeySigner::from(key)))
            .connect_http(self.anvil.endpoint_url())
            .erased()
    }

    fn address(&self, party: &Party) -> Address {
        self.anvil.addresses()[party.account.expect("the party has an account")]
    }

    fn tracer(&self, scenario: Scenario) -> Tracer {
        Tracer::new(
            scenario,
            self.connect(&trace::GOVERNANCE),
            self.anvil.addresses(),
            self.contracts,
        )
    }

    fn enrollment(&self, party: &Party) -> IEnrollment::IEnrollmentInstance<DynProvider> {
        IEnrollment::new(self.contracts.enrollment, self.connect(party))
    }

    fn verifier(
        &self,
        party: &Party,
    ) -> IIdentityVerifier::IIdentityVerifierInstance<DynProvider> {
        IIdentityVerifier::new(self.contracts.identity_verifier, self.connect(party))
    }
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A client whose MPC network runs in process and checks link proofs with `bb`.
fn real_client(mpc: Mpc) -> RealClient {
    IdentityClient::new(BBProver::new(root()), mpc, LeanImtMerkleStore::new())
}

fn real_mpc() -> Mpc {
    RecordingMpc::new(MockMpcNetwork::new(4, 7, BBProver::new(root())))
}

async fn enroll<P: Provider>(
    enrollment: &IEnrollment::IEnrollmentInstance<P>,
    data: &EnrollmentData,
    proof: &[u8],
) -> Result<TransactionReceipt, alloy::contract::Error> {
    let pending = enrollment
        .enroll(
            fr_to_u256(data.leaf),
            fr_to_u256(data.enrollment_nullifier),
            fq_to_u256(data.g_id.x),
            fq_to_u256(data.g_id.y),
            Bytes::copy_from_slice(proof),
        )
        .value(STAKE)
        .send()
        .await?;
    Ok(pending.get_receipt().await.expect("an enrollment receipt"))
}

/// `holder` gets an enrollment nullifier from the MPC network and enrolls from her
/// own account; the trace records both steps.
async fn enroll_holder(
    stage: &Stage,
    trace: &mut Tracer,
    client: &mut RealClient,
    holder: &Party,
    user_id: &str,
    attrs: [u64; 4],
) -> (Identity, EnrollmentData) {
    let (identity, data, proof) = client
        .enroll(user_id, attrs.map(Fr::from), 1)
        .expect("the enrollment proves");
    trace
        .evaluate(holder, client.mpc_network.take(), Attempt::First)
        .await;
    let receipt = enroll(&stage.enrollment(holder), &data, &proof)
        .await
        .expect("the enrollment lands");
    trace.enroll(holder, &receipt, &data, &proof).await;
    (identity, data)
}

async fn verify<P: Provider>(
    verifier: &IIdentityVerifier::IIdentityVerifierInstance<P>,
    proof: &MembershipProofData,
) -> Result<TransactionReceipt, alloy::contract::Error> {
    let pending = verifier
        .verifyProof(
            Bytes::copy_from_slice(&proof.proof_bytes),
            fr_to_u256(proof.root),
            fr_to_u256(proof.nullifier),
            fr_to_u256(proof.external_nullifier),
            U256::from(proof.version),
            U256::from(proof.predicate_type),
            U256::from(proof.predicate_attr_index),
            fr_to_u256(proof.predicate_value),
            fr_to_u256(proof.predicate_result),
        )
        .send()
        .await?;
    Ok(pending.get_receipt().await.expect("a verification receipt"))
}

/// `relying_party` asks for the age check under `check`, Alice proves it, and the
/// relying party submits the proof from its own account.
async fn prove_to(
    stage: &Stage,
    trace: &mut Tracer,
    client: &RealClient,
    alice: &Identity,
    relying_party: &Party,
    check: &AgeCheck,
) -> MembershipProofData {
    let external_nullifier = hash_external_nullifier(
        Fr::from(check.chain_id),
        check.verifier_address(),
        Fr::from(check.scope),
    );
    let proof = client
        .generate_membership_proof(alice, external_nullifier, &AGE_OVER_18)
        .expect("the membership proof proves");
    trace.prove(relying_party, check, &proof).await;
    let receipt = verify(&stage.verifier(relying_party), &proof)
        .await
        .expect("the membership proof verifies on-chain");
    trace.verify(relying_party, &receipt).await;
    proof
}

async fn landed(
    call: impl std::future::IntoFuture<
        Output = Result<
            alloy::providers::PendingTransactionBuilder<alloy::network::Ethereum>,
            alloy::contract::Error,
        >,
    >,
) -> Result<TransactionReceipt, alloy::contract::Error> {
    let receipt = call
        .await?
        .with_timeout(Some(std::time::Duration::from_secs(120)))
        .get_receipt()
        .await
        .expect("a receipt");
    assert!(receipt.status(), "the transaction reverted");
    Ok(receipt)
}

/// The call failed with error `E`, which the node reported while estimating gas.
fn refused_with<E: SolError>(result: Result<TransactionReceipt, alloy::contract::Error>) {
    let error = result.expect_err("the call is refused");
    assert!(
        error.as_decoded_error::<E>().is_some(),
        "expected {}, got {error}",
        E::SIGNATURE
    );
}

/// Integration test with real ZK proofs generated by nargo + bb (Barretenberg).
///
/// This test deploys real HonkVerifier contracts and generates actual ZK proofs
/// that are verified on-chain. Requires `nargo` and `bb` to be installed. Alice,
/// the relying party and governance use separate accounts. It records the demo
/// trace `traces/voprf_enrollment_and_age_proof.jsonl` (see `trace/mod.rs`).
///
/// Run with:
/// ```bash
/// cargo test --test integration test_real_proofs -- --nocapture
/// ```
#[tokio::test]
async fn test_real_proofs_enrollment_and_verification() {
    let mpc = real_mpc();
    let stage = Stage::new(&mpc, &trace::GOVERNANCE).await;
    let mut trace = stage.tracer(Scenario::age_check());
    trace.deploy().await;
    let mut client = real_client(mpc);

    let (alice, enrolled) = enroll_holder(
        &stage,
        &mut trace,
        &mut client,
        &trace::ALICE,
        ALICE_USER_ID,
        ALICE_ATTRS,
    )
    .await;

    // The relying party asks for age_over_18 == 1 and submits Alice's proof.
    let check = AgeCheck {
        chain_id: trace::CHAIN_ID,
        verifier_address: Address::ZERO,
        scope: 1,
    };
    let rp = &trace::THE_RELYING_PARTY;
    let proof = prove_to(&stage, &mut trace, &client, &alice, rp, &check).await;

    // The same proof is refused a second time.
    refused_with::<IIdentityVerifier::NullifierUsed>(
        verify(&stage.verifier(rp), &proof).await,
    );
    trace.refuse(Refusal::Replay { relying_party: rp }).await;

    // A second enrollment for the same email reaches the same enrollment nullifier.
    let (_, second_data, second_proof) = client
        .enroll(ALICE_USER_ID, ALICE_ATTRS.map(Fr::from), 1)
        .expect("the second enrollment proves");
    assert_eq!(
        second_data.enrollment_nullifier, enrolled.enrollment_nullifier,
        "the vOPRF is deterministic per user id"
    );
    trace
        .evaluate(&trace::ALICE, client.mpc_network.take(), Attempt::Repeat)
        .await;
    refused_with::<IIdentityTree::DuplicateEnrollmentNullifier>(
        enroll(
            &stage.enrollment(&trace::ALICE),
            &second_data,
            &second_proof,
        )
        .await,
    );
    trace
        .refuse(Refusal::DuplicateEnrollment {
            data: &second_data,
            proof: &second_proof,
        })
        .await;

    trace.finish();
}

/// Alice and Carol enroll; Alice proves the same predicate to two relying parties,
/// each under an external nullifier built from its own address. Records
/// `traces/voprf_age_proofs_at_two_relying_parties.jsonl`.
#[tokio::test]
async fn test_real_proofs_two_relying_parties() {
    let mpc = real_mpc();
    let stage = Stage::new(&mpc, &trace::GOVERNANCE).await;
    let mut trace = stage.tracer(Scenario::two_relying_parties());
    trace.deploy().await;
    let mut client = real_client(mpc);

    // One client keeps the local tree, so Alice's path covers Carol's leaf too.
    let (alice, _) = enroll_holder(
        &stage,
        &mut trace,
        &mut client,
        &trace::ALICE,
        ALICE_USER_ID,
        ALICE_ATTRS,
    )
    .await;
    enroll_holder(
        &stage,
        &mut trace,
        &mut client,
        &trace::CAROL,
        CAROL_USER_ID,
        CAROL_ATTRS,
    )
    .await;

    let mut nullifiers = Vec::new();
    for rp in [&trace::RELYING_PARTY_A, &trace::RELYING_PARTY_B] {
        let check = AgeCheck {
            chain_id: trace::CHAIN_ID,
            verifier_address: stage.address(rp),
            scope: 1,
        };
        let proof = prove_to(&stage, &mut trace, &client, &alice, rp, &check).await;
        nullifiers.push(proof.nullifier);
    }
    assert_ne!(
        nullifiers[0], nullifiers[1],
        "each relying party gets its own use tag"
    );

    trace.finish();
}

/// Alice enrolls, another account fails to unstake her leaf, and Alice unstakes and
/// gets her stake back. Records `traces/voprf_enrollment_unstake_refund.jsonl`.
#[tokio::test]
async fn test_real_proofs_unstake() {
    let mpc = real_mpc();
    let stage = Stage::new(&mpc, &trace::GOVERNANCE).await;
    let mut trace = stage.tracer(Scenario::unstake());
    trace.deploy().await;
    let mut client = real_client(mpc);

    let (alice, enrolled) = enroll_holder(
        &stage,
        &mut trace,
        &mut client,
        &trace::ALICE,
        ALICE_USER_ID,
        ALICE_ATTRS,
    )
    .await;
    let siblings: Vec<U256> = client
        .merkle_store
        .get_proof(alice.leaf_index as usize)
        .siblings
        .into_iter()
        .map(fr_to_u256)
        .collect();
    let leaf = fr_to_u256(enrolled.leaf);

    let stranger = stage.enrollment(&trace::STRANGER);
    refused_with::<IEnrollment::NotStaker>(
        landed(stranger.unstake(leaf, siblings.clone()).send()).await,
    );
    trace.refuse(Refusal::NotStaker).await;

    let provider = stage.connect(&trace::ALICE);
    let before = provider
        .get_balance(stage.address(&trace::ALICE))
        .await
        .unwrap();
    let receipt = landed(
        stage
            .enrollment(&trace::ALICE)
            .unstake(leaf, siblings)
            .send(),
    )
    .await
    .expect("Alice unstakes");
    let after = provider
        .get_balance(stage.address(&trace::ALICE))
        .await
        .unwrap();
    let gas = U256::from(receipt.gas_used) * U256::from(receipt.effective_gas_price);
    assert_eq!(after + gas, before + STAKE, "the stake comes back");
    trace.unstake(&receipt).await;

    trace.finish();
}

/// Governance rotates the MPC key after the timelock, Alice enrolls under the new
/// key, and the guardian vetoes a second proposal. Records
/// `traces/voprf_mpc_key_rotation_and_veto.jsonl`.
#[tokio::test]
async fn test_real_proofs_mpc_key_rotation() {
    let first = real_mpc();
    let stage = Stage::new(&first, &trace::GUARDIAN).await;
    let mut trace = stage.tracer(Scenario::key_rotation());
    trace.deploy().await;
    let governance = stage.enrollment(&trace::GOVERNANCE_ONLY);

    let second = real_mpc();
    let key = second.public_key();
    let receipt = landed(
        governance
            .proposeMPCPublicKey(fq_to_u256(key.x), fq_to_u256(key.y))
            .send(),
    )
    .await
    .expect("governance proposes a key");
    trace.propose(&receipt, Proposal::First).await;

    // A fresh provider: a refused call still takes a nonce from its provider's
    // cache, and `governance` must not skip one.
    refused_with::<IEnrollment::TimelockNotExpired>(
        landed(
            stage
                .enrollment(&trace::GOVERNANCE_ONLY)
                .finalizeMPCPublicKey()
                .send(),
        )
        .await,
    );
    trace.refuse(Refusal::EarlyFinalize).await;

    // Pass TIMELOCK_BLOCKS.
    stage
        .connect(&trace::GOVERNANCE_ONLY)
        .raw_request::<_, ()>("anvil_mine".into(), (U256::from(14_400),))
        .await
        .expect("anvil mines the timelock");
    let receipt = landed(governance.finalizeMPCPublicKey().send())
        .await
        .expect("governance finalizes the key");
    trace.finalize(&receipt).await;

    let mut client = real_client(second);
    enroll_holder(
        &stage,
        &mut trace,
        &mut client,
        &trace::ALICE,
        ALICE_USER_ID,
        ALICE_ATTRS,
    )
    .await;

    let third: G1Affine = MockMpcNetwork::new(4, 7, MockProofBackend).public_key();
    let receipt = landed(
        governance
            .proposeMPCPublicKey(fq_to_u256(third.x), fq_to_u256(third.y))
            .send(),
    )
    .await
    .expect("governance proposes another key");
    trace.propose(&receipt, Proposal::Second).await;
    let receipt = landed(stage.enrollment(&trace::GUARDIAN).vetoPendingKey().send())
        .await
        .expect("the guardian vetoes");
    trace.veto(&receipt).await;

    trace.finish();
}
