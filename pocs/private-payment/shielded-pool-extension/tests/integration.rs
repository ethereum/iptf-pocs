//! In-process end-to-end tests for the shielded-pool extension.
//!
//! Self-contained: spawns `anvil`, deploys the real bb-generated verifiers +
//! `MockERC20` + `ShieldedPoolExt` via a forge script (forge auto-links the
//! contract libraries), and drives each flow with REAL proofs (bb). Together they
//! exercise every novel mechanism on-chain: the `epoch_created` deposit binding,
//! epoch rollover, the per-note IVC chain proof (genesis + one frozen-epoch
//! extend, recursively verified by the spend), the two-proof spend (wallet spend
//! proof + relayer insertion proof, bound by the shared nullifier list), and the
//! active-tree advance.
//!
//! Every scenario shares one prefix (deposit at epoch 0 -> rollover -> chain proof
//! caught up to epoch 1), then:
//! - transfer: Alice pays Bob with change (k=2 insertion proof);
//! - withdraw: Alice exits her whole note to a payee (k=1 insertion proof);
//! - three refusals the contract enforces: a replayed transfer, a transfer proved
//!   before a rollover, and an insertion proof over a different nullifier list.
//!
//! Each scenario records a demo trace (`tests/trace/mod.rs`); `--features trace`
//! writes it to `traces/<scenario>.jsonl`.
//!
//! Heavy (real recursive proving + anvil + forge): `#[ignore]`d. The scenarios
//! share `circuits/*/Prover.toml` and `target/witness.gz`, so run them one at a
//! time:
//!   cargo test --release --test integration -- --ignored --test-threads=1
//!
//! Prereqs: `anvil`, `forge`, `nargo` 1.0.0, `bb` 6.0.0 on PATH.

mod trace;

use std::{
    path::{
        Path,
        PathBuf,
    },
    process::Command,
};

use alloy::{
    node_bindings::{
        Anvil,
        AnvilInstance,
    },
    primitives::{
        Address,
        B256,
        Bytes,
        U256,
    },
};
use private_payment_shielded_pool_extension::{
    adapters::{
        bb_prover::{
            BbProver,
            CHAIN_PROOF_PUB_LEN,
            ChainUpdateArtifact,
            ChainUpdateInput,
            DepositInput,
            EvmProof,
            InsertionToml,
            RECURSIVE_PROOF_LENGTH,
            TransferInput,
            ULTRA_VK_LENGTH_IN_FIELDS,
            WithdrawInput,
            field_to_decimal,
        },
        ethereum_rpc::{
            EthereumRpc,
            OnChainError,
        },
        indexed_merkle_tree::IndexedMerkleTree,
    },
    crypto::encryption::{
        decrypt_note,
        encrypt_note,
    },
    domain::{
        chain_proof::expected_accumulator,
        commitment::Commitment,
        encrypted::EncryptedTransferNotes,
        epoch::Epoch,
        indexed_merkle::NonMembershipWitness,
        note::Note,
    },
};
use trace::{
    ALICE,
    Accounts,
    BOB,
    Scenario,
    SealedOutput,
    Spend,
    Tracer,
};

const DEV_KEY: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// Anvil account indices for the parties that sign or receive on-chain. The
/// operator is account 0, whose key is `DEV_KEY`.
const ALICE_ACCOUNT: usize = 1;
const RELAYER: usize = 2;
const PAYEE: usize = 3;

/// 1,000 USDC (6 decimals), the one deposit every scenario spends.
const DEPOSIT: u64 = 1_000_000_000;
/// 600 USDC to Bob; the 400 USDC change returns to Alice.
const TO_BOB: u64 = 600_000_000;
const CHANGE: u64 = DEPOSIT - TO_BOB;

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fd(b: B256) -> String {
    field_to_decimal(b)
}

fn token_field(token: Address) -> B256 {
    B256::left_padding_from(token.as_slice())
}

fn zeros(n: usize) -> Vec<String> {
    vec!["0".to_string(); n]
}

fn index_bits(index: u64) -> Vec<bool> {
    (0..32).map(|i| (index >> i) & 1 == 1).collect()
}

fn decimal_to_b256(decimal: &str) -> B256 {
    B256::from(U256::from_str_radix(decimal, 10).expect("vk_hash decimal"))
}

/// The private key of anvil account `index`, as `EthereumRpc` takes it.
fn anvil_key(anvil: &AnvilInstance, index: usize) -> String {
    format!("0x{}", hex::encode(anvil.keys()[index].to_bytes()))
}

/// Deploy everything via the forge script (forge deploys + links the libraries),
/// returning `(pool, token)` read back from `deployments.toml`.
fn deploy(
    root: &Path,
    endpoint: &str,
    chain_vk_hash: B256,
    empty_imt_root: B256,
) -> (Address, Address) {
    // Seed the [31337] chain skeleton the forge-std `Config` base reads on load
    // (it requires the file to exist with the chain table); the deploy script
    // then records the deployed addresses under [31337.address].
    std::fs::write(
        root.join("deployments.toml"),
        format!("[31337]\nendpoint_url = \"{endpoint}\"\n"),
    )
    .expect("write deployments.toml skeleton");

    let status = Command::new("forge")
        .args([
            "script",
            "contracts/script/Deploy.s.sol:Deploy",
            "--rpc-url",
            endpoint,
            "--broadcast",
            "--private-key",
            DEV_KEY,
        ])
        .current_dir(root)
        .env("CHAIN_VK_HASH", format!("0x{}", hex::encode(chain_vk_hash)))
        .env(
            "EMPTY_IMT_ROOT",
            format!("0x{}", hex::encode(empty_imt_root)),
        )
        .status()
        .expect("run forge script");
    assert!(status.success(), "forge deploy failed");

    let content =
        std::fs::read_to_string(root.join("deployments.toml")).expect("deployments.toml");
    let v: toml::Value = content.parse().expect("parse deployments.toml");
    // `Config` writes chain-keyed tables: [31337.address] <key> = <addr>.
    let addrs = &v["31337"]["address"];
    let pool = addrs["shielded_pool"]
        .as_str()
        .unwrap()
        .parse()
        .expect("pool address");
    let token = addrs["mock_token"]
        .as_str()
        .unwrap()
        .parse()
        .expect("token address");
    (pool, token)
}

/// The note being proved over and the parts of its preimage the chain-update
/// circuit takes.
struct ChainNote<'a> {
    note: &'a Note,
    commitment: Commitment,
}

impl ChainNote<'_> {
    /// Genesis (base-case) chain-update input.
    fn genesis(&self, vk_hash: &str) -> ChainUpdateInput {
        ChainUpdateInput {
            commitment: fd(self.commitment.0),
            epoch_created: "0".into(),
            epoch_validated_through: "0".into(),
            accumulator: "0".into(),
            fixed_vk_hash: vk_hash.into(),
            is_base_case: true,
            prior_vk: zeros(ULTRA_VK_LENGTH_IN_FIELDS),
            prior_proof: zeros(RECURSIVE_PROOF_LENGTH),
            prior_public_inputs: zeros(CHAIN_PROOF_PUB_LEN),
            frozen_root_next: "0".into(),
            spending_key: fd(ALICE.spending_key().0),
            token: fd(token_field(self.note.token)),
            amount: fd(B256::from(self.note.amount)),
            salt: fd(self.note.salt),
            low_value: "0".into(),
            low_next_value: "0".into(),
            low_next_index: "0".into(),
            path_bits: vec![false; 32],
            siblings: zeros(32),
        }
    }

    /// One chain-update step: fold `frozen_root` (an epoch the note wasn't spent
    /// in), recursively verifying `prior`.
    fn step(
        &self,
        vk_hash: &str,
        vk_fields: &[String],
        prior: &ChainUpdateArtifact,
        frozen_root: B256,
        accumulator: B256,
        nmw: &NonMembershipWitness,
    ) -> ChainUpdateInput {
        ChainUpdateInput {
            epoch_validated_through: "1".into(),
            accumulator: fd(accumulator),
            is_base_case: false,
            prior_vk: vk_fields.to_vec(),
            prior_proof: prior.proof.clone(),
            prior_public_inputs: prior.public_inputs.clone(),
            frozen_root_next: fd(frozen_root),
            low_value: fd(nmw.low_leaf.value),
            low_next_value: fd(nmw.low_leaf.next_value),
            low_next_index: nmw.low_leaf.next_index.to_string(),
            path_bits: index_bits(nmw.low_leaf_index),
            siblings: nmw.siblings.iter().map(|s| fd(*s)).collect(),
            ..self.genesis(vk_hash)
        }
    }
}

/// A deployed pool with Alice's 1,000 USDC note deposited at epoch 0, the epoch
/// rolled over to 1, and her chain proof caught up to epoch 1.
struct Stage {
    prover: BbProver,
    vk_fields: Vec<String>,
    vk_hash: String,
    // Held so the node outlives the scenario.
    _anvil: AnvilInstance,
    operator: EthereumRpc,
    relayer: EthereumRpc,
    payee: Address,
    token: Address,
    trace: Tracer,
    note: Note,
    commitment: Commitment,
    commitment_root: B256,
    chain: ChainUpdateArtifact,
    accumulator: B256,
}

impl Stage {
    async fn open(scenario: Scenario) -> Self {
        let root = project_root();
        let prover = BbProver::new(root.clone());

        // Off-chain constructor params: chainVkHash from bb, emptyImtRoot from the IMT.
        let (vk_fields, vk_hash) = prover.write_chain_update_vk().expect("chain vk");
        let chain_vk_hash = decimal_to_b256(&vk_hash);
        let empty_imt_root = IndexedMerkleTree::new().root();

        let anvil = Anvil::new().spawn();
        let endpoint = anvil.endpoint();
        let (pool, token) = deploy(&root, &endpoint, chain_vk_hash, empty_imt_root);

        let operator = EthereumRpc::new(&endpoint, DEV_KEY, pool)
            .await
            .expect("operator rpc");
        let alice = EthereumRpc::new(&endpoint, &anvil_key(&anvil, ALICE_ACCOUNT), pool)
            .await
            .expect("alice rpc");
        let relayer = EthereumRpc::new(&endpoint, &anvil_key(&anvil, RELAYER), pool)
            .await
            .expect("relayer rpc");
        let payee = anvil.addresses()[PAYEE];
        let mut trace = Tracer::begin(
            scenario,
            &endpoint,
            pool,
            token,
            Accounts {
                operator: operator.signer_address(),
                alice: alice.signer_address(),
                relayer: relayer.signer_address(),
                payee,
            },
        );

        let amount = U256::from(DEPOSIT);
        let listed = operator
            .add_supported_token(token)
            .await
            .expect("add token");
        let minted = operator
            .mint_mock_token(token, alice.signer_address(), amount)
            .await
            .expect("mint");
        trace.list_and_mint(&listed, &minted).await;

        let owner = ALICE.spending_key().derive_owner_pubkey();
        let note =
            Note::with_salt(token, amount, owner, B256::repeat_byte(0x07), Epoch(0));
        let commitment = note.commitment();
        let chain_note = ChainNote {
            note: &note,
            commitment,
        };

        // ===== 1. Alice deposits at epoch 0 (real deposit proof, real note) =====
        prover.write_evm_vk("deposit").expect("deposit vk");
        let dep = DepositInput {
            commitment: fd(commitment.0),
            token: fd(token_field(token)),
            amount: fd(B256::from(amount)),
            current_epoch_at_deposit: 0,
            owner_pubkey: fd(owner.0),
            salt: fd(note.salt),
        };
        let dep_proof = prover.prove_evm("deposit", &dep).expect("prove deposit");
        let sealed = encrypt_note(&note, &ALICE.viewing_key().derive_viewing_pubkey());
        let approved = alice.approve_token(token, amount).await.expect("approve");
        let deposited = alice
            .deposit(
                Bytes::from(dep_proof.proof.clone()),
                commitment.0,
                token,
                amount,
                Bytes::from(sealed.to_bytes()),
            )
            .await
            .expect("on-chain deposit");
        trace
            .deposit(&approved, &deposited, &dep_proof, sealed.as_bytes())
            .await;
        assert_eq!(operator.commitment_count().await.unwrap(), 1);
        // Single-leaf tree => the root is the commitment itself.
        let commitment_root = operator.commitment_root().await.unwrap();

        // Her wallet makes the genesis chain proof as soon as the note exists.
        let genesis = prover
            .prove_chain_update(&chain_note.genesis(&vk_hash))
            .expect("genesis chain proof");
        trace.genesis(&genesis).await;

        // ===== 2. Rollover to epoch 1 (freezes the empty epoch-0 active tree) =====
        let rolled = operator.rollover_epoch().await.expect("rollover");
        trace.rollover(&rolled).await;
        assert_eq!(operator.current_epoch().await.unwrap(), 1);
        let frozen0 = operator.frozen_nullifier_root(0).await.unwrap();

        // ===== 3. Extend the chain proof over frozen epoch 0 =====
        // The wallet rebuilds the frozen epoch-0 tree from public data (empty here).
        let frozen_tree = IndexedMerkleTree::new();
        assert_eq!(
            frozen_tree.root(),
            frozen0,
            "Rust empty IMT root == on-chain frozenNullifierRoots[0]"
        );
        let phantom = commitment.nullifier(&ALICE.spending_key(), Epoch(0)).0;
        let nmw = frozen_tree
            .non_membership_witness(phantom)
            .expect("non-membership");
        let accumulator = expected_accumulator(&[frozen0]);
        let step =
            chain_note.step(&vk_hash, &vk_fields, &genesis, frozen0, accumulator, &nmw);
        let chain = prover
            .prove_chain_update(&step)
            .expect("chain step (caught up to epoch 1)");
        trace.extend(&chain, phantom, frozen0).await;

        Self {
            prover,
            vk_fields,
            vk_hash,
            _anvil: anvil,
            operator,
            relayer,
            payee,
            token,
            trace,
            note,
            commitment,
            commitment_root,
            chain,
            accumulator,
        }
    }

    /// Alice's spend proof for a transfer of 600 USDC to Bob and 400 USDC change
    /// to herself, with a zero-value padding note as the second input. Proved at
    /// epoch 1 and handed to the relayer with the encrypted output notes.
    async fn prove_transfer(&mut self) -> ProvedTransfer {
        let token = self.token;
        let sk = ALICE.spending_key();
        let alice = sk.derive_owner_pubkey();
        let bob = BOB.spending_key().derive_owner_pubkey();
        let pad =
            Note::with_salt(token, U256::ZERO, alice, B256::repeat_byte(0x09), Epoch(1));
        let outputs = [
            Note::with_salt(
                token,
                U256::from(TO_BOB),
                bob,
                B256::repeat_byte(0x01),
                Epoch(1),
            ),
            Note::with_salt(
                token,
                U256::from(CHANGE),
                alice,
                B256::repeat_byte(0x02),
                Epoch(1),
            ),
        ];
        let nullifiers = [
            self.commitment.nullifier(&sk, Epoch(1)).0,
            pad.commitment().nullifier(&sk, Epoch(1)).0,
        ];
        let commitments = outputs.each_ref().map(|n| n.commitment().0);

        let ti = TransferInput {
            nullifier_active_0: fd(nullifiers[0]),
            nullifier_active_1: fd(nullifiers[1]),
            commitment_out_0: fd(commitments[0]),
            commitment_out_1: fd(commitments[1]),
            commitment_root: fd(self.commitment_root),
            current_epoch: "1".into(),
            chain_vk_hash: self.vk_hash.clone(),
            epoch_created_in_0: "0".into(),
            epoch_created_in_1: "1".into(),
            chain_accumulator_in_0: fd(self.accumulator),
            chain_accumulator_in_1: "0".into(),
            spending_key: fd(sk.0),
            token_in_0: fd(token_field(token)),
            amount_in_0: DEPOSIT,
            salt_in_0: fd(self.note.salt),
            token_in_1: fd(token_field(token)),
            amount_in_1: 0,
            salt_in_1: fd(pad.salt),
            token_out_0: fd(token_field(token)),
            amount_out_0: TO_BOB,
            owner_out_0: fd(bob.0),
            salt_out_0: fd(outputs[0].salt),
            token_out_1: fd(token_field(token)),
            amount_out_1: CHANGE,
            owner_out_1: fd(alice.0),
            salt_out_1: fd(outputs[1].salt),
            proof_length: 0,
            path_0: zeros(32),
            indices_0: vec![false; 32],
            path_1: zeros(32),
            indices_1: vec![false; 32],
            chain_vk: self.vk_fields.clone(),
            chain_proof_0: self.chain.proof.clone(),
            chain_pub_0: self.chain.public_inputs.clone(),
            chain_proof_1: zeros(RECURSIVE_PROOF_LENGTH),
            chain_pub_1: zeros(CHAIN_PROOF_PUB_LEN),
        };
        self.prover.write_evm_vk("transfer").expect("transfer vk");
        let spend = self
            .prover
            .prove_evm("transfer", &ti)
            .expect("prove transfer");

        // The encrypted output notes travel in the transfer call. No proof input
        // commits to them.
        let sealed = [
            encrypt_note(&outputs[0], &BOB.viewing_key().derive_viewing_pubkey()),
            encrypt_note(&outputs[1], &ALICE.viewing_key().derive_viewing_pubkey()),
        ];
        let [to_bob, change] = sealed.clone();
        let payload = EncryptedTransferNotes::new(to_bob, change).to_bytes();

        self.trace
            .spend(Spend::Transfer {
                proof: &spend,
                nullifiers,
                commitments,
                epoch_created: [0, 1],
            })
            .await;
        ProvedTransfer {
            spend,
            nullifiers,
            commitments,
            sealed: sealed.map(|n| n.bytes),
            payload: Bytes::from(payload),
        }
    }

    /// The relayer's insertion proof of `nullifiers` into the current (empty)
    /// active tree, with the post-root it attests.
    fn prove_insertion(&self, package: &str, nullifiers: &[B256]) -> Insertion {
        let mut active = IndexedMerkleTree::new();
        let pre_root = active.root();
        let pre_count = active.leaf_count();
        let witnesses: Vec<_> = nullifiers
            .iter()
            .map(|n| active.insert(*n).expect("insert nullifier"))
            .collect();
        let post_root = active.root();
        let it = InsertionToml::from_witnesses(
            pre_root, post_root, pre_count, nullifiers, &witnesses,
        );
        self.prover.write_evm_vk(package).expect("insertion vk");
        let proof = self
            .prover
            .prove_evm(package, &it)
            .expect("prove insertion");
        Insertion { proof, post_root }
    }

    /// The relayer submits Alice's transfer with `insertion`, and the trace
    /// records the outcome.
    async fn submit_transfer(
        &mut self,
        proved: &ProvedTransfer,
        insertion: &Insertion,
        records: Submission,
    ) -> Result<(), OnChainError> {
        let outcome = self
            .relayer
            .transfer(
                Bytes::from(proved.spend.proof.clone()),
                Bytes::from(insertion.proof.proof.clone()),
                proved.nullifiers,
                proved.commitments,
                self.commitment_root,
                [0, 1],
                insertion.post_root,
                proved.payload.clone(),
            )
            .await;
        let notes = [
            SealedOutput {
                recipient: &BOB,
                envelope: &proved.sealed[0],
            },
            SealedOutput {
                recipient: &ALICE,
                envelope: &proved.sealed[1],
            },
        ];
        let insertion_proof = match records {
            Submission::WithInsertionProof => Some(&insertion.proof),
            Submission::Replay => None,
        };
        self.trace
            .submit(insertion_proof, outcome.as_ref(), &notes)
            .await;
        outcome.map(|_| ())
    }
}

struct ProvedTransfer {
    spend: EvmProof,
    nullifiers: [B256; 2],
    commitments: [B256; 2],
    /// The two sealed output notes (to Bob, change to Alice), in output order.
    sealed: [Vec<u8>; 2],
    payload: Bytes,
}

struct Insertion {
    proof: EvmProof,
    post_root: B256,
}

/// Whether a submission carries a newly recorded insertion proof, or replays one
/// the trace already holds.
enum Submission {
    WithInsertionProof,
    Replay,
}

/// Asserts a verifier refused the call: the bb verifiers revert with their own
/// error on a failing proof, so the pool's `InvalidProof()` never fires.
fn assert_proof_refused(outcome: Result<(), OnChainError>) {
    let error = outcome.expect_err("the pool refuses the call");
    assert_eq!(trace::revert_name(&error), "SumcheckFailed()", "{error}");
}

#[tokio::test]
#[ignore = "spawns anvil + forge + proves real circuits (minutes); run with --ignored"]
async fn transfer_flow_verifies_on_chain() {
    let mut stage = Stage::open(Scenario::Transfer).await;

    // ===== 4. Transfer: 600 USDC to Bob, 400 USDC change to Alice =====
    let proved = stage.prove_transfer().await;

    // ===== 5. Relayer insertion proof for [eta0, eta1] into the active tree =====
    let insertion = stage.prove_insertion("insertion", &proved.nullifiers);

    // ===== 6. Submit both proofs on-chain =====
    stage
        .submit_transfer(&proved, &insertion, Submission::WithInsertionProof)
        .await
        .expect("on-chain transfer (spend + insertion proofs)");

    let rpc = &stage.operator;
    assert_eq!(
        rpc.active_nullifier_root().await.unwrap(),
        insertion.post_root,
        "active root advanced"
    );
    assert_eq!(
        rpc.active_leaf_count().await.unwrap(),
        3,
        "two nullifiers appended (1 -> 3)"
    );
    assert_eq!(
        rpc.commitment_count().await.unwrap(),
        3,
        "two outputs appended (1 -> 3)"
    );

    // Bob recovers his note with his viewing key alone.
    let bob_note = decrypt_note(
        &private_payment_shielded_pool_extension::domain::encrypted::EncryptedNote::new(
            proved.sealed[0].clone(),
        ),
        &BOB.viewing_key(),
    )
    .expect("Bob's viewing key opens his note");
    assert_eq!(bob_note.amount, U256::from(TO_BOB));
    assert_eq!(bob_note.commitment().0, proved.commitments[0]);

    stage.trace.finish();
}

#[tokio::test]
#[ignore = "spawns anvil + forge + proves real circuits (minutes); run with --ignored"]
async fn withdraw_flow_verifies_on_chain() {
    let mut stage = Stage::open(Scenario::Withdraw).await;
    let sk = ALICE.spending_key();
    let amount = U256::from(DEPOSIT);
    let recipient = stage.payee;

    // ===== 4. Withdraw: the note's full 1,000 USDC exits to the payee =====
    let eta = stage.commitment.nullifier(&sk, Epoch(1)).0;
    let wi = WithdrawInput {
        nullifier_active: fd(eta),
        token: fd(token_field(stage.token)),
        amount: DEPOSIT,
        recipient: fd(token_field(recipient)),
        commitment_root: fd(stage.commitment_root),
        current_epoch: "1".into(),
        chain_vk_hash: stage.vk_hash.clone(),
        epoch_created_in: "0".into(),
        chain_accumulator_in: fd(stage.accumulator),
        spending_key: fd(sk.0),
        salt: fd(stage.note.salt),
        proof_length: 0,
        path: zeros(32),
        indices: vec![false; 32],
        chain_vk: stage.vk_fields.clone(),
        chain_proof: stage.chain.proof.clone(),
        chain_pub: stage.chain.public_inputs.clone(),
    };
    stage.prover.write_evm_vk("withdraw").expect("withdraw vk");
    let spend = stage
        .prover
        .prove_evm("withdraw", &wi)
        .expect("prove withdraw");
    stage
        .trace
        .spend(Spend::Withdraw {
            proof: &spend,
            nullifier: eta,
            recipient,
            amount,
            epoch_created: 0,
        })
        .await;

    // ===== 5. Relayer k=1 insertion proof for [eta] (the insertion_withdraw circuit) =====
    let insertion = stage.prove_insertion("insertion_withdraw", &[eta]);

    // ===== 6. Submit both proofs on-chain (exercises the real k=1 withdraw verifier) =====
    let outcome = stage
        .relayer
        .withdraw(
            Bytes::from(spend.proof),
            Bytes::from(insertion.proof.proof.clone()),
            eta,
            stage.token,
            amount,
            recipient,
            stage.commitment_root,
            0,
            insertion.post_root,
        )
        .await;
    stage
        .trace
        .submit(Some(&insertion.proof), outcome.as_ref(), &[])
        .await;
    outcome.expect("on-chain withdraw (spend + k=1 insertion proofs)");

    let rpc = &stage.operator;
    assert_eq!(
        rpc.active_nullifier_root().await.unwrap(),
        insertion.post_root,
        "active root advanced"
    );
    assert_eq!(
        rpc.active_leaf_count().await.unwrap(),
        2,
        "one nullifier appended (1 -> 2)"
    );
    assert_eq!(
        rpc.commitment_count().await.unwrap(),
        1,
        "withdraw adds no output commitment"
    );
    assert_eq!(
        rpc.get_token_balance(stage.token, recipient).await.unwrap(),
        amount,
        "the payee holds the withdrawn USDC"
    );

    stage.trace.finish();
}

/// The same transfer submitted twice: the second insertion proof names the
/// pre-spend active root, which the first submission advanced, so the pool
/// refuses it.
#[tokio::test]
#[ignore = "spawns anvil + forge + proves real circuits (minutes); run with --ignored"]
async fn replayed_transfer_is_refused() {
    let mut stage = Stage::open(Scenario::ReplayedTransfer).await;
    let proved = stage.prove_transfer().await;
    let insertion = stage.prove_insertion("insertion", &proved.nullifiers);
    stage
        .submit_transfer(&proved, &insertion, Submission::WithInsertionProof)
        .await
        .expect("the first submission lands");

    let replay = stage
        .submit_transfer(&proved, &insertion, Submission::Replay)
        .await;
    assert_proof_refused(replay);
    assert_eq!(
        stage.operator.active_leaf_count().await.unwrap(),
        3,
        "the replay inserted nothing"
    );

    stage.trace.finish();
}

/// A transfer proved at epoch 1 and submitted after the rollover to epoch 2: the
/// pool supplies `current_epoch = 2` and the epoch-2 accumulator to the spend
/// verifier, so the spend proof no longer verifies.
#[tokio::test]
#[ignore = "spawns anvil + forge + proves real circuits (minutes); run with --ignored"]
async fn transfer_proved_before_a_rollover_is_refused() {
    let mut stage = Stage::open(Scenario::StaleEpoch).await;
    let proved = stage.prove_transfer().await;

    let rolled = stage.operator.rollover_epoch().await.expect("rollover");
    stage.trace.rollover(&rolled).await;
    assert_eq!(stage.operator.current_epoch().await.unwrap(), 2);

    // The epoch-2 active tree is empty again, so this insertion proof matches the
    // pool's active root; only the spend proof is stale.
    let insertion = stage.prove_insertion("insertion", &proved.nullifiers);
    let outcome = stage
        .submit_transfer(&proved, &insertion, Submission::WithInsertionProof)
        .await;
    assert_proof_refused(outcome);
    assert_eq!(
        stage.operator.commitment_count().await.unwrap(),
        1,
        "no output note was added"
    );

    stage.trace.finish();
}

/// The relayer pairs Alice's spend proof with an insertion proof whose first
/// nullifier is a value of its own choosing. The pool feeds both verifiers the
/// one nullifier list in the call, so the pair cannot verify.
#[tokio::test]
#[ignore = "spawns anvil + forge + proves real circuits (minutes); run with --ignored"]
async fn insertion_proof_over_other_nullifiers_is_refused() {
    let mut stage = Stage::open(Scenario::MismatchedInsertion).await;
    let proved = stage.prove_transfer().await;

    let substituted = [B256::with_last_byte(0x2a), proved.nullifiers[1]];
    let insertion = stage.prove_insertion("insertion", &substituted);
    let outcome = stage
        .submit_transfer(&proved, &insertion, Submission::WithInsertionProof)
        .await;
    assert_proof_refused(outcome);
    assert_eq!(
        stage.operator.active_leaf_count().await.unwrap(),
        1,
        "the active tree did not move"
    );

    stage.trace.finish();
}
