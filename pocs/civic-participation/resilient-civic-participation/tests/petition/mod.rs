//! One petition on anvil with real bb proofs, driven step by step by each scenario
//! test: deploy, fund, enroll six signers in two classes, register, sign, publish,
//! and the lifecycle calls after it. Every call records its trace step.
//!
//! Each scenario binary uses a subset of these helpers.
#![allow(dead_code)]

use std::{
    path::PathBuf,
    sync::{
        Arc,
        Mutex,
    },
};

use alloy::{
    primitives::{
        Address as AlloyAddress,
        Bytes,
        FixedBytes,
        U256,
        keccak256,
    },
    providers::Provider,
    sol,
};
use ark_bn254::Fr;
use resilient_civic_participation::{
    adapters::{
        bb_prover::BBProver,
        blob_4844::EIP4844BlobCarrier,
        chain_registry::{
            ChainPetitionRegistry,
            IPetitionRegistry,
            batch_public_inputs_to_sol,
            resolution_public_inputs_to_sol,
        },
        in_memory_ri::InMemoryRi,
    },
    error::MerkleError,
    imt::IndexedMerkleTree,
    ports::ri::{
        RiCredentialLayer,
        RiPath,
    },
    poseidon::{
        fr_from_be_bytes,
        fr_to_be_bytes,
        hash_predicate,
    },
    predicate::{
        Op,
        PredicateDef,
        Tuple,
        canonical_scalars,
    },
    relayer::{
        Relayer,
        core::RelayerPetitionState,
        types::PetitionView,
    },
    resolver::{
        Resolver,
        types::ResolverView,
    },
    signer::{
        Signer,
        types::PetitionMeta,
    },
    types::{
        BatchSubmission,
        Bytes32,
        ClassTag,
        Comparator,
        OpCode,
        ResolutionSubmission,
        SignerSubmission,
        TypeTag,
    },
};

use crate::{
    anvil_harness::AnvilDeployment,
    trace::{
        Accounts,
        Refusal,
        Scenario,
        Tracer,
    },
};

sol! {
    #[sol(rpc)]
    interface IMockERC20 {
        function mint(address to, uint256 amount) external;
        function approve(address spender, uint256 amount) external returns (bool);
        function balanceOf(address account) external view returns (uint256);

        event Transfer(address indexed from, address indexed to, uint256 value);
        event Approval(address indexed owner, address indexed spender, uint256 value);
    }
}

sol! {
    /// The registry's revert reasons that a scenario provokes.
    interface IPetitionRegistryErrors {
        error InvalidState();
        error PriorStateMismatch();
        error TooEarly();
    }
}

/// Anvil accounts. The deployer is the organizer.
const RELAYER: usize = 1;
const RESOLVER: usize = 2;
pub const CLASSES: [ClassTag; 2] = [826, 840];
const CLASS_INDEX: u8 = 2;
pub const BOUNTY: u64 = 1_000_000_000;
/// Blocks from registration to `closeAtBlock`.
const SIGNING_WINDOW: u64 = 30;
/// `PetitionRegistry` lifecycle constants.
const COOLDOWN_BLOCKS: u64 = 600;
const RESOLUTION_DEADLINE_BLOCKS: u64 = 100_800;
const MARK_UNRESOLVED_GRACE_BLOCKS: u64 = 300;
/// Covers the refund and the rebate transfer with room to spare.
const MARK_UNRESOLVED_GAS: u64 = 200_000;

/// Shared `InMemoryRi` so each signer's RI port observes the same tree.
#[derive(Clone)]
struct SharedRi {
    inner: Arc<Mutex<InMemoryRi>>,
}

impl RiCredentialLayer for SharedRi {
    fn append_leaf(&mut self, attr_hash: Bytes32, posted_at_block: u64) -> u32 {
        self.inner
            .lock()
            .unwrap()
            .append_leaf(attr_hash, posted_at_block)
    }
    fn root(&self) -> Bytes32 {
        self.inner.lock().unwrap().root()
    }
    fn merkle_path(&self, leaf_index: u32) -> Result<RiPath, MerkleError> {
        self.inner.lock().unwrap().merkle_path(leaf_index)
    }
    fn root_first_seen(&self, root: &Bytes32) -> Option<u64> {
        self.inner.lock().unwrap().root_first_seen(root)
    }
}

/// A batch on chain, kept so a scenario can replay it.
struct Published {
    batch: BatchSubmission,
    kzg_commitment: Vec<u8>,
    kzg_proofs: Vec<u8>,
}

pub struct Stage {
    dep: AnvilDeployment,
    pub trace: Tracer,
    prover_root: PathBuf,
    signers: Vec<Signer<BBProver, SharedRi>>,
    submissions: Vec<SignerSubmission>,
    blob_carrier: EIP4844BlobCarrier,
    predicate: PredicateDef,
    salt: Bytes32,
    r_root: Bytes32,
    pub petition_id: Bytes32,
    predicate_hash: Bytes32,
    thresholds: [u64; 2],
    pub close_at_block: u64,
    published: Option<Published>,
}

impl Stage {
    /// Deploys, funds the bounty, enrolls six signers (three per class) and registers
    /// a petition with `thresholds`, recording each step for `scenario`.
    pub async fn open(scenario: Scenario, thresholds: [u64; 2]) -> Self {
        let use_mock_verifier = std::env::var("USE_MOCK_VERIFIER")
            .map(|s| s.eq_ignore_ascii_case("true") || s == "1")
            .unwrap_or(true);
        let dep = AnvilDeployment::start_and_deploy(use_mock_verifier);
        let prover_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        BBProver::new(prover_root.clone())
            .ensure_signer_vk()
            .expect("ensure signer VK");

        let addresses = dep._anvil_guard.addresses();
        let mut trace = Tracer::begin(
            scenario,
            dep.provider.clone(),
            dep.bounty_token,
            &Accounts {
                organizer: dep.deployer_addr,
                relayer: addresses[RELAYER],
                resolver: addresses[RESOLVER],
                registry: dep.petition_registry,
            },
            use_mock_verifier,
        );

        let bounty = U256::from(BOUNTY);
        let token = IMockERC20::new(dep.bounty_token, &dep.provider);
        let mint = token
            .mint(dep.deployer_addr, bounty)
            .send()
            .await
            .expect("mint")
            .get_receipt()
            .await
            .expect("mint receipt");
        let approve = token
            .approve(dep.petition_registry, bounty)
            .send()
            .await
            .expect("approve")
            .get_receipt()
            .await
            .expect("approve receipt");
        trace.fund(&mint, &approve).await;

        let ri = SharedRi {
            inner: Arc::new(Mutex::new(InMemoryRi::new())),
        };
        let mut signers = Vec::with_capacity(6);
        let mut attr_hashes = Vec::with_capacity(6);
        for i in 0..6u8 {
            let class_tag = CLASSES[usize::from(i / 3)];
            let attrs = vec![
                Fr::from(25u64),
                Fr::from(1u64),
                Fr::from(u64::from(class_tag)),
                Fr::from(20_000u64),
            ];
            let mut seed = [0u8; 32];
            seed[31] = i + 1;
            let (signer, artifact) = Signer::enroll(
                BBProver::new(prover_root.clone()),
                ri.clone(),
                attrs,
                32,
                0,
                100,
                Some(seed),
            );
            signers.push(signer);
            attr_hashes.push(artifact.attr_hash);
        }
        let r_root = ri.root();
        trace.enroll(&r_root, &attr_hashes).await;

        let predicate = two_class_predicate(CLASS_INDEX, CLASSES[0], CLASSES[1]);
        let encoded = predicate.encode().expect("encode predicate");
        let canonical = canonical_scalars(&encoded).unwrap();
        let salt = [0x55u8; 32];
        let pre_id = fr_to_be_bytes(&hash_predicate(
            &canonical,
            Fr::from(0u64),
            fr_from_be_bytes(&salt),
        ));
        let close_at_block =
            dep.provider.get_block_number().await.unwrap() + SIGNING_WINDOW;
        let petition_id = derive_petition_id_offchain(
            31337,
            dep.petition_registry,
            dep.deployer_addr,
            0,
            pre_id,
            close_at_block,
        );
        let predicate_hash = fr_to_be_bytes(&hash_predicate(
            &canonical,
            fr_from_be_bytes(&petition_id),
            fr_from_be_bytes(&salt),
        ));
        let registration =
            ChainPetitionRegistry::new(dep.provider.clone(), dep.petition_registry)
                .register(IPetitionRegistry::PetitionParams {
                    rRoot: FixedBytes(r_root),
                    predicateDef: encoded.into(),
                    salt: FixedBytes(salt),
                    classSet: CLASSES.to_vec(),
                    classThresholds: thresholds.to_vec(),
                    classIndex: CLASS_INDEX,
                    closeAtBlock: close_at_block,
                    bounty,
                })
                .await
                .expect("register on chain");
        trace.register(&registration.receipt).await;
        assert_eq!(
            registration.petition_id, petition_id,
            "off-chain petition_id derivation must match contract"
        );

        Self {
            dep,
            trace,
            prover_root,
            signers,
            submissions: Vec::new(),
            blob_carrier: EIP4844BlobCarrier::new(),
            predicate,
            salt,
            r_root,
            petition_id,
            predicate_hash,
            thresholds,
            close_at_block,
            published: None,
        }
    }

    /// Each signer proves the signer SNARK and hands it to the relayer.
    pub async fn sign_all(&mut self) {
        for (i, signer) in self.signers.iter_mut().enumerate() {
            let meta = PetitionMeta {
                petition_id: self.petition_id,
                r_root: self.r_root,
                predicate_hash: self.predicate_hash,
                slot: 0,
                class_index: CLASS_INDEX,
                class_tag: CLASSES[i / 3],
                predicate_def: self.predicate.clone(),
                salt: self.salt,
                ri_leaf_index: signer.credentials.ri_leaf_index,
            };
            let submission = signer.sign(&meta).expect("signer.sign");
            self.trace.sign(i, &submission).await;
            self.submissions.push(submission);
        }
    }

    /// The relayer proves the recursive batch SNARK and publishes it with its blob.
    pub async fn publish(&mut self) {
        let batch = self.build_batch();
        let versioned_hash = fr_to_be_bytes(&batch.public_inputs.batch_versioned_hash);
        let sidecar = self
            .blob_carrier
            .make_sidecar(&versioned_hash)
            .expect("make sidecar");
        let points = resilient_civic_participation::blob::canonical_eval_points();
        let (commitment, kzg_proofs, ys) = self
            .blob_carrier
            .commitment_and_per_point_proofs(&versioned_hash, &points)
            .expect("commitment_and_per_point_proofs");
        for (k, fe) in batch.public_inputs.bls_fields.iter().enumerate() {
            assert_eq!(ys[k], fr_to_be_bytes(fe), "kzg opening y_{k} disagrees");
        }
        let receipt = self
            .registry_as(RELAYER)
            .publish_batch(
                batch.public_inputs.clone(),
                batch.proof_bytes.clone(),
                commitment.to_vec(),
                kzg_proofs.clone(),
                sidecar,
            )
            .await
            .expect("publishBatch on chain");
        self.trace.publish(&receipt, &batch).await;
        let registry = ChainPetitionRegistry::new(
            self.dep.provider.clone(),
            self.dep.petition_registry,
        );
        assert_eq!(
            registry.get_batch_count(self.petition_id).await.unwrap(),
            1,
            "exactly one batch must be published"
        );
        self.published = Some(Published {
            batch,
            kzg_commitment: commitment.to_vec(),
            kzg_proofs,
        });
    }

    /// The relayer proves the batch SNARK but does not publish it yet.
    pub fn build_batch(&mut self) -> BatchSubmission {
        let empty = fr_to_be_bytes(&IndexedMerkleTree::new().root_fr());
        let vk_hash_bytes = std::fs::read(
            self.prover_root
                .join("circuits")
                .join("signer")
                .join("target")
                .join("vk_hash"),
        )
        .expect("read signer vk_hash");
        let view = PetitionView {
            petition_id: self.petition_id,
            r_root: self.r_root,
            predicate_hash: self.predicate_hash,
            class_index: CLASS_INDEX,
            class_set: CLASSES.to_vec(),
            slot: 0,
            running_root: empty,
            identity_tag_set_root: empty,
            leaf_count: 0,
            signer_vk_hash: vk_hash_bytes.try_into().expect("a 32-byte vk_hash"),
        };
        let mut relayer = Relayer::new(
            self.dep._anvil_guard.addresses()[RELAYER].into_array(),
            BBProver::new(self.prover_root.clone()),
            self.blob_carrier.clone(),
        );
        let (batch, _positions) = relayer
            .build_batch(
                &view,
                &mut RelayerPetitionState::new(),
                std::mem::take(&mut self.submissions),
            )
            .expect("relayer.build_batch");
        batch
    }

    /// The relayer sends the published batch again; the registry refuses it.
    pub async fn replay_batch(&mut self) {
        let published = self.published.as_ref().expect("a published batch");
        let result =
            IPetitionRegistry::new(self.dep.petition_registry, self.provider(RELAYER))
                .publishBatch(
                    batch_public_inputs_to_sol(&published.batch.public_inputs),
                    Bytes::from(published.batch.proof_bytes.clone()),
                    Bytes::from(published.kzg_commitment.clone()),
                    Bytes::from(published.kzg_proofs.clone()),
                )
                .call()
                .await;
        self.trace
            .refused(Refusal::BatchReplay, &revert_name(result.err()))
            .await;
    }

    /// The relayer sends a batch after `closeAtBlock`; the registry refuses it.
    pub async fn publish_late(&mut self) {
        let batch = self.build_batch();
        let result =
            IPetitionRegistry::new(self.dep.petition_registry, self.provider(RELAYER))
                .publishBatch(
                    batch_public_inputs_to_sol(&batch.public_inputs),
                    Bytes::from(batch.proof_bytes.clone()),
                    Bytes::from(vec![0u8; 48]),
                    Bytes::from(vec![0u8; 48 * 24]),
                )
                .call()
                .await;
        self.trace
            .refused(Refusal::LateBatch, &revert_name(result.err()))
            .await;
    }

    pub async fn mine_to(&self, block: u64) {
        let now = self.dep.provider.get_block_number().await.unwrap();
        let blocks = block.saturating_sub(now);
        self.dep
            .provider
            .raw_request::<_, ()>("anvil_mine".into(), (format!("0x{blocks:x}"),))
            .await
            .expect("anvil_mine");
    }

    /// The first block of the dispute window.
    pub fn dispute_window_opens(&self) -> u64 {
        self.close_at_block + COOLDOWN_BLOCKS
    }

    /// The first block at which `resolve` is accepted.
    pub fn resolution_opens(&self) -> u64 {
        self.close_at_block + RESOLUTION_DEADLINE_BLOCKS
    }

    /// The first block at which `markUnresolved` is accepted.
    pub fn unresolved_opens(&self) -> u64 {
        self.resolution_opens() + MARK_UNRESOLVED_GRACE_BLOCKS
    }

    /// The resolver rebuilds the leaf set from the batch records and proves the outcome.
    pub fn prove_resolution(&self) -> ResolutionSubmission {
        let published = self.published.as_ref().expect("a published batch");
        let public = &published.batch.public_inputs;
        Resolver::new(
            BBProver::new(self.prover_root.clone()),
            self.blob_carrier.clone(),
        )
        .resolve(&ResolverView {
            petition_id: self.petition_id,
            r_root: self.r_root,
            predicate_hash: self.predicate_hash,
            running_root: fr_to_be_bytes(&public.new_running_root),
            leaf_count: 6,
            class_set: CLASSES.to_vec(),
            class_thresholds: self.thresholds.to_vec(),
            class_index: CLASS_INDEX,
            active_batch_versioned_hashes: vec![fr_to_be_bytes(
                &public.batch_versioned_hash,
            )],
        })
        .expect("resolver.resolve")
    }

    /// The resolver sends `resolve` before the deadline; the registry refuses it.
    pub async fn resolve_early(&mut self, resolution: &ResolutionSubmission) {
        let result =
            IPetitionRegistry::new(self.dep.petition_registry, self.provider(RESOLVER))
                .resolve(
                    FixedBytes(self.petition_id),
                    resolution_public_inputs_to_sol(&resolution.public_inputs),
                    Bytes::from(resolution.proof_bytes.clone()),
                )
                .call()
                .await;
        self.trace
            .refused(Refusal::EarlyResolve, &revert_name(result.err()))
            .await;
    }

    /// The resolver submits the resolution SNARK and collects the bounty.
    pub async fn resolve(&mut self, resolution: &ResolutionSubmission) {
        let receipt = self
            .registry_as(RESOLVER)
            .resolve(
                self.petition_id,
                resolution.public_inputs.clone(),
                resolution.proof_bytes.clone(),
            )
            .await
            .expect("resolve on chain");
        self.trace.resolve(&receipt, resolution).await;
        assert_eq!(
            self.balance(self.dep._anvil_guard.addresses()[RESOLVER])
                .await,
            U256::from(BOUNTY),
            "the bounty goes to the resolve caller"
        );
    }

    /// The organizer calls `markUnresolved` inside the resolver's grace hour; the
    /// registry refuses it.
    pub async fn mark_unresolved_early(&mut self) {
        let result =
            IPetitionRegistry::new(self.dep.petition_registry, self.dep.provider.clone())
                .markUnresolved(FixedBytes(self.petition_id))
                .call()
                .await;
        self.trace
            .refused(Refusal::EarlyMarkUnresolved, &revert_name(result.err()))
            .await;
    }

    /// The organizer tombstones the unresolved petition and takes back the bounty.
    pub async fn mark_unresolved(&mut self) {
        let receipt = IPetitionRegistry::new(self.dep.petition_registry, self.dep.provider.clone())
                .markUnresolved(FixedBytes(self.petition_id))
                // With the estimated limit the mined call reverted. The rebate transfer
                // runs only when tx.gasprice is non-zero, which a gas estimate may not
                // reproduce, so the call sets its own limit.
                .gas(MARK_UNRESOLVED_GAS)
                .send()
                .await
                .expect("markUnresolved send")
                .get_receipt()
                .await
                .expect("markUnresolved receipt");
        assert!(receipt.status(), "markUnresolved reverted");
        self.trace.mark_unresolved(&receipt).await;
        assert_eq!(
            self.balance(self.dep.deployer_addr).await,
            U256::from(BOUNTY),
            "refund plus rebate return the whole bounty to an organizer that calls"
        );
    }

    pub fn finish(self) {
        self.trace.finish();
    }

    fn provider(&self, index: usize) -> alloy::providers::DynProvider {
        let key = hex::encode(self.dep._anvil_guard.keys()[index].to_bytes());
        ChainPetitionRegistry::provider_from_pk(&self.dep.endpoint, &key)
    }

    fn registry_as(&self, index: usize) -> ChainPetitionRegistry {
        ChainPetitionRegistry::new(self.provider(index), self.dep.petition_registry)
    }

    async fn balance(&self, account: AlloyAddress) -> U256 {
        IMockERC20::new(self.dep.bounty_token, &self.dep.provider)
            .balanceOf(account)
            .call()
            .await
            .expect("balanceOf")
    }
}

/// The custom error a simulated call reverted with.
fn revert_name(error: Option<alloy::contract::Error>) -> String {
    use IPetitionRegistryErrors::IPetitionRegistryErrorsErrors as E;
    let error = error.expect("the registry refuses the call");
    match error.as_decoded_interface_error::<E>() {
        Some(E::InvalidState(_)) => "InvalidState()".into(),
        Some(E::PriorStateMismatch(_)) => "PriorStateMismatch()".into(),
        Some(E::TooEarly(_)) => "TooEarly()".into(),
        None => panic!("unexpected refusal: {error}"),
    }
}

/// `attr[class_index] == class_a OR attr[class_index] == class_b`.
fn two_class_predicate(
    class_index: u8,
    class_a: ClassTag,
    class_b: ClassTag,
) -> PredicateDef {
    let operand = |class: ClassTag| {
        let mut out = [0u8; 32];
        out[30..].copy_from_slice(&class.to_be_bytes());
        out
    };
    let tuple = |class| Tuple {
        claim_index: class_index,
        operand: operand(class),
        type_tag: TypeTag::Int64,
        comparator: Comparator::Eq,
    };
    PredicateDef {
        tuples: vec![tuple(class_a), tuple(class_b)],
        ops: vec![
            Op {
                code: OpCode::PushTuple,
                operand: 0,
            },
            Op {
                code: OpCode::PushTuple,
                operand: 1,
            },
            Op {
                code: OpCode::Or,
                operand: 0,
            },
        ],
    }
}

/// Off-chain mirror of `PetitionRegistry._derivePetitionId`.
fn derive_petition_id_offchain(
    chain_id: u64,
    registry: AlloyAddress,
    msg_sender: AlloyAddress,
    s_at_reg: u32,
    predicate_hash_pre_id: Bytes32,
    close_at_block: u64,
) -> Bytes32 {
    let domain = keccak256(b"RCP/petition_id/v1");
    let mut packed = Vec::<u8>::with_capacity(32 + 8 + 20 + 20 + 4 + 32 + 8);
    packed.extend_from_slice(domain.as_slice());
    packed.extend_from_slice(&chain_id.to_be_bytes());
    packed.extend_from_slice(registry.as_slice());
    packed.extend_from_slice(msg_sender.as_slice());
    packed.extend_from_slice(&s_at_reg.to_be_bytes());
    packed.extend_from_slice(&predicate_hash_pre_id);
    packed.extend_from_slice(&close_at_block.to_be_bytes());
    let mut out: [u8; 32] = keccak256(packed).into();
    // Matches contract: top byte masked.
    out[0] = 0;
    out
}
