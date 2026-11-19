//! Governance swaps the compliance policy for a stricter one. A 15,000
//! payment that landed under v1 is refused after activation: a proof built under v1
//! fails `WrongPolicySourceHash`, and the v2 circuit cannot prove it at all. A payment
//! under the new limit still lands.
//!
//! v2 is `circuits/upgrade/policy.nr`. The run builds its circuits and verifiers in a
//! copy of the workspace under `CARGO_TARGET_TMPDIR`, so nothing generated is committed.

mod common;

use std::{
    future::Future,
    path::{
        Path,
        PathBuf,
    },
    process::Command,
};

use alloy::primitives::{
    Address as AlloyAddress,
    keccak256,
};
use common::{
    proof_backend::{
        prover,
        tool_path,
        use_mock_proofs,
    },
    trace::{
        ALICE,
        BOB,
        PoolCall,
    },
    *,
};
use shielded_pool_compliance::{
    adapters::{
        bb_prover::BbProver,
        ethereum_rpc::EthereumRpc,
    },
    domain::note::Note,
    error::ChainError,
    policy::{
        commit::state_tag,
        reference::ReferencePolicy,
        source_hash::policy_source_hash,
        tag_file::render,
    },
    ports::{
        chain::{
            ChainReader,
            PolicyPair,
            RegistrySnapshot,
        },
        merkle::LeafIndex,
        prover::Prover,
    },
    types::{
        Bytes32,
        Epoch,
    },
    wallet::{
        self,
        DepositRequest,
        OwnedNote,
        TransferOutput,
        TransferRequest,
    },
};

const DEPOSIT: u64 = 40_000_000_000;
/// Over the 10,000 single-transaction threshold: flagged under v1, blocked under v2.
const LARGE: u64 = 15_000_000_000;
const SMALL: u64 = 8_000_000_000;
const SOURCE_URI: &str =
    "pocs/private-payment/shielded-pool-compliance/circuits/upgrade/policy.nr";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_upgrade_refuses_a_payment_the_old_policy_let_through() {
    if use_mock_proofs() {
        // The mock prover never evaluates the policy, so v2's hard block would not
        // fire, and the v2 verifiers this scenario deploys are real.
        eprintln!("skipped: needs real proofs (VCCM_USE_MOCK_PROOFS is set)");
        return;
    }
    let v2 = tokio::task::spawn_blocking(build_v2)
        .await
        .expect("the v2 build does not panic");

    let stage = Stage::open(base_epoch()).await;
    stage.begin_trace(
        "A stricter policy refuses a payment the old one allowed",
        "Alice pays Bob 15,000 mUSDC, which the original policy flags but lets through. The operator then schedules a policy that refuses any single payment over 10,000. Once it takes over, the same payment is refused, and a smaller one still goes through.",
    )
    .await;
    let mut alice = TestWallet::persona(&ALICE);
    let bob = TestWallet::persona(&BOB);
    enroll(&stage, &[&alice, &bob]).await;
    mint_and_approve(&stage.harness, &stage.deployment, DEPLOYER, DEPOSIT).await;
    let token = stage.token();
    let v1 = stage
        .ctx
        .rpc
        .effective_policy()
        .await
        .expect("effectivePolicy");

    // Under v1: deposit, then the large payment lands.
    let deposit = prove_deposit(
        &mut alice,
        &stage.ctx,
        DepositRequest {
            token,
            amount: DEPOSIT,
        },
    )
    .await
    .expect("deposit proves");
    submit_deposit(&stage.harness, &stage.deployment, &deposit)
        .await
        .expect("deposit lands");
    let mut leaves = deposit_leaves(&deposit.proof).to_vec();

    let request = pay_bob(&alice, &bob, deposit.note, deposit.output_index, LARGE);
    let first = prove_transfer(&mut alice, &stage.ctx, request)
        .await
        .expect("v1 proves a payment over the threshold");
    submit_transfer(&stage.harness, &stage.deployment, &first)
        .await
        .expect("v1 lets the large payment through");
    leaves.extend(transfer_leaves(&first.proof));
    let change = (first.outputs[1], first.output_indices[1]);

    // Governance queues v2 at the earliest epoch the pool accepts.
    let composite = deploy_v2_verifiers(&stage, &v2.root);
    let activation = stage.epoch().0 + 3;
    let receipt =
        IShieldedPool::new(stage.deployment.pool, stage.harness.provider(DEPLOYER))
            .setPolicy(
                composite,
                b256(v2.source_hash),
                alloy::primitives::U256::from(activation),
                SOURCE_URI.into(),
                keccak256("nargo 1.0.0, bb 6.0.0"),
            )
            .send()
            .await
            .expect("setPolicy send")
            .get_receipt()
            .await
            .expect("setPolicy receipt");
    stage.harness.sync_clock().await;
    stage
        .harness
        .trace
        .pool_call(PoolCall::SetPolicy { activation }, &Ok(receipt))
        .await;

    stage.harness.warp_to_epoch(activation).await;
    assert_eq!(
        stage
            .ctx
            .rpc
            .effective_policy()
            .await
            .expect("effectivePolicy")
            .policy_source_hash,
        v2.source_hash
    );

    // A wallet still on v1 proves the same payment; the pool refuses it.
    let mut stale = restore(&stage, &leaves).await;
    let pinned = PinnedPolicy {
        rpc: &stage.ctx.rpc,
        policy: v1,
    };
    let request = pay_bob(&stale, &bob, change.0, change.1, LARGE);
    let old = prove_transfer_on(prover(), &mut stale, &pinned, &stage.ctx, request)
        .await
        .expect("the v1 circuit still proves it");
    let refused = submit_transfer(&stage.harness, &stage.deployment, &old)
        .await
        .expect_err("the pool refuses a v1 proof once v2 is in force");
    assert_reverts_with::<IShieldedPool::WrongPolicySourceHash>(&refused);

    // A wallet on v2 cannot prove it. Every build advances the wallet's mirror before
    // proving, so each attempt starts from a fresh copy of Alice's wallet.
    let mut blocked = restore(&stage, &leaves).await;
    let request = pay_bob(&blocked, &bob, change.0, change.1, LARGE);
    let attempt = prove_transfer_on(
        &v2.prover,
        &mut blocked,
        &stage.ctx.rpc,
        &stage.ctx,
        request,
    )
    .await;
    match attempt {
        Err(wallet::Error::Prover(e)) => assert!(
            format!("{e:?}")
                .contains("single transaction over the threshold"),
            "v2 fails for another reason: {e:?}"
        ),
        other => panic!("v2 must refuse to prove, got {:?}", other.err()),
    }

    // A payment under the new limit lands and activates v2.
    let mut alice = restore(&stage, &leaves).await;
    let request = pay_bob(&alice, &bob, change.0, change.1, SMALL);
    let small =
        prove_transfer_on(&v2.prover, &mut alice, &stage.ctx.rpc, &stage.ctx, request)
            .await
            .expect("v2 proves a payment under the threshold");
    submit_transfer(&stage.harness, &stage.deployment, &small)
        .await
        .expect("v2 lets the small payment through");
    assert_eq!(alice.wallet.current_state(), Some([SMALL]));

    stage.harness.trace.finish().await;
}

/// Alice pays Bob `amount` from one note and keeps the rest as change.
fn pay_bob(
    alice: &TestWallet,
    bob: &TestWallet,
    note: Note,
    leaf_index: LeafIndex,
    amount: u64,
) -> TransferRequest {
    TransferRequest {
        token: note.token,
        inputs: [
            OwnedNote { note, leaf_index },
            OwnedNote {
                note: Note::zero(note.token, alice.owner),
                leaf_index: LeafIndex(0),
            },
        ],
        outputs: [
            TransferOutput {
                owner: bob.owner,
                amount,
                viewing_pubkey: bob.viewing_pubkey.clone(),
            },
            TransferOutput {
                owner: alice.owner,
                amount: note.amount - amount,
                viewing_pubkey: alice.viewing_pubkey.clone(),
            },
        ],
    }
}

/// Alice's wallet rebuilt from chain data: the attested cohort and every pool leaf.
/// The new epoch restarts her compliance chain at `seq 0`, so no note carries over.
async fn restore(stage: &Stage, leaves: &[Bytes32]) -> TestWallet {
    let wallet = TestWallet::persona(&ALICE);
    wallet.observe_attestations(
        &attestation_leaves(&stage.harness, &stage.deployment).await,
    );
    wallet.observe_commitments(leaves);
    wallet
}

async fn prove_transfer_on(
    prover: &impl Prover,
    subject: &mut TestWallet,
    chain: &impl ChainReader,
    ctx: &Ctx,
    request: TransferRequest,
) -> Result<ProvedTransfer, wallet::Error> {
    let built = subject
        .wallet
        .build_transfer(chain, &ctx.clock, &ctx.audit, &ctx.rpc, request)
        .await?;
    Ok(ProvedTransfer {
        actor: subject.persona,
        proof: prover.prove(&built.request)?,
        payload: built.payload,
        outputs: built.outputs,
        output_indices: built.output_indices,
    })
}

/// The chain as a wallet that has not picked up the upgrade sees it.
struct PinnedPolicy<'a> {
    rpc: &'a EthereumRpc<alloy::providers::DynProvider>,
    policy: PolicyPair,
}

impl ChainReader for PinnedPolicy<'_> {
    fn current_epoch(&self) -> impl Future<Output = Result<Epoch, ChainError>> + Send {
        self.rpc.current_epoch()
    }
    fn commitment_root(
        &self,
    ) -> impl Future<Output = Result<Bytes32, ChainError>> + Send {
        self.rpc.commitment_root()
    }
    fn is_known_commitment_root(
        &self,
        root: Bytes32,
    ) -> impl Future<Output = Result<bool, ChainError>> + Send {
        self.rpc.is_known_commitment_root(root)
    }
    fn registry_values(
        &self,
    ) -> impl Future<Output = Result<RegistrySnapshot, ChainError>> + Send {
        self.rpc.registry_values()
    }
    async fn effective_policy(&self) -> Result<PolicyPair, ChainError> {
        Ok(self.policy)
    }
    fn is_nullifier_spent(
        &self,
        nullifier: Bytes32,
    ) -> impl Future<Output = Result<bool, ChainError>> + Send {
        self.rpc.is_nullifier_spent(nullifier)
    }
}

struct PolicyV2 {
    root: PathBuf,
    source_hash: Bytes32,
    prover: BbProver,
}

/// Copies `circuits/` with v2 swapped in for `lib/src/policy.nr`, regenerates its tag
/// file, compiles it, and writes the three gated verifiers plus `CompositeVerifier`
/// into a forge project beside it.
fn build_v2() -> PolicyV2 {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("policy-v2");
    let _ = std::fs::remove_dir_all(&root);
    let circuits = root.join("circuits");
    copy_dir(&project_root().join("circuits"), &circuits);

    let policy = circuits.join("lib/src/policy.nr");
    std::fs::copy(circuits.join("upgrade/policy.nr"), &policy).expect("swap in v2");
    let hash = policy_source_hash(&policy).expect("hash v2");
    std::fs::write(
        circuits.join("lib/src/policy_tag.nr"),
        render(hash, state_tag::<ReferencePolicy>(hash)),
    )
    .expect("write v2 policy_tag.nr");

    let nargo = tool_path("NARGO_PATH", ".nargo/bin/nargo");
    run(Command::new(&nargo)
        .args(["compile", "--workspace"])
        .current_dir(&circuits));

    let src = root.join("src");
    std::fs::create_dir_all(src.join("interfaces")).expect("mkdir src");
    for circuit in ["deposit", "transfer", "withdraw"] {
        let vk = root.join("vk").join(circuit);
        let artifact = circuits.join(format!("target/spc_{circuit}.json"));
        run(Command::new("bb")
            .args(["write_vk", "-t", "evm", "-b"])
            .arg(&artifact)
            .arg("-o")
            .arg(&vk));
        run(Command::new("bb")
            .args(["write_solidity_verifier", "-t", "evm", "--optimized", "-k"])
            .arg(vk.join("vk"))
            .arg("-o")
            .arg(src.join(format!("{circuit}.sol"))));
    }
    let contracts = project_root().join("contracts/src");
    for file in [
        "CompositeVerifier.sol",
        "interfaces/IVerifier.sol",
        "interfaces/IUltraVerifier.sol",
    ] {
        std::fs::copy(contracts.join(file), src.join(file)).expect("copy contract");
    }
    std::fs::write(
        root.join("foundry.toml"),
        "[profile.default]\nsrc = \"src\"\nout = \"out\"\noptimizer = true\noptimizer_runs = 100\n",
    )
    .expect("write foundry.toml");
    run(Command::new("forge").arg("build").current_dir(&root));

    let prover = BbProver::new(nargo, root.clone()).expect("start the v2 backend");
    PolicyV2 {
        root,
        source_hash: Bytes32::from(hash),
        prover,
    }
}

/// Deploys v2's three verifiers and the `CompositeVerifier` that `setPolicy` takes.
fn deploy_v2_verifiers(stage: &Stage, root: &Path) -> AlloyAddress {
    let create = |contract: &str, args: &[String]| -> AlloyAddress {
        let mut command = Command::new("forge");
        command
            .args(["create", "--broadcast", contract, "--rpc-url"])
            .arg(&stage.harness.endpoint)
            .arg("--private-key")
            .arg(&stage.harness.deployer_pk)
            .current_dir(root);
        if !args.is_empty() {
            command.arg("--constructor-args").args(args);
        }
        let stdout = run(&mut command);
        stdout
            .lines()
            .find_map(|line| line.trim().strip_prefix("Deployed to:"))
            .and_then(|rest| rest.trim().parse().ok())
            .unwrap_or_else(|| panic!("no `Deployed to:` line for {contract}:\n{stdout}"))
    };
    let verifiers: Vec<String> = ["deposit", "transfer", "withdraw"]
        .iter()
        .map(|circuit| {
            create(&format!("src/{circuit}.sol:HonkVerifier"), &[]).to_string()
        })
        .collect();
    create("src/CompositeVerifier.sol:CompositeVerifier", &verifiers)
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for entry in std::fs::read_dir(from).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if entry.file_name() == "target" {
            continue;
        }
        if path.is_dir() {
            copy_dir(&path, &to.join(entry.file_name()));
        } else {
            std::fs::copy(&path, to.join(entry.file_name())).expect("copy");
        }
    }
}

#[track_caller]
fn run(command: &mut Command) -> String {
    let output = command.output().expect("spawn");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{command:?} failed\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}
