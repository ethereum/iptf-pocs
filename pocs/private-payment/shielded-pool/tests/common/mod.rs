//! Shared end-to-end harness: an anvil node the test spawns itself, the contracts
//! deployed into it with the forge scripts, the setup and pool calls every scenario
//! shares (`Stage`), and the demo trace (`trace.rs`).

// `committed_traces` uses only `project_root` and `trace::open`.
#![allow(dead_code)]

pub mod trace;

use std::{
    fs,
    path::PathBuf,
    process::Command,
    time::{
        SystemTime,
        UNIX_EPOCH,
    },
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
    providers::{
        DynProvider,
        Provider,
        ProviderBuilder,
    },
    rpc::types::TransactionReceipt,
    signers::local::PrivateKeySigner,
    sol,
};
use private_payment_shielded_pool::{
    adapters::{
        bb_prover::BBProver,
        ethereum_rpc::EthereumRpc,
        merkle_tree::{
            AttestationTree,
            CommitmentTree,
            b256_to_bytes,
            bytes_to_b256,
        },
    },
    crypto::{
        encryption::encrypt_note,
        poseidon::poseidon4,
    },
    domain::{
        encrypted::EncryptedTransferNotes,
        note::Note,
        proof::{
            DepositProof,
            WithdrawProof,
        },
        witness::{
            DepositWitness,
            WithdrawWitness,
        },
    },
    ports::{
        on_chain::{
            AttestationData,
            OnChain,
        },
        prover::Prover,
    },
};
pub use trace::Scenario;
use trace::{
    Payout,
    Refused,
    ShieldedPersona,
    Tracer,
};

/// Anvil's first default account. It deploys the contracts and sends every call.
pub const DEPLOYER_KEY: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

sol! {
    #[sol(rpc)]
    interface IShieldedPool {
        function nullifiers(bytes32 nullifier) external view returns (bool);
        function deposit(
            bytes calldata proof,
            bytes32 commitment,
            address token,
            uint256 amount,
            address fundingAddress,
            bytes calldata encryptedNote
        ) external;
        function withdraw(
            bytes calldata proof,
            bytes32 nullifier,
            address token,
            uint256 amount,
            address recipient,
            bytes32 root
        ) external;

        event Deposit(bytes32 indexed commitment, address indexed token, uint256 amount, bytes encryptedNote);
        event Transfer(
            bytes32 indexed nullifier1,
            bytes32 indexed nullifier2,
            bytes32 commitment1,
            bytes32 commitment2,
            bytes encryptedNotes
        );
        event Withdraw(bytes32 indexed nullifier, address indexed recipient, address indexed token, uint256 amount);
        event TokenAdded(address indexed token);
    }

    interface IAttestationRegistry {
        event AttestationAdded(
            bytes32 indexed leaf,
            bytes32 indexed subjectPubkeyHash,
            address indexed attester,
            uint64 issuedAt,
            uint64 expiresAt
        );
        event AttesterAdded(address indexed attester);
    }

    #[sol(rpc)]
    interface IMockERC20 {
        function balanceOf(address account) external view returns (uint256);

        event Transfer(address indexed from, address indexed to, uint256 value);
        event Approval(address indexed owner, address indexed spender, uint256 value);
    }
}

pub fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A fresh anvil node on a free port with the real verifiers, the registry, the pool
/// and the mock token deployed into it.
pub struct Deployment {
    anvil: AnvilInstance,
    pub pool: Address,
    pub registry: Address,
    pub token: Address,
}

impl Deployment {
    /// Runs `DeployVerifiers.s.sol` then `Deploy.s.sol`. They hand the verifier
    /// addresses over through the tracked `deployments.toml`, which is restored
    /// afterwards, also on panic.
    pub fn spawn() -> Self {
        let anvil = Anvil::new().spawn();
        let endpoint = anvil.endpoint();
        let root = project_root();
        let config = root.join("deployments.toml");
        let _restore = Restore::new(config.clone());
        fs::write(
            &config,
            format!(
                "[31337]\nendpoint_url = \"{endpoint}\"\n\n[31337.bool]\nuse_mock_verifier = false\n"
            ),
        )
        .expect("write the deployments.toml skeleton");

        for script in [
            "contracts/script/DeployVerifiers.s.sol:Deploy",
            "contracts/script/Deploy.s.sol:Deploy",
        ] {
            let status = Command::new("forge")
                .args([
                    "script",
                    script,
                    "--rpc-url",
                    &endpoint,
                    "--broadcast",
                    "--private-key",
                    DEPLOYER_KEY,
                ])
                .current_dir(&root)
                .status()
                .expect("run forge script");
            assert!(status.success(), "{script} failed");
        }

        let deployed: toml::Value = fs::read_to_string(&config)
            .expect("read deployments.toml")
            .parse()
            .expect("parse deployments.toml");
        let address = |key: &str| -> Address {
            deployed["31337"]["address"][key]
                .as_str()
                .unwrap_or_else(|| panic!("{key} missing after deploy"))
                .parse()
                .expect("an address")
        };
        Self {
            pool: address("shielded_pool_address"),
            registry: address("attestation_registry_address"),
            token: address("mock_token_address"),
            anvil,
        }
    }

    pub fn endpoint(&self) -> String {
        self.anvil.endpoint()
    }

    /// A read-only provider, for receipts, calldata and views.
    pub fn provider(&self) -> DynProvider {
        DynProvider::new(ProviderBuilder::new().connect_http(self.anvil.endpoint_url()))
    }
}

/// Puts back a file the deploy scripts rewrite.
struct Restore {
    path: PathBuf,
    original: Vec<u8>,
}

impl Restore {
    fn new(path: PathBuf) -> Self {
        let original = fs::read(&path).expect("read deployments.toml");
        Self { path, original }
    }
}

impl Drop for Restore {
    fn drop(&mut self) {
        if let Err(e) = fs::write(&self.path, &self.original) {
            eprintln!("could not restore {}: {e}", self.path.display());
        }
    }
}

pub async fn receipt(provider: &DynProvider, tx: B256) -> TransactionReceipt {
    provider
        .get_transaction_receipt(tx)
        .await
        .expect("eth_getTransactionReceipt")
        .expect("a mined transaction")
}

/// The encrypted notes a transfer published in its `Transfer` event.
pub async fn transfer_notes(provider: &DynProvider, tx: B256) -> EncryptedTransferNotes {
    let receipt = receipt(provider, tx).await;
    let event = receipt
        .inner
        .logs()
        .iter()
        .find_map(|log| log.log_decode::<IShieldedPool::Transfer>().ok())
        .expect("a Transfer event");
    EncryptedTransferNotes::from_bytes(&event.inner.data.encryptedNotes)
        .expect("two encrypted notes")
}

/// One mUSDC in base units (6 decimals).
const MUSDC: u64 = 1_000_000;

pub fn musdc(whole: u64) -> U256 {
    U256::from(whole * MUSDC)
}

/// A deployed pool with the operator's RPC, a prover, the client-side trees and the
/// trace every call is recorded into. The operator funds every deposit and sends
/// every pool call.
pub struct Stage {
    pub deployment: Deployment,
    pub rpc: EthereumRpc,
    pub prover: BBProver,
    pub trace: Tracer,
    /// The client's copy of the registry's tree, kept by watching its events.
    attestations: AttestationTree,
    /// The client's copy of the pool's commitment tree.
    pub commitments: CommitmentTree,
}

/// A withdraw that landed, kept so it can be sent again.
pub struct Withdrawal {
    pub owner: &'static ShieldedPersona,
    proof: WithdrawProof,
    amount: U256,
    to: Address,
    root: B256,
}

impl Stage {
    /// Deploys and records the operator's one-time configuration.
    pub async fn open(scenario: &'static Scenario) -> Self {
        let deployment = Deployment::spawn();
        let rpc = EthereumRpc::new(
            &deployment.endpoint(),
            DEPLOYER_KEY,
            deployment.pool,
            deployment.registry,
        )
        .await
        .expect("connect the operator");
        let operator = rpc.signer_address();
        let add_attester = rpc.add_attester(operator).await.expect("add the attester");
        let add_token = rpc
            .add_supported_token(deployment.token)
            .await
            .expect("add the token");
        let mut trace = Tracer::new(scenario, &deployment, operator);
        trace
            .configure(add_attester.tx_hash, add_token.tx_hash)
            .await;
        Self {
            rpc,
            prover: BBProver::new(project_root().join("circuits")),
            trace,
            attestations: AttestationTree::new(),
            commitments: CommitmentTree::new(),
            deployment,
        }
    }

    /// The operator attests both personas' owner keys.
    pub async fn onboard(
        &mut self,
        personas: [&ShieldedPersona; 2],
    ) -> [AttestationData; 2] {
        let mut attested = Vec::new();
        for persona in personas {
            let (attestation, receipt) = self
                .rpc
                .add_attestation(persona.owner().0, 0)
                .await
                .expect("attest");
            self.attestations.insert(&b256_to_bytes(&attestation.leaf));
            attested.push((persona, attestation, receipt.tx_hash));
        }
        let [a, b] = <[_; 2]>::try_from(attested).ok().expect("two attestations");
        self.trace.onboard([(a.0, a.2), (b.0, b.2)]).await;
        [a.1, b.1]
    }

    /// The operator mints `total` and lets the pool pull it.
    pub async fn fund(&mut self, total: U256) {
        let token = self.deployment.token;
        let operator = self.rpc.signer_address();
        let mint = self
            .rpc
            .mint_mock_token(token, operator, total)
            .await
            .expect("mint");
        let approve = self.rpc.approve_token(token, total).await.expect("approve");
        self.trace.fund(mint.tx_hash, approve.tx_hash).await;
    }

    /// Proves and submits a deposit of `amount` to `persona`'s key. The note is
    /// encrypted to the depositor's own viewing key before proving, because the proof
    /// binds the payload.
    pub async fn deposit(
        &mut self,
        persona: &'static ShieldedPersona,
        attestation: &AttestationData,
        amount: U256,
    ) -> Note {
        let attestation_root =
            bytes_to_b256(&self.attestations.root().expect("an attestation root"));
        assert_eq!(
            attestation_root,
            self.rpc.get_attestation_root().await.unwrap()
        );
        let (note, payload, proof) = self
            .prove_deposit(persona, &self.attestations, attestation, amount)
            .await;
        let receipt = self
            .rpc
            .deposit(
                &proof,
                note.commitment().0,
                self.deployment.token,
                amount,
                self.rpc.signer_address(),
                payload,
            )
            .await
            .expect("deposit lands");
        assert!(receipt.success);
        self.commitments
            .insert(&b256_to_bytes(&note.commitment().0));
        self.trace.deposit(persona, receipt.tx_hash, &proof).await;
        note
    }

    /// `persona`, never attested, proves a deposit against a one-leaf attestation
    /// tree of her own. The pool checks the proof against the registry's root, so the
    /// wallet's simulation fails and the call is never sent.
    pub async fn deposit_unattested(
        &mut self,
        persona: &'static ShieldedPersona,
        amount: U256,
    ) {
        let attester = self.rpc.signer_address();
        let issued_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let leaf = poseidon4(
            persona.owner().0,
            B256::left_padding_from(attester.as_slice()),
            B256::from(U256::from(issued_at)),
            B256::ZERO,
        );
        let mut own = AttestationTree::new();
        own.insert(&b256_to_bytes(&leaf));
        let attestation = AttestationData {
            leaf,
            index: 0,
            attester,
            issued_at,
            expires_at: 0,
        };
        let (note, payload, proof) = self
            .prove_deposit(persona, &own, &attestation, amount)
            .await;
        let error = self
            .pool()
            .deposit(
                proof.proof.clone(),
                note.commitment().0,
                self.deployment.token,
                amount,
                attester,
                payload,
            )
            .send()
            .await
            .expect_err("the pool refuses an unattested deposit");
        self.trace
            .refused(
                Refused::UnattestedDeposit {
                    depositor: persona,
                    proof: &proof,
                },
                &error,
            )
            .await;
    }

    async fn prove_deposit(
        &self,
        persona: &ShieldedPersona,
        attestations: &AttestationTree,
        attestation: &AttestationData,
        amount: U256,
    ) -> (Note, Bytes, DepositProof) {
        let note = Note::new(self.deployment.token, amount, persona.owner());
        let payload = Bytes::from(
            encrypt_note(&note, &persona.viewing_key().derive_viewing_pubkey())
                .to_bytes(),
        );
        let witness = DepositWitness::new(
            &note,
            persona.spending_key(),
            self.rpc.signer_address(),
            bytes_to_b256(&attestations.root().expect("an attestation root")),
            attestation.attester,
            attestation.issued_at,
            attestation.expires_at,
            attestations
                .generate_attestation_proof(attestation.index)
                .expect("an attestation proof"),
            &payload,
        );
        println!("Generating deposit proof for {}...", persona.label);
        let proof = self
            .prover
            .prove_deposit(&witness)
            .await
            .expect("deposit proves");
        (note, payload, proof)
    }

    /// Proves and submits a withdraw of the whole `note`, at `leaf` in the commitment
    /// tree, to `to`.
    pub async fn withdraw(
        &mut self,
        owner: &'static ShieldedPersona,
        note: &Note,
        leaf: u64,
        to: &Payout,
    ) -> Withdrawal {
        let root = self.rpc.get_commitment_root().await.unwrap();
        let witness = WithdrawWitness::new(
            owner.spending_key(),
            note.clone(),
            self.commitments
                .generate_commitment_proof(leaf)
                .expect("a commitment proof"),
            root,
            to.address,
        );
        println!("Generating withdraw proof for {}...", owner.label);
        let proof = self
            .prover
            .prove_withdraw(&witness)
            .await
            .expect("withdraw proves");
        let nullifier = proof.public_inputs.nullifier;
        let receipt = self
            .rpc
            .withdraw(
                &proof,
                nullifier,
                self.deployment.token,
                note.amount,
                to.address,
                root,
            )
            .await
            .expect("withdraw lands");
        assert!(receipt.success);
        assert!(self.rpc.is_nullifier_spent(nullifier).await.unwrap());
        self.trace.withdraw(owner, receipt.tx_hash, &proof).await;
        Withdrawal {
            owner,
            proof,
            amount: note.amount,
            to: to.address,
            root,
        }
    }

    /// Sends a landed withdraw again, unchanged. The pool has recorded its nullifier,
    /// so the wallet's simulation fails and the call is never sent.
    pub async fn replay(&mut self, withdrawal: &Withdrawal) {
        let balance = self
            .rpc
            .get_token_balance(self.deployment.token, withdrawal.to)
            .await
            .unwrap();
        let error = self
            .pool()
            .withdraw(
                withdrawal.proof.proof.clone(),
                withdrawal.proof.public_inputs.nullifier,
                self.deployment.token,
                withdrawal.amount,
                withdrawal.to,
                withdrawal.root,
            )
            .send()
            .await
            .expect_err("the pool refuses a spent nullifier");
        assert_eq!(
            self.rpc
                .get_token_balance(self.deployment.token, withdrawal.to)
                .await
                .unwrap(),
            balance,
            "no money moves"
        );
        self.trace
            .refused(
                Refused::WithdrawReplay {
                    owner: withdrawal.owner,
                },
                &error,
            )
            .await;
    }

    pub async fn finish(self) {
        self.trace.finish();
    }

    /// The pool bound to the operator's signing wallet, for calls whose raw error the
    /// trace needs.
    fn pool(&self) -> IShieldedPool::IShieldedPoolInstance<DynProvider> {
        let signer: PrivateKeySigner = DEPLOYER_KEY.parse().expect("a key");
        let provider = ProviderBuilder::new()
            .wallet(signer)
            .connect_http(self.deployment.anvil.endpoint_url());
        IShieldedPool::new(self.deployment.pool, DynProvider::new(provider))
    }
}
