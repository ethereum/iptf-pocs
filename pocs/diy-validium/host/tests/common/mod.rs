//! Shared harness for the traced scenarios. Each scenario owns an anvil node it spawned
//! itself, deploys the contracts into it, keeps the operator's account table, and
//! records one trace step per protocol act through `trace::Tracer`.
//!
//! Every call is simulated with `eth_call` before it is sent, and a call that would
//! revert is recorded as refused and never broadcast. A refusal therefore burns no
//! nonce, so a scenario can go on after one.

#![allow(dead_code)]

pub mod trace;

use std::{collections::BTreeMap, path::PathBuf};

use alloy::{
    network::{EthereumWallet, TransactionBuilder},
    node_bindings::{Anvil, AnvilInstance},
    primitives::{Address, Bytes, FixedBytes, U256},
    providers::{DynProvider, Provider, ProviderBuilder},
    rpc::types::{TransactionReceipt, TransactionRequest},
    signers::local::PrivateKeySigner,
    sol,
    sol_types::{SolCall, SolError, SolValue},
    transports::{RpcError, TransportErrorKind},
};
use diy_validium_host::{
    accounts::{Account, AccountStore},
    merkle::{
        account_commitment, compute_disclosure_key_hash, compute_new_root,
        compute_single_leaf_root, MerkleTree,
    },
};
use sha2::{Digest, Sha256};
use trace::{AccountRow, Deployed, Phase, Proved, Refusal, Tracer, Wallet, WithProof};

/// One MTK in base units: MockToken has 18 decimals.
pub const MTK: u64 = 1_000_000_000_000_000_000;
/// Alice's deposit. The starting root already credits it (see `Ledger::opening`).
pub const ALICE_DEPOSIT: u64 = 12 * MTK;
/// The demo tree depth; the spec uses 20.
const TREE_DEPTH: usize = 4;
const ESCAPE_TIMEOUT_SECS: u64 = 7 * 24 * 60 * 60;
const FORCED_WITHDRAWAL_DEADLINE_SECS: u64 = 24 * 60 * 60;
/// The auditor's public key, an arbitrary throwaway value, as in `e2e_integration`.
pub const AUDITOR_PUBKEY: [u8; 32] = [0xDD; 32];

sol! {
    function mint(address to, uint256 amount) external;
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
    function executeTransfer(bytes calldata seal, bytes32 oldRoot, bytes32 newRoot) external;
    function postTransferBatch(bytes calldata seal, bytes32 oldRoot, bytes32 newRoot) external;
    function deposit(uint256 amount, bytes32 pubkey, bytes calldata membershipSeal) external;
    function withdraw(bytes calldata seal, bytes32 oldRoot, bytes32 newRoot, uint64 amount, address recipient) external;
    function requestForcedWithdrawal(bytes calldata seal, bytes32 oldRoot, bytes32 newRoot, uint64 amount, address recipient) external;
    function freezeOnExpiredRequest(uint256 requestId) external;
    function freeze() external;
    function escapeWithdraw(uint256 leafIndex, bytes32 pubkey, uint64 balance, bytes32 salt, bytes32[] calldata merkleProof) external;
    function verifyDisclosure(bytes calldata seal, bytes32 root, uint64 threshold, bytes32 disclosureKeyHash) external;

    error StaleState(bytes32 expected, bytes32 provided);
    error InvalidAmount();
    error NotFrozen();
    error AlreadyFrozen();
    error TimeoutNotReached();
    error AlreadyClaimed(uint256 leafIndex);
    error InvalidMerkleProof();
    error ForcedRequestNotFound(uint256 requestId);
    error ForcedRequestNotExpired(uint256 requestId);
    error NotEscapeAddress();
    error PubkeyAlreadyClaimed();
    error VerificationFailed();
    error SelectorMismatch(bytes4 received, bytes4 expected);
}

/// A party in the scenarios. Each one signs with its own anvil account, because the
/// bridge binds an account's escape to the address that made its deposit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Who {
    Operator,
    Alice,
    Bob,
    Mallory,
    Auditor,
}

impl Who {
    const fn anvil_index(self) -> usize {
        match self {
            Self::Operator => 0,
            Self::Alice => 1,
            Self::Bob => 2,
            Self::Mallory => 3,
            Self::Auditor => 4,
        }
    }

    /// The throwaway secret behind an account key: `pubkey = SHA256(secret)`.
    const fn account_secret(self) -> Option<[u8; 32]> {
        match self {
            Self::Alice => Some([0xAA; 32]),
            Self::Bob => Some([0xBB; 32]),
            Self::Mallory => Some([0xEE; 32]),
            Self::Operator | Self::Auditor => None,
        }
    }

    pub fn account_key(self) -> Option<[u8; 32]> {
        self.account_secret().map(|secret| sha256(&secret))
    }
}

/// Which verifier the run deploys, decided once from the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofMode {
    /// Groth16 receipts against the real `RiscZeroGroth16Verifier`.
    Groth16,
    /// Guest receipts (fake under `RISC0_DEV_MODE`) against the mock verifier.
    MockVerifier,
    /// No guest ELFs (`RISC0_SKIP_BUILD=1`): empty seals against the mock verifier.
    NoGuests,
}

impl ProofMode {
    pub fn detect() -> Self {
        if methods::TRANSFER_ELF.is_empty() {
            Self::NoGuests
        } else if cfg!(feature = "groth16") && !risc0_zkvm::ProverOpts::default().dev_mode() {
            Self::Groth16
        } else {
            Self::MockVerifier
        }
    }
}

/// What a scenario says about itself in the trace header.
pub struct Scenario {
    pub title: &'static str,
    pub summary: &'static str,
    /// Parties beyond the operator, Alice and Bob.
    pub extra_cast: &'static [Who],
    pub caveats: &'static [Caveat],
}

/// A scenario-specific way the run differs from the spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caveat {
    /// The run moves the chain clock past a timeout.
    ClockWarp,
    /// Each transfer proof goes to both `TransferVerifier` and the bridge.
    TwoRoots,
    /// `DisclosureVerifier` holds the deployment root only.
    DisclosureRootFixed,
}

/// Where an account stands in the operator's table, for the wallets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccountStatus {
    /// The starting root holds the credit, but the deposit has not happened yet.
    AwaitingDeposit,
    Active,
    /// Paid out by `escapeWithdraw`; the leaf is spent.
    Escaped,
}

struct Holder {
    who: Who,
    secret: [u8; 32],
    pubkey: [u8; 32],
    leaf: usize,
    status: AccountStatus,
}

/// The operator's off-chain account table.
struct Ledger {
    store: AccountStore,
    holders: Vec<Holder>,
    next_salt: u8,
}

impl Ledger {
    /// Alice's account already holds her deposit, because no bridge call writes a
    /// deposit credit into the root; Bob's account is open and empty.
    fn opening() -> Self {
        let mut ledger = Self {
            store: AccountStore::new(),
            holders: Vec::new(),
            next_salt: 0x10,
        };
        ledger.open(
            Who::Alice,
            ALICE_DEPOSIT,
            [0x01; 32],
            AccountStatus::AwaitingDeposit,
        );
        ledger.open(Who::Bob, 0, [0x02; 32], AccountStatus::Active);
        ledger
    }

    fn open(&mut self, who: Who, balance: u64, salt: [u8; 32], status: AccountStatus) {
        let secret = who.account_secret().expect("an account holder");
        let pubkey = sha256(&secret);
        let leaf = self.store.add_account(Account {
            pubkey,
            balance,
            salt,
        });
        self.holders.push(Holder {
            who,
            secret,
            pubkey,
            leaf,
            status,
        });
    }

    fn holder(&self, who: Who) -> &Holder {
        self.holders
            .iter()
            .find(|h| h.who == who)
            .expect("an account holder")
    }

    fn holder_mut(&mut self, who: Who) -> &mut Holder {
        self.holders
            .iter_mut()
            .find(|h| h.who == who)
            .expect("an account holder")
    }

    fn account(&self, who: Who) -> &Account {
        self.store.get_account(self.holder(who).leaf)
    }

    fn tree(&self) -> MerkleTree {
        self.store.build_tree(TREE_DEPTH)
    }

    fn root(&self) -> [u8; 32] {
        self.tree().root()
    }

    fn fresh_salt(&mut self) -> [u8; 32] {
        let salt = [self.next_salt; 32];
        self.next_salt += 1;
        salt
    }

    /// The balance a wallet shows: credited and not yet escaped.
    fn private_balance(&self, who: Who) -> Option<u64> {
        let holder = self.holders.iter().find(|h| h.who == who)?;
        Some(match holder.status {
            AccountStatus::Active => self.store.get_account(holder.leaf).balance,
            AccountStatus::AwaitingDeposit | AccountStatus::Escaped => 0,
        })
    }

    fn rows(&self) -> Vec<AccountRow> {
        self.holders
            .iter()
            .map(|h| {
                let account = self.store.get_account(h.leaf);
                AccountRow {
                    holder: h.who,
                    pubkey: h.pubkey,
                    balance: account.balance,
                    salt: account.salt,
                    leaf: h.leaf,
                }
            })
            .collect()
    }
}

/// The deployed contract addresses.
#[derive(Debug, Clone, Copy)]
pub struct Contracts {
    pub verifier: Address,
    pub token: Address,
    pub transfer_verifier: Address,
    pub bridge: Address,
    pub disclosure_verifier: Address,
}

/// A seal and the journal fields it commits, in the guest's commit order.
pub struct Receipt {
    pub seal: Bytes,
    pub journal: Vec<Vec<u8>>,
}

/// A membership proof that a later step can reuse.
pub struct MembershipProof {
    pub receipt: Receipt,
    pub proof_id: u32,
    pub pubkey: [u8; 32],
}

/// A transfer proof that a later step can replay.
pub struct TransferProof {
    pub receipt: Receipt,
    pub proof_id: u32,
    pub old_root: [u8; 32],
    pub new_root: [u8; 32],
}

/// The result of a simulated-then-sent call.
pub enum Submission {
    Mined(Box<TransactionReceipt>),
    /// The simulation reverted, so the call was not broadcast.
    Refused {
        method: &'static str,
        revert: String,
    },
}

pub struct Stage {
    _anvil: AnvilInstance,
    providers: BTreeMap<Who, DynProvider>,
    addresses: BTreeMap<Who, Address>,
    pub contracts: Contracts,
    ledger: Ledger,
    allowlist: MerkleTree,
    mode: ProofMode,
    tracer: Tracer,
}

impl Stage {
    /// Spawns anvil, deploys the contracts with the operator's starting root, and
    /// records the deployment as the first setup step.
    pub async fn open(scenario: Scenario) -> Self {
        let mode = ProofMode::detect();
        let anvil = Anvil::new().try_spawn().expect("anvil spawns");
        let mut cast = vec![Who::Operator, Who::Alice, Who::Bob];
        cast.extend_from_slice(scenario.extra_cast);
        let all = [
            Who::Operator,
            Who::Alice,
            Who::Bob,
            Who::Mallory,
            Who::Auditor,
        ];
        let mut providers = BTreeMap::new();
        let mut addresses = BTreeMap::new();
        for who in all {
            let signer: PrivateKeySigner = anvil.keys()[who.anvil_index()].clone().into();
            addresses.insert(who, signer.address());
            let provider = ProviderBuilder::new()
                .wallet(EthereumWallet::from(signer))
                .connect_http(anvil.endpoint_url())
                .erased();
            providers.insert(who, provider);
        }

        let ledger = Ledger::opening();
        let allowlist = MerkleTree::from_leaves(
            &[
                ledger.holder(Who::Alice).pubkey,
                ledger.holder(Who::Bob).pubkey,
            ],
            1,
        );
        let contracts = deploy_contracts(
            &providers[&Who::Operator],
            mode,
            ledger.root(),
            allowlist.root(),
        )
        .await;
        let cast_addresses = cast.iter().map(|who| (*who, addresses[who])).collect();
        let mut tracer = Tracer::new(&scenario, &cast_addresses, contracts, mode);
        let deployed = Deployed {
            contracts,
            account_root: ledger.root(),
            allowlist_root: allowlist.root(),
            image_ids: image_ids(mode),
            accounts: ledger.rows(),
            real_verifier: mode == ProofMode::Groth16,
        };
        let step = tracer.deploy(&deployed);
        let mut stage = Self {
            _anvil: anvil,
            providers,
            addresses,
            contracts,
            ledger,
            allowlist,
            mode,
            tracer,
        };
        stage.record(step).await;
        stage
    }

    pub fn address(&self, who: Who) -> Address {
        self.addresses[&who]
    }

    /// Mints `amount` MTK to `holder` and has `holder` approve the bridge for it.
    pub async fn fund(&mut self, holder: Who, amount: u64) {
        let mint = self
            .send(
                Who::Operator,
                self.contracts.token,
                "mint",
                mintCall {
                    to: self.address(holder),
                    amount: U256::from(amount),
                }
                .abi_encode(),
            )
            .await
            .mined();
        let approve = self
            .send(
                holder,
                self.contracts.token,
                "approve",
                approveCall {
                    spender: self.contracts.bridge,
                    amount: U256::from(amount),
                }
                .abi_encode(),
            )
            .await
            .mined();
        let step = self.tracer.fund(holder, amount, &mint, &approve);
        self.record(step).await;
    }

    /// `holder` proves allowlist membership and deposits the balance the starting
    /// root credits to its account.
    pub async fn deposit(&mut self, holder: Who, phase: Phase) -> MembershipProof {
        let pubkey = self.ledger.holder(holder).pubkey;
        let amount = self.ledger.account(holder).balance;
        let leaf = self
            .ledger
            .holders
            .iter()
            .position(|h| h.who == holder)
            .expect("an allowlisted holder");
        let path = self.allowlist.prove(leaf);
        let root = self.allowlist.root();
        let receipt = self
            .prove(
                Guest::Membership,
                Inputs::Membership {
                    leaf: pubkey,
                    path: path.path,
                    indices: path.indices,
                    root,
                    pubkey,
                },
                vec![root.to_vec(), pubkey.to_vec()],
            )
            .await;
        let calldata = depositCall {
            amount: U256::from(amount),
            pubkey: FixedBytes::from(pubkey),
            membershipSeal: receipt.seal.clone(),
        }
        .abi_encode();
        let mined = self
            .send(holder, self.contracts.bridge, "deposit", calldata)
            .await
            .mined();
        self.ledger.holder_mut(holder).status = AccountStatus::Active;
        let WithProof { step, proof_id } = self.tracer.deposit(
            holder,
            amount,
            phase,
            &self.proved(Guest::Membership, &receipt),
            &mined,
            &self.ledger.rows(),
        );
        self.record(step).await;
        MembershipProof {
            receipt,
            proof_id,
            pubkey,
        }
    }

    /// `stranger` submits `proof`, made for another key, with its own key.
    pub async fn deposit_reusing_proof(&mut self, stranger: Who, proof: &MembershipProof) {
        let own_key = stranger.account_key().expect("a party with a key");
        let calldata = depositCall {
            amount: U256::from(ALICE_DEPOSIT),
            pubkey: FixedBytes::from(own_key),
            membershipSeal: proof.receipt.seal.clone(),
        }
        .abi_encode();
        let refusal = self
            .send(stranger, self.contracts.bridge, "deposit", calldata)
            .await
            .refused();
        let step = self
            .tracer
            .deposit_refused(stranger, proof.proof_id, &refusal);
        self.record(step).await;
    }

    /// `from` pays `to`: the operator posts the transfer proof to `TransferVerifier`
    /// and mirrors it on the bridge.
    pub async fn transfer(&mut self, from: Who, to: Who, amount: u64) -> TransferProof {
        let tree = self.ledger.tree();
        let old_root = tree.root();
        let sender = self.ledger.holder(from);
        let recipient = self.ledger.holder(to);
        let (sender_secret, sender_pubkey, sender_leaf) =
            (sender.secret, sender.pubkey, sender.leaf);
        let (recipient_pubkey, recipient_leaf) = (recipient.pubkey, recipient.leaf);
        let sender_account = self.ledger.account(from);
        let (sender_balance, sender_salt) = (sender_account.balance, sender_account.salt);
        let recipient_account = self.ledger.account(to);
        let (recipient_balance, recipient_salt) =
            (recipient_account.balance, recipient_account.salt);
        let sender_path = tree.prove(sender_leaf);
        let recipient_path = tree.prove(recipient_leaf);
        let new_sender_salt = self.ledger.fresh_salt();
        let new_recipient_salt = self.ledger.fresh_salt();
        let new_root = compute_new_root(
            account_commitment(&sender_pubkey, sender_balance - amount, &new_sender_salt),
            &sender_path.indices,
            account_commitment(
                &recipient_pubkey,
                recipient_balance + amount,
                &new_recipient_salt,
            ),
            &recipient_path.indices,
            &sender_path.path,
            &recipient_path.path,
        );
        let receipt = self
            .prove(
                Guest::Transfer,
                Inputs::Transfer {
                    sender_secret,
                    sender_balance,
                    sender_salt,
                    sender_path: sender_path.path,
                    sender_indices: sender_path.indices,
                    amount,
                    recipient_pubkey,
                    recipient_balance,
                    recipient_salt,
                    recipient_path: recipient_path.path,
                    recipient_indices: recipient_path.indices,
                    new_sender_salt,
                    new_recipient_salt,
                },
                vec![old_root.to_vec(), new_root.to_vec()],
            )
            .await;
        let execute = self
            .send(
                Who::Operator,
                self.contracts.transfer_verifier,
                "executeTransfer",
                executeTransferCall {
                    seal: receipt.seal.clone(),
                    oldRoot: old_root.into(),
                    newRoot: new_root.into(),
                }
                .abi_encode(),
            )
            .await
            .mined();
        let mirror = self
            .send(
                Who::Operator,
                self.contracts.bridge,
                "postTransferBatch",
                postTransferBatchCall {
                    seal: receipt.seal.clone(),
                    oldRoot: old_root.into(),
                    newRoot: new_root.into(),
                }
                .abi_encode(),
            )
            .await
            .mined();
        self.ledger
            .store
            .update_balance(sender_leaf, sender_balance - amount, new_sender_salt);
        self.ledger.store.update_balance(
            recipient_leaf,
            recipient_balance + amount,
            new_recipient_salt,
        );
        assert_eq!(
            self.ledger.root(),
            new_root,
            "the table matches the proven root"
        );
        let WithProof { step, proof_id } = self.tracer.transfer(
            from,
            to,
            amount,
            &self.proved(Guest::Transfer, &receipt),
            &execute,
            &mirror,
            &self.ledger.rows(),
        );
        self.record(step).await;
        TransferProof {
            receipt,
            proof_id,
            old_root,
            new_root,
        }
    }

    /// `by` resubmits an already-applied transfer proof to `TransferVerifier`.
    pub async fn replay_transfer(&mut self, by: Who, proof: &TransferProof) {
        let refusal = self
            .send(
                by,
                self.contracts.transfer_verifier,
                "executeTransfer",
                executeTransferCall {
                    seal: proof.receipt.seal.clone(),
                    oldRoot: proof.old_root.into(),
                    newRoot: proof.new_root.into(),
                }
                .abi_encode(),
            )
            .await
            .refused();
        let step = self.tracer.replay_refused(by, proof.proof_id, &refusal);
        self.record(step).await;
    }

    /// Builds `holder`'s withdrawal of `amount` to its own address.
    async fn prove_withdrawal(&mut self, holder: Who, amount: u64) -> Withdrawal {
        let tree = self.ledger.tree();
        let old_root = tree.root();
        let h = self.ledger.holder(holder);
        let (secret, pubkey, leaf) = (h.secret, h.pubkey, h.leaf);
        let account = self.ledger.account(holder);
        let (balance, salt) = (account.balance, account.salt);
        let path = tree.prove(leaf);
        let new_salt = self.ledger.fresh_salt();
        let new_root = compute_single_leaf_root(
            account_commitment(&pubkey, balance - amount, &new_salt),
            &path.path,
            &path.indices,
        );
        let recipient = self.address(holder);
        let receipt = self
            .prove(
                Guest::Withdrawal,
                Inputs::Withdrawal {
                    secret,
                    balance,
                    salt,
                    path: path.path,
                    indices: path.indices,
                    amount,
                    new_salt,
                    recipient: recipient.into_array(),
                },
                vec![
                    old_root.to_vec(),
                    new_root.to_vec(),
                    amount.to_be_bytes().to_vec(),
                    recipient.to_vec(),
                ],
            )
            .await;
        Withdrawal {
            receipt,
            old_root,
            new_root,
            amount,
            recipient,
            leaf,
            new_balance: balance - amount,
            new_salt,
        }
    }

    /// The operator submits `holder`'s withdrawal of `amount` to its own address.
    pub async fn withdraw(&mut self, holder: Who, amount: u64) {
        let w = self.prove_withdrawal(holder, amount).await;
        let mined = self
            .send(
                Who::Operator,
                self.contracts.bridge,
                "withdraw",
                withdrawCall {
                    seal: w.receipt.seal.clone(),
                    oldRoot: w.old_root.into(),
                    newRoot: w.new_root.into(),
                    amount,
                    recipient: w.recipient,
                }
                .abi_encode(),
            )
            .await
            .mined();
        self.ledger
            .store
            .update_balance(w.leaf, w.new_balance, w.new_salt);
        assert_eq!(
            self.ledger.root(),
            w.new_root,
            "the table matches the proven root"
        );
        let step = self.tracer.withdraw(
            holder,
            amount,
            &self.proved(Guest::Withdrawal, &w.receipt),
            &mined,
            &self.ledger.rows(),
        );
        self.record(step).await;
    }

    /// `holder` submits its own withdrawal proof as a forced withdrawal request, and
    /// returns the request id.
    pub async fn request_forced_withdrawal(&mut self, holder: Who, amount: u64) -> u64 {
        let w = self.prove_withdrawal(holder, amount).await;
        let mined = self
            .send(
                holder,
                self.contracts.bridge,
                "requestForcedWithdrawal",
                requestForcedWithdrawalCall {
                    seal: w.receipt.seal.clone(),
                    oldRoot: w.old_root.into(),
                    newRoot: w.new_root.into(),
                    amount,
                    recipient: w.recipient,
                }
                .abi_encode(),
            )
            .await
            .mined();
        // The request changes no root: the table keeps the old salt and balance.
        let step = self.tracer.forced_request(
            holder,
            amount,
            &self.proved(Guest::Withdrawal, &w.receipt),
            &mined,
            &self.ledger.rows(),
        );
        self.record(step).await;
        0
    }

    /// `holder` proves to the auditor that its balance is at least `threshold`, and the
    /// auditor checks the proof on-chain.
    pub async fn disclose(&mut self, holder: Who, threshold: u64) {
        let tree = self.ledger.tree();
        let root = tree.root();
        let h = self.ledger.holder(holder);
        let (secret, pubkey, leaf) = (h.secret, h.pubkey, h.leaf);
        let account = self.ledger.account(holder);
        let (balance, salt) = (account.balance, account.salt);
        let path = tree.prove(leaf);
        let key_hash = compute_disclosure_key_hash(&pubkey, &AUDITOR_PUBKEY);
        let receipt = self
            .prove(
                Guest::Disclosure,
                Inputs::Disclosure {
                    secret,
                    balance,
                    salt,
                    path: path.path,
                    indices: path.indices,
                    threshold,
                    auditor_pubkey: AUDITOR_PUBKEY,
                },
                vec![
                    root.to_vec(),
                    threshold.to_be_bytes().to_vec(),
                    key_hash.to_vec(),
                ],
            )
            .await;
        let proved = self.proved(Guest::Disclosure, &receipt);
        let (step, handoff) = self.tracer.disclosure_handoff(holder, threshold, &proved);
        self.record(step).await;
        let mined = self
            .send(
                Who::Auditor,
                self.contracts.disclosure_verifier,
                "verifyDisclosure",
                verifyDisclosureCall {
                    seal: receipt.seal.clone(),
                    root: root.into(),
                    threshold,
                    disclosureKeyHash: key_hash.into(),
                }
                .abi_encode(),
            )
            .await
            .mined();
        let step = self
            .tracer
            .disclosure_checked(holder, threshold, handoff, &mined);
        self.record(step).await;
    }

    /// Moves the clock past the bridge's inactivity timeout, then `by` freezes it.
    pub async fn freeze_after_inactivity(&mut self, by: Who) {
        self.advance_clock(ESCAPE_TIMEOUT_SECS + 1).await;
        let mined = self
            .send(
                by,
                self.contracts.bridge,
                "freeze",
                freezeCall {}.abi_encode(),
            )
            .await
            .mined();
        let step = self.tracer.freeze_after_inactivity(by, &mined);
        self.record(step).await;
    }

    /// Moves the clock past the forced withdrawal deadline, then `by` freezes the bridge.
    pub async fn freeze_on_expired_request(&mut self, by: Who, request: u64) {
        self.advance_clock(FORCED_WITHDRAWAL_DEADLINE_SECS + 1)
            .await;
        let mined = self
            .send(
                by,
                self.contracts.bridge,
                "freezeOnExpiredRequest",
                freezeOnExpiredRequestCall {
                    requestId: U256::from(request),
                }
                .abi_encode(),
            )
            .await
            .mined();
        let step = self.tracer.freeze_on_expired_request(by, &mined);
        self.record(step).await;
    }

    /// `caller` submits `holder`'s escape claim: the account record and its Merkle path.
    /// The bridge pays only the address that made the account's deposit.
    pub async fn escape(&mut self, caller: Who, holder: Who) {
        let tree = self.ledger.tree();
        let h = self.ledger.holder(holder);
        let (pubkey, leaf) = (h.pubkey, h.leaf);
        let account = self.ledger.account(holder);
        let (balance, salt) = (account.balance, account.salt);
        let path = tree.prove(leaf);
        let calldata = escapeWithdrawCall {
            leafIndex: U256::from(leaf),
            pubkey: pubkey.into(),
            balance,
            salt: salt.into(),
            merkleProof: path.path.iter().map(|s| FixedBytes::from(*s)).collect(),
        }
        .abi_encode();
        let step = match self
            .send(caller, self.contracts.bridge, "escapeWithdraw", calldata)
            .await
        {
            Submission::Mined(receipt) => {
                self.ledger.holder_mut(holder).status = AccountStatus::Escaped;
                self.tracer
                    .escape(holder, balance, &receipt, &self.ledger.rows())
            }
            Submission::Refused { method, revert } => {
                self.tracer
                    .escape_refused(caller, holder, &Refusal { method, revert })
            }
        };
        self.record(step).await;
    }

    /// Checks the trace; under `--features trace` it writes it.
    pub fn finish(self) {
        self.tracer.finish();
    }

    async fn advance_clock(&self, seconds: u64) {
        let provider = &self.providers[&Who::Operator];
        let _: serde_json::Value = provider
            .raw_request("evm_increaseTime".into(), vec![seconds])
            .await
            .expect("evm_increaseTime");
        let _: serde_json::Value = provider
            .raw_request("evm_mine".into(), ())
            .await
            .expect("evm_mine");
    }

    /// Simulates the call, then sends it only if the simulation succeeds.
    async fn send(
        &self,
        who: Who,
        to: Address,
        method: &'static str,
        calldata: Vec<u8>,
    ) -> Submission {
        let provider = &self.providers[&who];
        let tx = TransactionRequest::default()
            .from(self.address(who))
            .to(to)
            .with_input(calldata);
        if let Err(error) = provider.call(tx.clone()).await {
            return Submission::Refused {
                method,
                revert: revert_name(&error),
            };
        }
        let receipt = provider
            .send_transaction(tx)
            .await
            .expect("the transaction is accepted")
            .get_receipt()
            .await
            .expect("a receipt");
        assert!(
            receipt.status(),
            "{method} reverted after a clean simulation"
        );
        Submission::Mined(Box::new(receipt))
    }

    async fn prove(&self, guest: Guest, inputs: Inputs, journal: Vec<Vec<u8>>) -> Receipt {
        let seal = match self.mode {
            // A stand-in the mock verifier accepts; non-empty so the trace can find it
            // in calldata.
            ProofMode::NoGuests => Bytes::from(sha256(&journal.concat()).to_vec()),
            ProofMode::Groth16 | ProofMode::MockVerifier => {
                let expected = journal.concat();
                tokio::task::spawn_blocking(move || prove_groth16(guest, inputs, &expected))
                    .await
                    .expect("the prover does not panic")
            }
        };
        Receipt { seal, journal }
    }

    fn proved<'r>(&self, guest: Guest, receipt: &'r Receipt) -> Proved<'r> {
        Proved {
            circuit: guest.circuit(),
            receipt,
            mode: self.mode,
        }
    }

    /// Fills each confirmed transaction's calldata and every wallet, then appends.
    async fn record(&mut self, mut step: trace_recorder::Step<'static>) {
        trace::fill_calldata(&self.providers[&Who::Operator], &mut step.artifacts).await;
        step.wallets = self.tracer.wallets(&self.wallets().await);
        self.tracer.push(step);
    }

    async fn wallets(&self) -> Vec<Wallet> {
        let mut wallets = Vec::new();
        for who in self.tracer.cast() {
            let response = self.providers[&Who::Operator]
                .call(
                    TransactionRequest::default()
                        .to(self.contracts.token)
                        .with_input(
                            balanceOfCall {
                                account: self.address(who),
                            }
                            .abi_encode(),
                        ),
                )
                .await
                .expect("balanceOf");
            wallets.push(Wallet {
                who,
                public: U256::from_be_slice(&response[..32]),
                private: self.ledger.private_balance(who),
            });
        }
        wallets
    }
}

struct Withdrawal {
    receipt: Receipt,
    old_root: [u8; 32],
    new_root: [u8; 32],
    amount: u64,
    recipient: Address,
    leaf: usize,
    new_balance: u64,
    new_salt: [u8; 32],
}

impl Submission {
    fn mined(self) -> TransactionReceipt {
        match self {
            Self::Mined(receipt) => *receipt,
            Self::Refused { method, revert } => panic!("{method} refused: {revert}"),
        }
    }

    fn refused(self) -> Refusal {
        match self {
            Self::Refused { method, revert } => Refusal { method, revert },
            Self::Mined(receipt) => {
                panic!("expected a refusal, but {} mined", receipt.transaction_hash)
            }
        }
    }
}

/// A guest program.
#[derive(Debug, Clone, Copy)]
pub enum Guest {
    Membership,
    Transfer,
    Withdrawal,
    Disclosure,
}

impl Guest {
    pub const fn circuit(self) -> &'static str {
        match self {
            Self::Membership => "membership",
            Self::Transfer => "transfer",
            Self::Withdrawal => "withdrawal",
            Self::Disclosure => "disclosure",
        }
    }

    fn elf_and_id(self) -> (&'static [u8], [u32; 8]) {
        match self {
            Self::Membership => (methods::MEMBERSHIP_ELF, methods::MEMBERSHIP_ID),
            Self::Transfer => (methods::TRANSFER_ELF, methods::TRANSFER_ID),
            Self::Withdrawal => (methods::WITHDRAWAL_ELF, methods::WITHDRAWAL_ID),
            Self::Disclosure => (methods::DISCLOSURE_ELF, methods::DISCLOSURE_ID),
        }
    }
}

/// The private inputs of each guest, written in the order the guest reads them.
enum Inputs {
    Membership {
        leaf: [u8; 32],
        path: Vec<[u8; 32]>,
        indices: Vec<bool>,
        root: [u8; 32],
        pubkey: [u8; 32],
    },
    Transfer {
        sender_secret: [u8; 32],
        sender_balance: u64,
        sender_salt: [u8; 32],
        sender_path: Vec<[u8; 32]>,
        sender_indices: Vec<bool>,
        amount: u64,
        recipient_pubkey: [u8; 32],
        recipient_balance: u64,
        recipient_salt: [u8; 32],
        recipient_path: Vec<[u8; 32]>,
        recipient_indices: Vec<bool>,
        new_sender_salt: [u8; 32],
        new_recipient_salt: [u8; 32],
    },
    Withdrawal {
        secret: [u8; 32],
        balance: u64,
        salt: [u8; 32],
        path: Vec<[u8; 32]>,
        indices: Vec<bool>,
        amount: u64,
        new_salt: [u8; 32],
        recipient: [u8; 20],
    },
    Disclosure {
        secret: [u8; 32],
        balance: u64,
        salt: [u8; 32],
        path: Vec<[u8; 32]>,
        indices: Vec<bool>,
        threshold: u64,
        auditor_pubkey: [u8; 32],
    },
}

impl Inputs {
    fn env(self) -> risc0_zkvm::ExecutorEnv<'static> {
        let mut env = risc0_zkvm::ExecutorEnv::builder();
        let written = match self {
            Self::Membership {
                leaf,
                path,
                indices,
                root,
                pubkey,
            } => env
                .write(&leaf)
                .and_then(|e| e.write(&path))
                .and_then(|e| e.write(&indices))
                .and_then(|e| e.write(&root))
                .and_then(|e| e.write(&pubkey))
                .map(|_| ()),
            Self::Transfer {
                sender_secret,
                sender_balance,
                sender_salt,
                sender_path,
                sender_indices,
                amount,
                recipient_pubkey,
                recipient_balance,
                recipient_salt,
                recipient_path,
                recipient_indices,
                new_sender_salt,
                new_recipient_salt,
            } => env
                .write(&sender_secret)
                .and_then(|e| e.write(&sender_balance))
                .and_then(|e| e.write(&sender_salt))
                .and_then(|e| e.write(&sender_path))
                .and_then(|e| e.write(&sender_indices))
                .and_then(|e| e.write(&amount))
                .and_then(|e| e.write(&recipient_pubkey))
                .and_then(|e| e.write(&recipient_balance))
                .and_then(|e| e.write(&recipient_salt))
                .and_then(|e| e.write(&recipient_path))
                .and_then(|e| e.write(&recipient_indices))
                .and_then(|e| e.write(&new_sender_salt))
                .and_then(|e| e.write(&new_recipient_salt))
                .map(|_| ()),
            Self::Withdrawal {
                secret,
                balance,
                salt,
                path,
                indices,
                amount,
                new_salt,
                recipient,
            } => env
                .write(&secret)
                .and_then(|e| e.write(&balance))
                .and_then(|e| e.write(&salt))
                .and_then(|e| e.write(&path))
                .and_then(|e| e.write(&indices))
                .and_then(|e| e.write(&amount))
                .and_then(|e| e.write(&new_salt))
                .and_then(|e| e.write(&recipient))
                .map(|_| ()),
            Self::Disclosure {
                secret,
                balance,
                salt,
                path,
                indices,
                threshold,
                auditor_pubkey,
            } => env
                .write(&secret)
                .and_then(|e| e.write(&balance))
                .and_then(|e| e.write(&salt))
                .and_then(|e| e.write(&path))
                .and_then(|e| e.write(&indices))
                .and_then(|e| e.write(&threshold))
                .and_then(|e| e.write(&auditor_pubkey))
                .map(|_| ()),
        };
        written.expect("the guest inputs serialize");
        env.build().expect("the executor env builds")
    }
}

/// Proves `guest` as a Groth16 receipt (a fake one under `RISC0_DEV_MODE`), checks
/// that its journal is `expected`, and returns the seal the on-chain verifier takes.
fn prove_groth16(guest: Guest, inputs: Inputs, expected: &[u8]) -> Bytes {
    let (elf, id) = guest.elf_and_id();
    let start = std::time::Instant::now();
    let receipt = risc0_zkvm::default_prover()
        .prove_with_opts(inputs.env(), elf, &risc0_zkvm::ProverOpts::groth16())
        .expect("the guest proves")
        .receipt;
    println!("  {} proved in {:.1?}", guest.circuit(), start.elapsed());
    receipt.verify(id).expect("the receipt verifies");
    assert_eq!(
        receipt.journal.bytes,
        expected,
        "the {} journal is the recorded public inputs",
        guest.circuit()
    );
    risc0_ethereum_contracts::encode_seal(&receipt)
        .expect("a Groth16 or fake receipt")
        .into()
}

fn image_ids(mode: ProofMode) -> BTreeMap<&'static str, [u8; 32]> {
    [
        Guest::Membership,
        Guest::Transfer,
        Guest::Withdrawal,
        Guest::Disclosure,
    ]
    .into_iter()
    .map(|guest| {
        let id = match mode {
            ProofMode::NoGuests => [0; 32],
            ProofMode::Groth16 | ProofMode::MockVerifier => image_id_bytes(guest.elf_and_id().1),
        };
        (guest.circuit(), id)
    })
    .collect()
}

/// A RISC Zero image ID as the contracts take it: the words little-endian.
fn image_id_bytes(id: [u32; 8]) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (chunk, word) in bytes.chunks_exact_mut(4).zip(id) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

async fn deploy_contracts(
    operator: &DynProvider,
    mode: ProofMode,
    account_root: [u8; 32],
    allowlist_root: [u8; 32],
) -> Contracts {
    let ids = image_ids(mode);
    let id = |circuit: &str| FixedBytes::<32>::from(ids[circuit]);
    let verifier = match mode {
        ProofMode::Groth16 => {
            // The contract takes the BN254 control ID byte-reversed relative to
            // risc0-zkvm.
            let params = risc0_zkvm::Groth16ReceiptVerifierParameters::default();
            let mut bn254_control_id = params.bn254_control_id.as_bytes().to_vec();
            bn254_control_id.reverse();
            let args = (
                FixedBytes::<32>::from_slice(params.control_root.as_bytes()),
                FixedBytes::<32>::from_slice(&bn254_control_id),
            )
                .abi_encode_params();
            deploy(
                operator,
                "RiscZeroGroth16Verifier.sol",
                "RiscZeroGroth16Verifier",
                &args,
            )
            .await
        }
        ProofMode::MockVerifier | ProofMode::NoGuests => {
            deploy(
                operator,
                "ValidiumBridge.t.sol",
                "MockRiscZeroVerifier",
                &[],
            )
            .await
        }
    };
    let token = deploy(operator, "ValidiumBridge.t.sol", "MockERC20", &[]).await;
    let root = FixedBytes::<32>::from(account_root);
    let transfer_verifier = deploy(
        operator,
        "TransferVerifier.sol",
        "TransferVerifier",
        &(verifier, root, id("transfer")).abi_encode_params(),
    )
    .await;
    let bridge = deploy(
        operator,
        "ValidiumBridge.sol",
        "ValidiumBridge",
        &(
            token,
            verifier,
            root,
            FixedBytes::<32>::from(allowlist_root),
            id("membership"),
            id("withdrawal"),
            id("transfer"),
        )
            .abi_encode_params(),
    )
    .await;
    let disclosure_verifier = deploy(
        operator,
        "DisclosureVerifier.sol",
        "DisclosureVerifier",
        &(verifier, root, id("disclosure")).abi_encode_params(),
    )
    .await;
    Contracts {
        verifier,
        token,
        transfer_verifier,
        bridge,
        disclosure_verifier,
    }
}

/// Deploys `contracts/out/{file}/{name}.json` with ABI-encoded constructor `args`.
async fn deploy(provider: &DynProvider, file: &str, name: &str, args: &[u8]) -> Address {
    let path = project_root()
        .join("contracts/out")
        .join(file)
        .join(format!("{name}.json"));
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}; run `forge build` in contracts/", path.display()));
    let artifact: serde_json::Value = serde_json::from_str(&raw).expect("a forge artifact");
    let code = artifact["bytecode"]["object"]
        .as_str()
        .expect("bytecode.object");
    let mut data = hex::decode(code.trim_start_matches("0x")).expect("hex bytecode");
    data.extend_from_slice(args);
    provider
        .send_transaction(TransactionRequest::default().with_deploy_code(data))
        .await
        .expect("the deployment is accepted")
        .get_receipt()
        .await
        .expect("a deployment receipt")
        .contract_address
        .expect("a contract address")
}

/// The PoC directory, `pocs/diy-validium`.
pub fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("host/ has a parent")
        .to_path_buf()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// The reverted error's signature, e.g. `StaleState(bytes32,bytes32)`.
fn revert_name(error: &RpcError<TransportErrorKind>) -> String {
    let Some(data) = error.as_error_resp().and_then(|e| e.as_revert_data()) else {
        return error.to_string();
    };
    let known: [(&[u8; 4], &str); 13] = [
        (&StaleState::SELECTOR, StaleState::SIGNATURE),
        (&InvalidAmount::SELECTOR, InvalidAmount::SIGNATURE),
        (&NotFrozen::SELECTOR, NotFrozen::SIGNATURE),
        (&AlreadyFrozen::SELECTOR, AlreadyFrozen::SIGNATURE),
        (&TimeoutNotReached::SELECTOR, TimeoutNotReached::SIGNATURE),
        (&AlreadyClaimed::SELECTOR, AlreadyClaimed::SIGNATURE),
        (&InvalidMerkleProof::SELECTOR, InvalidMerkleProof::SIGNATURE),
        (
            &ForcedRequestNotFound::SELECTOR,
            ForcedRequestNotFound::SIGNATURE,
        ),
        (
            &ForcedRequestNotExpired::SELECTOR,
            ForcedRequestNotExpired::SIGNATURE,
        ),
        (&NotEscapeAddress::SELECTOR, NotEscapeAddress::SIGNATURE),
        (
            &PubkeyAlreadyClaimed::SELECTOR,
            PubkeyAlreadyClaimed::SIGNATURE,
        ),
        (&VerificationFailed::SELECTOR, VerificationFailed::SIGNATURE),
        (&SelectorMismatch::SELECTOR, SelectorMismatch::SIGNATURE),
    ];
    known
        .iter()
        .find(|(selector, _)| data.starts_with(selector.as_slice()))
        .map_or_else(
            || format!("0x{}", hex::encode(&data)),
            |(_, name)| (*name).to_owned(),
        )
}
