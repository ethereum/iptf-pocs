//! Why a step of the host failed: a statement's rejection, a chain or prover failure, or a
//! check a party makes before it signs or uses what another party sent.
use alloy::{
    node_bindings::NodeError,
    primitives::{
        Address,
        TxHash,
        ruint::FromUintError,
    },
    transports::TransportError,
};
use chainfold::{
    ConfigError,
    EngineStatus,
};
use zone_core::Invalid;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    // The statements and the prover.
    /// The leg or batch statement rejects the leg or batch.
    #[error("the statement rejects it: {0}")]
    Invalid(#[from] Invalid),
    /// The rule's guest fails or does not commit its input.
    #[error("the rule does not hold over its input")]
    RuleFails(#[source] anyhow::Error),
    #[error("the leg names no external rule")]
    NoExternalRule,
    #[error("the {0} journal differs from the native output")]
    JournalMismatch(&'static str),
    #[error("the leg journal names the rule image")]
    RuleImageInJournal,
    #[error("the replayed public inputs hash differs from the host's")]
    PublicInputsMismatch,
    #[error("the batch witness does not open to its zone root before the batch")]
    PreRootMismatch,
    /// RISC Zero's prover and seal encoder return `anyhow` errors; a receipt's verification
    /// error, whose type risc0-zkvm does not re-export, is wrapped the same way.
    #[error("RISC Zero prover")]
    Prover(#[source] anyhow::Error),
    #[error("encoding a guest input")]
    Encode(#[source] std::io::Error),

    // Anvil, forge and the contracts.
    #[error("could not start the tokio runtime")]
    Runtime(#[source] std::io::Error),
    #[error(transparent)]
    Anvil(#[from] NodeError),
    #[error(transparent)]
    Rpc(#[from] TransportError),
    #[error(transparent)]
    Contract(#[from] alloy::contract::Error),
    #[error(transparent)]
    Abi(#[from] alloy::sol_types::Error),
    #[error(transparent)]
    OutOfRange(#[from] FromUintError<u64>),
    #[error("the node returned no {0}")]
    NotFound(&'static str),
    #[error("transaction {0} reverted")]
    Reverted(TxHash),
    #[error("could not run forge; is it on PATH?")]
    ForgeNotRun(#[source] std::io::Error),
    #[error("forge script failed:\n{output}")]
    ForgeFailed { output: String },
    #[error("no `{0}` line in the forge output")]
    MissingLabel(&'static str),
    #[error("`{label}` in the forge output is `{value}`")]
    UnreadableLabel { label: &'static str, value: String },
    #[error("{label} deployed at {deployed} where the guests fix {fixed}")]
    AddressMismatch {
        label: &'static str,
        deployed: Address,
        fixed: Address,
    },
    #[error("the policy contract is not registered as rollup {0}")]
    NotRegistered(u64),
    #[error("deployment blocks run past {0}, where the demo clock starts")]
    DeploymentOverran(u64),

    // The follower.
    #[error(transparent)]
    FollowerConfig(#[from] ConfigError),
    /// chainfold's driver drops the source's error; the tick only says that it failed.
    #[error("the chain source failed")]
    SourceFailed,
    #[error("the follower stopped: {0}")]
    FollowerStopped(EngineStatus),
    #[error("inbox entry {0} out of order")]
    InboxOutOfOrder(u64),
    /// No batch data received rebuilds to the root the post at `block_time` committed.
    #[error("no batch data received for the post at {block_time} with root {}", alloy::primitives::B256::from(*root))]
    BatchDataMissing {
        root: zone_core::Hash,
        block_time: u64,
    },

    // The parties.
    #[error(transparent)]
    SigningKey(#[from] k256::schnorr::signature::Error),
    #[error("committee party {0} does not have the key the deployment fixes")]
    CommitteeKeyMismatch(u8),
    /// The sequencer's signing key is not the key the zone's batch statement fixes.
    #[error("the sequencer does not have the key the deployment fixes")]
    SequencerKeyMismatch,
    /// The two zones' batches of a joint post describe different execution entries.
    #[error("the two zones' parts of a joint post make different entries")]
    JointEntryMismatch,
    #[error("no seeds for this member")]
    NotEnrolled,
    #[error("the point lists of seed {0} fail the check of 4.5")]
    PointListsRejected(u8),
    #[error("the summed day keys do not give the member's D")]
    DayKeyRootMismatch,
    #[error("the enrolment has not passed the check of 4.5")]
    EnrolmentNotChecked,
    #[error("the generic signer refuses an Add member update")]
    NotAnEnrolment,
    #[error("the seed labels are not the two other than this party's")]
    SeedLabels,
    #[error("the (entity, ak) pair is not a checked customer of this party")]
    NotACustomer,
    #[error("the seeds' signature by ak over the Add member update does not verify")]
    BadSeedsSignature,
    #[error("this party holds other seeds of this enrolment")]
    OtherSeedsHeld,
    #[error("this party signed an Add member update of this ak with another D")]
    EnrolmentSignedForOtherRoot,
    #[error("no key share for a member of the entity enrolled by the day's end")]
    MissingShare,
    #[error("the regulator's signature on the grant does not verify")]
    BadGrantSignature,
    #[error("grant {0} is already used")]
    GrantNumberUsed(u32),
    #[error("the End of grant {0} names another grant")]
    EndOfOtherGrant(u32),
    #[error("no grant {0}")]
    NoSuchGrant(u32),
    #[error("grant {0} has ended")]
    GrantEnded(u32),
    #[error("the regulator cannot approve its own grant")]
    RegulatorApproval,
    #[error("the partner zone's policy or adapter is not the expected deployment")]
    PartnerDeploymentMismatch,
    #[error("a leg's receipt is missing, does not verify, or proves other leg data")]
    BadLegReceipt,
    #[error("the deployed parameters or approval addresses differ from the program's")]
    DeployedParamsMismatch,
    #[error("day {0} is not in the grant or not over")]
    DayNotReleasable(u32),
    #[error("this party does not hold s_1")]
    MissingSeed,
    #[error("dsk(d)·G is not dpk(d)")]
    DayKeyMismatch,
    #[error("the listing names another asset")]
    ListingForOtherAsset,
    #[error("the listing signature does not verify")]
    BadListingSignature,
    #[error("nk does not match nkh")]
    NullifierKeyMismatch,
    #[error("no listing for this owner")]
    OwnerNotListed,
    #[error("{member} holds less than {amount} of the asset")]
    InsufficientNotes { member: &'static str, amount: u128 },
    #[error("a leg spends and creates at most four notes each")]
    TooManySlots,
    #[error("no deposit with this lock")]
    DepositNotFound,
    #[error("the deposit's voucher is not applied yet")]
    VoucherNotApplied,
    #[error("the loan note is not settled")]
    LoanNotSettled,
    #[error("no history leaf holds the loan note")]
    StartLeafNotFound,
    #[error("the repayment of the loan terms overflows")]
    RepaymentOverflow,
    #[error("the batch fails with no match: {0}")]
    BatchFailsWithoutMatches(Invalid),
    #[error("the sequencer left {0} match(es) out of its batch")]
    MatchesLeftOut(usize),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
