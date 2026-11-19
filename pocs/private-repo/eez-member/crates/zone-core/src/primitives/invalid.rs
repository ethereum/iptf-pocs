//! Why a leg or a batch is invalid: one variant for each rule of SPEC sections 4 and 5 that the
//! leg and batch statements check, named after what the input violates.
use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    // Batch statement (5.3).
    /// 4.12: the halts `h` exceed the batch time `t`, so `z = t − h` is negative.
    HaltsExceedBatchTime,
    /// 4.12, 5.3 step 1: the zone time is not above that of the newest leaf.
    ZoneTimeNotIncreasing,
    /// 5.3 step 1: the commitment tree is not the one the newest leaf records, or not empty
    /// before the first batch.
    CommitmentTreeMismatch,
    /// 5.3 step 1: the registry is not the one the newest leaf records, or not empty before
    /// the first batch.
    RegistryRootMismatch,
    /// 4.5, 5.3 step 1: the batch time, or a leg's anchor time, is outside days `d_0` to
    /// `d_0 + days − 1`.
    OutsideDayKeyRange,
    /// 4.13: `last` is below the number of entries, or the entries exceed `slots`.
    InboxEntriesOutOfRange,
    /// 4.13: an applied entry is not due at the batch time.
    InboxEntryNotDue,
    /// 4.13: an inbox entry kind other than 0, 1 or 2.
    UnknownInboxEntryKind,
    /// 5.3 step 2: the accumulator over the entries does not reach `acc_last`.
    InboxAccumulatorMismatch,
    /// 5.3 step 3: entries, updates and matches exceed `slots`.
    SlotsExceeded,
    /// 4.10, 5.3 step 3: a poster other than the sequencer includes updates, matches or
    /// cross-zone halves.
    NonSequencerIncludes,
    /// 4.10, 5.3 step 3: a batch from another poster has no entry `applied + 1` that was due
    /// at `t − cadence − skew`.
    NoEntryOverdue,
    /// 4.13: a deposit entry that is not 68 bytes.
    MalformedDeposit,
    /// 4.10: bytes that are not the leg data of a leg.
    MalformedLegData,
    /// 4.10: the legs of a match do not have indexes 0 and 1.
    LegIndexesNotZeroAndOne,
    /// 4.10: the legs of a match differ in `match_id` or anchor.
    LegsNotOneMatch,
    /// 4.12: no history leaf exists at the anchor's number.
    AnchorMissing,
    /// 4.10: the history leaf at the anchor's number does not have the anchor's hash.
    AnchorHashMismatch,
    /// 4.12: the anchor's batch time is outside `[T − window, T]`.
    AnchorOutsideWindow,
    /// 4.10: a nullifier appears twice in one match.
    NullifierRepeated,
    /// 4.10: a nullifier is already in the nullifier tree.
    NullifierAlreadySpent,
    /// 4.6: bytes that are not a registry update.
    MalformedUpdate,
    /// 4.6 kind 0: `basis_days` is other than 360 or 365.
    UnsupportedBasisDays,
    /// 4.6 kind 0, 4.2: `max_tenor` breaks the bound on `adapter_timelock`.
    MaxTenorAboveTimelockBound,
    /// 4.6: a signature of an update is missing or does not verify.
    BadUpdateSignatures,
    /// 4.6: the update's `version` is not the entry's.
    UpdateVersionMismatch,
    /// 4.6 kinds 1 and 2: the key does not hold an asset entry.
    NotAnAssetEntry,
    /// 4.6 kinds 1 and 2: `state` is other than 1 (on) or 2 (off).
    InvalidLeafState,
    /// 4.6 kind 3: the key of a new member entry is not empty.
    RegistryKeyNotEmpty,

    // Cross-zone deals (README, "Cross-zone extension"): a joint post with the partner zone.
    /// A solo post includes a cross-zone half.
    HalfInSoloPost,
    /// A credit leg names a partner zone. Repay and claim recompute the draw's zone-tagged
    /// `match_id`, so a cross-zone draw could never close.
    CrossZoneCreditLeg,
    /// A joint post's sender is neither this zone's sequencer nor the partner's.
    JointPostSenderNotSequencer,
    /// The list of deals is not a whole number of 88-byte items.
    ListTrailingBytes,
    /// An item of the list names a zone pair other than this zone and its partner.
    ListNamesOtherZone,
    /// An item appears twice in the list.
    ListItemRepeated,
    /// A half's deal `match_id ‖ zone_id_0 ‖ zone_id_1`, with this zone at the half's index
    /// and the half's partner at the other, is not in the list.
    HalfNotListed,
    /// An item of the list has no half in this batch.
    ListedDealNotApplied,
    /// Two halves of this batch are one item of the list.
    ListedDealAppliedTwice,
    /// The sequencer signature over this zone's public inputs hash does not verify under the
    /// zone's sequencer key.
    BadSequencerSignature,

    // Batch witness: the prover's hints, which no item may void.
    /// 5.3 relation: the tape holds no hint, or another kind of hint, where a step opens a
    /// path.
    UnexpectedHint,
    /// 5.3 relation: a hinted path does not open at its key or index under its root.
    HintPathMismatch,
    /// 5.3 relation, 4.6: a hinted registry entry is not the leaf its path opens.
    RegistryHintMismatch,
    /// 5.3 relation, 4.4: a hinted nullifier leaf is neither empty nor `0^31 ‖ 01`.
    NullifierHintMismatch,

    // Leg statement (5.1).
    /// 4.10: the leg's index is above 1.
    LegIndexOutOfRange,
    /// 4.8: a padding leg has a signer, consumes or creates.
    PaddingLegNotEmpty,
    /// 4.8 rule 6: a leg other than a padding leg names no signer.
    MissingSigner,
    /// 4.8 rule 6: the signature over the leg does not verify.
    BadSignature,
    /// 4.8 rule 7: an asset entry does not open under `registry_root`.
    AssetEntryPathMismatch,
    /// 4.8 rule 7: a member entry does not open under `registry_root`.
    MemberEntryPathMismatch,
    /// 4.8 rule 7: a leaf of `allow_root` does not open under it.
    AllowLeafPathMismatch,
    /// 4.8 rule 7: a leaf of `rules_root` does not open under it.
    RuleLeafPathMismatch,
    /// 4.8 rule 7: a consumed note or voucher does not open under `cm_root`.
    CommitmentPathMismatch,
    /// 4.8 rule 2: `dpk(d)` does not open from the member entry's `D`.
    DayKeyPathMismatch,
    /// 5.1: the leg reads an asset entry it does not open.
    MissingAssetOpening,
    /// 5.1: the leg reads a leaf of `allow_root` it does not open.
    MissingAllowOpening,
    /// 5.1: the leg reads a leaf of `rules_root` it does not open.
    MissingRuleOpening,
    /// 4.8 rules 1 and 2: a reader, subject or signer has no enrolled member entry.
    MemberNotEnrolled,
    /// 4.9: an ephemeral secret that is not a nonzero scalar.
    BadEphemeralSecret,
    /// 4.8 rule 2, 4.9: a reader's or subject's key is not a curve point.
    ReaderKeyNotAPoint,
    /// 4.7: a voucher's lock is not `H("zone/lock", secret)`.
    BadVoucherSecret,
    /// 4.7: a consumed note's owner is not the member owner of `ak ‖ H(nk)`.
    OwnerAddressMismatch,
    /// 4.7: a created note's `rho` is not nullifier slot `j`.
    RhoNotSlotNullifier,
    /// 4.8 rule 1: a created note's owner is not the member owner of its owner address.
    RecipientOwnerMismatch,
    /// 4.8 rule 1: a created note's owner has no leaf in `allow_root` of its asset.
    RecipientNotListed,
    /// 4.8 rule 3: a leg other than a repay or a claim consumes a joint note.
    JointNoteSpentOutsideClose,
    /// 4.8 rule 3: a leg other than a draw's leg 1 creates a joint note.
    JointNoteCreatedOutsideDraw,
    /// 4.8 rule 4: an asset's amounts in and out differ.
    ValueNotConserved,
    /// 4.8 rule 5: a withdrawal of zero.
    ZeroWithdrawal,
    /// 4.8, 4.11: a withdrawal from a leg whose form has none.
    WithdrawalNotAllowed,
    /// 4.8: an external rule's proof does not verify.
    ExternalRuleUnproven,
    /// 4.8: a member leg's vkey is not on in `rules_root` of an asset it touches.
    RuleNotOn,
    /// 4.8: a member leg spends notes of another `ak`.
    SpendNotBySigner,
    /// 4.8: a member leg spends notes, or creates a shield's notes, for an owner that is not on.
    OwnerNotOn,
    /// 4.8: a leg that consumes vouchers consumes anything else, or is a credit-line leg.
    VoucherLegMixed,
    /// 4.8: a leg consumes vouchers of more than one asset.
    VoucherLegMixesAssets,
    /// 4.8: a shield creates notes other than for one member owner of the signer in the
    /// vouchers' asset.
    VoucherOutputNotForSigner,
    /// 4.8: an agent leg consumes a voucher or a joint note.
    AgentLegSpendsNonMemberNote,
    /// 4.8: an agent leg consumes and creates nothing, so it names no asset.
    AgentLegWithoutAsset,
    /// 4.8: an agent leg touches more than one asset.
    AgentLegMixesAssets,
    /// 4.8: an agent leg's signer is not `agent_key` of its asset.
    SignerNotAssetAgent,
    /// 4.8: an agent leg consumes, or issues, for more than one owner.
    AgentLegMixesOwners,
    /// 4.8: an issue creates a note for a joint owner.
    IssueNotToMemberOwner,

    // Credit line (4.11).
    /// 4.11: a `0xfd^32` leg whose other vkey is neither `0xfd^32` nor, at index 0, `0xff^32`.
    BadCreditTerms,
    /// 4.11: the credit witness does not fit the leg's credit-line kind.
    CreditWitnessMismatch,
    /// 4.11: a repay or a claim signed by an `ak` other than that of `o_b` or `o_l`.
    CloseSignerNotParty,
    /// 4.11: a repay or a claim whose body is not zero bytes.
    CloseBodyNotZero,
    /// 4.11: the match a repay or a claim closes is not a draw.
    ClosedMatchNotADraw,
    /// 4.11: a draw body with nonzero bytes after its fields.
    MalformedDrawBody,
    /// 4.11: the owner addresses do not open to the draw's four owners.
    DrawOwnersMismatch,
    /// 4.11: the history leaf of `z_s` does not open under the anchor.
    StartLeafNotUnderAnchor,
    /// 4.11: the loan note is outside the commitment range of the `z_s` leaf.
    LoanNoteOutsideStartLeaf,
    /// 4.11: the loan note's owner is not the draw's joint owner.
    JointOwnerMismatch,
    /// 4.11: the loan note's data, asset or amount is not the draw's.
    LoanNoteMismatch,
    /// 4.11: a draw leg's own owners do not carry its signer's `ak`.
    OwnOwnerNotSigner,
    /// 4.11: a draw leg's own owner has no leaf in `allow_root` of its asset.
    OwnOwnerNotListed,
    /// 4.11: the other side's two owners carry different `ak`.
    OtherSideOwnersMixed,
    /// 4.11 check 1: the price round does not name `collateral` and `cash`.
    PriceRoundAssetsMismatch,
    /// 4.11 check 1: the price round's signature does not verify under `price_key`.
    BadPriceSignature,
    /// 4.11 check 2: a zero principal, or one above the haircut collateral value.
    Undercollateralized,
    /// 4.11 check 3: `tenor` above `max_tenor` of `collateral`.
    TenorAboveMax,
    /// 4.11 check 4: the price round is older than `max_price_age` allows.
    PriceTooOld,
    /// 4.11 check 5: `repayment` is not the principal with its interest.
    RepaymentMismatch,
    /// 4.11: a credit-line leg's notes consumed are not of its asset.
    ConsumedAssetMismatch,
    /// 4.11: a credit-line leg consumes notes of more than one owner.
    ConsumedOwnersMixed,
    /// 4.11: the created notes are not the required ones plus at most one change note.
    CreatedNotesMismatch,
    /// 4.11: a repay or a claim consumes other than one loan note.
    NotOneLoanNote,
    /// 4.11: a repay anchored after `z_s + tenor`.
    RepayPastDeadline,
    /// 4.11: a claim anchored before `z_s + tenor + grace`.
    ClaimBeforeClaimTime,
    /// 4.11: a claim consumes anything besides the loan note.
    ClaimSpendsMore,
}

impl Invalid {
    /// A hint of the batch witness that does not open: the prover's fault, not the item's,
    /// so it fails the batch even inside an item that a rule violation would void.
    pub fn is_hint_fault(self) -> bool {
        matches!(
            self,
            Self::UnexpectedHint
                | Self::HintPathMismatch
                | Self::RegistryHintMismatch
                | Self::NullifierHintMismatch
        )
    }
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for Invalid {}

/// `Ok` when `rule_holds`, otherwise `Err(violation)`.
pub(crate) fn ensure(rule_holds: bool, violation: Invalid) -> Result<(), Invalid> {
    if rule_holds { Ok(()) } else { Err(violation) }
}
