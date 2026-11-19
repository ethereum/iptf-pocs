//! The leg witness, and the checked forms of its parts that the leg statement works on: the
//! registry view opened under the anchor, and what the consumed and created slots hold.
use crate::{
    crypto::{
        daykey::{
            Point33,
            dleaf,
        },
        sig::Sig,
    },
    model::{
        config::LegConfig,
        note::{
            self,
            Note,
        },
        state::HistoryLeaf,
        update::{
            AssetEntry,
            member_key,
        },
    },
    primitives::{
        hash::{
            Hash,
            ZoneHasher,
            ZoneId,
        },
        invalid::{
            Invalid,
            ensure,
        },
        sizes::{
            LEG_CT,
            NOTE,
            NOTE_CT,
            SLOTS,
            TERMS,
            WITHDRAWAL,
            WRAP,
        },
    },
    tree::{
        lean,
        sparse,
    },
};
use alloc::vec::Vec;

#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct AssetOpening {
    pub asset: Hash,
    pub entry: AssetEntry,
    pub path: sparse::Proof,
}

/// A member entry with `dpk(d)` for the leg's day, opened from `D`.
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct MemberOpening {
    pub ak: Hash,
    pub d_root: Hash,
    pub path: sparse::Proof,
    pub dpk: Point33,
    pub dpk_path: Vec<Hash>,
}

/// A leaf of `allow_root` (key: owner) or `rules_root` (key: vkey) of `asset`.
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct StateOpening {
    pub asset: Hash,
    pub key: Hash,
    pub value: Hash,
    pub path: sparse::Proof,
}

/// Registry entries the leg reads, each opened once under the anchor's `registry_root`.
#[derive(Default, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct RegistryView {
    pub assets: Vec<AssetOpening>,
    pub members: Vec<MemberOpening>,
    pub allow: Vec<StateOpening>,
    pub rules: Vec<StateOpening>,
}

/// An owner address `ak ‖ nkh` (4.7).
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
)]
pub struct OwnerAddress {
    pub ak: Hash,
    pub nkh: Hash,
}

impl OwnerAddress {
    /// The member owner `H("zone/owner", ak ‖ nkh)` of this address.
    pub fn owner(&self, zh: &ZoneHasher) -> Hash {
        note::member_owner(zh, &self.ak, &self.nkh)
    }
}

#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub enum SpendKey {
    /// A note of the member owner `ak ‖ H(nk)`.
    Member {
        ak: Hash,
        nk: Hash,
    },
    /// The loan note of a repay or a claim; its key is the draw's salt.
    Joint,
    Voucher {
        secret: Hash,
    },
}

#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct Spend {
    pub record: [u8; NOTE],
    pub key: SpendKey,
    pub position: u64,
    pub path: Vec<Hash>,
}

#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub enum Recipient {
    Member(OwnerAddress),
    /// The loan note of a draw: owner addresses of `o_b` and `o_l`.
    Joint {
        borrower: OwnerAddress,
        lender: OwnerAddress,
    },
}

/// A note a leg creates, with the secrets of its ciphertext.
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct NewNote {
    pub note: Note,
    pub to: Recipient,
    /// `e` of the note ciphertext (4.9).
    pub ephemeral_secret: Hash,
    /// `K` of the note ciphertext (4.9).
    pub content_key: Hash,
    /// Bytes of a wrap with no recipient: random.
    pub filler: [[u8; WRAP]; 3],
}

/// What a commitment slot holds.
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub enum CreatedSlot {
    Note(NewNote),
    /// An unused slot's ciphertext: random bytes.
    Unused([u8; NOTE_CT]),
}

#[allow(clippy::large_enum_variant)]
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub enum CreditWitness {
    /// Owner addresses of `b_cash`, `l_cash`, `o_b`, `o_l`.
    Draw { owners: [OwnerAddress; 4] },
    /// A repay or a claim. `start` is the history leaf whose commitment range holds the loan
    /// note; it is the anchor leaf itself, or opens at `start_index` under the anchor's `prev_root`.
    Close {
        draw_salt: Hash,
        draw_terms: [u8; TERMS],
        owners: [OwnerAddress; 4],
        start: HistoryLeaf,
        start_index: u64,
        start_path: Vec<Hash>,
    },
}

/// `ak` of a member leg or `agent_key` of an agent leg, with its signature.
#[derive(Clone, Copy, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct LegSigner {
    pub key: Hash,
    pub signature: Sig,
}

#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct LegWitness {
    pub salt: Hash,
    pub terms: [u8; TERMS],
    pub index: u8,
    pub anchor_number: u64,
    pub anchor: HistoryLeaf,
    pub pseed: Hash,
    pub signer: Option<LegSigner>,
    pub registry: RegistryView,
    pub consumed: [Option<Spend>; SLOTS],
    pub created: [CreatedSlot; SLOTS],
    pub withdrawal: [u8; WITHDRAWAL],
    /// `e` of the leg ciphertext (4.9).
    pub leg_ephemeral_secret: Hash,
    /// `K` of the leg ciphertext (4.9).
    pub leg_content_key: Hash,
    /// The leg ciphertext of a padding leg: random bytes.
    pub padding_ct: [u8; LEG_CT],
    pub credit: Option<CreditWitness>,
    /// The partner zone of a cross-zone leg, whose other leg settles there; `None` for a leg
    /// of a match in this zone.
    pub partner: Option<ZoneId>,
}

/// The registry view, each opening checked against its root.
pub(crate) struct CheckedView<'a> {
    openings: &'a RegistryView,
}

impl<'a> CheckedView<'a> {
    pub(crate) fn check(
        cfg: &LegConfig,
        w: &'a RegistryView,
        root: &Hash,
        day: u64,
    ) -> Result<Self, Invalid> {
        let zh = &cfg.zh;
        let empty = sparse::empty_hashes(zh);
        for a in &w.assets {
            ensure(
                a.path
                    .root(zh, empty, &a.asset, &a.entry.leaf(zh, &a.asset))
                    == Some(*root),
                Invalid::AssetEntryPathMismatch,
            )?;
        }
        for m in &w.members {
            let key = member_key(zh, &m.ak);
            ensure(
                m.path.root(zh, empty, &key, &m.d_root) == Some(*root),
                Invalid::MemberEntryPathMismatch,
            )?;
            let i = day - u64::from(cfg.params.d0);
            ensure(
                lean::root_from_path(
                    zh,
                    &dleaf(zh, day as u32, &m.dpk),
                    i,
                    u64::from(cfg.params.days),
                    &m.dpk_path,
                ) == Some(m.d_root),
                Invalid::DayKeyPathMismatch,
            )?;
        }
        let v = Self { openings: w };
        for s in &w.allow {
            let e = v.asset(&s.asset)?;
            ensure(
                s.path.root(zh, empty, &s.key, &s.value) == Some(e.allow_root),
                Invalid::AllowLeafPathMismatch,
            )?;
        }
        for s in &w.rules {
            let e = v.asset(&s.asset)?;
            ensure(
                s.path.root(zh, empty, &s.key, &s.value) == Some(e.rules_root),
                Invalid::RuleLeafPathMismatch,
            )?;
        }
        Ok(v)
    }

    pub(crate) fn asset(&self, id: &Hash) -> Result<&'a AssetEntry, Invalid> {
        self.openings
            .assets
            .iter()
            .find(|a| &a.asset == id)
            .map(|a| &a.entry)
            .ok_or(Invalid::MissingAssetOpening)
    }

    /// `dpk(d)` of an enrolled member entry.
    pub(crate) fn dpk(&self, ak: &Hash) -> Result<Point33, Invalid> {
        self.openings
            .members
            .iter()
            .find(|m| &m.ak == ak)
            .map(|m| m.dpk)
            .ok_or(Invalid::MemberNotEnrolled)
    }

    pub(crate) fn allow(&self, asset: &Hash, owner: &Hash) -> Result<Hash, Invalid> {
        self.openings
            .allow
            .iter()
            .find(|s| &s.asset == asset && &s.key == owner)
            .map(|s| s.value)
            .ok_or(Invalid::MissingAllowOpening)
    }

    pub(crate) fn rule(&self, asset: &Hash, vkey: &Hash) -> Result<Hash, Invalid> {
        self.openings
            .rules
            .iter()
            .find(|s| &s.asset == asset && &s.key == vkey)
            .map(|s| s.value)
            .ok_or(Invalid::MissingRuleOpening)
    }
}

/// Whom a consumed slot's note or voucher belonged to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsumedFrom {
    Voucher,
    Member { ak: Hash, owner: Hash },
    Joint { owner: Hash },
}

/// What the leg consumed in one slot, after its checks against the tree.
pub(crate) struct Consumed {
    pub(crate) asset: Hash,
    pub(crate) amount: u128,
    pub(crate) from: ConsumedFrom,
}

impl Consumed {
    /// Owner of a note; `None` for a voucher.
    pub(crate) fn owner(&self) -> Option<Hash> {
        match self.from {
            ConsumedFrom::Voucher => None,
            ConsumedFrom::Member { owner, .. } | ConsumedFrom::Joint { owner } => {
                Some(owner)
            }
        }
    }

    pub(crate) fn is_joint(&self) -> bool {
        matches!(self.from, ConsumedFrom::Joint { .. })
    }
}

/// The notes a leg creates, and the first one for a joint owner: a draw's loan note.
pub(crate) struct CreatedNotes {
    pub(crate) notes: Vec<Note>,
    pub(crate) loan: Option<Note>,
}
