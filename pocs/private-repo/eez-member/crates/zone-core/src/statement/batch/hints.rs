//! The zone state as the batch transition reads and writes it ([`Store`]), the hints the
//! host records at each read, and the guest backend that checks them ([`Replay`]).
use crate::{
    model::{
        state::{
            HistoryLeaf,
            zone_root,
        },
        update::{
            AssetEntry,
            member_key,
        },
    },
    primitives::{
        hash::{
            Hash,
            ZoneHasher,
        },
        invalid::{
            Invalid,
            ensure,
        },
    },
    tree::{
        lean,
        sparse,
    },
};
use alloc::vec::Vec;

/// Leaf of a spent nullifier (SPEC 4.4).
pub const SPENT: Hash = {
    let mut h = [0u8; 32];
    h[31] = 1;
    h
};

/// What a registry key holds.
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub enum RegistryEntry {
    Empty,
    Asset(AssetEntry),
    /// A member entry, with its `ak`, so that a prover cannot pass an asset entry off as one.
    Member(Hash),
}

/// The two trees under an asset entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetTree {
    /// `allow_root`, keyed by member owner.
    Allow,
    /// `rules_root`, keyed by vkey.
    Rules,
}

/// The zone state as the transition reads and writes it. Each read is a fact the guest
/// checks against a root, and fails with a hint fault ([`Invalid::is_hint_fault`]) when it
/// does not open. [`Store::checkpoint`] and [`Store::rollback`] bracket a match that may be
/// void, which leaves each root as it was.
pub trait Store {
    fn checkpoint(&mut self);
    fn rollback(&mut self);
    /// Inserts a nullifier; `Ok(false)` when it is already in the tree.
    fn insert_nullifier(&mut self, nf: &Hash) -> Result<bool, Invalid>;
    fn read_registry(&mut self, key: &Hash) -> Result<RegistryEntry, Invalid>;
    /// Writes the asset entry under `asset`, which the last registry read opened.
    fn set_asset(&mut self, asset: &Hash, entry: &AssetEntry);
    /// Writes the member entry of `ak`, whose key the last registry read opened.
    fn add_member(&mut self, ak: &Hash, d_root: &Hash);
    /// Sets `key` in `tree` of `asset`, whose root the entry holds now; returns the new root.
    fn set_asset_tree_leaf(
        &mut self,
        asset: &Hash,
        tree: AssetTree,
        root: &Hash,
        key: &Hash,
        value: &Hash,
    ) -> Result<Hash, Invalid>;
    fn append_commitment(&mut self, leaf: &Hash);
    /// History leaf `index`, which is below the leaf count at the start of the batch.
    fn history_leaf(&mut self, index: u64) -> Result<HistoryLeaf, Invalid>;
    fn nf_root(&self) -> Hash;
    fn cm_root(&self) -> Hash;
    fn cm_size(&self) -> u64;
    fn registry_root(&self) -> Hash;
    fn history_root(&self) -> Hash;
    fn history_count(&self) -> u64;
    /// Appends the batch's own leaf.
    fn append_history_leaf(&mut self, leaf: &HistoryLeaf);
}

/// A sparse Merkle path with the leaf value it opens under the current root.
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct Path {
    pub value: Hash,
    pub proof: sparse::Proof,
}

/// One hint the host records and the guest consumes, in transition order.
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub enum Hint {
    /// A nullifier or asset tree path.
    Path(Path),
    /// A registry read. The write that follows it, if any, reuses its path.
    Registry {
        entry: RegistryEntry,
        path: Path,
    },
    History {
        leaf: HistoryLeaf,
        path: Vec<Hash>,
    },
}

/// The registry key the last read opened, and its path, which the write after it reuses.
struct RegistryRead {
    key: Hash,
    proof: sparse::Proof,
}

/// The roots a void match restores.
struct Checkpoint {
    nf_root: Hash,
    cm: lean::Frontier,
}

/// The guest backend: roots, frontiers and a tape of hints, each checked when used.
pub struct Replay<'a, I: Iterator<Item = Hint>> {
    zh: &'a ZoneHasher,
    empty: Vec<Hash>,
    tape: I,
    nf_root: Hash,
    registry_root: Hash,
    cm: lean::Frontier,
    history: lean::Frontier,
    /// The history root and count at the start of the batch; history reads open under them.
    history_start_root: Hash,
    history_start_count: u64,
    last_registry_read: Option<RegistryRead>,
    checkpoint: Option<Checkpoint>,
}

impl<'a, I: Iterator<Item = Hint>> Replay<'a, I> {
    /// Opens the zone root before the batch to `nf_root` and the history frontier. The
    /// commitment frontier and registry root are checked in step 1 against the leaf at
    /// `count − 1`.
    pub fn open(
        zh: &'a ZoneHasher,
        pre_root: &Hash,
        nf_root: Hash,
        history: lean::Frontier,
        cm: lean::Frontier,
        registry_root: Hash,
        tape: I,
    ) -> Option<Self> {
        let hroot = history.root(zh);
        if !history.is_well_formed()
            || !cm.is_well_formed()
            || zone_root(zh, &nf_root, &hroot, history.size) != *pre_root
        {
            return None;
        }
        Some(Self {
            zh,
            empty: sparse::empty_hashes(zh).to_vec(),
            tape,
            nf_root,
            registry_root,
            cm,
            history_start_root: hroot,
            history_start_count: history.size,
            history,
            last_registry_read: None,
            checkpoint: None,
        })
    }

    /// Checks that `p` opens `value` at `key` under `root`.
    fn check_opens(
        &self,
        p: &sparse::Proof,
        root: &Hash,
        key: &Hash,
        value: &Hash,
    ) -> Result<(), Invalid> {
        ensure(
            p.root(self.zh, &self.empty, key, value).as_ref() == Some(root),
            Invalid::HintPathMismatch,
        )
    }

    /// The next hint, a path that opens at `key` under `root`.
    fn next_path(&mut self, root: &Hash, key: &Hash) -> Result<Path, Invalid> {
        let Some(Hint::Path(p)) = self.tape.next() else {
            return Err(Invalid::UnexpectedHint);
        };
        self.check_opens(&p.proof, root, key, &p.value)?;
        Ok(p)
    }

    fn write_registry(&mut self, key: &Hash, leaf: &Hash) {
        let read = self
            .last_registry_read
            .take()
            .expect("`update` writes a registry key only after it reads it");
        assert_eq!(&read.key, key, "`update` writes the registry key it read");
        self.registry_root = read
            .proof
            .root(self.zh, &self.empty, key, leaf)
            .expect("the path opened under the registry root, so its siblings fit it");
    }
}

impl<I: Iterator<Item = Hint>> Store for Replay<'_, I> {
    fn checkpoint(&mut self) {
        self.checkpoint = Some(Checkpoint {
            nf_root: self.nf_root,
            cm: self.cm.clone(),
        });
    }
    fn rollback(&mut self) {
        let c = self
            .checkpoint
            .take()
            .expect("`settle` rolls back only after its checkpoint");
        (self.nf_root, self.cm) = (c.nf_root, c.cm);
    }
    fn insert_nullifier(&mut self, nf: &Hash) -> Result<bool, Invalid> {
        let root = self.nf_root;
        let p = self.next_path(&root, nf)?;
        match p.value {
            SPENT => Ok(false),
            sparse::EMPTY_LEAF => {
                self.nf_root = p.proof.root(self.zh, &self.empty, nf, &SPENT).expect(
                    "the path opened under the nullifier root, so its siblings fit it",
                );
                Ok(true)
            }
            _ => Err(Invalid::NullifierHintMismatch),
        }
    }
    fn read_registry(&mut self, key: &Hash) -> Result<RegistryEntry, Invalid> {
        let Some(Hint::Registry { entry, path }) = self.tape.next() else {
            return Err(Invalid::UnexpectedHint);
        };
        let entry_is_leaf = match &entry {
            RegistryEntry::Empty => path.value == sparse::EMPTY_LEAF,
            RegistryEntry::Asset(a) => path.value == a.leaf(self.zh, key),
            RegistryEntry::Member(ak) => {
                member_key(self.zh, ak) == *key && path.value != sparse::EMPTY_LEAF
            }
        };
        ensure(entry_is_leaf, Invalid::RegistryHintMismatch)?;
        self.check_opens(&path.proof, &self.registry_root, key, &path.value)?;
        self.last_registry_read = Some(RegistryRead {
            key: *key,
            proof: path.proof,
        });
        Ok(entry)
    }
    fn set_asset(&mut self, asset: &Hash, entry: &AssetEntry) {
        self.write_registry(asset, &entry.leaf(self.zh, asset));
    }
    fn add_member(&mut self, ak: &Hash, d_root: &Hash) {
        self.write_registry(&member_key(self.zh, ak), d_root);
    }
    fn set_asset_tree_leaf(
        &mut self,
        _asset: &Hash,
        _tree: AssetTree,
        root: &Hash,
        key: &Hash,
        value: &Hash,
    ) -> Result<Hash, Invalid> {
        let p = self.next_path(root, key)?;
        Ok(p.proof
            .root(self.zh, &self.empty, key, value)
            .expect("the path opened under the tree's root, so its siblings fit it"))
    }
    fn append_commitment(&mut self, leaf: &Hash) {
        self.cm.append(self.zh, *leaf);
    }
    fn history_leaf(&mut self, index: u64) -> Result<HistoryLeaf, Invalid> {
        let Some(Hint::History { leaf, path }) = self.tape.next() else {
            return Err(Invalid::UnexpectedHint);
        };
        // `root_from_path` also rejects an index at or above the count.
        ensure(
            lean::root_from_path(
                self.zh,
                &leaf.hash(self.zh),
                index,
                self.history_start_count,
                &path,
            ) == Some(self.history_start_root),
            Invalid::HintPathMismatch,
        )?;
        Ok(leaf)
    }
    fn nf_root(&self) -> Hash {
        self.nf_root
    }
    fn cm_root(&self) -> Hash {
        self.cm.root(self.zh)
    }
    fn cm_size(&self) -> u64 {
        self.cm.size
    }
    fn registry_root(&self) -> Hash {
        self.registry_root
    }
    fn history_root(&self) -> Hash {
        self.history.root(self.zh)
    }
    fn history_count(&self) -> u64 {
        self.history.size
    }
    fn append_history_leaf(&mut self, leaf: &HistoryLeaf) {
        self.history.append(self.zh, leaf.hash(self.zh));
    }
}
