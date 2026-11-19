//! Host-side zone state: the trees a party keeps, with a snapshot at each history leaf so that
//! legs can prove against any anchor in the validity window.
use std::collections::BTreeMap;
use zone_core::{
    Hash,
    Invalid,
    ZoneHasher,
    crypto::daykey::Point33,
    model::{
        config::SECONDS_PER_DAY,
        state::{
            HistoryLeaf,
            zone_root,
        },
        update::{
            AssetEntry,
            member_key,
        },
    },
    statement::{
        batch::hints::{
            AssetTree,
            Hint,
            Path,
            RegistryEntry,
            SPENT,
            Store,
        },
        leg::witness::{
            AssetOpening,
            MemberOpening,
            RegistryView,
            StateOpening,
        },
    },
    tree::{
        lean,
        sparse,
    },
};

#[derive(Clone)]
pub struct AssetState {
    pub entry: AssetEntry,
    pub allow: sparse::Tree,
    pub rules: sparse::Tree,
}

/// The registry: its tree and, for each asset, the trees under `allow_root` and `rules_root`.
#[derive(Clone)]
pub struct Registry {
    pub tree: sparse::Tree,
    pub assets: BTreeMap<Hash, AssetState>,
    /// `ak` → `D` of each member entry.
    pub members: BTreeMap<Hash, Hash>,
}

impl Registry {
    pub fn new(zh: &ZoneHasher) -> Self {
        Self {
            tree: sparse::Tree::new(*zh),
            assets: BTreeMap::new(),
            members: BTreeMap::new(),
        }
    }

    pub fn root(&self) -> Hash {
        self.tree.root()
    }

    /// What `key` holds, as the batch transition reads it.
    pub fn entry(&self, zh: &ZoneHasher, key: &Hash) -> RegistryEntry {
        if let Some(a) = self.assets.get(key) {
            return RegistryEntry::Asset(a.entry);
        }
        match self.members.keys().find(|ak| member_key(zh, ak) == *key) {
            Some(ak) => RegistryEntry::Member(*ak),
            None => RegistryEntry::Empty,
        }
    }
}

/// The registry entries and leaves a leg reads; duplicates are opened once.
#[derive(Clone, Debug, Default)]
pub struct RegistryReads {
    pub assets: Vec<Hash>,
    pub members: Vec<Hash>,
    /// `(asset, owner)` leaves of `allow_root`.
    pub allow: Vec<(Hash, Hash)>,
    /// `(asset, vkey)` leaves of `rules_root`.
    pub rules: Vec<(Hash, Hash)>,
}

/// The state a party rebuilds (SPEC 5.6), with the registry as it stood after each history
/// leaf. The commitment tree is its leaf list and frontier; a path at an anchor is computed
/// over the first `cm_end` leaves of that anchor.
#[derive(Clone)]
pub struct Ledger {
    pub zh: ZoneHasher,
    pub registry: Registry,
    pub cm_leaves: Vec<Hash>,
    pub cm_frontier: lean::Frontier,
    pub nullifiers: sparse::Tree,
    pub history: Vec<HistoryLeaf>,
    pub history_frontier: lean::Frontier,
    /// The registry as it stood after each history leaf.
    snapshots: Vec<Registry>,
}

impl Ledger {
    pub fn new(zh: ZoneHasher) -> Self {
        Self {
            registry: Registry::new(&zh),
            cm_leaves: Vec::new(),
            cm_frontier: lean::Frontier::default(),
            nullifiers: sparse::Tree::new(zh),
            history: Vec::new(),
            history_frontier: lean::Frontier::default(),
            snapshots: Vec::new(),
            zh,
        }
    }

    pub fn cm_size(&self) -> u64 {
        self.cm_frontier.size
    }

    pub fn cm_root(&self) -> Hash {
        self.cm_frontier.root(&self.zh)
    }

    pub fn history_root(&self) -> Hash {
        self.history_frontier.root(&self.zh)
    }

    pub fn zone_root(&self) -> Hash {
        zone_root(
            &self.zh,
            &self.nullifiers.root(),
            &self.history_root(),
            self.history.len() as u64,
        )
    }

    /// Path of commitment `position` in the tree as it stood at anchor `number`.
    pub fn cm_path(&self, number: u64, position: u64) -> Vec<Hash> {
        let end = self.history[number as usize].cm_end as usize;
        lean_path(&self.zh, &self.cm_leaves[..end], position)
    }

    /// Path of history leaf `index` under the root of the first `size` leaves.
    pub fn history_path(&self, index: u64, size: u64) -> Vec<Hash> {
        let leaves: Vec<Hash> = self.history[..size as usize]
            .iter()
            .map(|l| l.hash(&self.zh))
            .collect();
        lean_path(&self.zh, &leaves, index)
    }

    pub fn registry_at(&self, number: u64) -> &Registry {
        &self.snapshots[number as usize]
    }

    /// The registry openings `reads` names, for a leg anchored at `number`; `None` when the
    /// anchor is past the head, or an asset, a member or its day key is absent at it.
    pub fn view(
        &self,
        dpk_lists: &BTreeMap<Hash, Vec<Point33>>,
        number: u64,
        reads: &RegistryReads,
        d0: u32,
    ) -> Option<RegistryView> {
        let RegistryReads {
            assets,
            members,
            allow,
            rules,
        } = reads;
        let reg = self.snapshots.get(usize::try_from(number).ok()?)?;
        let day = self.history.get(number as usize)?.batch_time / SECONDS_PER_DAY;
        let mut v = RegistryView::default();
        for a in dedup(assets) {
            v.assets.push(AssetOpening {
                asset: a,
                entry: reg.assets.get(&a)?.entry,
                path: reg.tree.prove(&a),
            });
        }
        for ak in dedup(members) {
            let dpks = dpk_lists.get(&ak)?;
            let i = usize::try_from(day.checked_sub(u64::from(d0))?).ok()?;
            let leaves: Vec<Hash> = dpks
                .iter()
                .enumerate()
                .map(|(k, p)| {
                    zone_core::crypto::daykey::dleaf(&self.zh, d0 + k as u32, p)
                })
                .collect();
            v.members.push(MemberOpening {
                ak,
                d_root: *reg.members.get(&ak)?,
                path: reg.tree.prove(&member_key(&self.zh, &ak)),
                dpk: *dpks.get(i)?,
                dpk_path: lean_path(&self.zh, &leaves, i as u64),
            });
        }
        for (a, o) in dedup(allow) {
            let t = &reg.assets.get(&a)?.allow;
            v.allow.push(StateOpening {
                asset: a,
                key: o,
                value: t.value(&o),
                path: t.prove(&o),
            });
        }
        for (a, k) in dedup(rules) {
            let t = &reg.assets.get(&a)?.rules;
            v.rules.push(StateOpening {
                asset: a,
                key: k,
                value: t.value(&k),
                path: t.prove(&k),
            });
        }
        Some(v)
    }
}

fn dedup<T: Ord + Clone>(xs: &[T]) -> Vec<T> {
    let mut v = xs.to_vec();
    v.sort();
    v.dedup();
    v
}

/// Siblings of leaf `index` of a lean tree over `leaves`, from the leaf up.
pub fn lean_path(zh: &ZoneHasher, leaves: &[Hash], index: u64) -> Vec<Hash> {
    let mut level = leaves.to_vec();
    let mut i = index as usize;
    let mut out = Vec::new();
    while level.len() > 1 {
        if i % 2 == 1 {
            out.push(level[i - 1]);
        } else if i + 1 < level.len() {
            out.push(level[i + 1]);
        }
        level = level
            .chunks(2)
            .map(|c| {
                if c.len() == 2 {
                    zh.node(&c[0], &c[1])
                } else {
                    c[0]
                }
            })
            .collect();
        i /= 2;
    }
    out
}

/// The host backend of the batch transition: applies each step to the ledger and records
/// the hint the guest needs for it. Its reads never fail.
pub struct Record<'a> {
    pub ledger: &'a mut Ledger,
    pub tape: Vec<Hint>,
    /// Nullifiers inserted since the checkpoint.
    undo: Option<Vec<Hash>>,
}

impl<'a> Record<'a> {
    pub fn new(ledger: &'a mut Ledger) -> Self {
        Self {
            ledger,
            tape: Vec::new(),
            undo: None,
        }
    }

    fn path(t: &sparse::Tree, key: &Hash) -> Path {
        Path {
            value: t.value(key),
            proof: t.prove(key),
        }
    }
}

impl Store for Record<'_> {
    fn checkpoint(&mut self) {
        self.undo = Some(Vec::new());
    }
    fn rollback(&mut self) {
        let undo = self
            .undo
            .take()
            .expect("`settle` rolls back only after its checkpoint");
        for nf in undo {
            self.ledger.nullifiers.set(&nf, sparse::EMPTY_LEAF);
        }
    }
    fn insert_nullifier(&mut self, nf: &Hash) -> Result<bool, Invalid> {
        let p = Self::path(&self.ledger.nullifiers, nf);
        let fresh = p.value == sparse::EMPTY_LEAF;
        self.tape.push(Hint::Path(p));
        if fresh {
            self.ledger.nullifiers.set(nf, SPENT);
            if let Some(u) = &mut self.undo {
                u.push(*nf);
            }
        }
        Ok(fresh)
    }
    fn read_registry(&mut self, key: &Hash) -> Result<RegistryEntry, Invalid> {
        let r = &self.ledger.registry;
        let entry = r.entry(&self.ledger.zh, key);
        self.tape.push(Hint::Registry {
            entry: entry.clone(),
            path: Self::path(&r.tree, key),
        });
        Ok(entry)
    }
    fn set_asset(&mut self, asset: &Hash, entry: &AssetEntry) {
        let zh = self.ledger.zh;
        let r = &mut self.ledger.registry;
        let st = r.assets.entry(*asset).or_insert_with(|| AssetState {
            entry: *entry,
            allow: sparse::Tree::new(zh),
            rules: sparse::Tree::new(zh),
        });
        st.entry = *entry;
        r.tree.set(asset, entry.leaf(&zh, asset));
    }
    fn add_member(&mut self, ak: &Hash, d_root: &Hash) {
        let r = &mut self.ledger.registry;
        r.members.insert(*ak, *d_root);
        r.tree.set(&member_key(&self.ledger.zh, ak), *d_root);
    }
    fn set_asset_tree_leaf(
        &mut self,
        asset: &Hash,
        tree: AssetTree,
        root: &Hash,
        key: &Hash,
        value: &Hash,
    ) -> Result<Hash, Invalid> {
        let a =
            self.ledger.registry.assets.get_mut(asset).expect(
                "`update` sets an asset tree leaf only under an asset entry it read",
            );
        let t = match tree {
            AssetTree::Allow => &mut a.allow,
            AssetTree::Rules => &mut a.rules,
        };
        debug_assert_eq!(t.root(), *root);
        self.tape.push(Hint::Path(Self::path(t, key)));
        t.set(key, *value);
        Ok(t.root())
    }
    fn append_commitment(&mut self, leaf: &Hash) {
        self.ledger.cm_leaves.push(*leaf);
        self.ledger.cm_frontier.append(&self.ledger.zh, *leaf);
    }
    fn history_leaf(&mut self, index: u64) -> Result<HistoryLeaf, Invalid> {
        let leaf = self.ledger.history[index as usize];
        self.tape.push(Hint::History {
            leaf,
            path: self
                .ledger
                .history_path(index, self.ledger.history.len() as u64),
        });
        Ok(leaf)
    }
    fn nf_root(&self) -> Hash {
        self.ledger.nullifiers.root()
    }
    fn cm_root(&self) -> Hash {
        self.ledger.cm_root()
    }
    fn cm_size(&self) -> u64 {
        self.ledger.cm_size()
    }
    fn registry_root(&self) -> Hash {
        self.ledger.registry.root()
    }
    fn history_root(&self) -> Hash {
        self.ledger.history_root()
    }
    fn history_count(&self) -> u64 {
        self.ledger.history.len() as u64
    }
    fn append_history_leaf(&mut self, leaf: &HistoryLeaf) {
        let l = &mut *self.ledger;
        l.history_frontier.append(&l.zh, leaf.hash(&l.zh));
        l.history.push(*leaf);
        l.snapshots.push(l.registry.clone());
    }
}
