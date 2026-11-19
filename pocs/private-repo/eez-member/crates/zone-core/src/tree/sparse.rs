//! Sparse Merkle tree of depth 256 with empty leaf `0^32`, for the nullifier tree, the
//! registry, `rules_root` and `allow_root` (SPEC 4.4, 4.6).
use crate::primitives::hash::{
    Hash,
    ZoneHasher,
};
use alloc::{
    collections::BTreeMap,
    vec::Vec,
};

pub const DEPTH: usize = 256;
pub const EMPTY_LEAF: Hash = [0u8; 32];

/// `empty[k]` is the root of an empty subtree of height `k`.
pub fn empty_hashes(zh: &ZoneHasher) -> &[Hash] {
    zh.empty()
}

/// Bit `d` of `key`, most significant first. Bit 0 chooses the child of the root.
/// SPEC 4.1 fixes this bit order.
fn bit(key: &Hash, d: usize) -> bool {
    key[d / 8] >> (7 - d % 8) & 1 == 1
}

/// A path with its empty siblings left out. Bit `k` of `present` is set when the
/// sibling at height `k` (0 = next to the leaf) is in `siblings`, lowest height first.
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct Proof {
    pub present: [u8; 32],
    pub siblings: Vec<Hash>,
}

impl Proof {
    /// Root that `value` under `key` reaches through this path.
    ///
    /// While the value so far is the root of an empty subtree and the sibling is empty,
    /// the parent is the next empty root, so no node is hashed: a path that opens an
    /// empty leaf costs one hash for each present sibling and each level above it.
    pub fn root(
        &self,
        zh: &ZoneHasher,
        empty: &[Hash],
        key: &Hash,
        value: &Hash,
    ) -> Option<Hash> {
        let mut cur = *value;
        let mut is_empty = *value == EMPTY_LEAF;
        let mut it = self.siblings.iter();
        let mut h = zh.nodes();
        for (k, e) in empty.iter().enumerate().take(DEPTH) {
            let present = self.present[k / 8] >> (k % 8) & 1 == 1;
            if is_empty && !present {
                continue;
            }
            if is_empty {
                cur = *e;
                is_empty = false;
            }
            let s = if present { it.next()? } else { e };
            cur = if bit(key, DEPTH - 1 - k) {
                h.node(s, &cur)
            } else {
                h.node(&cur, s)
            };
        }
        if is_empty {
            cur = empty[DEPTH];
        }
        it.next().is_none().then_some(cur)
    }
}

/// Host-side store: every non-empty node, keyed by height and the key prefix above it.
#[derive(Clone)]
pub struct Tree {
    zh: ZoneHasher,
    empty: Vec<Hash>,
    nodes: BTreeMap<(u16, Hash), Hash>,
}

fn prefix(key: &Hash, height: usize) -> Hash {
    let mut p = *key;
    for d in (DEPTH - height)..DEPTH {
        p[d / 8] &= !(1 << (7 - d % 8));
    }
    p
}

impl Tree {
    pub fn new(zh: ZoneHasher) -> Self {
        let empty = empty_hashes(&zh).to_vec();
        Self {
            zh,
            empty,
            nodes: BTreeMap::new(),
        }
    }

    pub fn empty_hashes(&self) -> &[Hash] {
        &self.empty
    }

    fn get(&self, height: usize, key: &Hash) -> Hash {
        self.nodes
            .get(&(height as u16, prefix(key, height)))
            .copied()
            .unwrap_or(self.empty[height])
    }

    pub fn root(&self) -> Hash {
        self.get(DEPTH, &[0u8; 32])
    }

    pub fn value(&self, key: &Hash) -> Hash {
        self.get(0, key)
    }

    fn sibling_key(key: &Hash, height: usize) -> Hash {
        let mut s = *key;
        let d = DEPTH - 1 - height;
        s[d / 8] ^= 1 << (7 - d % 8);
        s
    }

    pub fn prove(&self, key: &Hash) -> Proof {
        let mut present = [0u8; 32];
        let mut siblings = Vec::new();
        for k in 0..DEPTH {
            let s = self.get(k, &Self::sibling_key(key, k));
            if s != self.empty[k] {
                present[k / 8] |= 1 << (k % 8);
                siblings.push(s);
            }
        }
        Proof { present, siblings }
    }

    pub fn set(&mut self, key: &Hash, value: Hash) {
        let mut cur = value;
        for k in 0..=DEPTH {
            let slot = (k as u16, prefix(key, k));
            if cur == self.empty[k] {
                self.nodes.remove(&slot);
            } else {
                self.nodes.insert(slot, cur);
            }
            if k == DEPTH {
                break;
            }
            let s = self.get(k, &Self::sibling_key(key, k));
            cur = if bit(key, DEPTH - 1 - k) {
                self.zh.node(&s, &cur)
            } else {
                self.zh.node(&cur, &s)
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        primitives::hash::{
            Tag,
            zone_id,
        },
        tree::sparse,
    };

    fn zh() -> ZoneHasher {
        ZoneHasher::new(zone_id(31337, [7; 20]))
    }

    #[test]
    fn smt_set_prove_verify() {
        let zh = zh();
        let mut t = sparse::Tree::new(zh);
        let empty_root = t.root();
        let keys: alloc::vec::Vec<Hash> =
            (0..20u8).map(|i| zh.hash(Tag::Nf, &[&[i]])).collect();
        for (i, k) in keys.iter().enumerate() {
            // Non-membership before insert, membership after, against the live root.
            let p = t.prove(k);
            assert_eq!(
                p.root(&zh, t.empty_hashes(), k, &sparse::EMPTY_LEAF),
                Some(t.root())
            );
            let one = {
                let mut v = [0u8; 32];
                v[31] = 1;
                v
            };
            t.set(k, one);
            assert_eq!(
                p.root(&zh, t.empty_hashes(), k, &one),
                Some(t.root()),
                "update by the same path {i}"
            );
            assert_eq!(
                t.prove(k).root(&zh, t.empty_hashes(), k, &one),
                Some(t.root())
            );
        }
        for k in &keys {
            t.set(k, sparse::EMPTY_LEAF);
        }
        assert_eq!(
            t.root(),
            empty_root,
            "removing every key restores the empty root"
        );
    }
}
