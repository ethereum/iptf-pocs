//! Binary lean incremental Merkle tree, for the append-only trees (commitment, history) and
//! the day-key tree `D`. A node with no right sibling moves up unchanged. SPEC 4.1 defines it.
use crate::primitives::hash::{
    Hash,
    ZoneHasher,
};
use alloc::vec::Vec;

/// Root of an empty tree. A tree with leaves never has this root.
pub const EMPTY_ROOT: Hash = [0u8; 32];

/// Number of nodes at `level` of a tree of `size` leaves.
fn level_len(size: u64, level: u32) -> u64 {
    size.div_ceil(1u64 << level)
}

/// Siblings a path has, from the leaf up. Fixed by `(index, size)` alone.
pub fn path_shape(index: u64, size: u64) -> impl Iterator<Item = bool> {
    // `true`: the sibling is on the left.
    (0u32..)
        .take_while(move |&l| level_len(size, l) > 1)
        .filter_map(move |l| {
            let p = index >> l;
            if p & 1 == 1 {
                Some(true)
            } else if p + 1 < level_len(size, l) {
                Some(false)
            } else {
                None
            }
        })
}

/// Root that `leaf` at `index` reaches through `siblings` in a tree of `size` leaves.
/// `None` when the number of siblings is not the one `(index, size)` fixes.
pub fn root_from_path(
    zh: &ZoneHasher,
    leaf: &Hash,
    index: u64,
    size: u64,
    siblings: &[Hash],
) -> Option<Hash> {
    if index >= size {
        return None;
    }
    let mut cur = *leaf;
    let mut it = siblings.iter();
    let mut h = zh.nodes();
    for left in path_shape(index, size) {
        let s = it.next()?;
        cur = if left {
            h.node(s, &cur)
        } else {
            h.node(&cur, s)
        };
    }
    it.next().is_none().then_some(cur)
}

/// The right edge of a tree: the roots of its perfect subtrees, one for each set bit of
/// `size`, largest first. It opens under the root with the leaf count (SPEC 5.3).
#[derive(
    Clone, Debug, Default, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize,
)]
pub struct Frontier {
    pub size: u64,
    pub nodes: Vec<Hash>,
}

impl Frontier {
    pub fn root(&self, zh: &ZoneHasher) -> Hash {
        let mut it = self.nodes.iter().rev();
        let Some(mut acc) = it.next().copied() else {
            return EMPTY_ROOT;
        };
        for n in it {
            acc = zh.node(n, &acc);
        }
        acc
    }

    /// Well formed: one node for each set bit of `size`.
    pub fn is_well_formed(&self) -> bool {
        self.nodes.len() == self.size.count_ones() as usize
    }

    pub fn append(&mut self, zh: &ZoneHasher, leaf: Hash) {
        let mut carry = leaf;
        let mut level = 0;
        while self.size >> level & 1 == 1 {
            let left = self.nodes.pop().expect("one node for each set bit");
            carry = zh.node(&left, &carry);
            level += 1;
        }
        self.nodes.push(carry);
        self.size += 1;
    }
}

/// Root of a tree over `leaves`.
pub fn root(zh: &ZoneHasher, leaves: &[Hash]) -> Hash {
    let mut f = Frontier::default();
    for l in leaves {
        f.append(zh, *l);
    }
    f.root(zh)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        primitives::hash::zone_id,
        tree::lean,
    };

    fn zh() -> ZoneHasher {
        ZoneHasher::new(zone_id(31337, [7; 20]))
    }

    fn leaf(i: u64) -> Hash {
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&i.to_be_bytes());
        h[31] = 0xaa;
        h
    }

    /// rotortree hasher with the zone's node hash.
    #[derive(Clone)]
    struct Rt(ZoneHasher);
    struct RtState(alloc::vec::Vec<u8>);
    impl rotortree::HashState for RtState {
        fn update(&mut self, d: &[u8]) {
            self.0.extend_from_slice(d);
        }
        fn finalize(self) -> Hash {
            unreachable!("only hash_children is used")
        }
    }
    impl rotortree::Hasher for Rt {
        type State = RtState;
        fn new_state(&self) -> RtState {
            RtState(alloc::vec::Vec::new())
        }
        fn hash_children(&self, c: &[Hash]) -> Hash {
            assert_eq!(c.len(), 2);
            self.0.node(&c[0], &c[1])
        }
    }

    #[test]
    fn lean_matches_rotortree() {
        let zh = zh();
        for size in 1..=67u64 {
            let leaves: alloc::vec::Vec<_> = (0..size).map(leaf).collect();
            let mut rt = rotortree::LeanIMT::<Rt, 2, 32>::new(Rt(zh));
            let rt_root = rt.insert_many(&leaves).unwrap();
            assert_eq!(lean::root(&zh, &leaves), rt_root, "root, size {size}");
            let snap = rt.snapshot();
            for i in 0..size {
                let p = snap.generate_proof(i).unwrap();
                let sibs: alloc::vec::Vec<Hash> = p.levels[..p.level_count]
                    .iter()
                    .filter(|l| l.sibling_count == 1)
                    .map(|l| l.siblings[0])
                    .collect();
                assert_eq!(
                    lean::root_from_path(&zh, &leaf(i), i, size, &sibs),
                    Some(rt_root),
                    "path {i}/{size}"
                );
            }
        }
    }

    #[test]
    fn lean_full_tree_is_plain_binary_tree() {
        // D has 2^14 leaves; with a power of two the lean tree is the plain binary tree.
        let zh = zh();
        let leaves: alloc::vec::Vec<_> = (0..16).map(leaf).collect();
        let mut level = leaves.clone();
        while level.len() > 1 {
            level = level.chunks(2).map(|c| zh.node(&c[0], &c[1])).collect();
        }
        assert_eq!(lean::root(&zh, &leaves), level[0]);
    }

    #[test]
    fn lean_rejects_internal_node_as_leaf() {
        // rotortree's NaryProof::verify takes sibling_count from the proof; ours does not.
        let zh = zh();
        let leaves: alloc::vec::Vec<_> = (0..4).map(leaf).collect();
        let root = lean::root(&zh, &leaves);
        let inner = zh.node(&leaves[0], &leaves[1]);
        let right = zh.node(&leaves[2], &leaves[3]);
        assert_eq!(
            zh.node(&inner, &right),
            root,
            "the forged path would reach the root"
        );
        assert_eq!(lean::root_from_path(&zh, &inner, 0, 4, &[right]), None);
    }

    #[test]
    fn frontier_append_matches_rebuild() {
        let zh = zh();
        let mut f = lean::Frontier::default();
        let mut leaves = alloc::vec::Vec::new();
        assert_eq!(f.root(&zh), lean::EMPTY_ROOT);
        for i in 0..40 {
            f.append(&zh, leaf(i));
            leaves.push(leaf(i));
            assert!(f.is_well_formed());
            assert_eq!(f.root(&zh), lean::root(&zh, &leaves));
        }
    }
}
