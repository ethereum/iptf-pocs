//! History leaf, batch data hash and zone root (SPEC 4.4).
use crate::primitives::hash::{
    Hash,
    Tag,
    ZoneHasher,
};

#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
)]
pub struct HistoryLeaf {
    /// `t`.
    pub batch_time: u64,
    /// `z`.
    pub zone_time: u64,
    pub cm_root: Hash,
    pub cm_start: u64,
    pub cm_end: u64,
    pub registry_root: Hash,
    pub data_hash: Hash,
    pub prev_root: Hash,
}

impl HistoryLeaf {
    /// `hleaf = H("zone/history", u64(t) ‖ u64(z) ‖ cm_root ‖ u64(cm_start) ‖ u64(cm_end) ‖ registry_root ‖ data_hash ‖ prev_root)`.
    pub fn hash(&self, zh: &ZoneHasher) -> Hash {
        zh.hash(
            Tag::History,
            &[
                &self.batch_time.to_be_bytes(),
                &self.zone_time.to_be_bytes(),
                &self.cm_root,
                &self.cm_start.to_be_bytes(),
                &self.cm_end.to_be_bytes(),
                &self.registry_root,
                &self.data_hash,
                &self.prev_root,
            ],
        )
    }
}

/// `data_hash = H("zone/data", u16(u) ‖ updates ‖ u16(m) ‖ legs)`. `updates` holds the
/// encoded updates and `legs` the leg data of each match, leg 0 before leg 1. A batch with
/// cross-zone halves appends `u16(x) ‖ halves`, each half its leg's journal; a batch without
/// any hashes as before.
pub fn data_hash<'a>(
    zh: &ZoneHasher,
    updates: impl ExactSizeIterator<Item = &'a [u8]>,
    matches: impl ExactSizeIterator<Item = [&'a [u8]; 2]>,
    halves: impl ExactSizeIterator<Item = &'a [u8]>,
) -> Hash {
    let mut s = zh.begin(Tag::Data);
    s.update((updates.len() as u16).to_be_bytes());
    updates.for_each(|u| s.update(u));
    s.update((matches.len() as u16).to_be_bytes());
    for [a, b] in matches {
        s.update(a);
        s.update(b);
    }
    if halves.len() > 0 {
        s.update((halves.len() as u16).to_be_bytes());
        halves.for_each(|h| s.update(h));
    }
    s.finalize()
}

/// The `data_hash` of a batch that applies due inbox entries and nothing else.
pub fn empty_data_hash(zh: &ZoneHasher) -> Hash {
    zh.hash(Tag::Data, &[&[0u8; 4]])
}

/// `zone_root = H("zone/root", nf_root ‖ history_root ‖ u64(count))`.
pub fn zone_root(
    zh: &ZoneHasher,
    nf_root: &Hash,
    history_root: &Hash,
    count: u64,
) -> Hash {
    zh.hash(Tag::Root, &[nf_root, history_root, &count.to_be_bytes()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::hash::zone_id;

    #[test]
    fn empty_batch_data_hash_is_the_constant() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        assert_eq!(
            data_hash(
                &zh,
                core::iter::empty(),
                core::iter::empty(),
                core::iter::empty()
            ),
            empty_data_hash(&zh)
        );
    }
}
