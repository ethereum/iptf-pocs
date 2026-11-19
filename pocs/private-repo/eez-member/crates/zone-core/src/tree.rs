//! The zone's two tree shapes, both with node `H("zone/node", left ‖ right)`.
//!
//! - `lean`: binary lean incremental Merkle tree, for the append-only trees (commitment,
//!   history) and the day-key tree `D`. A node with no right sibling moves up unchanged.
//!   SPEC 4.1 defines it.
//! - `sparse`: sparse Merkle tree of depth 256 with empty leaf `0^32`, for the nullifier tree,
//!   the registry, `rules_root` and `allow_root` (SPEC 4.4, 4.6).
pub mod lean;
pub mod sparse;
