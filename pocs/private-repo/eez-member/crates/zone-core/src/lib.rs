//! Formats and checks of the EEZ zone (SPEC section 4), shared by the guests and the hosts.
//!
//! Layers, lowest first: `primitives`, `tree`, `crypto`, `model`, `rules`, `statement`. A
//! module uses only modules of its own layer or of lower layers.
#![no_std]
extern crate alloc;

pub mod crypto;
pub mod model;
pub mod primitives;
pub mod rules;
pub mod statement;
pub mod tree;

pub use primitives::{
    hash::{
        Hash,
        ZoneHasher,
    },
    invalid::Invalid,
};
pub use statement::{
    batch::apply,
    leg::{
        leg,
        signing_digest,
    },
};
