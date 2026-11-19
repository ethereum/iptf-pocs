//! The demo host: anvil, the parties of SPEC 2.3, the provers and the demo scenario.
pub mod adapters;
pub mod chain;
mod error;
pub mod follow;
pub mod legs;
pub mod prove;
pub mod roles;
pub mod scenario;
pub mod zone;

pub use error::{
    Error,
    Result,
};
