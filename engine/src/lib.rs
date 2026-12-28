//! Local, offline download queue. The host drives one owner and supplies blocks.
mod api;
mod disk;
#[cfg(test)]
mod permutations;
mod platform;
mod queue;
mod runtime;
mod store;
pub use api::*;
pub use disk::{numbered, validate_name};
pub use runtime::{Config, Engine};
