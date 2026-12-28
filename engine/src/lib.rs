//! Host-driven transfer queue and optional synchronous HTTP adapter.
mod api;
mod disk;
#[cfg(feature = "http")]
pub mod http;
#[cfg(test)]
mod permutations;
mod platform;
mod queue;
mod runtime;
mod store;
pub use api::*;
pub use disk::{numbered, validate_name};
pub use runtime::{Config, Engine};
