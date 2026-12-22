//! Ordinals integration primitives for `zinc-core`.
//!
//! Includes API clients, data types, error types, and PSBT protection helpers.

/// HTTP client helpers for ord server queries.
#[cfg(feature = "network")]
pub mod client;
/// Inscription envelope parsing with `ord`'s rules.
mod envelope;
/// Error types used by ordinals integrations.
pub mod error;
#[cfg(feature = "network")]
pub(crate) mod inscription_cache;
/// Sealed current-chain classification reconciliation shared by all hosts.
#[cfg(feature = "network")]
pub mod reconciliation;
#[cfg(feature = "network")]
pub(crate) mod rune_cache;
/// Runes protocol decoding and flow simulation.
pub mod runes;
/// Ordinal Shield analysis and audit helpers.
pub mod shield;
/// Core ordinals domain models and serialization helpers.
pub mod types;

#[cfg(feature = "network")]
pub use client::*;
pub use error::*;
#[cfg(feature = "network")]
pub use reconciliation::*;
pub use runes::*;
pub use shield::*;
pub use types::*;
