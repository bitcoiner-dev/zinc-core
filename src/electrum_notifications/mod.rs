//! Native wallet-change notifications. A notification requests fresh wallet
//! reads; it never supplies a balance, confirmation or signing receipt.

mod scope;

pub use scope::{ScopeError, WatchScope, MAX_WATCHED_SCRIPTS};
