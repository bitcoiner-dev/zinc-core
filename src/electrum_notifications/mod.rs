//! Native wallet-change notifications. A notification requests fresh wallet
//! reads; it never supplies a balance, confirmation or signing receipt.

mod owner;
mod protocol;
mod scope;
mod websocket;

pub use crate::idle_refresh::{
    NotificationReconciliationCapture, NotificationReconciliationCheckpoint,
};
pub use owner::{
    NotificationEndpoint, NotificationOwner, NotificationReadToken, NotificationState,
    NotificationStatus, WatchRequest,
};
pub use protocol::NotificationFailure;
pub use scope::{ScopeError, WatchScope, MAX_WATCHED_SCRIPTS};
