pub mod balance;
pub mod bip_vectors;
pub mod bitcoin_transfer;
pub mod builder_depth;
pub mod builder_planning;
pub mod companion_routine;
pub mod constructed_transaction_intent;
pub mod discovery_scan;
pub mod dual_send_signing;
pub mod external_signing;
pub mod external_signing_capabilities;
pub mod fractional_fees;
// Golden-file PSBT tests read/write fixture files, so they are native-only.
#[cfg(not(target_arch = "wasm32"))]
pub mod golden_psbt;
pub mod history;
pub mod layout_spec;
pub mod listing;
pub mod listing_nostr;
pub mod listing_relay;
pub mod offer;
pub mod offer_accept;
pub mod offer_create;
pub mod offer_nostr;
pub mod offer_relay;
pub mod ordinal_shield;
pub mod persistence_scope;
pub mod policy_refusals;
pub mod prevout_authentication;
pub mod profiles;
pub mod purchase_review_path;
pub mod rune_transfer;
pub mod secret_lifetimes;
pub mod sign_intent;
pub mod signing;
pub mod utxo_list;
pub mod vault_keystore;
pub mod wasm_wallet_state;
pub mod watch_and_xpub;

pub mod index_account_scope;

pub mod batch_reveal;
pub mod scoped_signing;
pub mod v3_funding;

#[cfg(not(target_arch = "wasm32"))]
mod supplied_parent_review;

pub mod rune_display;
