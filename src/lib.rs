//! Zinc Core - Bitcoin, Ordinals, and Runes wallet engine.
//!
//! `zinc-core` provides reusable wallet primitives for native Rust hosts (and
//! powers the workspace's `zinc-core-wasm` adapter): mnemonic handling,
//! descriptor-backed account management, sync helpers, fail-closed transaction
//! review and signing, hardware-signer capability negotiation, and Ordinal
//! Shield PSBT analysis.
//!
//! ## Core modules
//!
//! - [`wallet`] — wallet construction (`WalletBuilder`), accounts, sync, and transaction builders.
//! - [`keys`] — isolated BIP-39 mnemonic, seed, descriptor, and ephemeral signer boundary.
//! - [`ordinals`] — Ordinals/Runes models, HTTP client, Runestone simulation, and [`ordinals::shield`].
//! - [`review`] — sealed PSBT review engine for external requests (including unconfirmed ancestry).
//! - [`signing`] — fail-closed PSBT signing, external/hardware verification, and message signing.
//! - [`external_signing`] — vendor-neutral hardware-signer capability negotiation.
//! - [`message_signing`] — BIP-322 simple, full, and Proof-of-Funds verification and signing.
//! - [`cpfp`] — authenticated provenance for clean pending CPFP outputs.
//! - [`unconfirmed_change`] — scoped, one-shot authorizations for proven-clean unconfirmed wallet change.
//! - `vault` (feature `vault`) — version-3 AES-GCM / Argon2 wallet and secret encryption.
//! - `sign_intent` (feature `sign-intent`) — opt-in Linked-Agents pairing and sign-intent primitives.
//!
//! ## Feature flags
//!
//! - `network` *(default)* — async Esplora/Ord HTTP sync clients and online review resolvers.
//! - `vault` *(default)* — version-3 wallet/secret encryption and password verifiers.
//! - `electrum-notifications` — native read-only Electrum TLS notification observer.
//! - `sign-intent` — opt-in Linked-Agents Nostr NIP-44 pairing and sign-intent primitives.
//! - `debug` — extra diagnostic logging.
//!
//! Disable default features (`default-features = false`) for air-gapped or
//! offline builds with zero HTTP, TLS, or async-runtime dependencies.
//!
//! ## Quick start
//! ```rust
//! use zinc_core::{Network, WalletBuilder, ZincMnemonic};
//!
//! let mnemonic = ZincMnemonic::parse(
//!     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
//! )
//! .expect("valid mnemonic");
//! let mut wallet = WalletBuilder::from_mnemonic(Network::Regtest, &mnemonic)
//!     .build()
//!     .expect("wallet");
//! let _address = wallet.next_taproot_address().expect("address");
//! ```
//!
//! Additional runnable examples are available in `examples/`:
//! `wallet_setup`, `psbt_sign_audit`, `sync_and_balance`, `notification_observer`,
//! `message_proof_vectors`, and `scan_derivation_evidence`.
#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/bitcoiner-dev/zinc-core/v0.16.6/assets/zinc-icon.svg"
)]
#![doc(
    html_favicon_url = "https://raw.githubusercontent.com/bitcoiner-dev/zinc-core/v0.16.6/assets/zinc-icon.svg"
)]

/// Maximum logical accounts a first-party host may discover in one bounded scan.
///
/// Companion public export is compile-time coupled to this ceiling so account
/// discovery and Mobile selection cannot silently diverge.
pub const MAX_DISCOVERY_ACCOUNTS: u32 = 100;

#[macro_use]
#[doc(hidden)]
pub mod logging;

// Core modules
/// Backend-paginated Activity reads, separate from current-state sync.
#[cfg(feature = "network")]
pub mod activity;
#[cfg(feature = "network")]
pub mod activity_mempool;
mod ancestry;
pub mod backend_error;
#[cfg(feature = "network")]
pub mod backend_pacing;
pub mod backend_receipt;
mod bounded_review;
pub use bounded_review::WalletBoundV1;
pub mod cancellation;
/// Authenticated provenance for clean pending CPFP outputs.
pub mod cpfp;
/// Current UTXO synchronization, separate from paginated Activity history.
pub mod current_state;
pub mod dapp_utxos;
mod device_psbt_v2;
/// Native, read-only Electrum notification ownership; never signing authority.
#[cfg(all(not(target_arch = "wasm32"), feature = "electrum-notifications"))]
pub mod electrum_notifications;
pub mod error;
pub mod external_batch;
#[doc(hidden)]
pub mod external_batch_transport;
pub mod external_passes;
/// Vendor-neutral capability negotiation for hardware and other external signers.
pub mod external_signing;
pub mod generic_offer;
/// Transaction history models and wallet history helpers.
pub mod history;
/// Conservative session-only periodic refresh observations.
#[cfg(feature = "network")]
pub mod idle_refresh;
/// Isolated mnemonic, seed, descriptor, and signer boundary.
pub mod keys;
/// Derivation-layout descriptions for multi-layout discovery.
pub mod layout;
pub mod message_signing;
/// Ordinals data models, HTTP client, and protection analysis.
pub mod ordinals;
pub mod psbt_batch;
mod public_account_keys;
pub mod purchase;
/// Restore-only group activity lookup, separate from every other chain read.
#[cfg(feature = "network")]
pub mod restore_batch;
/// Sealed PSBT review engine for external requests.
pub mod review;
mod review_authority;
pub mod review_facts;
pub mod sale;
pub mod sale_package;
mod sale_script;
/// Signed pairing + sign-intent protocol primitives (opt-in Linked Agents feature).
#[cfg(feature = "sign-intent")]
pub mod sign_intent;
pub mod signature_authorization;
/// Signing boundary: PSBT signing, external/hardware verification, and message signing.
pub mod signing;
#[doc(hidden)]
pub mod startup_diagnostics;
#[cfg(feature = "network")]
pub mod sync_pair;
/// Scoped, one-shot authorizations for spending proven-clean unconfirmed wallet change.
pub mod unconfirmed_change;
/// Version-3 vault encryption and password verification.
#[cfg(feature = "vault")]
pub mod vault;
#[cfg(feature = "vault")]
pub use vault::crypto;
/// Core wallet runtime, builder, accounts, Companion snapshots, sync, and tx construction.
pub mod wallet;
pub use wallet as builder;
#[cfg(feature = "network")]
mod wallet_watch_scope;
pub mod work_admission;

// Re-exports for convenience
pub use backend_error::{
    BackendDependencyV1, BackendFailureCategoryV1, BackendFailureV1, BackendOperationV1,
    MAX_RETRY_AFTER_MS,
};
pub use backend_receipt::{
    BackendCapabilityV1, BackendScanOutcomeV1, BackendSyncReceiptV1, ScanCheckpointV1,
    ScanOutcomeStatusV1, SyncCompletenessV1,
};
pub use error::{ZincError, ZincResult};
pub use external_passes::ExternalSigningDevicePassV1;
pub use external_signing::{
    check_external_signer_compatibility_v2, classify_external_signing_output,
    derive_external_signing_plan_v2, derive_external_signing_requirements_v2,
    CapabilityRejectionCodeV2, CapabilityRejectionV2, ExternalSignerCapabilitiesV2,
    ExternalSignerCompatibilityV2, ExternalSignerInputPolicyV2, ExternalSignerLimitsV1,
    ExternalSigningDerivationV1, ExternalSigningDomainV1, ExternalSigningInputRequirementV2,
    ExternalSigningInputTypeV1, ExternalSigningKeyTweakV1, ExternalSigningOperationPlanV1,
    ExternalSigningOperationV1, ExternalSigningOutputTypeV1, ExternalSigningPlanInputV2,
    ExternalSigningPlanOutputV1, ExternalSigningPlanV2, ExternalSigningRequirementsV2,
    PrepareExternalSigningErrorV2, PreparedExternalSigningRequestV2, RequirementsDerivationError,
    EXTERNAL_SIGNING_SCHEMA_V2,
};
pub use history::{TransactionPage, TxItem, MAX_TRANSACTION_PAGE_SIZE};
pub use keys::{
    derive_address, generate_wallet, taproot_descriptors, validate_bip39_passphrase,
    validate_mnemonic, DescriptorPair, Seed64, WalletKind, WalletResult, ZincMnemonic,
    MAX_BIP39_PASSPHRASE_BYTES,
};
pub use layout::{derive_layout_addresses, BranchSpec, LayoutAddresses, LayoutSpec, ScriptKind};
#[cfg(feature = "network")]
pub use ordinals::client::OrdClient;
pub use ordinals::error::OrdError;
pub use ordinals::types::{Inscription, RuneBalance, Satpoint};
#[cfg(feature = "sign-intent")]
pub use sign_intent::{
    build_pairing_transport_event, build_signed_pairing_ack, build_signed_pairing_ack_with_granted,
    build_signed_pairing_complete_receipt, build_signed_sign_intent_approved_receipt,
    build_signed_sign_intent_rejection_receipt, decode_pairing_ack_envelope_event,
    decode_pairing_ack_envelope_event_with_secret,
    decode_pairing_transport_event_content_with_secret,
    decode_signed_pairing_complete_receipt_event,
    decode_signed_pairing_complete_receipt_event_with_secret, decode_signed_sign_intent_event,
    decode_signed_sign_intent_event_with_secret, decode_signed_sign_intent_receipt_event,
    decode_signed_sign_intent_receipt_event_with_secret, decrypt_pairing_transport_content,
    encrypt_pairing_transport_content, generate_secret_key_hex, pairing_tag_hash_hex,
    pairing_transport_tags, pubkey_hex_from_secret_key, verify_pairing_approval,
    verify_sign_seller_input_scope, verify_sign_seller_input_scope_json, BuildBuyerOfferIntentV1,
    CapabilityPolicyV1, NostrTransportEventV1, PairingAckDecisionV1, PairingAckEnvelopeV1,
    PairingAckV1, PairingCompleteReceiptStatusV1, PairingCompleteReceiptV1, PairingLinkApprovalV1,
    PairingRequestV1, SignIntentActionV1, SignIntentPayloadV1, SignIntentReceiptStatusV1,
    SignIntentReceiptV1, SignIntentV1, SignSellerInputIntentV1, SignSellerInputScopeV1,
    SignedPairingAckV1, SignedPairingCompleteReceiptV1, SignedPairingRequestV1,
    SignedSignIntentReceiptV1, SignedSignIntentV1, NOSTR_PAIRING_ACK_TYPE_TAG_VALUE,
    NOSTR_PAIRING_COMPLETE_RECEIPT_TYPE_TAG_VALUE, NOSTR_SIGN_INTENT_APP_TAG_VALUE,
    NOSTR_SIGN_INTENT_RECEIPT_TYPE_TAG_VALUE, NOSTR_SIGN_INTENT_TYPE_TAG_VALUE, NOSTR_TAG_APP_KEY,
    NOSTR_TAG_PAIRING_HASH_KEY, NOSTR_TAG_RECIPIENT_PUBKEY_KEY, NOSTR_TAG_TYPE_KEY,
    PAIRING_TRANSPORT_EVENT_KIND,
};
#[cfg(feature = "vault")]
pub use vault::{
    create_password_verifier, decrypt_secret_with_key, decrypt_wallet_secret_with_key,
    decrypt_wallet_with_key, encrypt_secret_with_key, encrypt_wallet_secret_with_key,
    encrypt_wallet_with_key, generate_vault_key_hex, verify_password, WalletSecret,
};
#[cfg(feature = "network")]
pub use wallet::SyncSleeper;
pub use wallet::{
    Account, AddressScheme, BitcoinTransferIntent, BitcoinTransferResult, BuyerOfferPsbtRequest,
    CancelIntentDetails, CancelIntentRequest, CoinControlAction, CoinControlIntentDetails,
    CoinControlIntentRequest, CompanionPublicAccountExport, CompanionRoutineChangeFact,
    CompanionRoutineDescriptorSlot, CompanionRoutineInputFact, CompanionRoutineWalletSnapshot,
    ConstructedTransactionIntent, ConstructedTransactionIntentRequest, CpfpIntentDetails,
    CpfpIntentRequest, CreatePsbtRequest, CreatePsbtTransportRequest,
    CreateRuneBatchTransferRequest, CreateRuneTransferRequest, DerivationMode,
    DiscoveryAccountPlan, DiscoveryContext, ExactTransactionOutput, ExactTransactionTemplate,
    InscriptionTransferConstructionSnapshot, InscriptionTransferFeeInputFact,
    InscriptionTransferInputFact, InscriptionTransferIntentDetails,
    InscriptionTransferIntentRequest, OfferBuildResultV1, PaymentAddressType, ProfileMode,
    RuneBatchTransferIntent, RuneBatchTransferItem, RuneBatchTransferOutput,
    RuneBatchTransferResult, RuneSendableBalance, RuneTransferIntent, RuneTransferResult,
    ScanPolicy, SignOptions, SigningAddressConstraintV1, SmartSendWithSalvageIntentDetails,
    SmartSendWithSalvageIntentRequest, SyncRequestType, WalletBuilder, ZincBalance,
    ZincPersistence, ZincSyncRequest, ZincWallet, ABSURD_FEE_RATE_SAT_VB, ABSURD_FEE_SATS,
    MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS, MAX_STANDARD_RUNESTONE_SCRIPT_BYTES,
};

// Re-export bitcoin types we use
pub use bdk_wallet::bitcoin::Network;

#[cfg(all(test, not(target_arch = "wasm32")))]
pub mod tests;

#[cfg(all(test, target_arch = "wasm32"))]
pub mod tests {
    pub mod external_operation_tests;
    pub mod external_return_tests;
    pub mod policy_refusals;
    pub mod rune_batch_transfer;
    pub mod rune_transfer;
    pub mod scoped_signing;
    pub mod v3_funding;
}
