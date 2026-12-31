//! Core wallet construction and stateful operations.
//!
//! This module contains `ZincWallet`, `WalletBuilder`, transaction planners,
//! Companion snapshots, account views, and chain/Ordinals sync helpers.

pub mod accounts;
pub mod builder;
pub mod companion;
pub mod sync;
pub mod tx;
pub(crate) mod watch;

pub use crate::keys::{Seed64, WalletKind, ZincMnemonic};
pub use builder::{WalletBuilder, ZincPersistence};
pub use companion::{
    CompanionPublicAccountExport, CompanionRoutineChangeFact, CompanionRoutineDescriptorSlot,
    CompanionRoutineInputFact, CompanionRoutineWalletSnapshot,
    InscriptionTransferConstructionSnapshot, InscriptionTransferFeeInputFact,
    InscriptionTransferInputFact,
};
pub use sync::now_unix;
pub(crate) use sync::wasm_now_secs;
#[cfg(feature = "network")]
pub use sync::SyncSleeper;
#[cfg(all(not(target_arch = "wasm32"), feature = "network"))]
pub use sync::TokioSleeper;
#[cfg(feature = "network")]
#[doc(hidden)]
pub use sync::{broadcast_esplora_transaction, configured_esplora_client};
#[cfg(all(target_arch = "wasm32", feature = "network"))]
pub use sync::{WasmSleep, WasmSleeper};
pub use tx::{
    build_buyer_offer_psbt, fee_for_vsize, fee_rate_from_sat_per_vb_f64, BitcoinTransferIntent,
    BitcoinTransferResult, BuyerOfferPsbtRequest, CancelIntentDetails, CancelIntentRequest,
    CoinControlAction, CoinControlIntentDetails, CoinControlIntentRequest,
    ConstructedTransactionIntent, ConstructedTransactionIntentRequest, CpfpIntentDetails,
    CpfpIntentRequest, CreatePsbtRequest, CreatePsbtTransportRequest,
    CreateRuneBatchTransferRequest, CreateRuneTransferRequest, ExactTransactionOutput,
    ExactTransactionTemplate, InscriptionTransferIntentDetails, InscriptionTransferIntentRequest,
    OfferBuildResultV1, RuneBatchTransferIntent, RuneBatchTransferItem, RuneBatchTransferOutput,
    RuneBatchTransferResult, RuneSendableBalance, RuneTransferIntent, RuneTransferResult,
    SmartSendWithSalvageIntentDetails, SmartSendWithSalvageIntentRequest, ABSURD_FEE_RATE_SAT_VB,
    ABSURD_FEE_SATS, ABSURD_UNESTIMATED_FEE_SATS, MAX_COMPANION_ROUTINE_FACT_AGE_SECONDS,
    MAX_STANDARD_RUNESTONE_SCRIPT_BYTES,
};

#[cfg(test)]
use crate::error::ZincError;
use crate::keys::signer::WalletSigner;
use bdk_chain::spk_client::{FullScanRequest, SyncRequest};
use bdk_chain::Merge;
use bdk_wallet::signer::SignersContainer;
use bdk_wallet::{KeychainKind, Wallet};
#[cfg(test)]
use bitcoin::psbt::Psbt;
use bitcoin::{Address, Network};
use serde::{Deserialize, Serialize};

pub(crate) const LOG_TARGET_BUILDER: &str = "zinc_core::builder";

/// One inscription-reveal leaf the wallet may sign on one input: it pushes the
/// active reveal key, the control block commits it to the prevout's output
/// key, and the prevout is a wallet UTXO or the leaf carries an ord envelope.
#[derive(Debug, Clone)]
pub(crate) struct ApprovedRevealLeaf {
    pub input_index: usize,
    pub pubkey: bitcoin::secp256k1::XOnlyPublicKey,
    pub script: bitcoin::ScriptBuf,
    pub leaf_version: bitcoin::taproot::LeafVersion,
    pub control_block: bitcoin::taproot::ControlBlock,
}

/// A batch input resolved to one approved reveal leaf and the wallet key path
/// that signs it.
#[derive(Debug, Clone)]
pub(crate) struct BatchRevealInput {
    pub leaf: ApprovedRevealLeaf,
    pub derivation_path: String,
}

/// Optional controls for PSBT signing behavior.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignOptions {
    /// Restrict signing to specific input indices.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_inputs: Option<Vec<usize>>,
    /// Optional exact address constraint for every selected input. These only
    /// narrow already-owned signing operations; addresses never grant ownership.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_addresses: Option<Vec<SigningAddressConstraintV1>>,
    /// Override the PSBT sighash type as raw `u8`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sighash: Option<u8>,
    /// If true, finalize the PSBT after signing (for internal wallet use).
    /// Defaults to false so external callers can collect partial signatures.
    #[serde(default)]
    pub finalize: bool,
}

/// Caller-declared address for one selected input, checked against its prevout.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningAddressConstraintV1 {
    pub input_index: usize,
    pub address: String,
}

/// Address derivation mode for a wallet account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressScheme {
    /// Single-wallet mode (taproot only).
    Unified,
    /// Two-wallet mode (taproot + payment).
    Dual,
}

/// Payment address branch type used in dual-scheme mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum PaymentAddressType {
    /// BIP84 native segwit (bech32 `bc1q...` / `tb1q...`).
    #[default]
    NativeSegwit,
    /// BIP49 nested segwit (P2SH `3...` / `2...`).
    NestedSegwit,
    /// BIP44 legacy P2PKH (`1...` / `m|n...`).
    Legacy,
}

impl PaymentAddressType {
    #[must_use]
    pub fn purpose(self) -> u32 {
        match self {
            Self::NativeSegwit => 84,
            Self::NestedSegwit => 49,
            Self::Legacy => 44,
        }
    }
}

/// Logical account mapping mode for descriptor derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum DerivationMode {
    /// Traditional account derivation: account=N, address index=0.
    #[default]
    Account,
    /// Index-style derivation: account=0, address index=N.
    Index,
}

/// Operational mode for the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileMode {
    /// Full signing capabilities with stored seed.
    Seed,
    /// Watch-only mode (public descriptors only).
    Watch,
}

/// Controls for address discovery and sync behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanPolicy {
    /// Number of consecutive unused addresses to skip before stopping scan.
    pub account_gap_limit: u32,
    /// Constant number of addresses to scan regardless of activity.
    pub address_scan_depth: u32,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            account_gap_limit: 20,
            address_scan_depth: 1,
        }
    }
}

/// Stateful wallet runtime that owns account wallets and safety state.
pub struct ZincWallet {
    pub(crate) watch_index: Option<Box<watch::ScriptIndex>>,
    #[cfg(feature = "network")]
    pub(crate) activity_pager: Option<crate::activity::ActivityPager>,
    pub(crate) activity_serial: u64,
    pub(crate) activity_first_page: Option<crate::history::TransactionPage>,
    pub(crate) activity_pages: std::collections::BTreeMap<String, crate::history::TransactionPage>,
    pub(crate) current_state: Option<crate::current_state::CurrentStateSnapshot>,
    // One-way narrowing for a disposable signer. Revocation or failed scope
    // verification must never fall back to ordinary account reads/signing.
    pub(crate) transaction_inputs: Option<Box<[bitcoin::OutPoint]>>,
    #[cfg(feature = "network")]
    pub(crate) ord_state: crate::ordinals::reconciliation::OrdState,
    #[cfg(feature = "network")]
    pub(crate) idle_refresh: crate::idle_refresh::IdleRefreshState,
    pub(crate) dapp_read_generation: u64,
    pub(crate) authorization_reviews:
        std::collections::BTreeMap<String, crate::sale::authorization::VerifiedAuthorizationBatch>,
    pub(crate) sale_reviews: std::collections::BTreeMap<String, crate::sale::VerifiedSaleBatch>,
    pub(crate) purchase_reviews:
        std::collections::BTreeMap<String, crate::purchase::VerifiedPurchaseReview>,
    pub(crate) generic_reviews:
        std::collections::BTreeMap<String, crate::purchase::VerifiedGenericReview>,
    pub(crate) generic_review_captures: std::collections::BTreeMap<String, (String, u64)>,
    // We use Option for payment_wallet to support Unified mode (where only taproot exists)
    // In Unified mode, payment calls are routed to taproot.
    /// Taproot wallet (always present).
    pub(crate) vault_wallet: Wallet,
    /// Optional payment wallet used in dual-account scheme.
    pub(crate) payment_wallet: Option<Wallet>,
    /// Current address scheme in use.
    pub(crate) scheme: AddressScheme,
    /// Account derivation mode.
    pub(crate) derivation_mode: DerivationMode,
    /// Payment branch address type (used in dual scheme).
    pub(crate) payment_address_type: PaymentAddressType,
    // Store original loaded changesets to merge with staged changes for full persistence
    /// Loaded taproot changeset baseline used for persistence merges.
    pub(crate) loaded_vault_changeset: bdk_wallet::ChangeSet,
    /// Loaded payment changeset baseline used for persistence merges.
    pub(crate) loaded_payment_changeset: Option<bdk_wallet::ChangeSet>,
    /// Active account index.
    pub(crate) account_index: u32,
    /// Whether the wallet has signing capabilities.
    pub(crate) mode: ProfileMode,
    /// Active scan policy for address discovery.
    pub(crate) scan_policy: ScanPolicy,
    /// Set by shells for profiles whose wallets only ever use child zero of
    /// each branch. Full scans then cover receive/change zero plus revealed
    /// children instead of walking the unused gap; explicit rescans do not.
    pub(crate) primary_address_scope: bool,
    // Ordinal Shield State (In-Memory Only)
    /// Outpoints currently marked as inscribed/protected.
    pub(crate) inscribed_utxos: std::collections::HashSet<bitcoin::OutPoint>,
    /// Verified non-common sat summaries keyed by protected outpoint.
    pub(crate) rare_sat_outpoints:
        std::collections::HashMap<bitcoin::OutPoint, crate::ordinals::types::RareSatSummary>,
    /// Cached inscription metadata known to the wallet.
    pub(crate) inscriptions: Vec<crate::ordinals::types::Inscription>,
    /// Cached read-only rune balances known to the wallet.
    pub(crate) rune_balances: Vec<crate::ordinals::types::RuneBalance>,
    /// Per-outpoint rune holdings verified at last ord sync
    /// (rune id `"block:tx"` -> raw amount in base units).
    pub(crate) outpoint_runes: std::collections::HashMap<bitcoin::OutPoint, Vec<(String, u128)>>,
    /// Sealed etchings, never populated from host or display metadata.
    #[cfg(feature = "network")]
    pub(crate) verified_etchings: Option<std::sync::Arc<crate::ordinals::rune_cache::RuneCache>>,
    #[cfg(feature = "network")]
    pub(crate) verified_inscriptions:
        Option<std::sync::Arc<crate::ordinals::inscription_cache::InscriptionCache>>,
    /// Rune metadata cache keyed by rune ID.
    pub(crate) rune_info_cache: std::collections::HashMap<String, crate::ordinals::types::RuneInfo>,
    /// Whether ordinals protection state is currently verified.
    pub(crate) ordinals_verified: bool,
    /// Whether inscription metadata refresh has completed.
    pub(crate) ordinals_metadata_complete: bool,
    /// Monotonic generation of the BDK chain/UTXO state.
    pub(crate) chain_state_generation: u64,
    /// Monotonic hint for hosts that publish balance/history/owned-output data.
    /// This is transport/cache metadata only, never signing authority.
    pub(crate) wallet_data_generation: u64,
    /// Monotonic hint for hosts that publish Ordinals/rune/classification data.
    /// This is transport/cache metadata only, never signing authority.
    pub(crate) asset_data_generation: u64,
    /// Wall-clock receipt time of the last successfully applied chain update.
    pub(crate) chain_observed_at_unix: Option<u64>,
    /// Chain generation for which the current asset classification was produced.
    pub(crate) ordinals_verified_generation: Option<u64>,
    /// Wall-clock receipt time of the matching verified Ordinals update.
    pub(crate) ordinals_observed_at_unix: Option<u64>,
    /// Wallet outpoints explicitly covered by the verified Ord response.
    pub(crate) classified_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
    pub(crate) cancellation_input_assets: Option<crate::cancellation::VerifiedCancellationInputs>,
    pub(crate) cancellation_target: Option<crate::cancellation::CancellationTargetCache>,
    /// Encapsulated cryptographic identity of this wallet (`Seed`, `Hardware`, or `WatchAddress`).
    pub(crate) signer: WalletSigner,
    /// Public derivation metadata used to create short-lived BDK signers for seed wallets.
    /// No private descriptor or signer container is retained here.
    pub(crate) signing_layout: Option<crate::layout::LayoutSpec>,
    /// Guard flag used to prevent overlapping sync operations.
    #[allow(dead_code)]
    pub(crate) is_syncing: bool,
    /// Timestamp (ms) when the sync latch was last acquired. Used to detect a latch held by an
    /// abandoned sync future (e.g. a hung network fetch whose JS caller gave up) so it cannot
    /// wedge syncing forever. The latch is advisory dedup only — state safety comes from
    /// `account_generation` checks plus `RefCell` serialization, not from this flag.
    #[allow(dead_code)]
    pub(crate) sync_latch_started_at_ms: f64,
    /// Monotonic generation used to invalidate stale async operations.
    pub(crate) account_generation: u64,
    /// When set, the next `prepare_requests` returns a Full (gap-limit) scan instead of an
    /// incremental sync, then clears itself. Used for an explicit "rescan" to discover funds on
    /// addresses past the currently-revealed frontier (e.g. a Sparrow user who keeps generating
    /// new receive addresses). In-memory only — not persisted.
    pub(crate) force_next_full: bool,
}

/// Describes how chain data should be fetched for a keychain set.
pub enum SyncRequestType {
    /// Full scan request.
    Full(FullScanRequest<KeychainKind>),
    /// Incremental sync request.
    Incremental(SyncRequest<(KeychainKind, u32)>),
}

/// Bundled sync request for taproot and optional payment wallets.
pub struct ZincSyncRequest {
    /// Taproot sync request.
    pub taproot: SyncRequestType,
    /// Optional payment sync request.
    pub payment: Option<SyncRequestType>,
    /// Descriptor-bound scripts already observed with activity. These only
    /// avoid repeat history-count reads; current UTXOs are always read afresh.
    pub active_scripts: std::collections::BTreeSet<bitcoin::ScriptBuf>,
}

/// User-facing balance view that separates total, spendable, and inscribed value.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct ZincBalance {
    /// Raw combined wallet balance.
    pub total: bdk_wallet::Balance,
    /// Spendable balance after protection filtering.
    pub spendable: bdk_wallet::Balance,
    /// Display-focused spendable balance (payment wallet in dual mode).
    pub display_spendable: bdk_wallet::Balance,
    /// Estimated value currently marked as inscribed/protected.
    pub inscribed: u64,
}

/// Minimum sats kept with an inscription when estimating salvageable cardinal value.
pub(crate) const MIN_SALVAGE_PADDING_SATS: u64 = 546;
/// Age after which a held sync latch is considered abandoned and may be taken over.
/// JS callers give up on sync futures after 60s (BDK) / 30s (ordinals); anything holding
/// the latch past this is a hung fetch, not a live sync.
#[allow(dead_code)]
pub(crate) const SYNC_LATCH_STALE_MS: f64 = 120_000.0;
pub(crate) const DEFAULT_DAPP_ADDRESS_SCAN_DEPTH: u32 = 20;
pub(crate) const DAPP_SIGN_ADDRESS_SEARCH_DEPTH: u32 = 1000;

/// A single wallet UTXO with ordinal-awareness, for coin-control UIs (camelCase over WASM).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UtxoItem {
    /// Transaction id (hex).
    pub txid: String,
    /// Output index.
    pub vout: u32,
    /// Output value in sats.
    pub value_sats: u64,
    /// Derived address holding this UTXO, if it could be resolved.
    pub address: Option<String>,
    /// Keychain: `"external"` (receive) or `"internal"` (change).
    pub keychain: String,
    /// Owning wallet: `"taproot"` (vault) or `"payment"` (dual-scheme segwit branch).
    pub wallet_role: String,
    /// Whether the UTXO is confirmed.
    pub confirmed: bool,
    /// Confirmation count (0 when unconfirmed).
    pub confirmations: u32,
    /// True if the outpoint is protected (holds an inscription or rune).
    pub is_inscribed: bool,
    /// True if at least one known inscription sits in this UTXO.
    pub has_inscription: bool,
    /// True if the last verified ord sync found a non-common sat in this UTXO.
    #[serde(default)]
    pub has_rare_sats: bool,
    /// Number of non-common sats protected in this UTXO.
    #[serde(default)]
    pub rare_sat_count: u64,
    /// Highest Ordinal rarity present, when `hasRareSats` is true.
    #[serde(default)]
    pub highest_rarity: Option<String>,
    /// Exact non-common sat positions within this output.
    #[serde(default)]
    pub rare_sats: Vec<crate::ordinals::types::RareSatLocation>,
    /// Ids of inscriptions located in this UTXO.
    pub inscription_ids: Vec<String>,
    /// Byte offsets of those inscriptions within the UTXO.
    pub inscription_offsets: Vec<u64>,
    /// Conservative estimate of cardinal sats recoverable via salvage (0 unless inscription-bearing).
    pub cardinal_salvageable_sats: u64,
    /// Rune amounts known to sit in this UTXO (from the last verified ord sync).
    #[serde(default)]
    pub runes: Vec<crate::ordinals::runes::RuneAmount>,
}

/// Address-level dApp connect candidate with core-owned role eligibility.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DappAddressCandidate {
    /// Derived address shown to the user.
    pub address: String,
    /// Public key for the derived address, when available.
    pub public_key: Option<String>,
    /// Provider address type (`p2tr`, `p2wpkh`, `p2sh`, or `p2pkh`).
    pub address_type: String,
    /// Owning wallet role (`taproot` or `payment`).
    pub wallet_role: String,
    /// Keychain for this selectable address (`external` receive or `internal` change).
    pub keychain: String,
    /// Absolute derivation index within the active logical account and keychain.
    pub derivation_index: u32,
    /// Clean, non-protected BTC currently held by this address.
    pub clean_btc_sats: u64,
    /// Confirmed subset of `clean_btc_sats`, useful for default selection.
    pub clean_confirmed_btc_sats: u64,
    /// Count of protected assets/UTXOs known on this address.
    pub protected_asset_count: u32,
    /// Known inscription ids on this address.
    pub inscription_ids: Vec<String>,
    /// True only when ordinals protection and metadata have both completed.
    pub classification_complete: bool,
    /// True when this address may be exposed as the payment/BTC dApp address.
    pub eligible_payment: bool,
    /// True when this address may be exposed as the ordinals/collectibles dApp address.
    pub eligible_ordinals: bool,
    /// User-facing reason this address cannot be selected as payment.
    pub payment_disabled_reason: Option<String>,
    /// User-facing reason this address cannot be selected as ordinals.
    pub ordinals_disabled_reason: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct OwnedAddressMatch {
    pub(crate) purpose: u32,
    pub(crate) keychain: KeychainKind,
    pub(crate) absolute_index: u32,
}

/// Account summary returned by discovery and account listing APIs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    /// Account index.
    pub index: u32,
    /// Human-readable account label.
    pub label: String,
    /// Taproot receive address.
    pub taproot_address: String,
    /// Taproot public key for account receive path.
    pub taproot_public_key: String,
    /// Payment receive address when in dual mode.
    pub payment_address: Option<String>,
    /// Payment public key when in dual mode.
    pub payment_public_key: Option<String>,
}

/// Derived descriptor/public-key material for one account discovery candidate.
#[derive(Debug, Clone)]
pub struct DiscoveryAccountPlan {
    /// Account index.
    pub index: u32,
    /// Taproot external descriptor template.
    pub taproot_descriptor: String,
    /// Taproot internal/change descriptor template.
    pub taproot_change_descriptor: String,
    /// Account taproot public key.
    pub taproot_public_key: String,
    /// Receive index used for taproot lookups in this logical account.
    pub taproot_receive_index: u32,
    /// Optional payment external descriptor template.
    pub payment_descriptor: Option<String>,
    /// Optional payment internal/change descriptor template.
    pub payment_change_descriptor: Option<String>,
    /// Optional payment public key.
    pub payment_public_key: Option<String>,
    /// Optional payment receive index used for lookups in this logical account.
    pub payment_receive_index: Option<u32>,
}

/// Precomputed account discovery context that avoids exposing raw keys externally.
#[derive(Debug)]
pub struct DiscoveryContext {
    /// Network for the descriptors in this context.
    pub network: Network,
    /// Address scheme for descriptors in this context.
    pub scheme: AddressScheme,
    /// Account derivation mode for descriptor/account mapping.
    pub derivation_mode: DerivationMode,
    /// Payment branch type for dual descriptors.
    pub payment_address_type: PaymentAddressType,
    /// Cryptographic identity used for derivation.
    pub kind: WalletKind,
    /// Account plans to evaluate.
    pub accounts: Vec<DiscoveryAccountPlan>,
    /// Guard flag used to prevent overlapping sync operations.
    pub is_syncing: bool,
    /// Monotonic generation used to invalidate stale async operations.
    pub account_generation: u64,
}

impl ZincWallet {
    pub(crate) fn temporary_signers(
        &self,
        wallet: &Wallet,
        branch: crate::layout::BranchSpec,
    ) -> Result<(SignersContainer, SignersContainer), String> {
        let layout = self
            .signing_layout
            .ok_or_else(|| "Seed signing layout is unavailable".to_string())?;
        self.signer.temporary_signers(
            wallet,
            layout,
            self.account_index,
            self.fixed_index(),
            branch,
        )
    }

    #[cfg(test)]
    fn sign_with_temporary_signers(
        &self,
        wallet: &Wallet,
        branch: crate::layout::BranchSpec,
        psbt: &mut Psbt,
        options: bdk_wallet::SignOptions,
    ) -> Result<(), String> {
        let (external, internal) = self.temporary_signers(wallet, branch)?;
        wallet
            .sign_with_signers(psbt, &[&external, &internal], options)
            .map_err(|e| format!("Wallet signing failed: {e}"))?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn sign_role_with_temporary_signers(
        &self,
        payment_role: bool,
        psbt: &mut Psbt,
        options: bdk_wallet::SignOptions,
    ) -> Result<(), String> {
        let (true, Some(layout)) = (self.signer.is_seed(), self.signing_layout) else {
            return Err(ZincError::CapabilityMissing.to_string());
        };
        if payment_role {
            let wallet = self
                .payment_wallet
                .as_ref()
                .ok_or_else(|| "Payment wallet not initialized".to_string())?;
            let branch = layout.payment.ok_or_else(|| {
                "Payment wallet exists without matching signer metadata".to_string()
            })?;
            self.sign_with_temporary_signers(wallet, branch, psbt, options)
        } else {
            self.sign_with_temporary_signers(&self.vault_wallet, layout.vault, psbt, options)
        }
    }

    /// Remove every live software-signing capability from this wallet in place.
    ///
    /// This is used by lock boundaries that may have outstanding read-only sync futures holding
    /// the wallet allocation alive. Persistent BDK wallets are watch-only, and clearing their
    /// keymaps is defense in depth; erasing and replacing the identity makes every direct
    /// private-key derivation and temporary-signer path fail closed.
    pub fn lock_private_material(&mut self) {
        let watched_address = self.peek_taproot_address(0);

        // bdk_wallet 3.2 deprecates wallet-held keymaps but still stores them;
        // keep clearing them while the API exists. Signing never reads them:
        // it uses temporary signer containers (`sign_with_temporary_signers`).
        #[allow(deprecated)]
        {
            self.vault_wallet
                .set_keymap(KeychainKind::External, Default::default());
            self.vault_wallet
                .set_keymap(KeychainKind::Internal, Default::default());
            if let Some(payment_wallet) = &mut self.payment_wallet {
                payment_wallet.set_keymap(KeychainKind::External, Default::default());
                payment_wallet.set_keymap(KeychainKind::Internal, Default::default());
            }
        }

        self.signer.lock_to_watch_address(watched_address);
        self.account_generation = self.account_generation.wrapping_add(1);
        self.is_syncing = false;
        self.sync_latch_started_at_ms = 0.0;
    }

    pub(crate) fn watched_address(&self) -> Option<&Address> {
        self.signer.watched_address()
    }

    pub fn derive_public_key_internal(
        &self,
        purpose: u32,
        _network: Network,
        account: u32,
        index: u32,
    ) -> Result<String, String> {
        self.derive_public_key_for_chain_internal(purpose, account, 0, index)
    }

    pub(crate) fn derive_public_key_for_chain_internal(
        &self,
        purpose: u32,
        account: u32,
        chain: u32,
        index: u32,
    ) -> Result<String, String> {
        self.signer.derive_public_key_for_chain(
            self.vault_wallet.network(),
            purpose,
            account,
            chain,
            index,
        )
    }

    /// Return the cached inscriptions currently tracked by the wallet.
    #[must_use]
    pub fn inscriptions(&self) -> &[crate::ordinals::types::Inscription] {
        &self.inscriptions
    }

    /// Look up cached etching metadata by canonical ID or (spaced) name.
    /// Cached `mintable` is always false (unknown). Query Ord live for mint eligibility.
    #[must_use]
    pub fn rune_info(&self, id_or_name: &str) -> Option<crate::ordinals::types::RuneInfo> {
        if let Some(info) = self.rune_info_cache.get(id_or_name) {
            return Some(info.clone());
        }
        self.rune_info_cache
            .values()
            .find(|info| info.spaced_rune == id_or_name)
            .cloned()
    }

    /// Insert resolved rune metadata into the cache.
    pub fn cache_rune_infos(
        &mut self,
        infos: impl IntoIterator<Item = crate::ordinals::types::RuneInfo>,
    ) {
        for mut info in infos {
            info.mintable = false;
            self.rune_info_cache.insert(info.id.clone(), info);
        }
    }

    /// Return the cached rune balances currently tracked by the wallet.
    #[must_use]
    pub fn rune_balances(&self) -> &[crate::ordinals::types::RuneBalance] {
        &self.rune_balances
    }

    /// Join immutable icon metadata onto the display holdings without another
    /// backend read. Mint eligibility requires a fresh review read.
    #[must_use]
    pub fn rune_balances_for_display(&self) -> Vec<crate::ordinals::types::RuneBalanceDisplay> {
        self.rune_balances
            .iter()
            .map(|balance| {
                let info = match &balance.id {
                    Some(id) => self.rune_info_cache.get(id),
                    None => self.rune_info_cache.values().find(|info| {
                        info.spaced_rune
                            .chars()
                            .filter(|c| *c != '•')
                            .eq(balance.rune.chars().filter(|c| *c != '•'))
                    }),
                };
                crate::ordinals::types::RuneBalanceDisplay {
                    balance: balance.clone(),
                    parent: info.map(|info| info.parent.clone()),
                    parent_resolved: info.map(|_| true),
                }
            })
            .collect()
    }

    /// Return the current account generation counter.
    #[must_use]
    pub fn account_generation(&self) -> u64 {
        self.account_generation
    }

    /// Return the currently active account index.
    #[must_use]
    pub fn active_account_index(&self) -> u32 {
        self.account_index
    }

    /// Return the Bitcoin network bound to this wallet instance.
    #[must_use]
    pub fn network(&self) -> Network {
        self.vault_wallet.network()
    }

    /// Return the Bitcoin network bound to the optional payment wallet, if present.
    #[doc(hidden)]
    #[must_use]
    pub fn payment_network(&self) -> Option<Network> {
        self.payment_wallet.as_ref().map(Wallet::network)
    }

    /// Update the monotonic account generation counter after an atomic handle replacement.
    #[doc(hidden)]
    pub fn set_account_generation(&mut self, generation: u64) {
        if self.transaction_inputs.is_some() && self.account_generation != generation {
            self.invalidate_asset_state();
        }
        self.account_generation = generation;
    }

    /// Return the active address scheme (`Unified` or `Dual`).
    #[must_use]
    pub fn scheme(&self) -> AddressScheme {
        self.scheme
    }

    /// Return whether a current-state UTXO snapshot has been restored or applied.
    #[must_use]
    pub fn has_current_state(&self) -> bool {
        self.current_state.is_some()
    }

    /// Return whether a sync operation is currently in progress.
    #[must_use]
    pub fn is_syncing(&self) -> bool {
        self.is_syncing
    }

    /// Try to acquire the sync latch. Returns `false` when another sync is genuinely in
    /// progress. A latch older than [`SYNC_LATCH_STALE_MS`] is treated as abandoned (its
    /// future was dropped by the caller or is stuck on a dead connection) and taken over,
    /// so a single hung sync cannot permanently block all future syncs.
    #[doc(hidden)]
    pub fn try_begin_sync(&mut self, now_ms: f64) -> bool {
        if self.is_syncing {
            let held_for_ms = now_ms - self.sync_latch_started_at_ms;
            if held_for_ms < SYNC_LATCH_STALE_MS {
                return false;
            }
            zinc_log_info!(
                target: LOG_TARGET_BUILDER,
                "sync latch held for {:.0}ms; assuming abandoned sync and taking over",
                held_for_ms
            );
        }
        self.is_syncing = true;
        self.sync_latch_started_at_ms = now_ms;
        true
    }

    /// Release the advisory sync latch held by an async host adapter.
    #[doc(hidden)]
    pub fn release_sync_latch(&mut self) {
        self.is_syncing = false;
    }

    /// Consume and return the one-shot full-rescan flag.
    #[doc(hidden)]
    pub fn take_force_next_full(&mut self) -> bool {
        std::mem::take(&mut self.force_next_full)
    }

    /// Return the immutable public descriptor context string used to scope restore-only memos.
    #[doc(hidden)]
    #[must_use]
    pub fn discovery_context_key(&self) -> String {
        if self.watch_index.is_some() {
            return self.current_state_identity();
        }
        format!(
            "{}:{:?}:{:?}:{}",
            self.vault_wallet.network(),
            self.scheme,
            self.derivation_mode,
            self.vault_wallet.public_descriptor(KeychainKind::External)
        )
    }

    /// Return whether ordinals protection data is verified.
    #[must_use]
    pub fn ordinals_verified(&self) -> bool {
        self.ordinals_verified
    }

    /// Return whether ordinals metadata refresh completed successfully.
    #[must_use]
    pub fn ordinals_metadata_complete(&self) -> bool {
        self.ordinals_metadata_complete
    }

    /// Return the generation callers must bind to an asynchronous asset resolve.
    #[must_use]
    pub fn chain_state_generation(&self) -> u64 {
        self.chain_state_generation
    }

    /// Return the material public wallet-data generation for host publication.
    ///
    /// This generation is a cache/transport hint. Transaction construction and
    /// signing must continue to use the account/chain generations and native
    /// snapshot revalidation APIs.
    #[must_use]
    pub fn wallet_data_generation(&self) -> u64 {
        self.wallet_data_generation
    }

    /// Return the material public asset-data generation for host publication.
    ///
    /// This generation is a cache/transport hint. It does not prove that asset
    /// state is current; callers must still check the native verification APIs.
    #[must_use]
    pub fn asset_data_generation(&self) -> u64 {
        self.asset_data_generation
    }

    #[cfg(not(feature = "network"))]
    pub(crate) fn transaction_scope_tip(&self) -> Option<(u32, bitcoin::BlockHash)> {
        None
    }

    #[cfg(not(feature = "network"))]
    pub(crate) fn scope_policy(&self) -> Option<(String, bool)> {
        None
    }

    pub(crate) fn review_height(&self) -> u32 {
        self.transaction_scope_tip()
            .map_or_else(|| self.chain_tip_height(), |tip| tip.0)
    }

    pub(crate) fn asset_state_is_current(&self) -> bool {
        self.ordinals_verified
            && self.ordinals_metadata_complete
            && self.ordinals_verified_generation == Some(self.chain_state_generation)
    }

    pub(crate) fn invalidate_asset_state(&mut self) {
        #[cfg(feature = "network")]
        {
            self.ord_state = Default::default();
        }
        self.cancellation_input_assets = None;
        let changed = self.ordinals_verified
            || self.ordinals_metadata_complete
            || self.ordinals_verified_generation.is_some()
            || self.ordinals_observed_at_unix.is_some()
            || !self.classified_outpoints.is_empty();
        self.ordinals_verified = false;
        self.ordinals_metadata_complete = false;
        self.ordinals_verified_generation = None;
        self.ordinals_observed_at_unix = None;
        self.classified_outpoints.clear();
        if changed {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }
    }

    #[cfg(test)]
    pub(crate) fn mark_current_wallet_outpoints_classified_for_test(&mut self) {
        let changed = !self.ordinals_verified
            || !self.ordinals_metadata_complete
            || self.ordinals_verified_generation != Some(self.chain_state_generation);
        self.classified_outpoints = self
            .collect_utxo_outpoints()
            .into_iter()
            .filter_map(|(outpoint, _)| outpoint.parse().ok())
            .collect();
        self.ordinals_verified = true;
        self.ordinals_metadata_complete = true;
        self.ordinals_verified_generation = Some(self.chain_state_generation);
        self.ordinals_observed_at_unix = Some(wasm_now_secs());
        if changed {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }
    }

    /// Height of the wallet's local chain tip. Lets hosts that orchestrate
    /// ordinals syncs outside the wallet lock run the same indexer-lag check
    /// as `Self::sync_ordinals_protection` (available with feature `network`).
    #[must_use]
    pub fn chain_tip_height(&self) -> u32 {
        self.vault_wallet.local_chain().tip().height()
    }

    /// Fail-closed marker: drop ordinals protection verification. For hosts
    /// that detect a lagging ord indexer during a lock-free ordinals refresh —
    /// mirrors what the in-wallet sync methods do on that error path.
    pub fn mark_ordinals_unverified(&mut self) {
        #[cfg(feature = "network")]
        {
            self.verified_etchings = None;
            self.verified_inscriptions = None;
        }
        self.invalidate_asset_state();
    }

    /// Return `true` when the wallet uses unified addressing.
    pub fn is_unified(&self) -> bool {
        self.scheme == AddressScheme::Unified
    }

    /// Return the active derivation mode.
    #[must_use]
    pub fn derivation_mode(&self) -> DerivationMode {
        self.derivation_mode
    }

    /// Return the profile mode (`seed` vs `watch`).
    #[must_use]
    pub fn profile_mode(&self) -> ProfileMode {
        self.mode
    }

    /// Return the active payment address type.
    #[must_use]
    pub fn payment_address_type(&self) -> PaymentAddressType {
        self.payment_address_type
    }

    fn logical_account_path(&self, logical_account_index: u32) -> (u32, u32) {
        match self.derivation_mode {
            DerivationMode::Account => (logical_account_index, 0),
            DerivationMode::Index => (0, logical_account_index),
        }
    }

    pub(crate) fn active_receive_index(&self) -> u32 {
        self.logical_account_path(self.account_index).1
    }

    /// BDK numbers the only script in a fixed descriptor zero. BIP32 origins
    /// still carry the selected logical account index; never confuse the two.
    pub(crate) fn key_index(&self, descriptor_index: u32) -> u32 {
        match self.derivation_mode {
            DerivationMode::Account => descriptor_index,
            DerivationMode::Index => self.account_index,
        }
    }

    fn fixed_index(&self) -> Option<u32> {
        (self.derivation_mode == DerivationMode::Index).then_some(self.account_index)
    }

    pub(crate) fn active_derivation_account(&self) -> u32 {
        self.logical_account_path(self.account_index).0
    }

    pub(crate) fn dual_payment_purpose(&self) -> u32 {
        self.payment_address_type.purpose()
    }

    /// Reveal the selected receive paths for incremental sync. Account-mode
    /// profiles receive at child zero; index-mode descriptors already contain
    /// the selected child. In both cases BDK's primary script is index zero.
    pub(crate) fn ensure_primary_spks_revealed(&mut self) {
        let receive_index = 0;
        let _: Vec<_> = self
            .vault_wallet
            .reveal_addresses_to(KeychainKind::External, receive_index)
            .collect();
        if let Some(w) = &mut self.payment_wallet {
            let _: Vec<_> = w
                .reveal_addresses_to(KeychainKind::External, receive_index)
                .collect();
        }
    }

    /// Return `true` when wallet state indicates a full scan is needed.
    pub fn needs_full_scan(&self) -> bool {
        // If we have no transactions and the tip is at genesis (or missing), we likely need a full scan
        self.vault_wallet.local_chain().tip().height() == 0
    }

    /// Reveal and return the next taproot receive address.
    pub fn next_taproot_address(&mut self) -> Result<Address, String> {
        if let Some(address) = self.watched_address() {
            return Ok(address.clone());
        }

        if self.derivation_mode == DerivationMode::Index {
            return Ok(self.peek_taproot_address(0));
        }
        let info = self
            .vault_wallet
            .reveal_next_address(KeychainKind::External);
        Ok(info.address)
    }

    /// Return the next UNUSED taproot receive address (Sparrow-style): the lowest revealed address
    /// that has not received funds, revealing a fresh one only if every revealed address is used.
    /// Idempotent until the returned address is used. May reveal (mutating state) — persist after.
    pub fn next_unused_taproot_address(&mut self) -> Result<Address, String> {
        if let Some(address) = self.watched_address() {
            return Ok(address.clone());
        }
        if self.derivation_mode == DerivationMode::Index {
            return Ok(self.peek_taproot_address(0));
        }
        Ok(self
            .vault_wallet
            .next_unused_address(KeychainKind::External)
            .address)
    }

    /// Peek a taproot receive address at `index` without advancing state.
    pub fn peek_taproot_address(&self, index: u32) -> Address {
        if let Some(address) = self.watched_address() {
            let _ = index;
            return address.clone();
        }

        let resolved_index = if self.fixed_index().is_some() {
            0
        } else {
            index
        };
        self.vault_wallet
            .peek_address(KeychainKind::External, resolved_index)
            .address
    }

    /// Reveal and return the next payment address in dual mode.
    ///
    /// In unified mode this returns the next taproot address.
    pub fn get_payment_address(&mut self) -> Result<bitcoin::Address, String> {
        if self.scheme == AddressScheme::Dual {
            if self.derivation_mode == DerivationMode::Index {
                return self
                    .peek_payment_address(0)
                    .ok_or_else(|| "Payment wallet not initialized".to_string());
            }
            if let Some(wallet) = &mut self.payment_wallet {
                Ok(wallet.reveal_next_address(KeychainKind::External).address)
            } else {
                Err("Payment wallet not initialized".to_string())
            }
        } else {
            self.next_taproot_address()
        }
    }

    /// Peek a payment receive address at `index`.
    ///
    /// In unified mode this resolves to the taproot branch.
    pub fn peek_payment_address(&self, index: u32) -> Option<Address> {
        if self.scheme == AddressScheme::Dual {
            let resolved_index = if self.fixed_index().is_some() {
                0
            } else {
                index
            };
            self.payment_wallet.as_ref().map(|w| {
                w.peek_address(KeychainKind::External, resolved_index)
                    .address
            })
        } else {
            Some(self.peek_taproot_address(index))
        }
    }

    /// Peek the change (internal-keychain) addresses at `index`: taproot, then
    /// payment in dual mode. Empty for fixed-index and watched wallets, which
    /// have no change chain of their own.
    pub fn peek_change_addresses(&self, index: u32) -> Vec<Address> {
        if self.watched_address().is_some() || self.fixed_index().is_some() {
            return Vec::new();
        }
        let mut addresses = vec![
            self.vault_wallet
                .peek_address(KeychainKind::Internal, index)
                .address,
        ];
        if self.scheme == AddressScheme::Dual {
            if let Some(wallet) = &self.payment_wallet {
                addresses.push(wallet.peek_address(KeychainKind::Internal, index).address);
            }
        }
        addresses
    }

    /// Export a persistence snapshot containing merged loaded+staged changesets.
    pub fn export_changeset(&self) -> Result<ZincPersistence, String> {
        // 1. Vault: Start with loaded changeset, merge staged changes
        let mut vault_changeset = self.loaded_vault_changeset.clone();
        if let Some(staged) = self.vault_wallet.staged() {
            vault_changeset.merge(staged.clone());
        }

        // Ensure network and genesis are set (safety net for fresh wallets/empty state)
        let network = self.vault_wallet.network();
        vault_changeset.network = Some(network);

        // Ensure descriptors are set
        vault_changeset.descriptor = Some(
            self.vault_wallet
                .public_descriptor(KeychainKind::External)
                .clone(),
        );
        vault_changeset.change_descriptor = self.watch_index.is_none().then(|| {
            self.vault_wallet
                .public_descriptor(KeychainKind::Internal)
                .clone()
        });

        let genesis_hash = bitcoin::blockdata::constants::genesis_block(network)
            .header
            .block_hash();
        // Check if genesis is missing directly
        vault_changeset
            .local_chain
            .blocks
            .entry(0)
            .or_insert(Some(genesis_hash));

        // 2. Payment: Start with loaded changeset, merge staged changes
        let mut payment_changeset = self.loaded_payment_changeset.clone();

        if let Some(w) = &self.payment_wallet {
            // Ensure we have a base changeset to work with if we initialized one
            let mut pcs = payment_changeset.take().unwrap_or_default();

            if let Some(staged) = w.staged() {
                pcs.merge(staged.clone());
            }

            let net = w.network();
            pcs.network = Some(net);

            // Ensure descriptors are set for payment wallet
            pcs.descriptor = Some(w.public_descriptor(KeychainKind::External).clone());
            pcs.change_descriptor = Some(w.public_descriptor(KeychainKind::Internal).clone());

            let gen_hash = bitcoin::blockdata::constants::genesis_block(net)
                .header
                .block_hash();
            pcs.local_chain.blocks.entry(0).or_insert(Some(gen_hash));
            // Assign back to option
            payment_changeset = Some(pcs);
        } else {
            // If no payment wallet, ensure we don't persist stale data
            payment_changeset = None;
        }

        Ok(ZincPersistence {
            current_state: self.current_state.clone(),
            taproot: Some(vault_changeset),
            payment: payment_changeset,
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "../tests/address_ownership.rs"]
mod address_ownership_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
