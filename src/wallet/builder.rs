//! `WalletBuilder` and `ZincPersistence` construction/hydration.

use super::{
    AddressScheme, DerivationMode, PaymentAddressType, ProfileMode, ScanPolicy, Seed64, WalletKind,
    ZincMnemonic, ZincWallet,
};
use crate::error::ZincError;
use crate::keys::signer::{
    standard_signing_layout, validate_public_hardware_descriptors, WalletSigner,
};
use bdk_wallet::{KeychainKind, Wallet};
use bitcoin::address::{AddressType, NetworkUnchecked};
use bitcoin::{Address, Network};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

fn payment_descriptor_for_xpub(
    xpub: &bdk_wallet::bitcoin::bip32::Xpub,
    address_type: PaymentAddressType,
    chain: u32,
) -> String {
    match address_type {
        PaymentAddressType::NativeSegwit => format!("wpkh({xpub}/{chain}/*)"),
        PaymentAddressType::NestedSegwit => format!("sh(wpkh({xpub}/{chain}/*))"),
        PaymentAddressType::Legacy => format!("pkh({xpub}/{chain}/*)"),
    }
}

fn parse_extended_public_key(xpub: &str) -> Result<bdk_wallet::bitcoin::bip32::Xpub, String> {
    use bdk_wallet::bitcoin::bip32::Xpub;

    if let Ok(parsed) = Xpub::from_str(xpub) {
        return Ok(parsed);
    }

    let mut data = bdk_wallet::bitcoin::base58::decode_check(xpub)
        .map_err(|e| format!("Invalid extended public key: {e}"))?;
    if data.len() != 78 {
        return Err(format!(
            "Invalid extended public key payload length: {} (expected 78)",
            data.len()
        ));
    }

    let version: [u8; 4] = [data[0], data[1], data[2], data[3]];
    let normalized_version = match version {
        // mainnet xpub/ypub/zpub/Ypub/Zpub variants
        [0x04, 0x88, 0xB2, 0x1E]
        | [0x04, 0x9D, 0x7C, 0xB2]
        | [0x04, 0xB2, 0x47, 0x46]
        | [0x02, 0x95, 0xB4, 0x3F]
        | [0x02, 0xAA, 0x7E, 0xD3] => [0x04, 0x88, 0xB2, 0x1E],
        // testnet/signet tpub/upub/vpub/Upub/Vpub variants
        [0x04, 0x35, 0x87, 0xCF]
        | [0x04, 0x4A, 0x52, 0x62]
        | [0x04, 0x5F, 0x1C, 0xF6]
        | [0x02, 0x42, 0x89, 0xEF]
        | [0x02, 0x57, 0x54, 0x83] => [0x04, 0x35, 0x87, 0xCF],
        _ => {
            return Err(
                "Unsupported extended public key prefix (expected xpub/ypub/zpub/tpub/upub/vpub)"
                    .to_string(),
            );
        }
    };

    data[0..4].copy_from_slice(&normalized_version);
    Xpub::decode(&data).map_err(|e| format!("Invalid extended public key: {e}"))
}

/// Builder for constructing a `ZincWallet` from identity, network, and options.
pub struct WalletBuilder {
    network: Network,
    kind: Option<WalletKind>,
    mode: ProfileMode,
    scheme: AddressScheme,
    derivation_mode: DerivationMode,
    payment_address_type: PaymentAddressType,
    persistence: Option<ZincPersistence>,
    account_index: u32,
    scan_policy: ScanPolicy,
    // Private → semver-free. Set via with_layout(); overrides the default
    // BIP-86/84 descriptor derivation for Seed wallets.
    custom_layout: Option<crate::layout::LayoutSpec>,
}

/// Builder for constructing a `ZincWallet` from identity, network, and options.
impl WalletBuilder {
    /// Create a new builder for the specified network.
    #[must_use]
    pub fn new(network: Network) -> Self {
        Self {
            network,
            kind: None,
            mode: ProfileMode::Seed,
            scheme: AddressScheme::Unified,
            derivation_mode: DerivationMode::Account,
            payment_address_type: PaymentAddressType::NativeSegwit,
            persistence: None,
            account_index: 0,
            scan_policy: ScanPolicy::default(),
            custom_layout: None,
        }
    }

    /// Shortcut for creating a builder from a mnemonic phrase.
    pub fn from_mnemonic(network: Network, mnemonic: &ZincMnemonic) -> Self {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let seed = mnemonic.to_seed("");
        let master_xprv = Xpriv::new_master(network, seed.as_ref()).expect("valid seed");
        Self::new(network).kind(WalletKind::Seed { master_xprv })
    }

    /// Create a builder from a mnemonic and an optional BIP-39 passphrase.
    ///
    /// An empty passphrase builds exactly the wallet [`Self::from_mnemonic`] builds. A
    /// passphrase longer than [`crate::keys::MAX_BIP39_PASSPHRASE_BYTES`] is refused.
    pub fn from_mnemonic_with_passphrase(
        network: Network,
        mnemonic: &ZincMnemonic,
        passphrase: &str,
    ) -> Result<Self, ZincError> {
        let seed = mnemonic.to_seed_with_passphrase(passphrase)?;
        Ok(Self::from_seed(network, Seed64::from_array(*seed)))
    }

    /// Shortcut for creating a builder from a seed (used by discovery).
    pub fn from_seed(network: Network, seed: Seed64) -> Self {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let master_xprv = Xpriv::new_master(network, seed.as_ref()).expect("valid seed");
        Self::new(network).kind(WalletKind::Seed { master_xprv })
    }

    /// Shortcut for creating a builder for watch-only profiles.
    pub fn from_watch_only(network: Network) -> Self {
        Self::new(network).mode(ProfileMode::Watch)
    }

    /// Set the watch address for single-address watch profiles.
    pub fn with_watch_address(mut self, address: &str) -> Result<Self, String> {
        let addr = address
            .parse::<Address<NetworkUnchecked>>()
            .map_err(|e| format!("Invalid address: {e}"))?
            .require_network(self.network)
            .map_err(|e| format!("Network mismatch: {e}"))?;

        if addr.address_type() != Some(AddressType::P2tr) {
            return Err(
                "Address watch mode currently supports taproot (bc1p/tb1p/bcrt1p) addresses only"
                    .to_string(),
            );
        }

        self.kind = Some(WalletKind::WatchAddress(addr));
        Ok(self)
    }

    /// Adopt a discovered derivation layout: descriptors come from the
    /// layout's branches instead of the default BIP-86/84 pair, and scheme /
    /// derivation mode / payment address type are forced to what the layout
    /// implies. Seed wallets only — a layout describes how a seed was used.
    pub fn with_layout(mut self, layout: crate::layout::LayoutSpec) -> Result<Self, String> {
        layout.validate()?;
        self.derivation_mode = layout.derivation_mode;
        self.scheme = if layout.payment.is_some() {
            AddressScheme::Dual
        } else {
            AddressScheme::Unified
        };
        if let Some(payment_type) = layout.implied_payment_address_type() {
            self.payment_address_type = payment_type;
        }
        self.custom_layout = Some(layout);
        Ok(self)
    }

    /// Set the account xpub for watch-only profiles.
    pub fn with_xpub(mut self, xpub: &str) -> Result<Self, String> {
        let parsed = parse_extended_public_key(xpub)?;
        let taproot_desc = format!("tr({parsed}/0/*)");
        let payment_desc = payment_descriptor_for_xpub(&parsed, self.payment_address_type, 0);
        self.kind = Some(WalletKind::Hardware {
            fingerprint: [0, 0, 0, 0],
            taproot_external: taproot_desc,
            payment_external: Some(payment_desc),
        });
        Ok(self)
    }

    /// Set the explicit taproot account xpub for dual-account watch profiles.
    pub fn with_taproot_xpub(mut self, xpub: &str) -> Result<Self, String> {
        let parsed = parse_extended_public_key(xpub)?;
        let taproot_desc = format!("tr({parsed}/0/*)");

        let mut kind = self.kind.take().unwrap_or(WalletKind::Hardware {
            fingerprint: [0, 0, 0, 0],
            taproot_external: String::new(),
            payment_external: None,
        });

        if let WalletKind::Hardware {
            ref mut taproot_external,
            ..
        } = kind
        {
            *taproot_external = taproot_desc;
        }

        self.kind = Some(kind);
        Ok(self)
    }

    /// Set the explicit payment account xpub for dual-account watch profiles.
    pub fn with_payment_xpub(mut self, xpub: &str) -> Result<Self, String> {
        let parsed = parse_extended_public_key(xpub)?;
        let payment_desc = payment_descriptor_for_xpub(&parsed, self.payment_address_type, 0);

        let mut kind = self.kind.take().unwrap_or(WalletKind::Hardware {
            fingerprint: [0, 0, 0, 0],
            taproot_external: String::new(),
            payment_external: None,
        });

        if let WalletKind::Hardware {
            ref mut payment_external,
            ..
        } = kind
        {
            *payment_external = Some(payment_desc);
        }

        self.kind = Some(kind);
        Ok(self)
    }

    /// Set the wallet's cryptographic identity.
    #[must_use]
    pub fn kind(mut self, kind: WalletKind) -> Self {
        self.kind = Some(kind);
        self
    }

    /// Set the operational mode (`seed` vs `watch`).
    #[must_use]
    pub fn mode(mut self, mode: ProfileMode) -> Self {
        self.mode = mode;
        self
    }

    /// Set the address scheme (`unified` vs `dual`).
    #[must_use]
    pub fn with_scheme(mut self, scheme: AddressScheme) -> Self {
        self.scheme = scheme;
        self
    }

    /// Set the account derivation mode (`account` vs `index`).
    #[must_use]
    pub fn with_derivation_mode(mut self, mode: DerivationMode) -> Self {
        self.derivation_mode = mode;
        self
    }

    /// Set the payment address type for dual-scheme wallets.
    #[must_use]
    pub fn with_payment_address_type(mut self, address_type: PaymentAddressType) -> Self {
        self.payment_address_type = address_type;
        self
    }

    /// Set the account index to use for derivation.
    #[must_use]
    pub fn with_account_index(mut self, index: u32) -> Self {
        self.account_index = index;
        self
    }

    /// Set the scan policy for address discovery.
    #[must_use]
    pub fn scan_policy(mut self, policy: ScanPolicy) -> Self {
        self.scan_policy = policy;
        self
    }

    /// Set the persistence snapshot to load.
    pub fn with_persistence(mut self, persistence_json: &str) -> Result<Self, String> {
        let persistence: ZincPersistence = serde_json::from_str(persistence_json)
            .map_err(|e| format!("Failed to parse persistence JSON: {e}"))?;
        self.persistence = Some(persistence);
        Ok(self)
    }

    /// Set the persistence snapshot to load directly.
    #[must_use]
    pub fn persistence(mut self, persistence: ZincPersistence) -> Self {
        self.persistence = Some(persistence);
        self
    }

    /// Build the `ZincWallet` instance.
    pub fn build(mut self) -> Result<ZincWallet, String> {
        let kind = self
            .kind
            .ok_or_else(|| "Wallet identity must be set".to_string())?;

        let mut scheme = self.scheme;
        if let WalletKind::WatchAddress(address) = &kind {
            if scheme == AddressScheme::Dual {
                return Err("Address watch profiles support unified scheme only".to_string());
            }
            scheme = AddressScheme::Unified;
            // Legacy snapshots observed the descriptor's re-tweaked script.
            // Drop the entire graph and its tip, not just the display cache.
            let expected = super::watch::identity(self.network, address);
            self.persistence = self.persistence.filter(|p| {
                p.payment.is_none()
                    && p.taproot.as_ref().is_some_and(|cs| {
                        cs.network == Some(self.network) && cs.change_descriptor.is_none()
                    })
                    && p.current_state
                        .as_ref()
                        .is_some_and(|s| s.matches_watch(&expected, &address.script_pubkey()))
            });
        }

        let derivation_account = match self.derivation_mode {
            DerivationMode::Account => self.account_index,
            DerivationMode::Index => 0,
        };

        let signing_layout = matches!(&kind, WalletKind::Seed { .. }).then(|| {
            self.custom_layout.unwrap_or_else(|| {
                standard_signing_layout(scheme, self.derivation_mode, self.payment_address_type)
            })
        });

        let fixed_index =
            (self.derivation_mode == DerivationMode::Index).then_some(self.account_index);
        let (vault_ext, vault_int, payment_ext, payment_int) = match &self.custom_layout {
            Some(layout) => kind.derive_custom_layout_descriptors(
                layout,
                self.network,
                derivation_account,
                fixed_index,
            )?,
            None => kind.derive_descriptors(
                scheme,
                self.payment_address_type,
                self.network,
                derivation_account,
                fixed_index,
            )?,
        };

        if matches!(&kind, WalletKind::Hardware { .. }) {
            validate_public_hardware_descriptors(
                &vault_ext,
                &vault_int,
                payment_ext.as_deref(),
                payment_int.as_deref(),
            )?;
        }

        // 1. Vault (Taproot) wallet
        let (vault_wallet, loaded_vault_changeset) = if let Some(p) = &self.persistence {
            if let Some(changeset) = &p.taproot {
                let mut loader =
                    Wallet::load().descriptor(KeychainKind::External, Some(vault_ext.clone()));

                if !matches!(kind, WalletKind::WatchAddress(_)) {
                    loader = loader.descriptor(KeychainKind::Internal, Some(vault_int.clone()));
                }

                let res = loader.load_wallet_no_persist(changeset.clone());

                if let Ok(Some(w)) = res {
                    (w, changeset.clone())
                } else {
                    let creator = if matches!(kind, WalletKind::WatchAddress(_)) {
                        Wallet::create_single(vault_ext)
                    } else {
                        Wallet::create(vault_ext, vault_int)
                    };
                    let w = creator
                        .network(self.network)
                        .create_wallet_no_persist()
                        .map_err(|e| format!("Failed to create taproot wallet: {e}"))?;
                    (w, bdk_wallet::ChangeSet::default())
                }
            } else {
                let creator = if matches!(kind, WalletKind::WatchAddress(_)) {
                    Wallet::create_single(vault_ext)
                } else {
                    Wallet::create(vault_ext, vault_int)
                };
                let w = creator
                    .network(self.network)
                    .create_wallet_no_persist()
                    .map_err(|e| format!("Failed to create taproot wallet: {e}"))?;
                (w, bdk_wallet::ChangeSet::default())
            }
        } else {
            let creator = if matches!(kind, WalletKind::WatchAddress(_)) {
                Wallet::create_single(vault_ext)
            } else {
                Wallet::create(vault_ext, vault_int)
            };
            let w = creator
                .network(self.network)
                .create_wallet_no_persist()
                .map_err(|e| format!("Failed to create taproot wallet: {e}"))?;
            (w, bdk_wallet::ChangeSet::default())
        };

        // 2. Payment wallet (optional, for dual-scheme)
        let (payment_wallet, loaded_payment_changeset) =
            if let (Some(pay_ext), Some(pay_int)) = (payment_ext, payment_int) {
                let (wallet, changeset) = if let Some(p) = &self.persistence {
                    if let Some(changeset) = &p.payment {
                        let res = Wallet::load()
                            .descriptor(KeychainKind::External, Some(pay_ext.clone()))
                            .descriptor(KeychainKind::Internal, Some(pay_int.clone()))
                            .load_wallet_no_persist(changeset.clone());

                        if let Ok(Some(w)) = res {
                            (w, Some(changeset.clone()))
                        } else {
                            let w = Wallet::create(pay_ext, pay_int)
                                .network(self.network)
                                .create_wallet_no_persist()
                                .map_err(|e| format!("Failed to create payment wallet: {e}"))?;
                            (w, None)
                        }
                    } else {
                        let w = Wallet::create(pay_ext, pay_int)
                            .network(self.network)
                            .create_wallet_no_persist()
                            .map_err(|e| format!("Failed to create payment wallet: {e}"))?;
                        (w, None)
                    }
                } else {
                    let w = Wallet::create(pay_ext, pay_int)
                        .network(self.network)
                        .create_wallet_no_persist()
                        .map_err(|e| format!("Failed to create payment wallet: {e}"))?;
                    (w, None)
                };
                (Some(wallet), changeset)
            } else {
                (None, None)
            };

        let mut wallet = ZincWallet {
            watch_index: matches!(kind, WalletKind::WatchAddress(_)).then(Box::default),
            #[cfg(feature = "network")]
            activity_pager: None,
            activity_serial: 0,
            activity_first_page: None,
            activity_pages: std::collections::BTreeMap::new(),
            current_state: None,
            transaction_inputs: None,
            #[cfg(feature = "network")]
            ord_state: Default::default(),
            #[cfg(feature = "network")]
            idle_refresh: Default::default(),
            sale_reviews: Default::default(),
            authorization_reviews: Default::default(),
            purchase_reviews: Default::default(),
            generic_reviews: Default::default(),
            generic_review_captures: Default::default(),
            dapp_read_generation: 0,
            vault_wallet,
            payment_wallet,
            scheme: self.scheme,
            derivation_mode: self.derivation_mode,
            payment_address_type: self.payment_address_type,
            loaded_vault_changeset,
            loaded_payment_changeset,
            account_index: self.account_index,
            mode: self.mode,
            scan_policy: self.scan_policy,
            primary_address_scope: false,
            inscribed_utxos: std::collections::HashSet::default(),
            rare_sat_outpoints: std::collections::HashMap::new(),
            inscriptions: Vec::new(),
            rune_balances: Vec::new(),
            outpoint_runes: std::collections::HashMap::new(),
            #[cfg(feature = "network")]
            verified_etchings: None,
            #[cfg(feature = "network")]
            verified_inscriptions: None,
            rune_info_cache: std::collections::HashMap::new(),
            ordinals_verified: false,
            ordinals_metadata_complete: false,
            chain_state_generation: 0,
            wallet_data_generation: 0,
            asset_data_generation: 0,
            chain_observed_at_unix: None,
            ordinals_verified_generation: None,
            ordinals_observed_at_unix: None,
            classified_outpoints: std::collections::HashSet::new(),
            cancellation_input_assets: None,
            cancellation_target: None,
            signer: WalletSigner::new(kind),
            signing_layout,
            is_syncing: false,
            sync_latch_started_at_ms: 0.0,
            account_generation: 0,
            force_next_full: false,
        };
        wallet.rebuild_watch_index();
        wallet.ensure_primary_spks_revealed();
        wallet.restore_current_state(self.persistence.and_then(|p| p.current_state));
        Ok(wallet)
    }

    /// Build a hardware wallet profile from public descriptors.
    pub fn build_hardware(
        self,
        fingerprint_hex: &str,
        taproot_external_desc: String,
        taproot_internal_desc: String,
        payment_external_desc: Option<String>,
        payment_internal_desc: Option<String>,
    ) -> Result<ZincWallet, String> {
        let fingerprint_vec =
            hex::decode(fingerprint_hex).map_err(|e| format!("Invalid fingerprint hex: {e}"))?;
        let fingerprint: [u8; 4] = fingerprint_vec
            .try_into()
            .map_err(|_| "Fingerprint must be 4 bytes".to_string())?;

        let network = self.network;
        let account_index = self.account_index;
        let persistence = self.persistence;

        validate_public_hardware_descriptors(
            &taproot_external_desc,
            &taproot_internal_desc,
            payment_external_desc.as_deref(),
            payment_internal_desc.as_deref(),
        )?;

        let scheme = if payment_external_desc.is_some() {
            AddressScheme::Dual
        } else {
            AddressScheme::Unified
        };

        // 1. Vault (Taproot) wallet from public descriptors
        let (vault_wallet, loaded_vault_changeset) = if let Some(p) = &persistence {
            if let Some(changeset) = &p.taproot {
                let res = Wallet::load()
                    .descriptor(KeychainKind::External, Some(taproot_external_desc.clone()))
                    .descriptor(KeychainKind::Internal, Some(taproot_internal_desc.clone()))
                    .load_wallet_no_persist(changeset.clone());

                if let Ok(Some(w)) = res {
                    (w, changeset.clone())
                } else {
                    let w = Wallet::create(
                        taproot_external_desc.clone(),
                        taproot_internal_desc.clone(),
                    )
                    .network(network)
                    .create_wallet_no_persist()
                    .map_err(|e| format!("Failed to create taproot wallet from descriptor: {e}"))?;
                    (w, bdk_wallet::ChangeSet::default())
                }
            } else {
                let w =
                    Wallet::create(taproot_external_desc.clone(), taproot_internal_desc.clone())
                        .network(network)
                        .create_wallet_no_persist()
                        .map_err(|e| {
                            format!("Failed to create taproot wallet from descriptor: {e}")
                        })?;
                (w, bdk_wallet::ChangeSet::default())
            }
        } else {
            let w = Wallet::create(taproot_external_desc.clone(), taproot_internal_desc.clone())
                .network(network)
                .create_wallet_no_persist()
                .map_err(|e| format!("Failed to create taproot wallet from descriptor: {e}"))?;
            (w, bdk_wallet::ChangeSet::default())
        };

        // 2. Payment wallet (optional, for dual-scheme)
        let (payment_wallet, loaded_payment_changeset) = if let (Some(pay_ext), Some(pay_int)) =
            (&payment_external_desc, &payment_internal_desc)
        {
            let (wallet, changeset) = if let Some(p) = &persistence {
                if let Some(changeset) = &p.payment {
                    let res = Wallet::load()
                        .descriptor(KeychainKind::External, Some(pay_ext.clone()))
                        .descriptor(KeychainKind::Internal, Some(pay_int.clone()))
                        .load_wallet_no_persist(changeset.clone());

                    if let Ok(Some(w)) = res {
                        (w, Some(changeset.clone()))
                    } else {
                        let w = Wallet::create(pay_ext.clone(), pay_int.clone())
                            .network(network)
                            .create_wallet_no_persist()
                            .map_err(|e| {
                                format!("Failed to create payment wallet from descriptor: {e}")
                            })?;
                        (w, None)
                    }
                } else {
                    let w = Wallet::create(pay_ext.clone(), pay_int.clone())
                        .network(network)
                        .create_wallet_no_persist()
                        .map_err(|e| {
                            format!("Failed to create payment wallet from descriptor: {e}")
                        })?;
                    (w, None)
                }
            } else {
                let w = Wallet::create(pay_ext.clone(), pay_int.clone())
                    .network(network)
                    .create_wallet_no_persist()
                    .map_err(|e| format!("Failed to create payment wallet from descriptor: {e}"))?;
                (w, None)
            };
            (Some(wallet), changeset)
        } else {
            (None, None)
        };

        let mut wallet = ZincWallet {
            watch_index: None,
            #[cfg(feature = "network")]
            activity_pager: None,
            activity_serial: 0,
            activity_first_page: None,
            activity_pages: std::collections::BTreeMap::new(),
            current_state: None,
            transaction_inputs: None,
            #[cfg(feature = "network")]
            ord_state: Default::default(),
            #[cfg(feature = "network")]
            idle_refresh: Default::default(),
            sale_reviews: Default::default(),
            authorization_reviews: Default::default(),
            purchase_reviews: Default::default(),
            generic_reviews: Default::default(),
            generic_review_captures: Default::default(),
            dapp_read_generation: 0,
            vault_wallet,
            payment_wallet,
            scheme,
            derivation_mode: self.derivation_mode,
            payment_address_type: self.payment_address_type,
            loaded_vault_changeset,
            loaded_payment_changeset,
            account_index,
            mode: ProfileMode::Watch,
            scan_policy: self.scan_policy,
            primary_address_scope: false,
            inscribed_utxos: std::collections::HashSet::default(),
            rare_sat_outpoints: std::collections::HashMap::new(),
            inscriptions: Vec::new(),
            rune_balances: Vec::new(),
            outpoint_runes: std::collections::HashMap::new(),
            #[cfg(feature = "network")]
            verified_etchings: None,
            #[cfg(feature = "network")]
            verified_inscriptions: None,
            rune_info_cache: std::collections::HashMap::new(),
            ordinals_verified: false,
            ordinals_metadata_complete: false,
            chain_state_generation: 0,
            wallet_data_generation: 0,
            asset_data_generation: 0,
            chain_observed_at_unix: None,
            ordinals_verified_generation: None,
            ordinals_observed_at_unix: None,
            classified_outpoints: std::collections::HashSet::new(),
            cancellation_input_assets: None,
            cancellation_target: None,
            signer: WalletSigner::new(WalletKind::Hardware {
                fingerprint,
                taproot_external: taproot_external_desc,
                payment_external: payment_external_desc,
            }),
            signing_layout: None,
            is_syncing: false,
            sync_latch_started_at_ms: 0.0,
            account_generation: 0,
            force_next_full: false,
        };
        wallet.ensure_primary_spks_revealed();
        wallet.restore_current_state(persistence.and_then(|p| p.current_state));
        Ok(wallet)
    }
}

/// Serializable persistence snapshot for taproot/payment wallet changesets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ZincPersistence {
    /// Current-output cache; old full-history persistence has no such filter.
    #[serde(default)]
    pub current_state: Option<crate::current_state::CurrentStateSnapshot>,
    /// Merged changeset for the taproot wallet.
    pub taproot: Option<bdk_wallet::ChangeSet>,
    /// Merged changeset for the optional payment wallet.
    pub payment: Option<bdk_wallet::ChangeSet>,
}
