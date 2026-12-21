//! Isolated secret-bearing key and signer boundary.
//!
//! `WalletSigner` owns `WalletKind` (including `WalletKind::Seed { master_xprv }`)
//! behind a private field so no sync, indexer, review, or transport module can
//! read raw extended private keys directly.

use crate::builder::{AddressScheme, DerivationMode, PaymentAddressType};
use crate::error::ZincError;
use crate::layout::{BranchSpec, LayoutSpec, ScriptKind};
use bdk_wallet::bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv, Xpub};
use bdk_wallet::bitcoin::secp256k1::{Secp256k1, SecretKey, XOnlyPublicKey};
use bdk_wallet::bitcoin::{Address, AddressType, Network};
use bdk_wallet::descriptor::IntoWalletDescriptor;
use bdk_wallet::miniscript::{Descriptor, DescriptorPublicKey};
use bdk_wallet::signer::SignersContainer;
use bdk_wallet::{KeychainKind, Wallet};
use std::str::FromStr;
use zeroize::Zeroizing;

/// Represents the cryptographic identity of the wallet.
pub enum WalletKind {
    /// Full signing capability with master private key.
    Seed {
        /// Master extended private key derived from the seed.
        master_xprv: Xpriv,
    },
    /// Hardware/watch-only wallet constructed from public descriptors.
    Hardware {
        /// The 4-byte master fingerprint of the hardware device.
        fingerprint: [u8; 4],
        /// External taproot descriptor for public key derivation.
        taproot_external: String,
        /// Optional external payment descriptor for public key derivation.
        payment_external: Option<String>,
    },
    /// Read-only capability bound to a single tracked address.
    WatchAddress(Address),
}

impl std::fmt::Debug for WalletKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Seed { .. } => f
                .debug_struct("Seed")
                .field("master_xprv", &"[REDACTED]")
                .finish(),
            Self::Hardware {
                fingerprint,
                payment_external,
                ..
            } => f
                .debug_struct("Hardware")
                .field("fingerprint", fingerprint)
                .field("taproot_external", &"[REDACTED]")
                .field(
                    "payment_external",
                    &payment_external.as_ref().map(|_| "[REDACTED]"),
                )
                .finish(),
            Self::WatchAddress(addr) => f.debug_tuple("WatchAddress").field(addr).finish(),
        }
    }
}

impl Drop for WalletKind {
    fn drop(&mut self) {
        if let Self::Seed { master_xprv } = self {
            master_xprv.private_key.non_secure_erase();
        }
    }
}

impl WalletKind {
    /// Returns true if this identity is read-only.
    #[must_use]
    pub fn is_watch(&self) -> bool {
        !matches!(self, Self::Seed { .. })
    }

    /// Derive external and internal descriptor strings for the vault and optional payment keychains.
    /// Returns (`vault_external`, `vault_internal`, `payment_external`, `payment_internal`).
    pub(crate) fn derive_descriptors(
        &self,
        scheme: AddressScheme,
        payment_type: PaymentAddressType,
        network: Network,
        account: u32,
        fixed_index: Option<u32>,
    ) -> Result<(String, String, Option<String>, Option<String>), String> {
        let coin_type = u32::from(network != Network::Bitcoin);

        match self {
            Self::Seed {
                master_xprv: master,
            } => {
                let layout = standard_signing_layout(scheme, DerivationMode::Account, payment_type);
                let descriptor = |branch: BranchSpec, chain| {
                    let path = Zeroizing::new(format!(
                        "{master}/{}'/{coin_type}'/{account}'",
                        branch.purpose
                    ));
                    public_descriptor_from_secret(
                        Zeroizing::new(branch.script.descriptor_at(
                            path.as_str(),
                            chain,
                            fixed_index,
                        )),
                        network,
                    )
                };
                let vault_ext = descriptor(layout.vault, 0)?;
                let vault_int = descriptor(layout.vault, 1)?;
                let (pay_ext, pay_int) = if let Some(branch) = layout.payment {
                    (Some(descriptor(branch, 0)?), Some(descriptor(branch, 1)?))
                } else {
                    (None, None)
                };
                Ok((vault_ext, vault_int, pay_ext, pay_int))
            }
            Self::Hardware {
                taproot_external,
                payment_external,
                ..
            } => Ok((
                taproot_external.clone(),
                taproot_external.replace("/0/*", "/1/*"),
                payment_external.clone(),
                payment_external.as_ref().map(|e| e.replace("/0/*", "/1/*")),
            )),
            Self::WatchAddress(address) => {
                // Only a stable key for BDK's descriptor-backed graph storage.
                // The watch index owns the already-tweaked script (wallet/watch.rs).
                let descriptor = taproot_watch_descriptor(address)?;
                Ok((descriptor.clone(), descriptor, None, None))
            }
        }
    }

    /// Derive descriptors for an explicit custom [`LayoutSpec`] (seed wallets only).
    pub(crate) fn derive_custom_layout_descriptors(
        &self,
        layout: &LayoutSpec,
        network: Network,
        derivation_account: u32,
        fixed_index: Option<u32>,
    ) -> Result<(String, String, Option<String>, Option<String>), String> {
        let Self::Seed { master_xprv } = self else {
            return Err("Custom layouts are only supported for seed wallets".to_string());
        };
        let coin_type = u32::from(network != Network::Bitcoin);
        let vault_path = Zeroizing::new(format!(
            "{master_xprv}/{}'/{coin_type}'/{derivation_account}'",
            layout.vault.purpose
        ));
        let vault_ext = public_descriptor_from_secret(
            Zeroizing::new(
                layout
                    .vault
                    .script
                    .descriptor_at(vault_path.as_str(), 0, fixed_index),
            ),
            network,
        )?;
        let vault_int = public_descriptor_from_secret(
            Zeroizing::new(
                layout
                    .vault
                    .script
                    .descriptor_at(vault_path.as_str(), 1, fixed_index),
            ),
            network,
        )?;
        let (payment_ext, payment_int) = match &layout.payment {
            Some(branch) => {
                let path = Zeroizing::new(format!(
                    "{master_xprv}/{}'/{coin_type}'/{derivation_account}'",
                    branch.purpose
                ));
                (
                    Some(public_descriptor_from_secret(
                        Zeroizing::new(branch.script.descriptor_at(path.as_str(), 0, fixed_index)),
                        network,
                    )?),
                    Some(public_descriptor_from_secret(
                        Zeroizing::new(branch.script.descriptor_at(path.as_str(), 1, fixed_index)),
                        network,
                    )?),
                )
            }
            None => (None, None),
        };
        Ok((vault_ext, vault_int, payment_ext, payment_int))
    }
}

/// Encapsulated cryptographic identity owned by `ZincWallet`.
///
/// The inner `WalletKind` (and any `master_xprv`) is strictly private to this
/// module so no other part of `zinc-core` can read raw private key material.
#[derive(Debug)]
pub(crate) struct WalletSigner {
    kind: WalletKind,
}

impl WalletSigner {
    pub(crate) fn new(kind: WalletKind) -> Self {
        Self { kind }
    }

    pub(crate) fn is_seed(&self) -> bool {
        matches!(self.kind, WalletKind::Seed { .. })
    }

    pub(crate) fn is_hardware(&self) -> bool {
        matches!(self.kind, WalletKind::Hardware { .. })
    }

    pub(crate) fn is_watch(&self) -> bool {
        self.kind.is_watch()
    }

    pub(crate) fn is_watch_address(&self) -> bool {
        matches!(self.kind, WalletKind::WatchAddress(_))
    }

    pub(crate) fn watched_address(&self) -> Option<&Address> {
        match &self.kind {
            WalletKind::WatchAddress(address) => Some(address),
            _ => None,
        }
    }

    pub(crate) fn hardware_descriptors(&self) -> Option<([u8; 4], &str, Option<&str>)> {
        match &self.kind {
            WalletKind::Hardware {
                fingerprint,
                taproot_external,
                payment_external,
            } => Some((
                *fingerprint,
                taproot_external.as_str(),
                payment_external.as_deref(),
            )),
            _ => None,
        }
    }

    /// Clone the seed identity for deriving sibling public account previews.
    /// Returns `None` for non-seed wallets.
    pub(crate) fn clone_seed_kind(&self) -> Option<WalletKind> {
        match &self.kind {
            WalletKind::Seed { master_xprv } => Some(WalletKind::Seed {
                master_xprv: *master_xprv,
            }),
            _ => None,
        }
    }

    /// Erase any live private key in place and replace the identity with a watch-only address.
    pub(crate) fn lock_to_watch_address(&mut self, watched_address: Address) {
        if let WalletKind::Seed { master_xprv } = &mut self.kind {
            master_xprv.private_key.non_secure_erase();
        }
        self.kind = WalletKind::WatchAddress(watched_address);
    }

    /// Build ephemeral BDK external+internal signer containers for one watch-only BDK `Wallet`.
    pub(crate) fn temporary_signers(
        &self,
        wallet: &Wallet,
        layout: LayoutSpec,
        account_index: u32,
        fixed_index: Option<u32>,
        branch: BranchSpec,
    ) -> Result<(SignersContainer, SignersContainer), String> {
        let WalletKind::Seed { master_xprv } = &self.kind else {
            return Err(ZincError::CapabilityMissing.to_string());
        };
        let (derivation_account, _) = layout.account_and_index(account_index);
        let coin_type = u32::from(wallet.network() != Network::Bitcoin);
        let account_path = Zeroizing::new(format!(
            "{master_xprv}/{}'/{coin_type}'/{derivation_account}'",
            branch.purpose
        ));
        let secp = wallet.secp_ctx();

        let build = |keychain: KeychainKind, chain: u32| -> Result<SignersContainer, String> {
            let secret_descriptor = Zeroizing::new(branch.script.descriptor_at(
                account_path.as_str(),
                chain,
                fixed_index,
            ));
            let (public_descriptor, keymap) = secret_descriptor
                .as_str()
                .into_wallet_descriptor(secp, wallet.network().into())
                .map_err(|_| "Failed to prepare temporary wallet signer".to_string())?;
            if &public_descriptor != wallet.public_descriptor(keychain) {
                return Err("Temporary signer does not match the watch-only wallet".to_string());
            }
            Ok(SignersContainer::build(
                keymap,
                wallet.public_descriptor(keychain),
                secp,
            ))
        };

        Ok((
            build(KeychainKind::External, 0)?,
            build(KeychainKind::Internal, 1)?,
        ))
    }

    /// Derive a public key (32-byte x-only hex for BIP-86, 33-byte compressed hex otherwise).
    pub(crate) fn derive_public_key_for_chain(
        &self,
        network: Network,
        purpose: u32,
        account: u32,
        chain: u32,
        index: u32,
    ) -> Result<String, String> {
        let secp = Secp256k1::new();

        match &self.kind {
            WalletKind::Seed { master_xprv } => {
                let coin_type = u32::from(network != Network::Bitcoin);
                let derivation_path = [
                    ChildNumber::from_hardened_idx(purpose)
                        .map_err(|e| format!("Invalid purpose index: {e}"))?,
                    ChildNumber::from_hardened_idx(coin_type)
                        .map_err(|e| format!("Invalid coin_type index: {e}"))?,
                    ChildNumber::from_hardened_idx(account)
                        .map_err(|e| format!("Invalid account index: {e}"))?,
                    ChildNumber::from_normal_idx(chain)
                        .map_err(|e| format!("Invalid chain index: {e}"))?,
                    ChildNumber::from_normal_idx(index)
                        .map_err(|e| format!("Invalid index: {e}"))?,
                ];

                let mut child_xprv = master_xprv
                    .derive_priv(&secp, &derivation_path)
                    .map_err(|e| format!("Key derivation failed: {e}"))?;

                let public_key = child_xprv.private_key.public_key(&secp);
                child_xprv.private_key.non_secure_erase();

                if purpose == 86 {
                    let (x_only, _parity) = public_key.x_only_public_key();
                    Ok(x_only.to_string())
                } else {
                    Ok(public_key.to_string())
                }
            }
            WalletKind::Hardware {
                taproot_external,
                payment_external,
                ..
            } => {
                let desc_str = if purpose == 86 {
                    taproot_external
                } else {
                    payment_external.as_ref().ok_or_else(|| {
                        "Payment descriptor missing for this hardware wallet".to_string()
                    })?
                };

                let xpub_start_part = if let Some(pos) = desc_str.find(']') {
                    &desc_str[pos + 1..]
                } else if let Some(pos) = desc_str.find('(') {
                    &desc_str[pos + 1..]
                } else {
                    desc_str
                };

                let xpub_end_pos = xpub_start_part.find('/').unwrap_or(xpub_start_part.len());
                let xpub_str = xpub_start_part[..xpub_end_pos].trim_end_matches(')');

                let xpub = Xpub::from_str(xpub_str).map_err(|e| {
                    format!("Failed to parse xpub from descriptor (part: {xpub_str}): {e}")
                })?;

                let derived_xpub = xpub
                    .derive_pub(
                        &secp,
                        &[
                            ChildNumber::from_normal_idx(0)
                                .map_err(|e| format!("Invalid chain index: {e}"))?,
                            ChildNumber::from_normal_idx(index)
                                .map_err(|e| format!("Invalid index: {e}"))?,
                        ],
                    )
                    .map_err(|e| format!("Failed to derive public key from xpub: {e}"))?;

                let public_key = derived_xpub.public_key;
                if purpose == 86 {
                    let (x_only, _parity) = public_key.x_only_public_key();
                    Ok(x_only.to_string())
                } else {
                    Ok(public_key.to_string())
                }
            }
            WalletKind::WatchAddress(address) => {
                if purpose != 86 {
                    return Err(ZincError::CapabilityMissing.to_string());
                }
                let output_key = taproot_output_key_from_address(address)
                    .map_err(|_| ZincError::CapabilityMissing.to_string())?;
                Ok(output_key.to_string())
            }
        }
    }

    /// Derive a single child secret key for audited signing/identity flows.
    pub(crate) fn derive_private_key(
        &self,
        network: Network,
        purpose: u32,
        account: u32,
        chain: u32,
        index: u32,
    ) -> Result<SecretKey, String> {
        let secp = Secp256k1::new();

        match &self.kind {
            WalletKind::Seed { master_xprv } => {
                let coin_type = u32::from(network != Network::Bitcoin);
                let derivation_path = [
                    ChildNumber::from_hardened_idx(purpose)
                        .map_err(|e| format!("Invalid purpose index: {e}"))?,
                    ChildNumber::from_hardened_idx(coin_type)
                        .map_err(|e| format!("Invalid coin_type index: {e}"))?,
                    ChildNumber::from_hardened_idx(account)
                        .map_err(|e| format!("Invalid account index: {e}"))?,
                    ChildNumber::from_normal_idx(chain)
                        .map_err(|e| format!("Invalid chain index: {e}"))?,
                    ChildNumber::from_normal_idx(index)
                        .map_err(|e| format!("Invalid index: {e}"))?,
                ];

                let child_xprv = master_xprv
                    .derive_priv(&secp, &derivation_path)
                    .map_err(|e| format!("Key derivation failed: {e}"))?;

                Ok(child_xprv.private_key)
            }
            _ => Err("Private key derivation not supported for this wallet kind".to_string()),
        }
    }

    /// Derive a public account descriptor with master-fingerprint origin for Companion export.
    pub(crate) fn derive_companion_public_descriptor(
        &self,
        network: Network,
        derivation_mode: DerivationMode,
        derivation_account: u32,
        fixed_index: u32,
        purpose: u32,
        script: ScriptKind,
        chain: u32,
    ) -> Result<String, String> {
        let WalletKind::Seed { master_xprv } = &self.kind else {
            return Err("Companion export requires an unlocked seed wallet".to_string());
        };
        let coin_type = u32::from(network != Network::Bitcoin);
        let suffix = match derivation_mode {
            DerivationMode::Account => format!("{chain}/*"),
            DerivationMode::Index => format!("{chain}/{fixed_index}"),
        };
        let path = DerivationPath::from(vec![
            ChildNumber::from_hardened_idx(purpose)
                .map_err(|_| "Companion purpose is out of range".to_string())?,
            ChildNumber::from_hardened_idx(coin_type)
                .map_err(|_| "Companion coin type is out of range".to_string())?,
            ChildNumber::from_hardened_idx(derivation_account)
                .map_err(|_| "Companion account is out of range".to_string())?,
        ]);
        let secp = Secp256k1::new();
        let mut account_xpriv = master_xprv
            .derive_priv(&secp, &path)
            .map_err(|_| "Companion account derivation failed".to_string())?;
        let result = (|| {
            let account_xpub = Xpub::from_priv(&secp, &account_xpriv);
            let fingerprint = master_xprv.fingerprint(&secp);
            let key = format!(
                "[{fingerprint}/{purpose}'/{coin_type}'/{derivation_account}']{account_xpub}/{suffix}"
            );
            let unchecked = match script {
                ScriptKind::Tr => format!("tr({key})"),
                ScriptKind::Wpkh => format!("wpkh({key})"),
                _ => return Err("Unsupported Companion script type".to_string()),
            };
            Descriptor::<DescriptorPublicKey>::from_str(&unchecked)
                .map_err(|_| "Companion public descriptor was rejected".to_string())
                .map(|descriptor| descriptor.to_string())
        })();
        account_xpriv.private_key.non_secure_erase();
        result
    }

    /// Return the 4-byte master fingerprint for an unlocked seed wallet.
    pub(crate) fn seed_master_fingerprint(&self) -> Result<[u8; 4], String> {
        let WalletKind::Seed { master_xprv } = &self.kind else {
            return Err("Companion export requires an unlocked seed wallet".to_string());
        };
        let secp = Secp256k1::new();
        Ok(master_xprv.fingerprint(&secp).to_bytes())
    }

    #[cfg(test)]
    pub(crate) fn set_kind_for_test(&mut self, kind: WalletKind) {
        self.kind = kind;
    }

    #[cfg(test)]
    pub(crate) fn mutate_hardware_fingerprint_for_test(
        &mut self,
        f: impl FnOnce(&mut [u8; 4]),
    ) -> bool {
        if let WalletKind::Hardware { fingerprint, .. } = &mut self.kind {
            f(fingerprint);
            true
        } else {
            false
        }
    }
}

pub(crate) fn public_descriptor_from_secret(
    secret_descriptor: Zeroizing<String>,
    network: Network,
) -> Result<String, String> {
    let secp = Secp256k1::new();
    let (descriptor, _) = secret_descriptor
        .as_str()
        .into_wallet_descriptor(&secp, network.into())
        .map_err(|_| "Failed to derive public wallet descriptor".to_string())?;
    Ok(descriptor.to_string())
}

pub(crate) fn validate_public_hardware_descriptor(
    label: &str,
    descriptor: &str,
) -> Result<(), String> {
    descriptor
        .parse::<Descriptor<DescriptorPublicKey>>()
        .map_err(|_| {
            format!("{label} hardware descriptor must be valid and contain public keys only")
        })?;
    Ok(())
}

pub(crate) fn validate_public_hardware_descriptors(
    taproot_external: &str,
    taproot_internal: &str,
    payment_external: Option<&str>,
    payment_internal: Option<&str>,
) -> Result<(), String> {
    validate_public_hardware_descriptor("taproot external", taproot_external)?;
    validate_public_hardware_descriptor("taproot internal", taproot_internal)?;
    if let Some(descriptor) = payment_external {
        validate_public_hardware_descriptor("payment external", descriptor)?;
    }
    if let Some(descriptor) = payment_internal {
        validate_public_hardware_descriptor("payment internal", descriptor)?;
    }
    Ok(())
}

pub(crate) fn standard_signing_layout(
    scheme: AddressScheme,
    derivation_mode: DerivationMode,
    payment_type: PaymentAddressType,
) -> LayoutSpec {
    let payment = (scheme == AddressScheme::Dual).then(|| BranchSpec {
        purpose: payment_type.purpose(),
        script: match payment_type {
            PaymentAddressType::NativeSegwit => ScriptKind::Wpkh,
            PaymentAddressType::NestedSegwit => ScriptKind::ShWpkh,
            PaymentAddressType::Legacy => ScriptKind::Pkh,
        },
    });

    LayoutSpec {
        vault: BranchSpec {
            purpose: 86,
            script: ScriptKind::Tr,
        },
        payment,
        derivation_mode,
    }
}

pub(crate) fn taproot_output_key_from_address(address: &Address) -> Result<XOnlyPublicKey, String> {
    if address.address_type() != Some(AddressType::P2tr) {
        return Err(
            "Address watch mode currently supports taproot (bc1p/tb1p/bcrt1p) addresses only"
                .to_string(),
        );
    }

    let witness_program = address
        .witness_program()
        .ok_or_else(|| "Taproot address missing witness program".to_string())?;
    let key_bytes = witness_program.program().as_bytes();
    if key_bytes.len() != 32 {
        return Err(format!(
            "Invalid taproot witness program length: {}",
            key_bytes.len()
        ));
    }

    XOnlyPublicKey::from_slice(key_bytes).map_err(|e| format!("Invalid taproot output key: {e}"))
}

pub(crate) fn taproot_watch_descriptor(address: &Address) -> Result<String, String> {
    let output_key = taproot_output_key_from_address(address)?;
    Ok(format!("tr({output_key})"))
}
