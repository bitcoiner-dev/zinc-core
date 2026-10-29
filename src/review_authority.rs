//! A sealed review belongs to one installed signing profile. Public descriptors
//! permit external review; they never permit software key use or device success.
use crate::builder::{DerivationMode, WalletKind, ZincWallet};
use bdk_wallet::KeychainKind;

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ReviewAuthority {
    external: bool,
    network: bitcoin::Network,
    mode: DerivationMode,
    index: u32,
    descriptors: Vec<String>,
}

/// Existing fixtures already hold public-only BDK wallets. Remove their seed
/// owner and software layout to exercise hardware review without new secrets.
#[cfg(test)]
pub(crate) fn use_hardware_profile(wallet: &mut ZincWallet) {
    let fingerprint = wallet.public_account_keys().unwrap()[0].fingerprint;
    let taproot_external = wallet
        .vault_wallet
        .public_descriptor(KeychainKind::External)
        .to_string();
    let payment_external = wallet
        .payment_wallet
        .as_ref()
        .map(|wallet| wallet.public_descriptor(KeychainKind::External).to_string());
    wallet.kind = WalletKind::Hardware {
        fingerprint: *fingerprint.as_bytes(),
        taproot_external,
        payment_external,
    };
    wallet.signing_layout = None;
}

impl ReviewAuthority {
    pub(crate) fn capture(wallet: &ZincWallet, external: bool) -> Result<Self, String> {
        let supported = if external {
            matches!(wallet.kind, WalletKind::Hardware { .. }) && wallet.signing_layout.is_none()
        } else {
            matches!(wallet.kind, WalletKind::Seed { .. }) && wallet.signing_layout.is_some()
        };
        if !supported {
            return Err("signing.capability_missing".into());
        }
        // Validate the installed public origins and both branches, including
        // the hardware fingerprint, before capturing their exact descriptors.
        wallet.public_account_keys()?;
        Ok(Self {
            external,
            network: wallet.network(),
            mode: wallet.derivation_mode,
            index: wallet.account_index,
            descriptors: std::iter::once(&wallet.vault_wallet)
                .chain(wallet.payment_wallet.iter())
                .flat_map(|wallet| {
                    [KeychainKind::External, KeychainKind::Internal]
                        .map(|chain| wallet.public_descriptor(chain).to_string())
                })
                .collect(),
        })
    }

    pub(crate) fn matches(&self, wallet: &ZincWallet) -> bool {
        Self::capture(wallet, self.external).is_ok_and(|current| current == *self)
    }
}
