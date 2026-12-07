//! A sealed review belongs to one installed signing profile. Public descriptors
//! permit external review; they never permit software key use or device success.
#[cfg(test)]
use crate::builder::WalletKind;
use crate::builder::{DerivationMode, ZincWallet};
use bdk_wallet::KeychainKind;

/// Maximum age of evidence bound to an interactive dApp transaction review.
/// State, account, request and source-generation checks still revoke it sooner.
pub(crate) const DAPP_REVIEW_TTL_SECONDS: u64 = 300;

pub(crate) fn review_evidence_is_fresh(observed_at: u64, now: u64) -> bool {
    observed_at <= now && now - observed_at <= DAPP_REVIEW_TTL_SECONDS
}

#[cfg(test)]
mod expiry_tests {
    use super::*;

    #[test]
    fn review_evidence_lasts_five_minutes_and_rejects_future_timestamps() {
        let observed = 1_000;
        for age in [0, 120, 121, 299, 300] {
            assert!(
                review_evidence_is_fresh(observed, observed + age),
                "age {age}"
            );
        }
        assert!(!review_evidence_is_fresh(observed, observed + 301));
        assert!(!review_evidence_is_fresh(observed + 1, observed));
        assert!(!review_evidence_is_fresh(u64::MAX, 0));
    }
}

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
    wallet.signer.set_kind_for_test(WalletKind::Hardware {
        fingerprint: *fingerprint.as_bytes(),
        taproot_external,
        payment_external,
    });
    wallet.signing_layout = None;
}

impl ReviewAuthority {
    pub(crate) fn capture(wallet: &ZincWallet, external: bool) -> Result<Self, String> {
        let supported = if external {
            wallet.signer.is_hardware() && wallet.signing_layout.is_none()
        } else {
            wallet.signer.is_seed() && wallet.signing_layout.is_some()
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
