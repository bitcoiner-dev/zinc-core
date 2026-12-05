//! Account-key lookup from installed public descriptors, independent of signer
//! material. Caller paths only narrow this scope and cannot invent a branch.
use crate::builder::{DerivationMode, WalletKind, ZincWallet};
use bdk_wallet::{
    miniscript::{
        descriptor::{DescriptorPublicKey, Wildcard},
        ForEachKey,
    },
    KeychainKind,
};
use bitcoin::bip32::{ChildNumber, Fingerprint, Xpub};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PublicAccountKey {
    pub fingerprint: Fingerprint,
    pub purpose: u32,
    pub xpub: Xpub,
}

impl ZincWallet {
    /// Only a single public account root with explicit, consistent origins and
    /// external/internal branches is eligible. Never consult a secret key map.
    pub(crate) fn public_account_keys(&self) -> Result<Vec<PublicAccountKey>, String> {
        let missing = || "signing.capability_missing".to_string();
        if matches!(self.kind, WalletKind::WatchAddress(_)) {
            return Err(missing());
        }
        let account = self.active_derivation_account();
        let coin = u32::from(self.network() != bitcoin::Network::Bitcoin);
        let fixed = (self.derivation_mode == DerivationMode::Index).then_some(self.account_index);
        let mut branches = Vec::new();
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.iter()) {
            let mut roots = Vec::new();
            for (chain, keychain) in [(0, KeychainKind::External), (1, KeychainKind::Internal)] {
                let mut root = None;
                let valid = wallet.public_descriptor(keychain).for_each_key(|key| {
                    if root.is_some() {
                        return false;
                    }
                    let DescriptorPublicKey::XPub(key) = key else {
                        return false;
                    };
                    let Some((fingerprint, path)) = &key.origin else {
                        return false;
                    };
                    let path: &[ChildNumber] = path.as_ref();
                    let suffix: &[ChildNumber] = key.derivation_path.as_ref();
                    let (Some(ChildNumber::Hardened { index: purpose }), 3) =
                        (path.first(), path.len())
                    else {
                        return false;
                    };
                    if path[1] != (ChildNumber::Hardened { index: coin })
                        || path[2] != (ChildNumber::Hardened { index: account })
                        || key.xkey.depth != 3
                        || key.xkey.child_number != path[2]
                        || key.xkey.network != self.network().into()
                        || suffix.first() != Some(&ChildNumber::Normal { index: chain })
                    {
                        return false;
                    }
                    let valid_suffix = match (suffix, key.wildcard, fixed) {
                        ([_, ChildNumber::Normal { index }], Wildcard::None, Some(fixed)) => {
                            *index == fixed
                        }
                        ([_, ChildNumber::Normal { .. }], Wildcard::None, None)
                        | ([_], Wildcard::Unhardened, None) => true,
                        _ => false,
                    };
                    if !valid_suffix {
                        return false;
                    }
                    if let WalletKind::Hardware {
                        fingerprint: expected,
                        ..
                    } = &self.kind
                    {
                        if fingerprint.as_bytes() != expected {
                            return false;
                        }
                    }
                    root = Some(PublicAccountKey {
                        fingerprint: *fingerprint,
                        purpose: *purpose,
                        xpub: key.xkey,
                    });
                    true
                });
                if !valid {
                    return Err(missing());
                }
                roots.push(root.ok_or_else(missing)?);
            }
            if roots[0] != roots[1] {
                return Err(missing());
            }
            if let Some(existing) = branches
                .iter()
                .find(|key: &&PublicAccountKey| key.purpose == roots[0].purpose)
            {
                if existing != &roots[0] {
                    return Err(missing());
                }
            } else {
                branches.push(roots.remove(0));
            }
        }
        if branches.is_empty()
            || branches
                .iter()
                .any(|key| key.fingerprint != branches[0].fingerprint)
        {
            return Err(missing());
        }
        Ok(branches)
    }
}
