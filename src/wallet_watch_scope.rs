use crate::builder::ZincWallet;
use bdk_wallet::KeychainKind;
use bitcoin::{
    hashes::{sha256, Hash},
    Network, ScriptBuf,
};
use std::{collections::BTreeSet, fmt};

/// Exceeding coverage disables the optimization instead of truncating watches.
pub const MAX_WATCHED_SCRIPTS: usize = 4096;
const MAX_SCRIPT_BYTES: usize = 10_000;
const MAX_INPUT_SCRIPTS: usize = MAX_WATCHED_SCRIPTS * 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    #[error("notification scope exceeds its coverage limit")]
    CoverageLimit,
    #[error("notification scope is empty")]
    Empty,
}

/// Public-script identities for one native wallet generation. Deliberately not
/// serializable; Debug reveals counts only, never wallet scripts or hashes.
#[derive(Clone, PartialEq, Eq)]
pub struct WatchScope {
    generation: u64,
    network: Network,
    hashes: BTreeSet<String>,
}

impl fmt::Debug for WatchScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchScope")
            .field("generation", &self.generation)
            .field("network", &self.network)
            .field("script_count", &self.hashes.len())
            .finish()
    }
}

impl WatchScope {
    pub fn from_scripts(
        generation: u64,
        network: Network,
        scripts: impl IntoIterator<Item = ScriptBuf>,
    ) -> Result<Self, ScopeError> {
        let mut hashes = BTreeSet::new();
        for (index, script) in scripts.into_iter().enumerate() {
            if index >= MAX_INPUT_SCRIPTS {
                return Err(ScopeError::CoverageLimit);
            }
            if script.len() > MAX_SCRIPT_BYTES {
                return Err(ScopeError::CoverageLimit);
            }
            let mut digest = sha256::Hash::hash(script.as_bytes()).to_byte_array();
            digest.reverse();
            hashes.insert(hex::encode(digest));
            if hashes.len() > MAX_WATCHED_SCRIPTS {
                return Err(ScopeError::CoverageLimit);
            }
        }
        if hashes.is_empty() {
            return Err(ScopeError::Empty);
        }
        Ok(Self {
            generation,
            network,
            hashes,
        })
    }

    /// Watch every revealed receive/change script, including unused receive
    /// addresses. A fresh or fixed-address wallet still watches child zero of
    /// each external role. No address is revealed or marked used by this read.
    pub fn from_wallet(wallet: &ZincWallet, generation: u64) -> Result<Self, ScopeError> {
        // Single-address wallets use a placeholder BDK descriptor. Only the
        // explicitly watched address belongs to their public notification scope.
        if let Some(address) = wallet.signer.watched_address() {
            return Self::from_scripts(generation, wallet.network(), [address.script_pubkey()]);
        }
        let mut scripts = BTreeSet::new();
        for role in std::iter::once(&wallet.vault_wallet).chain(wallet.payment_wallet.iter()) {
            for (keychain, _) in role.keychains() {
                let last = role
                    .derivation_index(keychain)
                    .or_else(|| (keychain == KeychainKind::External).then_some(0));
                if let Some(last) = last {
                    if u64::from(last) >= MAX_WATCHED_SCRIPTS as u64 {
                        return Err(ScopeError::CoverageLimit);
                    }
                    for index in 0..=last {
                        scripts.insert(role.peek_address(keychain, index).script_pubkey());
                        if scripts.len() > MAX_WATCHED_SCRIPTS {
                            return Err(ScopeError::CoverageLimit);
                        }
                    }
                }
            }
        }
        Self::from_scripts(generation, wallet.network(), scripts)
    }

    #[cfg_attr(not(feature = "electrum-notifications"), allow(dead_code))]
    pub fn generation(&self) -> u64 {
        self.generation
    }
    #[cfg_attr(not(feature = "electrum-notifications"), allow(dead_code))]
    pub fn network(&self) -> Network {
        self.network
    }
    pub fn script_count(&self) -> usize {
        self.hashes.len()
    }
    pub(super) fn hashes(&self) -> &BTreeSet<String> {
        &self.hashes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{builder::AddressScheme, WalletBuilder, ZincMnemonic};

    fn wallet(index: u32, scheme: AddressScheme) -> ZincWallet {
        let mnemonic = ZincMnemonic::parse("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
        WalletBuilder::from_mnemonic(Network::Regtest, &mnemonic)
            .with_scheme(scheme)
            .with_account_index(index)
            .build()
            .unwrap()
    }

    #[test]
    fn electrum_hash_uses_the_protocol_byte_order_and_deduplicates() {
        let script =
            ScriptBuf::from_hex("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac").unwrap();
        let scope =
            WatchScope::from_scripts(7, Network::Bitcoin, [script.clone(), script]).unwrap();
        assert_eq!(scope.script_count(), 1);
        assert_eq!(
            scope.hashes().iter().next().unwrap(),
            "8b01df4e368ea28f8dc0423bcf7a4923e3a12d307c875e47a0cfbf90b5c39161"
        );
    }

    #[test]
    fn fresh_empty_wallet_covers_both_primary_roles_without_advancing_them() {
        let wallet = wallet(0, AddressScheme::Dual);
        let before = wallet.export_changeset().unwrap();
        let scope = WatchScope::from_wallet(&wallet, 1).unwrap();
        assert!(scope.script_count() >= 2);
        let expected = WatchScope::from_scripts(
            1,
            Network::Regtest,
            [
                wallet.peek_taproot_address(0).script_pubkey(),
                wallet.peek_payment_address(0).unwrap().script_pubkey(),
            ],
        )
        .unwrap();
        assert!(expected.hashes().is_subset(scope.hashes()));
        assert_eq!(
            serde_json::to_value(before).unwrap(),
            serde_json::to_value(wallet.export_changeset().unwrap()).unwrap()
        );
    }

    #[test]
    fn newly_issued_receive_and_revealed_change_are_covered() {
        let mut wallet = wallet(0, AddressScheme::Dual);
        let initial = WatchScope::from_wallet(&wallet, 1).unwrap();
        let receive = wallet.next_taproot_address().unwrap();
        let next = wallet.next_taproot_address().unwrap();
        let change = wallet
            .vault_wallet
            .reveal_next_address(KeychainKind::Internal)
            .address;
        let payment = wallet.get_payment_address().unwrap();
        let scope = WatchScope::from_wallet(&wallet, 1).unwrap();
        let expected = WatchScope::from_scripts(
            1,
            Network::Regtest,
            [
                receive.script_pubkey(),
                next.script_pubkey(),
                change.script_pubkey(),
                payment.script_pubkey(),
            ],
        )
        .unwrap();
        assert!(initial.hashes().is_subset(scope.hashes()));
        assert!(expected.hashes().is_subset(scope.hashes()));
        assert!(scope.script_count() > initial.script_count());
    }

    #[test]
    fn account_and_lifetime_identity_are_kept_separate() {
        let first = WatchScope::from_wallet(&wallet(0, AddressScheme::Dual), 1).unwrap();
        let second = WatchScope::from_wallet(&wallet(1, AddressScheme::Dual), 2).unwrap();
        assert!(first.hashes().is_disjoint(second.hashes()));
        let reentered = WatchScope::from_wallet(&wallet(0, AddressScheme::Dual), 3).unwrap();
        assert_eq!(first.hashes(), reentered.hashes());
        assert_ne!(first, reentered);
        let debug = format!("{first:?}");
        assert!(!first.hashes().iter().any(|hash| debug.contains(hash)));
    }

    #[test]
    fn oversized_or_empty_coverage_fails_instead_of_silently_dropping_scripts() {
        assert_eq!(
            WatchScope::from_scripts(1, Network::Regtest, []),
            Err(ScopeError::Empty)
        );
        assert_eq!(
            WatchScope::from_scripts(
                1,
                Network::Regtest,
                [ScriptBuf::from_bytes(vec![0; MAX_SCRIPT_BYTES + 1])]
            ),
            Err(ScopeError::CoverageLimit)
        );
        let scripts =
            (0..=MAX_WATCHED_SCRIPTS).map(|i| ScriptBuf::from_bytes(i.to_le_bytes().to_vec()));
        assert_eq!(
            WatchScope::from_scripts(1, Network::Regtest, scripts),
            Err(ScopeError::CoverageLimit)
        );
        let repeated =
            std::iter::repeat_n(ScriptBuf::from_bytes(vec![0x51]), MAX_INPUT_SCRIPTS + 1);
        assert_eq!(
            WatchScope::from_scripts(1, Network::Regtest, repeated),
            Err(ScopeError::CoverageLimit)
        );
    }

    #[test]
    fn unified_and_address_watch_wallets_do_not_add_unrelated_roles() {
        let unified = wallet(0, AddressScheme::Unified);
        let watched = unified.peek_taproot_address(0);
        let address_wallet = WalletBuilder::from_watch_only(Network::Regtest)
            .with_watch_address(&watched.to_string())
            .unwrap()
            .build()
            .unwrap();
        let expected =
            WatchScope::from_scripts(1, Network::Regtest, [watched.script_pubkey()]).unwrap();
        let actual = WatchScope::from_wallet(&address_wallet, 1).unwrap();
        assert_eq!(actual.hashes(), expected.hashes());
        assert!(WatchScope::from_wallet(&unified, 1)
            .unwrap()
            .hashes()
            .is_superset(expected.hashes()));
    }

    #[test]
    fn payment_script_types_follow_the_wallet_instead_of_a_notification_assumption() {
        use crate::builder::PaymentAddressType;
        for payment_type in [
            PaymentAddressType::NativeSegwit,
            PaymentAddressType::NestedSegwit,
            PaymentAddressType::Legacy,
        ] {
            let mnemonic = ZincMnemonic::parse("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
            let wallet = WalletBuilder::from_mnemonic(Network::Regtest, &mnemonic)
                .with_scheme(AddressScheme::Dual)
                .with_payment_address_type(payment_type)
                .build()
                .unwrap();
            let expected = WatchScope::from_scripts(
                5,
                Network::Regtest,
                [wallet.peek_payment_address(0).unwrap().script_pubkey()],
            )
            .unwrap();
            assert!(WatchScope::from_wallet(&wallet, 5)
                .unwrap()
                .hashes()
                .is_superset(expected.hashes()));
        }
    }
}
