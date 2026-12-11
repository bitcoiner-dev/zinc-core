//! Keys module for mnemonic, seed, descriptor, and isolated signer handling.
//!
//! This module wraps BDK's key management with Ordinals-aware constraints and
//! isolates raw private key material behind `signer::WalletSigner`.

mod derivation;
mod mnemonic;
pub mod seed;
pub mod signer;

pub use derivation::{taproot_descriptors, DescriptorPair};
pub use mnemonic::{validate_bip39_passphrase, ZincMnemonic, MAX_BIP39_PASSPHRASE_BYTES};
pub use seed::Seed64;
pub use signer::WalletKind;

use crate::error::ZincError;
use bdk_wallet::bitcoin::Network;
use bdk_wallet::KeychainKind;

/// Mnemonic material returned by wallet generation/decryption helpers.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct WalletResult {
    /// Full normalized BIP-39 mnemonic phrase.
    pub phrase: String,
    /// Phrase split into individual words.
    pub words: Vec<String>,
}

impl std::fmt::Debug for WalletResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletResult")
            .field("phrase", &"[REDACTED]")
            .field("words", &"[REDACTED]")
            .finish()
    }
}

pub(crate) fn wallet_result_from_mnemonic(mnemonic: &ZincMnemonic) -> WalletResult {
    let mut phrase = zeroize::Zeroizing::new(mnemonic.phrase());
    let mut words = zeroize::Zeroizing::new(mnemonic.words());
    WalletResult {
        phrase: std::mem::take(&mut *phrase),
        words: std::mem::take(&mut *words),
    }
}

/// Generate a new mnemonic-backed wallet result for native Rust callers.
pub fn generate_wallet(word_count: u8) -> Result<WalletResult, ZincError> {
    let mnemonic = ZincMnemonic::generate(word_count)?;
    Ok(wallet_result_from_mnemonic(&mnemonic))
}

/// Validate whether `phrase` is a syntactically valid BIP-39 mnemonic.
#[must_use]
pub fn validate_mnemonic(phrase: &str) -> bool {
    ZincMnemonic::parse(phrase).is_ok()
}

/// Derive the first external Taproot address from a mnemonic on `network`.
pub fn derive_address(phrase: &str, network: Network) -> Result<String, ZincError> {
    let mnemonic = ZincMnemonic::parse(phrase)?;
    let descriptors = taproot_descriptors(&mnemonic, network)?;

    let wallet = bdk_wallet::Wallet::create(
        descriptors.external.to_string(),
        descriptors.internal.to_string(),
    )
    .network(network)
    .create_wallet_no_persist()
    .map_err(|e| ZincError::BdkError(e.to_string()))?;

    let address = wallet.peek_address(KeychainKind::External, 0);
    Ok(address.address.to_string())
}
