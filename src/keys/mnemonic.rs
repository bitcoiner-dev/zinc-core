//! BIP-39 Mnemonic wrapper with security features

use bip39::Mnemonic;
use rand::rngs::OsRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::ZincError;

/// Longest BIP-39 passphrase accepted, counted in UTF-8 bytes of the text as entered.
///
/// BIP-39 sets no limit; this bound only keeps hostile input from forcing unbounded
/// normalization work. Common wallets cap passphrases far lower (Trezor at 50 bytes).
pub const MAX_BIP39_PASSPHRASE_BYTES: usize = 1024;

/// Check a BIP-39 passphrase before it is stored or used.
///
/// The passphrase is never trimmed or otherwise altered: leading, trailing and repeated
/// spaces, letter case and every other character are part of it, exactly as BIP-39
/// specifies. Only its length is bounded.
pub fn validate_bip39_passphrase(passphrase: &str) -> Result<(), ZincError> {
    if passphrase.len() > MAX_BIP39_PASSPHRASE_BYTES {
        return Err(ZincError::MnemonicError(format!(
            "BIP-39 passphrase is longer than {MAX_BIP39_PASSPHRASE_BYTES} bytes"
        )));
    }
    Ok(())
}

/// NFKD-normalize a passphrase into zeroizing memory, as BIP-39 requires before PBKDF2.
fn normalized_passphrase(passphrase: &str) -> Result<Zeroizing<String>, ZincError> {
    use unicode_normalization::UnicodeNormalization;
    validate_bip39_passphrase(passphrase)?;
    // Reserve enough that NFKD of ordinary text never reallocates, so no unzeroized
    // copy of the passphrase is left behind in freed memory.
    let mut normalized = Zeroizing::new(String::with_capacity(passphrase.len() * 4 + 16));
    for ch in passphrase.nfkd() {
        normalized.push(ch);
    }
    Ok(normalized)
}

/// A wrapper around BIP-39 mnemonic with zeroization.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ZincMnemonic {
    inner: Mnemonic,
}

impl ZincMnemonic {
    /// Generate a new random mnemonic.
    ///
    /// # Arguments
    /// * `word_count` - Number of words (12 or 24)
    pub fn generate(word_count: u8) -> Result<Self, ZincError> {
        let entropy_len = match word_count {
            12 => 16, // 128 bits
            24 => 32, // 256 bits
            _ => return Err(ZincError::InvalidWordCount(word_count)),
        };

        let mut entropy = Zeroizing::new(vec![0u8; entropy_len]);
        rand::RngCore::fill_bytes(&mut OsRng, &mut entropy);

        let mnemonic = Mnemonic::from_entropy(&entropy)
            .map_err(|_| ZincError::MnemonicError("Invalid mnemonic entropy".to_string()))?;

        Ok(Self { inner: mnemonic })
    }

    /// Parse a mnemonic from a phrase.
    pub fn parse(phrase: &str) -> Result<Self, ZincError> {
        let mnemonic = Mnemonic::parse_in(bip39::Language::English, phrase)
            .map_err(|_| ZincError::MnemonicError("Invalid mnemonic phrase".to_string()))?;

        Ok(Self { inner: mnemonic })
    }

    /// Get the mnemonic words as a vector.
    pub fn words(&self) -> Vec<String> {
        self.inner.words().map(|w: &str| w.to_string()).collect()
    }

    /// Get the mnemonic phrase as a string.
    pub fn phrase(&self) -> String {
        self.inner.to_string()
    }

    /// Derive the seed from the mnemonic.
    ///
    /// Prefer [`Self::to_seed_with_passphrase`], which bounds the passphrase and keeps its
    /// normalized copy in zeroizing memory.
    pub fn to_seed(&self, passphrase: &str) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(self.inner.to_seed(passphrase))
    }

    /// Derive the BIP-39 seed for an optional passphrase (the "25th word").
    ///
    /// An empty passphrase gives the same seed as [`Self::to_seed`] with `""`. Any other
    /// passphrase gives an unrelated, equally valid seed: a mistyped passphrase opens a
    /// different, usually empty wallet rather than failing. The passphrase is used exactly
    /// as given apart from the NFKD normalization BIP-39 requires.
    pub fn to_seed_with_passphrase(
        &self,
        passphrase: &str,
    ) -> Result<Zeroizing<[u8; 64]>, ZincError> {
        let normalized = normalized_passphrase(passphrase)?;
        Ok(Zeroizing::new(self.inner.to_seed_normalized(&normalized)))
    }

    /// Get the inner mnemonic (for BDK integration).
    #[allow(dead_code)]
    pub(crate) fn inner(&self) -> &Mnemonic {
        &self.inner
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn generate_12_word_mnemonic() {
        let m = ZincMnemonic::generate(12).unwrap();
        assert_eq!(m.words().len(), 12);
    }

    #[test]
    fn generate_24_word_mnemonic() {
        let m = ZincMnemonic::generate(24).unwrap();
        assert_eq!(m.words().len(), 24);
    }

    #[test]
    fn invalid_word_count_fails() {
        let result = ZincMnemonic::generate(15);
        assert!(result.is_err());
    }

    #[test]
    fn parse_valid_mnemonic() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = ZincMnemonic::parse(phrase).unwrap();
        assert_eq!(m.words().len(), 12);
        assert_eq!(m.phrase(), phrase);
    }

    #[test]
    fn parse_invalid_mnemonic_fails() {
        let result = ZincMnemonic::parse("invalid mnemonic phrase");
        assert!(result.is_err());
    }

    #[test]
    fn seed_derivation_works() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = ZincMnemonic::parse(phrase).unwrap();
        let seed = m.to_seed("");
        assert_eq!(seed.len(), 64);
    }

    #[test]
    fn passphrase_changes_seed() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = ZincMnemonic::parse(phrase).unwrap();
        let seed1 = m.to_seed("");
        let seed2 = m.to_seed("password");
        assert_ne!(&seed1[..], &seed2[..]);
    }

    #[test]
    fn seed_matches_bip39_known_answer_vector() {
        // Canonical BIP-39 test vector: the "abandon ... about" mnemonic with an
        // empty passphrase derives a fixed 512-bit seed. Locks BIP-39 derivation.
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = ZincMnemonic::parse(phrase).unwrap();
        let seed = m.to_seed("");
        let hex = hex::encode(seed);
        assert_eq!(
            hex,
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
        );
    }

    #[test]
    fn parse_rejects_wrong_word_count() {
        // 11 words: a valid-looking phrase with a bad length must fail the checksum.
        let eleven =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(ZincMnemonic::parse(eleven).is_err());
    }

    #[test]
    fn empty_passphrase_matches_plain_seed() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = ZincMnemonic::parse(phrase).unwrap();
        assert_eq!(
            &m.to_seed_with_passphrase("").unwrap()[..],
            &m.to_seed("")[..]
        );
    }

    #[test]
    fn passphrase_matches_bip39_trezor_vector() {
        // BIP-39 reference vector (python-mnemonic vectors.json), passphrase "TREZOR".
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = ZincMnemonic::parse(phrase).unwrap();
        assert_eq!(
            hex::encode(m.to_seed_with_passphrase("TREZOR").unwrap()),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
    }

    #[test]
    fn passphrase_is_nfkd_normalized_and_never_trimmed() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = ZincMnemonic::parse(phrase).unwrap();
        // U+00E9 (composed) and "e" + U+0301 (decomposed) are the same BIP-39 passphrase.
        assert_eq!(
            &m.to_seed_with_passphrase("caf\u{e9}").unwrap()[..],
            &m.to_seed_with_passphrase("cafe\u{301}").unwrap()[..]
        );
        // The bip39 reference normalization agrees.
        assert_eq!(
            &m.to_seed_with_passphrase("caf\u{e9}").unwrap()[..],
            &m.to_seed("caf\u{e9}")[..]
        );
        // Spaces and case are significant.
        let plain = m.to_seed_with_passphrase("secret").unwrap();
        for variant in [" secret", "secret ", "Secret", "SECRET"] {
            assert_ne!(&m.to_seed_with_passphrase(variant).unwrap()[..], &plain[..]);
        }
    }

    #[test]
    fn overlong_passphrase_is_refused() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = ZincMnemonic::parse(phrase).unwrap();
        let limit = "a".repeat(MAX_BIP39_PASSPHRASE_BYTES);
        assert!(m.to_seed_with_passphrase(&limit).is_ok());
        assert!(m.to_seed_with_passphrase(&format!("{limit}a")).is_err());
        assert!(validate_bip39_passphrase(&format!("{limit}a")).is_err());
    }

    #[test]
    fn mnemonic_zeroize_clears_memory() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mut m = ZincMnemonic::parse(phrase).unwrap();
        let orig_seed = m.to_seed("");
        m.zeroize();
        let zeroed_seed = m.to_seed("");
        assert_ne!(&*orig_seed, &*zeroed_seed);
    }
}
