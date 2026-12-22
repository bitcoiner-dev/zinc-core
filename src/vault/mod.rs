//! Version-3 vault encryption and local app-password verification.

pub mod crypto;

pub use crypto::{
    decrypt_with_key, encrypt_with_key, generate_vault_key as generate_vault_key_bytes,
    EncryptedVault,
};

use crate::error::ZincError;
use crate::keys::{wallet_result_from_mnemonic, WalletResult, ZincMnemonic};

fn decrypted_utf8(
    mut plaintext: zeroize::Zeroizing<Vec<u8>>,
) -> Result<zeroize::Zeroizing<String>, ZincError> {
    match String::from_utf8(std::mem::take(&mut *plaintext)) {
        Ok(value) => Ok(zeroize::Zeroizing::new(value)),
        Err(error) => {
            let message = format!("Invalid UTF-8: {}", error.utf8_error());
            let _invalid_bytes = zeroize::Zeroizing::new(error.into_bytes());
            Err(ZincError::SerializationError(message))
        }
    }
}

/// Parse a 64-char hex string into the 32-byte data encryption key used by version-3 vaults.
pub(crate) fn parse_vault_key_hex(
    key_hex: &str,
) -> Result<zeroize::Zeroizing<[u8; 32]>, ZincError> {
    let key_hex = key_hex.trim();
    if key_hex.len() != 64 {
        return Err(ZincError::EncryptionError(format!(
            "vault key must be 32 bytes (64 hex chars), got {} hex chars",
            key_hex.len()
        )));
    }

    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(key_hex, &mut *key)
        .map_err(|e| ZincError::EncryptionError(format!("vault key is not valid hex: {e}")))?;
    Ok(key)
}

/// Generate a fresh random 256-bit vault data encryption key, hex-encoded for keystore storage.
#[must_use]
pub fn generate_vault_key_hex() -> zeroize::Zeroizing<String> {
    let key = crypto::generate_vault_key();
    zeroize::Zeroizing::new(hex::encode(&key[..]))
}

/// Encrypt a mnemonic under a hardware-keystore data encryption key (hex), producing a v3 vault.
pub fn encrypt_wallet_with_key(mnemonic: &str, key_hex: &str) -> Result<String, ZincError> {
    let key = parse_vault_key_hex(key_hex)?;
    let m = ZincMnemonic::parse(mnemonic)?;
    let phrase = zeroize::Zeroizing::new(m.phrase());
    let encrypted = crypto::encrypt_with_key(phrase.as_bytes(), &key)?;
    serde_json::to_string(&encrypted).map_err(|e| ZincError::SerializationError(e.to_string()))
}

/// Decrypt a v3 vault with the hardware-keystore data encryption key (hex) and recover the mnemonic.
pub fn decrypt_wallet_with_key(
    encrypted_json: &str,
    key_hex: &str,
) -> Result<WalletResult, ZincError> {
    let key = parse_vault_key_hex(key_hex)?;
    let encrypted: crypto::EncryptedVault = serde_json::from_str(encrypted_json)
        .map_err(|e| ZincError::SerializationError(e.to_string()))?;
    let plaintext = decrypted_utf8(crypto::decrypt_with_key(&encrypted, &key)?)?;
    if plaintext.starts_with(WALLET_SECRET_V1_HEADER) {
        // Fail closed: returning only the phrase would rebuild the wallet without its
        // passphrase, which opens a different wallet without any error.
        return Err(ZincError::MnemonicError(
            "vault holds a BIP-39 passphrase; read it with decrypt_wallet_secret_with_key"
                .to_string(),
        ));
    }

    let mnemonic = ZincMnemonic::parse(&plaintext)?;
    Ok(wallet_result_from_mnemonic(&mnemonic))
}

/// First line of a version-3 vault plaintext that carries a BIP-39 passphrase.
///
/// The plaintext is `HEADER`, the normalized phrase, a newline, then the passphrase
/// exactly as entered (it may itself contain newlines). Vaults without a passphrase keep
/// the original plaintext, the bare phrase, so they stay byte-compatible with every
/// earlier release. A release that predates passphrases cannot parse this header as a
/// mnemonic and refuses the vault instead of opening the passphrase-less wallet.
const WALLET_SECRET_V1_HEADER: &str = "zinc-wallet-secret-v1\n";

/// Mnemonic and BIP-39 passphrase recovered from a version-3 vault.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct WalletSecret {
    /// Full normalized BIP-39 mnemonic phrase.
    pub phrase: String,
    /// Phrase split into individual words.
    pub words: Vec<String>,
    /// BIP-39 passphrase exactly as entered; empty when the wallet has none.
    pub passphrase: String,
}

impl WalletSecret {
    /// Whether the wallet uses a non-empty BIP-39 passphrase.
    #[must_use]
    pub fn has_passphrase(&self) -> bool {
        !self.passphrase.is_empty()
    }
}

impl std::fmt::Debug for WalletSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletSecret")
            .field("phrase", &"[REDACTED]")
            .field("words", &"[REDACTED]")
            .field("passphrase", &"[REDACTED]")
            .finish()
    }
}

/// Encrypt a mnemonic and optional BIP-39 passphrase into a version-3 vault.
///
/// With an empty passphrase the result is exactly what [`encrypt_wallet_with_key`]
/// produces. The passphrase is stored as entered, never trimmed or normalized, and is
/// bounded by [`crate::keys::MAX_BIP39_PASSPHRASE_BYTES`].
pub fn encrypt_wallet_secret_with_key(
    mnemonic: &str,
    passphrase: &str,
    key_hex: &str,
) -> Result<String, ZincError> {
    if passphrase.is_empty() {
        return encrypt_wallet_with_key(mnemonic, key_hex);
    }
    crate::keys::validate_bip39_passphrase(passphrase)?;
    let key = parse_vault_key_hex(key_hex)?;
    let m = ZincMnemonic::parse(mnemonic)?;
    let phrase = zeroize::Zeroizing::new(m.phrase());
    let mut plaintext = zeroize::Zeroizing::new(String::with_capacity(
        WALLET_SECRET_V1_HEADER.len() + phrase.len() + 1 + passphrase.len(),
    ));
    plaintext.push_str(WALLET_SECRET_V1_HEADER);
    plaintext.push_str(&phrase);
    plaintext.push('\n');
    plaintext.push_str(passphrase);
    let encrypted = crypto::encrypt_with_key(plaintext.as_bytes(), &key)?;
    serde_json::to_string(&encrypted).map_err(|e| ZincError::SerializationError(e.to_string()))
}

/// Decrypt a version-3 vault into its mnemonic and BIP-39 passphrase.
///
/// Reads both vaults with and without a passphrase; `passphrase` is empty for the latter.
pub fn decrypt_wallet_secret_with_key(
    encrypted_json: &str,
    key_hex: &str,
) -> Result<WalletSecret, ZincError> {
    let key = parse_vault_key_hex(key_hex)?;
    let encrypted: crypto::EncryptedVault = serde_json::from_str(encrypted_json)
        .map_err(|e| ZincError::SerializationError(e.to_string()))?;
    let plaintext = decrypted_utf8(crypto::decrypt_with_key(&encrypted, &key)?)?;

    let (phrase, passphrase) = match plaintext.strip_prefix(WALLET_SECRET_V1_HEADER) {
        None => (plaintext.as_str(), ""),
        Some(body) => {
            let (phrase, passphrase) = body.split_once('\n').ok_or_else(|| {
                ZincError::SerializationError("malformed wallet secret".to_string())
            })?;
            // Exactly one encoding per secret: a vault without a passphrase must use the
            // bare-phrase form, so an empty passphrase here is corruption.
            if passphrase.is_empty() {
                return Err(ZincError::SerializationError(
                    "malformed wallet secret".to_string(),
                ));
            }
            crate::keys::validate_bip39_passphrase(passphrase)?;
            (phrase, passphrase)
        }
    };

    let mnemonic = ZincMnemonic::parse(phrase)?;
    // Only the canonical phrase is accepted inside the passphrase form.
    let canonical = zeroize::Zeroizing::new(mnemonic.phrase());
    if !passphrase.is_empty() && *canonical != phrase {
        return Err(ZincError::SerializationError(
            "malformed wallet secret".to_string(),
        ));
    }
    let mut result = wallet_result_from_mnemonic(&mnemonic);
    Ok(WalletSecret {
        phrase: std::mem::take(&mut result.phrase),
        words: std::mem::take(&mut result.words),
        passphrase: passphrase.to_string(),
    })
}

/// Encrypt arbitrary UTF-8 secret material under a version-3 data encryption key.
pub fn encrypt_secret_with_key(secret: &str, key_hex: &str) -> Result<String, ZincError> {
    let key = parse_vault_key_hex(key_hex)?;
    let encrypted = crypto::encrypt_with_key(secret.as_bytes(), &key)?;
    serde_json::to_string(&encrypted).map_err(|e| ZincError::SerializationError(e.to_string()))
}

/// Decrypt version-3 arbitrary UTF-8 secret material with its data encryption key.
pub fn decrypt_secret_with_key(
    encrypted_json: &str,
    key_hex: &str,
) -> Result<zeroize::Zeroizing<String>, ZincError> {
    let key = parse_vault_key_hex(key_hex)?;
    let encrypted: crypto::EncryptedVault = serde_json::from_str(encrypted_json)
        .map_err(|e| ZincError::SerializationError(e.to_string()))?;
    decrypted_utf8(crypto::decrypt_with_key(&encrypted, &key)?)
}

/// Derive a raw key using Argon2id (version 0x13) with explicit parameters.
///
/// Parameter bounds prevent malformed callers from triggering unbounded memory
/// allocation. The returned buffer is zeroized on drop.
pub fn derive_argon2id_key(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_len: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ZincError> {
    use argon2::{Algorithm, Argon2, Params, Version};

    if password.is_empty() || password.len() > 1024 {
        return Err(ZincError::EncryptionError(
            "argon2id password length out of bounds".to_string(),
        ));
    }
    if salt.len() < 8 || salt.len() > 64 {
        return Err(ZincError::EncryptionError(
            "argon2id salt length out of bounds".to_string(),
        ));
    }
    if !(8..=262_144).contains(&memory_kib)
        || !(1..=20).contains(&iterations)
        || !(1..=4).contains(&parallelism)
        || !(16..=64).contains(&output_len)
    {
        return Err(ZincError::EncryptionError(
            "argon2id parameters out of bounds".to_string(),
        ));
    }

    let params = Params::new(memory_kib, iterations, parallelism, Some(output_len))
        .map_err(|e| ZincError::EncryptionError(e.to_string()))?;
    let mut output = zeroize::Zeroizing::new(vec![0u8; output_len]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, output.as_mut())
        .map_err(|e| ZincError::EncryptionError(e.to_string()))?;
    Ok(output)
}

/// Create an Argon2id verifier for an app password. This authenticates a local UI gate only; it
/// never encrypts wallet or profile material and is not a vault key.
pub fn create_password_verifier(password: &str) -> Result<String, ZincError> {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
    use argon2::Argon2;

    if password.is_empty() {
        return Err(ZincError::EncryptionError(
            "app password must not be empty".to_string(),
        ));
    }
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| ZincError::EncryptionError(e.to_string()))
}

/// Verify an app password against its Argon2id verifier.
pub fn verify_password(verifier: &str, password: &str) -> Result<bool, ZincError> {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    use argon2::Argon2;

    let parsed =
        PasswordHash::new(verifier).map_err(|e| ZincError::SerializationError(e.to_string()))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}
