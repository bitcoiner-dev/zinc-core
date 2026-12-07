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
    let phrase = decrypted_utf8(crypto::decrypt_with_key(&encrypted, &key)?)?;

    let mnemonic = ZincMnemonic::parse(&phrase)?;
    Ok(wallet_result_from_mnemonic(&mnemonic))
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
