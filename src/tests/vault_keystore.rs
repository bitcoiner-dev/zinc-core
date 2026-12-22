//! Tests for the version-3 (hardware-keystore DEK) vault seam exposed to the wallet.
//!
//! These exercise the JS-facing `*_internal` functions that the wasm bindings wrap, covering
//! the full mnemonic round-trip through a hex-encoded data encryption key, the hex-parsing
//! guards, and structural rejection of retired password-derived vaults.

use crate::{
    create_password_verifier, crypto, decrypt_secret_with_key, decrypt_wallet_with_key,
    encrypt_secret_with_key, encrypt_wallet_with_key, generate_vault_key_hex,
    vault::parse_vault_key_hex, verify_password,
};
use zeroize::Zeroizing;

/// A valid 12-word BIP-39 mnemonic (the canonical all-`abandon` test vector).
const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[test]
fn generate_vault_key_hex_is_64_hex_chars_and_fresh() {
    let k1: Zeroizing<String> = generate_vault_key_hex();
    let k2: Zeroizing<String> = generate_vault_key_hex();
    assert_eq!(k1.len(), 64, "32 bytes hex-encoded is 64 chars");
    assert!(k1.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(k1, k2, "each generated key must be independent");
}

#[test]
fn native_vault_key_export_preserves_zeroizing_ownership() {
    let key: Zeroizing<String> = generate_vault_key_hex();
    assert_eq!(key.len(), 64);
}

#[test]
fn parsed_vault_key_is_zeroized_on_drop_without_an_intermediate_vec() {
    let parsed: Zeroizing<[u8; 32]> = parse_vault_key_hex(&"42".repeat(32)).unwrap();
    assert_eq!(&*parsed, &[0x42; 32]);
}

#[test]
fn v3_wallet_round_trips_through_the_hex_key() {
    let key_hex = generate_vault_key_hex();

    let vault = encrypt_wallet_with_key(TEST_MNEMONIC, &key_hex).expect("encrypt v3");
    // The persisted blob must self-identify as version 3 so unlock routes to the keystore path.
    let parsed: crypto::EncryptedVault = serde_json::from_str(&vault).unwrap();
    assert_eq!(parsed.version, 3);

    let recovered = decrypt_wallet_with_key(&vault, &key_hex).expect("decrypt v3");
    assert_eq!(recovered.phrase, TEST_MNEMONIC);
    assert_eq!(recovered.words.len(), 12);
}

#[test]
fn legacy_v3_wallet_with_empty_salt_unlocks_through_the_public_seam() {
    let key_hex = generate_vault_key_hex();
    let vault = encrypt_wallet_with_key(TEST_MNEMONIC, &key_hex).expect("encrypt v3");
    let mut legacy: serde_json::Value = serde_json::from_str(&vault).expect("vault json");
    legacy
        .as_object_mut()
        .expect("vault object")
        .insert("salt".to_string(), serde_json::Value::String(String::new()));

    let recovered = decrypt_wallet_with_key(&legacy.to_string(), &key_hex)
        .expect("legacy version-three vault should decrypt");
    assert_eq!(recovered.phrase, TEST_MNEMONIC);
}

#[test]
fn v3_decrypt_with_the_wrong_key_fails() {
    let vault = encrypt_wallet_with_key(TEST_MNEMONIC, &generate_vault_key_hex()).unwrap();
    let other_key = generate_vault_key_hex();
    assert!(decrypt_wallet_with_key(&vault, &other_key).is_err());
}

#[test]
fn malformed_vault_keys_are_rejected_not_panicked() {
    // Not hex.
    assert!(encrypt_wallet_with_key(TEST_MNEMONIC, "not-hex!!").is_err());
    // Right alphabet, wrong length (31 bytes = 62 hex chars).
    let short = "ab".repeat(31);
    assert!(encrypt_wallet_with_key(TEST_MNEMONIC, &short).is_err());
    // Too long (33 bytes).
    let long = "cd".repeat(33);
    assert!(encrypt_wallet_with_key(TEST_MNEMONIC, &long).is_err());
}

#[test]
fn password_vault_shape_cannot_be_opened_by_the_keystore_path() {
    let v2_vault =
        r#"{"salt":"c2FsdA==","nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AA==","version":2}"#;
    let key_hex = generate_vault_key_hex();
    assert!(
        decrypt_wallet_with_key(v2_vault, &key_hex).is_err(),
        "v3 path must refuse a version-2 vault"
    );
}

#[test]
fn v3_generic_secret_round_trips_through_the_hex_key() {
    let key_hex = generate_vault_key_hex();
    let vault = encrypt_secret_with_key("private descriptor", &key_hex).unwrap();
    let recovered = decrypt_secret_with_key(&vault, &key_hex).unwrap();
    assert_eq!(recovered.as_str(), "private descriptor");
}

#[test]
fn password_verifier_authenticates_without_encrypting_material() {
    let verifier = create_password_verifier("correct horse").unwrap();
    assert!(verifier.starts_with("$argon2id$"));
    assert!(verify_password(&verifier, "correct horse").unwrap());
    assert!(!verify_password(&verifier, "wrong battery").unwrap());
}

#[test]
fn derive_argon2id_key_matches_noble_vector_and_enforces_bounds() {
    let password = b"test-wallet-password-123";
    let salt = [7u8; 16];
    let derived = crate::vault::derive_argon2id_key(password, &salt, 19_456, 2, 1, 32).unwrap();
    assert_eq!(
        hex::encode(derived.as_slice()),
        "0df774bcd65dd5e8ba0f8fe957eee1dd5ac81a041065bb74a1e5cbd37e783319"
    );

    // Reject out-of-bounds parameters cleanly rather than allocating unbounded memory.
    assert!(crate::vault::derive_argon2id_key(b"", &salt, 19_456, 2, 1, 32).is_err());
    assert!(crate::vault::derive_argon2id_key(password, &[1u8; 4], 19_456, 2, 1, 32).is_err());
    assert!(crate::vault::derive_argon2id_key(password, &salt, 512_000, 2, 1, 32).is_err());
    assert!(crate::vault::derive_argon2id_key(password, &salt, 19_456, 0, 1, 32).is_err());
    assert!(crate::vault::derive_argon2id_key(password, &salt, 19_456, 2, 8, 32).is_err());
    assert!(crate::vault::derive_argon2id_key(password, &salt, 19_456, 2, 1, 8).is_err());
}

mod passphrase {
    use super::TEST_MNEMONIC;
    use crate::{
        crypto, decrypt_wallet_secret_with_key, decrypt_wallet_with_key, encrypt_secret_with_key,
        encrypt_wallet_secret_with_key, encrypt_wallet_with_key, generate_vault_key_hex,
        ZincMnemonic, MAX_BIP39_PASSPHRASE_BYTES,
    };

    fn plaintext(vault: &str, key: &str) -> String {
        let encrypted: crypto::EncryptedVault = serde_json::from_str(vault).unwrap();
        let key = crate::vault::parse_vault_key_hex(key).unwrap();
        String::from_utf8(crypto::decrypt_with_key(&encrypted, &key).unwrap().to_vec()).unwrap()
    }

    #[test]
    fn empty_passphrase_keeps_the_legacy_bare_phrase_vault() {
        let key = generate_vault_key_hex();
        let vault = encrypt_wallet_secret_with_key(TEST_MNEMONIC, "", &key).unwrap();
        assert_eq!(plaintext(&vault, &key), TEST_MNEMONIC);
        // Every earlier reader still opens it.
        assert_eq!(
            decrypt_wallet_with_key(&vault, &key).unwrap().phrase,
            TEST_MNEMONIC
        );
        let secret = decrypt_wallet_secret_with_key(&vault, &key).unwrap();
        assert_eq!(secret.phrase, TEST_MNEMONIC);
        assert!(!secret.has_passphrase());
    }

    #[test]
    fn legacy_vault_reads_as_no_passphrase() {
        let key = generate_vault_key_hex();
        let vault = encrypt_wallet_with_key(TEST_MNEMONIC, &key).unwrap();
        let secret = decrypt_wallet_secret_with_key(&vault, &key).unwrap();
        assert_eq!(secret.phrase, TEST_MNEMONIC);
        assert_eq!(secret.words.len(), 12);
        assert_eq!(secret.passphrase, "");
    }

    #[test]
    fn passphrase_round_trips_exactly_as_entered() {
        let key = generate_vault_key_hex();
        for passphrase in [
            "TREZOR",
            " leading and trailing ",
            "multi\nline\n",
            "caf\u{e9} \u{1f511}",
            "\n",
        ] {
            let vault = encrypt_wallet_secret_with_key(TEST_MNEMONIC, passphrase, &key).unwrap();
            let secret = decrypt_wallet_secret_with_key(&vault, &key).unwrap();
            assert_eq!(secret.phrase, TEST_MNEMONIC);
            assert_eq!(secret.passphrase, passphrase);
            assert!(secret.has_passphrase());
        }
    }

    #[test]
    fn phrase_only_reader_refuses_a_passphrase_vault() {
        let key = generate_vault_key_hex();
        let vault = encrypt_wallet_secret_with_key(TEST_MNEMONIC, "TREZOR", &key).unwrap();
        assert!(decrypt_wallet_with_key(&vault, &key).is_err());
        // A release that predates passphrases parses the plaintext as a mnemonic and fails.
        assert!(ZincMnemonic::parse(&plaintext(&vault, &key)).is_err());
    }

    #[test]
    fn overlong_passphrase_is_never_stored() {
        let key = generate_vault_key_hex();
        let long = "a".repeat(MAX_BIP39_PASSPHRASE_BYTES + 1);
        assert!(encrypt_wallet_secret_with_key(TEST_MNEMONIC, &long, &key).is_err());
    }

    #[test]
    fn noncanonical_or_malformed_secret_plaintexts_are_refused() {
        let key = generate_vault_key_hex();
        for body in [
            // Empty passphrase must use the bare form.
            format!("zinc-wallet-secret-v1\n{TEST_MNEMONIC}\n"),
            // No passphrase separator.
            format!("zinc-wallet-secret-v1\n{TEST_MNEMONIC}"),
            // Non-canonical phrase spacing and case.
            format!("zinc-wallet-secret-v1\n {TEST_MNEMONIC}\nx"),
            format!("zinc-wallet-secret-v1\n{}\nx", TEST_MNEMONIC.to_uppercase()),
            // Overlong passphrase.
            format!(
                "zinc-wallet-secret-v1\n{TEST_MNEMONIC}\n{}",
                "a".repeat(MAX_BIP39_PASSPHRASE_BYTES + 1)
            ),
            // Invalid mnemonic.
            "zinc-wallet-secret-v1\nnot a phrase\nx".to_string(),
        ] {
            let vault = encrypt_secret_with_key(&body, &key).unwrap();
            assert!(
                decrypt_wallet_secret_with_key(&vault, &key).is_err(),
                "accepted {body:?}"
            );
        }
    }

    #[test]
    fn passphrase_vault_rebuilds_the_passphrase_wallet() {
        use crate::{Network, WalletBuilder};
        let key = generate_vault_key_hex();
        let vault = encrypt_wallet_secret_with_key(TEST_MNEMONIC, "TREZOR", &key).unwrap();
        let secret = decrypt_wallet_secret_with_key(&vault, &key).unwrap();
        let mnemonic = ZincMnemonic::parse(&secret.phrase).unwrap();
        let address = |passphrase: &str| {
            let mut wallet = WalletBuilder::from_mnemonic_with_passphrase(
                Network::Regtest,
                &mnemonic,
                passphrase,
            )
            .unwrap()
            .build()
            .unwrap();
            wallet.next_taproot_address().unwrap().to_string()
        };
        let with = address(&secret.passphrase);
        assert_eq!(with, address("TREZOR"));
        assert_ne!(with, address(""));
        let mut plain = WalletBuilder::from_mnemonic(Network::Regtest, &mnemonic)
            .build()
            .unwrap();
        assert_eq!(
            address(""),
            plain.next_taproot_address().unwrap().to_string()
        );
    }

    #[test]
    fn wallet_secret_debug_is_redacted() {
        let key = generate_vault_key_hex();
        let vault = encrypt_wallet_secret_with_key(TEST_MNEMONIC, "TREZOR", &key).unwrap();
        let shown = format!(
            "{:?}",
            decrypt_wallet_secret_with_key(&vault, &key).unwrap()
        );
        assert!(!shown.contains("TREZOR") && !shown.contains("abandon"));
    }
}
