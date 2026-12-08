#![no_main]

use libfuzzer_sys::fuzz_target;
use zinc_core::vault::{
    decrypt_secret_with_key, decrypt_wallet_with_key, decrypt_with_key, EncryptedVault,
};

const FIXED_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const FIXED_KEY_BYTES: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let _ = decrypt_wallet_with_key(text, FIXED_KEY_HEX);
    let _ = decrypt_secret_with_key(text, FIXED_KEY_HEX);

    if let Some((key_hex, payload)) = text.split_once('\n') {
        let _ = decrypt_secret_with_key(payload, key_hex);
    }

    if let Ok(vault) = serde_json::from_str::<EncryptedVault>(text) {
        let _ = decrypt_with_key(&vault, &FIXED_KEY_BYTES);
    }
});
