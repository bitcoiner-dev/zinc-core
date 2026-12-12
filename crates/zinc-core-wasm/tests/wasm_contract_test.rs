#![cfg(target_arch = "wasm32")]
//! JS-contract tests for the `#[wasm_bindgen]` surface (W1): crypto free functions,
//! constructors, data getters, and state setters. Run under Node via wasm-bindgen-test.
//!
//! These verify the *JS boundary* (return shapes, round-trips, error mapping); the underlying
//! Rust logic is covered by the native suites.

use wasm_bindgen::JsValue;
use wasm_bindgen_test::*;
use zinc_core_wasm::{
    decrypt_secret_with_key, decrypt_wallet_secret_with_key, decrypt_wallet_with_key,
    derive_address, encrypt_secret_with_key, encrypt_wallet_secret_with_key,
    encrypt_wallet_with_key, generate_vault_key, validate_bip39_passphrase, validate_mnemonic,
    ZincWasmWallet,
};

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn to_json(js: JsValue) -> serde_json::Value {
    serde_wasm_bindgen::from_value(js).expect("JsValue should deserialize")
}

fn wallet() -> ZincWasmWallet {
    ZincWasmWallet::new(
        "regtest",
        PHRASE,
        Some("unified".to_string()),
        None,
        Some(0),
        None,
        None,
        None,
    )
    .expect("seed wallet")
}

#[wasm_bindgen_test]
fn message_proof_wasm_contract_and_lock_revocation() {
    let mut w = wallet();
    let address = to_json(w.get_addresses().unwrap())["taproot"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut req = serde_json::json!({ "version": 1, "scheme": "bip322-simple", "address": address,
        "message": "UTF-8: 测试 😄", "encoding": "utf8", "format": "prefixed" });
    let proof = w.sign_message_proof(&req.to_string()).unwrap();
    let parsed = serde_json::from_value(req.clone()).unwrap();
    zinc_core::message_signing::verify_simple(&parsed, bitcoin::Network::Regtest, &proof).unwrap();
    req["format"] = serde_json::json!("bare-base64");
    assert_eq!(
        w.sign_message_proof(&req.to_string()).unwrap(),
        proof.strip_prefix("smp").unwrap()
    );
    req["encoding"] = serde_json::json!("hex");
    assert!(w.sign_message_proof(&req.to_string()).is_err());
    req["encoding"] = serde_json::json!("utf8");
    w.lock_private_material().unwrap();
    assert!(w.sign_message_proof(&req.to_string()).is_err());
}

#[wasm_bindgen_test]
fn message_proof_wasm_rejects_extra_options_versions_and_duplicate_fields() {
    let w = wallet();
    let address = to_json(w.get_addresses().unwrap())["taproot"]
        .as_str()
        .unwrap()
        .to_owned();
    let req = serde_json::json!({ "version": 1, "scheme": "bip322-simple", "address": address,
        "message": "", "encoding": "utf8", "format": "prefixed" });
    assert!(w.sign_message_proof(&req.to_string()).is_ok());
    for (key, value) in [
        ("version", serde_json::json!(2)),
        ("isMessage", serde_json::json!(true)),
        ("scheme", serde_json::json!("bip322-unknown")),
        ("scheme", serde_json::json!("proof-of-funds")),
        ("message", serde_json::json!("x".repeat(4097))),
    ] {
        let mut changed = req.clone();
        changed[key] = value;
        assert!(w.sign_message_proof(&changed.to_string()).is_err());
    }
    // Full is now a qualified domain, not an unknown-format refusal. Exercise
    // the actual WASM boundary and verify the returned encoding in the full
    // proof domain; malformed full fields must still fail closed.
    let mut full = req.clone();
    full["scheme"] = serde_json::json!("bip322-full");
    let full_proof = w.sign_message_proof(&full.to_string()).unwrap();
    assert!(full_proof.starts_with("ful"));
    let parsed = serde_json::from_value(full.clone()).unwrap();
    let facts =
        zinc_core::message_signing::full::verify(&parsed, bitcoin::Network::Regtest, &full_proof)
            .unwrap();
    assert!(facts.selected_outputs.is_empty());
    assert!(!facts.current_unspent_established);
    full["txVersion"] = serde_json::json!(1);
    assert!(w.sign_message_proof(&full.to_string()).is_err());
    let duplicate = req.to_string().replacen('{', "{\"version\":1,", 1);
    assert!(w.sign_message_proof(&duplicate).is_err());
}

// ---------------- crypto free functions ----------------

#[wasm_bindgen_test]
fn validate_mnemonic_accepts_valid_and_rejects_invalid() {
    assert!(validate_mnemonic(PHRASE));
    assert!(!validate_mnemonic(
        "totally not a valid mnemonic phrase at all"
    ));
}

#[wasm_bindgen_test]
fn derive_address_returns_regtest_taproot_and_rejects_bad_network() {
    let addr = derive_address(PHRASE, "regtest").expect("derive");
    assert!(
        addr.starts_with("bcrt1p"),
        "expected regtest taproot, got {addr}"
    );
    assert!(derive_address(PHRASE, "not-a-network").is_err());
}

#[wasm_bindgen_test]
fn encrypt_then_decrypt_wallet_round_trips_phrase() {
    let key = JsValue::from(generate_vault_key()).as_string().unwrap();
    let enc = encrypt_wallet_with_key(PHRASE, &key).expect("encrypt");
    let dec = to_json(decrypt_wallet_with_key(&enc, &key).expect("decrypt"));
    assert_eq!(dec["phrase"].as_str().expect("phrase"), PHRASE);
}

#[wasm_bindgen_test]
fn decrypt_wallet_with_wrong_key_errors() {
    let key = JsValue::from(generate_vault_key()).as_string().unwrap();
    let wrong_key = JsValue::from(generate_vault_key()).as_string().unwrap();
    let enc = encrypt_wallet_with_key(PHRASE, &key).expect("encrypt");
    assert!(decrypt_wallet_with_key(&enc, &wrong_key).is_err());
}

#[wasm_bindgen_test]
fn generated_vault_key_crosses_the_wasm_boundary_as_a_javascript_string() {
    let key = generate_vault_key();
    assert_eq!(key.length(), 64);
    assert!(JsValue::from(key).is_string());
}

#[wasm_bindgen_test]
fn keystore_wallet_decryption_preserves_the_wasm_response_shape() {
    let key = JsValue::from(generate_vault_key())
        .as_string()
        .expect("vault key string");
    let encrypted = encrypt_wallet_with_key(PHRASE, &key).expect("encrypt keystore wallet");
    let decrypted =
        to_json(decrypt_wallet_with_key(&encrypted, &key).expect("decrypt keystore wallet"));
    assert_eq!(decrypted["success"].as_bool(), Some(true));
    assert_eq!(decrypted["phrase"].as_str(), Some(PHRASE));
    assert_eq!(
        decrypted["words"].as_array().map(std::vec::Vec::len),
        Some(12)
    );
}

#[wasm_bindgen_test]
fn legacy_v3_empty_salt_decrypts_across_the_wasm_boundary() {
    let key = JsValue::from(generate_vault_key())
        .as_string()
        .expect("vault key string");
    let encrypted = encrypt_wallet_with_key(PHRASE, &key).expect("encrypt keystore wallet");
    let mut legacy: serde_json::Value = serde_json::from_str(&encrypted).expect("vault json");
    legacy
        .as_object_mut()
        .expect("vault object")
        .insert("salt".to_string(), serde_json::Value::String(String::new()));

    let decrypted = decrypt_wallet_with_key(&legacy.to_string(), &key)
        .expect("legacy version-three vault should decrypt");
    assert_eq!(to_json(decrypted)["phrase"].as_str(), Some(PHRASE));
}

#[wasm_bindgen_test]
fn non_empty_legacy_salt_is_rejected_across_the_wasm_boundary() {
    let key = JsValue::from(generate_vault_key())
        .as_string()
        .expect("vault key string");
    let encrypted = encrypt_wallet_with_key(PHRASE, &key).expect("encrypt keystore wallet");
    let mut invalid: serde_json::Value = serde_json::from_str(&encrypted).expect("vault json");
    invalid.as_object_mut().expect("vault object").insert(
        "salt".to_string(),
        serde_json::Value::String("not-empty".to_string()),
    );

    assert!(decrypt_wallet_with_key(&invalid.to_string(), &key).is_err());
}

#[wasm_bindgen_test]
fn encrypt_then_decrypt_secret_round_trips() {
    let key = JsValue::from(generate_vault_key())
        .as_string()
        .expect("vault key string");
    let enc = encrypt_secret_with_key("super-secret-value", &key).expect("encrypt secret");
    let decrypted = decrypt_secret_with_key(&enc, &key).expect("decrypt secret");
    assert_eq!(
        JsValue::from(decrypted).as_string().as_deref(),
        Some("super-secret-value")
    );
}

// ---------------- constructors ----------------

#[wasm_bindgen_test]
fn new_encrypted_with_key_builds_a_usable_wallet() {
    let key = JsValue::from(generate_vault_key())
        .as_string()
        .expect("vault key string");
    let enc = encrypt_wallet_with_key(PHRASE, &key).expect("encrypt");
    let w = ZincWasmWallet::new_encrypted_with_key(
        "regtest",
        &enc,
        &key,
        Some("unified".to_string()),
        None,
        Some(0),
        None,
        None,
    )
    .expect("new_encrypted_with_key");
    let accts = to_json(w.get_accounts(1).expect("accounts"));
    assert_eq!(accts.as_array().expect("accounts array").len(), 1);
    let first_pubkey = accts[0]["taprootPublicKey"]
        .as_str()
        .expect("pubkey")
        .to_string();
    assert_eq!(first_pubkey.len(), 64);

    // The decrypted result owner has already been dropped. Account rebuilding must continue to
    // work from the mnemonic allocation transferred into the zeroizing wallet material.
    w.set_active_account(1).expect("switch account");
    let second = to_json(w.get_addresses().expect("second account"));
    assert_eq!(second["account_index"].as_u64(), Some(1));
    assert_ne!(
        second["taprootPublicKey"].as_str().expect("pubkey"),
        first_pubkey
    );
}

#[wasm_bindgen_test]
fn new_encrypted_with_wrong_key_errors() {
    let key = JsValue::from(generate_vault_key())
        .as_string()
        .expect("vault key string");
    let wrong_key = JsValue::from(generate_vault_key())
        .as_string()
        .expect("wrong vault key string");
    let enc = encrypt_wallet_with_key(PHRASE, &key).expect("encrypt");
    assert!(ZincWasmWallet::new_encrypted_with_key(
        "regtest",
        &enc,
        &wrong_key,
        Some("unified".to_string()),
        None,
        Some(0),
        None,
        None,
    )
    .is_err());
}

#[wasm_bindgen_test]
fn locking_a_wallet_invalidates_the_handle() {
    let mut wallet = wallet();
    assert!(wallet.get_addresses().is_ok());
    #[cfg(feature = "sign-intent")]
    assert!(wallet.get_pairing_pubkey_hex().is_ok());
    wallet
        .lock_private_material()
        .expect("lock private material");
    #[cfg(feature = "sign-intent")]
    assert!(wallet.get_pairing_pubkey_hex().is_err());
    assert!(wallet.get_addresses().is_err());
}

#[wasm_bindgen_test]
fn new_watch_address_builds_wallet_for_its_address() {
    let addr = derive_address(PHRASE, "regtest").expect("derive");
    let w = ZincWasmWallet::new_watch_address("regtest", &addr, None, None).expect("watch wallet");
    let accts = to_json(w.get_accounts(1).expect("accounts"));
    assert_eq!(accts[0]["taprootAddress"].as_str().expect("addr"), addr);
}

#[wasm_bindgen_test]
fn new_watch_address_rejects_invalid_address() {
    assert!(ZincWasmWallet::new_watch_address("regtest", "not-an-address", None, None).is_err());
}

// ---------------- data getters (fresh wallet) ----------------

#[wasm_bindgen_test]
fn get_balance_is_object_with_zero_inscribed() {
    let bal = to_json(wallet().get_balance().expect("balance"));
    assert!(bal.is_object());
    assert_eq!(bal["inscribed"].as_u64(), Some(0));
}

#[wasm_bindgen_test]
fn get_utxos_is_empty_array_for_fresh_wallet() {
    let utxos = to_json(wallet().get_utxos().expect("utxos"));
    assert_eq!(utxos.as_array().expect("array").len(), 0);
}

#[wasm_bindgen_test]
fn get_transactions_is_empty_array_for_fresh_wallet() {
    let txs = to_json(wallet().get_transactions(50).expect("txs"));
    assert_eq!(txs.as_array().expect("array").len(), 0);
}

#[wasm_bindgen_test]
fn get_inscriptions_is_empty_array_for_fresh_wallet() {
    let ins = to_json(wallet().get_inscriptions().expect("inscriptions"));
    assert_eq!(ins.as_array().expect("array").len(), 0);
}

#[wasm_bindgen_test]
fn get_addresses_returns_canonical_address_fields() {
    // get_addresses returns an object/map of fields, not a bare array.
    let addrs = to_json(wallet().get_addresses().expect("addresses"));
    assert!(addrs.is_object(), "get_addresses returns a keyed object");
    let taproot = addrs["taproot"].as_str().expect("taproot field");
    assert!(
        taproot.starts_with("bcrt1p"),
        "expected regtest taproot, got {taproot}"
    );
    // Unified scheme aliases payment onto taproot without emitting retired Zinc field names.
    assert_eq!(addrs["payment"].as_str(), Some(taproot));
    assert!(addrs.get("vault").is_none());
    assert!(addrs.get("vaultPublicKey").is_none());
}

#[cfg(feature = "sign-intent")]
#[wasm_bindgen_test]
fn get_pairing_pubkey_hex_is_64_hex_chars() {
    let pk = wallet().get_pairing_pubkey_hex().expect("pairing pubkey");
    assert_eq!(pk.len(), 64);
    assert!(pk.chars().all(|c| c.is_ascii_hexdigit()));
}

// ---------------- state setters ----------------

#[wasm_bindgen_test]
fn derivation_mode_defaults_to_account_and_round_trips() {
    let w = wallet();
    assert_eq!(w.get_derivation_mode(), "account");
    w.set_derivation_mode("index").expect("set index");
    assert_eq!(w.get_derivation_mode(), "index");
}

#[wasm_bindgen_test]
fn set_derivation_mode_rejects_unknown_label() {
    assert!(wallet().set_derivation_mode("sideways").is_err());
}

#[wasm_bindgen_test]
fn payment_address_type_defaults_to_native_and_round_trips() {
    let w = wallet();
    assert_eq!(w.get_payment_address_type(), "native");
    w.set_payment_address_type("nested").expect("set nested");
    assert_eq!(w.get_payment_address_type(), "nested");
}

#[wasm_bindgen_test]
fn analysis_wasm_serializes_typed_findings_without_warning_text_authority() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/external-operation-plan-v1.json"
    ))
    .unwrap();
    // Existing public non-secret vector; no new wallet material is introduced.
    let w = ZincWasmWallet::new(
        "bitcoin",
        PHRASE,
        Some("unified".into()),
        None,
        Some(0),
        None,
        None,
        None,
    )
    .unwrap();
    let result: serde_json::Value = serde_json::from_str(
        &w.analyze_psbt(vector["preparedPsbtBase64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let findings = result["findings"]
        .as_array()
        .expect("typed findings required");
    assert!(findings
        .iter()
        .any(|f| f["code"] == "assets_unverified" && f["severity"] == "Warn"));
    assert_eq!(result["assets_verified"], false);
    assert!(findings
        .iter()
        .all(|f| f
            .as_object()
            .unwrap()
            .keys()
            .all(|key| ["code", "severity", "inputIndex"].contains(&key.as_str()))));
}

// ---------------- BIP-39 passphrase ----------------

fn vault_key() -> String {
    JsValue::from(generate_vault_key())
        .as_string()
        .expect("vault key string")
}

#[wasm_bindgen_test]
fn passphrase_vault_round_trips_through_the_js_boundary() {
    let key = vault_key();
    let enc = encrypt_wallet_secret_with_key(PHRASE, " TREZOR\n", &key).expect("encrypt");
    let out = to_json(decrypt_wallet_secret_with_key(&enc, &key).expect("decrypt"));
    assert_eq!(out["success"], true);
    assert_eq!(out["phrase"], PHRASE);
    assert_eq!(out["words"].as_array().expect("words").len(), 12);
    assert_eq!(out["passphrase"], " TREZOR\n");
    assert_eq!(out["hasPassphrase"], true);
    // The phrase-only reader fails closed rather than dropping the passphrase.
    assert!(decrypt_wallet_with_key(&enc, &key).is_err());
}

#[wasm_bindgen_test]
fn plain_vault_reads_through_the_secret_reader() {
    let key = vault_key();
    let enc = encrypt_wallet_with_key(PHRASE, &key).expect("encrypt");
    let out = to_json(decrypt_wallet_secret_with_key(&enc, &key).expect("decrypt"));
    assert_eq!(out["phrase"], PHRASE);
    assert_eq!(out["passphrase"], "");
    assert_eq!(out["hasPassphrase"], false);
}

#[wasm_bindgen_test]
fn overlong_passphrase_is_refused_at_the_js_boundary() {
    let long = "a".repeat(1025);
    assert!(!validate_bip39_passphrase(&long));
    assert!(encrypt_wallet_secret_with_key(PHRASE, &long, &vault_key()).is_err());
    assert!(ZincWasmWallet::new(
        "regtest",
        PHRASE,
        None,
        None,
        Some(0),
        None,
        None,
        Some(long),
    )
    .is_err());
}

#[wasm_bindgen_test]
fn passphrase_changes_the_wallet_built_at_the_js_boundary() {
    let build = |passphrase: Option<String>| {
        let w = ZincWasmWallet::new(
            "regtest",
            PHRASE,
            Some("unified".to_string()),
            None,
            Some(0),
            None,
            None,
            passphrase,
        )
        .expect("wallet");
        to_json(w.get_addresses().expect("addresses"))["taproot"]
            .as_str()
            .expect("taproot")
            .to_string()
    };
    assert_eq!(build(None), build(Some(String::new())));
    assert_ne!(build(None), build(Some("TREZOR".to_string())));
}

fn ledger_like_capabilities() -> JsValue {
    serde_wasm_bindgen::to_value(
        &zinc_core::external_signing::ExternalSignerCapabilitiesV2::deny_all("ledger"),
    )
    .expect("capabilities")
}

/// A plain JS object, as the extension passes intents (not a JS `Map`).
fn js(value: serde_json::Value) -> JsValue {
    js_sys::JSON::parse(&value.to_string()).expect("json value")
}

/// A hardware Rune transfer is prepared only after Core checks its intent, so a
/// malformed intent is refused at the JS boundary before any PSBT work.
#[wasm_bindgen_test]
fn external_rune_signing_preparation_refuses_a_malformed_intent() {
    let w = wallet();
    let single = w
        .prepare_external_rune_transfer_signing_request(
            "cHNidP8BAA==",
            js(serde_json::json!({ "runeId": "840000:1" })),
            JsValue::NULL,
            ledger_like_capabilities(),
        )
        .expect_err("malformed single intent");
    assert!(single
        .as_string()
        .expect("message")
        .starts_with("Invalid Rune transfer intent"));

    let batch = w
        .prepare_external_rune_batch_transfer_signing_request(
            "cHNidP8BAA==",
            js(serde_json::json!({ "recipient": "bcrt1q" })),
            JsValue::NULL,
            ledger_like_capabilities(),
        )
        .expect_err("malformed batch intent");
    assert!(batch
        .as_string()
        .expect("message")
        .starts_with("Invalid Rune batch transfer intent"));
}

/// With a well-formed intent, a PSBT that cannot be read comes back as the
/// typed preparation error that `prepareExternalSigningRequest` also returns.
#[wasm_bindgen_test]
fn external_rune_signing_preparation_returns_typed_errors() {
    let w = wallet();
    let recipient = to_json(w.get_addresses().expect("addresses"))["taproot"]
        .as_str()
        .expect("taproot")
        .to_string();
    let single = w
        .prepare_external_rune_transfer_signing_request(
            "not a psbt",
            js(serde_json::json!({
                "runeId": "840000:1", "amount": "100",
                "recipient": recipient, "recipientVout": 1,
            })),
            JsValue::NULL,
            ledger_like_capabilities(),
        )
        .expect_err("unreadable PSBT");
    assert_eq!(to_json(single)["kind"], "preparation_failed");

    let batch = w
        .prepare_external_rune_batch_transfer_signing_request(
            "not a psbt",
            js(serde_json::json!({
                "recipient": recipient,
                "transfers": [
                    { "runeId": "840000:1", "amount": "100", "recipientVout": 1 },
                    { "runeId": "840000:2", "amount": "5", "recipientVout": 2 },
                ],
            })),
            JsValue::NULL,
            ledger_like_capabilities(),
        )
        .expect_err("unreadable PSBT");
    assert_eq!(to_json(batch)["kind"], "preparation_failed");
}
