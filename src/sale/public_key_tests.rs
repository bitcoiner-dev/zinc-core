//! Pure public-account key resolution. These fixtures neither classify an asset
//! nor authorize a transaction, and do not qualify an actual device.
use super::*;
use crate::builder::WalletKind;
use crate::{AddressScheme, DerivationMode, Seed64, SignOptions, WalletBuilder};
use bitcoin::{
    bip32::{DerivationPath, Fingerprint, Xpub},
    secp256k1::Secp256k1,
    Network,
};

fn vector() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../test-vectors/external-device-passes-v1.json"
    ))
    .unwrap()
}
fn hardware(mode: DerivationMode, logical: u32, pinned: bool) -> ZincWallet {
    let v = vector();
    let fp = v["masterFingerprintHex"].as_str().unwrap();
    let index = if pinned {
        logical.to_string()
    } else {
        "*".into()
    };
    let descriptor = |purpose, chain, xpub: &str, template: &str| {
        format!("{template}([{fp}/{purpose}'/0'/0']{xpub}/{chain}/{index})")
    };
    WalletBuilder::from_watch_only(Network::Bitcoin)
        .with_derivation_mode(mode)
        .with_account_index(logical)
        .build_hardware(
            fp,
            descriptor(86, 0, v["accountXpubs"]["taproot"].as_str().unwrap(), "tr"),
            descriptor(86, 1, v["accountXpubs"]["taproot"].as_str().unwrap(), "tr"),
            Some(descriptor(
                84,
                0,
                v["accountXpubs"]["payment"].as_str().unwrap(),
                "wpkh",
            )),
            Some(descriptor(
                84,
                1,
                v["accountXpubs"]["payment"].as_str().unwrap(),
                "wpkh",
            )),
        )
        .unwrap()
}
fn operation(
    purpose: u32,
    chain: u32,
    index: u32,
    form: &str,
    with_origin: bool,
) -> (Psbt, SaleScriptOperationV1) {
    let v = vector();
    let root = Xpub::from_str(
        v["accountXpubs"][if purpose == 86 { "taproot" } else { "payment" }]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let path = DerivationPath::from_str(&format!("m/{purpose}'/0'/0'/{chain}/{index}")).unwrap();
    let suffix = &path.as_ref()[3..];
    let raw = root
        .derive_pub(&Secp256k1::verification_only(), &suffix)
        .unwrap()
        .public_key
        .x_only_public_key()
        .0;
    let key = if form == "bip86" {
        raw.tap_tweak(&Secp256k1::verification_only(), None)
            .0
            .to_x_only_public_key()
    } else {
        raw
    };
    let leaf = TapLeafHash::from_byte_array([7; 32]);
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn::default()],
        output: vec![],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    if with_origin {
        psbt.inputs[0].tap_key_origins.insert(
            key,
            (
                vec![leaf],
                (
                    Fingerprint::from_str(v["masterFingerprintHex"].as_str().unwrap()).unwrap(),
                    path,
                ),
            ),
        );
    }
    (
        psbt,
        SaleScriptOperationV1 {
            input_index: 0,
            public_key: key.to_string(),
            leaf_hash: leaf.to_string(),
            key_form: form.into(),
            sighash: 0,
            derivation_path: None,
        },
    )
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn descriptor_only_key_resolution_agrees_with_seed_for_raw_and_bip86_on_both_chains() {
    let seed = WalletBuilder::from_seed(Network::Bitcoin, Seed64::from_array([0; 64]))
        .with_scheme(AddressScheme::Dual)
        .build()
        .unwrap();
    for pinned in [false, true] {
        let watch = hardware(DerivationMode::Account, 0, pinned);
        assert!(watch.signing_layout.is_none());
        assert!(watch.signer.is_hardware());
        assert_eq!(watch.public_account_keys().unwrap().len(), 2);
        for (purpose, form) in [(84, "raw"), (86, "raw"), (86, "bip86")] {
            for chain in [0, 1] {
                for origin in [false, true] {
                    let (psbt, op) = operation(purpose, chain, 1, form, origin);
                    let expected = seed.resolve_sale_key(&psbt, &op).unwrap();
                    let got = watch.resolve_sale_key(&psbt, &op).unwrap();
                    assert_eq!(got.public_key, expected.public_key);
                    assert_eq!(got.path, expected.path);
                    assert_eq!(got.key_form, expected.key_form);
                }
            }
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn origins_only_narrow_public_account_scope_never_select_identity_or_sibling_paths() {
    let wallet = hardware(DerivationMode::Account, 0, true);
    for mutation in 0..9 {
        let (mut psbt, mut op) = operation(86, 0, 1, "raw", true);
        let key = XOnlyPublicKey::from_str(&op.public_key).unwrap();
        match mutation {
            0 => {
                psbt.inputs[0].tap_key_origins.get_mut(&key).unwrap().1 .0 =
                    Fingerprint::from([0; 4]);
            }
            1 => {
                psbt.inputs[0].tap_key_origins.get_mut(&key).unwrap().1 .1 =
                    DerivationPath::from_str("m/86'/0'/1'/0/1").unwrap();
            }
            2 => {
                psbt.inputs[0].tap_key_origins.get_mut(&key).unwrap().1 .1 =
                    DerivationPath::from_str("m/86'/1'/0'/0/1").unwrap();
            }
            3 => {
                psbt.inputs[0].tap_key_origins.get_mut(&key).unwrap().1 .1 =
                    DerivationPath::from_str("m/86'/0'/0'/2/1").unwrap();
            }
            4 => op.derivation_path = Some("m/86'/0'/0'/0/2".into()),
            5 => psbt.inputs[0]
                .tap_key_origins
                .get_mut(&key)
                .unwrap()
                .0
                .clear(),
            6 => {
                let origin = psbt.inputs[0].tap_key_origins.get_mut(&key).unwrap();
                origin.0.push(origin.0[0]);
            }
            7 => {
                psbt.inputs[0].tap_key_origins.get_mut(&key).unwrap().0 =
                    vec![TapLeafHash::from_byte_array([8; 32])];
            }
            8 => op.derivation_path = Some("m/86'/0'/0'/0/1/0".into()),
            _ => unreachable!(),
        }
        assert!(
            wallet.resolve_sale_key(&psbt, &op).is_err(),
            "mutation {mutation}"
        );
    }
    for origin in [false, true] {
        let (psbt, op) = operation(86, 2, 0, "raw", origin);
        assert!(wallet.resolve_sale_key(&psbt, &op).is_err());
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn explicit_index_bounds_and_fixed_index_profiles_retain_their_exact_scope() {
    let account = hardware(DerivationMode::Account, 0, true);
    let (psbt, mut op) = operation(86, 0, 20, "raw", false);
    assert!(account.resolve_sale_key(&psbt, &op).is_err());
    op.derivation_path = Some("m/86'/0'/0'/0/20".into());
    assert!(account.resolve_sale_key(&psbt, &op).is_ok());
    for index in [999, 1000] {
        let (psbt, mut op) = operation(86, 0, index, "raw", false);
        op.derivation_path = Some(format!("m/86'/0'/0'/0/{index}"));
        assert_eq!(account.resolve_sale_key(&psbt, &op).is_ok(), index == 999);
    }
    let fixed = hardware(DerivationMode::Index, 1, true);
    for origin in [false, true] {
        for chain in [0, 1] {
            for index in [0, 1, 2] {
                let (psbt, op) = operation(86, chain, index, "bip86", origin);
                assert_eq!(fixed.resolve_sale_key(&psbt, &op).is_ok(), index == 1);
            }
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn inconsistent_public_root_identity_and_address_only_profiles_cannot_supply_key_authority() {
    let mut wallet = hardware(DerivationMode::Account, 0, true);
    let (psbt, op) = operation(86, 0, 1, "raw", false);
    wallet.account_index = 1;
    assert!(wallet.resolve_sale_key(&psbt, &op).is_err());
    wallet.account_index = 0;
    wallet
        .signer
        .mutate_hardware_fingerprint_for_test(|fingerprint| *fingerprint = [0; 4]);
    assert!(wallet.resolve_sale_key(&psbt, &op).is_err());
    let v = vector();
    let no_origin = WalletBuilder::from_watch_only(Network::Bitcoin)
        .with_xpub(v["accountXpubs"]["taproot"].as_str().unwrap())
        .unwrap()
        .build()
        .unwrap();
    assert!(no_origin.public_account_keys().is_err());
    let mut address = hardware(DerivationMode::Account, 0, true);
    address
        .signer
        .set_kind_for_test(WalletKind::WatchAddress(address.peek_taproot_address(0)));
    assert!(address.public_account_keys().is_err());
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn public_resolution_does_not_enable_software_signing_or_bypass_review_freshness() {
    let mut wallet = hardware(DerivationMode::Account, 0, true);
    let v = vector();
    let psbt = v["preparedRequest"]["preparedPsbtBase64"].as_str().unwrap();
    let request = PsbtBatchRequestV1 {
        version: 1,
        review: None,
        entries: vec![PsbtSigningEntryV1 {
            parent_evidence: None,
            id: "public-key-fixture".into(),
            psbt: psbt.into(),
            encoding: "base64".into(),
            options: SignOptions::default(),
            operations: None,
            caption: None,
            purchase: None,
            sale: None,
        }],
    };
    assert!(wallet.public_account_keys().is_ok());
    assert!(wallet.sign_psbt(psbt, None).is_err());
    assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
    assert!(wallet.sign_psbt_batch(&request).is_err());
    assert!(wallet.derive_private_key_internal(86, 0, 0, 1).is_err());
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn every_installed_branch_must_have_the_same_active_account_root_and_valid_chain_shape() {
    let v = vector();
    let fp = v["masterFingerprintHex"].as_str().unwrap();
    let tap = v["accountXpubs"]["taproot"].as_str().unwrap();
    let payment = v["accountXpubs"]["payment"].as_str().unwrap();
    for mutation in 0..7 {
        let mut external = format!("tr([{fp}/86'/0'/0']{tap}/0/*)");
        let mut internal = format!("tr([{fp}/86'/0'/0']{tap}/1/*)");
        let mut pay_ext = format!("wpkh([{fp}/84'/0'/0']{payment}/0/*)");
        let mut pay_int = format!("wpkh([{fp}/84'/0'/0']{payment}/1/*)");
        match mutation {
            0 => internal = format!("tr([{fp}/86'/0'/0']{payment}/1/*)"),
            1 => internal = format!("tr([{fp}/86'/0'/0']{tap}/2/*)"),
            2 => {
                external = external.replace("/86'/0'/0'", "/86'/1'/0'");
                internal = internal.replace("/86'/0'/0'", "/86'/1'/0'");
            }
            3 => {
                external = external.replace("/86'/0'/0'", "/86'/0'/1'");
                internal = internal.replace("/86'/0'/0'", "/86'/0'/1'");
            }
            4 => internal = format!("tr({tap}/1/*)"),
            5 => {
                pay_ext = pay_ext.replace(fp, "00000000");
                pay_int = pay_int.replace(fp, "00000000");
            }
            6 => {
                let mut wrong = Xpub::from_str(tap).unwrap();
                wrong.child_number = bitcoin::bip32::ChildNumber::from_hardened_idx(1).unwrap();
                external = external.replace(tap, &wrong.to_string());
                internal = internal.replace(tap, &wrong.to_string());
            }
            _ => unreachable!(),
        }
        let wallet = WalletBuilder::from_watch_only(Network::Bitcoin)
            .build_hardware(fp, external, internal, Some(pay_ext), Some(pay_int))
            .unwrap();
        assert!(wallet.public_account_keys().is_err(), "mutation {mutation}");
    }
}
