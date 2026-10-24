//! Shared native/WASM vectors for actual Core-produced device operation plans.
#![allow(clippy::unwrap_used)]
use crate::builder::{AddressScheme, Seed64, WalletBuilder, ZincWallet};
use crate::external_signing::{
    derive_external_signing_operation_plan_v1, ExternalSignerCapabilitiesV2,
    ExternalSignerInputPolicyV2, ExternalSigningInputTypeV1, ExternalSigningOutputTypeV1,
    PreparedExternalSigningRequestV2,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxGraph};
use bdk_wallet::KeychainKind;
use bitcoin::hashes::Hash;
use bitcoin::{
    Amount, BlockHash, Network, OutPoint, Psbt, ScriptBuf, Transaction, TxIn, TxOut, Txid,
};
use std::str::FromStr;
fn funding(script: ScriptBuf, tag: u8, value: u64) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value),
            script_pubkey: script,
        }],
    }
}
fn setup() -> (ZincWallet, Psbt) {
    // Reuse the existing public all-zero Seed64 fixture, without phrase literals.
    let mut wallet = WalletBuilder::from_seed(Network::Bitcoin, Seed64::from_array([0; 64]))
        .with_scheme(AddressScheme::Unified)
        .build()
        .unwrap();
    let script = wallet
        .vault_wallet
        .reveal_next_address(KeychainKind::External)
        .address
        .script_pubkey();
    let prev = funding(script.clone(), 1, 50_000);
    let mut graph = TxGraph::<ConfirmationBlockTime>::default();
    let _ = graph.insert_tx(prev.clone());
    let _ = graph.insert_anchor(
        prev.compute_txid(),
        ConfirmationBlockTime {
            block_id: BlockId {
                height: 100,
                hash: BlockHash::all_zeros(),
            },
            confirmation_time: 1000,
        },
    );
    wallet
        .vault_wallet
        .apply_update(bdk_wallet::Update {
            tx_update: graph.into(),
            chain: Default::default(),
            last_active_indices: [(KeychainKind::External, 0)].into(),
        })
        .unwrap();
    wallet.mark_current_wallet_outpoints_classified_for_test();
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(prev.compute_txid(), 0),
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(49_000),
            script_pubkey: script,
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(prev.output[0].clone());
    psbt.inputs[0].non_witness_utxo = Some(prev);
    (wallet, psbt)
}
fn caps(external: bool) -> ExternalSignerCapabilitiesV2 {
    let mut caps = ExternalSignerCapabilitiesV2::deny_all("public-contract-fixture");
    caps.input_signing_policies
        .push(ExternalSignerInputPolicyV2 {
            input_type: ExternalSigningInputTypeV1::P2trKeyPath,
            supported_sighash_types: [0].into(),
            default_sighash_type: 0,
        });
    caps.supported_output_types.extend([
        ExternalSigningOutputTypeV1::P2tr,
        ExternalSigningOutputTypeV1::P2wpkh,
    ]);
    caps.supports_external_inputs = external;
    caps.supports_selective_signing = external;
    caps
}
fn prepare(
    wallet: &ZincWallet,
    psbt: &Psbt,
    external: bool,
) -> Result<PreparedExternalSigningRequestV2, crate::external_signing::PrepareExternalSigningErrorV2>
{
    wallet.prepare_external_signing_request(
        &STANDARD.encode(psbt.serialize()),
        None,
        &caps(external),
    )
}
fn decoded(request: &PreparedExternalSigningRequestV2) -> Psbt {
    Psbt::deserialize(&STANDARD.decode(&request.prepared_psbt_base64).unwrap()).unwrap()
}
fn public_key(tag: u8) -> bitcoin::secp256k1::PublicKey {
    bitcoin::secp256k1::SecretKey::from_slice(&[tag; 32])
        .unwrap()
        .public_key(&bitcoin::secp256k1::Secp256k1::new())
}
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_operation_ignores_unrelated_origins_and_unowned_change_claims() {
    let (wallet, psbt) = setup();
    let clean = prepare(&wallet, &psbt, true).unwrap();
    let mut psbt = decoded(&clean);
    let actual_key = psbt.inputs[0].tap_internal_key.unwrap();
    let actual_source = psbt.inputs[0].tap_key_origins[&actual_key].1.clone();
    let earlier_key = (1..=250)
        .map(|tag| public_key(tag).x_only_public_key().0)
        .find(|key| *key < actual_key)
        .unwrap();
    psbt.inputs[0].tap_key_origins.insert(
        earlier_key,
        (
            Vec::new(),
            (
                bitcoin::bip32::Fingerprint::from([9; 4]),
                bitcoin::bip32::DerivationPath::from_str("m/86'/0'/9'/0/9").unwrap(),
            ),
        ),
    );
    psbt.outputs[0].tap_key_origins = psbt.inputs[0].tap_key_origins.clone();
    psbt.outputs[0].tap_internal_key = Some(actual_key);
    let foreign = public_key(7);
    let script = ScriptBuf::new_p2wpkh(&bitcoin::PublicKey::new(foreign).wpubkey_hash().unwrap());
    psbt.unsigned_tx.output[0].value = Amount::from_sat(48_000);
    psbt.unsigned_tx.output.push(TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: script,
    });
    let mut metadata = bitcoin::psbt::Output::default();
    metadata
        .bip32_derivation
        .insert(foreign, actual_source.clone());
    psbt.outputs.push(metadata.clone());
    let request = prepare(&wallet, &psbt, true).unwrap();
    assert_eq!(request.operation_plan.operations.len(), 1);
    let operation = &request.operation_plan.operations[0];
    assert_eq!(operation.public_key_hex, actual_key.to_string());
    assert_eq!(
        operation.derivation.master_fingerprint_hex,
        actual_source.0.to_string()
    );
    assert_eq!(
        operation.derivation,
        request.signing_plan.inputs[0].derivation.clone().unwrap()
    );
    assert_eq!(
        request.signing_plan.outputs[0].derivation,
        Some(operation.derivation.clone())
    );
    assert_eq!(request.signing_plan.outputs[1].derivation, None);
    assert_eq!(decoded(&request).outputs[1], metadata);
}
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_operation_default_selection_never_requests_a_foreign_key() {
    let (wallet, mut psbt) = setup();
    let foreign_script = ScriptBuf::new_p2tr(
        &bitcoin::secp256k1::Secp256k1::verification_only(),
        public_key(7).x_only_public_key().0,
        None,
    );
    let foreign = funding(foreign_script, 7, 10_000);
    psbt.unsigned_tx.input.push(TxIn {
        previous_output: OutPoint::new(foreign.compute_txid(), 0),
        script_sig: ScriptBuf::new(),
        sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: bitcoin::Witness::new(),
    });
    let metadata = bitcoin::psbt::Input {
        witness_utxo: Some(foreign.output[0].clone()),
        non_witness_utxo: Some(foreign),
        ..Default::default()
    };
    psbt.inputs.push(metadata.clone());
    psbt.unsigned_tx.output[0].value = Amount::from_sat(59_000);
    let request = prepare(&wallet, &psbt, true).unwrap();
    assert_eq!(
        request
            .requirements
            .required_inputs
            .iter()
            .map(|r| r.index)
            .collect::<Vec<_>>(),
        [0]
    );
    assert!(
        request.requirements.has_external_inputs && request.requirements.requires_selective_signing
    );
    assert_eq!(
        request
            .operation_plan
            .operations
            .iter()
            .map(|r| r.input_index)
            .collect::<Vec<_>>(),
        [0]
    );
    assert_eq!(decoded(&request).inputs[1], metadata);
    assert!(matches!(
        prepare(&wallet, &psbt, false),
        Err(crate::external_signing::PrepareExternalSigningErrorV2::CapabilityRejected { .. })
    ));
}
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_operation_refuses_unbound_tree_origin_and_invalid_selection() {
    let (wallet, psbt) = setup();
    let request = prepare(&wallet, &psbt, true).unwrap();
    let original = decoded(&request);
    for indices in [vec![], vec![0, 0], vec![1], vec![0; 257]] {
        assert!(derive_external_signing_operation_plan_v1(
            &original,
            &indices,
            false,
            Network::Bitcoin
        )
        .is_err());
    }
    let mut changed = original.clone();
    changed.inputs[0].tap_merkle_root =
        Some(bitcoin::taproot::TapNodeHash::from_byte_array([1; 32]));
    assert!(
        derive_external_signing_operation_plan_v1(&changed, &[0], false, Network::Bitcoin).is_err()
    );
    let mut changed = original.clone();
    changed.inputs[0].tap_key_origins.clear();
    assert!(
        derive_external_signing_operation_plan_v1(&changed, &[0], false, Network::Bitcoin).is_err()
    );
    let mut changed = original.clone();
    let key = changed.inputs[0].tap_internal_key.unwrap();
    changed.inputs[0]
        .tap_key_origins
        .get_mut(&key)
        .unwrap()
        .1
         .1 = bitcoin::bip32::DerivationPath::from_str("m/84'/0'/0'/0/0").unwrap();
    assert!(
        derive_external_signing_operation_plan_v1(&changed, &[0], false, Network::Bitcoin).is_err()
    );
    assert!(
        derive_external_signing_operation_plan_v1(&original, &[0], false, Network::Regtest)
            .is_err()
    );
    let mut changed = original.clone();
    changed.unsigned_tx.output[0].value = Amount::from_sat(48_000);
    let modified =
        derive_external_signing_operation_plan_v1(&changed, &[0], false, Network::Bitcoin).unwrap();
    assert_ne!(modified.psbt_sha256, request.operation_plan.psbt_sha256);
    assert_ne!(
        modified.unsigned_tx_sha256,
        request.operation_plan.unsigned_tx_sha256
    );
}
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_operation_matches_the_shared_transport_vector() {
    let (wallet, psbt) = setup();
    let request = prepare(&wallet, &psbt, true).unwrap();
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../test-vectors/external-operation-plan-v1.json"
    ))
    .unwrap();
    assert_eq!(serde_json::to_value(request).unwrap(), expected);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_operation_binds_standard_ecdsa_families_and_networks() {
    use crate::external_signing::ExternalSigningKeyTweakV1;
    for network in [
        Network::Bitcoin,
        Network::Testnet,
        Network::Signet,
        Network::Regtest,
    ] {
        for purpose in [44, 49, 84] {
            let key = public_key(7);
            let compressed = bitcoin::PublicKey::new(key);
            let wpkh = ScriptBuf::new_p2wpkh(&compressed.wpubkey_hash().unwrap());
            let script = match purpose {
                44 => ScriptBuf::new_p2pkh(&compressed.pubkey_hash()),
                49 => wpkh.to_p2sh(),
                _ => wpkh.clone(),
            };
            let prev = funding(script, 7, 50_000);
            let (_, mut psbt) = setup();
            psbt.unsigned_tx.input[0].previous_output = OutPoint::new(prev.compute_txid(), 0);
            psbt.inputs[0].witness_utxo = Some(prev.output[0].clone());
            psbt.inputs[0].non_witness_utxo = Some(prev);
            psbt.inputs[0].redeem_script = (purpose == 49).then_some(wpkh);
            let coin = u32::from(network != Network::Bitcoin);
            let path =
                bitcoin::bip32::DerivationPath::from_str(&format!("m/{purpose}'/{coin}'/3'/1/7"))
                    .unwrap();
            psbt.inputs[0]
                .bip32_derivation
                .insert(key, (bitcoin::bip32::Fingerprint::from([9; 4]), path));
            psbt.inputs[0].bip32_derivation.insert(
                public_key(1),
                (
                    bitcoin::bip32::Fingerprint::from([1; 4]),
                    bitcoin::bip32::DerivationPath::from_str("m/44'/0'/0'/0/0").unwrap(),
                ),
            );
            let plan =
                derive_external_signing_operation_plan_v1(&psbt, &[0], true, network).unwrap();
            let operation = &plan.operations[0];
            assert_eq!(plan.network, network);
            assert!(plan.finalize);
            assert_eq!(operation.public_key_hex, key.to_string());
            assert_eq!(operation.sighash_type, 1);
            assert_eq!(operation.key_tweak, ExternalSigningKeyTweakV1::None);
            assert_eq!(operation.output_key_hex, None);
            assert_eq!(operation.leaf_hash_hex, None);
            psbt.inputs[0].bip32_derivation.remove(&key);
            assert!(derive_external_signing_operation_plan_v1(&psbt, &[0], true, network).is_err());
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_operation_core_replaces_a_forged_origin_for_the_actual_owned_key() {
    let (wallet, psbt) = setup();
    let clean = prepare(&wallet, &psbt, true).unwrap();
    let mut psbt = decoded(&clean);
    let key = psbt.inputs[0].tap_internal_key.unwrap();
    psbt.inputs[0].tap_key_origins.get_mut(&key).unwrap().1 = (
        bitcoin::bip32::Fingerprint::from([9; 4]),
        bitcoin::bip32::DerivationPath::from_str("m/86'/0'/9'/1/9").unwrap(),
    );
    let prepared = prepare(&wallet, &psbt, true).unwrap();
    assert_eq!(
        prepared.operation_plan.operations,
        clean.operation_plan.operations
    );
}
#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "explicit deterministic public operation-vector export; fresh path required"]
fn export_external_operation_vector() {
    let (wallet, psbt) = setup();
    let request = prepare(&wallet, &psbt, true).unwrap();
    let path = std::env::var("ZINC_EXTERNAL_OPERATION_VECTOR_OUT").unwrap();
    assert!(!std::path::Path::new(&path).exists());
    std::fs::write(path, serde_json::to_string_pretty(&request).unwrap() + "\n").unwrap();
}
