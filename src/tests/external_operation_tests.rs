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

fn input_addresses(request: &PreparedExternalSigningRequestV2) -> Vec<String> {
    decoded(request)
        .inputs
        .iter()
        .map(|input| {
            bitcoin::Address::from_script(
                &input.witness_utxo.as_ref().unwrap().script_pubkey,
                Network::Bitcoin,
            )
            .unwrap()
            .to_string()
        })
        .collect()
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_device_address_constraints_bind_the_actual_selected_prevout() {
    let (mut wallet, request) = dual_device_fixture();
    let addresses = input_addresses(&request);
    assert_ne!(addresses[0], addresses[1]);
    let valid: Vec<_> = addresses
        .iter()
        .enumerate()
        .map(|(input_index, address)| crate::SigningAddressConstraintV1 {
            input_index,
            address: address.clone(),
        })
        .collect();
    let options = |constraints| crate::SignOptions {
        sign_inputs: Some(vec![0, 1]),
        signing_addresses: Some(constraints),
        ..Default::default()
    };
    let mut capabilities = caps(true);
    capabilities
        .input_signing_policies
        .push(ExternalSignerInputPolicyV2 {
            input_type: ExternalSigningInputTypeV1::P2wpkh,
            supported_sighash_types: [1].into(),
            default_sighash_type: 1,
        });
    wallet
        .prepare_external_signing_request(
            &request.prepared_psbt_base64,
            Some(options(valid.clone())),
            &capabilities,
        )
        .unwrap();
    wallet
        .sign_psbt(&request.prepared_psbt_base64, Some(options(valid.clone())))
        .unwrap();
    let mut wrong_address = valid.clone();
    wrong_address[0].address = addresses[1].clone();
    let mut wrong_network = valid.clone();
    wrong_network[0].address = bitcoin::Address::from_script(
        &decoded(&request).inputs[0]
            .witness_utxo
            .as_ref()
            .unwrap()
            .script_pubkey,
        Network::Testnet,
    )
    .unwrap()
    .to_string();
    let mut duplicate = valid.clone();
    duplicate[1].input_index = 0;
    let mut extra = valid.clone();
    extra[1].input_index = 2;
    let mut malformed = valid.clone();
    malformed[0].address = "not-an-address".into();
    for constraints in [
        vec![],
        vec![valid[0].clone()],
        wrong_address,
        wrong_network,
        duplicate,
        extra,
        malformed,
    ] {
        assert!(wallet
            .prepare_external_signing_request(
                &request.prepared_psbt_base64,
                Some(options(constraints.clone())),
                &capabilities
            )
            .is_err());
        assert!(wallet
            .sign_psbt(&request.prepared_psbt_base64, Some(options(constraints)))
            .is_err());
    }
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
        "../../test-vectors/external-operation-plan-v1.json"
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

fn add_known_funding(wallet: &mut ZincWallet, previous: &Transaction, payment: bool) {
    let mut graph = TxGraph::<ConfirmationBlockTime>::default();
    let _ = graph.insert_tx(previous.clone());
    let _ = graph.insert_anchor(
        previous.compute_txid(),
        ConfirmationBlockTime {
            block_id: BlockId {
                height: 100,
                hash: BlockHash::all_zeros(),
            },
            confirmation_time: 1000,
        },
    );
    let target = if payment {
        wallet.payment_wallet.as_mut().unwrap()
    } else {
        &mut wallet.vault_wallet
    };
    target
        .apply_update(bdk_wallet::Update {
            tx_update: graph.into(),
            ..Default::default()
        })
        .unwrap();
    wallet.mark_current_wallet_outpoints_classified_for_test();
}

fn prepare_indices(
    wallet: &ZincWallet,
    psbt: &Psbt,
    indices: Option<Vec<usize>>,
) -> PreparedExternalSigningRequestV2 {
    let mut capabilities = caps(true);
    capabilities
        .input_signing_policies
        .push(ExternalSignerInputPolicyV2 {
            input_type: ExternalSigningInputTypeV1::P2wpkh,
            supported_sighash_types: [1].into(),
            default_sighash_type: 1,
        });
    wallet
        .prepare_external_signing_request(
            &STANDARD.encode(psbt.serialize()),
            Some(crate::SignOptions {
                sign_inputs: indices,
                ..Default::default()
            }),
            &capabilities,
        )
        .unwrap()
}

fn append_input(psbt: &mut Psbt, previous: &Transaction) {
    psbt.unsigned_tx.input.push(TxIn {
        previous_output: OutPoint::new(previous.compute_txid(), 0),
        script_sig: ScriptBuf::new(),
        sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: bitcoin::Witness::new(),
    });
    psbt.inputs.push(bitcoin::psbt::Input {
        witness_utxo: Some(previous.output[0].clone()),
        non_witness_utxo: Some(previous.clone()),
        ..Default::default()
    });
}

pub(crate) fn device_fixture() -> (ZincWallet, PreparedExternalSigningRequestV2) {
    let (mut wallet, mut psbt) = setup();
    let same_address = funding(psbt.unsigned_tx.output[0].script_pubkey.clone(), 2, 50_000);
    add_known_funding(&mut wallet, &same_address, false);
    append_input(&mut psbt, &same_address);
    let foreign_key = public_key(7).x_only_public_key().0;
    let foreign = funding(
        ScriptBuf::new_p2tr(&bitcoin::secp256k1::Secp256k1::new(), foreign_key, None),
        7,
        10_000,
    );
    append_input(&mut psbt, &foreign);
    let origin = (
        bitcoin::bip32::Fingerprint::from([9; 4]),
        bitcoin::bip32::DerivationPath::from_str("m/86'/0'/0'/0/9").unwrap(),
    );
    psbt.inputs[2]
        .tap_key_origins
        .insert(foreign_key, (Vec::new(), origin.clone()));
    psbt.inputs[2].unknown.insert(
        bitcoin::psbt::raw::Key {
            type_value: 0x70,
            key: vec![1],
        },
        vec![2, 3],
    );
    psbt.unsigned_tx.output[0].value = Amount::from_sat(108_500);
    psbt.unsigned_tx.output.push(TxOut {
        value: Amount::from_sat(500),
        script_pubkey: foreign.output[0].script_pubkey.clone(),
    });
    let mut metadata = bitcoin::psbt::Output {
        tap_internal_key: Some(foreign_key),
        ..Default::default()
    };
    metadata
        .tap_key_origins
        .insert(foreign_key, (Vec::new(), origin));
    psbt.outputs.push(metadata);
    let master = bitcoin::bip32::Xpriv::new_master(Network::Bitcoin, &[0; 64]).unwrap();
    psbt.xpub.insert(
        bitcoin::bip32::Xpub::from_priv(&bitcoin::secp256k1::Secp256k1::new(), &master),
        (
            master.fingerprint(&bitcoin::secp256k1::Secp256k1::new()),
            Default::default(),
        ),
    );
    let prepared = prepare_indices(&wallet, &psbt, Some(vec![0]));
    (wallet, prepared)
}

fn signed_device_pass(
    wallet: &mut ZincWallet,
    request: &PreparedExternalSigningRequestV2,
    offset: usize,
) -> String {
    let pass = &request.device_signing_passes[offset];
    let software = wallet
        .sign_psbt(
            &request.prepared_psbt_base64,
            Some(crate::SignOptions {
                sign_inputs: Some(pass.input_indices.clone()),
                ..Default::default()
            }),
        )
        .unwrap();
    let signed = Psbt::deserialize(&STANDARD.decode(software).unwrap()).unwrap();
    let mut device = Psbt::deserialize(&STANDARD.decode(&pass.psbt_base64).unwrap()).unwrap();
    for &index in &pass.input_indices {
        device.inputs[index].tap_key_sig = signed.inputs[index].tap_key_sig;
        device.inputs[index]
            .partial_sigs
            .clone_from(&signed.inputs[index].partial_sigs);
        device.inputs[index]
            .tap_script_sigs
            .clone_from(&signed.inputs[index].tap_script_sigs);
        device.inputs[index]
            .final_script_sig
            .clone_from(&signed.inputs[index].final_script_sig);
        device.inputs[index]
            .final_script_witness
            .clone_from(&signed.inputs[index].final_script_witness);
    }
    STANDARD.encode(device.serialize())
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_device_copies_do_not_expose_unselected_same_address_or_foreign_origins() {
    let (_, request) = device_fixture();
    let canonical = decoded(&request);
    assert!(!canonical.xpub.is_empty());
    assert!(!canonical.inputs[1].tap_key_origins.is_empty());
    assert!(!canonical.inputs[2].tap_key_origins.is_empty());
    assert!(!canonical.outputs[1].tap_key_origins.is_empty());
    assert_eq!(request.device_signing_passes.len(), 1);
    let pass = &request.device_signing_passes[0];
    let device = Psbt::deserialize(&STANDARD.decode(&pass.psbt_base64).unwrap()).unwrap();
    assert_eq!(pass.input_indices, [0]);
    assert_eq!(pass.account_path, "m/86'/0'/0'");
    assert_eq!(
        pass.canonical_psbt_sha256,
        request.operation_plan.psbt_sha256
    );
    assert!(device.xpub.is_empty());
    assert_eq!(device.inputs[0].tap_key_origins.len(), 1);
    assert!(device.inputs[1].tap_key_origins.is_empty());
    assert!(device.inputs[2].tap_key_origins.is_empty());
    assert!(device.outputs[1].tap_key_origins.is_empty());
    assert_eq!(device.inputs[2].unknown, canonical.inputs[2].unknown);
    assert_eq!(device.unsigned_tx, canonical.unsigned_tx);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_device_results_preserve_canonical_origins_and_foreign_records() {
    let (mut wallet, request) = device_fixture();
    let signed = signed_device_pass(&mut wallet, &request, 0);
    for finalize in [false, true] {
        let output = wallet
            .verify_external_signing_passes(
                &request.prepared_psbt_base64,
                std::slice::from_ref(&signed),
                Some(&[0]),
                finalize,
            )
            .unwrap();
        let result = Psbt::deserialize(&STANDARD.decode(output).unwrap()).unwrap();
        let original = decoded(&request);
        assert_eq!(result.unsigned_tx, original.unsigned_tx);
        assert_eq!(result.xpub, original.xpub);
        assert_eq!(result.outputs, original.outputs);
        assert_eq!(&result.inputs[1..], &original.inputs[1..]);
        if finalize {
            assert!(result.inputs[0].final_script_witness.is_some());
        } else {
            assert!(result.inputs[0].tap_key_sig.is_some());
            assert_eq!(
                result.inputs[0].tap_key_origins,
                original.inputs[0].tap_key_origins
            );
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_device_results_refuse_metadata_changes_extra_signatures_and_scope_changes() {
    let (mut wallet, request) = device_fixture();
    let signed = signed_device_pass(&mut wallet, &request, 0);
    let original_return = Psbt::deserialize(&STANDARD.decode(&signed).unwrap()).unwrap();
    for mutation in 0..8 {
        let mut returned = original_return.clone();
        match mutation {
            0 => returned.inputs[0].witness_utxo.as_mut().unwrap().value += Amount::from_sat(1),
            1 => returned.unsigned_tx.output[0].value -= Amount::from_sat(1),
            2 => {
                returned.inputs[0]
                    .tap_key_origins
                    .values_mut()
                    .next()
                    .unwrap()
                    .1
                     .0 = bitcoin::bip32::Fingerprint::from([1; 4]);
            }
            3 => {
                returned.outputs[1].tap_key_origins =
                    decoded(&request).outputs[1].tap_key_origins.clone();
            }
            4 => {
                returned.unknown.insert(
                    bitcoin::psbt::raw::Key {
                        type_value: 0x70,
                        key: vec![1],
                    },
                    vec![9],
                );
            }
            5 => {
                returned.inputs[2].unknown.clear();
            }
            6 => {
                returned.inputs[1].tap_key_sig = returned.inputs[0].tap_key_sig;
            }
            _ => returned.inputs[0].tap_key_sig = None,
        }
        assert!(
            wallet
                .verify_external_signing_passes(
                    &request.prepared_psbt_base64,
                    &[STANDARD.encode(returned.serialize())],
                    Some(&[0]),
                    false
                )
                .is_err(),
            "mutation {mutation}"
        );
    }
    assert!(wallet
        .verify_external_signing_passes(&request.prepared_psbt_base64, &[], Some(&[0]), false)
        .is_err());
    assert!(wallet
        .verify_external_signing_passes(
            &request.prepared_psbt_base64,
            &[signed.clone(), signed.clone()],
            Some(&[0]),
            false
        )
        .is_err());
    for selection in [vec![2], vec![0, 1], vec![0, 0], vec![]] {
        assert!(wallet
            .verify_external_signing_passes(
                &request.prepared_psbt_base64,
                std::slice::from_ref(&signed),
                Some(&selection),
                false
            )
            .is_err());
    }
}

pub(crate) fn dual_device_fixture() -> (ZincWallet, PreparedExternalSigningRequestV2) {
    let mut wallet = WalletBuilder::from_seed(Network::Bitcoin, Seed64::from_array([0; 64]))
        .with_scheme(AddressScheme::Dual)
        .build()
        .unwrap();
    let vault_script = wallet
        .vault_wallet
        .reveal_next_address(KeychainKind::External)
        .address
        .script_pubkey();
    let payment_script = wallet
        .payment_wallet
        .as_mut()
        .unwrap()
        .reveal_next_address(KeychainKind::External)
        .address
        .script_pubkey();
    let vault = funding(vault_script.clone(), 1, 50_000);
    let payment = funding(payment_script, 2, 50_000);
    add_known_funding(&mut wallet, &vault, false);
    add_known_funding(&mut wallet, &payment, true);
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: Vec::new(),
        output: vec![TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey: vault_script,
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    append_input(&mut psbt, &vault);
    append_input(&mut psbt, &payment);
    let prepared = prepare_indices(&wallet, &psbt, None);
    (wallet, prepared)
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_device_mixed_policies_have_exact_independent_passes_and_atomic_verification() {
    let (mut wallet, request) = dual_device_fixture();
    assert_eq!(request.device_signing_passes.len(), 2);
    assert_eq!(request.device_signing_passes[0].account_path, "m/84'/0'/0'");
    assert_eq!(request.device_signing_passes[0].input_indices, [1]);
    assert_eq!(request.device_signing_passes[1].account_path, "m/86'/0'/0'");
    assert_eq!(request.device_signing_passes[1].input_indices, [0]);
    for pass in &request.device_signing_passes {
        let device = Psbt::deserialize(&STANDARD.decode(&pass.psbt_base64).unwrap()).unwrap();
        for (index, input) in device.inputs.iter().enumerate() {
            assert_eq!(
                input.bip32_derivation.len() + input.tap_key_origins.len(),
                usize::from(pass.input_indices.contains(&index))
            );
        }
    }
    let results = [
        signed_device_pass(&mut wallet, &request, 0),
        signed_device_pass(&mut wallet, &request, 1),
    ];
    for finalize in [false, true] {
        let output = wallet
            .verify_external_signing_passes(&request.prepared_psbt_base64, &results, None, finalize)
            .unwrap();
        let psbt = Psbt::deserialize(&STANDARD.decode(output).unwrap()).unwrap();
        assert!(psbt.inputs.iter().all(|i| if finalize {
            i.final_script_witness.is_some()
        } else {
            i.tap_key_sig.is_some() || !i.partial_sigs.is_empty()
        }));
    }
    assert!(wallet
        .verify_external_signing_passes(&request.prepared_psbt_base64, &results[..1], None, false)
        .is_err());
    let unsigned_v2 = request
        .device_signing_passes
        .iter()
        .map(|pass| pass.psbt_v2_base64.clone())
        .collect::<Vec<_>>();
    assert!(wallet
        .verify_external_signing_passes(&request.prepared_psbt_base64, &unsigned_v2, None, false)
        .is_err());
    assert!(wallet
        .verify_external_signing_passes(
            &request.prepared_psbt_base64,
            &[results[1].clone(), results[0].clone()],
            None,
            false
        )
        .is_err());
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_device_existing_unselected_owned_signature_survives_the_next_policy_pass() {
    let (mut wallet, request) = dual_device_fixture();
    let signed_taproot = wallet
        .sign_psbt(
            &request.prepared_psbt_base64,
            Some(crate::SignOptions {
                sign_inputs: Some(vec![0]),
                ..Default::default()
            }),
        )
        .unwrap();
    let mut original = decoded(&request);
    let signed = Psbt::deserialize(&STANDARD.decode(signed_taproot).unwrap()).unwrap();
    original.inputs[0].tap_key_sig = signed.inputs[0].tap_key_sig;
    let selected = prepare_indices(&wallet, &original, Some(vec![1]));
    assert_eq!(selected.device_signing_passes.len(), 1);
    let returned = signed_device_pass(&mut wallet, &selected, 0);
    let result = wallet
        .verify_external_signing_passes(
            &selected.prepared_psbt_base64,
            &[returned],
            Some(&[1]),
            false,
        )
        .unwrap();
    let result = Psbt::deserialize(&STANDARD.decode(result).unwrap()).unwrap();
    assert_eq!(result.inputs[0], decoded(&selected).inputs[0]);
    assert!(!result.inputs[1].partial_sigs.is_empty());
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_device_shared_vector_matches_preparation_and_verifies_captured_signatures() {
    let (wallet, request) = dual_device_fixture();
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../test-vectors/external-device-passes-v1.json"
    ))
    .unwrap();
    assert_eq!(
        serde_json::to_value(&request).unwrap(),
        vector["preparedRequest"]
    );
    for field in ["signedPasses", "coreSignedPassesV2", "sdkSignedPassesV2"] {
        let signed: Vec<String> = serde_json::from_value(vector[field].clone()).unwrap();
        for finalize in [false, true] {
            wallet
                .verify_external_signing_passes(
                    &request.prepared_psbt_base64,
                    &signed,
                    None,
                    finalize,
                )
                .unwrap();
        }
    }
    let (selective_wallet, selective) = device_fixture();
    assert_eq!(
        serde_json::to_value(&selective).unwrap(),
        vector["selectivePreparedRequest"]
    );
    for field in [
        "selectiveSignedPasses",
        "selectiveCoreSignedPassesV2",
        "selectiveSdkSignedPassesV2",
    ] {
        let signed: Vec<String> = serde_json::from_value(vector[field].clone()).unwrap();
        for finalize in [false, true] {
            selective_wallet
                .verify_external_signing_passes(
                    &selective.prepared_psbt_base64,
                    &signed,
                    Some(&[0]),
                    finalize,
                )
                .unwrap();
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "explicit public device-pass vector export; fresh output required"]
fn export_external_device_pass_vector() {
    let (mut wallet, request) = dual_device_fixture();
    let signed = [
        signed_device_pass(&mut wallet, &request, 0),
        signed_device_pass(&mut wallet, &request, 1),
    ];
    let (mut selective_wallet, selective) = device_fixture();
    let selective_signed = [signed_device_pass(&mut selective_wallet, &selective, 0)];
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let master = bitcoin::bip32::Xpriv::new_master(Network::Bitcoin, &[0; 64]).unwrap();
    let xpub = |purpose| {
        let path =
            bitcoin::bip32::DerivationPath::from_str(&format!("m/{purpose}'/0'/0'")).unwrap();
        bitcoin::bip32::Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap())
            .to_string()
    };
    let value = serde_json::json!({
        "schemaVersion": 1, "preparedRequest": request, "signedPasses": signed,
        "inputAddresses": input_addresses(&request),
        "coreSignedPassesV2": signed.iter().map(|encoded| {
            let psbt = Psbt::deserialize(&STANDARD.decode(encoded).unwrap()).unwrap();
            STANDARD.encode(crate::device_psbt_v2::encode(&psbt).unwrap())
        }).collect::<Vec<_>>(),
        "selectivePreparedRequest": selective,
        "selectiveSignedPasses": selective_signed,
        "selectiveCoreSignedPassesV2": selective_signed.iter().map(|encoded| {
            let psbt = Psbt::deserialize(&STANDARD.decode(encoded).unwrap()).unwrap();
            STANDARD.encode(crate::device_psbt_v2::encode(&psbt).unwrap())
        }).collect::<Vec<_>>(),
        "masterFingerprintHex": master.fingerprint(&secp).to_string(),
        "accountXpubs": { "payment": xpub(84), "taproot": xpub(86) },
    });
    let out = std::env::var("ZINC_EXTERNAL_DEVICE_VECTOR_OUT").unwrap();
    assert!(!std::path::Path::new(&out).exists());
    std::fs::write(out, serde_json::to_string_pretty(&value).unwrap() + "\n").unwrap();
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen_test::wasm_bindgen_test]
fn external_device_wasm_binding_prepares_and_verifies_real_sdk_returns() {
    let (wallet, request) = dual_device_fixture();
    let facade = crate::ZincWasmWallet {
        inner: std::rc::Rc::new(std::cell::RefCell::new(wallet)),
        material: crate::WalletMaterial::Hardware {
            fingerprint: [0; 4],
        },
        state: std::cell::Cell::new(crate::WalletState {
            network: Network::Bitcoin,
            scheme: AddressScheme::Dual,
            derivation_mode: crate::DerivationMode::Account,
            payment_address_type: crate::PaymentAddressType::NativeSegwit,
            account_index: 0,
        }),
        vitality: crate::VITALITY_MAGIC,
        sync_reads: Default::default(),
    };
    let mut capabilities = caps(true);
    capabilities
        .input_signing_policies
        .push(ExternalSignerInputPolicyV2 {
            input_type: ExternalSigningInputTypeV1::P2wpkh,
            supported_sighash_types: [1].into(),
            default_sighash_type: 1,
        });
    let prepared = facade
        .prepare_external_signing_request(
            &request.prepared_psbt_base64,
            wasm_bindgen::JsValue::NULL,
            serde_wasm_bindgen::to_value(&capabilities).unwrap(),
        )
        .unwrap();
    let prepared: serde_json::Value = serde_wasm_bindgen::from_value(prepared).unwrap();
    assert_eq!(prepared["deviceSigningPasses"].as_array().unwrap().len(), 2);
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../test-vectors/external-device-passes-v1.json"
    ))
    .unwrap();
    let signed: Vec<String> = serde_json::from_value(vector["sdkSignedPassesV2"].clone()).unwrap();
    let output = facade
        .verify_external_signing_passes(
            &request.prepared_psbt_base64,
            serde_wasm_bindgen::to_value(&signed).unwrap(),
            wasm_bindgen::JsValue::NULL,
            true,
        )
        .unwrap();
    let psbt = Psbt::deserialize(&STANDARD.decode(output).unwrap()).unwrap();
    assert!(psbt
        .inputs
        .iter()
        .all(|input| input.final_script_witness.is_some()));
    assert!(facade
        .verify_external_signing_passes(
            &request.prepared_psbt_base64,
            wasm_bindgen::JsValue::from_str("not-an-array"),
            wasm_bindgen::JsValue::NULL,
            false
        )
        .is_err());
    assert!(facade
        .verify_external_signing_passes(
            &request.prepared_psbt_base64,
            serde_wasm_bindgen::to_value(&signed).unwrap(),
            serde_wasm_bindgen::to_value(&[0, 0]).unwrap(),
            false
        )
        .is_err());
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_device_preserves_a_valid_foreign_single_acp_signature() {
    use bitcoin::key::TapTweak;
    use bitcoin::sighash::{Prevouts, SighashCache};
    let (mut wallet, mut psbt) = setup();
    let secp = bitcoin::secp256k1::Secp256k1::new();
    // Reuse the existing public deterministic raw-key fixture, never a phrase.
    let secret = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
    let pair = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret);
    let public = pair.x_only_public_key().0;
    let foreign = funding(ScriptBuf::new_p2tr(&secp, public, None), 7, 5_000);
    let old_input = psbt.unsigned_tx.input.remove(0);
    let old_metadata = psbt.inputs.remove(0);
    append_input(&mut psbt, &foreign);
    psbt.unsigned_tx.input.push(old_input);
    psbt.inputs.push(old_metadata);
    psbt.unsigned_tx.output[0].value = Amount::from_sat(5_000);
    psbt.unsigned_tx.output.push(TxOut {
        value: Amount::from_sat(49_000),
        script_pubkey: psbt.unsigned_tx.output[0].script_pubkey.clone(),
    });
    psbt.outputs.push(Default::default());
    let mode = bitcoin::TapSighashType::SinglePlusAnyoneCanPay;
    let prevouts = psbt
        .inputs
        .iter()
        .map(|input| input.witness_utxo.clone().unwrap())
        .collect::<Vec<_>>();
    let hash = SighashCache::new(&psbt.unsigned_tx)
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&prevouts), mode)
        .unwrap();
    let signature = secp.sign_schnorr_no_aux_rand(
        &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
        &pair.tap_tweak(&secp, None).to_keypair(),
    );
    psbt.inputs[0].tap_key_sig = Some(bitcoin::taproot::Signature {
        signature,
        sighash_type: mode,
    });
    psbt.inputs[0].sighash_type = Some(mode.into());
    let request = prepare_indices(&wallet, &psbt, Some(vec![1]));
    let returned = signed_device_pass(&mut wallet, &request, 0);
    let decoded_return = Psbt::deserialize(&STANDARD.decode(&returned).unwrap()).unwrap();
    let returned_v2 = STANDARD.encode(crate::device_psbt_v2::encode(&decoded_return).unwrap());
    let result = wallet
        .verify_external_signing_passes(
            &request.prepared_psbt_base64,
            &[returned_v2],
            Some(&[1]),
            false,
        )
        .unwrap();
    let result = Psbt::deserialize(&STANDARD.decode(result).unwrap()).unwrap();
    assert_eq!(result.inputs[0], decoded(&request).inputs[0]);
    assert!(result.inputs[1].tap_key_sig.is_some());
    secp.verify_schnorr(
        &signature,
        &bitcoin::secp256k1::Message::from_digest(hash.to_byte_array()),
        &pair
            .tap_tweak(&secp, None)
            .to_keypair()
            .x_only_public_key()
            .0,
    )
    .unwrap();
}
