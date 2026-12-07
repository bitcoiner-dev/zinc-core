//! Captured SDK returns exercise the real Core verifier; they do not qualify a
//! physical device, firmware or transport. No new phrase/key fixtures are added.
use super::*;
use crate::external_signing::{
    ExternalSignerInputPolicyV2, ExternalSigningInputTypeV1, ExternalSigningOutputTypeV1,
};
use crate::psbt_batch::PsbtSigningEntryV1;
use crate::tests::scoped_signing::decode;
use crate::SignOptions;
use base64::{engine::general_purpose::STANDARD, Engine};

fn caps() -> ExternalSignerCapabilitiesV2 {
    let mut caps = ExternalSignerCapabilitiesV2::deny_all("captured-sdk-batch-fixture");
    caps.input_signing_policies = vec![
        ExternalSignerInputPolicyV2 {
            input_type: ExternalSigningInputTypeV1::P2trKeyPath,
            supported_sighash_types: [0, 1].into(),
            default_sighash_type: 0,
        },
        ExternalSignerInputPolicyV2 {
            input_type: ExternalSigningInputTypeV1::P2wpkh,
            supported_sighash_types: [1].into(),
            default_sighash_type: 1,
        },
    ];
    caps.supported_output_types = [
        ExternalSigningOutputTypeV1::P2tr,
        ExternalSigningOutputTypeV1::P2wpkh,
    ]
    .into();
    caps.supports_external_inputs = true;
    caps.supports_selective_signing = true;
    caps
}
fn vector() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../test-vectors/external-device-passes-v1.json"
    ))
    .unwrap()
}
fn fixture(selective: bool) -> (ZincWallet, PsbtBatchRequestV1) {
    let (mut wallet, prepared) = if selective {
        crate::tests::external_operation_tests::device_fixture()
    } else {
        crate::tests::external_operation_tests::dual_device_fixture()
    };
    crate::review_authority::use_hardware_profile(&mut wallet);
    let entry = |id: &str, selection, finalize| PsbtSigningEntryV1 {
        parent_evidence: None,
        id: id.into(),
        psbt: prepared.prepared_psbt_base64.clone(),
        encoding: "base64".into(),
        options: SignOptions {
            sign_inputs: selection,
            finalize,
            ..Default::default()
        },
        operations: None,
        caption: Some("Unverified site caption".into()),
        purchase: None,
        sale: None,
    };
    let mut request = PsbtBatchRequestV1 {
        version: 1,
        entries: vec![
            entry("first", if selective { Some(vec![0]) } else { None }, false),
            entry("second", Some(vec![0]), true),
        ],
        review: None,
    };
    crate::tests::scoped_signing::ready_utxos(&mut wallet);
    crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &request.entries).unwrap();
    request.review = Some(
        wallet
            .preflight_external_psbt_batch_plan(&request)
            .unwrap()
            .review_binding(),
    );
    (wallet, request)
}
fn returns(selective: bool, field: &str) -> Vec<ExternalPsbtBatchEntryReturnV1> {
    let v = vector();
    let full: Vec<String> = serde_json::from_value(
        v[if selective {
            format!(
                "selective{}{}",
                field[..1].to_ascii_uppercase(),
                &field[1..]
            )
        } else {
            field.into()
        }]
        .clone(),
    )
    .unwrap();
    let second = if selective {
        full.clone()
    } else {
        vec![full[1].clone()]
    };
    vec![
        ExternalPsbtBatchEntryReturnV1 {
            id: "first".into(),
            signed_passes: full,
        },
        ExternalPsbtBatchEntryReturnV1 {
            id: "second".into(),
            signed_passes: second,
        },
    ]
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_batch_captured_sdk_and_core_encodings_preserve_per_entry_selection_and_finalization() {
    for selective in [false, true] {
        let (wallet, request) = fixture(selective);
        let prepared = wallet
            .prepare_external_psbt_batch_signing_request(&request, &caps())
            .unwrap();
        assert_eq!(prepared.schema_version, 1);
        assert_eq!(prepared.entries.len(), 2);
        assert_eq!(
            prepared.entries[0].request.device_signing_passes.len(),
            if selective { 1 } else { 2 }
        );
        assert_eq!(prepared.entries[1].request.device_signing_passes.len(), 1);
        assert!(!prepared.entries[0].request.operation_plan.finalize);
        assert!(prepared.entries[1].request.operation_plan.finalize);
        for field in ["signedPasses", "coreSignedPassesV2", "sdkSignedPassesV2"] {
            let returned = returns(selective, field);
            let results = wallet
                .verify_external_psbt_batch_signing_passes(&request, &returned, &caps())
                .unwrap();
            assert_eq!(
                results.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
                ["first", "second"]
            );
            for (index, result) in results.iter().enumerate() {
                let signed = decode(&result.psbt);
                let original = decode(&prepared.entries[index].request.prepared_psbt_base64);
                assert_eq!(signed.unsigned_tx, original.unsigned_tx);
                assert_eq!(signed.outputs, original.outputs);
                if index == 0 {
                    assert!(signed.inputs[0].tap_key_sig.is_some());
                    assert!(signed.inputs[0].final_script_witness.is_none());
                    assert_eq!(
                        signed.inputs[0].tap_key_origins,
                        original.inputs[0].tap_key_origins
                    );
                } else {
                    assert!(signed.inputs[0].final_script_witness.is_some());
                }
                if selective || index == 1 {
                    assert_eq!(signed.inputs[1], original.inputs[1]);
                }
                if selective {
                    assert_eq!(signed.inputs[2], original.inputs[2]);
                    assert_eq!(signed.xpub, original.xpub);
                }
            }
        }
        assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_batch_refuses_incomplete_reordered_duplicate_extra_and_late_invalid_returns() {
    let (wallet, request) = fixture(false);
    let good = returns(false, "sdkSignedPassesV2");
    for case in 0..9 {
        let mut returned = good.clone();
        match case {
            0 => {
                returned.pop();
            }
            1 => returned.swap(0, 1),
            2 => returned[1].id = "first".into(),
            3 => returned.push(returned[0].clone()),
            4 => {
                returned[1].signed_passes.clear();
            }
            5 => returned[0].signed_passes.swap(0, 1),
            6 => returned[1].signed_passes = good[0].signed_passes.clone(),
            7 => returned[1].signed_passes[0] = "not-a-psbt".into(),
            8 => returned[1].signed_passes = vec![good[1].signed_passes[0].clone(); 9],
            _ => unreachable!(),
        }
        assert!(
            wallet
                .verify_external_psbt_batch_signing_passes(&request, &returned, &caps())
                .is_err(),
            "case {case}"
        );
    }
    wallet
        .verify_external_psbt_batch_signing_passes(&request, &good, &caps())
        .unwrap();
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_batch_rechecks_exact_original_review_and_current_public_profile() {
    for case in 0..9 {
        let (mut wallet, mut request) = fixture(false);
        let good = returns(false, "sdkSignedPassesV2");
        match case {
            0 => request.review = None,
            1 => request.entries[1].options.finalize = false,
            2 => request.entries[1].options.sign_inputs = Some(vec![1]),
            3 => request.entries[1].caption = Some("Changed terms".into()),
            4 => request.entries[1].id = "different".into(),
            5 => wallet.account_index += 1,
            6 => wallet.asset_data_generation += 1,
            7 => {
                assert!(
                    wallet
                        .signer
                        .mutate_hardware_fingerprint_for_test(|fingerprint| fingerprint[0] ^= 1),
                    "hardware fixture"
                );
            }
            8 => wallet
                .signer
                .set_kind_for_test(crate::WalletKind::WatchAddress(
                    wallet.peek_taproot_address(0),
                )),
            _ => unreachable!(),
        }
        assert!(
            wallet
                .verify_external_psbt_batch_signing_passes(&request, &good, &caps())
                .is_err(),
            "case {case}"
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_batch_checks_all_entry_capabilities_before_returning_dispatchable_passes() {
    let (wallet, mut request) = fixture(false);
    request.entries.swap(0, 1);
    request.review = None;
    request.review = Some(
        wallet
            .preflight_external_psbt_batch_plan(&request)
            .unwrap()
            .review_binding(),
    );
    let mut limited = caps();
    limited
        .input_signing_policies
        .retain(|p| p.input_type == ExternalSigningInputTypeV1::P2trKeyPath);
    assert!(
        matches!(wallet.prepare_external_psbt_batch_signing_request(&request,&limited),Err(PrepareExternalPsbtBatchErrorV1::EntryRejected{entry_id,reason})if entry_id=="first" && matches!(*reason, PrepareExternalSigningErrorV2::CapabilityRejected{..}))
    );
    let mut denied = caps();
    denied.supports_selective_signing = false;
    assert!(wallet
        .prepare_external_psbt_batch_signing_request(&request, &denied)
        .is_err());
    let mut denied = caps();
    denied.supports_external_inputs = false;
    assert!(wallet
        .prepare_external_psbt_batch_signing_request(&request, &denied)
        .is_err());
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_batch_late_metadata_and_signature_corruption_never_returns_prior_results() {
    let (wallet, request) = fixture(true);
    for case in 0..7 {
        let mut returned = returns(true, "signedPasses");
        let mut psbt = decode(&returned[1].signed_passes[0]);
        match case {
            0 => psbt.unsigned_tx.output[0].value = bitcoin::Amount::from_sat(108_000),
            1 => psbt.inputs[2].unknown.clear(),
            2 => {
                psbt.inputs[0].witness_utxo.as_mut().unwrap().value =
                    bitcoin::Amount::from_sat(50_001);
            }
            3 => psbt.inputs[1].tap_key_sig = psbt.inputs[0].tap_key_sig,
            4 => psbt.inputs[0].tap_key_sig = None,
            5 => {
                psbt.inputs[0].tap_key_sig.as_mut().unwrap().sighash_type =
                    bitcoin::TapSighashType::All;
            }
            6 => {
                psbt.outputs[0].unknown.insert(
                    bitcoin::psbt::raw::Key {
                        type_value: 0x70,
                        key: vec![1],
                    },
                    vec![1],
                );
            }
            _ => unreachable!(),
        }
        returned[1].signed_passes[0] = STANDARD.encode(psbt.serialize());
        assert!(
            wallet
                .verify_external_psbt_batch_signing_passes(&request, &returned, &caps())
                .is_err(),
            "case {case}"
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn external_batch_bounds_return_resources_before_decoding_or_crypto() {
    let (wallet, request) = fixture(false);
    let mut returned = returns(false, "sdkSignedPassesV2");
    returned[1].signed_passes[0] = "A".repeat(MAX_DEVICE_BATCH_BYTES + 1);
    assert!(
        matches!(wallet.verify_external_psbt_batch_signing_passes(&request,&returned,&caps()),Err(e)if e=="signing.external_batch_resource_limit")
    );
}
