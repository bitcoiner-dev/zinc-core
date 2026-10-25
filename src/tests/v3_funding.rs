//! V3 transaction support uses the same exact-request and asset authority.
//! All fixture material comes from the existing scoped-signing fixtures.
use super::scoped_signing::{batch_entry, decode, ready_utxos, setup_versioned, verify_selected};
use crate::builder::{AddressScheme, PaymentAddressType};
use crate::psbt_batch::PsbtBatchRequestV1;
use bitcoin::transaction::Version;

fn request(psbt: &bitcoin::psbt::Psbt) -> PsbtBatchRequestV1 {
    PsbtBatchRequestV1 {
        version: 1,
        entries: vec![batch_entry("funding", psbt, 1, false)],
        review: None,
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn v3_funding_uses_scoped_software_signing_for_all_payment_schemes() {
    for (scheme, payment) in [
        (AddressScheme::Unified, PaymentAddressType::NativeSegwit),
        (AddressScheme::Dual, PaymentAddressType::NativeSegwit),
        (AddressScheme::Dual, PaymentAddressType::NestedSegwit),
    ] {
        for fee in [0, 1_000] {
            let (mut wallet, original, _) =
                setup_versioned(scheme, payment, Version::non_standard(3), fee);
            let mut request = request(&original);
            request.validate().expect("V3 funding shape is supported");
            ready_utxos(&mut wallet);
            crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &request.entries)
                .unwrap();
            request.review = Some(
                wallet
                    .preflight_psbt_batch_plan(&request)
                    .unwrap()
                    .review_binding(),
            );
            let results = wallet.sign_psbt_batch(&request).unwrap();
            assert_eq!(results.len(), 1);
            let signed = decode(&results[0].psbt);
            verify_selected(&signed, 1);
            assert_eq!(signed.unsigned_tx, original.unsigned_tx);
            assert_eq!(signed.inputs[0], original.inputs[0]);
            assert_eq!(signed.inputs[2], original.inputs[2]);
            assert_eq!(signed.outputs, original.outputs);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn v3_funding_refuses_changed_version_after_review_and_stale_asset_authority() {
    let (mut wallet, original, _) = setup_versioned(
        AddressScheme::Dual,
        PaymentAddressType::NestedSegwit,
        Version::non_standard(3),
        0,
    );
    let mut request = request(&original);
    ready_utxos(&mut wallet);
    crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &request.entries).unwrap();
    request.review = Some(
        wallet
            .preflight_psbt_batch_plan(&request)
            .unwrap()
            .review_binding(),
    );
    let mut changed = request.clone();
    let mut changed_psbt = original.clone();
    changed_psbt.unsigned_tx.version = Version::TWO;
    changed.entries[0].psbt = super::scoped_signing::encode(&changed_psbt);
    assert!(wallet.sign_psbt_batch(&changed).is_err());
    wallet.classified_outpoints.clear();
    assert!(wallet.sign_psbt_batch(&request).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn v3_funding_never_skips_foreign_parent_amount_authentication() {
    let (mut wallet, original, _) = setup_versioned(
        AddressScheme::Dual,
        PaymentAddressType::NestedSegwit,
        Version::non_standard(3),
        0,
    );
    ready_utxos(&mut wallet);
    request(&original).validate().unwrap();
    for remove_parent in [false, true] {
        let mut invalid = original.clone();
        if remove_parent {
            invalid.inputs[0].non_witness_utxo = None;
        } else {
            invalid.inputs[0].witness_utxo.as_mut().unwrap().value =
                bitcoin::Amount::from_sat(20_001);
        }
        let entry = batch_entry("funding", &invalid, 1, false);
        assert!(crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &[entry]).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn v3_funding_does_not_advertise_unqualified_device_support() {
    let (wallet, psbt, _) = setup_versioned(
        AddressScheme::Dual,
        PaymentAddressType::NestedSegwit,
        Version::non_standard(3),
        0,
    );
    assert_eq!(
        wallet
            .preflight_external_psbt_batch_plan(&request(&psbt))
            .unwrap_err(),
        "signing.external_transaction_version_unqualified"
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn v3_funding_does_not_enable_unknown_transaction_or_psbt_versions() {
    for version in [-1, 0, 4, i32::MAX] {
        let (_, psbt, _) = setup_versioned(
            AddressScheme::Dual,
            PaymentAddressType::NativeSegwit,
            Version::non_standard(version),
            0,
        );
        assert!(request(&psbt).validate().is_err());
    }
    let (_, mut psbt, _) = setup_versioned(
        AddressScheme::Dual,
        PaymentAddressType::NativeSegwit,
        Version::non_standard(3),
        0,
    );
    psbt.version = 2;
    assert!(request(&psbt).validate().is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn v3_funding_does_not_upgrade_declared_purchase_or_sale_authority() {
    let (_, psbt, _) = setup_versioned(
        AddressScheme::Dual,
        PaymentAddressType::NativeSegwit,
        Version::non_standard(3),
        0,
    );
    let mut request = request(&psbt);
    let inscription_ids = vec![format!(
        "{}i0",
        psbt.unsigned_tx.input[0].previous_output.txid
    )];
    request.entries[0].purchase = Some(crate::purchase::PurchaseDeclarationV1 {
        inscription_ids: inscription_ids.clone(),
        review_id: None,
    });
    assert_eq!(
        request.validate().unwrap_err(),
        "signing.transaction_version_unqualified"
    );
    request.entries[0].purchase = None;
    request.entries[0].sale = Some(crate::sale::SaleDeclarationV1 {
        action: "sale".into(),
        inscription_ids,
        miner_fee_sats: 0,
        max_cardinal_contribution_sats: 0,
        payout: Some(crate::sale::SalePayoutV1 {
            output_index: 0,
            amount_sats: 1,
        }),
        parent_entry_id: None,
        script_operations: None,
        package: None,
        offer: None,
    });
    assert_eq!(
        request.validate().unwrap_err(),
        "signing.transaction_version_unqualified"
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn v3_zero_fee_two_input_funding_preserves_anchor_change_and_unknown_output_ownership() {
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{Parity, XOnlyPublicKey};
    use bitcoin::{Amount, OutPoint, Psbt, ScriptBuf, TxOut};

    for payment in [
        PaymentAddressType::NativeSegwit,
        PaymentAddressType::NestedSegwit,
    ] {
        let (mut wallet, original, mut foreign_parent) =
            setup_versioned(AddressScheme::Dual, payment, Version::non_standard(3), 0);
        let unknown_output = foreign_parent.output[0].script_pubkey.clone();
        let foreign_key = XOnlyPublicKey::from_slice(&unknown_output.as_bytes()[2..]).unwrap();
        let foreign_anchor_script = ScriptBuf::new_p2wpkh(
            &bitcoin::PublicKey::new(foreign_key.public_key(Parity::Even))
                .wpubkey_hash()
                .unwrap(),
        );
        foreign_parent.output[0] = TxOut {
            value: Amount::from_sat(330),
            script_pubkey: foreign_anchor_script.clone(),
        };
        let mut foreign_txin = original.unsigned_tx.input[0].clone();
        foreign_txin.previous_output = OutPoint::new(foreign_parent.compute_txid(), 0);
        let mut commitment = b"ORDNET".to_vec();
        commitment.extend_from_slice(&foreign_key.serialize());
        commitment.extend_from_slice(&foreign_parent.compute_txid().to_byte_array());
        let commitment = bitcoin::script::PushBytesBuf::try_from(commitment).unwrap();
        let mut psbt = Psbt::from_unsigned_tx(bitcoin::Transaction {
            version: Version::non_standard(3),
            lock_time: original.unsigned_tx.lock_time,
            input: vec![original.unsigned_tx.input[1].clone(), foreign_txin],
            output: vec![
                TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: unknown_output,
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: bitcoin::script::Builder::new()
                        .push_opcode(bitcoin::opcodes::all::OP_RETURN)
                        .push_slice(commitment)
                        .into_script(),
                },
                TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: original.unsigned_tx.output[0].script_pubkey.clone(),
                },
                TxOut {
                    value: Amount::from_sat(330),
                    script_pubkey: foreign_anchor_script,
                },
            ],
        })
        .unwrap();
        psbt.inputs[0] = original.inputs[1].clone();
        psbt.inputs[0].sighash_type = Some(bitcoin::EcdsaSighashType::All.into());
        psbt.inputs[1].witness_utxo = Some(foreign_parent.output[0].clone());
        psbt.inputs[1].non_witness_utxo = Some(foreign_parent);
        // The caller's commitment bytes are not a proof of wallet ownership,
        // criteria enforcement, recovery, or any collection-offer intent.
        let mut request = PsbtBatchRequestV1 {
            version: 1,
            entries: vec![batch_entry("funding", &psbt, 0, false)],
            review: None,
        };
        ready_utxos(&mut wallet);
        crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &request.entries).unwrap();
        let review = wallet
            .generic_psbt_review_for_sources(
                &request.entries[0],
                "https://ord.test",
                "https://chain.test",
            )
            .unwrap();
        assert_eq!(review.owned_output_indices, vec![2]);
        assert_eq!(
            serde_json::to_value(&review.analysis).unwrap()["fee_sats"],
            0
        );
        request.review = Some(
            wallet
                .preflight_psbt_batch_plan(&request)
                .unwrap()
                .review_binding(),
        );
        let signed = decode(&wallet.sign_psbt_batch(&request).unwrap()[0].psbt);
        verify_selected(&signed, 0);
        assert_eq!(signed.unsigned_tx, psbt.unsigned_tx);
        assert_eq!(signed.inputs[1], psbt.inputs[1]);
        assert_eq!(signed.outputs, psbt.outputs);
    }
}
