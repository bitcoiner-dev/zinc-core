//! The same policy gates must refuse before plans or signatures, with bounded
//! reasons on native and WASM. Reuse the existing scoped-signing fixture keys.
use super::scoped_signing::{batch_entry, encode, ready_utxos, setup};
use crate::builder::{AddressScheme, ZincWallet, ABSURD_FEE_RATE_SAT_VB, ABSURD_FEE_SATS};
use crate::psbt_batch::PsbtBatchRequestV1;
use crate::review_facts::{
    parse_review_blocked_error, ReviewBlockedCodeV1, ReviewInputOwnershipV1,
};
use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxGraph};
use bitcoin::{hashes::Hash, Amount, BlockHash, OutPoint, Psbt, TxIn};

fn fixture(input_sats: u64, fee_sats: u64, burn: bool) -> (ZincWallet, Psbt) {
    let (mut wallet, original, mut funding) = setup(AddressScheme::Unified);
    // Reuse the existing synthetic parent template and an owned script. The
    // original foreign funding is not in the wallet graph.
    funding.output[0] = original.inputs[1].witness_utxo.clone().unwrap();
    funding.output[0].value = Amount::from_sat(input_sats);
    let outpoint = OutPoint::new(funding.compute_txid(), 0);
    let mut graph = TxGraph::<ConfirmationBlockTime>::default();
    let _ = graph.insert_tx(funding.clone());
    let _ = graph.insert_anchor(
        funding.compute_txid(),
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
            ..Default::default()
        })
        .unwrap();
    ready_utxos(&mut wallet);
    let mut tx = original.unsigned_tx;
    tx.input = vec![TxIn {
        previous_output: outpoint,
        ..Default::default()
    }];
    tx.output = vec![funding.output[0].clone()];
    tx.output[0].value = Amount::from_sat(input_sats - fee_sats);
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(funding.output[0].clone());
    psbt.inputs[0].non_witness_utxo = Some(funding);
    if burn {
        use crate::ordinals::types::{Inscription, Satpoint};
        wallet
            .apply_verified_ordinals_update(
                vec![Inscription {
                    id: "burn-test-inscription".into(),
                    number: 1,
                    satpoint: Satpoint {
                        outpoint,
                        offset: input_sats - 1,
                    },
                    content_type: None,
                    value: Some(input_sats),
                    content_length: None,
                    timestamp: None,
                }],
                [outpoint].into_iter().collect(),
                Vec::new(),
                [outpoint].into_iter().collect(),
                wallet.chain_state_generation(),
            )
            .unwrap();
    }
    (wallet, psbt)
}

fn assert_blocked(error: &str, expected: ReviewBlockedCodeV1) {
    let reason = parse_review_blocked_error(error).expect("bounded typed policy refusal");
    assert_eq!(reason.code, expected);
    assert_eq!(reason.version, 1);
    assert_eq!(reason.ownership, ReviewInputOwnershipV1::Unknown);
    assert_eq!(reason.input_index, None);
    let fields: serde_json::Value =
        serde_json::from_str(error.strip_prefix("REVIEW_BLOCKED_V1:").unwrap()).unwrap();
    assert_eq!(fields.as_object().unwrap().len(), 3);
}

fn request(psbt: &Psbt) -> PsbtBatchRequestV1 {
    PsbtBatchRequestV1 {
        version: 1,
        entries: vec![
            batch_entry("first", psbt, 0, false),
            batch_entry("second", psbt, 0, false),
        ],
        review: None,
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn policy_refusals_precede_plans_and_signatures_without_mutating_utxos() {
    for (input, fee, burn, code) in [
        (
            2_000_000,
            ABSURD_FEE_SATS + 1,
            false,
            ReviewBlockedCodeV1::FeePolicyExceeded,
        ),
        (50_000, 1_000, true, ReviewBlockedCodeV1::InscriptionBurn),
        // The existing fee gate stays ahead of the inscription-burn gate.
        (
            2_000_000,
            ABSURD_FEE_SATS + 1,
            true,
            ReviewBlockedCodeV1::FeePolicyExceeded,
        ),
    ] {
        let (mut wallet, psbt) = fixture(input, fee, burn);
        let before = serde_json::to_value(wallet.list_utxos()).unwrap();
        let encoded = encode(&psbt);
        assert_blocked(&wallet.sign_psbt(&encoded, None).unwrap_err(), code);
        assert_blocked(
            &wallet
                .prepare_external_sign_psbt(&encoded, None)
                .unwrap_err(),
            code,
        );

        // Obtain a real binding for an eligible batch, then put the refused
        // entry second. The entire batch must fail before signing its first.
        let mut accepted = psbt.clone();
        accepted.unsigned_tx.output[0].value = Amount::from_sat(input);
        let mut batch = request(&accepted);
        batch.review = Some(
            wallet
                .preflight_psbt_batch_plan(&batch)
                .unwrap()
                .review_binding(),
        );
        batch.entries[1].psbt = encoded;
        assert_blocked(&wallet.preflight_psbt_batch_plan(&batch).unwrap_err(), code);
        assert_blocked(&wallet.sign_psbt_batch(&batch).unwrap_err(), code);
        assert_eq!(serde_json::to_value(wallet.list_utxos()).unwrap(), before);
        assert!(psbt.inputs[0].tap_key_sig.is_none());
        assert!(psbt.inputs[0].partial_sigs.is_empty());

        crate::review_authority::use_hardware_profile(&mut wallet);
        assert_blocked(
            &wallet
                .preflight_external_psbt_batch_plan(&batch)
                .unwrap_err(),
            code,
        );
        assert_eq!(serde_json::to_value(wallet.list_utxos()).unwrap(), before);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn policy_fee_boundaries_remain_signable_at_the_existing_absolute_and_rate_limits() {
    let (mut wallet, at_absolute) = fixture(2_000_000, ABSURD_FEE_SATS, false);
    wallet.sign_psbt(&encode(&at_absolute), None).unwrap();
    wallet
        .prepare_external_sign_psbt(&encode(&at_absolute), None)
        .unwrap();

    let (mut wallet, mut at_rate) = fixture(5_000_000, 0, false);
    let mut extra = at_rate.unsigned_tx.output[0].clone();
    extra.value = Amount::from_sat(1_000);
    at_rate
        .unsigned_tx
        .output
        .extend([extra.clone(), extra.clone(), extra]);
    at_rate.outputs.resize_with(4, Default::default);
    let vsize = crate::ordinals::shield::estimate_signed_vsize(&at_rate).unwrap();
    let rate_limit = vsize * ABSURD_FEE_RATE_SAT_VB;
    assert!(rate_limit > ABSURD_FEE_SATS);
    at_rate.unsigned_tx.output[0].value = Amount::from_sat(5_000_000 - 3_000 - rate_limit);
    wallet.sign_psbt(&encode(&at_rate), None).unwrap();
    wallet
        .prepare_external_sign_psbt(&encode(&at_rate), None)
        .unwrap();
    at_rate.unsigned_tx.output[0].value -= Amount::from_sat(1);
    let encoded = encode(&at_rate);
    assert_blocked(
        &wallet.sign_psbt(&encoded, None).unwrap_err(),
        ReviewBlockedCodeV1::FeePolicyExceeded,
    );
    assert_blocked(
        &wallet
            .prepare_external_sign_psbt(&encoded, None)
            .unwrap_err(),
        ReviewBlockedCodeV1::FeePolicyExceeded,
    );
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen_test::wasm_bindgen_test]
fn policy_refusals_cross_the_public_wasm_boundary_as_bounded_markers() {
    use crate::{
        DerivationMode, PaymentAddressType, WalletMaterial, WalletState, ZincWasmWallet,
        VITALITY_MAGIC,
    };
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };
    use wasm_bindgen::JsValue;

    for (input, fee, burn, code) in [
        (
            2_000_000,
            ABSURD_FEE_SATS + 1,
            false,
            ReviewBlockedCodeV1::FeePolicyExceeded,
        ),
        (50_000, 1_000, true, ReviewBlockedCodeV1::InscriptionBurn),
    ] {
        let (wallet, psbt) = fixture(input, fee, burn);
        // Match the existing scoped-signing wrapper fixture: the inner signer
        // reuses its public test material; the wrapper creates no secret owner.
        let handle = ZincWasmWallet {
            inner: Rc::new(RefCell::new(wallet)),
            sync_reads: Default::default(),
            material: WalletMaterial::Hardware {
                fingerprint: [0; 4],
            },
            state: Cell::new(WalletState {
                network: bitcoin::Network::Regtest,
                scheme: AddressScheme::Unified,
                derivation_mode: DerivationMode::Account,
                payment_address_type: PaymentAddressType::NativeSegwit,
                account_index: 0,
            }),
            vitality: VITALITY_MAGIC,
        };
        let encoded = encode(&psbt);
        for error in [
            handle.sign_psbt(&encoded, JsValue::NULL).unwrap_err(),
            handle
                .prepare_external_sign_psbt(&encoded, JsValue::NULL)
                .unwrap_err(),
            handle
                .preflight_psbt_batch(&serde_json::to_string(&request(&psbt)).unwrap())
                .unwrap_err(),
        ] {
            assert_blocked(
                &error
                    .as_string()
                    .expect("string marker, not an opaque JS error"),
                code,
            );
        }
        crate::review_authority::use_hardware_profile(&mut handle.inner.borrow_mut());
        let error = handle
            .preflight_external_psbt_batch(&serde_json::to_string(&request(&psbt)).unwrap())
            .unwrap_err();
        assert_blocked(&error.as_string().unwrap(), code);
    }
}
