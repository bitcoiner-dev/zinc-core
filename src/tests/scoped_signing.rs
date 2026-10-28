//! Selected signers must never touch foreign or unselected PSBT records.
use crate::builder::{
    AddressScheme, PaymentAddressType, Seed64, SignOptions, WalletBuilder, ZincWallet,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxGraph};
use bdk_wallet::KeychainKind;
use bitcoin::hashes::Hash;
use bitcoin::key::TapTweak;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::{
    Amount, BlockHash, Network, OutPoint, ScriptBuf, TapSighashType, Transaction, TxIn, TxOut, Txid,
};

pub(crate) fn encode(psbt: &Psbt) -> String {
    STANDARD.encode(psbt.serialize())
}
pub(crate) fn decode(value: &str) -> Psbt {
    Psbt::deserialize(&STANDARD.decode(value).unwrap()).unwrap()
}
fn funding(script_pubkey: ScriptBuf, tag: u8) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(20_000),
            script_pubkey,
        }],
    }
}
pub(crate) fn setup(scheme: AddressScheme) -> (ZincWallet, Psbt, Transaction) {
    setup_versioned(
        scheme,
        PaymentAddressType::NativeSegwit,
        bitcoin::transaction::Version::TWO,
        1_000,
    )
}

// Reuse the existing public deterministic fixture material across transaction
// versions and payment branches. No live wallet requests or new secrets enter
// these tests; the foreign signature is calculated after setting the version.
pub(crate) fn setup_versioned(
    scheme: AddressScheme,
    payment_type: PaymentAddressType,
    version: bitcoin::transaction::Version,
    fee_sats: u64,
) -> (ZincWallet, Psbt, Transaction) {
    let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([42; 64]))
        .with_scheme(scheme)
        .with_payment_address_type(payment_type)
        .build()
        .unwrap();
    let branch = wallet
        .payment_wallet
        .as_mut()
        .unwrap_or(&mut wallet.vault_wallet);
    let script = branch
        .reveal_next_address(KeychainKind::External)
        .address
        .script_pubkey();
    let redeem_script = (scheme == AddressScheme::Dual
        && payment_type == PaymentAddressType::NestedSegwit)
        .then(|| {
            branch
                .public_descriptor(KeychainKind::External)
                .at_derivation_index(0)
                .unwrap()
                .derived_descriptor(&Secp256k1::new())
                .unwrap()
                .explicit_script()
                .unwrap()
        });
    let first = funding(script.clone(), 40);
    let second = funding(script.clone(), 41);
    let mut graph = TxGraph::<ConfirmationBlockTime>::default();
    for tx in [&first, &second] {
        let _ = graph.insert_tx(tx.clone());
        let _ = graph.insert_anchor(
            tx.compute_txid(),
            ConfirmationBlockTime {
                block_id: BlockId {
                    height: 100,
                    hash: BlockHash::all_zeros(),
                },
                confirmation_time: 1000,
            },
        );
    }
    branch
        .apply_update(bdk_wallet::Update {
            tx_update: graph.into(),
            chain: Default::default(),
            last_active_indices: [(KeychainKind::External, 0)].into_iter().collect(),
        })
        .unwrap();
    wallet.mark_current_wallet_outpoints_classified_for_test();
    let secp = Secp256k1::new();
    let key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[1; 32]).unwrap());
    let foreign = funding(
        ScriptBuf::new_p2tr(&secp, key.x_only_public_key().0, None),
        43,
    );
    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: [&foreign, &first, &second]
            .map(|tx| TxIn {
                previous_output: OutPoint::new(tx.compute_txid(), 0),
                ..Default::default()
            })
            .to_vec(),
        output: vec![TxOut {
            value: Amount::from_sat(60_000 - fee_sats),
            script_pubkey: script,
        }],
    })
    .unwrap();
    for (input, previous) in psbt.inputs.iter_mut().zip([&foreign, &first, &second]) {
        input.witness_utxo = Some(previous.output[0].clone());
        input.non_witness_utxo = Some(previous.clone());
    }
    psbt.inputs[1].redeem_script.clone_from(&redeem_script);
    psbt.inputs[2].redeem_script = redeem_script;
    psbt.inputs[0].sighash_type = Some(TapSighashType::SinglePlusAnyoneCanPay.into());
    let hash = SighashCache::new(&psbt.unsigned_tx)
        .taproot_key_spend_signature_hash(
            0,
            &Prevouts::One(0, &foreign.output[0]),
            TapSighashType::SinglePlusAnyoneCanPay,
        )
        .unwrap();
    psbt.inputs[0].tap_key_sig = Some(bitcoin::taproot::Signature {
        signature: secp.sign_schnorr_no_aux_rand(
            &Message::from_digest(hash.to_byte_array()),
            &key.tap_tweak(&secp, None).to_keypair(),
        ),
        sighash_type: TapSighashType::SinglePlusAnyoneCanPay,
    });
    psbt.inputs[0].unknown.insert(
        bitcoin::psbt::raw::Key {
            type_value: 0xfa,
            key: vec![1, 2],
        },
        vec![3, 4],
    );
    psbt.outputs[0].unknown.insert(
        bitcoin::psbt::raw::Key {
            type_value: 0xfb,
            key: vec![5],
        },
        vec![6],
    );
    (wallet, psbt, foreign)
}
fn options(indices: Vec<usize>, finalize: bool) -> SignOptions {
    SignOptions {
        signing_addresses: None,
        sign_inputs: Some(indices),
        sighash: None,
        finalize,
    }
}
pub(crate) fn verify_selected(psbt: &Psbt, index: usize) {
    let secp = Secp256k1::verification_only();
    if let Some(sig) = psbt.inputs[index].tap_key_sig {
        assert!(matches!(
            sig.sighash_type,
            TapSighashType::Default | TapSighashType::All
        ));
        let prevs = (0..psbt.inputs.len())
            .map(|i| psbt.spend_utxo(i).unwrap())
            .collect::<Vec<_>>();
        let hash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_key_spend_signature_hash(index, &Prevouts::All(&prevs), sig.sighash_type)
            .unwrap();
        let key = bitcoin::secp256k1::XOnlyPublicKey::from_slice(
            &psbt.spend_utxo(index).unwrap().script_pubkey.as_bytes()[2..],
        )
        .unwrap();
        secp.verify_schnorr(
            &sig.signature,
            &Message::from_digest(hash.to_byte_array()),
            &key,
        )
        .unwrap();
    } else {
        assert_eq!(psbt.inputs[index].partial_sigs.len(), 1);
        let (key, sig) = psbt.inputs[index].partial_sigs.iter().next().unwrap();
        assert_eq!(sig.sighash_type, bitcoin::EcdsaSighashType::All);
        let mut with_type = psbt.clone();
        with_type.inputs[index].sighash_type = Some(sig.sighash_type.into());
        let (message, _) = with_type
            .sighash_ecdsa(index, &mut SighashCache::new(&psbt.unsigned_tx))
            .unwrap();
        secp.verify_ecdsa(&message, &sig.signature, &key.inner)
            .unwrap();
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn selected_signing_preserves_foreign_partial_and_unselected_owned_records() {
    for scheme in [AddressScheme::Unified, AddressScheme::Dual] {
        let (mut wallet, original, _) = setup(scheme);
        let signed = decode(
            &wallet
                .sign_psbt(&encode(&original), Some(options(vec![1], false)))
                .unwrap(),
        );
        assert_eq!(signed.inputs[0], original.inputs[0]);
        assert_eq!(signed.inputs[2], original.inputs[2]);
        assert_eq!(signed.outputs, original.outputs);
        assert_eq!(signed.unsigned_tx, original.unsigned_tx);
        verify_selected(&signed, 1);
        let prepared = decode(
            &wallet
                .prepare_external_sign_psbt(&encode(&original), Some(options(vec![1], false)))
                .unwrap(),
        );
        assert_eq!(prepared.inputs[0], original.inputs[0]);
        assert_eq!(prepared.inputs[2], original.inputs[2]);
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn implicit_scope_signs_owned_operations_without_foreign_sighash_rejection() {
    for scheme in [AddressScheme::Unified, AddressScheme::Dual] {
        let (mut wallet, original, _) = setup(scheme);
        let signed = decode(&wallet.sign_psbt(&encode(&original), None).unwrap());
        assert_eq!(signed.inputs[0], original.inputs[0]);
        verify_selected(&signed, 1);
        verify_selected(&signed, 2);
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn finalization_and_sighash_override_are_scoped_to_approved_inputs() {
    for scheme in [AddressScheme::Unified, AddressScheme::Dual] {
        let (mut wallet, original, _) = setup(scheme);
        let signed = decode(
            &wallet
                .sign_psbt(
                    &encode(&original),
                    Some(SignOptions {
                        signing_addresses: None,
                        sign_inputs: Some(vec![1]),
                        sighash: Some(1),
                        finalize: true,
                    }),
                )
                .unwrap(),
        );
        assert!(signed.inputs[1].final_script_witness.is_some());
        assert_eq!(signed.inputs[0], original.inputs[0]);
        assert_eq!(signed.inputs[2], original.inputs[2]);
        assert_eq!(signed.outputs, original.outputs);
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn selected_partial_sighashes_conflicts_and_noop_scopes_refuse() {
    for value in [2, 3, 0x81, 0x82, 0x83, 0x101, 0x100] {
        let (mut wallet, mut psbt, _) = setup(AddressScheme::Unified);
        psbt.inputs[1].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(value));
        assert!(wallet
            .sign_psbt(&encode(&psbt), Some(options(vec![1], false)))
            .is_err());
        assert!(wallet
            .prepare_external_sign_psbt(&encode(&psbt), Some(options(vec![1], false)))
            .is_err());
    }
    let (mut wallet, psbt, _) = setup(AddressScheme::Unified);
    for indices in [vec![], vec![0], vec![1, 1], vec![3]] {
        assert!(wallet
            .sign_psbt(&encode(&psbt), Some(options(indices.clone(), false)))
            .is_err());
        assert!(wallet
            .prepare_external_sign_psbt(&encode(&psbt), Some(options(indices, false)))
            .is_err());
    }
    let mut conflict = psbt.clone();
    conflict.inputs[1].sighash_type = Some(TapSighashType::All.into());
    assert!(wallet
        .sign_psbt(
            &encode(&conflict),
            Some(SignOptions {
                signing_addresses: None,
                sign_inputs: Some(vec![1]),
                sighash: Some(0),
                finalize: false
            })
        )
        .unwrap_err()
        .contains("Conflicting"));
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn foreign_prevout_proofs_and_current_classification_remain_mandatory() {
    let (mut wallet, psbt, foreign) = setup(AddressScheme::Dual);
    for field in [0, 1, 2] {
        let mut invalid = psbt.clone();
        match field {
            0 => invalid.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(1),
            1 => {
                invalid.inputs[0].non_witness_utxo.as_mut().unwrap().output[0].value =
                    Amount::from_sat(1);
            }
            _ => invalid.inputs[0].non_witness_utxo = None,
        }
        assert!(wallet
            .sign_psbt(&encode(&invalid), Some(options(vec![1], false)))
            .is_err());
        assert!(wallet
            .prepare_external_sign_psbt(&encode(&invalid), Some(options(vec![1], false)))
            .is_err());
    }
    assert_eq!(psbt.inputs[0].non_witness_utxo.as_ref(), Some(&foreign));
    wallet.classified_outpoints.clear();
    assert!(wallet
        .sign_psbt(&encode(&psbt), Some(options(vec![1], false)))
        .is_err());
    assert!(wallet
        .prepare_external_sign_psbt(&encode(&psbt), Some(options(vec![1], false)))
        .is_err());
}

pub(crate) fn batch_entry(
    id: &str,
    psbt: &Psbt,
    index: usize,
    finalize: bool,
) -> crate::psbt_batch::PsbtSigningEntryV1 {
    crate::psbt_batch::PsbtSigningEntryV1 {
        parent_evidence: None,
        id: id.into(),
        psbt: encode(psbt),
        encoding: "base64".into(),
        options: options(vec![index], finalize),
        operations: None,
        caption: Some("Untrusted site caption".into()),
        purchase: None,
        sale: None,
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn batch_preflight_preserves_entry_order_and_distinct_options() {
    let (mut wallet, original, _) = setup(AddressScheme::Unified);
    let mut request = crate::psbt_batch::PsbtBatchRequestV1 {
        review: None,
        version: 1,
        entries: vec![
            batch_entry("second", &original, 2, false),
            batch_entry("first", &original, 1, true),
        ],
    };
    ready_utxos(&mut wallet);
    crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &request.entries).unwrap();
    wallet.preflight_psbt_batch(&request).unwrap();
    request.review = Some(
        wallet
            .preflight_psbt_batch_plan(&request)
            .unwrap()
            .review_binding(),
    );
    let signed = wallet.sign_psbt_batch(&request).unwrap();
    assert_eq!(
        signed
            .iter()
            .map(|entry| entry.id.as_str())
            .collect::<Vec<_>>(),
        ["second", "first"]
    );
    let second = decode(&signed[0].psbt);
    let first = decode(&signed[1].psbt);
    verify_selected(&second, 2);
    assert!(first.inputs[1].final_script_witness.is_some());
    assert_eq!(second.inputs[1], original.inputs[1]);
    assert_eq!(first.inputs[2], original.inputs[2]);
    assert_eq!(second.inputs[0], original.inputs[0]);
    assert_eq!(first.inputs[0], original.inputs[0]);
    let mut failed = request.clone();
    failed.entries[1].options.sighash = Some(0x83);
    assert!(wallet.preflight_psbt_batch(&failed).is_err());
    assert!(wallet.sign_psbt_batch(&failed).is_err());
    assert!(wallet.sign_psbt_batch(&request).is_ok());
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn batch_rejects_wrong_keys_paths_duplicate_ids_and_lossy_options() {
    use crate::psbt_batch::{PsbtBatchRequestV1, PsbtSigningOperationV1};
    let (mut wallet, psbt, _) = setup(AddressScheme::Unified);
    let mut entry = batch_entry("a", &psbt, 1, false);
    entry.operations = Some(vec![PsbtSigningOperationV1 {
        input_index: 1,
        address: None,
        public_key: Some("01".repeat(32)),
        derivation_path: None,
    }]);
    let mut request = PsbtBatchRequestV1 {
        review: None,
        version: 1,
        entries: vec![entry],
    };
    ready_utxos(&mut wallet);
    assert!(
        crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &request.entries)
            .unwrap_err()
            .contains("key or derivation")
    );
    request.entries[0].operations.as_mut().unwrap()[0].public_key = None;
    crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &request.entries).unwrap();
    wallet.preflight_psbt_batch(&request).unwrap();
    request.entries[0].operations.as_mut().unwrap()[0].derivation_path =
        Some("m/86'/1'/99'/0/0".into());
    assert!(wallet.preflight_psbt_batch(&request).is_err());
    let mut raw = serde_json::to_value(&request).unwrap();
    raw["entries"][0]["options"]["ignoredOption"] = true.into();
    assert!(PsbtBatchRequestV1::from_json(&raw.to_string()).is_err());
    raw["entries"][0]["options"]
        .as_object_mut()
        .unwrap()
        .remove("ignoredOption");
    raw["entries"][0]["unknownSelection"] = true.into();
    assert!(PsbtBatchRequestV1::from_json(&raw.to_string()).is_err());
    request.entries[0].operations = None;
    request.entries.push(request.entries[0].clone());
    assert!(request.validate().is_err());
    request.entries.truncate(1);
    request.version = 2;
    assert!(request.validate().is_err());
    assert!(PsbtBatchRequestV1::from_json("{\"version\":1,\"version\":1,\"entries\":[]}").is_err());
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn external_result_preserves_foreign_records_and_rejects_mutated_foreign_metadata() {
    let (mut wallet, original, _) = setup(AddressScheme::Unified);
    let signed = wallet
        .sign_psbt(&encode(&original), Some(options(vec![1], false)))
        .unwrap();
    for finalize in [false, true] {
        let result = decode(
            &wallet
                .verify_external_signed_psbt(&encode(&original), &signed, Some(&[1]), finalize)
                .unwrap(),
        );
        assert_eq!(result.inputs[0], original.inputs[0]);
        assert_eq!(result.inputs[2], original.inputs[2]);
        assert_eq!(result.outputs, original.outputs);
        if finalize {
            assert!(result.inputs[1].final_script_witness.is_some());
        }
    }
    let mut mutated = decode(&signed);
    mutated.inputs[0].unknown.clear();
    assert!(wallet
        .verify_external_signed_psbt(&encode(&original), &encode(&mutated), Some(&[1]), false)
        .is_err());
    assert!(wallet
        .verify_external_signed_psbt(&encode(&original), &signed, Some(&[1, 1]), false)
        .is_err());
}

fn utxo_request(wallet: &ZincWallet) -> crate::dapp_utxos::DappUtxoRequestV1 {
    crate::dapp_utxos::DappUtxoRequestV1 {
        version: 1,
        addresses: vec![wallet
            .list_utxos()
            .into_iter()
            .find_map(|utxo| utxo.address)
            .unwrap()],
        limit: 1,
        cursor: None,
    }
}
pub(crate) fn ready_utxos(wallet: &mut ZincWallet) {
    for branch in std::iter::once(&mut wallet.vault_wallet).chain(wallet.payment_wallet.iter_mut())
    {
        let chain = branch.latest_checkpoint().insert(BlockId {
            height: 100,
            hash: BlockHash::all_zeros(),
        });
        branch
            .apply_update(bdk_wallet::Update {
                chain: Some(chain),
                ..Default::default()
            })
            .unwrap();
    }
    wallet.chain_observed_at_unix = Some(crate::builder::wasm_now_secs());
    wallet.mark_current_wallet_outpoints_classified_for_test();
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn utxo_pages_are_minimal_exact_and_revoke_after_asset_or_context_changes() {
    use crate::dapp_utxos::DappUtxoError;
    let (mut wallet, psbt, _) = setup(AddressScheme::Dual);
    ready_utxos(&mut wallet);
    let request = utxo_request(&wallet);
    let first = wallet.dapp_cardinal_utxos(&request).unwrap();
    assert_eq!(first.utxos.len(), 1);
    assert_eq!(first.utxos[0].value_sats, 20_000);
    assert_eq!(first.utxos[0].classification, "cardinal-spendable");
    assert!(first.utxos[0].confirmed);
    assert_eq!(first.utxos[0].address, request.addresses[0]);
    let mut next = request.clone();
    next.cursor = first.next_cursor.clone();
    assert!(next.cursor.is_some());
    let second = wallet.dapp_cardinal_utxos(&next).unwrap();
    assert_eq!(second.utxos.len(), 1);
    assert!(second.next_cursor.is_none());
    assert_ne!(first.utxos[0].txid, second.utxos[0].txid);
    wallet
        .inscribed_utxos
        .insert(psbt.unsigned_tx.input[1].previous_output);
    assert_eq!(
        wallet.dapp_cardinal_utxos(&next).unwrap_err(),
        DappUtxoError::StalePage
    );
    assert_eq!(wallet.dapp_cardinal_utxos(&request).unwrap().utxos.len(), 1);
    wallet.classified_outpoints.clear();
    assert!(wallet
        .dapp_cardinal_utxos(&request)
        .unwrap()
        .utxos
        .is_empty());
    wallet.ordinals_verified_generation = None;
    assert_eq!(
        wallet.dapp_cardinal_utxos(&request).unwrap_err(),
        DappUtxoError::Unavailable
    );
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn utxo_reads_refuse_arbitrary_addresses_stale_facts_lock_and_invalid_paging() {
    use crate::dapp_utxos::DappUtxoError;
    let (mut wallet, _, _) = setup(AddressScheme::Unified);
    let request = utxo_request(&wallet);
    assert_eq!(
        wallet.dapp_cardinal_utxos(&request).unwrap_err(),
        DappUtxoError::Unavailable
    );
    ready_utxos(&mut wallet);
    let foreign = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([99; 64]))
        .build()
        .unwrap()
        .peek_taproot_address(0)
        .to_string();
    let mut invalid = request.clone();
    invalid.addresses = vec![foreign];
    assert_eq!(
        wallet.dapp_cardinal_utxos(&invalid).unwrap_err(),
        DappUtxoError::InvalidRequest
    );
    for limit in [0, 101, u16::MAX] {
        invalid = request.clone();
        invalid.limit = limit;
        assert_eq!(
            wallet.dapp_cardinal_utxos(&invalid).unwrap_err(),
            DappUtxoError::InvalidRequest
        );
    }
    invalid = request.clone();
    invalid.addresses.push(invalid.addresses[0].clone());
    assert!(wallet.dapp_cardinal_utxos(&invalid).is_err());
    let mut no_funds = request.clone();
    no_funds.addresses = vec![wallet.peek_taproot_address(3).to_string()];
    assert!(wallet
        .dapp_cardinal_utxos(&no_funds)
        .unwrap()
        .utxos
        .is_empty());
    wallet.chain_observed_at_unix = Some(crate::builder::wasm_now_secs() - 121);
    assert_eq!(
        wallet.dapp_cardinal_utxos(&request).unwrap_err(),
        DappUtxoError::Unavailable
    );
    ready_utxos(&mut wallet);
    wallet.is_syncing = true;
    assert!(wallet.dapp_cardinal_utxos(&request).is_err());
    wallet.is_syncing = false;
    wallet.lock_private_material();
    assert_eq!(
        wallet.dapp_cardinal_utxos(&request).unwrap_err(),
        DappUtxoError::Unavailable
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn core_signing_plan_resolves_keys_paths_and_revokes_stale_or_changed_reviews() {
    for scheme in [AddressScheme::Unified, AddressScheme::Dual] {
        let (mut wallet, psbt, _) = setup(scheme);
        let mut request = crate::psbt_batch::PsbtBatchRequestV1 {
            version: 1,
            entries: vec![
                batch_entry("first", &psbt, 1, false),
                batch_entry("second", &psbt, 2, true),
            ],
            review: None,
        };
        assert!(wallet
            .sign_psbt_batch(&request)
            .unwrap_err()
            .contains("review is required"));
        ready_utxos(&mut wallet);
        crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &request.entries).unwrap();
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        assert_eq!(plan.entries[0].operations[0].input_index, 1);
        assert_eq!(plan.entries[1].operations[0].input_index, 2);
        assert_eq!(
            plan.entries[0].operations[0].sighash,
            u8::from(scheme != AddressScheme::Unified)
        );
        assert!(plan.entries[0].operations[0].derivation_path.starts_with(
            if scheme == AddressScheme::Unified {
                "m/86'/"
            } else {
                "m/84'/"
            }
        ));
        request.review = Some(plan.review_binding());
        wallet.sign_psbt_batch(&request).unwrap();
        let mut changed = request.clone();
        changed.entries[0].options.finalize = true;
        assert!(wallet.sign_psbt_batch(&changed).is_err());
        changed = request.clone();
        changed.entries.swap(0, 1);
        assert!(wallet.sign_psbt_batch(&changed).is_err());
        wallet.invalidate_interoperability_reviews();
        assert!(wallet.sign_psbt_batch(&request).is_err());
        request.review = None;
        crate::purchase::prepare_generic_fixture_reviews(&mut wallet, &request.entries).unwrap();
        request.review = Some(
            wallet
                .preflight_psbt_batch_plan(&request)
                .unwrap()
                .review_binding(),
        );
        wallet.asset_data_generation += 1;
        assert!(wallet.sign_psbt_batch(&request).is_err());
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen_test::wasm_bindgen_test]
fn public_wasm_batch_contract_preserves_foreign_records_and_revokes_stale_reviews() {
    use crate::{
        DerivationMode, PaymentAddressType, WalletMaterial, WalletState, ZincWasmWallet,
        VITALITY_MAGIC,
    };
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };
    for scheme in [AddressScheme::Unified, AddressScheme::Dual] {
        let (mut wallet, original, _) = setup(scheme);
        ready_utxos(&mut wallet);
        crate::purchase::prepare_generic_fixture_reviews(
            &mut wallet,
            &[
                batch_entry("one", &original, 1, false),
                batch_entry("two", &original, 2, true),
            ],
        )
        .unwrap();
        // The raw synthetic seed belongs only to the actual Core signer. The
        // wrapper's test-only material is never used by the exercised methods.
        let mut handle = ZincWasmWallet {
            inner: Rc::new(RefCell::new(wallet)),
            sync_reads: Default::default(),
            material: WalletMaterial::Hardware {
                fingerprint: [0; 4],
            },
            state: Cell::new(WalletState {
                network: Network::Regtest,
                scheme,
                derivation_mode: DerivationMode::Account,
                payment_address_type: PaymentAddressType::NativeSegwit,
                account_index: 0,
            }),
            vitality: VITALITY_MAGIC,
        };
        let mut request = crate::psbt_batch::PsbtBatchRequestV1 {
            version: 1,
            review: None,
            entries: vec![
                batch_entry("one", &original, 1, false),
                batch_entry("two", &original, 2, true),
            ],
        };
        let json = serde_json::to_string(&request).unwrap();
        assert!(handle.sign_psbt_batch(&json).is_err());
        let plan: crate::psbt_batch::PsbtBatchSigningPlanV1 =
            serde_json::from_str(&handle.preflight_psbt_batch(&json).unwrap()).unwrap();
        request.review = Some(plan.review_binding());
        let signed: Vec<crate::psbt_batch::SignedPsbtEntryV1> = serde_json::from_str(
            &handle
                .sign_psbt_batch(&serde_json::to_string(&request).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            signed.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
            ["one", "two"]
        );
        let first = decode(&signed[0].psbt);
        verify_selected(&first, 1);
        assert_eq!(first.inputs[0], original.inputs[0]);
        assert_eq!(first.inputs[2], original.inputs[2]);
        let second = decode(&signed[1].psbt);
        assert_eq!(second.inputs[0], original.inputs[0]);
        assert!(second.inputs[2].final_script_witness.is_some());
        {
            let _busy = handle.inner.borrow_mut();
            assert!(handle.preflight_psbt_batch(&json).is_err());
            assert!(handle.get_dapp_utxos("{}").is_err());
        }
        handle.invalidate_interoperability_reviews().unwrap();
        assert!(handle
            .sign_psbt_batch(&serde_json::to_string(&request).unwrap())
            .is_err());
        handle.lock_private_material().unwrap();
        assert!(handle.preflight_psbt_batch(&json).is_err());
        assert!(handle.get_dapp_utxos("{}").is_err());
    }
}
