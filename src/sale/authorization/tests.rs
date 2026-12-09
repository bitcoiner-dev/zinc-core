use super::*;
#[cfg(not(target_arch = "wasm32"))]
mod regtest_signing;
use crate::ordinals::client::ResolvedAssets;
use crate::ordinals::Inscription;
use bitcoin::{Transaction, TxOut};
fn fixture(tweaked: bool) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    let (wallet, mut request, assets) = crate::sale::tests::return_authorization_package(tweaked);
    for entry in &mut request.entries {
        if let Some(op) = entry
            .sale
            .as_ref()
            .and_then(|s| s.script_operations.as_ref())
            .and_then(|o| o.first())
        {
            entry.options.sighash = Some(op.sighash);
        }
        entry.sale = None;
    }
    (wallet, request, assets)
}
fn resolved(
    capture: AuthorizationReviewCapture,
    assets: Vec<Inscription>,
) -> ResolvedAuthorizationReview {
    let transactions = capture
        .psbts
        .iter()
        .flat_map(|p| p.inputs.iter().filter_map(|i| i.non_witness_utxo.clone()))
        .filter(|t| {
            capture
                .source
                .roots
                .keys()
                .any(|o| o.txid == t.compute_txid())
        })
        .map(|t| (t.compute_txid(), t))
        .collect();
    let source = ResolvedSaleReview {
        capture: SaleReviewCapture {
            context: capture.source.context.clone(),
            request: capture.source.request.clone(),
            psbts: capture.source.psbts.clone(),
            roots: capture.source.roots.clone(),
            network: capture.source.network,
        },
        transactions,
        assets: ResolvedAssets {
            protected_outpoints: assets.iter().map(|a| a.satpoint.outpoint).collect(),
            inscriptions: assets,
            ..Default::default()
        },
        observed_at: wasm_now_secs(),
        sources_sha256: sources("https://ord.test", "https://chain.test"),
        resolved_height: capture.source.context.height,
    };
    ResolvedAuthorizationReview {
        capture,
        source,
        unconfirmed_foreign_txs: BTreeMap::new(),
        unconfirmed_foreign_txids: BTreeSet::new(),
        unconfirmed_foreign_roots: BTreeMap::new(),
    }
}
fn prepare(
    wallet: &mut ZincWallet,
    request: &PsbtBatchRequestV1,
    assets: Vec<Inscription>,
) -> Result<SignatureAuthorizationBatchV1, String> {
    let capture = wallet.capture_signature_authorization_review(request)?;
    wallet.apply_signature_authorization_review(resolved(capture, assets))
}

// The same public synthetic wallet fixtures used by the other proof tests.
// No website, caption, package order or caller declaration grants authority.
fn multi_output_fixture(runes: bool) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    let (mut wallet, mut request, mut assets) = fixture(true);
    request.entries.truncate(1);
    let entry = &mut request.entries[0];
    entry.options.sighash = Some(0x81);
    let mut p = decode(entry).unwrap();
    p.inputs[0].sighash_type = Some(TapSighashType::AllPlusAnyoneCanPay.into());
    p.inputs[0].tap_internal_key = Some(wallet.get_taproot_public_key(1).unwrap().parse().unwrap());
    let source = p.unsigned_tx.input[0].previous_output;
    let value = p.spend_utxo(0).unwrap().value;
    p.unsigned_tx.output = vec![
        TxOut {
            value,
            script_pubkey: ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([17; 32])),
        },
        TxOut {
            value: value + bitcoin::Amount::from_sat(10_000),
            script_pubkey: wallet.peek_taproot_address(3).script_pubkey(),
        },
    ];
    p.outputs = vec![Default::default(); 2];
    entry.psbt = ZincWallet::encode_psbt_base64(&p);
    if runes {
        assets.clear();
        wallet.inscriptions.clear();
        wallet
            .outpoint_runes
            .insert(source, vec![("840000:1".into(), 37_373_737)]);
    }
    (wallet, request, assets)
}
fn resolve_multi(
    wallet: &mut ZincWallet,
    request: &PsbtBatchRequestV1,
    assets: Vec<Inscription>,
    runes: bool,
) -> Result<SignatureAuthorizationBatchV1, String> {
    let capture = wallet.capture_signature_authorization_review(request)?;
    let mut proof = resolved(capture, assets);
    if runes {
        let source = decode(&request.entries[0])?.unsigned_tx.input[0].previous_output;
        proof
            .source
            .assets
            .outpoint_runes
            .insert(source, vec![("840000:1".into(), 37_373_737)]);
        proof.source.assets.protected_outpoints.insert(source);
    }
    wallet.apply_signature_authorization_review(proof)
}
#[test]
fn implicit_authorization_selects_only_the_same_owned_descriptor_inputs() {
    let (mut wallet, mut explicit, assets) = fixture(true);
    explicit.entries.truncate(1);
    prepare(&mut wallet, &explicit, assets.clone()).unwrap();
    let expected = wallet.preflight_psbt_batch_plan(&explicit).unwrap();
    let mut implicit = explicit.clone();
    implicit.entries[0].options.sign_inputs = None;
    let original = serde_json::to_value(&implicit).unwrap();
    prepare(&mut wallet, &implicit, assets).unwrap();
    let actual = wallet.preflight_psbt_batch_plan(&implicit).unwrap();
    assert_eq!(
        serde_json::to_value(&actual.entries[0].operations).unwrap(),
        serde_json::to_value(&expected.entries[0].operations).unwrap()
    );
    assert_eq!(serde_json::to_value(&implicit).unwrap(), original);
}

#[test]
fn implicit_authorization_does_not_discover_custom_script_keys() {
    let (mut wallet, mut request, assets) = fixture(true);
    request.entries = vec![request.entries.remove(1)];
    request.entries[0].options.sign_inputs = None;
    let psbt = decode(&request.entries[0]).unwrap();
    assert!((0..psbt.inputs.len())
        .all(|i| !wallet.owns_output_script(&psbt.spend_utxo(i).unwrap().script_pubkey)));
    assert!(!wallet.signature_authorization_required(&request).unwrap());
    assert!(prepare(&mut wallet, &request, assets).is_err());
    assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
    assert!(wallet.sign_psbt_batch(&request).is_err());
}

#[test]
fn exact_authorization_reports_authenticated_burn_in_each_batch_position() {
    for (burn_first, implicit) in [(true, false), (false, false), (true, true), (false, true)] {
        let (mut wallet, mut request, assets) = fixture(true);
        request.entries.truncate(1);
        if implicit {
            request.entries[0].options.sign_inputs = None;
        }
        let baseline = prepare(&mut wallet, &request, assets.clone()).unwrap();
        let mut uncertain = baseline.entries[0].analysis.clone();
        uncertain.inscriptions_burned = assets.iter().map(|asset| asset.id.clone()).collect();
        uncertain.sat_flow_reliable = false;
        assert_eq!(
            require_authorization_asset_flow(&uncertain).unwrap_err(),
            "authorization.asset_flow_unverified"
        );
        let safe = request.entries[0].clone();
        let mut burn = safe.clone();
        burn.id = "burn".into();
        let mut psbt = decode(&burn).unwrap();
        psbt.unsigned_tx.output[0].value = bitcoin::Amount::ZERO;
        burn.psbt = ZincWallet::encode_psbt_base64(&psbt);
        request.entries = if burn_first {
            vec![burn, safe]
        } else {
            vec![safe, burn]
        };
        assert!(wallet.signature_authorization_required(&request).unwrap());
        let error = prepare(&mut wallet, &request, assets).unwrap_err();
        let expected = crate::review_facts::blocked("inscription_burn", None, false);
        assert_eq!(error, expected);
        assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
        assert!(wallet.sign_psbt_batch(&request).is_err());
    }
}

#[test]
fn all_acp_multi_output_authorization_binds_payment_and_exact_assets_without_delivery_claims() {
    for runes in [false, true] {
        let (mut wallet, mut request, assets) = multi_output_fixture(runes);
        let original = decode(&request.entries[0]).unwrap();
        assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
        let review = resolve_multi(&mut wallet, &request, assets, runes).unwrap();
        let a = &review.entries[0];
        let f = &a.authorization;
        assert_eq!(f.inputs[0].commitment.committed_output_indices, [0, 1]);
        assert_eq!(f.inputs[0].committed_owned_payment_sats, 30_000);
        assert!(!f.asset_destination_verified && !f.future_fee_verified);
        assert_eq!(f.payment_exclusivity, "not-established");
        assert_eq!(a.analysis.warning_level, WarningLevel::Warn);
        assert!(a
            .analysis
            .outputs
            .iter()
            .all(|o| o.inscriptions.is_empty() && o.runes.is_empty()));
        assert!(a.analysis.rune_actions.is_none());
        assert_eq!(!f.inputs[0].runes.is_empty(), runes);
        assert_eq!(!a.analysis.inputs[0].runes.is_empty(), runes);
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        request.review = Some(plan.review_binding());
        let signed = wallet.sign_psbt_batch(&request).unwrap();
        let after = Psbt::deserialize(&STANDARD.decode(&signed[0].psbt).unwrap()).unwrap();
        assert_eq!(after.unsigned_tx, original.unsigned_tx);
        assert_eq!(after.outputs, original.outputs);
        // The literal signature message stays valid when someone adds
        // funding, but any fixed output or its ordering remains committed.
        let own = original.spend_utxo(0).unwrap();
        let hash = |t: &Transaction, index| {
            bitcoin::sighash::SighashCache::new(t)
                .taproot_key_spend_signature_hash(
                    index,
                    &bitcoin::sighash::Prevouts::One(index, own),
                    TapSighashType::AllPlusAnyoneCanPay,
                )
                .unwrap()
        };
        let mut completed = original.unsigned_tx.clone();
        let mut foreign = completed.input[0].clone();
        foreign.previous_output.vout += 1;
        completed.input.insert(0, foreign);
        assert_eq!(hash(&original.unsigned_tx, 0), hash(&completed, 1));
        for i in 0..2 {
            let mut changed = completed.clone();
            changed.output[i].value += bitcoin::Amount::from_sat(1);
            assert_ne!(hash(&original.unsigned_tx, 0), hash(&changed, 1));
        }
        completed.output.swap(0, 1);
        assert_ne!(hash(&original.unsigned_tx, 0), hash(&completed, 1));
    }
}
#[test]
fn multi_output_authorization_refuses_uncommitted_payment_extra_wallet_funds_and_bad_assets() {
    for runes in [false, true] {
        for mutation in 0..8 {
            let (mut wallet, mut request, assets) = multi_output_fixture(runes);
            let mut p = decode(&request.entries[0]).unwrap();
            match mutation {
                0 => p.unsigned_tx.output[1].script_pubkey = ScriptBuf::new(),
                1 => p.unsigned_tx.output[1].value = p.spend_utxo(0).unwrap().value,
                2 => {
                    request.entries[0].options.sighash = Some(0x83);
                    p.inputs[0].sighash_type = Some(TapSighashType::SinglePlusAnyoneCanPay.into());
                }
                3 => {
                    p.unsigned_tx.input.push(p.unsigned_tx.input[0].clone());
                    p.inputs.push(p.inputs[0].clone());
                }
                4 => request.entries[0].options.finalize = true,
                5 => {
                    p.unsigned_tx.output.push(TxOut {
                        value: bitcoin::Amount::ZERO,
                        script_pubkey: ordinals::Runestone::default().encipher(),
                    });
                    p.outputs.push(Default::default());
                }
                6 => {
                    p.inputs[0].tap_internal_key = None;
                    p.inputs[0].tap_key_origins.clear();
                }
                7 => {
                    if runes {
                        wallet.outpoint_runes.values_mut().next().unwrap()[0].1 += 1;
                    } else {
                        wallet.inscriptions.clear();
                    }
                }
                _ => unreachable!(),
            }
            request.entries[0].psbt = ZincWallet::encode_psbt_base64(&p);
            assert!(
                resolve_multi(&mut wallet, &request, assets, runes).is_err(),
                "runes={runes} mutation={mutation}"
            );
            assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
            assert!(wallet.sign_psbt_batch(&request).is_err());
        }
    }
}
#[test]
fn mixed_carrier_permission_names_every_authenticated_inscription_and_rune() {
    let (mut wallet, request, assets) = multi_output_fixture(false);
    let source = decode(&request.entries[0]).unwrap().unsigned_tx.input[0].previous_output;
    wallet
        .outpoint_runes
        .insert(source, vec![("840000:1".into(), 37_373_737)]);
    assert!(
        resolve_multi(&mut wallet, &request, assets.clone(), false).is_err(),
        "an index omitting wallet-known co-assets cannot authorize disposal"
    );
    let result = resolve_multi(&mut wallet, &request, assets, true).unwrap();
    let input = &result.entries[0].authorization.inputs[0];
    assert_eq!(input.inscription_ids.len(), 2);
    assert_eq!(input.runes.len(), 1);
    assert!(result.entries[0]
        .analysis
        .outputs
        .iter()
        .all(|o| o.inscriptions.is_empty() && o.runes.is_empty()));
}

#[test]
fn multi_output_payment_ownership_is_independent_of_address_family_and_caption() {
    use crate::builder::{AddressScheme, PaymentAddressType, Seed64, WalletBuilder};
    for payment in [
        PaymentAddressType::NativeSegwit,
        PaymentAddressType::NestedSegwit,
    ] {
        let (mut wallet, mut request, assets) = multi_output_fixture(false);
        let mut dual =
            WalletBuilder::from_seed(bitcoin::Network::Regtest, Seed64::from_array([42; 64]))
                .with_scheme(AddressScheme::Dual)
                .with_payment_address_type(payment)
                .build()
                .unwrap();
        let address = dual
            .payment_wallet
            .as_mut()
            .unwrap()
            .reveal_next_address(bdk_wallet::KeychainKind::External)
            .address;
        wallet.payment_wallet = dual.payment_wallet;
        wallet.signing_layout = dual.signing_layout;
        wallet.scheme = AddressScheme::Dual;
        wallet.payment_address_type = payment;
        let mut p = decode(&request.entries[0]).unwrap();
        p.unsigned_tx.output[1].script_pubkey = address.script_pubkey();
        request.entries[0].psbt = ZincWallet::encode_psbt_base64(&p);
        let first = resolve_multi(&mut wallet, &request, assets.clone(), false).unwrap();
        request.entries[0].caption = Some("An unrelated app claims anything".into());
        let second = resolve_multi(&mut wallet, &request, assets, false).unwrap();
        assert_eq!(
            serde_json::to_value(&first.entries[0].authorization).unwrap(),
            serde_json::to_value(&second.entries[0].authorization).unwrap()
        );
        assert_eq!(
            second.entries[0].authorization.inputs[0].committed_owned_payment_sats,
            30_000
        );
    }
}
#[test]
fn rune_authorization_rejects_ambiguous_index_evidence_and_unsupported_ancestry() {
    for mutation in 0..6 {
        let (mut wallet, request, assets) = multi_output_fixture(true);
        let capture = wallet
            .capture_signature_authorization_review(&request)
            .unwrap();
        let mut proof = resolved(capture, assets);
        let source = decode(&request.entries[0]).unwrap().unsigned_tx.input[0].previous_output;
        let mut holdings = vec![("840000:1".into(), 37_373_737)];
        match mutation {
            0 => holdings[0].1 = 0,
            1 => holdings[0].0 = "840000:01".into(),
            2 => holdings.push(holdings[0].clone()),
            3 => {
                proof.source.assets.rare_sat_outpoints.insert(
                    source,
                    crate::ordinals::client::RareSatSummary {
                        count: 1,
                        highest_rarity: "uncommon".into(),
                        sats: vec![],
                    },
                );
            }
            4 => {
                let mut extra = source;
                extra.vout += 99;
                proof
                    .source
                    .assets
                    .outpoint_runes
                    .insert(extra, holdings.clone());
            }
            5 => {
                let mut child = proof.capture.psbts[0].clone();
                child.unsigned_tx.input[0].previous_output.txid =
                    proof.capture.psbts[0].unsigned_tx.compute_txid();
                proof.capture.psbts.push(child);
            }
            _ => unreachable!(),
        }
        proof.source.assets.outpoint_runes.insert(source, holdings);
        assert!(
            wallet.apply_signature_authorization_review(proof).is_err(),
            "mutation {mutation}"
        );
        assert!(wallet.authorization_reviews.is_empty());
    }
}

#[test]
fn failed_later_authorization_never_leaves_an_approvable_batch() {
    let (mut wallet, mut request, assets) = multi_output_fixture(false);
    let mut second = request.entries[0].clone();
    second.id = "second".into();
    let mut p = decode(&second).unwrap();
    p.unsigned_tx.output[1].value = bitcoin::Amount::ZERO;
    second.psbt = ZincWallet::encode_psbt_base64(&p);
    request.entries.push(second);
    assert!(resolve_multi(&mut wallet, &request, assets, false).is_err());
    assert!(wallet.authorization_reviews.is_empty());
    assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
}
#[test]
#[ignore = "Explicit public synthetic review fixture export; fresh path required"]
fn export_multi_output_authorization_fixture() {
    use std::io::Write;
    let output = std::env::var("ZINC_AUTHORIZATION_OUTPUT").unwrap();
    let runes = std::env::var_os("ZINC_AUTHORIZATION_RUNES").is_some();
    let (mut wallet, mut request, assets) = multi_output_fixture(runes);
    let review = resolve_multi(&mut wallet, &request, assets, runes).unwrap();
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    request.review = Some(plan.review_binding());
    let row = serde_json::json!({"request":request,"review":review,"plan":plan});
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .unwrap();
    file.write_all(serde_json::to_string_pretty(&row).unwrap().as_bytes())
        .unwrap();
}

fn with_foreign_anchor(request: &mut PsbtBatchRequestV1) {
    use bitcoin::{absolute, transaction, Amount, OutPoint, TxIn, Witness};
    let mut parent = decode(&request.entries[0]).unwrap();
    let script = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20]));
    let funding = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(330),
            script_pubkey: script.clone(),
        }],
    };
    parent.unsigned_tx.input.push(TxIn {
        previous_output: OutPoint::new(funding.compute_txid(), 0),
        ..parent.unsigned_tx.input[0].clone()
    });
    parent.inputs.push(bitcoin::psbt::Input {
        witness_utxo: Some(funding.output[0].clone()),
        non_witness_utxo: Some(funding),
        ..Default::default()
    });
    parent.unsigned_tx.output.push(TxOut {
        value: Amount::from_sat(309),
        script_pubkey: script,
    });
    parent.outputs.push(Default::default());
    request.entries[0].psbt = ZincWallet::encode_psbt_base64(&parent);
    for entry in request.entries.iter_mut().skip(1) {
        let mut child = decode(entry).unwrap();
        child.unsigned_tx.input[0].previous_output.txid = parent.unsigned_tx.compute_txid();
        child.inputs[0].non_witness_utxo = Some(parent.unsigned_tx.clone());
        entry.psbt = ZincWallet::encode_psbt_base64(&child);
    }
}
#[test]
fn foreign_anchor_authorizes_only_the_exact_existing_carrier_without_cleanliness_claims() {
    let (mut wallet, mut request, assets) = fixture(true);
    with_foreign_anchor(&mut request);
    let before = request.clone();
    let review = prepare(&mut wallet, &request, assets).unwrap();
    assert!(review.entries[0].authorization.asset_set_verified);
    for entry in &review.entries[1..] {
        assert!(!entry.authorization.asset_set_verified);
        assert!(!entry.analysis.assets_verified);
        assert!(!entry.authorization.asset_destination_verified);
        assert!(!entry.authorization.future_fee_verified);
        assert_eq!(entry.authorization.payment_exclusivity, "not-established");
        assert_eq!(entry.analysis.warning_level, WarningLevel::Warn);
    }
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    assert!(plan.entries[1]
        .review_facts
        .reasons
        .iter()
        .any(|r| r.code == ReviewReasonCodeV1::AssetsUnverified));
    request.review = Some(plan.review_binding());
    let signed = wallet.sign_psbt_batch(&request).unwrap();
    for (original, result) in before.entries.iter().zip(signed) {
        assert_eq!(
            decode(original).unwrap().unsigned_tx,
            Psbt::deserialize(&STANDARD.decode(result.psbt).unwrap())
                .unwrap()
                .unsigned_tx
        );
    }
    let new_carrier = decode(&before.entries[1]).unwrap().unsigned_tx.input[0].previous_output;
    assert!(!wallet.signing_input_is_classified(&new_carrier));
}
#[test]
fn foreign_anchor_evidence_is_independent_of_caller_order() {
    let (mut wallet, mut request, assets) = fixture(true);
    with_foreign_anchor(&mut request);
    request.entries.reverse();
    let review = prepare(&mut wallet, &request, assets).unwrap();
    assert_eq!(
        review
            .entries
            .iter()
            .map(|e| e.id.as_str())
            .collect::<Vec<_>>(),
        ["return", "sale", "setup"]
    );
    assert!(!review.entries[0].authorization.asset_set_verified);
    wallet.preflight_psbt_batch_plan(&request).unwrap();
}
#[test]
fn foreign_anchor_does_not_authorize_mixed_replaced_or_split_carriers() {
    for mutation in 0..3 {
        let (mut wallet, mut request, assets) = fixture(true);
        with_foreign_anchor(&mut request);
        let mut parent = decode(&request.entries[0]).unwrap();
        match mutation {
            0 => {
                parent.unsigned_tx.input.swap(0, 1);
                parent.inputs.swap(0, 1);
            }
            1 => {
                parent.unsigned_tx.output[0].value += bitcoin::Amount::from_sat(1);
                parent.unsigned_tx.output[1].value -= bitcoin::Amount::from_sat(1);
            }
            2 => {
                parent.inputs[1]
                    .witness_utxo
                    .as_mut()
                    .unwrap()
                    .script_pubkey = wallet.peek_taproot_address(1).script_pubkey();
            }
            _ => unreachable!(),
        }
        request.entries[0].psbt = ZincWallet::encode_psbt_base64(&parent);
        for entry in request.entries.iter_mut().skip(1) {
            let mut child = decode(entry).unwrap();
            child.unsigned_tx.input[0].previous_output.txid = parent.unsigned_tx.compute_txid();
            child.inputs[0].non_witness_utxo = Some(parent.unsigned_tx.clone());
            child.inputs[0].witness_utxo = Some(parent.unsigned_tx.output[0].clone());
            entry.psbt = ZincWallet::encode_psbt_base64(&child);
        }
        assert!(
            prepare(&mut wallet, &request, assets).is_err(),
            "mutation {mutation}"
        );
        assert!(wallet.sign_psbt_batch(&request).is_err());
    }
}
#[test]
fn committed_payment_may_use_any_independently_owned_payment_branch() {
    use crate::builder::{AddressScheme, PaymentAddressType, Seed64, WalletBuilder};
    for payment_type in [
        PaymentAddressType::NativeSegwit,
        PaymentAddressType::NestedSegwit,
    ] {
        let (mut wallet, mut request, assets) = fixture(true);
        // Same existing public fixture seed; only add its payment branch.
        let mut dual =
            WalletBuilder::from_seed(bitcoin::Network::Regtest, Seed64::from_array([42; 64]))
                .with_scheme(AddressScheme::Dual)
                .with_payment_address_type(payment_type)
                .build()
                .unwrap();
        let address = dual
            .payment_wallet
            .as_mut()
            .unwrap()
            .reveal_next_address(bdk_wallet::KeychainKind::External)
            .address;
        wallet.payment_wallet = dual.payment_wallet;
        wallet.signing_layout = dual.signing_layout;
        wallet.scheme = AddressScheme::Dual;
        wallet.payment_address_type = payment_type;
        with_foreign_anchor(&mut request);
        let mut sale = decode(&request.entries[1]).unwrap();
        sale.unsigned_tx.output[0].script_pubkey = address.script_pubkey();
        request.entries[1].psbt = ZincWallet::encode_psbt_base64(&sale);
        let review = prepare(&mut wallet, &request, assets).unwrap();
        assert_eq!(review.entries[1].authorization.owned_output_indices, [0]);
        assert_eq!(
            review.entries[1].authorization.inputs[0].committed_owned_payment_sats,
            sale.unsigned_tx.output[0].value.to_sat()
        );
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        request.review = Some(plan.review_binding());
        assert_eq!(wallet.sign_psbt_batch(&request).unwrap().len(), 3);
    }
}

#[test]
fn stale_payment_family_refuses_until_the_receiving_context_matches() {
    use crate::builder::{AddressScheme, PaymentAddressType, Seed64, WalletBuilder};
    for active in [
        PaymentAddressType::NativeSegwit,
        PaymentAddressType::NestedSegwit,
    ] {
        let previous_payment_type = if active == PaymentAddressType::NativeSegwit {
            PaymentAddressType::NestedSegwit
        } else {
            PaymentAddressType::NativeSegwit
        };
        let (mut wallet, mut request, assets) = fixture(true);
        let mut installed =
            WalletBuilder::from_seed(bitcoin::Network::Regtest, Seed64::from_array([42; 64]))
                .with_scheme(AddressScheme::Dual)
                .with_payment_address_type(active)
                .build()
                .unwrap();
        let current_address = installed
            .payment_wallet
            .as_mut()
            .unwrap()
            .reveal_next_address(bdk_wallet::KeychainKind::External)
            .address;
        let mut old =
            WalletBuilder::from_seed(bitcoin::Network::Regtest, Seed64::from_array([42; 64]))
                .with_scheme(AddressScheme::Dual)
                .with_payment_address_type(previous_payment_type)
                .build()
                .unwrap();
        let stale_address = old
            .payment_wallet
            .as_mut()
            .unwrap()
            .reveal_next_address(bdk_wallet::KeychainKind::External)
            .address;
        wallet.payment_wallet = installed.payment_wallet;
        wallet.signing_layout = installed.signing_layout;
        wallet.scheme = AddressScheme::Dual;
        wallet.payment_address_type = active;
        with_foreign_anchor(&mut request);
        let mut sale = decode(&request.entries[1]).unwrap();
        let original_input = sale.unsigned_tx.input.clone();
        sale.unsigned_tx.output[0].script_pubkey = stale_address.script_pubkey();
        request.entries[1].psbt = ZincWallet::encode_psbt_base64(&sale);
        for caption in ["List an inscription", "An unrelated app"] {
            request.entries[1].caption = Some(caption.into());
            let error = prepare(&mut wallet, &request, assets.clone()).unwrap_err();
            let reason = crate::review_facts::parse_review_blocked_error(&error).unwrap();
            assert_eq!(
                reason.code,
                crate::review_facts::ReviewBlockedCodeV1::PaymentAddressMismatch
            );
            assert_eq!(reason.input_index, Some(0));
            assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
            assert!(wallet.sign_psbt_batch(&request).is_err());
        }
        sale.unsigned_tx.output[0].script_pubkey = current_address.script_pubkey();
        request.entries[1].psbt = ZincWallet::encode_psbt_base64(&sale);
        let review = prepare(&mut wallet, &request, assets).unwrap();
        assert_eq!(review.entries[1].authorization.owned_output_indices, [0]);
        assert_eq!(
            decode(&request.entries[1]).unwrap().unsigned_tx.input,
            original_input
        );
        assert!(wallet.preflight_psbt_batch_plan(&request).is_ok());
    }
}

#[test]
fn foreign_anchor_never_authorizes_ordinary_spending_of_uncertain_descendants() {
    let (mut wallet, mut request, assets) = fixture(true);
    with_foreign_anchor(&mut request);
    let mut child = decode(&request.entries[1]).unwrap();
    child.inputs[0].sighash_type = Some(bitcoin::TapSighashType::All.into());
    request.entries[1].options.sighash = Some(1);
    request.entries[1].psbt = ZincWallet::encode_psbt_base64(&child);
    // Force the entry through the authorization feature with an optional
    // cross-check; it must not become an ordinary spendability exception.
    request.entries[1].sale = crate::sale::tests::return_authorization_package(true)
        .1
        .entries[1]
        .sale
        .clone();
    request.entries[1].sale.as_mut().unwrap().package = None;
    // The ordinary entry is intentionally not borrowed into authorization;
    // its normal preflight must still refuse the uncertain input.
    prepare(&mut wallet, &request, assets).unwrap();
    assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
    assert!(wallet.sign_psbt_batch(&request).is_err());
}
#[test]
fn declaration_free_authorization_preserves_transactions_and_has_no_workflow_claim() {
    for tweaked in [false, true] {
        let (mut wallet, mut request, assets) = fixture(tweaked);
        assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
        let review = prepare(&mut wallet, &request, assets).unwrap();
        assert_eq!(review.entries.len(), 3);
        assert!(review
            .entries
            .iter()
            .all(|e| e.analysis.warning_level != WarningLevel::Safe));
        assert!(!serde_json::to_string(&review)
            .unwrap()
            .contains("action_semantics"));
        for entry in &review.entries {
            if entry.id != "setup" {
                assert!(!entry.authorization.asset_destination_verified);
                assert_eq!(entry.authorization.payment_exclusivity, "not-established");
            }
        }
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        assert_eq!(
            plan.entries[1].operations[0].kind,
            "p2tr-partial-authorization"
        );
        request.review = Some(crate::psbt_batch::PsbtBatchReviewBindingV1 {
            request_sha256: plan.request_sha256,
            state_sha256: plan.state_sha256,
        });
        let signed = wallet.sign_psbt_batch(&request).unwrap();
        for (original, result) in request.entries.iter().zip(signed) {
            let before = decode(original).unwrap();
            let after = Psbt::deserialize(&STANDARD.decode(result.psbt).unwrap()).unwrap();
            assert_eq!(before.unsigned_tx, after.unsigned_tx);
            assert_eq!(before.outputs, after.outputs);
        }
    }
}
#[test]
fn literal_ancestry_and_results_do_not_require_caller_transaction_order() {
    let (mut wallet, mut request, assets) = fixture(true);
    request.entries.reverse();
    let review = prepare(&mut wallet, &request, assets).unwrap();
    assert_eq!(
        review
            .entries
            .iter()
            .map(|e| e.id.as_str())
            .collect::<Vec<_>>(),
        ["return", "sale", "setup"]
    );
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    assert_eq!(plan.entries[0].id, "return");
}
#[test]
fn missing_forged_old_or_changed_review_never_authorizes_weak_signing() {
    let (mut wallet, mut request, assets) = fixture(true);
    assert!(wallet.sign_psbt_batch(&request).is_err());
    let old = wallet
        .capture_signature_authorization_review(&request)
        .unwrap();
    let fresh = wallet
        .capture_signature_authorization_review(&request)
        .unwrap();
    assert!(wallet
        .apply_signature_authorization_review(resolved(old, assets.clone()))
        .is_err());
    wallet
        .apply_signature_authorization_review(resolved(fresh, assets.clone()))
        .unwrap();
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    request.review = Some(crate::psbt_batch::PsbtBatchReviewBindingV1 {
        request_sha256: plan.request_sha256,
        state_sha256: plan.state_sha256,
    });
    prepare(&mut wallet, &request, assets).unwrap();
    assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
}
#[test]
fn zero_foreign_partial_payment_missing_assets_and_unselected_keys_are_refused() {
    for mutation in 0..7 {
        let (mut wallet, mut request, mut assets) = fixture(true);
        let mut p = decode(&request.entries[1]).unwrap();
        match mutation {
            0 => p.unsigned_tx.output[0].value = bitcoin::Amount::ZERO,
            1 => p.unsigned_tx.output[0].script_pubkey = ScriptBuf::new(),
            2 => p.unsigned_tx.output[0].value = bitcoin::Amount::from_sat(19_999),
            3 => {
                assets.clear();
            }
            4 => {
                p.inputs[0].tap_scripts.clear();
                p.inputs[0].tap_internal_key = None;
            }
            5 => request.entries[1].options.finalize = true,
            6 => request.entries[1].options.sighash = Some(2),
            _ => unreachable!(),
        }
        request.entries[1].psbt = ZincWallet::encode_psbt_base64(&p);
        assert!(
            prepare(&mut wallet, &request, assets).is_err(),
            "mutation {mutation}"
        );
        assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
    }
}

#[test]
fn confirmed_standalone_script_and_keypath_authorizations_need_no_siblings_or_declarations() {
    for position in [1, 2] {
        let (mut wallet, mut request, mut assets) = fixture(true);
        let p = decode(&request.entries[position]).unwrap();
        let source = p.unsigned_tx.input[0].previous_output;
        for asset in &mut assets {
            asset.satpoint.outpoint = source;
        }
        request.entries = vec![request.entries[position].clone()];
        let review = prepare(&mut wallet, &request, assets).unwrap();
        assert_eq!(review.entries.len(), 1);
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        request.review = Some(crate::psbt_batch::PsbtBatchReviewBindingV1 {
            request_sha256: plan.request_sha256,
            state_sha256: plan.state_sha256,
        });
        assert_eq!(wallet.sign_psbt_batch(&request).unwrap().len(), 1);
    }
}

#[test]
fn ordinary_entry_in_a_mixed_batch_keeps_its_normal_policy_and_order() {
    use crate::builder::AddressScheme;
    let (mut wallet, mut request, assets) = fixture(true);
    let (_, roots, _) = crate::tests::scoped_signing::setup(AddressScheme::Unified);
    let value = roots.spend_utxo(2).unwrap().value.to_sat();
    let mut ordinary = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![roots.unsigned_tx.input[2].clone()],
        output: vec![TxOut {
            value: bitcoin::Amount::from_sat(value - 1_000),
            script_pubkey: wallet.peek_taproot_address(5).script_pubkey(),
        }],
    })
    .unwrap();
    ordinary.inputs[0] = roots.inputs[2].clone();
    ordinary.inputs[0].tap_key_sig = None;
    ordinary.inputs[0].sighash_type = None;
    let mut entry = request.entries[0].clone();
    entry.id = "ordinary".into();
    entry.psbt = ZincWallet::encode_psbt_base64(&ordinary);
    entry.options.sighash = None;
    request.entries.insert(1, entry);
    let review = prepare(&mut wallet, &request, assets).unwrap();
    assert_eq!(review.entries.len(), 3);
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    assert_eq!(plan.entries[1].id, "ordinary");
    assert!(plan.entries[1]
        .operations
        .iter()
        .all(|o| [0, 1].contains(&o.sighash)));
    request.review = Some(crate::psbt_batch::PsbtBatchReviewBindingV1 {
        request_sha256: plan.request_sha256,
        state_sha256: plan.state_sha256,
    });
    let results = wallet.sign_psbt_batch(&request).unwrap();
    assert_eq!(results[1].id, "ordinary");
}

#[test]
fn optional_declarations_are_cross_checks_not_authority() {
    for mutation in 0..3 {
        let (mut wallet, mut request, assets) = fixture(true);
        let (_, declared, _) = crate::sale::tests::return_authorization_package(true);
        let mut claim = declared.entries[1].sale.clone().unwrap();
        claim.package = None;
        if mutation == 1 {
            claim.inscription_ids.pop();
        }
        if mutation == 2 {
            claim.payout.as_mut().unwrap().amount_sats -= 1;
        }
        request.entries[1].sale = Some(claim);
        let result = prepare(&mut wallet, &request, assets);
        assert_eq!(result.is_ok(), mutation == 0, "mutation {mutation}");
    }
}

#[test]
fn full_carrier_intervals_and_explicit_standard_modes_are_enforced() {
    for split in [false, true] {
        let (mut wallet, mut request, assets) = fixture(true);
        request.entries.truncate(1);
        request.entries[0].options.sighash = Some(1);
        let mut p = decode(&request.entries[0]).unwrap();
        if split {
            let mut first = p.unsigned_tx.output[0].clone();
            first.value = bitcoin::Amount::from_sat(1);
            p.unsigned_tx.output[0].value -= first.value;
            p.unsigned_tx.output.insert(0, first);
            p.outputs.insert(0, Default::default());
        }
        request.entries[0].psbt = ZincWallet::encode_psbt_base64(&p);
        let result = prepare(&mut wallet, &request, assets);
        if split {
            assert!(result.is_err());
            continue;
        }
        result.unwrap();
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        assert_eq!(plan.entries[0].operations[0].sighash, 1);
        request.review = Some(plan.review_binding());
        let signed = wallet.sign_psbt_batch(&request).unwrap();
        let p = Psbt::deserialize(&STANDARD.decode(&signed[0].psbt).unwrap()).unwrap();
        assert_eq!(
            p.inputs[0].tap_key_sig.unwrap().sighash_type,
            TapSighashType::All
        );
    }
}
#[test]
fn sources_shapes_and_metadata_cannot_expand_authority() {
    for mutation in 0..9 {
        let (mut wallet, mut request, assets) = fixture(true);
        let mut p = decode(&request.entries[1]).unwrap();
        match mutation {
            0 => {
                p.unsigned_tx.version = bitcoin::transaction::Version(3);
            }
            1 => {
                p.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(1));
            }
            2 => {
                request.entries[1].operations =
                    Some(vec![crate::psbt_batch::PsbtSigningOperationV1 {
                        input_index: 0,
                        address: Some("wrong-account".into()),
                        public_key: None,
                        derivation_path: None,
                    }]);
            }
            3 => {
                let mut output = p.unsigned_tx.output[0].clone();
                output.value = bitcoin::Amount::ZERO;
                p.unsigned_tx.output.push(output);
                p.outputs.push(Default::default());
            }
            4 => {
                p.inputs[0].final_script_witness = Some(bitcoin::Witness::new());
            }
            5 => {
                request.entries[1].options.sighash = Some(0x82);
            }
            6 => {
                p.inputs[0].tap_key_origins.clear();
                p.inputs[0].tap_scripts.clear();
                p.inputs[0].tap_internal_key = None;
            }
            8 => {
                request.entries[1].options.sighash = Some(3);
                p.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(3));
            }
            7 => {
                request.entries.push(request.entries[1].clone());
                request.entries.last_mut().unwrap().id = "duplicate-tx".into();
            }
            _ => unreachable!(),
        }
        request.entries[1].psbt = ZincWallet::encode_psbt_base64(&p);
        assert!(
            prepare(&mut wallet, &request, assets).is_err(),
            "mutation {mutation}"
        );
        assert!(wallet.sign_psbt_batch(&request).is_err());
    }
}

#[test]
#[ignore = "Explicit public synthetic review fixture export; fresh path required"]
fn export_declaration_free_review_fixture() {
    use std::io::Write;
    let (mut wallet, mut request, assets) = fixture(true);
    if std::env::var_os("ZINC_AUTHORIZATION_FOREIGN_ANCHOR").is_some() {
        with_foreign_anchor(&mut request);
    }
    let review = prepare(&mut wallet, &request, assets).unwrap();
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    request.review = Some(plan.review_binding());
    let payload = serde_json::json!({"request":request,"review":review,"plan":plan});
    let path = std::env::var("ZINC_AUTHORIZATION_FIXTURE_OUTPUT").expect("fresh output path");
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    out.write_all(serde_json::to_string_pretty(&payload).unwrap().as_bytes())
        .unwrap();
}

#[test]
fn freshness_source_binding_account_changes_and_hardware_still_refuse() {
    for mutation in 0..4 {
        let (mut wallet, request, assets) = fixture(true);
        if mutation == 3 {
            crate::review_authority::use_hardware_profile(&mut wallet);
            assert!(wallet
                .capture_signature_authorization_review(&request)
                .is_err());
            continue;
        }
        prepare(&mut wallet, &request, assets).unwrap();
        match mutation {
            0 => {
                wallet.chain_observed_at_unix = Some(
                    wasm_now_secs()
                        .saturating_sub(crate::review_authority::DAPP_REVIEW_TTL_SECONDS + 1),
                );
                assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
            }
            1 => assert!(wallet
                .signature_authorization_review_for_sources(
                    &request,
                    "https://other.test",
                    "https://chain.test"
                )
                .is_err()),
            2 => {
                wallet.account_index += 1;
                assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn exact_authorization_allows_co_located_runes_with_pure_transfer_and_refuses_unsafe_runestones() {
    use ordinals::{Edict, Etching, RuneId, Runestone};

    let dog_id = RuneId::new(840_000, 1).unwrap();
    let dog_str = dog_id.to_string();
    let dog_info: crate::ordinals::types::RuneInfo = serde_json::from_value(serde_json::json!({
        "id": dog_str,
        "spacedRune": "DOG•AUTH",
        "divisibility": 2,
        "symbol": "🐕"
    }))
    .unwrap();

    // Positive: exact (ALL/DEFAULT) authorization of inscription + co-located rune
    // with an explicit pure-transfer Runestone.
    let (mut wallet, mut request, assets) = fixture(true);
    request.entries.truncate(1);
    let mut psbt = decode(&request.entries[0]).unwrap();
    let source = psbt.unsigned_tx.input[0].previous_output;
    let rs = Runestone {
        edicts: vec![Edict {
            id: dog_id,
            amount: 500,
            output: 0,
        }],
        ..Runestone::default()
    };
    psbt.unsigned_tx.output.push(TxOut {
        value: bitcoin::Amount::ZERO,
        script_pubkey: rs.encipher(),
    });
    psbt.outputs.push(Default::default());
    request.entries[0].psbt = ZincWallet::encode_psbt_base64(&psbt);
    wallet
        .outpoint_runes
        .insert(source, vec![(dog_str.clone(), 500)]);

    let capture = wallet
        .capture_signature_authorization_review(&request)
        .unwrap();
    let mut proof = resolved(capture, assets.clone());
    proof
        .source
        .assets
        .outpoint_runes
        .insert(source, vec![(dog_str.clone(), 500)]);
    proof.source.assets.protected_outpoints.insert(source);
    proof
        .source
        .assets
        .rune_infos
        .insert(dog_str.clone(), dog_info.clone());

    let review = wallet.apply_signature_authorization_review(proof).unwrap();
    let auth_input = &review.entries[0].authorization.inputs[0];
    assert_eq!(auth_input.runes.len(), 1);
    assert_eq!(auth_input.runes[0].rune_id, dog_str);
    assert_eq!(auth_input.runes[0].amount, "500");
    // AuthorizedInputV1.runes must stay strictly { rune_id, amount } for host validators.
    assert!(auth_input.runes[0].name.is_none());
    // Analysis output carries display annotation.
    assert_eq!(
        review.entries[0].analysis.outputs[0].runes[0]
            .name
            .as_deref(),
        Some("DOG•AUTH")
    );
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    request.review = Some(plan.review_binding());
    assert!(wallet.sign_psbt_batch(&request).is_ok());

    // Negative: cenotaph, OP_RETURN burn, etching, and mint must all fail closed.
    for bad in ["cenotaph", "burn", "etching", "mint"] {
        let (mut wallet, mut request, assets) = fixture(true);
        request.entries.truncate(1);
        let mut psbt = decode(&request.entries[0]).unwrap();
        let source = psbt.unsigned_tx.input[0].previous_output;
        let op_ret_idx = psbt.unsigned_tx.output.len() as u32;
        let script = match bad {
            "cenotaph" => ScriptBuf::from_bytes(vec![
                bitcoin::opcodes::all::OP_RETURN.to_u8(),
                bitcoin::opcodes::all::OP_PUSHNUM_13.to_u8(),
                0x02,
                126,
                0,
            ]),
            "burn" => Runestone {
                edicts: vec![Edict {
                    id: dog_id,
                    amount: 500,
                    output: op_ret_idx,
                }],
                ..Runestone::default()
            }
            .encipher(),
            "etching" => Runestone {
                etching: Some(Etching {
                    premine: Some(10),
                    ..Etching::default()
                }),
                ..Runestone::default()
            }
            .encipher(),
            "mint" => Runestone {
                mint: Some(dog_id),
                ..Runestone::default()
            }
            .encipher(),
            _ => unreachable!(),
        };
        psbt.unsigned_tx.output.push(TxOut {
            value: bitcoin::Amount::ZERO,
            script_pubkey: script,
        });
        psbt.outputs.push(Default::default());
        request.entries[0].psbt = ZincWallet::encode_psbt_base64(&psbt);
        wallet
            .outpoint_runes
            .insert(source, vec![(dog_str.clone(), 500)]);

        let capture = wallet
            .capture_signature_authorization_review(&request)
            .unwrap();
        let mut proof = resolved(capture, assets);
        proof
            .source
            .assets
            .outpoint_runes
            .insert(source, vec![(dog_str.clone(), 500)]);
        proof.source.assets.protected_outpoints.insert(source);
        assert!(
            wallet.apply_signature_authorization_review(proof).is_err(),
            "exact authorization must refuse {bad}"
        );
    }
}

#[test]
fn two_step_rune_split_then_list_succeeds_for_vault_outputs_and_refuses_theft() {
    use ordinals::{Edict, Etching, RuneId, Runestone};

    let dog_id = RuneId::new(840_000, 1).unwrap();
    let dog_str = dog_id.to_string();

    for case in [
        "valid",
        "external-change-theft",
        "dust-change",
        "parent-cenotaph",
        "parent-burn",
        "parent-mint",
        "parent-etching",
    ] {
        // Start from multi_output_fixture(true) which already has a confirmed,
        // classified wallet Taproot UTXO (`source`) holding runes.
        let (mut wallet, base_req, _) = multi_output_fixture(true);
        let base_psbt = decode(&base_req.entries[0]).unwrap();
        let source_op = base_psbt.unsigned_tx.input[0].previous_output;
        let source_prev = base_psbt.spend_utxo(0).unwrap().clone();
        let source_parent_tx = base_psbt.inputs[0].non_witness_utxo.clone().unwrap();

        wallet
            .outpoint_runes
            .insert(source_op, vec![(dog_str.clone(), 10_000)]);

        let vault_list_script = wallet.peek_taproot_address(1).script_pubkey();
        let vault_change_script = wallet.peek_taproot_address(3).script_pubkey();
        let attacker_script =
            ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_slice(&[7; 20]).unwrap());

        let split_rs = match case {
            "parent-cenotaph" => ScriptBuf::from_bytes(vec![
                bitcoin::opcodes::all::OP_RETURN.to_u8(),
                bitcoin::opcodes::all::OP_PUSHNUM_13.to_u8(),
                0x02,
                126,
                0,
            ]),
            "parent-burn" => Runestone {
                edicts: vec![
                    Edict {
                        id: dog_id,
                        amount: 2_000,
                        output: 0,
                    },
                    Edict {
                        id: dog_id,
                        amount: 8_000,
                        output: 2, // OP_RETURN -> burn
                    },
                ],
                ..Runestone::default()
            }
            .encipher(),
            "parent-mint" => Runestone {
                mint: Some(dog_id),
                ..Runestone::default()
            }
            .encipher(),
            "parent-etching" => Runestone {
                etching: Some(Etching {
                    premine: Some(10),
                    ..Etching::default()
                }),
                ..Runestone::default()
            }
            .encipher(),
            _ => Runestone {
                edicts: vec![
                    Edict {
                        id: dog_id,
                        amount: 2_000,
                        output: 0,
                    },
                    Edict {
                        id: dog_id,
                        amount: 8_000,
                        output: 1,
                    },
                ],
                ..Runestone::default()
            }
            .encipher(),
        };

        let change_value = if case == "dust-change" { 300 } else { 1_000 };
        let change_script = if case == "external-change-theft" {
            attacker_script.clone()
        } else {
            vault_change_script.clone()
        };

        // Entry 0 (parent split): ALL/DEFAULT wallet Taproot split -> 2,000 list + 8,000 change.
        let mut parent_psbt = Psbt::from_unsigned_tx(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: source_op,
                ..Default::default()
            }],
            output: vec![
                TxOut {
                    value: bitcoin::Amount::from_sat(1_000),
                    script_pubkey: vault_list_script.clone(),
                },
                TxOut {
                    value: bitcoin::Amount::from_sat(change_value),
                    script_pubkey: change_script,
                },
                TxOut {
                    value: bitcoin::Amount::ZERO,
                    script_pubkey: split_rs,
                },
            ],
        })
        .unwrap();
        parent_psbt.inputs[0].witness_utxo = Some(source_prev.clone());
        parent_psbt.inputs[0].non_witness_utxo = Some(source_parent_tx);
        parent_psbt.inputs[0].tap_internal_key = base_psbt.inputs[0].tap_internal_key;
        parent_psbt.inputs[0].tap_key_origins = base_psbt.inputs[0].tap_key_origins.clone();
        // Ensure fee <= input value and positive.
        assert!(source_prev.value.to_sat() > 2_000);
        // Set change output to preserve full rune input postage before fees (if valid).
        if case != "dust-change" {
            parent_psbt.unsigned_tx.output[1].value =
                bitcoin::Amount::from_sat(source_prev.value.to_sat() - 1_000);
        }
        let parent_txid = parent_psbt.unsigned_tx.compute_txid();

        // Entry 1 (child listing): ALL|ANYONECANPAY spending parent:0 (2,000 DOG) for owned payout.
        let mut child_psbt = Psbt::from_unsigned_tx(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(parent_txid, 0),
                ..Default::default()
            }],
            output: vec![
                TxOut {
                    value: bitcoin::Amount::from_sat(546),
                    script_pubkey: attacker_script,
                },
                TxOut {
                    value: bitcoin::Amount::from_sat(25_000),
                    script_pubkey: vault_change_script,
                },
            ],
        })
        .unwrap();
        child_psbt.inputs[0].witness_utxo = Some(parent_psbt.unsigned_tx.output[0].clone());
        child_psbt.inputs[0].sighash_type = Some(TapSighashType::AllPlusAnyoneCanPay.into());
        child_psbt.inputs[0].tap_internal_key =
            Some(wallet.get_taproot_public_key(1).unwrap().parse().unwrap());

        let mut request = PsbtBatchRequestV1 {
            version: 1,
            review: None,
            entries: vec![
                PsbtSigningEntryV1 {
                    id: "rune-split".into(),
                    psbt: ZincWallet::encode_psbt_base64(&parent_psbt),
                    encoding: "base64".into(),
                    options: crate::builder::SignOptions {
                        sign_inputs: Some(vec![0]),
                        sighash: Some(0),
                        finalize: false,
                        signing_addresses: None,
                    },
                    operations: None,
                    caption: None,
                    purchase: None,
                    sale: None,
                    parent_evidence: None,
                },
                PsbtSigningEntryV1 {
                    id: "rune-list".into(),
                    psbt: ZincWallet::encode_psbt_base64(&child_psbt),
                    encoding: "base64".into(),
                    options: crate::builder::SignOptions {
                        sign_inputs: Some(vec![0]),
                        sighash: Some(0x81),
                        finalize: false,
                        signing_addresses: None,
                    },
                    operations: None,
                    caption: None,
                    purchase: None,
                    sale: None,
                    parent_evidence: None,
                },
            ],
        };

        let capture = wallet
            .capture_signature_authorization_review(&request)
            .unwrap();
        let mut proof = resolved(capture, vec![]);
        proof
            .source
            .assets
            .outpoint_runes
            .insert(source_op, vec![(dog_str.clone(), 10_000)]);
        proof.source.assets.protected_outpoints.insert(source_op);

        let res = wallet.apply_signature_authorization_review(proof);
        if case != "valid" {
            assert!(
                res.is_err(),
                "{case}: unsafe rune split-then-list must refuse"
            );
            assert!(wallet.authorization_reviews.is_empty());
            continue;
        }

        let review = res.unwrap_or_else(|err| panic!("valid rune split-then-list failed: {err}"));
        assert_eq!(review.entries.len(), 1);
        assert_eq!(review.entries[0].id, "rune-list");
        assert_eq!(review.entries[0].authorization.inputs[0].runes.len(), 1);
        assert_eq!(
            review.entries[0].authorization.inputs[0].runes[0].rune_id,
            dog_str
        );
        assert_eq!(
            review.entries[0].authorization.inputs[0].runes[0].amount,
            "2000"
        );

        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        request.review = Some(plan.review_binding());
        let signed = wallet.sign_psbt_batch(&request).unwrap();
        assert_eq!(signed.len(), 2);
    }
}
