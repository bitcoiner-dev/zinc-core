use super::*;
use crate::builder::{AddressScheme, SignOptions, WalletKind};
use crate::ordinals::types::{Inscription, Satpoint};
use crate::tests::scoped_signing::{decode, encode, ready_utxos, setup};
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{LeafVersion, TaprootBuilder};
use bitcoin::{Amount, ScriptBuf, TxIn};

mod shared_payment;

fn asset(id: u8, outpoint: OutPoint, offset: u64) -> Inscription {
    Inscription {
        id: format!("{}i0", format!("{id:02x}").repeat(32)),
        number: i64::from(id),
        satpoint: Satpoint { outpoint, offset },
        content_type: None,
        value: Some(20_000),
        content_length: None,
        timestamp: None,
    }
}
fn declaration(ids: Vec<String>) -> SaleDeclarationV1 {
    SaleDeclarationV1 {
        action: "sale".into(),
        inscription_ids: ids,
        miner_fee_sats: 1000,
        max_cardinal_contribution_sats: 0,
        payout: Some(SalePayoutV1 {
            output_index: 1,
            amount_sats: 19_000,
        }),
        parent_entry_id: None,
        script_operations: None,
        package: None,
        offer: None,
    }
}
fn entry(id: &str, psbt: &Psbt, sale: SaleDeclarationV1) -> PsbtSigningEntryV1 {
    PsbtSigningEntryV1 {
        parent_evidence: None,
        id: id.into(),
        psbt: encode(psbt),
        encoding: "base64".into(),
        options: SignOptions {
            signing_addresses: None,
            sign_inputs: Some(vec![0]),
            sighash: None,
            finalize: false,
        },
        operations: None,
        caption: Some("Site claim only".into()),
        purchase: None,
        sale: Some(sale),
    }
}
fn request(entry: PsbtSigningEntryV1) -> PsbtBatchRequestV1 {
    PsbtBatchRequestV1 {
        version: 1,
        entries: vec![entry],
        review: None,
    }
}
fn resolved(
    wallet: &mut ZincWallet,
    request: &PsbtBatchRequestV1,
    inscriptions: Vec<Inscription>,
) -> ResolvedSaleReview {
    resolved_for_signer(wallet, request, inscriptions, false)
}
fn resolved_for_signer(
    wallet: &mut ZincWallet,
    request: &PsbtBatchRequestV1,
    inscriptions: Vec<Inscription>,
    external: bool,
) -> ResolvedSaleReview {
    let capture = if external {
        wallet.capture_external_sale_review(request).unwrap()
    } else {
        wallet.capture_sale_review(request).unwrap()
    };
    let transactions = capture
        .psbts
        .iter()
        .flat_map(|p| p.inputs.iter().filter_map(|i| i.non_witness_utxo.clone()))
        .map(|tx| (tx.compute_txid(), tx))
        .collect();
    let assets = ResolvedAssets {
        protected_outpoints: inscriptions.iter().map(|a| a.satpoint.outpoint).collect(),
        inscriptions,
        ..Default::default()
    };
    ResolvedSaleReview {
        resolved_height: capture.context.height,
        capture,
        transactions,
        assets,
        observed_at: wasm_now_secs(),
        sources_sha256: sources("https://ord.test", "https://chain.test"),
    }
}
fn standard() -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    let (mut wallet, p, foreign) = setup(AddressScheme::Unified);
    ready_utxos(&mut wallet);
    let mut psbt = p.clone();
    psbt.unsigned_tx.input = vec![
        p.unsigned_tx.input[1].clone(),
        p.unsigned_tx.input[0].clone(),
    ];
    psbt.inputs = vec![p.inputs[1].clone(), p.inputs[0].clone()];
    psbt.inputs[1].tap_key_sig = None;
    psbt.inputs[1].sighash_type = None;
    psbt.unsigned_tx.output = vec![
        TxOut {
            value: Amount::from_sat(20_000),
            script_pubkey: foreign.output[0].script_pubkey.clone(),
        },
        TxOut {
            value: Amount::from_sat(19_000),
            script_pubkey: wallet.peek_taproot_address(1).script_pubkey(),
        },
    ];
    psbt.outputs = vec![Default::default(); 2];
    let assets = vec![
        asset(11, psbt.unsigned_tx.input[0].previous_output, 0),
        asset(12, psbt.unsigned_tx.input[0].previous_output, 7),
    ];
    wallet.inscriptions = assets.clone();
    wallet.inscribed_utxos.insert(assets[0].satpoint.outpoint);
    let req = request(entry(
        "sale",
        &psbt,
        declaration(assets.iter().map(|a| a.id.clone()).collect()),
    ));
    (wallet, req, assets)
}
fn script_fixture(
    tweaked: bool,
    origins: bool,
) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    script_fixture_keys(tweaked, origins, false)
}
fn script_fixture_keys(
    tweaked: bool,
    origins: bool,
    dual: bool,
) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    script_fixture_profile(tweaked, origins, dual, None)
}
fn script_fixture_profile(
    tweaked: bool,
    origins: bool,
    dual: bool,
    fixed: Option<u32>,
) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    let scheme = if dual {
        AddressScheme::Dual
    } else {
        AddressScheme::Unified
    };
    let (mut wallet, p, foreign) = setup(scheme);
    if let Some(index) = fixed {
        wallet = crate::builder::WalletBuilder::from_seed(
            bitcoin::Network::Regtest,
            crate::builder::Seed64::from_array([42; 64]),
        )
        .with_scheme(scheme)
        .with_derivation_mode(crate::builder::DerivationMode::Index)
        .with_account_index(index)
        .build()
        .unwrap();
    }
    ready_utxos(&mut wallet);
    let secp = Secp256k1::new();
    let second = if dual {
        bitcoin::PublicKey::from_str(&wallet.get_payment_public_key(0).unwrap())
            .unwrap()
            .inner
            .x_only_public_key()
            .0
    } else {
        XOnlyPublicKey::from_str(&wallet.get_taproot_public_key(1).unwrap()).unwrap()
    };
    let raw = [
        XOnlyPublicKey::from_str(&wallet.get_taproot_public_key(0).unwrap()).unwrap(),
        second,
    ];
    let keys: Vec<_> = raw
        .iter()
        .map(|key| {
            if tweaked {
                key.tap_tweak(&secp, None).0.to_x_only_public_key()
            } else {
                *key
            }
        })
        .collect();
    let mut bytes = vec![32];
    bytes.extend_from_slice(&keys[0].serialize());
    bytes.push(0xad);
    bytes.push(32);
    bytes.extend_from_slice(&keys[1].serialize());
    bytes.push(0xac);
    let script = ScriptBuf::from_bytes(bytes);
    let leaf = TapLeafHash::from_script(&script, LeafVersion::TapScript);
    let tree = TaprootBuilder::new()
        .add_leaf(0, script.clone())
        .unwrap()
        .finalize(&secp, raw[0])
        .unwrap();
    let mut previous = p.inputs[1].non_witness_utxo.clone().unwrap();
    previous.output[0].script_pubkey = ScriptBuf::new_p2tr_tweaked(tree.output_key());
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint::new(previous.compute_txid(), 0),
                ..Default::default()
            },
            TxIn {
                previous_output: OutPoint::new(foreign.compute_txid(), 0),
                ..Default::default()
            },
        ],
        output: vec![
            TxOut {
                value: Amount::from_sat(20_000),
                script_pubkey: foreign.output[0].script_pubkey.clone(),
            },
            TxOut {
                value: Amount::from_sat(19_000),
                script_pubkey: wallet.peek_taproot_address(2).script_pubkey(),
            },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    for (input, prev) in psbt.inputs.iter_mut().zip([&previous, &foreign]) {
        input.witness_utxo = Some(prev.output[0].clone());
        input.non_witness_utxo = Some(prev.clone());
    }
    psbt.inputs[0].tap_internal_key = Some(raw[0]);
    psbt.inputs[0].tap_merkle_root = tree.merkle_root();
    psbt.inputs[0].tap_scripts.insert(
        tree.control_block(&(script.clone(), LeafVersion::TapScript))
            .unwrap(),
        (script, LeafVersion::TapScript),
    );
    if origins {
        let fp = bitcoin::bip32::Fingerprint::from(
            wallet
                .signer
                .seed_master_fingerprint()
                .expect("seed wallet"),
        );
        for (i, key) in keys.iter().enumerate() {
            psbt.inputs[0].tap_key_origins.insert(
                *key,
                (
                    vec![leaf],
                    (
                        fp,
                        if dual && i == 1 {
                            format!("m/84'/1'/0'/0/{}", fixed.unwrap_or(0))
                                .parse()
                                .unwrap()
                        } else {
                            format!("m/86'/1'/0'/0/{}", fixed.unwrap_or(i as u32))
                                .parse()
                                .unwrap()
                        },
                    ),
                ),
            );
        }
    }
    let assets = vec![
        asset(11, OutPoint::new(previous.compute_txid(), 0), 0),
        asset(12, OutPoint::new(previous.compute_txid(), 0), 7),
    ];
    let mut sale = declaration(assets.iter().map(|a| a.id.clone()).collect());
    sale.script_operations = Some(
        keys.iter()
            .enumerate()
            .map(|(i, key)| SaleScriptOperationV1 {
                input_index: 0,
                public_key: key.to_string(),
                leaf_hash: leaf.to_string(),
                key_form: if tweaked { "bip86" } else { "raw" }.into(),
                sighash: if i == 0 { 0x83 } else { 1 },
                derivation_path: None,
            })
            .collect(),
    );
    (wallet, request(entry("sale", &psbt, sale)), assets)
}
fn authorize(
    wallet: &mut ZincWallet,
    req: &mut PsbtBatchRequestV1,
    assets: Vec<Inscription>,
) -> SaleBatchReviewV1 {
    let proof = resolved(wallet, req, assets);
    let review = wallet.apply_sale_review(proof).unwrap();
    req.review = Some(
        wallet
            .preflight_psbt_batch_plan(req)
            .unwrap()
            .review_binding(),
    );
    review
}
fn independent_verify(psbt: &Psbt, op: &SaleScriptOperationV1) {
    let input = &psbt.inputs[op.input_index];
    let key = XOnlyPublicKey::from_str(&op.public_key).unwrap();
    let leaf = TapLeafHash::from_str(&op.leaf_hash).unwrap();
    let sig = input.tap_script_sigs.get(&(key, leaf)).unwrap();
    assert_eq!(sig.sighash_type as u8, op.sighash);
    let prevouts = (0..psbt.inputs.len())
        .map(|i| psbt.spend_utxo(i).unwrap())
        .collect::<Vec<_>>();
    let hash = SighashCache::new(&psbt.unsigned_tx)
        .taproot_script_spend_signature_hash(
            op.input_index,
            &Prevouts::All(&prevouts),
            leaf,
            sig.sighash_type,
        )
        .unwrap();
    Secp256k1::verification_only()
        .verify_schnorr(
            &sig.signature,
            &Message::from_digest(hash.to_byte_array()),
            &key,
        )
        .unwrap();
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_sale_verifies_named_coassets_owned_payout_and_selected_signature() {
    let (mut wallet, mut req, assets) = standard();
    assert!(wallet.preflight_psbt_batch(&req).is_err());
    let review = authorize(&mut wallet, &mut req, assets);
    assert_eq!(review.entries[0].action.inscriptions.len(), 2);
    assert_eq!(review.entries[0].action.payout_sats, 19_000);
    assert_eq!(review.entries[0].action.inscriptions[1].source_offset, 7);
    let original = decode(&req.entries[0].psbt);
    let signed = wallet.sign_psbt_batch(&req).unwrap();
    let signed = decode(&signed[0].psbt);
    crate::tests::scoped_signing::verify_selected(&signed, 0);
    assert_eq!(signed.inputs[1], original.inputs[1]);
    assert_eq!(signed.outputs, original.outputs);
    assert!(wallet
        .sale_review_sources_match(&req, "https://ord.test", "https://chain.test")
        .unwrap());
    assert!(!wallet
        .sale_review_sources_match(&req, "https://other.test", "https://chain.test")
        .unwrap());
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn raw_and_bip86_leaf_keys_with_or_without_origins_release_both_exact_operations() {
    for tweaked in [false, true] {
        for origins in [false, true] {
            for finalize in [false, true] {
                let (mut wallet, mut req, assets) = script_fixture(tweaked, origins);
                req.entries[0].options.finalize = finalize;
                authorize(&mut wallet, &mut req, assets);
                let plan = wallet.preflight_psbt_batch_plan(&req).unwrap();
                assert_eq!(plan.entries[0].operations.len(), 2);
                let signed = wallet.sign_psbt_batch(&req).unwrap();
                let signed = decode(&signed[0].psbt);
                let original = decode(&req.entries[0].psbt);
                for op in req.entries[0]
                    .sale
                    .as_ref()
                    .unwrap()
                    .script_operations
                    .as_ref()
                    .unwrap()
                {
                    independent_verify(&signed, op);
                }
                assert_eq!(signed.inputs[0].tap_script_sigs.len(), 2);
                assert!(signed.inputs[0].sighash_type.is_none());
                assert_eq!(signed.inputs[0].final_script_witness.is_some(), finalize);
                assert_eq!(signed.inputs[1], original.inputs[1]);
                assert_eq!(signed.outputs, original.outputs);
            }
        }
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn sale_semantics_reject_wrong_price_owner_hidden_asset_postage_and_contribution() {
    for mutation in 0..7 {
        let (mut wallet, mut req, mut assets) = standard();
        let mut psbt = decode(&req.entries[0].psbt);
        match mutation {
            0 => {
                req.entries[0]
                    .sale
                    .as_mut()
                    .unwrap()
                    .payout
                    .as_mut()
                    .unwrap()
                    .amount_sats -= 1;
            }
            1 => {
                psbt.unsigned_tx.output[1].script_pubkey =
                    psbt.unsigned_tx.output[0].script_pubkey.clone();
            }
            2 => {
                req.entries[0].sale.as_mut().unwrap().inscription_ids.pop();
            }
            3 => {
                psbt.unsigned_tx.output[0].value = Amount::from_sat(19_999);
                psbt.unsigned_tx.output[1].value = Amount::from_sat(19_001);
                req.entries[0]
                    .sale
                    .as_mut()
                    .unwrap()
                    .payout
                    .as_mut()
                    .unwrap()
                    .amount_sats = 19_001;
            }
            4 => {
                assets[1].satpoint.offset = 20_000;
                wallet.inscriptions = assets.clone();
            }
            5 => req.entries[0].sale.as_mut().unwrap().miner_fee_sats = 999,
            _ => assets.pop().map(|_| ()).unwrap(),
        }
        req.entries[0].psbt = encode(&psbt);
        let proof = resolved(&mut wallet, &req, assets);
        assert!(
            wallet.apply_sale_review(proof).is_err(),
            "mutation {mutation}"
        );
        assert!(wallet.preflight_psbt_batch(&req).is_err());
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn request_terms_generation_and_expiry_revoke_prepared_authority() {
    for mutation in 0..6 {
        let (mut wallet, mut req, assets) = script_fixture(false, false);
        authorize(&mut wallet, &mut req, assets);
        match mutation {
            0 => req.entries[0].caption = Some("changed declaration".into()),
            1 => req.entries[0].options.finalize = true,
            2 => wallet.dapp_read_generation = wallet.dapp_read_generation.wrapping_add(1),
            3 => wallet.ordinals_verified_generation = None,
            4 => {
                wallet.sale_reviews.values_mut().next().unwrap().observed_at =
                    wasm_now_secs() - crate::review_authority::DAPP_REVIEW_TTL_SECONDS - 1;
            }
            _ => {
                req.entries[0]
                    .sale
                    .as_mut()
                    .unwrap()
                    .script_operations
                    .as_mut()
                    .unwrap()[1]
                    .sighash = 0;
            }
        }
        assert!(wallet.sign_psbt_batch(&req).is_err(), "mutation {mutation}");
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn insufficient_coordinator_commitment_and_conflicting_input_metadata_refuse() {
    for mutation in 0..7 {
        let (mut wallet, mut req, assets) = script_fixture(false, true);
        let mut psbt = decode(&req.entries[0].psbt);
        let ops = req.entries[0]
            .sale
            .as_mut()
            .unwrap()
            .script_operations
            .as_mut()
            .unwrap();
        match mutation {
            0 => {
                ops.pop();
            }
            1 => ops[1].sighash = 0x83,
            2 => psbt.inputs[0].sighash_type = Some(TapSighashType::All.into()),
            3 => {
                ops[1] = ops[0].clone();
            }
            4 => {
                let (_, (_, (_, path))) = psbt.inputs[0].tap_key_origins.iter_mut().next().unwrap();
                *path = "m/86'/1'/1'/0/0".parse().unwrap();
            }
            5 => ops[0].derivation_path = Some("m/86'/1'/0'/2/0".into()),
            _ => {
                let (_, (_, (fp, _))) = psbt.inputs[0].tap_key_origins.iter_mut().next().unwrap();
                *fp = bitcoin::bip32::Fingerprint::default();
            }
        }
        req.entries[0].psbt = encode(&psbt);
        if req.validate().is_err() {
            continue;
        }
        let proof = resolved(&mut wallet, &req, assets);
        assert!(
            wallet.apply_sale_review(proof).is_err(),
            "mutation {mutation}"
        );
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn duplicate_raw_tweaked_derivations_are_not_indispensable_distinct_authorizers() {
    let (wallet, mut req, _) = script_fixture(false, false);
    let psbt = decode(&req.entries[0].psbt);
    let op = &mut req.entries[0]
        .sale
        .as_mut()
        .unwrap()
        .script_operations
        .as_mut()
        .unwrap()[1];
    let raw = XOnlyPublicKey::from_str(&wallet.get_taproot_public_key(0).unwrap()).unwrap();
    op.public_key = raw
        .tap_tweak(&Secp256k1::new(), None)
        .0
        .to_x_only_public_key()
        .to_string();
    op.key_form = "bip86".into();
    assert_eq!(
        wallet
            .prepare_sale_scripts(&req.entries[0], &psbt)
            .unwrap_err(),
        "signing.key_alias"
    );
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn altered_prevout_and_stale_capture_do_not_create_review_authority() {
    let (mut wallet, req, assets) = standard();
    let mut proof = resolved(&mut wallet, &req, assets);
    proof.transactions.values_mut().next().unwrap().output[0].value = Amount::from_sat(1);
    // A backend resolver normally establishes transaction hashes; apply checks
    // those facts again rather than trusting an internally inconsistent seal.
    assert!(wallet.apply_sale_review(proof).is_err());
    let (mut wallet, req, assets) = standard();
    let proof = resolved(&mut wallet, &req, assets);
    wallet.dapp_read_generation += 1;
    assert!(wallet.apply_sale_review(proof).is_err());
}

fn package() -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    let (wallet, mut req, assets) = standard();
    let (_, script_req, _) = script_fixture(false, false);
    let template = decode(&script_req.entries[0].psbt);
    let custom = template.inputs[0].witness_utxo.clone().unwrap();
    let mut parent = decode(&req.entries[0].psbt);
    parent.unsigned_tx.output[0] = custom;
    req.entries[0].id = "parent".into();
    req.entries[0].psbt = encode(&parent);
    let sale = req.entries[0].sale.as_mut().unwrap();
    sale.action = "move-into-sale-script".into();
    sale.payout = None;
    let mut child = template.clone();
    child.unsigned_tx.input[0].previous_output =
        OutPoint::new(parent.unsigned_tx.compute_txid(), 0);
    child.inputs[0].non_witness_utxo = Some(parent.unsigned_tx.clone());
    child.inputs[0].witness_utxo = Some(parent.unsigned_tx.output[0].clone());
    let mut buyer = template.inputs[1].non_witness_utxo.clone().unwrap();
    buyer.input[0].previous_output.vout = 10;
    child.unsigned_tx.input[1].previous_output = OutPoint::new(buyer.compute_txid(), 0);
    child.inputs[1].non_witness_utxo = Some(buyer.clone());
    child.inputs[1].witness_utxo = Some(buyer.output[0].clone());
    let mut child_entry = script_req.entries[0].clone();
    child_entry.psbt = encode(&child);
    child_entry.sale.as_mut().unwrap().parent_entry_id = Some("parent".into());
    let (_, original, _) = setup(AddressScheme::Unified);
    let mut recovery = child.clone();
    recovery.unsigned_tx.input[1] = original.unsigned_tx.input[2].clone();
    recovery.inputs[1] = original.inputs[2].clone();
    recovery.unsigned_tx.output[0].script_pubkey = wallet.peek_taproot_address(3).script_pubkey();
    let mut recovery_entry = child_entry.clone();
    recovery_entry.id = "recovery".into();
    recovery_entry.psbt = encode(&recovery);
    recovery_entry.options.sign_inputs = Some(vec![0, 1]);
    recovery_entry.options.finalize = true;
    let sale = recovery_entry.sale.as_mut().unwrap();
    sale.action = "recover-piece".into();
    sale.payout = None;
    sale.max_cardinal_contribution_sats = 1000;
    for op in sale.script_operations.as_mut().unwrap() {
        op.sighash = 1;
    }
    req.entries.push(child_entry);
    req.entries.push(recovery_entry);
    (wallet, req, assets)
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn stable_parent_sale_and_exclusive_recovery_propagate_real_offsets_and_finalize_selected_only() {
    let (mut wallet, mut req, assets) = package();
    let review = authorize(&mut wallet, &mut req, assets);
    assert_eq!(review.entries[0].action.action, "move-into-sale-script");
    assert_eq!(
        review.entries[1].action.mutually_exclusive_with,
        vec!["recovery"]
    );
    assert_eq!(
        review.entries[2].action.mutually_exclusive_with,
        vec!["sale"]
    );
    for (index, entry) in review.entries.iter().enumerate() {
        assert_eq!(entry.action.miner_fee_sats, 1000);
        assert_eq!(entry.action.inscriptions[1].destination_offset, 7);
        if index > 0 {
            assert_eq!(
                entry.action.inscriptions[0].source_outpoint,
                format!("{}:0", review.entries[0].action.unsigned_txid)
            );
        }
    }
    let results = wallet.sign_psbt_batch(&req).unwrap();
    assert_eq!(results.len(), 3);
    let parent = decode(&results[0].psbt);
    crate::tests::scoped_signing::verify_selected(&parent, 0);
    for i in [1, 2] {
        let signed = decode(&results[i].psbt);
        for op in req.entries[i]
            .sale
            .as_ref()
            .unwrap()
            .script_operations
            .as_ref()
            .unwrap()
        {
            independent_verify(&signed, op);
        }
        assert_eq!(signed.inputs[0].final_script_witness.is_some(), i == 2);
    }
    let recovery = decode(&results[2].psbt);
    let mut check = recovery.clone();
    check.inputs[1].tap_key_sig = Some(
        bitcoin::taproot::Signature::from_slice(
            &recovery.inputs[1]
                .final_script_witness
                .as_ref()
                .unwrap()
                .to_vec()[0],
        )
        .unwrap(),
    );
    crate::tests::scoped_signing::verify_selected(&check, 1);
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_parent_false_ancestry_changed_propagation_and_conflicting_branches_refuse() {
    for mutation in 0..7 {
        let (mut wallet, mut req, assets) = package();
        match mutation {
            0 => {
                req.entries.remove(0);
            }
            1 => req.entries[1].sale.as_mut().unwrap().parent_entry_id = Some("invented".into()),
            2 => {
                let mut p = decode(&req.entries[1].psbt);
                p.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(19_999);
                req.entries[1].psbt = encode(&p);
            }
            3 => {
                req.entries[2].sale.as_mut().unwrap().action = "sale".into();
                req.entries[2].sale.as_mut().unwrap().payout = Some(SalePayoutV1 {
                    output_index: 1,
                    amount_sats: 19_000,
                });
            }
            4 => {
                let mut p = decode(&req.entries[1].psbt);
                p.unsigned_tx.output[0].value = Amount::from_sat(19_999);
                p.unsigned_tx.output[1].value = Amount::from_sat(19_001);
                req.entries[1]
                    .sale
                    .as_mut()
                    .unwrap()
                    .payout
                    .as_mut()
                    .unwrap()
                    .amount_sats = 19_001;
                req.entries[1].psbt = encode(&p);
            }
            5 => {
                req.entries[2]
                    .sale
                    .as_mut()
                    .unwrap()
                    .max_cardinal_contribution_sats = 999;
            }
            _ => {
                let mut p = decode(&req.entries[2].psbt);
                p.unsigned_tx.output[0].script_pubkey =
                    decode(&req.entries[1].psbt).unsigned_tx.output[0]
                        .script_pubkey
                        .clone();
                req.entries[2].psbt = encode(&p);
            }
        }
        if wallet.capture_sale_review(&req).is_err() {
            continue;
        }
        let proof = resolved(&mut wallet, &req, assets);
        assert!(
            wallet.apply_sale_review(proof).is_err(),
            "mutation {mutation}"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[ignore = "Explicit synthetic contract-vector export; requires a fresh output path"]
fn export_sale_contract_vectors() {
    let output = std::env::var("ZINC_SALE_FIXTURE_OUTPUT").expect("fresh output path required");
    let mut vectors = Vec::new();
    let mut fixtures = vec![standard(), package()];
    for tweaked in [false, true] {
        for origins in [false, true] {
            fixtures.push(script_fixture(tweaked, origins));
        }
    }
    for (mut wallet, mut request, assets) in fixtures {
        let review = authorize(&mut wallet, &mut request, assets);
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        let analyses = review
            .entries
            .iter()
            .map(|entry| {
                let mut analysis = serde_json::to_value(&entry.analysis).unwrap();
                analysis["action_semantics"] = serde_json::to_value(&entry.action).unwrap();
                analysis
            })
            .collect::<Vec<_>>();
        vectors.push(serde_json::json!({"request":request,"analyses":analyses,"plan":plan}));
    }
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .unwrap();
    file.write_all(serde_json::to_string_pretty(&vectors).unwrap().as_bytes())
        .unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sale_backend_proof_authenticates_every_root_not_only_the_acp_input() {
    for case in [
        "valid",
        "wrong-tx",
        "unconfirmed",
        "spent",
        "wrong-foreign-tx",
        "missing-classification",
        "wrong-asset-location",
        "wrong-ord-value",
        "indexer-lag",
    ] {
        let (mut wallet, request, assets) = script_fixture(false, false);
        let capture = wallet.capture_sale_review(&request).unwrap();
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        server
            .mock("GET", "/blocks/tip/height")
            .with_body("100")
            .create_async()
            .await;
        server
            .mock("GET", "/blockheight")
            .with_body(if case == "indexer-lag" { "99" } else { "100" })
            .create_async()
            .await;
        let parent_transactions = capture.psbts[0]
            .inputs
            .iter()
            .map(|i| i.non_witness_utxo.clone().unwrap())
            .collect::<Vec<_>>();
        let mut outputs = Vec::new();
        for (index, tx) in parent_transactions.iter().enumerate() {
            let txid = tx.compute_txid();
            let outpoint = OutPoint::new(txid, 0);
            let mut raw = tx.clone();
            if case == "wrong-tx" && index == 0 || case == "wrong-foreign-tx" && index == 1 {
                raw.output[0].value = Amount::from_sat(19_999);
            }
            server
                .mock("GET", format!("/tx/{txid}/raw").as_str())
                .with_body(bitcoin::consensus::serialize(&raw))
                .create_async()
                .await;
            server.mock("GET",format!("/tx/{txid}/status").as_str()).with_body(serde_json::json!({"confirmed":case!="unconfirmed","block_height":100,"block_hash":"00".repeat(32),"block_time":1}).to_string()).create_async().await;
            server
                .mock("GET", format!("/tx/{txid}/outspend/0").as_str())
                .with_body(serde_json::json!({"spent":case=="spent"}).to_string())
                .create_async()
                .await;
            let ids = assets
                .iter()
                .filter(|a| a.satpoint.outpoint == outpoint)
                .map(|a| a.id.clone())
                .collect::<Vec<_>>();
            if case != "missing-classification" || index == 0 {
                outputs.push(serde_json::json!({"indexed":true,"outpoint":outpoint.to_string(),"transaction":txid.to_string(),"value":if case=="wrong-ord-value" {1}else{20_000},"sat_ranges":[[10,20010]],"address":bitcoin::Address::from_script(&tx.output[0].script_pubkey,bitcoin::Network::Regtest).unwrap().to_string(),"inscriptions":ids,"runes":{}}));
            }
        }
        server
            .mock("POST", "/outputs")
            .with_body(serde_json::to_string(&outputs).unwrap())
            .create_async()
            .await;
        for a in &assets {
            server.mock("GET",format!("/inscription/{}",a.id).as_str()).with_body(serde_json::json!({"id":a.id,"number":a.number,"satpoint":format!("{}:{}:{}",a.satpoint.outpoint.txid,u32::from(case=="wrong-asset-location"),a.satpoint.offset),"content_type":"image/png","value":20_000}).to_string()).create_async().await;
        }
        let proof = capture
            .resolve(
                &crate::ordinals::OrdClient::new(server.url()),
                &server.url(),
            )
            .await;
        if case == "valid" {
            wallet.apply_sale_review(proof.unwrap()).unwrap();
        } else {
            assert!(proof.is_err(), "{case}");
            assert!(wallet.sale_reviews.is_empty());
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn granted_payment_and_ordinals_key_families_can_form_the_mandatory_condition() {
    for origins in [false, true] {
        let (mut wallet, mut request, assets) = script_fixture_keys(false, origins, true);
        authorize(&mut wallet, &mut request, assets);
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        assert!(plan.entries[0]
            .operations
            .iter()
            .any(|op| op.derivation_path == "m/84'/1'/0'/0/0"));
        let signed = decode(&wallet.sign_psbt_batch(&request).unwrap()[0].psbt);
        for op in request.entries[0]
            .sale
            .as_ref()
            .unwrap()
            .script_operations
            .as_ref()
            .unwrap()
        {
            independent_verify(&signed, op);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn default_binding_signature_uses_64_byte_encoding_and_is_released_with_acp() {
    let (mut wallet, mut request, assets) = script_fixture(true, false);
    request.entries[0]
        .sale
        .as_mut()
        .unwrap()
        .script_operations
        .as_mut()
        .unwrap()[1]
        .sighash = 0;
    request.entries[0].options.finalize = true;
    authorize(&mut wallet, &mut request, assets);
    let signed = decode(&wallet.sign_psbt_batch(&request).unwrap()[0].psbt);
    let operations = request.entries[0]
        .sale
        .as_ref()
        .unwrap()
        .script_operations
        .as_ref()
        .unwrap();
    for op in operations {
        independent_verify(&signed, op);
    }
    let stack = signed.inputs[0]
        .final_script_witness
        .as_ref()
        .unwrap()
        .to_vec();
    assert_eq!(stack[0].len(), 64);
    assert_eq!(stack[1].len(), 65);
    assert_eq!(stack[1][64], 0x83);
    assert!(signed.inputs[0].sighash_type.is_none());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn undeclared_rune_rare_sat_and_unknown_protection_never_borrow_sale_authority() {
    for kind in 0..3 {
        let (mut wallet, request, assets) = script_fixture(false, false);
        let mut proof = resolved(&mut wallet, &request, assets);
        let outpoint = proof.capture.psbts[0].unsigned_tx.input[0].previous_output;
        if kind == 0 {
            proof
                .assets
                .outpoint_runes
                .insert(outpoint, vec![("1:1".into(), 1)]);
        }
        if kind == 1 {
            proof.assets.rare_sat_outpoints.insert(
                outpoint,
                crate::ordinals::client::RareSatSummary {
                    count: 1,
                    highest_rarity: "uncommon".into(),
                    sats: vec![crate::ordinals::client::RareSatLocation {
                        number: 0,
                        offset: 0,
                        rarity: "uncommon".into(),
                    }],
                },
            );
        }
        if kind == 2 {
            proof
                .assets
                .protected_outpoints
                .insert(proof.capture.psbts[0].unsigned_tx.input[1].previous_output);
        }
        assert!(wallet.apply_sale_review(proof).is_err());
        assert!(wallet.sale_reviews.is_empty());
        assert!(wallet.sign_psbt_batch(&request).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn standard_sale_selection_cannot_smuggle_unapproved_script_operations() {
    for metadata in 0..3 {
        let (mut wallet, mut request, assets) = standard();
        let mut psbt = decode(&request.entries[0].psbt);
        if metadata == 0 {
            psbt.inputs[0].tap_merkle_root = Some(bitcoin::TapNodeHash::from_byte_array([3; 32]));
        }
        if metadata == 1 {
            let (_, custom, _) = script_fixture(false, true);
            let custom = decode(&custom.entries[0].psbt);
            psbt.inputs[0].tap_scripts = custom.inputs[0].tap_scripts.clone();
            psbt.inputs[0].tap_key_origins = custom.inputs[0].tap_key_origins.clone();
        }
        if metadata == 2 {
            psbt.inputs[0].witness_script = Some(ScriptBuf::from_bytes(vec![0x51]));
        }
        request.entries[0].psbt = encode(&psbt);
        let proof = resolved(&mut wallet, &request, assets);
        assert!(
            wallet.apply_sale_review(proof).is_err(),
            "metadata variant {metadata}"
        );
        assert!(wallet.sale_reviews.is_empty());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn overlapping_backend_resolutions_retain_only_one_completed_sale_authority() {
    let (mut wallet, request, assets) = script_fixture(false, false);
    let first = resolved(&mut wallet, &request, assets.clone());
    let mut second_request = request.clone();
    second_request.entries[0].caption = Some("Second explicit review".into());
    let second = resolved(&mut wallet, &second_request, assets);
    wallet.apply_sale_review(first).unwrap();
    wallet.preflight_psbt_batch(&request).unwrap();
    wallet.apply_sale_review(second).unwrap();
    assert_eq!(wallet.sale_reviews.len(), 1);
    assert!(wallet.preflight_psbt_batch(&request).is_err());
    wallet.preflight_psbt_batch(&second_request).unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fixed_index_profile_cannot_sign_a_sibling_index_custom_script() {
    let (_, mut request, assets) = script_fixture(false, false);
    let mut wallet = crate::builder::WalletBuilder::from_seed(
        bitcoin::Network::Regtest,
        crate::builder::Seed64::from_array([42; 64]),
    )
    .with_scheme(AddressScheme::Unified)
    .with_derivation_mode(crate::builder::DerivationMode::Index)
    .with_account_index(3)
    .build()
    .unwrap();
    ready_utxos(&mut wallet);
    let mut psbt = decode(&request.entries[0].psbt);
    psbt.unsigned_tx.output[1].script_pubkey = wallet.peek_taproot_address(0).script_pubkey();
    request.entries[0].psbt = encode(&psbt);
    let proof = resolved(&mut wallet, &request, assets);
    assert!(
        wallet.apply_sale_review(proof).is_err(),
        "the fixed index must not authorize sibling index keys"
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fixed_index_custom_script_signing_stays_within_public_descriptors() {
    for index in [3, 1001] {
        for origins in [false, true] {
            let (mut wallet, mut request, assets) =
                script_fixture_profile(false, origins, true, Some(index));
            authorize(&mut wallet, &mut request, assets);
            let result = wallet.sign_psbt_batch(&request).unwrap();
            let signed = decode(&result[0].psbt);
            assert_eq!(signed.inputs[0].tap_script_sigs.len(), 2);
            for op in &wallet.preflight_psbt_batch_plan(&request).unwrap().entries[0].operations {
                assert!(op.derivation_path.ends_with(&format!("/0/{index}")));
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fixed_index_custom_script_refuses_sibling_origin_and_explicit_path() {
    for origins in [false, true] {
        let (mut wallet, mut request, assets) =
            script_fixture_profile(false, origins, true, Some(3));
        if origins {
            let mut psbt = decode(&request.entries[0].psbt);
            for (_, path) in psbt.inputs[0]
                .tap_key_origins
                .values_mut()
                .map(|(_, origin)| origin)
            {
                *path = "m/86'/1'/0'/0/4".parse().unwrap();
            }
            request.entries[0].psbt = encode(&psbt);
        } else {
            request.entries[0]
                .sale
                .as_mut()
                .unwrap()
                .script_operations
                .as_mut()
                .unwrap()[0]
                .derivation_path = Some("m/86'/1'/0'/0/4".into());
        }
        let proof = resolved(&mut wallet, &request, assets);
        assert!(wallet.apply_sale_review(proof).is_err());
        assert!(wallet.sale_reviews.is_empty());
        assert!(wallet.sign_psbt_batch(&request).is_err());
    }
}

fn conditional_sale(
    expression: &str,
    modes: &[u8],
    finalize: bool,
) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    use bdk_wallet::miniscript::{Miniscript, Tap};
    let (wallet, mut req, mut assets) = script_fixture(false, false);
    let keys: Vec<_> = (0..3)
        .map(|i| XOnlyPublicKey::from_str(&wallet.get_taproot_public_key(i).unwrap()).unwrap())
        .collect();
    let mut text = expression.to_string();
    for (i, key) in keys.iter().enumerate() {
        text = text.replace(&format!("K{i}"), &key.to_string());
    }
    let expression: Miniscript<XOnlyPublicKey, Tap> = text.parse().unwrap();
    let script = expression.encode();
    let tree = TaprootBuilder::new()
        .add_leaf(0, script.clone())
        .unwrap()
        .finalize(&Secp256k1::new(), keys[0])
        .unwrap();
    let leaf = TapLeafHash::from_script(&script, LeafVersion::TapScript);
    let mut p = decode(&req.entries[0].psbt);
    let mut previous = p.inputs[0].non_witness_utxo.take().unwrap();
    previous.output[0].script_pubkey = ScriptBuf::new_p2tr_tweaked(tree.output_key());
    let outpoint = OutPoint::new(previous.compute_txid(), 0);
    p.unsigned_tx.input[0].previous_output = outpoint;
    p.inputs[0].witness_utxo = Some(previous.output[0].clone());
    p.inputs[0].non_witness_utxo = Some(previous);
    p.inputs[0].tap_merkle_root = tree.merkle_root();
    p.inputs[0].tap_scripts.clear();
    p.inputs[0].tap_scripts.insert(
        tree.control_block(&(script.clone(), LeafVersion::TapScript))
            .unwrap(),
        (script, LeafVersion::TapScript),
    );
    for a in &mut assets {
        a.satpoint.outpoint = outpoint;
    }
    req.entries[0].psbt = encode(&p);
    req.entries[0].options.finalize = finalize;
    req.entries[0].sale.as_mut().unwrap().script_operations = Some(
        modes
            .iter()
            .enumerate()
            .map(|(i, mode)| SaleScriptOperationV1 {
                input_index: 0,
                public_key: keys[i].to_string(),
                leaf_hash: leaf.to_string(),
                key_form: "raw".into(),
                sighash: *mode,
                derivation_path: None,
            })
            .collect(),
    );
    (wallet, req, assets)
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn threshold_requests_preserve_partial_success_and_require_complete_finalization() {
    for (modes, finalize, ok) in [
        (vec![1], false, true),
        (vec![1], true, false),
        (vec![1, 1], true, true),
        (vec![0, 1], false, true),
        (vec![1, 0x83], false, false),
    ] {
        let (mut wallet, mut req, assets) =
            conditional_sale("multi_a(2,K0,K1,K2)", &modes, finalize);
        let proof = resolved(&mut wallet, &req, assets);
        let review = wallet.apply_sale_review(proof);
        assert_eq!(review.is_ok(), ok);
        if !ok {
            continue;
        }
        assert_eq!(
            review.unwrap().entries[0].action.script_conditions[0].conditions,
            vec!["threshold:2-of-3"]
        );
        req.review = Some(
            wallet
                .preflight_psbt_batch_plan(&req)
                .unwrap()
                .review_binding(),
        );
        let results = wallet.sign_psbt_batch(&req).unwrap();
        let signed = decode(&results[0].psbt);
        assert_eq!(signed.inputs[0].tap_script_sigs.len(), modes.len());
        assert_eq!(signed.inputs[0].final_script_witness.is_some(), finalize);
        for op in req.entries[0]
            .sale
            .as_ref()
            .unwrap()
            .script_operations
            .as_ref()
            .unwrap()
        {
            independent_verify(&signed, op);
        }
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn qualified_single_and_acp_modes_are_bound_by_indispensable_all_operations() {
    for partial in [3, 0x81, 0x83] {
        let (mut wallet, mut req, assets) =
            conditional_sale("and_v(v:pk(K0),multi_a(1,K1,K2))", &[1, partial], true);
        authorize(&mut wallet, &mut req, assets);
        let result = wallet.sign_psbt_batch(&req).unwrap();
        let signed = decode(&result[0].psbt);
        for op in req.entries[0]
            .sale
            .as_ref()
            .unwrap()
            .script_operations
            .as_ref()
            .unwrap()
        {
            independent_verify(&signed, op);
        }
        let mut mutated = signed.clone();
        mutated.unsigned_tx.output[0].value = Amount::from_sat(19_999);
        let op = &req.entries[0]
            .sale
            .as_ref()
            .unwrap()
            .script_operations
            .as_ref()
            .unwrap()[0];
        let leaf = SaleLeaf::resolve(
            &{
                let mut p = mutated.clone();
                p.inputs[0].final_script_witness = None;
                p
            },
            0,
            op.leaf_hash.parse().unwrap(),
        )
        .unwrap();
        assert!(leaf
            .verify_signature(
                &mutated,
                0,
                op.public_key.parse().unwrap(),
                signed.inputs[0]
                    .tap_script_sigs
                    .values()
                    .find(|s| s.sighash_type == TapSighashType::All)
                    .unwrap()
            )
            .is_err());
    }
}
fn extended_package() -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    use crate::sale_package::PackageDeclarationV1;
    let (wallet, mut req, assets) = package();
    let parent = decode(&req.entries[0].psbt);
    let mut middle = decode(&req.entries[1].psbt);
    middle.unsigned_tx.output[0] = parent.unsigned_tx.output[0].clone();
    let mut middle_entry = req.entries[1].clone();
    middle_entry.id = "middle".into();
    middle_entry.psbt = encode(&middle);
    middle_entry.sale.as_mut().unwrap().action = "move-into-sale-script".into();
    middle_entry.sale.as_mut().unwrap().payout = None;
    for entry in req.entries.iter_mut().skip(1) {
        let mut child = decode(&entry.psbt);
        child.unsigned_tx.input[0].previous_output =
            OutPoint::new(middle.unsigned_tx.compute_txid(), 0);
        child.inputs[0].non_witness_utxo = Some(middle.unsigned_tx.clone());
        child.inputs[0].witness_utxo = Some(middle.unsigned_tx.output[0].clone());
        if entry.id == "sale" {
            let mut foreign = child.inputs[1].non_witness_utxo.take().unwrap();
            foreign.input[0].previous_output.vout += 30;
            child.unsigned_tx.input[1].previous_output = OutPoint::new(foreign.compute_txid(), 0);
            child.inputs[1].witness_utxo = Some(foreign.output[0].clone());
            child.inputs[1].non_witness_utxo = Some(foreign);
        }
        entry.psbt = encode(&child);
    }
    req.entries.insert(1, middle_entry);
    for (i, e) in req.entries.iter_mut().enumerate() {
        let s = e.sale.as_mut().unwrap();
        s.parent_entry_id = None;
        s.package = Some(PackageDeclarationV1 {
            parents: match i {
                0 => vec![],
                1 => vec!["parent".into()],
                _ => vec!["middle".into()],
            },
            alternatives: match i {
                2 => vec!["recovery".into()],
                3 => vec!["sale".into()],
                _ => vec![],
            },
        });
    }
    (wallet, req, assets)
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_multigeneration_package_propagates_postage_and_declared_alternatives() {
    let (mut wallet, mut req, assets) = extended_package();
    let review = authorize(&mut wallet, &mut req, assets);
    assert_eq!(review.entries.len(), 4);
    for (i, e) in review.entries.iter().enumerate() {
        assert_eq!(e.action.package.as_ref().unwrap().depth, [0, 1, 2, 2][i]);
        assert_eq!(
            e.action.package.as_ref().unwrap().relay_status,
            "not-established-by-signatures"
        );
        assert_eq!(e.action.inscriptions.len(), 2);
        assert_eq!(e.action.inscriptions[1].destination_offset, 7);
    }
    assert_eq!(
        review.entries[2].action.mutually_exclusive_with,
        vec!["recovery"]
    );
    let results = wallet.sign_psbt_batch(&req).unwrap();
    assert_eq!(results.len(), 4);
    for (i, result) in results.iter().enumerate().skip(1) {
        for op in req.entries[i]
            .sale
            .as_ref()
            .unwrap()
            .script_operations
            .as_ref()
            .unwrap()
        {
            independent_verify(&decode(&result.psbt), op);
        }
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn package_edges_and_conflicts_come_from_bytes_not_site_labels() {
    for mutation in 0..9 {
        let (mut wallet, mut req, assets) = extended_package();
        match mutation {
            0 => {
                req.entries[2]
                    .sale
                    .as_mut()
                    .unwrap()
                    .package
                    .as_mut()
                    .unwrap()
                    .parents = vec!["parent".into()];
            }
            1 => {
                req.entries[2]
                    .sale
                    .as_mut()
                    .unwrap()
                    .package
                    .as_mut()
                    .unwrap()
                    .alternatives
                    .clear();
            }
            2 => {
                req.entries[2]
                    .sale
                    .as_mut()
                    .unwrap()
                    .package
                    .as_mut()
                    .unwrap()
                    .parents
                    .push("middle".into());
            }
            3 => {
                req.entries.swap(0, 1);
            }
            4 => {
                req.entries[1].sale.as_mut().unwrap().parent_entry_id = Some("parent".into());
            }
            5 => {
                req.entries[2].sale.as_mut().unwrap().package = None;
            }
            6 => {
                req.entries[3].psbt = req.entries[2].psbt.clone();
            }
            7 => {
                let mut p = decode(&req.entries[2].psbt);
                p.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(19_999);
                req.entries[2].psbt = encode(&p);
            }
            _ => {
                req.entries[1]
                    .sale
                    .as_mut()
                    .unwrap()
                    .package
                    .as_mut()
                    .unwrap()
                    .alternatives
                    .push("sale".into());
            }
        }
        if wallet.capture_sale_review(&req).is_err() {
            continue;
        }
        let proof = resolved(&mut wallet, &req, assets);
        assert!(
            wallet.apply_sale_review(proof).is_err(),
            "mutation {mutation}"
        );
    }
}

fn offer_package(counter: bool) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    offer_package_with_recovery(counter, None)
}
fn offer_package_with_recovery(
    counter: bool,
    custom_recovery: Option<&str>,
) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    offer_package_funded_by(
        setup(AddressScheme::Unified),
        counter,
        custom_recovery,
        FundingLink::Unsigned,
    )
}
/// Which form of the funding transaction its children spend.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FundingLink {
    /// The unsigned transaction, scriptSigs empty.
    Unsigned,
    /// The transaction as broadcast: each nested `SegWit` input's scriptSig
    /// pushes its redeem script.
    Broadcast,
}
/// The funding transaction as `link` names it: for `Broadcast`, each input
/// with a declared redeem script gets the scriptSig the wallet will sign.
fn funding_tx(funding: &Psbt, link: FundingLink) -> Transaction {
    let mut tx = funding.unsigned_tx.clone();
    if link == FundingLink::Broadcast {
        for (txin, input) in tx.input.iter_mut().zip(&funding.inputs) {
            if let Some(redeem) = &input.redeem_script {
                let push = bitcoin::script::PushBytesBuf::try_from(redeem.to_bytes()).unwrap();
                txin.script_sig = bitcoin::script::Builder::new()
                    .push_slice(push)
                    .into_script();
            }
        }
    }
    tx
}
fn offer_package_funded_by(
    (mut wallet, p, foreign): (ZincWallet, Psbt, Transaction),
    counter: bool,
    custom_recovery: Option<&str>,
    link: FundingLink,
) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    use crate::generic_offer::OfferDeclarationV1;
    use crate::sale_package::PackageDeclarationV1;
    use bdk_wallet::miniscript::{Miniscript, Tap};
    ready_utxos(&mut wallet);
    let keys: Vec<_> = (0..3)
        .map(|i| XOnlyPublicKey::from_str(&wallet.get_taproot_public_key(i).unwrap()).unwrap())
        .collect();
    let expiry = wallet.chain_tip_height() + 3;
    let accept_script = format!("multi_a(2,{},{},{})", keys[0], keys[1], keys[2])
        .parse::<Miniscript<XOnlyPublicKey, Tap>>()
        .unwrap()
        .encode();
    let recovery_text = custom_recovery.map_or_else(
        || format!("and_v(v:after({expiry}),pk({}))", keys[2]),
        |s| {
            s.replace("EXPIRY", &expiry.to_string())
                .replace("K0", &keys[0].to_string())
                .replace("K2", &keys[2].to_string())
        },
    );
    let recovery_script = recovery_text
        .parse::<Miniscript<XOnlyPublicKey, Tap>>()
        .unwrap()
        .encode();
    let tree = TaprootBuilder::new()
        .add_leaf(1, accept_script.clone())
        .unwrap()
        .add_leaf(1, recovery_script.clone())
        .unwrap()
        .finalize(&Secp256k1::new(), keys[0])
        .unwrap();
    let mut funding = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![p.unsigned_tx.input[1].clone()],
        output: vec![TxOut {
            value: Amount::from_sat(19_000),
            script_pubkey: ScriptBuf::new_p2tr_tweaked(tree.output_key()),
        }],
    })
    .unwrap();
    funding.inputs[0] = p.inputs[1].clone();
    let funding_tx = funding_tx(&funding, link);
    let outpoint = OutPoint::new(funding_tx.compute_txid(), 0);
    let mut acceptance = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint::new(foreign.compute_txid(), 0),
                ..Default::default()
            },
            TxIn {
                previous_output: outpoint,
                ..Default::default()
            },
        ],
        output: vec![
            TxOut {
                value: Amount::from_sat(20_000),
                script_pubkey: wallet.peek_taproot_address(4).script_pubkey(),
            },
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: foreign.output[0].script_pubkey.clone(),
            },
            TxOut {
                value: Amount::from_sat(8_000),
                script_pubkey: wallet.peek_taproot_address(5).script_pubkey(),
            },
        ],
    })
    .unwrap();
    acceptance.inputs[0].non_witness_utxo = Some(foreign.clone());
    acceptance.inputs[0].witness_utxo = Some(foreign.output[0].clone());
    let mut recovery = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::from_consensus(expiry),
        input: vec![TxIn {
            previous_output: outpoint,
            sequence: bitcoin::Sequence::ENABLE_LOCKTIME_NO_RBF,
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(18_000),
            script_pubkey: wallet.peek_taproot_address(6).script_pubkey(),
        }],
    })
    .unwrap();
    for (tx, k) in [(&mut acceptance, 1), (&mut recovery, 0)] {
        tx.inputs[k].non_witness_utxo = Some(funding_tx.clone());
        tx.inputs[k].witness_utxo = Some(funding_tx.output[0].clone());
        tx.inputs[k].tap_internal_key = Some(keys[0]);
        tx.inputs[k].tap_merkle_root = tree.merkle_root();
        for script in [&accept_script, &recovery_script] {
            tx.inputs[k].tap_scripts.insert(
                tree.control_block(&(script.clone(), LeafVersion::TapScript))
                    .unwrap(),
                (script.clone(), LeafVersion::TapScript),
            );
        }
    }
    let assets = vec![asset(8, OutPoint::new(foreign.compute_txid(), 0), 7)];
    let ids = assets.iter().map(|a| a.id.clone()).collect::<Vec<_>>();
    let terms = OfferDeclarationV1 {
        funding_outpoint: outpoint.to_string(),
        funding_sats: 19_000,
        inscription_ids: ids.clone(),
        consideration_sats: 10_000,
        payment_script: foreign.output[0].script_pubkey.to_hex_string(),
        payment_output_index: 1,
        approval_expires_at_height: expiry,
        acceptance_entry_id: "accept".into(),
        recovery_entry_id: "refund".into(),
        counter_to_entry_id: None,
    };
    let operation = |k: usize, leaf: &ScriptBuf, index: usize| SaleScriptOperationV1 {
        input_index: index,
        public_key: keys[k].to_string(),
        leaf_hash: TapLeafHash::from_script(leaf, LeafVersion::TapScript).to_string(),
        key_form: "raw".into(),
        sighash: 1,
        derivation_path: None,
    };
    let mut entries = Vec::new();
    for (id, action, tx, indices, script_ops, assets, max) in [
        ("fund", "fund-offer", &funding, vec![0], None, vec![], 1000),
        (
            "accept",
            "accept-offer",
            &acceptance,
            vec![1],
            Some(vec![
                operation(0, &accept_script, 1),
                operation(1, &accept_script, 1),
            ]),
            ids,
            11_000,
        ),
        (
            "refund",
            "recover-funds",
            &recovery,
            vec![0],
            Some(vec![operation(2, &recovery_script, 0)]),
            vec![],
            1000,
        ),
    ] {
        let mut declaration = declaration(assets);
        declaration.action = action.into();
        declaration.payout = None;
        declaration.max_cardinal_contribution_sats = max;
        declaration.script_operations = script_ops;
        declaration.offer = Some(terms.clone());
        declaration.package = Some(PackageDeclarationV1 {
            parents: if id == "fund" {
                vec![]
            } else {
                vec!["fund".into()]
            },
            alternatives: if id == "fund" {
                vec![]
            } else {
                vec![if id == "accept" { "refund" } else { "accept" }.into()]
            },
        });
        let mut e = entry(id, tx, declaration);
        e.options.sign_inputs = Some(indices);
        e.options.finalize = true;
        entries.push(e);
    }
    if counter {
        let mut e = entries[1].clone();
        e.id = "counter".into();
        let mut tx = decode(&e.psbt);
        tx.unsigned_tx.output[1].value = Amount::from_sat(11_000);
        tx.unsigned_tx.output[2].value = Amount::from_sat(7_000);
        e.psbt = encode(&tx);
        let s = e.sale.as_mut().unwrap();
        s.action = "authorize-counter".into();
        s.max_cardinal_contribution_sats = 12_000;
        let t = s.offer.as_mut().unwrap();
        t.acceptance_entry_id = "counter".into();
        t.counter_to_entry_id = Some("accept".into());
        t.consideration_sats = 11_000;
        s.package.as_mut().unwrap().alternatives = vec!["accept".into(), "refund".into()];
        for existing in entries.iter_mut().skip(1) {
            existing
                .sale
                .as_mut()
                .unwrap()
                .package
                .as_mut()
                .unwrap()
                .alternatives
                .push("counter".into());
        }
        entries.push(e);
    }
    (
        wallet,
        PsbtBatchRequestV1 {
            version: 1,
            entries,
            review: None,
        },
        assets,
    )
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn verified_funding_acceptance_counter_and_script_enforced_refund_use_exact_terms() {
    for counter in [false, true] {
        let (mut wallet, mut req, assets) = offer_package(counter);
        let review = authorize(&mut wallet, &mut req, assets);
        assert_eq!(review.entries[0].action.cardinal_contribution_sats, 1000);
        assert_eq!(review.entries[1].action.cardinal_contribution_sats, 11_000);
        assert_eq!(review.entries[2].action.cardinal_contribution_sats, 1000);
        assert_eq!(
            review.entries[1]
                .action
                .offer
                .as_ref()
                .unwrap()
                .consideration_sats,
            10_000
        );
        assert_eq!(
            review.entries[2]
                .action
                .offer
                .as_ref()
                .unwrap()
                .payment_address,
            None
        );
        assert_eq!(
            review.entries[1].action.inscriptions[0].destination_offset,
            7
        );
        if counter {
            assert_eq!(
                review.entries[3]
                    .action
                    .offer
                    .as_ref()
                    .unwrap()
                    .counter_to_entry_id
                    .as_deref(),
                Some("accept")
            );
        }
        let results = wallet.sign_psbt_batch(&req).unwrap();
        assert_eq!(results.len(), if counter { 4 } else { 3 });
        for (i, result) in results.iter().enumerate().skip(1) {
            for op in req.entries[i]
                .sale
                .as_ref()
                .unwrap()
                .script_operations
                .as_ref()
                .unwrap()
            {
                independent_verify(&decode(&result.psbt), op);
            }
        }
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn offer_claims_wrong_terms_missing_recovery_expiry_and_mutability_are_refused() {
    for mutation in 0..13 {
        let (mut wallet, mut req, assets) = offer_package(true);
        match mutation {
            0 => {
                req.entries[0]
                    .sale
                    .as_mut()
                    .unwrap()
                    .offer
                    .as_mut()
                    .unwrap()
                    .funding_sats += 1;
            }
            1 => {
                req.entries[1]
                    .sale
                    .as_mut()
                    .unwrap()
                    .offer
                    .as_mut()
                    .unwrap()
                    .consideration_sats += 1;
            }
            2 => {
                req.entries[1]
                    .sale
                    .as_mut()
                    .unwrap()
                    .offer
                    .as_mut()
                    .unwrap()
                    .payment_output_index = 0;
            }
            3 => req.entries[1]
                .sale
                .as_mut()
                .unwrap()
                .inscription_ids
                .clear(),
            4 => {
                req.entries[1]
                    .sale
                    .as_mut()
                    .unwrap()
                    .offer
                    .as_mut()
                    .unwrap()
                    .approval_expires_at_height = wallet.chain_tip_height();
            }
            5 => {
                req.entries[1]
                    .sale
                    .as_mut()
                    .unwrap()
                    .offer
                    .as_mut()
                    .unwrap()
                    .recovery_entry_id = "absent".into();
            }
            6 => {
                let mut p = decode(&req.entries[2].psbt);
                p.unsigned_tx.lock_time = bitcoin::absolute::LockTime::ZERO;
                req.entries[2].psbt = encode(&p);
            }
            7 => {
                let mut p = decode(&req.entries[2].psbt);
                p.unsigned_tx.output[0].script_pubkey =
                    decode(&req.entries[1].psbt).unsigned_tx.output[1]
                        .script_pubkey
                        .clone();
                req.entries[2].psbt = encode(&p);
            }
            8 => {
                req.entries[3]
                    .sale
                    .as_mut()
                    .unwrap()
                    .offer
                    .as_mut()
                    .unwrap()
                    .counter_to_entry_id = None;
            }
            9 => {
                req.entries[3]
                    .sale
                    .as_mut()
                    .unwrap()
                    .offer
                    .as_mut()
                    .unwrap()
                    .consideration_sats = 10_000;
            }
            10 => {
                req.entries[1]
                    .sale
                    .as_mut()
                    .unwrap()
                    .script_operations
                    .as_mut()
                    .unwrap()[1]
                    .sighash = 0x83;
            }
            11 => req.entries[0].sale.as_mut().unwrap().offer = None,
            _ => {
                let mut p = decode(&req.entries[1].psbt);
                p.unsigned_tx.output[0].value = Amount::from_sat(19_999);
                p.unsigned_tx.output[2].value = Amount::from_sat(8_001);
                req.entries[1].psbt = encode(&p);
            }
        }
        if wallet.capture_sale_review(&req).is_err() {
            continue;
        }
        let proof = resolved(&mut wallet, &req, assets);
        assert!(
            wallet.apply_sale_review(proof).is_err(),
            "mutation {mutation}"
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn later_observed_chain_height_cannot_revive_expired_offer_approval() {
    let (mut wallet, mut req, assets) = offer_package(false);
    let mut proof = resolved(&mut wallet, &req, assets.clone());
    proof.resolved_height = req.entries[0]
        .sale
        .as_ref()
        .unwrap()
        .offer
        .as_ref()
        .unwrap()
        .approval_expires_at_height;
    assert!(wallet.apply_sale_review(proof).is_err());
    authorize(&mut wallet, &mut req, assets);
    wallet
        .sale_reviews
        .values_mut()
        .next()
        .unwrap()
        .resolved_height = req.entries[0]
        .sale
        .as_ref()
        .unwrap()
        .offer
        .as_ref()
        .unwrap()
        .approval_expires_at_height;
    assert!(wallet.sign_psbt_batch(&req).is_err());
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn hidden_funding_branches_never_establish_recoverable_offer_control() {
    let (mut wallet, mut req, assets) = offer_package(false);
    for entry in req.entries.iter_mut().skip(1) {
        let mut psbt = decode(&entry.psbt);
        let k = usize::from(entry.id == "accept");
        let hash = entry
            .sale
            .as_ref()
            .unwrap()
            .script_operations
            .as_ref()
            .unwrap()[0]
            .leaf_hash
            .clone();
        psbt.inputs[k].tap_scripts.retain(|_, (script, version)| {
            TapLeafHash::from_script(script, *version).to_string() == hash
        });
        entry.psbt = encode(&psbt);
    }
    let proof = resolved(&mut wallet, &req, assets);
    assert!(wallet.apply_sale_review(proof).is_err());
}

fn multiple_leaf_sale() -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    use bdk_wallet::miniscript::{Miniscript, Tap};
    let (wallet, mut req, mut assets) = conditional_sale("pk(K0)", &[1], false);
    let key = XOnlyPublicKey::from_str(&wallet.get_taproot_public_key(0).unwrap()).unwrap();
    let scripts = [format!("pk({key})"), format!("and_v(v:after(1),pk({key}))")].map(|s| {
        s.parse::<Miniscript<XOnlyPublicKey, Tap>>()
            .unwrap()
            .encode()
    });
    let tree = TaprootBuilder::new()
        .add_leaf(1, scripts[0].clone())
        .unwrap()
        .add_leaf(1, scripts[1].clone())
        .unwrap()
        .finalize(&Secp256k1::new(), key)
        .unwrap();
    let mut p = decode(&req.entries[0].psbt);
    let mut prior = p.inputs[0].non_witness_utxo.take().unwrap();
    prior.output[0].script_pubkey = ScriptBuf::new_p2tr_tweaked(tree.output_key());
    let outpoint = OutPoint::new(prior.compute_txid(), 0);
    p.unsigned_tx.input[0].previous_output = outpoint;
    p.inputs[0].witness_utxo = Some(prior.output[0].clone());
    p.inputs[0].non_witness_utxo = Some(prior);
    p.inputs[0].tap_merkle_root = tree.merkle_root();
    p.inputs[0].tap_scripts.clear();
    let hashes = scripts
        .iter()
        .map(|s| TapLeafHash::from_script(s, LeafVersion::TapScript))
        .collect::<Vec<_>>();
    for script in scripts {
        p.inputs[0].tap_scripts.insert(
            tree.control_block(&(script.clone(), LeafVersion::TapScript))
                .unwrap(),
            (script, LeafVersion::TapScript),
        );
    }
    if let Ok(fp) = wallet.signer.seed_master_fingerprint() {
        p.inputs[0].tap_key_origins.insert(
            key,
            (
                hashes.clone(),
                (
                    bitcoin::bip32::Fingerprint::from(fp),
                    "m/86'/1'/0'/0/0".parse().unwrap(),
                ),
            ),
        );
    }
    req.entries[0].sale.as_mut().unwrap().script_operations = Some(
        hashes
            .iter()
            .map(|h| SaleScriptOperationV1 {
                input_index: 0,
                public_key: key.to_string(),
                leaf_hash: h.to_string(),
                key_form: "raw".into(),
                sighash: 1,
                derivation_path: None,
            })
            .collect(),
    );
    req.entries[0].psbt = encode(&p);
    for asset in &mut assets {
        asset.satpoint.outpoint = outpoint;
    }
    (wallet, req, assets)
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn distinct_leaf_operations_keep_identity_and_refuse_ambiguous_finalization_or_cross_leaf_bindings()
{
    let (mut wallet, mut req, assets) = multiple_leaf_sale();
    authorize(&mut wallet, &mut req, assets);
    let results = wallet.sign_psbt_batch(&req).unwrap();
    let signed = decode(&results[0].psbt);
    assert_eq!(signed.inputs[0].tap_script_sigs.len(), 2);
    assert!(signed.inputs[0].final_script_witness.is_none());
    for op in req.entries[0]
        .sale
        .as_ref()
        .unwrap()
        .script_operations
        .as_ref()
        .unwrap()
    {
        independent_verify(&signed, op);
    }
    for mutation in 0..3 {
        let (mut wallet, mut req, assets) = multiple_leaf_sale();
        match mutation {
            0 => req.entries[0].options.finalize = true,
            1 => {
                req.entries[0]
                    .sale
                    .as_mut()
                    .unwrap()
                    .script_operations
                    .as_mut()
                    .unwrap()[0]
                    .sighash = 0x83;
            }
            _ => {
                let op = req.entries[0]
                    .sale
                    .as_ref()
                    .unwrap()
                    .script_operations
                    .as_ref()
                    .unwrap()[0]
                    .clone();
                req.entries[0]
                    .sale
                    .as_mut()
                    .unwrap()
                    .script_operations
                    .as_mut()
                    .unwrap()
                    .push(op);
            }
        }
        if wallet.capture_sale_review(&req).is_err() {
            continue;
        }
        let proof = resolved(&mut wallet, &req, assets);
        assert!(wallet.apply_sale_review(proof).is_err());
    }
}
fn standalone_refund() -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    let (wallet, mut request, _) = offer_package(false);
    let mut refund = request.entries.remove(2);
    let sale = refund.sale.as_mut().unwrap();
    sale.package.as_mut().unwrap().parents.clear();
    sale.package.as_mut().unwrap().alternatives.clear();
    sale.offer.as_mut().unwrap().approval_expires_at_height = wallet.chain_tip_height();
    (
        wallet,
        PsbtBatchRequestV1 {
            version: 1,
            entries: vec![refund],
            review: None,
        },
        vec![],
    )
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn refund_of_confirmed_funding_does_not_require_reviving_expired_acceptance() {
    let (mut wallet, mut req, assets) = standalone_refund();
    let review = authorize(&mut wallet, &mut req, assets);
    assert_eq!(review.entries.len(), 1);
    assert_eq!(review.entries[0].action.action, "recover-funds");
    let signed = wallet.sign_psbt_batch(&req).unwrap();
    assert!(decode(&signed[0].psbt).inputs[0]
        .final_script_witness
        .is_some());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "Explicit synthetic milestone-4 contract vector export; fresh output required"]
fn export_generic_package_contract_vectors() {
    let output = std::env::var("ZINC_GENERIC_FIXTURE_OUTPUT").expect("fresh output path required");
    let mut fixtures = vec![
        extended_package(),
        offer_package(false),
        offer_package(true),
        conditional_sale("multi_a(2,K0,K1,K2)", &[1], false),
        conditional_sale("multi_a(2,K0,K1,K2)", &[1, 1], true),
        conditional_sale("and_v(v:pk(K0),multi_a(1,K1,K2))", &[1, 3], true),
        conditional_sale("and_v(v:pk(K0),multi_a(1,K1,K2))", &[1, 0x81], true),
        multiple_leaf_sale(),
    ];
    let hash = bitcoin::hashes::sha256::Hash::hash(&[0x50; 32]);
    let (wallet, mut req, assets) = conditional_sale(
        &format!("and_v(v:sha256({hash}),and_v(v:after(123),pk(K0)))"),
        &[1],
        true,
    );
    let mut p = decode(&req.entries[0].psbt);
    p.inputs[0].sha256_preimages.insert(hash, vec![0x50; 32]);
    p.unsigned_tx.lock_time = bitcoin::absolute::LockTime::from_consensus(123);
    p.unsigned_tx.input[0].sequence = bitcoin::Sequence::ENABLE_LOCKTIME_NO_RBF;
    req.entries[0].psbt = encode(&p);
    fixtures.push((wallet, req, assets));
    let (wallet, mut req, assets) = conditional_sale("and_v(v:older(5),pk(K0))", &[1], true);
    let mut p = decode(&req.entries[0].psbt);
    p.unsigned_tx.input[0].sequence = bitcoin::Sequence(5);
    req.entries[0].psbt = encode(&p);
    fixtures.push((wallet, req, assets));
    fixtures.push(standalone_refund());
    let mut vectors = Vec::new();
    for (mut wallet, mut request, assets) in fixtures {
        let review = authorize(&mut wallet, &mut request, assets);
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        let signed = wallet.sign_psbt_batch(&request).unwrap();
        let analyses = review
            .entries
            .iter()
            .map(|e| {
                let mut a = serde_json::to_value(&e.analysis).unwrap();
                a["action_semantics"] = serde_json::to_value(&e.action).unwrap();
                a
            })
            .collect::<Vec<_>>();
        vectors.push(
            serde_json::json!({"request":request,"analyses":analyses,"plan":plan,"signed":signed}),
        );
    }
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .unwrap();
    file.write_all(serde_json::to_string_pretty(&vectors).unwrap().as_bytes())
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn offer_refund_must_be_satisfiable_even_when_not_requesting_finalization() {
    let hash = bitcoin::hashes::sha256::Hash::hash(&[0x41; 32]);
    for condition in [
        format!("and_v(v:after(EXPIRY),and_v(v:sha256({hash}),pk(K2)))"),
        "and_v(v:after(EXPIRY),multi_a(2,K0,K2))".into(),
    ] {
        let (mut wallet, mut req, assets) = offer_package_with_recovery(false, Some(&condition));
        req.entries[2].options.finalize = false;
        let proof = resolved(&mut wallet, &req, assets);
        assert!(wallet.apply_sale_review(proof).is_err());
    }
    let (mut wallet, mut req, assets) = offer_package(false);
    req.entries[2].options.finalize = false;
    authorize(&mut wallet, &mut req, assets);
    let results = wallet.sign_psbt_batch(&req).unwrap();
    assert!(decode(&results[2].psbt).inputs[0]
        .final_script_witness
        .is_none());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn external_sale_review_preserves_qualified_key_forms_and_never_uses_hot_signers() {
    for (custom, tweaked, origins) in [
        (false, false, false),
        (true, false, false),
        (true, false, true),
        (true, true, false),
        (true, true, true),
    ] {
        let (mut wallet, mut req, assets) = if custom {
            script_fixture(tweaked, origins)
        } else {
            standard()
        };
        assert!(wallet.capture_external_sale_review(&req).is_err());
        crate::review_authority::use_hardware_profile(&mut wallet);
        assert!(wallet.capture_sale_review(&req).is_err());
        let original = req.entries[0].psbt.clone();
        let proof = resolved_for_signer(&mut wallet, &req, assets, true);
        let review = wallet.apply_sale_review(proof).unwrap();
        assert_eq!(review.entries[0].action.payout_sats, 19_000);
        let plan = wallet.preflight_external_psbt_batch_plan(&req).unwrap();
        assert_eq!(plan.entries[0].operations.len(), if custom { 2 } else { 1 });
        if custom {
            assert!(plan.entries[0]
                .operations
                .iter()
                .all(|op| op.kind == "p2tr-script-path" && op.leaf_hash.is_some()));
        }
        req.review = Some(plan.review_binding());
        wallet.preflight_external_psbt_batch_plan(&req).unwrap();
        assert!(wallet.sign_psbt_batch(&req).is_err());
        assert!(wallet.preflight_psbt_batch_plan(&req).is_err());
        assert_eq!(req.entries[0].psbt, original);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn external_sale_review_requires_current_exact_public_profile_at_apply_and_use() {
    for case in 0..7 {
        for after_apply in [false, true] {
            let (mut wallet, req, assets) = script_fixture_keys(false, false, true);
            crate::review_authority::use_hardware_profile(&mut wallet);
            let proof = resolved_for_signer(&mut wallet, &req, assets, true);
            let mutate = |wallet: &mut ZincWallet| match case {
                0 => wallet.account_index += 1,
                1 => wallet.derivation_mode = crate::DerivationMode::Index,
                2 => {
                    assert!(
                        wallet
                            .signer
                            .mutate_hardware_fingerprint_for_test(|fingerprint| fingerprint[0] ^= 1),
                        "hardware fixture"
                    );
                }
                3 => wallet.payment_wallet = None,
                4 => wallet.asset_data_generation += 1,
                5 => wallet.ordinals_observed_at_unix = Some(0),
                6 => wallet
                    .signer
                    .set_kind_for_test(WalletKind::WatchAddress(wallet.peek_taproot_address(0))),
                _ => unreachable!(),
            };
            if after_apply {
                wallet.apply_sale_review(proof).unwrap();
                mutate(&mut wallet);
                assert!(wallet.get_sale_review(&req).is_err(), "case {case}");
            } else {
                mutate(&mut wallet);
                assert!(
                    matches!(wallet.apply_sale_review(proof), Err(e) if e == "sale.stale_review"),
                    "case {case}"
                );
                assert!(wallet.sale_reviews.is_empty());
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn software_sale_capture_cannot_be_applied_after_becoming_hardware() {
    let (mut wallet, req, assets) = script_fixture(true, false);
    let proof = resolved(&mut wallet, &req, assets);
    crate::review_authority::use_hardware_profile(&mut wallet);
    assert!(matches!(wallet.apply_sale_review(proof), Err(e) if e == "sale.stale_review"));
    assert!(wallet.sale_reviews.is_empty());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn external_sale_review_keeps_price_and_whole_postage_guards() {
    for case in 0..3 {
        let (mut wallet, mut req, assets) = standard();
        crate::review_authority::use_hardware_profile(&mut wallet);
        let mut psbt = decode(&req.entries[0].psbt);
        match case {
            0 => {
                req.entries[0]
                    .sale
                    .as_mut()
                    .unwrap()
                    .payout
                    .as_mut()
                    .unwrap()
                    .amount_sats += 1;
            }
            1 => {
                psbt.unsigned_tx.output[0].value = Amount::from_sat(19_999);
                req.entries[0].psbt = encode(&psbt);
            }
            2 => req.entries[0]
                .sale
                .as_mut()
                .unwrap()
                .inscription_ids
                .pop()
                .map(|_| ())
                .unwrap(),
            _ => unreachable!(),
        }
        let proof = resolved_for_signer(&mut wallet, &req, assets, true);
        assert!(wallet.apply_sale_review(proof).is_err(), "case {case}");
        assert!(wallet.sale_reviews.is_empty());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn external_package_review_retains_dependencies_offers_and_refund_semantics() {
    type Fixture = fn() -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>);
    let fixtures: [Fixture; 5] = [
        package,
        extended_package,
        || offer_package(false),
        || offer_package(true),
        standalone_refund,
    ];
    for fixture in fixtures {
        let (mut wallet, mut req, assets) = fixture();
        let originals: Vec<_> = req.entries.iter().map(|entry| entry.psbt.clone()).collect();
        crate::review_authority::use_hardware_profile(&mut wallet);
        let proof = resolved_for_signer(&mut wallet, &req, assets, true);
        let review = wallet.apply_sale_review(proof).unwrap();
        let plan = wallet.preflight_external_psbt_batch_plan(&req).unwrap();
        assert_eq!(plan.entries.len(), req.entries.len());
        assert_eq!(review.entries.len(), req.entries.len());
        for ((entry, planned), reviewed) in
            req.entries.iter().zip(&plan.entries).zip(&review.entries)
        {
            assert_eq!(planned.id, entry.id);
            assert_eq!(planned.finalize, entry.options.finalize);
            assert!(!planned.operations.is_empty());
            assert_eq!(reviewed.action.action, entry.sale.as_ref().unwrap().action);
            assert_eq!(
                reviewed.action.parent_entry_id,
                entry.sale.as_ref().unwrap().parent_entry_id
            );
        }
        req.review = Some(plan.review_binding());
        wallet.preflight_external_psbt_batch_plan(&req).unwrap();
        assert!(wallet.sign_psbt_batch(&req).is_err());
        assert_eq!(
            req.entries
                .iter()
                .map(|entry| entry.psbt.clone())
                .collect::<Vec<_>>(),
            originals
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn external_standard_batch_producer_cannot_borrow_reviewed_sale_policy() {
    for (custom, tweaked) in [(false, false), (true, false), (true, true)] {
        let (mut wallet, mut req, assets) = if custom {
            script_fixture(tweaked, false)
        } else {
            standard()
        };
        crate::review_authority::use_hardware_profile(&mut wallet);
        let proof = resolved_for_signer(&mut wallet, &req, assets, true);
        wallet.apply_sale_review(proof).unwrap();
        req.review = Some(
            wallet
                .preflight_external_psbt_batch_plan(&req)
                .unwrap()
                .review_binding(),
        );
        let result = wallet.prepare_external_psbt_batch_signing_request(
            &req,
            &crate::external_signing::ExternalSignerCapabilitiesV2::deny_all(
                "unqualified-sale-device",
            ),
        );
        assert!(
            matches!(result,Err(crate::external_batch::PrepareExternalPsbtBatchErrorV1::EntryRejected{reason,..})if matches!(reason.as_ref(),crate::external_signing::PrepareExternalSigningErrorV2::RequirementsInvalid{message} if message=="signing.external_sale_policy_unqualified"))
        );
        assert!(wallet.sign_psbt_batch(&req).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn typed_sale_original_suffix_caution_survives_cached_review_and_final_plan() {
    use base64::Engine;
    let (mut wallet, mut request, assets) = standard();
    for entry in &mut request.entries {
        let mut bytes = base64::engine::general_purpose::STANDARD
            .decode(&entry.psbt)
            .unwrap();
        bytes.push(0);
        entry.psbt = base64::engine::general_purpose::STANDARD.encode(bytes);
    }
    let review = authorize(&mut wallet, &mut request, assets);
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    for (entry, analysis) in plan.entries.iter().zip(review.entries) {
        assert_eq!(entry.review_facts.findings, analysis.analysis.findings);
        assert!(entry
            .review_facts
            .findings
            .iter()
            .any(|f| f.code == crate::review_facts::FindingCode::TrailingPsbtData));
        assert_ne!(
            entry.review_facts.level,
            crate::ordinals::shield::WarningLevel::Safe
        );
    }
    wallet.sign_psbt_batch(&request).unwrap();
}

fn listed(id: u8, outpoint: OutPoint, offset: u64) -> Inscription {
    Inscription {
        number: 66_000 + i64::from(id),
        content_type: Some("image/png".into()),
        ..asset(id, outpoint, offset)
    }
}

/// One seller listing: the inscription coin, the buyer's placeholder input
/// and the payout to the wallet's own Taproot address.
fn listing_fixture(
    offsets: &[u64],
) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>, OutPoint) {
    let (mut wallet, mut request, _) = standard();
    let mut psbt = decode(&request.entries[0].psbt);
    psbt.unsigned_tx.output[1].script_pubkey = wallet.peek_taproot_address(0).script_pubkey();
    // The listed coin carries the common 10,000-sat postage.
    let coin = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([77; 32]), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: psbt.inputs[0]
                .witness_utxo
                .as_ref()
                .unwrap()
                .script_pubkey
                .clone(),
        }],
    };
    let mut graph =
        bdk_wallet::chain::TxGraph::<bdk_wallet::chain::ConfirmationBlockTime>::default();
    let _ = graph.insert_tx(coin.clone());
    let _ = graph.insert_anchor(
        coin.compute_txid(),
        bdk_wallet::chain::ConfirmationBlockTime {
            block_id: bdk_wallet::chain::BlockId {
                height: 100,
                hash: bitcoin::BlockHash::all_zeros(),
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
    psbt.unsigned_tx.input[0].previous_output = OutPoint::new(coin.compute_txid(), 0);
    psbt.inputs[0].witness_utxo = Some(coin.output[0].clone());
    psbt.inputs[0].non_witness_utxo = Some(coin.clone());
    psbt.unsigned_tx.output[0].value = Amount::from_sat(10_000);
    let outpoint = psbt.unsigned_tx.input[0].previous_output;
    wallet.inscribed_utxos.insert(outpoint);
    let assets: Vec<_> = offsets
        .iter()
        .enumerate()
        .map(|(k, offset)| listed(11 + k as u8, outpoint, *offset))
        .collect();
    wallet.inscriptions = assets.clone();
    request.entries[0].psbt = encode(&psbt);
    request.entries[0].sale = Some(declaration(assets.iter().map(|a| a.id.clone()).collect()));
    (wallet, request, assets, outpoint)
}

/// Listing scenarios for the transaction-review gallery, produced by the real
/// sale review exactly as the host assembles them. Run with
/// `ZINC_REVIEW_GALLERY_LISTINGS=<fresh path> cargo test -p zinc-core --lib export_review_gallery_listings -- --ignored`.
#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "Explicit gallery export; requires a fresh output path"]
fn export_review_gallery_listings() {
    let output = std::env::var("ZINC_REVIEW_GALLERY_LISTINGS").expect("fresh output path required");
    type Case = (
        &'static str,
        &'static str,
        Vec<u64>,
        Vec<(&'static str, u128)>,
    );
    let cases: Vec<Case> = vec![
        ("list-one", "List one inscription", vec![0], vec![]),
        (
            "list-two",
            "List two inscriptions on one coin",
            vec![0, 7],
            vec![],
        ),
        // Rune listings are not sales here: see the generic gallery export.
    ];
    let mut rows = Vec::new();
    for (id, title, offsets, runes) in cases {
        let (mut wallet, mut request, assets, outpoint) = listing_fixture(&offsets);
        let runes: Vec<(String, u128)> = runes
            .iter()
            .map(|(id, amount)| (id.to_string(), *amount))
            .collect();
        let info = serde_json::json!({
            "taproot": wallet.peek_taproot_address(0).to_string(),
            "payment": wallet.peek_payment_address(0).map(|address| address.to_string()),
        });
        let site = serde_json::to_value(&request).unwrap();
        let result = (|| -> Result<serde_json::Value, String> {
            let capture = wallet.capture_sale_review(&request)?;
            let transactions = capture
                .psbts
                .iter()
                .flat_map(|p| p.inputs.iter().filter_map(|i| i.non_witness_utxo.clone()))
                .map(|tx| (tx.compute_txid(), tx))
                .collect();
            let mut resolved_assets = ResolvedAssets {
                protected_outpoints: [outpoint].into_iter().collect(),
                inscriptions: assets.clone(),
                ..Default::default()
            };
            if !runes.is_empty() {
                resolved_assets
                    .outpoint_runes
                    .insert(outpoint, runes.clone());
            }
            let review = wallet.apply_sale_review(ResolvedSaleReview {
                resolved_height: capture.context.height,
                capture,
                transactions,
                assets: resolved_assets,
                observed_at: wasm_now_secs(),
                sources_sha256: sources("https://ord.test", "https://chain.test"),
            })?;
            request.review = Some(wallet.preflight_psbt_batch_plan(&request)?.review_binding());
            let plan = wallet.preflight_psbt_batch_plan(&request)?;
            let analyses: Vec<_> = review
                .entries
                .iter()
                .map(|entry| {
                    let mut analysis = serde_json::to_value(&entry.analysis).unwrap();
                    analysis["action_semantics"] = serde_json::to_value(&entry.action).unwrap();
                    analysis
                })
                .collect();
            Ok(serde_json::json!({"request": request, "analyses": analyses, "plan": plan}))
        })();
        let mut row = match result {
            Ok(prepared) => {
                serde_json::json!({"id": id, "group": "List", "title": title, "wallet": info, "outcome": "ready", "prepared": prepared})
            }
            Err(error) => {
                serde_json::json!({"id": id, "group": "List", "title": title, "wallet": info,
                "outcome": if error.starts_with("REVIEW_BLOCKED_V1:") {"blocked"} else {"refused"}, "error": error, "request": site})
            }
        };
        row["inscriptionInfo"] = assets
            .iter()
            .map(|a| {
                (
                    a.id.clone(),
                    serde_json::json!({"number": a.number, "contentType": a.content_type}),
                )
            })
            .collect::<serde_json::Map<_, _>>()
            .into();
        eprintln!("{id}: {}", row["outcome"]);
        rows.push(row);
    }
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .unwrap();
    file.write_all(serde_json::to_string_pretty(&rows).unwrap().as_bytes())
        .unwrap();
}

/// The buyer's placeholder input is unsigned and declares no mode, yet the
/// wallet's Taproot ALL/DEFAULT signature commits to every input, prevout and
/// output: nothing the buyer does later can change what the wallet approved.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn listing_committed_by_wallet_all_signature_needs_no_buyer_binding() {
    use crate::ordinals::shield::WarningLevel;
    use crate::review_facts::{derive_review_facts, ReviewReasonCodeV1 as R, ReviewReasonV1};
    let (mut wallet, mut request, assets, _) = listing_fixture(&[0]);
    let review = authorize(&mut wallet, &mut request, assets);
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    let entry = &plan.entries[0];
    let psbt = decode(&request.entries[0].psbt);
    assert!(psbt.inputs[1].sighash_type.is_none() && psbt.inputs[1].tap_key_sig.is_none());
    assert!(entry
        .operations
        .iter()
        .all(|o| o.input_index == 0 && [0, 1].contains(&o.sighash)));
    assert_eq!(
        entry.review_facts.level,
        WarningLevel::Safe,
        "{:?}",
        entry.review_facts
    );
    assert!(!entry.review_facts.informational_only && entry.review_facts.reasons.is_empty());

    let analysis = &review.entries[0].analysis;
    let derive = |operations: &[crate::psbt_batch::ResolvedPsbtOperationV1], constrained| {
        let facts = derive_review_facts(
            &psbt,
            analysis,
            operations,
            |s| wallet.owns_output_script(s),
            constrained,
        );
        facts.validate(psbt.inputs.len()).unwrap();
        assert_eq!(facts.level == WarningLevel::Warn, !facts.reasons.is_empty());
        facts
    };
    // Without a whole-transaction wallet signature the open input is named.
    let mut partial = entry.operations.clone();
    for operation in &mut partial {
        operation.sighash = 0x83;
    }
    for constrained in [false, true] {
        let facts = derive(&partial, constrained);
        assert_eq!(facts.level, WarningLevel::Warn);
        assert!(facts
            .reasons
            .contains(&ReviewReasonV1::new(R::UnboundInput, Some(1))));
        assert_eq!(
            facts.reasons.iter().any(|r| r.code == R::PartialCommitment),
            !constrained
        );
    }
    // Outside a constrained sale the same whole-transaction signature does not
    // yet stand in for the buyer's binding.
    let facts = derive(&entry.operations, false);
    assert_eq!(facts.level, WarningLevel::Warn);
    assert!(facts
        .reasons
        .contains(&ReviewReasonV1::new(R::UnboundInput, Some(1))));
    // A non-Taproot ALL signature does not commit to other prevout amounts.
    let mut ecdsa = psbt.clone();
    ecdsa.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey =
        ScriptBuf::from_bytes([vec![0x00, 0x14], vec![9; 20]].concat());
    let facts = derive_review_facts(
        &ecdsa,
        analysis,
        &entry.operations,
        |s| wallet.owns_output_script(s),
        true,
    );
    assert!(facts
        .reasons
        .contains(&ReviewReasonV1::new(R::UnboundInput, Some(1))));
    wallet.sign_psbt_batch(&request).unwrap();
}

/// Payment and recovery declarations cannot promote a partial signature into
/// a whole-transaction authorization. Captions have no effect on this boundary.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn partial_listing_modes_without_wallet_binding_refuse_independently_of_caption() {
    for tweaked in [false, true] {
        for origins in [false, true] {
            for mode in [3, 0x81, 0x83] {
                for caption in [
                    "",
                    "Sell the exact named assets",
                    "https://unrelated.example",
                ] {
                    let (mut wallet, mut req, assets) = script_fixture(tweaked, origins);
                    req.entries[0].caption = Some(caption.into());
                    let ops = req.entries[0]
                        .sale
                        .as_mut()
                        .unwrap()
                        .script_operations
                        .as_mut()
                        .unwrap();
                    ops.truncate(1);
                    ops[0].sighash = mode;
                    let proof = resolved(&mut wallet, &req, assets);
                    assert_eq!(
                        wallet.apply_sale_review(proof).unwrap_err(),
                        "signing.commitment_insufficient"
                    );
                    assert!(wallet.preflight_psbt_batch_plan(&req).is_err());
                    assert!(wallet.sign_psbt_batch(&req).is_err());
                }
            }
        }
    }
}

fn passive_sale(
    tweaked: bool,
    origins: bool,
) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    let (wallet, mut request, assets) = script_fixture(tweaked, origins);
    let entry = &mut request.entries[0];
    let mut psbt = decode(&entry.psbt);
    psbt.unsigned_tx.input.truncate(1);
    psbt.inputs.truncate(1);
    psbt.unsigned_tx.output = vec![TxOut {
        value: Amount::from_sat(120_000),
        script_pubkey: wallet.peek_taproot_address(2).script_pubkey(),
    }];
    psbt.outputs = vec![Default::default()];
    let sale = entry.sale.as_mut().unwrap();
    sale.action = "authorize-sale".into();
    sale.miner_fee_sats = 0;
    sale.payout = Some(SalePayoutV1 {
        output_index: 0,
        amount_sats: 120_000,
    });
    sale.script_operations.as_mut().unwrap().truncate(1);
    entry.psbt = encode(&psbt);
    (wallet, request, assets)
}

#[test]
fn conditional_sale_authorizes_only_named_carrier_for_committed_owned_payment() {
    for tweaked in [false, true] {
        for origins in [false, true] {
            let (mut wallet, mut request, assets) = passive_sale(tweaked, origins);
            let review = authorize(&mut wallet, &mut request, assets);
            let action = &review.entries[0].action;
            assert_eq!(
                action.commitment_scope,
                "named-carrier-disposal-for-committed-payment"
            );
            let facts = action.conditional_sale.as_ref().unwrap();
            assert_eq!(facts.minimum_payout_sats, 120_000);
            assert_eq!(facts.carrier_sats, 20_000);
            assert_eq!(facts.minimum_proceeds_sats, 100_000);
            assert_eq!(facts.assets.len(), 2);
            assert!(facts.carrier_disposal_authorized);
            assert_eq!(facts.future_destination, "not-committed");
            let analysis = &review.entries[0].analysis;
            assert!(analysis.assets_verified);
            assert!(!analysis.sat_flow_reliable);
            assert!(analysis.inscription_destinations.is_empty());
            assert_eq!(analysis.inscriptions_burned.len(), 0);
            assert_eq!(
                analysis.warning_level,
                crate::ordinals::shield::WarningLevel::Warn
            );
            let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
            assert_eq!(
                plan.entries[0].operations[0].kind,
                "p2tr-sale-authorization"
            );
            let signed = wallet.sign_psbt_batch(&request).unwrap();
            let psbt = decode(&signed[0].psbt);
            independent_verify(
                &psbt,
                &request.entries[0]
                    .sale
                    .as_ref()
                    .unwrap()
                    .script_operations
                    .as_ref()
                    .unwrap()[0],
            );
            assert_eq!(
                psbt.unsigned_tx,
                decode(&request.entries[0].psbt).unsigned_tx
            );
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "Explicit synthetic contract export; fresh output required"]
fn export_conditional_sale_reviews() {
    let path = std::env::var("ZINC_CONDITIONAL_SALE_OUTPUT").expect("fresh output path required");
    let mut rows = Vec::new();
    for tweaked in [false, true] {
        for origins in [false, true] {
            let (mut wallet, mut request, assets) = passive_sale(tweaked, origins);
            let review = authorize(&mut wallet, &mut request, assets);
            let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
            let analyses: Vec<_> = review
                .entries
                .into_iter()
                .map(|entry| {
                    let mut value = serde_json::to_value(entry.analysis).unwrap();
                    value["action_semantics"] = serde_json::to_value(entry.action).unwrap();
                    value
                })
                .collect();
            let mut request = serde_json::to_value(request).unwrap();
            for entry in request["entries"].as_array_mut().unwrap() {
                let options = entry["options"].as_object_mut().unwrap();
                options.retain(|key, value| key != "signingAddresses" && !value.is_null());
            }
            rows.push(serde_json::json!({"request": request, "analyses": analyses, "plan": plan}));
        }
    }
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .unwrap();
    file.write_all(serde_json::to_string_pretty(&rows).unwrap().as_bytes())
        .unwrap();
}

fn conditional_tree(
    request: &mut PsbtBatchRequestV1,
    assets: &mut [Inscription],
    wallet_key: XOnlyPublicKey,
    internal: XOnlyPublicKey,
    optional_wallet: bool,
) {
    let foreign = XOnlyPublicKey::from_str(
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
    )
    .unwrap();
    let script = if optional_wallet {
        bitcoin::script::Builder::new()
            .push_x_only_key(&wallet_key)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
            .push_x_only_key(&foreign)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKSIGADD)
            .push_int(1)
            .push_opcode(bitcoin::opcodes::all::OP_NUMEQUAL)
            .into_script()
    } else {
        bitcoin::script::Builder::new()
            .push_x_only_key(&wallet_key)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
            .push_x_only_key(&foreign)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKSIGADD)
            .push_int(2)
            .push_opcode(bitcoin::opcodes::all::OP_NUMEQUAL)
            .into_script()
    };
    let tree = TaprootBuilder::new()
        .add_leaf(0, script.clone())
        .unwrap()
        .finalize(&Secp256k1::new(), internal)
        .unwrap();
    let entry = &mut request.entries[0];
    let mut psbt = decode(&entry.psbt);
    let mut parent = psbt.inputs[0].non_witness_utxo.clone().unwrap();
    parent.output[0].script_pubkey = ScriptBuf::new_p2tr_tweaked(tree.output_key());
    let source = OutPoint::new(parent.compute_txid(), 0);
    psbt.unsigned_tx.input[0].previous_output = source;
    psbt.inputs[0].non_witness_utxo = Some(parent.clone());
    psbt.inputs[0].witness_utxo = Some(parent.output[0].clone());
    psbt.inputs[0].tap_internal_key = Some(internal);
    psbt.inputs[0].tap_merkle_root = tree.merkle_root();
    psbt.inputs[0].tap_scripts.clear();
    psbt.inputs[0].tap_key_origins.clear();
    psbt.inputs[0].tap_scripts.insert(
        tree.control_block(&(script.clone(), LeafVersion::TapScript))
            .unwrap(),
        (script.clone(), LeafVersion::TapScript),
    );
    entry
        .sale
        .as_mut()
        .unwrap()
        .script_operations
        .as_mut()
        .unwrap()[0]
        .leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript).to_string();
    entry.psbt = encode(&psbt);
    for asset in assets {
        asset.satpoint.outpoint = source;
    }
}

#[test]
fn conditional_sale_accepts_a_foreign_cosigner_without_trusting_it_with_an_escape_path() {
    for tweaked in [false, true] {
        let (mut wallet, mut request, mut assets) = passive_sale(tweaked, false);
        let key = request.entries[0]
            .sale
            .as_ref()
            .unwrap()
            .script_operations
            .as_ref()
            .unwrap()[0]
            .public_key
            .parse()
            .unwrap();
        let internal =
            XOnlyPublicKey::from_str(&wallet.get_taproot_public_key(0).unwrap()).unwrap();
        conditional_tree(&mut request, &mut assets, key, internal, false);
        authorize(&mut wallet, &mut request, assets);
        let signed = wallet.sign_psbt_batch(&request).unwrap();
        independent_verify(
            &decode(&signed[0].psbt),
            &request.entries[0]
                .sale
                .as_ref()
                .unwrap()
                .script_operations
                .as_ref()
                .unwrap()[0],
        );
    }
}

#[test]
fn conditional_sale_refuses_unsafe_or_ambiguous_authorizations_before_releasing_any_signature() {
    for mutation in 0..22 {
        let (mut wallet, mut request, mut assets) = passive_sale(false, false);
        let entry = &mut request.entries[0];
        let mut psbt = decode(&entry.psbt);
        match mutation {
            0 => {
                psbt.unsigned_tx.output[0].script_pubkey = psbt.inputs[0]
                    .witness_utxo
                    .as_ref()
                    .unwrap()
                    .script_pubkey
                    .clone();
            }
            1 => psbt.unsigned_tx.output[0].value = Amount::from_sat(119_999),
            2 => {
                entry.sale.as_mut().unwrap().inscription_ids.pop();
            }
            3 => {
                assets.push(asset(19, assets[0].satpoint.outpoint, 8));
            }
            4 => {
                let (_, other, _) = setup(AddressScheme::Unified);
                psbt.unsigned_tx
                    .input
                    .push(other.unsigned_tx.input[0].clone());
                psbt.inputs.push(other.inputs[0].clone());
            }
            5 => entry.options.finalize = true,
            6 => {
                entry
                    .sale
                    .as_mut()
                    .unwrap()
                    .script_operations
                    .as_mut()
                    .unwrap()[0]
                    .sighash = 129;
            }
            7 => {
                entry
                    .sale
                    .as_mut()
                    .unwrap()
                    .script_operations
                    .as_mut()
                    .unwrap()[0]
                    .sighash = 0;
            }
            8 => entry.sale.as_mut().unwrap().script_operations = None,
            9 => {
                entry
                    .sale
                    .as_mut()
                    .unwrap()
                    .script_operations
                    .as_mut()
                    .unwrap()[0]
                    .public_key =
                    "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9".into();
            }
            10 | 11 => {} // Tree mutations below rebuild the actual commitment.
            12 => {
                let sale = entry.sale.as_mut().unwrap();
                sale.action = "recover-piece".into();
                sale.payout = None;
                sale.script_operations.as_mut().unwrap()[0].sighash = 129;
            }
            13 => entry.options.sighash = Some(131),
            14 => entry.sale.as_mut().unwrap().max_cardinal_contribution_sats = 1,
            15 => entry.sale.as_mut().unwrap().miner_fee_sats = 1,
            16 => entry.sale.as_mut().unwrap().inscription_ids.clear(),
            17 => psbt.inputs[0].sighash_type = Some(TapSighashType::All.into()),
            18 => {
                psbt.inputs[0].tap_key_sig = Some(bitcoin::taproot::Signature {
                    signature: bitcoin::secp256k1::schnorr::Signature::from_slice(&[1; 64])
                        .unwrap(),
                    sighash_type: TapSighashType::Default,
                });
            }
            19 => assets[0].satpoint.offset = 20_000,
            20 => {
                psbt.unsigned_tx.output[0].value = Amount::from_sat(20_000);
                entry
                    .sale
                    .as_mut()
                    .unwrap()
                    .payout
                    .as_mut()
                    .unwrap()
                    .amount_sats = 20_000;
            }
            21 => {
                entry
                    .sale
                    .as_mut()
                    .unwrap()
                    .script_operations
                    .as_mut()
                    .unwrap()[0]
                    .leaf_hash = "11".repeat(32);
            }
            _ => unreachable!(),
        }
        entry.psbt = encode(&psbt);
        if mutation == 10 || mutation == 11 {
            let key: XOnlyPublicKey = request.entries[0]
                .sale
                .as_ref()
                .unwrap()
                .script_operations
                .as_ref()
                .unwrap()[0]
                .public_key
                .parse()
                .unwrap();
            let internal = if mutation == 10 {
                "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
                    .parse()
                    .unwrap()
            } else {
                key
            };
            conditional_tree(&mut request, &mut assets, key, internal, mutation == 11);
        }
        if request.validate().is_ok() && wallet.capture_sale_review(&request).is_ok() {
            let proof = resolved(&mut wallet, &request, assets);
            assert!(
                wallet.apply_sale_review(proof).is_err(),
                "mutation {mutation}"
            );
        }
        assert!(
            wallet.preflight_psbt_batch_plan(&request).is_err(),
            "mutation {mutation}"
        );
        assert!(
            wallet.sign_psbt_batch(&request).is_err(),
            "mutation {mutation}"
        );
    }
}

#[test]
fn conditional_sale_authority_is_bound_to_terms_context_and_software_capability() {
    for mutation in 0..5 {
        let (mut wallet, mut request, assets) = passive_sale(false, false);
        assert!(wallet.capture_external_sale_review(&request).is_err());
        authorize(&mut wallet, &mut request, assets);
        match mutation {
            0 => request.entries[0].caption = Some("Different untrusted caption".into()),
            1 => {
                request.entries[0]
                    .sale
                    .as_mut()
                    .unwrap()
                    .payout
                    .as_mut()
                    .unwrap()
                    .amount_sats += 1;
            }
            2 => wallet.is_syncing = true,
            3 => request.entries[0].options.finalize = true,
            4 => request.entries[0].sale.as_mut().unwrap().action = "sale".into(),
            _ => unreachable!(),
        }
        assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
        assert!(wallet.sign_psbt_batch(&request).is_err());
    }
}

#[test]
fn independent_conditional_listings_keep_each_carrier_and_payment_bound_in_one_batch() {
    let (mut wallet, mut request, mut assets) = passive_sale(false, false);
    let mut second = request.entries[0].clone();
    second.id = "second-carrier".into();
    let mut psbt = decode(&second.psbt);
    let mut root = psbt.inputs[0].non_witness_utxo.clone().unwrap();
    root.input[0].previous_output.vout = 73;
    let source = OutPoint::new(root.compute_txid(), 0);
    psbt.unsigned_tx.input[0].previous_output = source;
    psbt.inputs[0].non_witness_utxo = Some(root);
    let additional = vec![asset(21, source, 0), asset(22, source, 7)];
    second.sale.as_mut().unwrap().inscription_ids =
        additional.iter().map(|a| a.id.clone()).collect();
    second.psbt = encode(&psbt);
    request.entries.push(second);
    for entry in &mut request.entries {
        entry.sale.as_mut().unwrap().package = Some(crate::sale_package::PackageDeclarationV1 {
            parents: vec![],
            alternatives: vec![],
        });
    }
    assets.extend(additional);
    let review = authorize(&mut wallet, &mut request, assets);
    assert_eq!(review.entries.len(), 2);
    let signed = wallet.sign_psbt_batch(&request).unwrap();
    for (entry, signed) in request.entries.iter().zip(&signed) {
        independent_verify(
            &decode(&signed.psbt),
            &entry
                .sale
                .as_ref()
                .unwrap()
                .script_operations
                .as_ref()
                .unwrap()[0],
        );
        let facts = review
            .entries
            .iter()
            .find(|r| r.id == entry.id)
            .unwrap()
            .action
            .conditional_sale
            .as_ref()
            .unwrap();
        assert_eq!(facts.minimum_proceeds_sats, 100_000);
        assert_eq!(
            facts.source_outpoint,
            decode(&entry.psbt).unsigned_tx.input[0]
                .previous_output
                .to_string()
        );
    }
    // Swapping transaction bytes between already reviewed entries does not
    // transfer either approval or its payout terms to the other carrier.
    let first = request.entries[0].psbt.clone();
    request.entries[0].psbt = request.entries[1].psbt.clone();
    request.entries[1].psbt = first;
    assert!(wallet.sign_psbt_batch(&request).is_err());
}

/// A key-path ALL|ACP signature binds the return output but not the position of
/// the named carrier. Prove the boundary without creating a key or signature.
#[test]
fn recovery_all_anyonecanpay_can_burn_carrier_without_changing_signature_message() {
    use crate::ordinals::shield::analyze_psbt;
    use bitcoin::hashes::Hash;
    use bitcoin::{Sequence, TapSighashType, Transaction, Txid, Witness};
    let carrier_outpoint = OutPoint::new(Txid::from_byte_array([41; 32]), 0);
    // Public generator x coordinate; this fixture contains no private key.
    let script = ScriptBuf::from_bytes(
        hex::decode("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap(),
    );
    let carrier = TxOut {
        value: Amount::from_sat(330),
        script_pubkey: script.clone(),
    };
    let input = |previous_output| TxIn {
        previous_output,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: Witness::new(),
    };
    let original = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![input(carrier_outpoint)],
        output: vec![carrier.clone()],
    };
    let inscription = format!("{}i0", "42".repeat(32));
    let known = HashMap::from([((carrier_outpoint.txid, 0), vec![(inscription.clone(), 0)])]);
    let make_psbt = |tx: Transaction, values: Vec<TxOut>| {
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        for (metadata, value) in psbt.inputs.iter_mut().zip(values) {
            metadata.witness_utxo = Some(value);
        }
        psbt
    };
    let before = make_psbt(original.clone(), vec![carrier.clone()]);
    let analysis = analyze_psbt(&before, &known, bitcoin::Network::Regtest).unwrap();
    assert_eq!(
        analysis.inscription_destinations[&inscription].vout,
        Some(0)
    );
    // Both a prepended input and a larger prepended input can consume the fixed
    // output before the inscription's sats arrive. An appended input cannot.
    for added in [330, 1000] {
        let foreign = TxOut {
            value: Amount::from_sat(added),
            // Independent P2WPKH coin, spendable with a different signature.
            script_pubkey: ScriptBuf::from_bytes(
                hex::decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap(),
            ),
        };
        let mut changed = original.clone();
        changed
            .input
            .insert(0, input(OutPoint::new(Txid::from_byte_array([43; 32]), 0)));
        let after = make_psbt(changed.clone(), vec![foreign.clone(), carrier.clone()]);
        assert_eq!(changed.output, original.output);
        let hash = |tx: &Transaction, index, mode| {
            SighashCache::new(tx)
                .taproot_key_spend_signature_hash(index, &Prevouts::One(index, &carrier), mode)
                .unwrap()
        };
        assert_eq!(
            hash(&original, 0, TapSighashType::AllPlusAnyoneCanPay),
            hash(&changed, 1, TapSighashType::AllPlusAnyoneCanPay)
        );
        let analysis = analyze_psbt(&after, &known, bitcoin::Network::Regtest).unwrap();
        assert_eq!(analysis.inscription_destinations[&inscription].vout, None);
        // ALL is the negative control: it binds the input vector/amounts and
        // therefore needs a fresh authorization for this mutated transaction.
        let all_before = SighashCache::new(&original)
            .taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(std::slice::from_ref(&carrier)),
                TapSighashType::All,
            )
            .unwrap();
        let all_after = SighashCache::new(&changed)
            .taproot_key_spend_signature_hash(
                1,
                &Prevouts::All(&[foreign.clone(), carrier.clone()]),
                TapSighashType::All,
            )
            .unwrap();
        assert_ne!(all_before, all_after);
        let mut appended = original.clone();
        appended.input.push(changed.input[0].clone());
        let analysis = analyze_psbt(
            &make_psbt(appended, vec![carrier.clone(), foreign]),
            &known,
            bitcoin::Network::Regtest,
        )
        .unwrap();
        assert_eq!(
            analysis.inscription_destinations[&inscription].vout,
            Some(0)
        );
        let mut output_changed = changed.clone();
        output_changed.output[0].value = Amount::from_sat(329);
        assert_ne!(
            hash(&changed, 1, TapSighashType::AllPlusAnyoneCanPay),
            hash(&output_changed, 1, TapSighashType::AllPlusAnyoneCanPay)
        );
    }
}

pub(super) fn return_authorization_package(
    tweaked: bool,
) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    let (mut wallet, mut request, mut assets) = passive_sale(tweaked, false);
    let key: XOnlyPublicKey = request.entries[0]
        .sale
        .as_ref()
        .unwrap()
        .script_operations
        .as_ref()
        .unwrap()[0]
        .public_key
        .parse()
        .unwrap();
    let mut internal: XOnlyPublicKey = wallet.get_taproot_public_key(0).unwrap().parse().unwrap();
    if tweaked {
        internal = internal
            .tap_tweak(&Secp256k1::verification_only(), None)
            .0
            .to_x_only_public_key();
    }
    conditional_tree(&mut request, &mut assets, key, internal, false);
    let mut child = decode(&request.entries[0].psbt);
    let (_, roots, _) = standard();
    let mut parent = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![roots_placeholder(&roots)],
        output: vec![child.inputs[0].witness_utxo.clone().unwrap()],
    })
    .unwrap();
    let root = decode(&roots.entries[0].psbt);
    parent.inputs[0] = root.inputs[0].clone();
    parent.inputs[0].tap_key_sig = None;
    parent.inputs[0].sighash_type = None;
    let root_outpoint = parent.unsigned_tx.input[0].previous_output;
    for asset in &mut assets {
        asset.satpoint.outpoint = root_outpoint;
    }
    wallet.inscriptions = assets.clone();
    wallet.inscribed_utxos = assets.iter().map(|a| a.satpoint.outpoint).collect();
    let source = OutPoint::new(parent.unsigned_tx.compute_txid(), 0);
    child.unsigned_tx.input[0].previous_output = source;
    child.inputs[0].non_witness_utxo = Some(parent.unsigned_tx.clone());
    let ids = assets.iter().map(|a| a.id.clone()).collect::<Vec<_>>();
    let mut setup_sale = declaration(ids.clone());
    setup_sale.action = "move-into-sale-script".into();
    setup_sale.payout = None;
    setup_sale.miner_fee_sats = 0;
    setup_sale.package = Some(crate::sale_package::PackageDeclarationV1 {
        parents: vec![],
        alternatives: vec![],
    });
    let setup_entry = entry("setup", &parent, setup_sale);
    let mut sale_entry = request.entries.remove(0);
    sale_entry.id = "sale".into();
    sale_entry.psbt = encode(&child);
    sale_entry.sale.as_mut().unwrap().package = Some(crate::sale_package::PackageDeclarationV1 {
        parents: vec!["setup".into()],
        alternatives: vec!["return".into()],
    });
    let mut recovery = child.clone();
    recovery.inputs[0].tap_scripts.clear();
    recovery.inputs[0].tap_key_origins.clear();
    recovery.inputs[0].sighash_type = Some(TapSighashType::AllPlusAnyoneCanPay.into());
    recovery.unsigned_tx.output = vec![TxOut {
        value: Amount::from_sat(20_000),
        script_pubkey: wallet.peek_taproot_address(3).script_pubkey(),
    }];
    recovery.outputs = vec![Default::default()];
    let mut terms = declaration(ids);
    terms.action = "recover-piece".into();
    terms.payout = None;
    terms.miner_fee_sats = 0;
    terms.package = Some(crate::sale_package::PackageDeclarationV1 {
        parents: vec!["setup".into()],
        alternatives: vec!["sale".into()],
    });
    let mut recovery_entry = entry("return", &recovery, terms);
    recovery_entry.options.sighash = Some(0x81);
    request.entries = vec![setup_entry, sale_entry, recovery_entry];
    (wallet, request, assets)
}
fn roots_placeholder(request: &PsbtBatchRequestV1) -> TxIn {
    decode(&request.entries[0].psbt).unsigned_tx.input[0].clone()
}

#[test]
fn conditional_recovery_binds_only_named_carrier_and_owned_btc_return() {
    for tweaked in [false, true] {
        let (mut wallet, mut request, assets) = return_authorization_package(tweaked);
        let review = authorize(&mut wallet, &mut request, assets);
        let action = &review.entries[2].action;
        let recovery = action.conditional_recovery.as_ref().unwrap();
        assert_eq!(recovery.carrier_sats, 20_000);
        assert_eq!(recovery.return_sats, 20_000);
        assert_eq!(recovery.assets.len(), 2);
        assert_eq!(recovery.inscription_return, "not-guaranteed");
        assert_eq!(recovery.payment_reuse, "possible-across-authorizations");
        assert!(recovery.carrier_disposal_authorized);
        assert_eq!(
            action.commitment_scope,
            "named-carrier-disposal-for-owned-return"
        );
        assert!(action.inscriptions.is_empty());
        assert!(review.entries[2]
            .analysis
            .inscription_destinations
            .is_empty());
        assert!(!review.entries[2].analysis.sat_flow_reliable);
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        assert_eq!(
            plan.entries[2].operations[0].kind,
            "p2tr-recovery-authorization"
        );
        assert_eq!(plan.entries[2].operations[0].sighash, 129);
        assert_eq!(
            plan.entries[2].review_facts.reasons,
            [crate::review_facts::ReviewReasonV1::new(
                crate::review_facts::ReviewReasonCodeV1::ConditionalRecovery,
                None
            )]
        );
        // Synthetic existing fixture keys only. Never executes a live request.
        let signed = wallet.sign_psbt_batch(&request).unwrap();
        let result = decode(&signed[2].psbt);
        assert_eq!(
            result.unsigned_tx,
            decode(&request.entries[2].psbt).unsigned_tx
        );
        wallet
            .verify_selected_software_signatures(&result, 0)
            .unwrap();
        assert_eq!(
            result.inputs[0].tap_key_sig.unwrap().sighash_type,
            TapSighashType::AllPlusAnyoneCanPay
        );
        assert!(result.inputs[0].final_script_witness.is_none());
    }
}

#[test]
fn conditional_recovery_refuses_scope_and_metadata_mutations() {
    for mutation in 0..22 {
        let (mut wallet, mut request, assets) = return_authorization_package(true);
        let mut psbt = decode(&request.entries[2].psbt);
        match mutation {
            0 => request.entries[2].options.finalize = true,
            1 => request.entries[2].options.sign_inputs = Some(vec![]),
            2 => psbt.unsigned_tx.output[0].value = Amount::from_sat(19_999),
            3 => psbt.unsigned_tx.output[0].value = Amount::from_sat(20_001),
            4 => {
                psbt.unsigned_tx.output[0].script_pubkey =
                    decode(&request.entries[0].psbt).unsigned_tx.output[0]
                        .script_pubkey
                        .clone();
            }
            5 => {
                psbt.unsigned_tx
                    .input
                    .push(psbt.unsigned_tx.input[0].clone());
                psbt.inputs.push(psbt.inputs[0].clone());
            }
            6 => {
                psbt.unsigned_tx
                    .output
                    .push(psbt.unsigned_tx.output[0].clone());
                psbt.outputs.push(Default::default());
            }
            7 => psbt.inputs[0].tap_merkle_root = None,
            8 => psbt.inputs[0].tap_internal_key = None,
            9 => psbt.inputs[0].sighash_type = Some(TapSighashType::All.into()),
            10 => {
                request.entries[2]
                    .sale
                    .as_mut()
                    .unwrap()
                    .max_cardinal_contribution_sats = 1;
            }
            11 => request.entries[2].sale.as_mut().unwrap().miner_fee_sats = 1,
            12 => {
                request.entries[2]
                    .sale
                    .as_mut()
                    .unwrap()
                    .inscription_ids
                    .pop();
            }
            13 => request.entries[2]
                .sale
                .as_mut()
                .unwrap()
                .package
                .as_mut()
                .unwrap()
                .alternatives
                .clear(),
            14 => request.entries[1]
                .sale
                .as_mut()
                .unwrap()
                .package
                .as_mut()
                .unwrap()
                .alternatives
                .clear(),
            15 => request.entries[2]
                .sale
                .as_mut()
                .unwrap()
                .package
                .as_mut()
                .unwrap()
                .parents
                .clear(),
            16 => {
                psbt.inputs[0].tap_scripts = decode(&request.entries[1].psbt).inputs[0]
                    .tap_scripts
                    .clone();
            }
            17 => {
                request.entries[1]
                    .sale
                    .as_mut()
                    .unwrap()
                    .inscription_ids
                    .pop();
            }
            18 => psbt.inputs[0].final_script_witness = Some(bitcoin::Witness::new()),
            19 => request.entries[2].sale.as_mut().unwrap().action = "sale".into(),
            20 => psbt.unsigned_tx.lock_time = bitcoin::absolute::LockTime::from_consensus(500),
            21 => psbt.unsigned_tx.input[0].sequence = bitcoin::Sequence::from_consensus(1),
            _ => unreachable!(),
        }
        request.entries[2].psbt = encode(&psbt);
        if let Ok(capture) = wallet.capture_sale_review(&request) {
            let transactions = capture
                .psbts
                .iter()
                .flat_map(|p| p.inputs.iter().filter_map(|i| i.non_witness_utxo.clone()))
                .map(|t| (t.compute_txid(), t))
                .collect();
            let proof = ResolvedSaleReview {
                resolved_height: capture.context.height,
                capture,
                transactions,
                assets: ResolvedAssets {
                    protected_outpoints: assets.iter().map(|a| a.satpoint.outpoint).collect(),
                    inscriptions: assets,
                    ..Default::default()
                },
                observed_at: wasm_now_secs(),
                sources_sha256: sources("https://ord.test", "https://chain.test"),
            };
            assert!(
                wallet.apply_sale_review(proof).is_err(),
                "mutation {mutation}"
            );
        }
        assert!(
            wallet.preflight_psbt_batch_plan(&request).is_err(),
            "mutation {mutation}"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "Explicit synthetic contract export; fresh output required"]
fn export_conditional_recovery_reviews() {
    let path = std::env::var("ZINC_CONDITIONAL_RECOVERY_OUTPUT").expect("fresh output required");
    let mut rows = vec![];
    for tweaked in [false, true] {
        let (mut wallet, mut request, assets) = return_authorization_package(tweaked);
        let review = authorize(&mut wallet, &mut request, assets);
        let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
        let analyses = review
            .entries
            .into_iter()
            .map(|e| {
                let mut a = serde_json::to_value(e.analysis).unwrap();
                a["action_semantics"] = serde_json::to_value(e.action).unwrap();
                a
            })
            .collect::<Vec<_>>();
        let mut request = serde_json::to_value(request).unwrap();
        for entry in request["entries"].as_array_mut().unwrap() {
            entry["options"]
                .as_object_mut()
                .unwrap()
                .retain(|k, v| k != "signingAddresses" && !v.is_null());
        }
        rows.push(serde_json::json!({"request":request,"analyses":analyses,"plan":plan}));
    }
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .unwrap();
    f.write_all(serde_json::to_string_pretty(&rows).unwrap().as_bytes())
        .unwrap();
}

#[test]
fn conditional_recovery_rejects_unclassified_assets_devices_and_stale_approvals() {
    for kind in 0..3 {
        let (mut wallet, request, assets) = return_authorization_package(true);
        assert!(wallet.capture_external_sale_review(&request).is_err());
        let mut proof = resolved(&mut wallet, &request, assets);
        match kind {
            0 => {
                proof.assets.outpoint_runes.insert(
                    proof.assets.inscriptions[0].satpoint.outpoint,
                    vec![("1:1".into(), 1)],
                );
            }
            1 => {
                let mut extra = proof.assets.inscriptions[0].clone();
                extra.id = format!("{}i0", "ef".repeat(32));
                proof.assets.inscriptions.push(extra);
            }
            2 => proof.observed_at = 0,
            _ => unreachable!(),
        }
        assert!(wallet.apply_sale_review(proof).is_err(), "case {kind}");
        assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
    }
    let (mut wallet, mut request, assets) = return_authorization_package(true);
    authorize(&mut wallet, &mut request, assets);
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    for kind in 0..4 {
        let mut tampered = plan.clone();
        match kind {
            0 => tampered.entries[2].operations[0].kind = "p2tr-key-path".into(),
            1 => tampered.entries[2].review_facts.reasons.clear(),
            2 => tampered.entries[2].finalize = true,
            3 => tampered.entries[2].review_facts.informational_only = true,
            _ => unreachable!(),
        }
        assert!(tampered.validate().is_err());
    }
    request.entries[2].caption =
        Some("Different caption is still a different approved request".into());
    assert!(wallet.preflight_psbt_batch_plan(&request).is_err());
}
fn dual_offer_package(
    payment_type: crate::builder::PaymentAddressType,
    link: FundingLink,
) -> (ZincWallet, PsbtBatchRequestV1, Vec<Inscription>) {
    offer_package_funded_by(
        crate::tests::scoped_signing::setup_versioned(
            AddressScheme::Dual,
            payment_type,
            bitcoin::transaction::Version::TWO,
            1_000,
        ),
        false,
        None,
        link,
    )
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn offer_funded_from_native_segwit_links_by_its_final_txid_and_signs() {
    // A native SegWit input leaves the scriptSig empty, so the txid the
    // funding confirms under is its unsigned one.
    let (mut wallet, mut req, assets) = dual_offer_package(
        crate::builder::PaymentAddressType::NativeSegwit,
        FundingLink::Unsigned,
    );
    let funding = decode(&req.entries[0].psbt);
    assert!(funding.inputs[0]
        .witness_utxo
        .as_ref()
        .unwrap()
        .script_pubkey
        .is_p2wpkh());
    let review = authorize(&mut wallet, &mut req, assets);
    assert_eq!(review.entries[0].action.cardinal_contribution_sats, 1000);
    assert_eq!(review.entries[1].action.cardinal_contribution_sats, 11_000);
    let results = wallet.sign_psbt_batch(&req).unwrap();
    assert_eq!(results.len(), 3);
    for (i, result) in results.iter().enumerate().skip(1) {
        for op in req.entries[i]
            .sale
            .as_ref()
            .unwrap()
            .script_operations
            .as_ref()
            .unwrap()
        {
            independent_verify(&decode(&result.psbt), op);
        }
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn offer_funded_from_nested_segwit_is_refused_whichever_txid_it_cites() {
    use crate::builder::PaymentAddressType;
    // The unsigned txid of a nested SegWit funding never confirms: the
    // package graph refuses it as a parent whose txid signing will change.
    let (mut wallet, req, _) =
        dual_offer_package(PaymentAddressType::NestedSegwit, FundingLink::Unsigned);
    assert!(decode(&req.entries[0].psbt).inputs[0]
        .witness_utxo
        .as_ref()
        .unwrap()
        .script_pubkey
        .is_p2sh());
    assert_eq!(
        wallet.capture_sale_review(&req).err().as_deref(),
        Some("sale.unstable_parent_txid")
    );
    // The broadcast txid is the one that confirms, but sale packages link
    // entries by unsigned txid, so the acceptance and refund are not
    // children of the funding and their declared parent is refused.
    let (mut wallet, mut req, _) =
        dual_offer_package(PaymentAddressType::NestedSegwit, FundingLink::Broadcast);
    assert_eq!(
        wallet.capture_sale_review(&req).err().as_deref(),
        Some("sale.invalid_ancestry")
    );
    // Nor can they be declared as unrelated to it.
    for e in req.entries.iter_mut().skip(1) {
        e.sale
            .as_mut()
            .unwrap()
            .package
            .as_mut()
            .unwrap()
            .parents
            .clear();
    }
    assert_eq!(
        wallet.capture_sale_review(&req).err().as_deref(),
        Some("package.disconnected_graph")
    );
}
