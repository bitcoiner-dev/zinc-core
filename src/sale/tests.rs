use super::*;
use crate::builder::{AddressScheme, SignOptions};
use crate::ordinals::types::{Inscription, Satpoint};
use crate::tests::scoped_signing::{decode, encode, ready_utxos, setup};
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{LeafVersion, TaprootBuilder};
use bitcoin::{Amount, ScriptBuf, TxIn};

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
    }
}
fn entry(id: &str, psbt: &Psbt, sale: SaleDeclarationV1) -> PsbtSigningEntryV1 {
    PsbtSigningEntryV1 {
        id: id.into(),
        psbt: encode(psbt),
        encoding: "base64".into(),
        options: SignOptions {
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
    let capture = wallet.capture_sale_review(request).unwrap();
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
        let WalletKind::Seed { master_xprv } = &wallet.kind else {
            panic!()
        };
        let fp = master_xprv.fingerprint(&secp);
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
                    wasm_now_secs() - 121;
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
