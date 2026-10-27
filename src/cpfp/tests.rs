use super::*;
use crate::builder::{AddressScheme, Seed64, SignOptions, WalletBuilder};
use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::hashes::Hash;
use bitcoin::{Amount, Network, Psbt, TxIn};

fn fixture() -> (ZincWallet, Transaction, Transaction, OutPoint) {
    fixture_scheme(None)
}
fn fixture_scheme(
    payment: Option<crate::builder::PaymentAddressType>,
) -> (ZincWallet, Transaction, Transaction, OutPoint) {
    let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([7; 64]))
        .with_scheme(if payment.is_some() {
            AddressScheme::Dual
        } else {
            AddressScheme::Unified
        })
        .with_payment_address_type(payment.unwrap_or_default())
        .build()
        .unwrap();
    let script = if payment.is_some() {
        wallet.peek_payment_address(0).unwrap().script_pubkey()
    } else {
        wallet.peek_taproot_address(0).script_pubkey()
    };
    let funding = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([91; 32]), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: script.clone(),
        }],
    };
    let mut graph = bdk_chain::TxGraph::<bdk_chain::ConfirmationBlockTime>::default();
    let _ = graph.insert_tx(funding.clone());
    let _ = graph.insert_anchor(
        funding.compute_txid(),
        bdk_chain::ConfirmationBlockTime {
            block_id: bdk_chain::BlockId {
                height: 100,
                hash: bitcoin::BlockHash::all_zeros(),
            },
            confirmation_time: 1,
        },
    );
    let chain = wallet
        .vault_wallet
        .local_chain()
        .tip()
        .clone()
        .insert(bdk_chain::BlockId {
            height: 100,
            hash: bitcoin::BlockHash::all_zeros(),
        });
    let update = bdk_wallet::Update {
        tx_update: graph.into(),
        chain: Some(chain),
        last_active_indices: Default::default(),
    };
    wallet
        .apply_sync(update.clone(), payment.map(|_| update))
        .unwrap();
    wallet.mark_current_wallet_outpoints_classified_for_test();
    wallet.chain_observed_at_unix = Some(wasm_now_secs());
    let mut builder = if payment.is_some() {
        wallet.payment_wallet.as_mut().unwrap().build_tx()
    } else {
        wallet.vault_wallet.build_tx()
    };
    builder
        .add_recipient(script, Amount::from_sat(49_000))
        .fee_absolute(Amount::from_sat(1000));
    let psbt = builder.finish().unwrap();
    let signed = wallet
        .sign_psbt(
            &STANDARD.encode(psbt.serialize()),
            Some(SignOptions {
                finalize: true,
                ..Default::default()
            }),
        )
        .unwrap();
    let tx = Psbt::deserialize(&STANDARD.decode(signed).unwrap())
        .unwrap()
        .extract_tx()
        .unwrap();
    let mut graph = bdk_chain::TxGraph::<bdk_chain::ConfirmationBlockTime>::default();
    let _ = graph.insert_tx(tx.clone());
    let _ = graph.insert_seen_at(tx.compute_txid(), wasm_now_secs());
    let update = bdk_wallet::Update {
        tx_update: graph.into(),
        ..Default::default()
    };
    wallet
        .apply_sync(update.clone(), payment.map(|_| update))
        .unwrap();
    wallet
        .apply_verified_ordinals_update(
            Vec::new(),
            HashSet::new(),
            Vec::new(),
            HashSet::new(),
            wallet.chain_state_generation(),
        )
        .unwrap();
    let anchor = OutPoint::new(tx.compute_txid(), 0);
    (wallet, funding, tx, anchor)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cpfp_source_intervals_are_exact_and_refuse_value_creation() {
    let (_, _, mut tx, _) = fixture();
    tx.input.push(tx.input[0].clone());
    tx.output = vec![
        TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: ScriptBuf::new(),
        },
        TxOut {
            value: Amount::from_sat(2000),
            script_pubkey: ScriptBuf::new(),
        },
    ];
    let mut prevouts = vec![
        TxOut {
            value: Amount::from_sat(1500),
            script_pubkey: ScriptBuf::new()
        };
        2
    ];
    assert_eq!(source_intervals(&tx, &prevouts, 0).unwrap(), [0].into());
    assert_eq!(source_intervals(&tx, &prevouts, 1).unwrap(), [0, 1].into());
    prevouts[0].value = Amount::from_sat(1499);
    assert!(source_intervals(&tx, &prevouts, 1).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cpfp_own_keypath_signature_is_verified_not_inferred_from_ownership() {
    let (_, funding, tx, _) = fixture();
    own_witness(&tx, 0, &funding.output).unwrap();
    let mut changed = tx.clone();
    changed.output[0].value = Amount::from_sat(48_999);
    assert!(own_witness(&changed, 0, &funding.output).is_err());
    let mut changed = tx;
    changed.input[0].witness.push([0x50]);
    assert!(own_witness(&changed, 0, &funding.output).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cpfp_envelope_detector_handles_nonminimal_pushes_and_ignores_pushdata_contents() {
    assert!(has_envelope(bitcoin::Script::from_bytes(&[
        0, 0x63, 0x4c, 3, b'o', b'r', b'd', 0x68
    ])));
    assert!(!has_envelope(bitcoin::Script::from_bytes(&[
        7, 0, 0x63, 3, b'o', b'r', b'd', 0x68
    ])));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cpfp_capture_and_apply_require_exact_context_and_never_unprotect_on_refusal() {
    for mutation in 0..7 {
        let (mut wallet, _, _, anchor) = fixture();
        let capture = wallet
            .capture_cpfp_anchor(anchor, wallet.chain_state_generation())
            .unwrap();
        assert!(wallet.inscribed_utxos.contains(&anchor));
        let before = wallet.asset_data_generation();
        match mutation {
            0 => wallet.retire_inflight_sync(),
            1 => wallet.asset_data_generation += 1,
            2 => wallet.dapp_read_generation += 1,
            3 => wallet.chain_observed_at_unix = Some(0),
            4 => wallet.account_generation += 1,
            5 => {
                // Fresh identical observations may renew without changing authority.
                wallet.chain_observed_at_unix =
                    Some(wallet.chain_observed_at_unix.unwrap().saturating_sub(1));
                wallet.ordinals_observed_at_unix =
                    Some(wallet.ordinals_observed_at_unix.unwrap().saturating_sub(1));
            }
            _ => {}
        }
        let before_apply = wallet.asset_data_generation();
        let result = wallet.apply_verified_cpfp_anchor(VerifiedCpfpAnchor { capture });
        if mutation < 5 {
            assert!(result.is_err());
            assert!(wallet.inscribed_utxos.contains(&anchor));
            assert_eq!(wallet.asset_data_generation(), before_apply);
        } else {
            assert!(result.is_ok());
            assert!(!wallet.inscribed_utxos.contains(&anchor));
            assert_eq!(wallet.asset_data_generation(), before + 1);
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod network {
    use super::*;
    #[tokio::test]
    async fn cpfp_clean_root_is_resolved_inside_core_and_bound_to_real_spender() {
        for case in [
            "valid",
            "protected",
            "wrong-spender",
            "unindexed",
            "wrong-value",
            "missing-assets",
            "wrong-chain",
            "confirmed",
            "wrong-status-hash",
            "runes",
            "rare-sats",
            "wrong-address",
            "wrong-outpoint",
            "wrong-transaction",
            "short-ranges",
            "overlap-ranges",
            "lag",
            "null-runes",
            "duplicate-roots",
            "extra-roots",
            "root-body-limit",
            "height-body-limit",
        ] {
            let (mut wallet, funding, tx, anchor) = fixture();
            let mut server = mockito::Server::new_async().await;
            let root = OutPoint::new(funding.compute_txid(), 0);
            let genesis = bitcoin::blockdata::constants::genesis_block(Network::Regtest)
                .block_hash()
                .to_string();
            let _height = server
                .mock("GET", "/blocks/tip/height")
                .with_body("100")
                .create_async()
                .await;
            let _genesis = server
                .mock("GET", "/block-height/0")
                .with_body(genesis)
                .create_async()
                .await;
            let _block = server
                .mock("GET", "/block-height/100")
                .with_body(if case == "wrong-chain" {
                    "11".repeat(32)
                } else {
                    "00".repeat(32)
                })
                .create_async()
                .await;
            let _tip = server
                .mock("GET", "/blockheight")
                .with_body(if case == "lag" {
                    "99".to_owned()
                } else if case == "height-body-limit" {
                    " ".repeat(129)
                } else {
                    "100".to_owned()
                })
                .create_async()
                .await;
            let _tx = server
                .mock("GET", format!("/tx/{}/status", tx.compute_txid()).as_str())
                .with_body(serde_json::json!({"confirmed":case=="confirmed"}).to_string())
                .create_async()
                .await;
            let _root=server.mock("GET",format!("/tx/{}/status",root.txid).as_str()).with_body(serde_json::json!({"confirmed":true,"block_height":100,"block_hash":if case=="wrong-status-hash" {"11".repeat(32)}else{"00".repeat(32)}}).to_string()).create_async().await;
            let _spend=server.mock("GET",format!("/tx/{}/outspend/0",root.txid).as_str()).with_body(serde_json::json!({"spent":true,"txid":if case=="wrong-spender" {"11".repeat(32)}else{tx.compute_txid().to_string()},"vin":0}).to_string()).create_async().await;
            let mut output = serde_json::json!({"indexed":case!="unindexed","outpoint":root.to_string(),"transaction":root.txid.to_string(),"value":if case=="wrong-value" {49999}else{50000},"address":wallet.peek_taproot_address(0).to_string(),"sat_ranges":[[100,50100]],"inscriptions":if case=="protected" {vec![format!("{}i0",root.txid)]}else{vec![]},"runes":{}});
            if case == "missing-assets" {
                output.as_object_mut().unwrap().remove("inscriptions");
            }
            match case {
                "runes" => output["runes"] = serde_json::json!({"TEST": [1, 0]}),
                "rare-sats" => output["sat_ranges"] = serde_json::json!([[0, 50000]]),
                "wrong-address" => {
                    output["address"] =
                        serde_json::json!(wallet.peek_taproot_address(1).to_string());
                }
                "wrong-outpoint" => {
                    output["outpoint"] = serde_json::json!(format!("{}:1", root.txid));
                }
                "wrong-transaction" => output["transaction"] = serde_json::json!("11".repeat(32)),
                "short-ranges" => output["sat_ranges"] = serde_json::json!([[100, 50099]]),
                "overlap-ranges" => {
                    output["sat_ranges"] = serde_json::json!([[100, 25100], [100, 25100]]);
                }
                "null-runes" => output["runes"] = serde_json::Value::Null,
                _ => {}
            }
            let body = if case == "root-body-limit" {
                " ".repeat(2 * 1024 * 1024 + 1)
            } else if matches!(case, "duplicate-roots" | "extra-roots") {
                serde_json::json!([output.clone(), output]).to_string()
            } else {
                serde_json::json!([output]).to_string()
            };
            let _ord = server
                .mock("POST", "/outputs")
                .with_body(body)
                .create_async()
                .await;
            let generation = wallet.asset_data_generation();
            let proof = wallet
                .capture_cpfp_anchor(anchor, wallet.chain_state_generation())
                .unwrap()
                .resolve(&server.url(), &server.url())
                .await;
            if case == "valid" {
                wallet.apply_verified_cpfp_anchor(proof.unwrap()).unwrap();
                assert!(wallet.classified_outpoints.contains(&anchor));
            } else {
                assert!(proof.is_err(), "{case}");
                assert!(wallet.inscribed_utxos.contains(&anchor));
                assert!(!wallet.classified_outpoints.contains(&anchor));
                assert_eq!(wallet.asset_data_generation(), generation);
            }
        }
    }

    #[tokio::test]
    async fn cpfp_depth_two_proves_clean_roots_and_exact_spend_closure() {
        let (mut wallet, root, parent, anchor) = fixture();
        wallet.mark_current_wallet_outpoints_classified_for_test();
        let tx = Transaction {
            input: vec![TxIn {
                previous_output: anchor,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(48000),
                script_pubkey: parent.output[0].script_pubkey.clone(),
            }],
            ..parent.clone()
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(parent.output[0].clone());
        let psbt = wallet
            .enrich_psbt_key_origins(&STANDARD.encode(psbt.serialize()))
            .unwrap();
        let signed = wallet
            .sign_psbt(
                &psbt,
                Some(SignOptions {
                    finalize: true,
                    ..Default::default()
                }),
            )
            .unwrap();
        let child = Psbt::deserialize(&STANDARD.decode(signed).unwrap())
            .unwrap()
            .extract_tx()
            .unwrap();
        let mut graph = bdk_chain::TxGraph::<bdk_chain::ConfirmationBlockTime>::default();
        let _ = graph.insert_tx(child.clone());
        let _ = graph.insert_seen_at(child.compute_txid(), wasm_now_secs());
        wallet
            .apply_sync(
                bdk_wallet::Update {
                    tx_update: graph.into(),
                    ..Default::default()
                },
                None::<bdk_wallet::Update>,
            )
            .unwrap();
        wallet
            .apply_verified_ordinals_update(
                Default::default(),
                Default::default(),
                Default::default(),
                Default::default(),
                wallet.chain_state_generation(),
            )
            .unwrap();
        let anchor = OutPoint::new(child.compute_txid(), 0);
        let mut server = mockito::Server::new_async().await;
        let _height = server
            .mock("GET", "/blocks/tip/height")
            .with_body("100")
            .create_async()
            .await;
        let _tip = server
            .mock("GET", "/block-height/100")
            .with_body("00".repeat(32))
            .create_async()
            .await;
        let _genesis = server
            .mock("GET", "/block-height/0")
            .with_body(
                bitcoin::blockdata::constants::genesis_block(Network::Regtest)
                    .block_hash()
                    .to_string(),
            )
            .create_async()
            .await;
        let _ord_height = server
            .mock("GET", "/blockheight")
            .with_body("100")
            .create_async()
            .await;
        let _parent = server
            .mock(
                "GET",
                format!("/tx/{}/status", parent.compute_txid()).as_str(),
            )
            .with_body(r#"{"confirmed":false}"#)
            .create_async()
            .await;
        let _child = server
            .mock(
                "GET",
                format!("/tx/{}/status", child.compute_txid()).as_str(),
            )
            .with_body(r#"{"confirmed":false}"#)
            .create_async()
            .await;
        let _root=server.mock("GET",format!("/tx/{}/status",root.compute_txid()).as_str()).with_body(serde_json::json!({"confirmed":true,"block_height":100,"block_hash":"00".repeat(32)}).to_string()).create_async().await;
        let _spend1 = server
            .mock(
                "GET",
                format!("/tx/{}/outspend/0", root.compute_txid()).as_str(),
            )
            .with_body(
                serde_json::json!({"spent":true,"txid":parent.compute_txid().to_string(),"vin":0})
                    .to_string(),
            )
            .create_async()
            .await;
        let _spend2 = server
            .mock(
                "GET",
                format!("/tx/{}/outspend/0", parent.compute_txid()).as_str(),
            )
            .with_body(
                serde_json::json!({"spent":true,"txid":child.compute_txid().to_string(),"vin":0})
                    .to_string(),
            )
            .create_async()
            .await;
        let _roots=server.mock("POST","/outputs").with_body(serde_json::json!([{"indexed":true,"outpoint":format!("{}:0",root.compute_txid()),"transaction":root.compute_txid().to_string(),"value":50000,"address":wallet.peek_taproot_address(0).to_string(),"sat_ranges":[[100,50100]],"inscriptions":[],"runes":{}}]).to_string()).create_async().await;
        let proof = wallet
            .capture_cpfp_anchor(anchor, wallet.chain_state_generation())
            .unwrap()
            .resolve(&server.url(), &server.url())
            .await
            .unwrap();
        wallet.apply_verified_cpfp_anchor(proof).unwrap();
        assert!(wallet.classified_outpoints.contains(&anchor));
        assert!(!wallet.inscribed_utxos.contains(&anchor));
    }

    #[tokio::test]
    async fn cpfp_stream_budgets_are_enforced_with_and_without_content_length() {
        for chunked in [false, true] {
            for length in [127, 128, 129] {
                let mut server = mockito::Server::new_async().await;
                let mock = server.mock("GET", "/bounded");
                let body = vec![b'1'; length];
                let _request = if chunked {
                    mock.with_chunked_body(move |w| w.write_all(&body))
                } else {
                    mock.with_body(body)
                }
                .create_async()
                .await;
                let chain = configured_esplora_client(&server.url()).unwrap();
                let result = chain.get_bounded_bytes("/bounded", 128).await;
                assert_eq!(
                    result.is_ok(),
                    length <= 128,
                    "chunked={chunked} bytes={length}"
                );
            }
        }
        let mut server = mockito::Server::new_async().await;
        let _request = server
            .mock("GET", "/blockheight")
            .with_chunked_body(|w| w.write_all(&[b' '; 129]))
            .create_async()
            .await;
        assert!(crate::ordinals::OrdClient::new(server.url())
            .get_bounded_cpfp_height()
            .await
            .is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cpfp_foreign_witness_requires_a_complete_single_leaf_commitment() {
    use bitcoin::taproot::{LeafVersion, TaprootBuilder};
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let key = bitcoin::secp256k1::Keypair::from_secret_key(
        &secp,
        &bitcoin::secp256k1::SecretKey::from_slice(&[8; 32]).unwrap(),
    )
    .x_only_public_key()
    .0;
    let leaf = bitcoin::script::Builder::new().push_int(1).into_script();
    let info = TaprootBuilder::new()
        .add_leaf(0, leaf.clone())
        .unwrap()
        .finalize(&secp, key)
        .unwrap();
    let output = TxOut {
        value: Amount::from_sat(1000),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(info.output_key()),
    };
    let control = info
        .control_block(&(leaf.clone(), LeafVersion::TapScript))
        .unwrap()
        .serialize();
    let mut input = TxIn {
        witness: bitcoin::Witness::from_slice(&[leaf.as_bytes(), &control]),
        ..Default::default()
    };
    foreign_witness(&input, &output).unwrap();
    input.witness.push([0x50, 0, 0x63, 3, b'o', b'r', b'd']);
    foreign_witness(&input, &output).unwrap(); // Ord ignores the annex, not a script leaf.
    for mutation in 0..5 {
        let mut bad = control.clone();
        match mutation {
            0 => bad[0] ^= 1,
            1 => bad[1] ^= 1,
            2 => bad.extend_from_slice(&[0; 32]),
            3 => bad[0] = 0xc2,
            _ => bad.truncate(32),
        }
        input.witness = bitcoin::Witness::from_slice(&[leaf.as_bytes(), &bad]);
        assert!(
            foreign_witness(&input, &output).is_err(),
            "control mutation {mutation}"
        );
    }
    let other = bitcoin::script::Builder::new().push_int(2).into_script();
    input.witness = bitcoin::Witness::from_slice(&[other.as_bytes(), &control]);
    assert!(foreign_witness(&input, &output).is_err());
    input.witness = bitcoin::Witness::from_slice(&[&[0; 64][..]]); // Hidden script tree cannot be inferred from key path.
    assert!(foreign_witness(&input, &output).is_err());
    let envelope = ScriptBuf::from_bytes(vec![0, 0x63, 3, b'o', b'r', b'd', 0x68, 0x51]);
    let info = TaprootBuilder::new()
        .add_leaf(0, envelope.clone())
        .unwrap()
        .finalize(&secp, key)
        .unwrap();
    let control = info
        .control_block(&(envelope.clone(), LeafVersion::TapScript))
        .unwrap()
        .serialize();
    input.witness = bitcoin::Witness::from_slice(&[envelope.as_bytes(), &control]);
    let output = TxOut {
        script_pubkey: ScriptBuf::new_p2tr_tweaked(info.output_key()),
        ..output
    };
    assert!(foreign_witness(&input, &output).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cpfp_foreign_segwit_and_unknown_spends_remain_unsupported() {
    let (_, root, tx, _) = fixture();
    for script in [
        ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros()),
        ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::all_zeros()),
        ScriptBuf::new(),
    ] {
        let output = TxOut {
            script_pubkey: script,
            value: root.output[0].value,
        };
        assert!(foreign_witness(&tx.input[0], &output).is_err());
    }
    let redeem = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros());
    let output = TxOut {
        script_pubkey: redeem.to_p2sh(),
        value: Amount::from_sat(1000),
    };
    let mut input = TxIn {
        script_sig: bitcoin::script::Builder::new()
            .push_slice(bitcoin::script::PushBytesBuf::try_from(redeem.into_bytes()).unwrap())
            .into_script(),
        ..Default::default()
    };
    assert!(foreign_witness(&input, &output).is_err());
    input.witness = tx.input[0].witness.clone();
    assert!(foreign_witness(&input, &output).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cpfp_body_limits_and_money_range_fail_closed() {
    let (_, _, mut tx, _) = fixture();
    tx.output[0].value = Amount::MAX_MONEY;
    check_body(&tx).unwrap();
    tx.output.push(TxOut {
        value: Amount::from_sat(1),
        script_pubkey: ScriptBuf::new(),
    });
    assert!(check_body(&tx).is_err());
    tx.output.truncate(1);
    tx.output[0].value = Amount::from_sat(1);
    tx.input = vec![tx.input[0].clone(); MAX_IO];
    assert!(check_body(&tx).is_ok());
    tx.input.push(tx.input[0].clone());
    assert!(check_body(&tx).is_err());
    tx.input.truncate(1);
    tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0; MAX_BODY]);
    assert!(check_body(&tx).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cpfp_own_native_nested_and_legacy_verify_actual_all_signatures() {
    use crate::builder::PaymentAddressType;
    for payment in [
        PaymentAddressType::NativeSegwit,
        PaymentAddressType::NestedSegwit,
        PaymentAddressType::Legacy,
    ] {
        let (wallet, funding, tx, anchor) = fixture_scheme(Some(payment));
        own_witness(&tx, 0, &funding.output).unwrap();
        wallet
            .capture_cpfp_anchor(anchor, wallet.chain_state_generation())
            .unwrap();
        for mutation in 0..3 {
            let mut altered = tx.clone();
            match mutation {
                0 => altered.output[0].value = Amount::from_sat(48999),
                1 => altered.input[0].script_sig = ScriptBuf::from_bytes(vec![0]),
                _ => altered.input[0].witness.push([1]),
            }
            assert!(own_witness(&altered, 0, &funding.output).is_err());
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cpfp_protected_anchor_is_never_reclassified_as_clean() {
    for kind in 0..3 {
        let (mut wallet, _, _, anchor) = fixture();
        match kind {
            0 => wallet.inscriptions.push(crate::ordinals::Inscription {
                id: format!("{}i0", anchor.txid),
                number: 1,
                satpoint: crate::ordinals::Satpoint {
                    outpoint: anchor,
                    offset: 0,
                },
                content_type: None,
                value: Some(49000),
                content_length: None,
                timestamp: None,
            }),
            1 => {
                wallet
                    .outpoint_runes
                    .insert(anchor, vec![("TEST".into(), 1)]);
            }
            _ => {
                wallet.rare_sat_outpoints.insert(
                    anchor,
                    crate::ordinals::RareSatSummary {
                        count: 1,
                        highest_rarity: "uncommon".into(),
                        sats: vec![crate::ordinals::RareSatLocation {
                            number: 5_000_000_000,
                            offset: 0,
                            rarity: "uncommon".into(),
                        }],
                    },
                );
            }
        }
        assert_eq!(
            wallet
                .capture_cpfp_anchor(anchor, wallet.chain_state_generation())
                .err()
                .unwrap(),
            "cpfp.anchor_protected"
        );
        wallet.classified_outpoints.insert(anchor);
        let before = wallet.asset_data_generation();
        let capture = wallet
            .capture_cpfp_anchor(anchor, wallet.chain_state_generation())
            .unwrap();
        assert!(capture.preserve_classified);
        wallet
            .apply_verified_cpfp_anchor(VerifiedCpfpAnchor { capture })
            .unwrap();
        assert_eq!(wallet.asset_data_generation(), before);
        assert!(
            wallet.inscribed_utxos.contains(&anchor),
            "preserve mode must never clear asset protection"
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cpfp_default_rune_destination_needs_clean_noncontributing_inputs_too() {
    let (_, root, mut tx, _) = fixture();
    tx.input.push(tx.input[0].clone());
    let prevouts = vec![root.output[0].clone(); 2];
    tx.output = vec![
        TxOut {
            value: Amount::from_sat(49000),
            script_pubkey: ScriptBuf::new(),
        },
        TxOut {
            value: Amount::from_sat(49000),
            script_pubkey: ScriptBuf::new(),
        },
    ];
    assert_eq!(source_intervals(&tx, &prevouts, 0).unwrap(), [0].into());
    assert_eq!(
        required_clean_inputs(&tx, &prevouts, 0).unwrap(),
        [0, 1].into()
    );
    tx.output[0].value = Amount::from_sat(50000);
    assert_eq!(
        required_clean_inputs(&tx, &prevouts, 1).unwrap(),
        [1].into()
    );
    tx.output[0] = TxOut {
        value: Amount::ZERO,
        script_pubkey: bitcoin::script::Builder::new()
            .push_opcode(bitcoin::opcodes::all::OP_RETURN)
            .into_script(),
    };
    assert_eq!(source_intervals(&tx, &prevouts, 1).unwrap(), [0].into());
    assert_eq!(
        required_clean_inputs(&tx, &prevouts, 1).unwrap(),
        [0, 1].into()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cpfp_parent_identity_comes_from_bounded_bytes_not_json_fields() {
    let (_, root, _, _) = fixture();
    let raw = bitcoin::consensus::serialize(&root);
    let id = root.compute_txid();
    assert_eq!(authenticate_parent(&raw, id).unwrap(), root);
    assert!(authenticate_parent(&raw, Txid::all_zeros()).is_err());
    let mut changed = raw.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert!(authenticate_parent(&changed, id).is_err());
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(authenticate_parent(&trailing, id).is_err());
    assert!(authenticate_parent(&raw[..raw.len() - 1], id).is_err());
    assert_eq!(
        authenticate_parent(&vec![0; MAX_BODY + 1], id).unwrap_err(),
        "cpfp.anchor_resource_limit"
    );
}
