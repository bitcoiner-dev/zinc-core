use super::*;
use crate::builder::{AddressScheme, PaymentAddressType, Seed64, WalletBuilder, ZincWallet};
use bitcoin::{hashes::Hash, Network, Txid};

fn wallet(kind: PaymentAddressType, account: u32) -> ZincWallet {
    WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([42; 64]))
        .with_scheme(AddressScheme::Dual)
        .with_payment_address_type(kind)
        .with_account_index(account)
        .build()
        .unwrap()
}
fn request(address: String) -> FullMessageRequestV1 {
    FullMessageRequestV1 {
        version: 1,
        scheme: FullProofScheme::Bip322Full,
        address,
        message: "Full message proof\n测试\u{202e}".into(),
        encoding: MessageEncoding::Utf8,
        format: FullProofFormat::Prefixed,
        tx_version: 0,
        lock_time: 0,
        sequence: 0,
        selected_outpoints: None,
        purpose: None,
    }
}
fn transaction(proof: &str) -> Transaction {
    consensus::deserialize(&decode(proof, "ful").unwrap()).unwrap()
}
fn encoded(tx: &Transaction) -> String {
    format!("ful{}", STANDARD.encode(consensus::serialize(tx)))
}
fn funds_fixture() -> (ZincWallet, FullMessageRequestV1) {
    use bdk_chain::{BlockId, ConfirmationBlockTime};
    use bdk_wallet::KeychainKind;
    use std::collections::{BTreeMap, BTreeSet};
    let mut w = wallet(PaymentAddressType::NativeSegwit, 0);
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([3; 32]), 0),
            ..Default::default()
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: w.peek_payment_address(0).unwrap().script_pubkey(),
            },
            TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: w.peek_taproot_address(0).script_pubkey(),
            },
        ],
    };
    let block = BlockId {
        height: 200,
        hash: bitcoin::BlockHash::from_byte_array([7; 32]),
    };
    let update = |branch: &bdk_wallet::Wallet, vout: usize| {
        let mut graph = bdk_chain::TxGraph::default();
        let _ = graph.insert_tx(tx.clone());
        let _ = graph.insert_anchor(
            tx.compute_txid(),
            ConfirmationBlockTime {
                block_id: block,
                confirmation_time: 1000,
            },
        );
        crate::current_state::CurrentStateUpdate {
            esplora_provider: None,
            update: bdk_wallet::Update {
                chain: Some(branch.latest_checkpoint().insert(block)),
                tx_update: graph.into(),
                last_active_indices: BTreeMap::from([(KeychainKind::External, 0)]),
            },
            outputs: BTreeMap::from([(
                OutPoint::new(tx.compute_txid(), vout as u32),
                tx.output[vout].clone(),
            )]),
            active_scripts: BTreeSet::from([tx.output[vout].script_pubkey.clone()]),
        }
    };
    w.apply_current_state(
        update(&w.vault_wallet, 1),
        Some(update(w.payment_wallet.as_ref().unwrap(), 0)),
    )
    .unwrap();
    let mut req = request(w.peek_taproot_address(0).to_string());
    req.scheme = FullProofScheme::ProofOfFunds;
    req.selected_outpoints = Some(vec![
        OutPoint::new(tx.compute_txid(), 0).to_string(),
        OutPoint::new(tx.compute_txid(), 1).to_string(),
    ]);
    req.purpose = Some("Show these two selected outputs only".into());
    (w, req)
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn four_owned_script_families_exact_bytes_and_time_metadata() {
    for kind in [
        PaymentAddressType::Legacy,
        PaymentAddressType::NestedSegwit,
        PaymentAddressType::NativeSegwit,
    ] {
        let w = wallet(kind, 3);
        let before = serde_json::to_value(w.export_changeset().unwrap()).unwrap();
        for address in [
            w.peek_payment_address(0).unwrap(),
            w.peek_taproot_address(0),
        ] {
            for text in ["", " ", "é", "e\u{301}", "中文\0\u{202e}"] {
                for (version, lock, seq) in [(0, 0, 0), (2, 123, 456)] {
                    let mut req = request(address.to_string());
                    req.message = text.into();
                    req.tx_version = version;
                    req.lock_time = lock;
                    req.sequence = seq;
                    let proof = w.sign_message_full(&req).unwrap();
                    assert!(proof.starts_with("ful"));
                    let result = verify(&req, Network::Regtest, &proof).unwrap();
                    assert_eq!((result.lock_time, result.sequence), (lock, seq));
                    assert!(!result.current_unspent_established);
                    assert_eq!(result.selected_outputs.len(), 0);
                    req.message.push('!');
                    assert!(verify(&req, Network::Regtest, &proof).is_err());
                }
            }
        }
        assert_eq!(
            serde_json::to_value(w.export_changeset().unwrap()).unwrap(),
            before
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn official_full_vectors_for_qualified_families() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../assets/bip322/full.json")).unwrap();
    let mut accepted = 0;
    for row in vectors["full"].as_array().unwrap() {
        if !["p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr"].contains(&row["type"].as_str().unwrap()) {
            continue;
        }
        let mut req = request(row["address"].as_str().unwrap().into());
        req.message = row["message"].as_str().unwrap().into();
        req.tx_version = row["tx_version"].as_i64().unwrap() as i32;
        req.lock_time = row["lock_time"].as_u64().unwrap() as u32;
        req.sequence = row["sequence"].as_u64().unwrap() as u32;
        for signature in row["bip322_signatures"].as_array().unwrap() {
            verify(&req, Network::Bitcoin, signature.as_str().unwrap()).unwrap();
            accepted += 1;
        }
    }
    assert!(accepted >= 4);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn unsupported_official_script_proofs_are_inconclusive_not_claimed_invalid() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../assets/bip322/full.json")).unwrap();
    let mut count = 0;
    for row in vectors["full"].as_array().unwrap() {
        if ["p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr"].contains(&row["type"].as_str().unwrap()) {
            continue;
        }
        let mut req = request(row["address"].as_str().unwrap().into());
        req.message = row["message"].as_str().unwrap().into();
        req.tx_version = row["tx_version"].as_i64().unwrap() as i32;
        req.lock_time = row["lock_time"].as_u64().unwrap() as u32;
        req.sequence = row["sequence"].as_u64().unwrap() as u32;
        for signature in row["bip322_signatures"].as_array().unwrap() {
            assert!(
                matches!(
                    verification_outcome(&req, Network::Bitcoin, signature.as_str().unwrap()),
                    FullProofVerificationOutcomeV1::Inconclusive { .. }
                ),
                "{}",
                row["type"]
            );
            count += 1;
        }
    }
    assert!(count >= 6);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn full_domain_rejects_spends_mutations_undefined_modes_and_encoding_confusion() {
    for kind in [
        PaymentAddressType::Legacy,
        PaymentAddressType::NestedSegwit,
        PaymentAddressType::NativeSegwit,
    ] {
        let w = wallet(kind, 0);
        for address in [
            w.peek_payment_address(0).unwrap(),
            w.peek_taproot_address(0),
        ] {
            let req = request(address.to_string());
            let proof = w.sign_message_full(&req).unwrap();
            let tx = transaction(&proof);
            for mutate in 0..10 {
                let mut bad = tx.clone();
                match mutate {
                    0 => bad.input[0].previous_output.vout = 1,
                    1 => bad.input[0].previous_output.txid = Txid::from_byte_array([9; 32]),
                    2 => bad.output[0].value = Amount::from_sat(1),
                    3 => bad.output[0].script_pubkey = address.script_pubkey(),
                    4 => bad.output.push(bad.output[0].clone()),
                    5 => bad.input.push(bad.input[0].clone()),
                    6 => bad.version = transaction::Version::ONE,
                    7 => bad.lock_time = absolute::LockTime::from_consensus(1),
                    8 => bad.input[0].sequence = Sequence::MAX,
                    _ => bad.input[0].witness.push([0x50, 1]),
                }
                assert!(
                    verify(&req, Network::Regtest, &encoded(&bad)).is_err(),
                    "mutation {mutate}"
                );
            }
            for bad in [
                proof.replacen("ful", "smp", 1),
                proof.replacen("ful", "pof", 1),
                proof[3..].into(),
                format!("{proof} "),
                format!("{proof}AAAA"),
                "fulAAAAAP7///8/".into(),
                format!("ful{}", "A".repeat(MAX_ENCODED_PROOF)),
            ] {
                assert!(verify(&req, Network::Regtest, &bad).is_err());
            }
            // Modify actual signature suffixes, not just the outer transaction.
            for flag in [0, 2, 3, 0x81, 0x82, 0x83, 0xff] {
                let mut bad = tx.clone();
                if address.script_pubkey().is_p2pkh() {
                    let mut stack = pushes(&bad.input[0].script_sig).unwrap();
                    *stack[0].last_mut().unwrap() = flag;
                    bad.input[0].script_sig = Builder::new()
                        .push_slice(push(stack[0].clone()).unwrap())
                        .push_slice(push(stack[1].clone()).unwrap())
                        .into_script();
                } else {
                    let mut stack = bad.input[0].witness.to_vec();
                    if address.script_pubkey().is_p2tr() {
                        stack[0].push(flag);
                    } else {
                        *stack[0].last_mut().unwrap() = flag;
                    }
                    bad.input[0].witness = Witness::from_slice(&stack);
                }
                assert!(verify(&req, Network::Regtest, &encoded(&bad)).is_err());
            }
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn full_request_is_strict_bounded_owned_and_lock_respecting() {
    let mut w = wallet(PaymentAddressType::NativeSegwit, 0);
    let req = request(w.peek_taproot_address(0).to_string());
    let sibling = wallet(PaymentAddressType::NativeSegwit, 1);
    let mut changed = req.clone();
    changed.address = sibling.peek_taproot_address(0).to_string();
    assert_eq!(w.sign_message_full(&changed), Err(Error::AddressNotOwned));
    changed = req.clone();
    changed.message = "é".repeat(MAX_MESSAGE_BYTES / 2) + "a";
    assert_eq!(w.sign_message_full(&changed), Err(Error::InvalidRequest));
    for (field, value) in [
        ("psbt", serde_json::json!("not a proof")),
        ("isMessage", serde_json::json!(true)),
        ("scheme", serde_json::json!("bip322-simple")),
        ("format", serde_json::json!("bare-base64")),
        ("txVersion", serde_json::json!(1)),
        ("encoding", serde_json::json!("hex")),
    ] {
        let mut json = serde_json::to_value(&req).unwrap();
        json[field] = value;
        if let Ok(parsed) = serde_json::from_value::<FullMessageRequestV1>(json) {
            assert!(w.sign_message_full(&parsed).is_err());
        }
    }
    changed = req.clone();
    changed.selected_outpoints = Some(vec![]);
    assert!(w.sign_message_full(&changed).is_err());
    w.lock_private_material();
    assert_eq!(w.sign_message_full(&req), Err(Error::CapabilityMissing));
    let watch = WalletBuilder::from_watch_only(Network::Regtest)
        .with_watch_address(&req.address)
        .unwrap()
        .build()
        .unwrap();
    assert!(watch.sign_message_full(&req).is_err());
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn selected_two_family_funds_proof_is_offline_and_preserves_wallet() {
    let (w, req) = funds_fixture();
    let before = serde_json::to_value(w.export_changeset().unwrap()).unwrap();
    let expected = w.message_funds_selection(&req).unwrap();
    assert_eq!(expected.len(), 2);
    let proof = w.sign_message_funds_offline(&req).unwrap();
    let verified = verify(&req, Network::Regtest, &proof).unwrap();
    assert_eq!(verified.selected_outputs, expected);
    assert!(!verified.current_unspent_established);
    let psbt = Psbt::deserialize(&decode(&proof, "pof").unwrap()).unwrap();
    assert_eq!(psbt.unsigned_tx.input.len(), 3);
    assert!(psbt
        .inputs
        .iter()
        .all(|i| i.bip32_derivation.is_empty() && i.tap_key_origins.is_empty()));
    assert_eq!(
        serde_json::to_value(w.export_changeset().unwrap()).unwrap(),
        before
    );
    let mut full = req.clone();
    full.scheme = FullProofScheme::Bip322Full;
    full.selected_outpoints = None;
    full.purpose = None;
    assert!(verify(&full, Network::Regtest, &proof).is_err());
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn funds_selection_cannot_grow_reorder_cross_accounts_or_hide_metadata() {
    let (w, req) = funds_fixture();
    let proof = w.sign_message_funds_offline(&req).unwrap();
    for mutate in 0..7 {
        let mut bad = req.clone();
        match mutate {
            0 => bad.selected_outpoints = None,
            1 => bad.selected_outpoints = Some(vec![]),
            2 => bad.selected_outpoints.as_mut().unwrap().reverse(),
            3 => {
                let first = bad.selected_outpoints.as_ref().unwrap()[0].clone();
                bad.selected_outpoints.as_mut().unwrap().push(first);
            }
            4 => {
                bad.selected_outpoints.as_mut().unwrap()[0] =
                    format!("{}:0", Txid::from_byte_array([33; 32]));
            }
            5 => bad.purpose = Some(" ".into()),
            _ => {
                bad.address = wallet(PaymentAddressType::NativeSegwit, 1)
                    .peek_taproot_address(0)
                    .to_string();
            }
        }
        assert!(
            verify(&bad, Network::Regtest, &proof).is_err(),
            "selection mutation {mutate}"
        );
        if mutate != 2 {
            assert!(w.sign_message_funds_offline(&bad).is_err());
        }
    }
    let original = Psbt::deserialize(&decode(&proof, "pof").unwrap()).unwrap();
    for mutate in 0..7 {
        let mut bad = original.clone();
        match mutate {
            0 => bad.inputs[1].witness_utxo.as_mut().unwrap().value = Amount::from_sat(1),
            1 => {
                bad.inputs[1].witness_utxo.as_mut().unwrap().script_pubkey =
                    w.peek_taproot_address(0).script_pubkey();
            }
            2 => bad.inputs[1].witness_utxo = None,
            3 => {
                bad.unsigned_tx.input.remove(0);
            }
            4 => {
                bad.unsigned_tx
                    .output
                    .push(bad.unsigned_tx.output[0].clone());
            }
            5 => {
                bad.inputs[1].sighash_type = Some(EcdsaSighashType::All.into());
            }
            _ => {
                bad.inputs[1].unknown.insert(
                    bitcoin::psbt::raw::Key {
                        type_value: 0x50,
                        key: vec![],
                    },
                    vec![1],
                );
            }
        }
        assert!(
            verify(
                &req,
                Network::Regtest,
                &format!("pof{}", STANDARD.encode(bad.serialize()))
            )
            .is_err(),
            "proof mutation {mutate}"
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn funds_hostile_counts_are_rejected_before_generic_decoding() {
    let (_, req) = funds_fixture();
    for bytes in [
        b"psbt\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff".to_vec(),
        b"psbt\xff\x01\x00\x09\x00\x00\x00\x00\xfe\xff\xff\xff\x3f".to_vec(),
        vec![0; 300],
    ] {
        assert!(verify(
            &req,
            Network::Regtest,
            &format!("pof{}", STANDARD.encode(bytes))
        )
        .is_err());
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn resolved_funds_authority_refuses_changed_request_generation_source_and_time() {
    // Fabricated observations below are exclusively negative tests inside this
    // private module. Production consumers cannot construct this opaque type;
    // the native HTTP test exercises its real resolver and positive signing.
    for case in 0..8 {
        let (mut w, req) = funds_fixture();
        let now = crate::builder::wasm_now_secs();
        let capture = w.capture_message_funds(&req).unwrap();
        let observation = FundsChainObservationV1 {
            selected_outputs: capture.selected.clone(),
            height: 200,
            tip_hash: "test-only-negative-observation".into(),
            started_at_unix: now,
            finished_at_unix: now,
        };
        let mut resolved = ResolvedFundsProof {
            capture,
            source: "http://127.0.0.1:1".into(),
            observation,
        };
        let mut changed = req.clone();
        match case {
            0 => changed.message.push('!'),
            1 => changed.purpose = Some("Changed disclosure purpose".into()),
            2 => changed.sequence = 1,
            3 => changed.selected_outpoints.as_mut().unwrap().reverse(),
            4 => w.invalidate_interoperability_reviews(),
            5 => resolved.source = "http://127.0.0.1:2".into(),
            6 => resolved.observation.started_at_unix = now.saturating_sub(31),
            _ => resolved.observation.finished_at_unix = now.saturating_add(10),
        }
        assert_eq!(
            w.sign_message_funds_observed(&changed, resolved, "http://127.0.0.1:1"),
            Err(Error::FundsSpentOrStale),
            "case {case}"
        );
    }
}

#[cfg(target_arch = "wasm32")]
fn wasm_handle(wallet: ZincWallet, kind: PaymentAddressType) -> crate::ZincWasmWallet {
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };
    // Reuse the existing raw-seed test pattern. Wrapper material is never used
    // by these APIs; the actual signing authority lives in the inner test wallet.
    crate::ZincWasmWallet {
        inner: Rc::new(RefCell::new(wallet)),
        sync_reads: Default::default(),
        material: crate::WalletMaterial::Hardware {
            fingerprint: [0; 4],
        },
        state: Cell::new(crate::WalletState {
            network: Network::Regtest,
            scheme: AddressScheme::Dual,
            derivation_mode: crate::DerivationMode::Account,
            payment_address_type: kind,
            account_index: 0,
        }),
        vitality: crate::VITALITY_MAGIC,
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen_test::wasm_bindgen_test]
fn wasm_full_binding_signs_four_families_without_funds_or_duplicate_field_fallback() {
    for kind in [
        PaymentAddressType::Legacy,
        PaymentAddressType::NestedSegwit,
        PaymentAddressType::NativeSegwit,
    ] {
        let w = wallet(kind, 0);
        let requests = [
            request(w.peek_payment_address(0).unwrap().to_string()),
            request(w.peek_taproot_address(0).to_string()),
        ];
        let mut handle = wasm_handle(w, kind);
        for req in requests {
            let json = serde_json::to_string(&req).unwrap();
            let signature = handle.sign_message_proof(&json).unwrap();
            verify(&req, Network::Regtest, &signature).unwrap();
            let duplicate = json.replacen('{', "{\"version\":1,", 1);
            assert!(handle.sign_message_proof(&duplicate).is_err());
            let mut bad = serde_json::to_value(&req).unwrap();
            bad["psbt"] = serde_json::json!("ordinary spend");
            assert!(handle.sign_message_proof(&bad.to_string()).is_err());
        }
        let req = request(handle.inner.borrow().peek_taproot_address(0).to_string());
        let json = serde_json::to_string(&req).unwrap();
        let guard = handle.inner.borrow_mut();
        assert!(handle
            .sign_message_proof(&json)
            .unwrap_err()
            .as_string()
            .unwrap()
            .contains("Wallet busy"));
        drop(guard);
        handle.lock_private_material().unwrap();
        assert!(handle.sign_message_proof(&json).is_err());
    }
    let (w, req) = funds_fixture();
    let handle = wasm_handle(w, PaymentAddressType::NativeSegwit);
    assert!(
        handle
            .sign_message_proof(&serde_json::to_string(&req).unwrap())
            .is_err(),
        "funds proof must never use the synchronous full/simple path"
    );
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen_test::wasm_bindgen_test]
async fn wasm_funds_binding_allows_lock_before_backend_poll_and_retires_the_capture() {
    for sign in [false, true] {
        let (w, req) = funds_fixture();
        let mut handle = wasm_handle(w, PaymentAddressType::NativeSegwit);
        let json = serde_json::to_string(&req).unwrap();
        let promise = if sign {
            handle.sign_message_funds_proof(&json, "http://127.0.0.1:1".into())
        } else {
            handle.prepare_message_funds_proof(&json, "http://127.0.0.1:1".into())
        }
        .unwrap();
        handle.lock_private_material().unwrap();
        let error = wasm_bindgen_futures::JsFuture::from(promise)
            .await
            .unwrap_err();
        assert_eq!(error.as_string().unwrap(), "message.funds_spent_or_stale");
        assert!(handle.sign_message_proof(&json).is_err());
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "explicit public proof export for the independent consumer"]
fn export_public_full_funds_proofs() {
    let path = std::env::var("ZINC_MESSAGE_PROOF_EXPORT").unwrap();
    let mut rows = Vec::new();
    for kind in [
        PaymentAddressType::Legacy,
        PaymentAddressType::NestedSegwit,
        PaymentAddressType::NativeSegwit,
    ] {
        let w = wallet(kind, 0);
        let req = request(w.peek_payment_address(0).unwrap().to_string());
        rows.push(
            serde_json::json!({"request":req,"signature":w.sign_message_full(&req).unwrap()}),
        );
    }
    let (w, req) = funds_fixture();
    let mut full = req.clone();
    full.scheme = FullProofScheme::Bip322Full;
    full.selected_outpoints = None;
    full.purpose = None;
    rows.push(serde_json::json!({"request":full,"signature":w.sign_message_full(&full).unwrap()}));
    rows.push(serde_json::json!({"request":req,"signature":w.sign_message_funds_offline(&req).unwrap(),"selectedOutputs":w.message_funds_selection(&req).unwrap()}));
    std::fs::write(path, serde_json::to_vec_pretty(&rows).unwrap()).unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn current_funds_observations_authenticate_prevouts_and_refuse_spent_stale_wrong_chain() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    for scenario in [
        "valid",
        "spent",
        "unconfirmed",
        "wrong-chain",
        "wrong-tx",
        "wrong-block",
        "changed-tip",
        "backend-outage",
    ] {
        let (w, req) = funds_fixture();
        let selected = w.message_funds_selection(&req).unwrap();
        let txid = OutPoint::from_str(&selected[0].outpoint).unwrap().txid;
        let tx = w.vault_wallet.tx_graph().get_tx(txid).unwrap();
        let mut server = mockito::Server::new_async().await;
        let genesis = bitcoin::blockdata::constants::genesis_block(if scenario == "wrong-chain" {
            Network::Bitcoin
        } else {
            Network::Regtest
        })
        .block_hash();
        let _genesis = server
            .mock("GET", "/block-height/0")
            .with_body(genesis.to_string())
            .create_async()
            .await;
        let reads = Arc::new(AtomicUsize::new(0));
        let calls = reads.clone();
        let _height = server
            .mock("GET", "/blocks/tip/height")
            .with_body_from_request(move |_| {
                if scenario == "changed-tip" && calls.fetch_add(1, Ordering::SeqCst) > 0 {
                    "201".into()
                } else {
                    "200".into()
                }
            })
            .create_async()
            .await;
        let hash = bitcoin::BlockHash::from_byte_array([7; 32]);
        let _hash = server
            .mock("GET", "/block-height/200")
            .with_body(hash.to_string())
            .create_async()
            .await;
        let raw = if scenario == "wrong-tx" {
            let mut bad = (*tx).clone();
            bad.output[0].value = Amount::from_sat(1);
            consensus::serialize(&bad)
        } else {
            consensus::serialize(tx.as_ref())
        };
        let _tx = server
            .mock("GET", format!("/tx/{txid}/raw").as_str())
            .with_status(if scenario == "backend-outage" {
                503
            } else {
                200
            })
            .with_body(raw)
            .create_async()
            .await;
        let _status=server.mock("GET",format!("/tx/{txid}/status").as_str()).with_body(serde_json::json!({"confirmed":scenario!="unconfirmed","block_height":200,"block_hash":if scenario=="wrong-block"{bitcoin::BlockHash::from_byte_array([8;32])}else{hash},"block_time":1000}).to_string()).create_async().await;
        let _out0 = server
            .mock("GET", format!("/tx/{txid}/outspend/0").as_str())
            .with_body(serde_json::json!({"spent":scenario=="spent"}).to_string())
            .create_async()
            .await;
        let _out1 = server
            .mock("GET", format!("/tx/{txid}/outspend/1").as_str())
            .with_body("{\"spent\":false}")
            .create_async()
            .await;
        let result = w.observe_message_funds(&req, &server.url()).await;
        if scenario == "valid" {
            let observation = result.unwrap();
            assert_eq!(observation.selected_outputs, selected);
            assert_eq!(observation.height, 200);
            assert_eq!(observation.tip_hash, hash.to_string());
            let proof = w.sign_message_funds(&req, &server.url()).await.unwrap();
            assert_eq!(
                verify(&req, Network::Regtest, &proof)
                    .unwrap()
                    .selected_outputs,
                selected
            );
        } else {
            assert_eq!(
                result,
                Err(if scenario == "backend-outage" {
                    Error::BackendUnavailable
                } else {
                    Error::FundsSpentOrStale
                }),
                "{scenario}"
            );
        }
    }
}
