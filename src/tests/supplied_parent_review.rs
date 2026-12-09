//! End-to-end synthetic review tests. Never call a wallet signer or broadcaster.
use crate::builder::{AddressScheme, PaymentAddressType};
use crate::psbt_batch::{ParentEvidenceV1, ParentTransactionV1, PsbtBatchRequestV1};
use crate::tests::scoped_signing::{batch_entry, encode, ready_utxos, setup_versioned};
use bitcoin::{Amount, OutPoint, Psbt, Transaction, TxIn, TxOut};

async fn review_case(
    case: &str,
    explicit: bool,
    payment: PaymentAddressType,
    count: usize,
) -> Option<serde_json::Value> {
    // Reuse existing public synthetic setup material. The helper's discarded
    // foreign signature is not carried into this entirely unsigned request.
    let (mut wallet, original, foreign) = setup_versioned(
        AddressScheme::Dual,
        payment,
        bitcoin::transaction::Version::TWO,
        1000,
    );
    ready_utxos(&mut wallet);
    let generations = (
        wallet.chain_state_generation(),
        wallet.asset_data_generation(),
    );
    let own_op = original.unsigned_tx.input[1].previous_output;
    let own_prev = original.spend_utxo(1).unwrap().clone();
    let mut roots = Vec::new();
    let mut parents = Vec::new();
    let mut ids = Vec::new();
    let co_located = case == "co-located";
    for i in 0..count {
        let mut root = foreign.clone();
        root.lock_time = bitcoin::absolute::LockTime::from_consensus(i as u32);
        let parent = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(root.compute_txid(), 0),
                ..Default::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: root.output[0].script_pubkey.clone(),
                },
                TxOut {
                    value: Amount::from_sat(600),
                    script_pubkey: root.output[0].script_pubkey.clone(),
                },
                TxOut {
                    value: Amount::from_sat(9000),
                    script_pubkey: root.output[0].script_pubkey.clone(),
                },
            ],
        };
        ids.push(format!("{}i0", root.compute_txid()));
        if co_located {
            ids.push(format!("{}i1", root.compute_txid()));
        }
        roots.push(root);
        parents.push(parent);
    }
    let mut intermediates = Vec::new();
    if case == "deep" || case == "embedded-deep" || case == "mixed" {
        for parent in &mut parents {
            let middle = parent.clone();
            *parent = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: [0, 1]
                    .map(|vout| TxIn {
                        previous_output: OutPoint::new(middle.compute_txid(), vout),
                        ..Default::default()
                    })
                    .to_vec(),
                output: middle.output[..2].to_vec(),
            };
            intermediates.push(middle);
        }
    }
    let mut coins: Vec<_> = parents
        .iter()
        .map(|p| (OutPoint::new(p.compute_txid(), 1), p.output[1].clone()))
        .collect();
    coins.extend(
        parents
            .iter()
            .map(|p| (OutPoint::new(p.compute_txid(), 0), p.output[0].clone())),
    );
    coins.push((own_op, own_prev.clone()));
    let mut outputs = vec![TxOut {
        value: Amount::from_sat(600 * count as u64),
        script_pubkey: foreign.output[0].script_pubkey.clone(),
    }];
    for _ in 0..count {
        outputs.push(TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: wallet.peek_taproot_address(0).script_pubkey(),
        });
    }
    outputs.push(TxOut {
        value: Amount::from_sat(4000 * count as u64),
        script_pubkey: foreign.output[0].script_pubkey.clone(),
    });
    outputs.push(TxOut {
        value: Amount::from_sat(19_000 - 4000 * count as u64),
        script_pubkey: own_prev.script_pubkey.clone(),
    });
    if case == "lost-carrier" {
        outputs[1].value = Amount::from_sat(9999);
        outputs[count + 1].value = Amount::from_sat(4000 * count as u64 + 1);
    }
    if case == "external-carrier" {
        outputs[1].script_pubkey = foreign.output[0].script_pubkey.clone();
    }
    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: coins
            .iter()
            .map(|(op, _)| TxIn {
                previous_output: *op,
                ..Default::default()
            })
            .collect(),
        output: outputs,
    })
    .unwrap();
    for (input, (_, prev)) in psbt.inputs.iter_mut().zip(&coins) {
        input.witness_utxo = Some(prev.clone());
    }
    psbt.inputs[count * 2]
        .redeem_script
        .clone_from(&original.inputs[1].redeem_script);
    if case.starts_with("embedded") {
        for (i, parent) in parents.iter().enumerate() {
            psbt.inputs[i].non_witness_utxo = Some(parent.clone());
            psbt.inputs[count + i].non_witness_utxo = Some(parent.clone());
        }
    }
    let mut entry = batch_entry("unsigned-review", &psbt, count * 2, false);
    if case == "provider-caption" {
        entry.caption = Some("Another provider on https://other.example".into());
    }
    if explicit {
        entry.purchase = Some(crate::purchase::PurchaseDeclarationV1 {
            inscription_ids: ids.clone(),
            review_id: None,
        });
    }
    if !["embedded", "missing", "published"].contains(&case) {
        entry.parent_evidence = Some(ParentEvidenceV1 {
            version: 1,
            transactions: parents
                .iter()
                .filter(|_| case != "embedded-deep")
                .chain(intermediates.iter())
                .map(|p| ParentTransactionV1 {
                    txid: p.compute_txid().to_string(),
                    raw_tx_hex: hex::encode(bitcoin::consensus::serialize(p)),
                })
                .collect(),
        });
    }
    if case == "unconfirmed-reveal" {
        entry.purchase.as_mut().unwrap().inscription_ids =
            vec![format!("{}i0", parents[0].compute_txid())];
    }
    if case == "hardware" {
        crate::review_authority::use_hardware_profile(&mut wallet);
    }
    let capture = if case == "hardware" {
        wallet.capture_external_generic_psbt_review(&entry)
    } else if explicit {
        wallet.capture_purchase_review(&entry)
    } else {
        wallet.capture_generic_psbt_review(&entry)
    }
    .unwrap();
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    for route in ["/blocks/tip/height", "/blockheight"] {
        server
            .mock("GET", route)
            .with_body("100")
            .create_async()
            .await;
    }
    server
        .mock("GET", "/block-height/0")
        .with_body(
            bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                .block_hash()
                .to_string(),
        )
        .create_async()
        .await;
    server
        .mock("GET", "/block-height/100")
        .with_body("00".repeat(32))
        .create_async()
        .await;
    let published = case == "published";
    for middle in &intermediates {
        let id = middle.compute_txid();
        server
            .mock("GET", format!("/tx/{id}/raw").as_str())
            .with_status(if case == "mixed" { 200 } else { 404 })
            .with_body(bitcoin::consensus::serialize(middle))
            .create_async()
            .await;
        server
            .mock("GET", format!("/tx/{id}/status").as_str())
            .with_body("{\"confirmed\":false}")
            .create_async()
            .await;
        for vout in 0..2 {
            server
                .mock("GET", format!("/tx/{id}/outspend/{vout}").as_str())
                .with_status(if case == "mixed" { 200 } else { 404 })
                .with_body("{\"spent\":false}")
                .create_async()
                .await;
        }
    }
    for (i, (parent, root)) in parents.iter().zip(&roots).enumerate() {
        let pid = parent.compute_txid();
        let rid = root.compute_txid();
        server
            .mock("GET", format!("/tx/{pid}/raw").as_str())
            .with_status(if published { 200 } else { 404 })
            .with_body(bitcoin::consensus::serialize(parent))
            .create_async()
            .await;
        server
            .mock("GET", format!("/tx/{pid}/status").as_str())
            .with_body("{\"confirmed\":false}")
            .create_async()
            .await;
        for vout in 0..2 {
            server
                .mock("GET", format!("/tx/{pid}/outspend/{vout}").as_str())
                .with_status(if published { 200 } else { 404 })
                .with_body("{\"spent\":false}")
                .create_async()
                .await;
        }
        server
            .mock("GET", format!("/tx/{rid}/raw").as_str())
            .with_body(bitcoin::consensus::serialize(root))
            .create_async()
            .await;
        server.mock("GET",format!("/tx/{rid}/status").as_str()).with_body(serde_json::json!({"confirmed":true,"block_height":100,"block_hash":"00".repeat(32)}).to_string()).create_async().await;
        server.mock("GET",format!("/tx/{rid}/outspend/0").as_str()).with_body(serde_json::json!({"spent":published || case=="mixed" || case=="conflict","txid":if case=="conflict"{"99".repeat(32)}else if !intermediates.is_empty(){intermediates[i].compute_txid().to_string()}else{pid.to_string()},"vin":0}).to_string()).create_async().await;
        for index in 0..if co_located { 2 } else { 1 } {
            let id = format!("{rid}i{index}");
            server.mock("GET",format!("/inscription/{id}").as_str()).with_body(serde_json::json!({"id":id,"number":i+1,"satpoint":format!("{rid}:0:{}", if case == "lost-root-inscription" { 15000 } else { 0 }),"value":20000,"content_type":"image/png"}).to_string()).create_async().await;
        }
    }
    let root_rows:Vec<_>=roots.iter().enumerate().map(|(i,root)|{let rid=root.compute_txid();serde_json::json!({"indexed":true,"outpoint":format!("{rid}:0"),"transaction":rid.to_string(),"value":20000,"address":bitcoin::Address::from_script(&root.output[0].script_pubkey,bitcoin::Network::Regtest).unwrap().to_string(),"sat_ranges":[[100_001+i as u64*30000,120_001+i as u64*30000]],"inscriptions":if co_located{vec![format!("{rid}i0"),format!("{rid}i1")]}else{vec![format!("{rid}i0")]},"runes":{}})}).collect();
    server
        .mock("POST", "/outputs")
        .with_body(serde_json::to_string(&root_rows).unwrap())
        .create_async()
        .await;
    let resolved = capture
        .resolve(
            &crate::ordinals::OrdClient::new(server.url()),
            &server.url(),
        )
        .await;
    if case == "unconfirmed-reveal" {
        let err = resolved.err().unwrap();
        assert_eq!(
            crate::review_facts::parse_review_blocked_error(&err)
                .unwrap()
                .code
                .upstream_code(),
            "REVIEW_NAMED_INSCRIPTION_UNCONFIRMED"
        );
        return None;
    }
    if case == "missing" && !explicit {
        let reviewed = wallet
            .apply_generic_psbt_review(resolved.expect("bounded review candidate"))
            .unwrap();
        assert_eq!(reviewed.evidence_status, "wallet-bounded");
        assert!(reviewed.analysis.wallet_bound.is_some());
        assert!(!reviewed.analysis.assets_verified);
        assert!(!reviewed.analysis.sat_flow_reliable);
        assert!(reviewed.analysis.inscription_destinations.is_empty());
        assert!(reviewed
            .analysis
            .inputs
            .iter()
            .all(|input| input.inscriptions.is_empty()));
        let request = PsbtBatchRequestV1 {
            version: 1,
            review: None,
            entries: vec![entry],
        };
        assert!(
            wallet.preflight_psbt_batch_plan(&request).unwrap().entries[0]
                .review_facts
                .wallet_bound
                .is_some()
        );
        return None;
    }
    if case == "missing" || case == "conflict" || case == "lost-root-inscription" {
        let err = resolved.err().unwrap();
        let code = crate::review_facts::parse_review_blocked_error(&err)
            .unwrap()
            .code
            .upstream_code();
        assert_eq!(
            code,
            if case == "missing" {
                "REVIEW_PARENT_UNAVAILABLE"
            } else if case == "lost-root-inscription" {
                "REVIEW_UNSUPPORTED_REQUEST"
            } else {
                "REVIEW_OUTPOINT_SPENT"
            }
        );
        return None;
    }
    let resolved = resolved.unwrap_or_else(|err| panic!("{case}: resolution {err}"));
    let mut core_review = serde_json::Value::Null;
    let review = if explicit {
        wallet.apply_purchase_review(resolved).map(|r| {
            core_review = serde_json::to_value(&r).unwrap();
            entry.purchase.as_mut().unwrap().review_id = Some(r.action.review_id.clone());
            r.analysis
        })
    } else {
        wallet.apply_generic_psbt_review(resolved).map(|r| {
            core_review = serde_json::to_value(&r).unwrap();
            r.analysis
        })
    };
    if case == "lost-carrier" || case == "external-carrier" || case == "hardware" {
        assert!(review.is_err(), "postage and owned destination required");
        return None;
    }
    let review = review.unwrap_or_else(|err| panic!("{case}: apply {err}"));
    assert!(!review.assets_verified);
    assert!(review.sat_flow_reliable);
    assert_eq!(review.inscriptions_burned.len(), 0);
    let pending = review.unconfirmed_delivery.as_ref().unwrap();
    assert_eq!(pending.inscription_ids.len(), ids.len());
    assert!(pending.incomplete_output_classification);
    for id in &ids {
        assert!(review.inscription_destinations[id].vout.is_some());
    }
    assert_eq!(encode(&psbt), entry.psbt, "no mutation of caller PSBT");
    let request = PsbtBatchRequestV1 {
        version: 1,
        entries: vec![entry.clone()],
        review: None,
    };
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    assert_eq!(
        plan.entries[0].review_facts.level,
        crate::ordinals::shield::WarningLevel::Warn
    );
    assert_eq!(plan.entries[0].operations.len(), 1);
    assert_eq!(plan.entries[0].operations[0].input_index, count * 2);
    assert!(plan.entries[0]
        .review_facts
        .reasons
        .iter()
        .any(|r| r.code == crate::review_facts::ReviewReasonCodeV1::UnconfirmedAncestry));
    plan.validate().unwrap();
    assert_eq!(
        generations,
        (
            wallet.chain_state_generation(),
            wallet.asset_data_generation()
        ),
        "review evidence cannot classify or mutate wallet outputs"
    );
    let mut bound = request.clone();
    bound.review = Some(plan.review_binding());
    let exported = serde_json::json!({"request":bound,"plan":plan,"coreReview":core_review});
    if let Some(evidence) = entry.parent_evidence.as_mut() {
        evidence.transactions.reverse();
        evidence.transactions[0].raw_tx_hex.push_str("00");
        let changed = PsbtBatchRequestV1 {
            version: 1,
            entries: vec![entry],
            review: None,
        };
        assert!(
            wallet.preflight_psbt_batch_plan(&changed).is_err(),
            "changed evidence cannot reuse review"
        );
    }
    Some(exported)
}
macro_rules! test_review {
    ($name:ident,$case:literal,$explicit:literal,$payment:ident,$count:literal) => {
        #[tokio::test]
        async fn $name() {
            let _ = review_case($case, $explicit, PaymentAddressType::$payment, $count).await;
        }
    };
}
test_review!(supplied_generic_native, "sidecar", false, NativeSegwit, 1);
test_review!(supplied_generic_nested, "sidecar", false, NestedSegwit, 1);
test_review!(supplied_explicit_native, "sidecar", true, NativeSegwit, 1);
test_review!(supplied_explicit_nested, "sidecar", true, NestedSegwit, 1);
test_review!(embedded_generic_parent, "embedded", false, NestedSegwit, 1);
test_review!(embedded_explicit_parent, "embedded", true, NativeSegwit, 1);
test_review!(
    published_unconfirmed_generic,
    "published",
    false,
    NativeSegwit,
    1
);
test_review!(multiple_generic_parents, "sidecar", false, NestedSegwit, 2);
test_review!(multiple_explicit_parents, "sidecar", true, NativeSegwit, 2);
test_review!(
    co_located_named_inscriptions,
    "co-located",
    false,
    NativeSegwit,
    1
);
test_review!(missing_generic_parent, "missing", false, NativeSegwit, 1);
test_review!(missing_explicit_parent, "missing", true, NestedSegwit, 1);
test_review!(conflicting_root_generic, "conflict", false, NativeSegwit, 1);
test_review!(conflicting_root_explicit, "conflict", true, NestedSegwit, 1);
test_review!(
    full_carrier_required,
    "lost-carrier",
    false,
    NativeSegwit,
    1
);
test_review!(
    vault_destination_required,
    "external-carrier",
    true,
    NativeSegwit,
    1
);

test_review!(
    new_reveal_identity_refused,
    "unconfirmed-reveal",
    true,
    NativeSegwit,
    1
);

test_review!(
    pending_hardware_requires_qualification,
    "hardware",
    false,
    NativeSegwit,
    1
);

test_review!(
    known_root_asset_must_reach_reviewed_inputs,
    "lost-root-inscription",
    false,
    NativeSegwit,
    1
);
test_review!(deep_supplied_closure, "deep", false, NestedSegwit, 1);
test_review!(
    embedded_parent_with_sidecar_ancestor,
    "embedded-deep",
    true,
    NativeSegwit,
    1
);
test_review!(
    mixed_visible_and_unpublished_ancestors,
    "mixed",
    false,
    NativeSegwit,
    1
);
#[tokio::test]
async fn provider_caption_cannot_change_ancestry_safety_or_delivery() {
    let first = review_case("sidecar", false, PaymentAddressType::NativeSegwit, 1)
        .await
        .unwrap();
    let other = review_case(
        "provider-caption",
        false,
        PaymentAddressType::NativeSegwit,
        1,
    )
    .await
    .unwrap();
    assert_eq!(
        first["coreReview"]["analysis"],
        other["coreReview"]["analysis"]
    );
    assert_eq!(
        first["plan"]["entries"][0]["reviewFacts"],
        other["plan"]["entries"][0]["reviewFacts"]
    );
    assert_ne!(
        first["plan"]["requestSha256"], other["plan"]["requestSha256"],
        "caption is bound but has no safety authority"
    );
}

#[tokio::test]
#[ignore = "explicit synthetic Core producer vector export; fresh output required"]
async fn export_supplied_parent_review_vector() {
    let path = std::env::var("ZINC_PARENT_REVIEW_OUTPUT").expect("fresh output path");
    let generic = review_case("sidecar", false, PaymentAddressType::NestedSegwit, 2)
        .await
        .unwrap();
    let purchase = review_case("sidecar", true, PaymentAddressType::NativeSegwit, 1)
        .await
        .unwrap();
    let published = review_case("published", false, PaymentAddressType::NativeSegwit, 2)
        .await
        .unwrap();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    serde_json::to_writer_pretty(
        file,
        &serde_json::json!({"version":1,"synthetic":true,"generic":generic,"purchase":purchase,"published":published}),
    )
    .unwrap();
}

/// Issue #201: confirmed 546-sat inscription on an uncommon sat moved intact
/// through an unpublished listing transaction (supplied via `non_witness_utxo`)
/// into a checkout PSBT that delivers all 546 sats to the buyer's ordinals
/// address. Verifies both explicit purchase and generic review, exact rare-sat
/// output attribution, witness-variant invariance, and fail-closed refusals.
async fn run_rare_sat_unpublished_case(case: &str, explicit: bool) {
    let (mut wallet, original, foreign) = setup_versioned(
        AddressScheme::Dual,
        PaymentAddressType::NativeSegwit,
        bitcoin::transaction::Version::TWO,
        1000,
    );
    ready_utxos(&mut wallet);
    let own_op = original.unsigned_tx.input[1].previous_output;
    let own_prev = original.spend_utxo(1).unwrap().clone();
    let seller_script = foreign.output[0].script_pubkey.clone();
    let buyer_ordinals = wallet.peek_taproot_address(0).script_pubkey();

    // Confirmed root holding the inscription on an uncommon sat (block 1 sat 0).
    let root_value: u64 = match case {
        "rare-sat-split-in-parent" => 1_546,
        "over-128-rare-sats" => 1_000,
        _ => 546,
    };
    let mut root = foreign.clone();
    root.output = vec![TxOut {
        value: Amount::from_sat(root_value),
        script_pubkey: seller_script.clone(),
    }];
    let root_id = root.compute_txid();
    let inscription_id = format!("{root_id}i0");

    // Optional second confirmed root for multi-root merge and external rare-sat checks.
    let mut second_root = foreign.clone();
    second_root.lock_time = bitcoin::absolute::LockTime::from_consensus(7);
    second_root.output = vec![TxOut {
        value: Amount::from_sat(600),
        script_pubkey: seller_script.clone(),
    }];
    let second_root_id = second_root.compute_txid();

    // Unpublished listing transaction (never broadcast -> Esplora returns 404).
    let listing_tx = match case {
        "multi-root-merge" => Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(root_id, 0),
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint::new(second_root_id, 0),
                    ..Default::default()
                },
            ],
            output: vec![TxOut {
                value: Amount::from_sat(1_146),
                script_pubkey: seller_script.clone(),
            }],
        },
        "rare-sat-split-in-parent" => Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(root_id, 0),
                ..Default::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: seller_script.clone(),
                },
                TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: seller_script.clone(),
                },
            ],
        },
        "rare-sat-external-input" => Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(root_id, 0),
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint::new(second_root_id, 0),
                    ..Default::default()
                },
            ],
            output: vec![
                TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: seller_script.clone(),
                },
                TxOut {
                    value: Amount::from_sat(600),
                    script_pubkey: seller_script.clone(),
                },
            ],
        },
        _ => {
            let mut tx = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(root_id, 0),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(root_value),
                    script_pubkey: seller_script.clone(),
                }],
            };
            if case == "witness-mutated" {
                // Witness carries an arbitrary ord-like envelope; txid is unchanged.
                tx.input[0].witness =
                    bitcoin::Witness::from_slice(&[vec![0, 99, 3, b'o', b'r', b'd', 104]]);
            }
            tx
        }
    };
    let listing_txid = listing_tx.compute_txid();

    let (coins, outputs, wallet_input_index) = match case {
        "rare-sat-external-input" => (
            vec![
                (OutPoint::new(listing_txid, 0), listing_tx.output[0].clone()),
                (OutPoint::new(listing_txid, 1), listing_tx.output[1].clone()),
                (own_op, own_prev.clone()),
            ],
            vec![
                TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: buyer_ordinals.clone(),
                },
                TxOut {
                    value: Amount::from_sat(4_600),
                    script_pubkey: seller_script.clone(),
                },
                TxOut {
                    value: Amount::from_sat(15_000),
                    script_pubkey: own_prev.script_pubkey.clone(),
                },
            ],
            2usize,
        ),
        "rare-sat-burned-to-fee" => (
            vec![
                (own_op, own_prev.clone()),
                (OutPoint::new(listing_txid, 0), listing_tx.output[0].clone()),
            ],
            vec![
                TxOut {
                    value: Amount::from_sat(4_000),
                    script_pubkey: seller_script.clone(),
                },
                TxOut {
                    value: Amount::from_sat(15_000),
                    script_pubkey: own_prev.script_pubkey.clone(),
                },
            ],
            0usize,
        ),
        "rare-sat-to-seller" => (
            vec![
                (OutPoint::new(listing_txid, 0), listing_tx.output[0].clone()),
                (own_op, own_prev.clone()),
            ],
            vec![
                TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: seller_script.clone(),
                },
                TxOut {
                    value: Amount::from_sat(4_000),
                    script_pubkey: seller_script.clone(),
                },
                TxOut {
                    value: Amount::from_sat(15_000),
                    script_pubkey: own_prev.script_pubkey.clone(),
                },
            ],
            1usize,
        ),
        _ => {
            let carrier_value = listing_tx.output[0].value.to_sat();
            (
                vec![
                    (OutPoint::new(listing_txid, 0), listing_tx.output[0].clone()),
                    (own_op, own_prev.clone()),
                ],
                vec![
                    TxOut {
                        value: Amount::from_sat(carrier_value),
                        script_pubkey: buyer_ordinals.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(4_000),
                        script_pubkey: seller_script.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(15_000),
                        script_pubkey: own_prev.script_pubkey.clone(),
                    },
                ],
                1usize,
            )
        }
    };

    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: coins
            .iter()
            .map(|(op, _)| TxIn {
                previous_output: *op,
                ..Default::default()
            })
            .collect(),
        output: outputs,
    })
    .unwrap();
    for (i, (input, (op, prev))) in psbt.inputs.iter_mut().zip(&coins).enumerate() {
        input.witness_utxo = Some(prev.clone());
        if op.txid == listing_txid {
            input.non_witness_utxo = Some(listing_tx.clone());
        }
        if i == wallet_input_index {
            input
                .redeem_script
                .clone_from(&original.inputs[1].redeem_script);
        }
    }

    let mut entry = batch_entry("rare-sat-unpublished", &psbt, wallet_input_index, false);
    if explicit {
        entry.purchase = Some(crate::purchase::PurchaseDeclarationV1 {
            inscription_ids: vec![inscription_id.clone()],
            review_id: None,
        });
    }

    let capture = if explicit {
        wallet.capture_purchase_review(&entry)
    } else {
        wallet.capture_generic_psbt_review(&entry)
    }
    .unwrap();

    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    for route in ["/blocks/tip/height", "/blockheight"] {
        server
            .mock("GET", route)
            .with_body("100")
            .create_async()
            .await;
    }
    server
        .mock("GET", "/block-height/0")
        .with_body(
            bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                .block_hash()
                .to_string(),
        )
        .create_async()
        .await;
    server
        .mock("GET", "/block-height/100")
        .with_body("00".repeat(32))
        .create_async()
        .await;

    // Listing tx is unpublished (404 on Esplora; supplied via non_witness_utxo).
    server
        .mock("GET", format!("/tx/{listing_txid}/raw").as_str())
        .with_status(404)
        .create_async()
        .await;
    server
        .mock("GET", format!("/tx/{listing_txid}/status").as_str())
        .with_status(404)
        .create_async()
        .await;
    for vout in 0..listing_tx.output.len() {
        server
            .mock(
                "GET",
                format!("/tx/{listing_txid}/outspend/{vout}").as_str(),
            )
            .with_status(404)
            .create_async()
            .await;
    }

    let mut roots = vec![root.clone()];
    if matches!(case, "multi-root-merge" | "rare-sat-external-input") {
        roots.push(second_root.clone());
    }
    for r in &roots {
        let rid = r.compute_txid();
        server
            .mock("GET", format!("/tx/{rid}/raw").as_str())
            .with_body(bitcoin::consensus::serialize(r))
            .create_async()
            .await;
        server
            .mock("GET", format!("/tx/{rid}/status").as_str())
            .with_body(
                serde_json::json!({
                    "confirmed": true,
                    "block_height": 100,
                    "block_hash": "00".repeat(32)
                })
                .to_string(),
            )
            .create_async()
            .await;
        server
            .mock("GET", format!("/tx/{rid}/outspend/0").as_str())
            .with_body(serde_json::json!({"spent": false}).to_string())
            .create_async()
            .await;
    }

    server
        .mock("GET", format!("/inscription/{inscription_id}").as_str())
        .with_body(
            serde_json::json!({
                "id": inscription_id,
                "number": 1,
                "satpoint": format!("{root_id}:0:0"),
                "value": root_value,
                "content_type": "image/png"
            })
            .to_string(),
        )
        .create_async()
        .await;

    let seller_addr = bitcoin::Address::from_script(&seller_script, bitcoin::Network::Regtest)
        .unwrap()
        .to_string();
    // Uncommon sat = block 1 first sat = 5_000_000_000.
    // Rare sat = difficulty adjustment block 2016 first sat = 2016 * 5_000_000_000.
    let uncommon_sat: u64 = 5_000_000_000;
    let rare_sat: u64 = 2_016 * 5_000_000_000;

    let root_sat_ranges: Vec<(u64, u64)> = match case {
        "rare-sat-split-in-parent" => vec![
            // Offset 0..600 common, offset 600 is uncommon (lands in listing output 1, NOT checkout).
            (100_000, 100_600),
            (uncommon_sat, uncommon_sat + 946),
        ],
        "rare-sat-external-input" => vec![(100_000, 100_546)],
        "over-128-rare-sats" => {
            // 129 distinct block-start uncommon sats + remaining common sats to reach 1000.
            let mut ranges: Vec<(u64, u64)> = (1..=129u64)
                .map(|h| (h * 5_000_000_000, h * 5_000_000_000 + 1))
                .collect();
            ranges.push((100_000, 100_000 + (1_000 - 129)));
            ranges
        }
        _ => vec![(uncommon_sat, uncommon_sat + root_value)],
    };

    let mut ord_rows = vec![serde_json::json!({
        "indexed": true,
        "outpoint": format!("{root_id}:0"),
        "transaction": root_id.to_string(),
        "value": root_value,
        "address": seller_addr,
        "sat_ranges": root_sat_ranges,
        "inscriptions": [inscription_id],
        "runes": if case == "unconfirmed-rune" {
            serde_json::json!({"UNCOMMONGOODS": {"amount": 1, "divisibility": 0}})
        } else {
            serde_json::json!({})
        }
    })];
    if matches!(case, "multi-root-merge" | "rare-sat-external-input") {
        let second_ranges = if case == "multi-root-merge" {
            // Rare sat at offset 100 within second_root (shifts to offset 646 after merge).
            vec![(200_000, 200_100), (rare_sat, rare_sat + 500)]
        } else {
            // Uncommon sat at offset 0 of second_root (goes to listing output 1 -> seller!).
            vec![(2 * 5_000_000_000, 2 * 5_000_000_000 + 600)]
        };
        ord_rows.push(serde_json::json!({
            "indexed": true,
            "outpoint": format!("{second_root_id}:0"),
            "transaction": second_root_id.to_string(),
            "value": 600,
            "address": seller_addr,
            "sat_ranges": second_ranges,
            "inscriptions": [],
            "runes": {}
        }));
    }
    if case == "unconfirmed-rune" {
        server
            .mock("GET", "/rune/UNCOMMONGOODS")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "id": "1:0",
                    "entry": {
                        "spaced_rune": "UNCOMMON•GOODS",
                        "divisibility": 0,
                        "symbol": "⧉"
                    },
                    "mintable": true
                })
                .to_string(),
            )
            .create_async()
            .await;
    }
    server
        .mock("POST", "/outputs")
        .with_body(serde_json::to_string(&ord_rows).unwrap())
        .create_async()
        .await;

    let resolved = capture
        .resolve(
            &crate::ordinals::OrdClient::new(server.url()),
            &server.url(),
        )
        .await;

    match case {
        "rare-sat-split-in-parent" => {
            let err = resolved.err().expect("must fail closed");
            assert_eq!(
                crate::review_facts::parse_review_blocked_error(&err)
                    .unwrap()
                    .code
                    .upstream_code(),
                "REVIEW_UNSUPPORTED_REQUEST"
            );
            return;
        }
        "over-128-rare-sats" => {
            let err = resolved.err().expect("must enforce rare-sat cap");
            assert_eq!(
                crate::review_facts::parse_review_blocked_error(&err)
                    .unwrap()
                    .code
                    .upstream_code(),
                "REVIEW_PARENT_RESOURCE_LIMIT"
            );
            return;
        }
        _ => {}
    }

    let resolved = resolved.unwrap_or_else(|err| panic!("{case}: resolve failed: {err}"));
    let analysis_res = if explicit {
        wallet.apply_purchase_review(resolved).map(|r| {
            entry.purchase.as_mut().unwrap().review_id = Some(r.action.review_id.clone());
            r.analysis
        })
    } else {
        wallet
            .apply_generic_psbt_review(resolved)
            .map(|r| r.analysis)
    };

    if matches!(
        case,
        "rare-sat-external-input" | "rare-sat-burned-to-fee" | "rare-sat-to-seller"
    ) {
        assert!(
            analysis_res.is_err(),
            "{case}: rare sat not preserved in buyer ordinals output must refuse"
        );
        return;
    }

    let analysis = analysis_res.unwrap_or_else(|err| panic!("{case}: apply failed: {err}"));
    assert!(!analysis.assets_verified);
    assert!(analysis.sat_flow_reliable);
    assert_eq!(analysis.inscriptions_burned.len(), 0);
    assert_eq!(analysis.rare_sats_burned.len(), 0);
    assert!(analysis.unconfirmed_delivery.is_some());
    assert!(analysis
        .findings
        .iter()
        .any(|f| f.code == crate::review_facts::FindingCode::UnconfirmedAncestry));
    assert!(analysis
        .findings
        .iter()
        .any(|f| f.code == crate::review_facts::FindingCode::RareSatMovement));

    let buyer_rare_sats = &analysis.outputs[0].rare_sats;
    if case == "multi-root-merge" {
        assert_eq!(buyer_rare_sats.len(), 2);
        assert_eq!(buyer_rare_sats[0].number, uncommon_sat);
        assert_eq!(buyer_rare_sats[0].offset, 0);
        assert_eq!(buyer_rare_sats[0].rarity, "uncommon");
        assert_eq!(
            buyer_rare_sats[0].inscriptions,
            vec![inscription_id.clone()]
        );
        assert_eq!(buyer_rare_sats[1].number, rare_sat);
        assert_eq!(buyer_rare_sats[1].offset, 646);
        assert_eq!(buyer_rare_sats[1].rarity, "rare");
        assert_eq!(buyer_rare_sats[1].inscriptions.len(), 0);
    } else {
        assert_eq!(buyer_rare_sats.len(), 1);
        assert_eq!(buyer_rare_sats[0].number, uncommon_sat);
        assert_eq!(buyer_rare_sats[0].offset, 0);
        assert_eq!(buyer_rare_sats[0].rarity, "uncommon");
        assert_eq!(
            buyer_rare_sats[0].inscriptions,
            vec![inscription_id.clone()]
        );
    }

    if case == "unconfirmed-rune" {
        let delivery = analysis.unconfirmed_delivery.as_ref().unwrap();
        assert_eq!(delivery.inscription_ids, vec![inscription_id.clone()]);
        assert_eq!(
            delivery.runes,
            vec![crate::ordinals::runes::RuneAmount::new("1:0".into(), 1)]
        );
        assert_eq!(analysis.outputs[0].runes.len(), 1);
        assert_eq!(analysis.outputs[0].runes[0].rune_id, "1:0");
        assert_eq!(analysis.outputs[0].runes[0].amount, "1");
        assert_eq!(
            analysis.outputs[0].runes[0].name.as_deref(),
            Some("UNCOMMON•GOODS")
        );
    }

    let request = PsbtBatchRequestV1 {
        version: 1,
        entries: vec![entry],
        review: None,
    };
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    assert_eq!(
        plan.entries[0].review_facts.level,
        crate::ordinals::shield::WarningLevel::Warn
    );
    assert!(plan.entries[0]
        .review_facts
        .reasons
        .iter()
        .any(|r| r.code == crate::review_facts::ReviewReasonCodeV1::UnconfirmedAncestry));
    plan.validate().unwrap();
}

#[tokio::test]
async fn rare_sat_inscription_unpublished_parent_explicit_purchase() {
    run_rare_sat_unpublished_case("valid", true).await;
}

#[tokio::test]
async fn rare_sat_inscription_unpublished_parent_generic_review() {
    run_rare_sat_unpublished_case("valid", false).await;
}

#[tokio::test]
async fn rare_sat_inscription_unpublished_parent_witness_independent() {
    run_rare_sat_unpublished_case("witness-mutated", true).await;
}

#[tokio::test]
async fn rare_sat_multi_root_merge_shifts_offsets_and_preserves_highest_rarity() {
    run_rare_sat_unpublished_case("multi-root-merge", true).await;
}

#[tokio::test]
async fn rare_sat_split_off_in_unpublished_parent_is_refused() {
    run_rare_sat_unpublished_case("rare-sat-split-in-parent", true).await;
}

#[tokio::test]
async fn rare_sat_on_non_inscription_input_to_seller_is_refused() {
    run_rare_sat_unpublished_case("rare-sat-external-input", true).await;
}

#[tokio::test]
async fn rare_sat_burned_to_fee_in_unpublished_checkout_is_refused() {
    run_rare_sat_unpublished_case("rare-sat-burned-to-fee", false).await;
}

#[tokio::test]
async fn rare_sat_sent_to_seller_in_unpublished_checkout_is_refused() {
    run_rare_sat_unpublished_case("rare-sat-to-seller", true).await;
}

#[tokio::test]
async fn rare_sat_over_128_cap_in_unpublished_parent_is_refused() {
    run_rare_sat_unpublished_case("over-128-rare-sats", true).await;
}

#[tokio::test]
async fn co_located_rune_on_rare_sat_inscription_unpublished_parent() {
    run_rare_sat_unpublished_case("unconfirmed-rune", true).await;
}

/// Comprehensive positive and adversarial coverage for confirmed runes traced
/// through unconfirmed/unpublished parent transactions.
async fn run_unconfirmed_rune_case(case: &str) {
    use ordinals::{Edict, Etching, RuneId, Runestone};

    let (mut wallet, original, foreign) = setup_versioned(
        AddressScheme::Dual,
        PaymentAddressType::NativeSegwit,
        bitcoin::transaction::Version::TWO,
        1000,
    );
    ready_utxos(&mut wallet);
    let own_op = original.unsigned_tx.input[1].previous_output;
    let own_prev = original.spend_utxo(1).unwrap().clone();
    let seller_script = foreign.output[0].script_pubkey.clone();
    let buyer_ordinals = wallet.peek_taproot_address(0).script_pubkey();
    let buyer_payment = own_prev.script_pubkey.clone();

    let dog_id = RuneId::new(840_000, 1).unwrap();
    let dog_str = dog_id.to_string();

    if case == "checkout-mixes-wallet-runes" {
        wallet
            .outpoint_runes
            .insert(own_op, vec![(dog_str.clone(), 50)]);
    }

    let mut root = foreign.clone();
    root.output = vec![TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: seller_script.clone(),
    }];
    let root_id = root.compute_txid();
    let inscription_id = format!("{root_id}i0");

    let mut second_root = foreign.clone();
    second_root.lock_time = bitcoin::absolute::LockTime::from_consensus(42);
    second_root.output = vec![TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: seller_script.clone(),
    }];
    let second_root_id = second_root.compute_txid();

    let cenotaph_script = || {
        bitcoin::ScriptBuf::from_bytes(vec![
            bitcoin::opcodes::all::OP_RETURN.to_u8(),
            bitcoin::opcodes::all::OP_PUSHNUM_13.to_u8(),
            0x02,
            126, // unrecognized even tag -> cenotaph
            0,
        ])
    };

    let mut sidecar_txs: Vec<Transaction> = Vec::new();
    let (checkout_foreign_inputs, checkout_outputs, wallet_input_index) =
        if case == "diamond-dag-recombine" {
            // root (10,000) -> P0 splits 3,000 (vout 0) + 7,000 (vout 1)
            // -> P1 forwards 3,000, P2 forwards 7,000 -> checkout recombines 10,000.
            let p0_rs = Runestone {
                edicts: vec![
                    Edict {
                        id: dog_id,
                        amount: 3_000,
                        output: 0,
                    },
                    Edict {
                        id: dog_id,
                        amount: 7_000,
                        output: 1,
                    },
                ],
                ..Runestone::default()
            };
            let p0 = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(root_id, 0),
                    ..Default::default()
                }],
                output: vec![
                    TxOut {
                        value: Amount::from_sat(546),
                        script_pubkey: seller_script.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(546),
                        script_pubkey: seller_script.clone(),
                    },
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: p0_rs.encipher(),
                    },
                ],
            };
            let p1 = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::from_consensus(1),
                input: vec![TxIn {
                    previous_output: OutPoint::new(p0.compute_txid(), 0),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: seller_script.clone(),
                }],
            };
            let p2 = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::from_consensus(2),
                input: vec![TxIn {
                    previous_output: OutPoint::new(p0.compute_txid(), 1),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: seller_script.clone(),
                }],
            };
            let p1_id = p1.compute_txid();
            let p2_id = p2.compute_txid();
            sidecar_txs.push(p0);
            sidecar_txs.push(p1.clone());
            sidecar_txs.push(p2.clone());
            let checkout_rs = Runestone {
                edicts: vec![Edict {
                    id: dog_id,
                    amount: 0,
                    output: 0,
                }],
                ..Runestone::default()
            };
            (
                vec![
                    (OutPoint::new(p1_id, 0), p1.output[0].clone(), Some(p1)),
                    (OutPoint::new(p2_id, 0), p2.output[0].clone(), Some(p2)),
                ],
                vec![
                    TxOut {
                        value: Amount::from_sat(546),
                        script_pubkey: buyer_ordinals.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(4_000),
                        script_pubkey: seller_script.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(15_000),
                        script_pubkey: buyer_payment.clone(),
                    },
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: checkout_rs.encipher(),
                    },
                ],
                2usize,
            )
        } else {
            let parent = match case {
                "seller-split-parent"
                | "witness-mutated"
                | "checkout-default-transfer-external"
                | "checkout-zero-to-buyer"
                | "checkout-to-payment-wallet"
                | "checkout-dust-rune-output"
                | "checkout-cenotaph"
                | "checkout-burn"
                | "checkout-mixes-wallet-runes" => {
                    let rs = Runestone {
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
                    };
                    let mut tx = Transaction {
                        version: bitcoin::transaction::Version::TWO,
                        lock_time: bitcoin::absolute::LockTime::ZERO,
                        input: vec![TxIn {
                            previous_output: OutPoint::new(root_id, 0),
                            ..Default::default()
                        }],
                        output: vec![
                            TxOut {
                                value: Amount::from_sat(546),
                                script_pubkey: seller_script.clone(),
                            },
                            TxOut {
                                value: Amount::from_sat(546),
                                script_pubkey: seller_script.clone(),
                            },
                            TxOut {
                                value: Amount::ZERO,
                                script_pubkey: rs.encipher(),
                            },
                        ],
                    };
                    if case == "witness-mutated" {
                        tx.input[0].witness =
                            bitcoin::Witness::from_slice(&[vec![0, 99, 3, b'o', b'r', b'd', 104]]);
                    }
                    tx
                }
                "checkout-split-explicit" => Transaction {
                    version: bitcoin::transaction::Version::TWO,
                    lock_time: bitcoin::absolute::LockTime::ZERO,
                    input: vec![TxIn {
                        previous_output: OutPoint::new(root_id, 0),
                        ..Default::default()
                    }],
                    output: vec![TxOut {
                        value: Amount::from_sat(546),
                        script_pubkey: seller_script.clone(),
                    }],
                },
                "ancestor-cenotaph" | "ancestor-cenotaph-without-root-runes" => Transaction {
                    version: bitcoin::transaction::Version::TWO,
                    lock_time: bitcoin::absolute::LockTime::ZERO,
                    input: vec![TxIn {
                        previous_output: OutPoint::new(root_id, 0),
                        ..Default::default()
                    }],
                    output: vec![
                        TxOut {
                            value: Amount::from_sat(546),
                            script_pubkey: seller_script.clone(),
                        },
                        TxOut {
                            value: Amount::ZERO,
                            script_pubkey: cenotaph_script(),
                        },
                    ],
                },
                "ancestor-mint" => {
                    let rs = Runestone {
                        mint: Some(dog_id),
                        ..Runestone::default()
                    };
                    Transaction {
                        version: bitcoin::transaction::Version::TWO,
                        lock_time: bitcoin::absolute::LockTime::ZERO,
                        input: vec![TxIn {
                            previous_output: OutPoint::new(root_id, 0),
                            ..Default::default()
                        }],
                        output: vec![
                            TxOut {
                                value: Amount::from_sat(546),
                                script_pubkey: seller_script.clone(),
                            },
                            TxOut {
                                value: Amount::ZERO,
                                script_pubkey: rs.encipher(),
                            },
                        ],
                    }
                }
                "ancestor-etching" => {
                    let rs = Runestone {
                        etching: Some(Etching {
                            premine: Some(1_000),
                            ..Etching::default()
                        }),
                        ..Runestone::default()
                    };
                    Transaction {
                        version: bitcoin::transaction::Version::TWO,
                        lock_time: bitcoin::absolute::LockTime::ZERO,
                        input: vec![TxIn {
                            previous_output: OutPoint::new(root_id, 0),
                            ..Default::default()
                        }],
                        output: vec![
                            TxOut {
                                value: Amount::from_sat(546),
                                script_pubkey: seller_script.clone(),
                            },
                            TxOut {
                                value: Amount::ZERO,
                                script_pubkey: rs.encipher(),
                            },
                        ],
                    }
                }
                "ancestor-burn-op-return" => {
                    let rs = Runestone {
                        edicts: vec![Edict {
                            id: dog_id,
                            amount: 100,
                            output: 1, // OP_RETURN index -> burn
                        }],
                        ..Runestone::default()
                    };
                    Transaction {
                        version: bitcoin::transaction::Version::TWO,
                        lock_time: bitcoin::absolute::LockTime::ZERO,
                        input: vec![TxIn {
                            previous_output: OutPoint::new(root_id, 0),
                            ..Default::default()
                        }],
                        output: vec![
                            TxOut {
                                value: Amount::from_sat(546),
                                script_pubkey: seller_script.clone(),
                            },
                            TxOut {
                                value: Amount::ZERO,
                                script_pubkey: rs.encipher(),
                            },
                        ],
                    }
                }
                "ancestor-all-to-seller-change" => {
                    let rs = Runestone {
                        edicts: vec![Edict {
                            id: dog_id,
                            amount: 0,
                            output: 1, // all runes go to unspent output 1
                        }],
                        ..Runestone::default()
                    };
                    Transaction {
                        version: bitcoin::transaction::Version::TWO,
                        lock_time: bitcoin::absolute::LockTime::ZERO,
                        input: vec![TxIn {
                            previous_output: OutPoint::new(root_id, 0),
                            ..Default::default()
                        }],
                        output: vec![
                            TxOut {
                                value: Amount::from_sat(546),
                                script_pubkey: seller_script.clone(),
                            },
                            TxOut {
                                value: Amount::from_sat(546),
                                script_pubkey: seller_script.clone(),
                            },
                            TxOut {
                                value: Amount::ZERO,
                                script_pubkey: rs.encipher(),
                            },
                        ],
                    }
                }
                "ancestor-edict-dos" => {
                    let rs = Runestone {
                        edicts: (0..257)
                            .map(|_| Edict {
                                id: dog_id,
                                amount: 1,
                                output: 0,
                            })
                            .collect(),
                        ..Runestone::default()
                    };
                    Transaction {
                        version: bitcoin::transaction::Version::TWO,
                        lock_time: bitcoin::absolute::LockTime::ZERO,
                        input: vec![TxIn {
                            previous_output: OutPoint::new(root_id, 0),
                            ..Default::default()
                        }],
                        output: vec![
                            TxOut {
                                value: Amount::from_sat(546),
                                script_pubkey: seller_script.clone(),
                            },
                            TxOut {
                                value: Amount::ZERO,
                                script_pubkey: rs.encipher(),
                            },
                        ],
                    }
                }
                "root-u128-overflow" => Transaction {
                    version: bitcoin::transaction::Version::TWO,
                    lock_time: bitcoin::absolute::LockTime::ZERO,
                    input: vec![
                        TxIn {
                            previous_output: OutPoint::new(root_id, 0),
                            ..Default::default()
                        },
                        TxIn {
                            previous_output: OutPoint::new(second_root_id, 0),
                            ..Default::default()
                        },
                    ],
                    output: vec![TxOut {
                        value: Amount::from_sat(546),
                        script_pubkey: seller_script.clone(),
                    }],
                },
                _ => unreachable!("{case}"),
            };
            let parent_id = parent.compute_txid();
            sidecar_txs.push(parent.clone());

            let outputs = match case {
                "checkout-split-explicit" => {
                    let rs = Runestone {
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
                    };
                    vec![
                        TxOut {
                            value: Amount::from_sat(546),
                            script_pubkey: buyer_ordinals.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(4_000),
                            script_pubkey: seller_script.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(15_000),
                            script_pubkey: buyer_payment.clone(),
                        },
                        TxOut {
                            value: Amount::ZERO,
                            script_pubkey: rs.encipher(),
                        },
                    ]
                }
                "checkout-default-transfer-external" => vec![
                    // No runestone; output 0 is seller's external address -> default transfer external!
                    TxOut {
                        value: Amount::from_sat(4_000),
                        script_pubkey: seller_script.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(546),
                        script_pubkey: buyer_ordinals.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(15_000),
                        script_pubkey: buyer_payment.clone(),
                    },
                ],
                "checkout-zero-to-buyer" => {
                    let rs = Runestone {
                        edicts: vec![Edict {
                            id: dog_id,
                            amount: 0,
                            output: 1, // all runes go to seller!
                        }],
                        ..Runestone::default()
                    };
                    vec![
                        TxOut {
                            value: Amount::from_sat(546),
                            script_pubkey: buyer_ordinals.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(4_000),
                            script_pubkey: seller_script.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(15_000),
                            script_pubkey: buyer_payment.clone(),
                        },
                        TxOut {
                            value: Amount::ZERO,
                            script_pubkey: rs.encipher(),
                        },
                    ]
                }
                "checkout-to-payment-wallet" => {
                    let rs = Runestone {
                        edicts: vec![Edict {
                            id: dog_id,
                            amount: 0,
                            output: 0, // lands on buyer_payment (SegWit), NOT vault_wallet!
                        }],
                        ..Runestone::default()
                    };
                    vec![
                        TxOut {
                            value: Amount::from_sat(546),
                            script_pubkey: buyer_payment.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(4_000),
                            script_pubkey: seller_script.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(15_000),
                            script_pubkey: buyer_payment.clone(),
                        },
                        TxOut {
                            value: Amount::ZERO,
                            script_pubkey: rs.encipher(),
                        },
                    ]
                }
                "checkout-dust-rune-output" => {
                    let rs = Runestone {
                        edicts: vec![Edict {
                            id: dog_id,
                            amount: 0,
                            output: 0,
                        }],
                        ..Runestone::default()
                    };
                    vec![
                        TxOut {
                            value: Amount::from_sat(300), // below 330-sat P2TR dust threshold
                            script_pubkey: buyer_ordinals.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(4_000),
                            script_pubkey: seller_script.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(15_000),
                            script_pubkey: buyer_payment.clone(),
                        },
                        TxOut {
                            value: Amount::ZERO,
                            script_pubkey: rs.encipher(),
                        },
                    ]
                }
                "checkout-cenotaph" => vec![
                    TxOut {
                        value: Amount::from_sat(546),
                        script_pubkey: buyer_ordinals.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(4_000),
                        script_pubkey: seller_script.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(15_000),
                        script_pubkey: buyer_payment.clone(),
                    },
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: cenotaph_script(),
                    },
                ],
                "checkout-burn" => {
                    let rs = Runestone {
                        edicts: vec![Edict {
                            id: dog_id,
                            amount: 100,
                            output: 3, // OP_RETURN -> burn
                        }],
                        ..Runestone::default()
                    };
                    vec![
                        TxOut {
                            value: Amount::from_sat(546),
                            script_pubkey: buyer_ordinals.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(4_000),
                            script_pubkey: seller_script.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(15_000),
                            script_pubkey: buyer_payment.clone(),
                        },
                        TxOut {
                            value: Amount::ZERO,
                            script_pubkey: rs.encipher(),
                        },
                    ]
                }
                _ => {
                    let rs = Runestone {
                        edicts: vec![Edict {
                            id: dog_id,
                            amount: 0,
                            output: 0,
                        }],
                        ..Runestone::default()
                    };
                    vec![
                        TxOut {
                            value: Amount::from_sat(546),
                            script_pubkey: buyer_ordinals.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(4_000),
                            script_pubkey: seller_script.clone(),
                        },
                        TxOut {
                            value: Amount::from_sat(15_000),
                            script_pubkey: buyer_payment.clone(),
                        },
                        TxOut {
                            value: Amount::ZERO,
                            script_pubkey: rs.encipher(),
                        },
                    ]
                }
            };

            (
                vec![(
                    OutPoint::new(parent_id, 0),
                    parent.output[0].clone(),
                    Some(parent),
                )],
                outputs,
                1usize,
            )
        };

    let mut tx_inputs: Vec<TxIn> = checkout_foreign_inputs
        .iter()
        .map(|(op, _, _)| TxIn {
            previous_output: *op,
            ..Default::default()
        })
        .collect();
    tx_inputs.push(TxIn {
        previous_output: own_op,
        ..Default::default()
    });

    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: tx_inputs,
        output: checkout_outputs,
    })
    .unwrap();
    for (i, (_, prev, parent_tx)) in checkout_foreign_inputs.iter().enumerate() {
        psbt.inputs[i].witness_utxo = Some(prev.clone());
        psbt.inputs[i].non_witness_utxo.clone_from(parent_tx);
    }
    psbt.inputs[wallet_input_index].witness_utxo = Some(own_prev.clone());
    psbt.inputs[wallet_input_index]
        .redeem_script
        .clone_from(&original.inputs[1].redeem_script);

    let mut entry = batch_entry("unconfirmed-rune", &psbt, wallet_input_index, false);
    if case == "diamond-dag-recombine" {
        entry.parent_evidence = Some(ParentEvidenceV1 {
            version: 1,
            transactions: vec![ParentTransactionV1 {
                txid: sidecar_txs[0].compute_txid().to_string(),
                raw_tx_hex: hex::encode(bitcoin::consensus::serialize(&sidecar_txs[0])),
            }],
        });
    }

    let capture = wallet.capture_generic_psbt_review(&entry).unwrap();

    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    for route in ["/blocks/tip/height", "/blockheight"] {
        server
            .mock("GET", route)
            .with_body("100")
            .create_async()
            .await;
    }
    server
        .mock("GET", "/block-height/0")
        .with_body(
            bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                .block_hash()
                .to_string(),
        )
        .create_async()
        .await;
    server
        .mock("GET", "/block-height/100")
        .with_body("00".repeat(32))
        .create_async()
        .await;

    for unconf in &sidecar_txs {
        let uid = unconf.compute_txid();
        server
            .mock("GET", format!("/tx/{uid}/raw").as_str())
            .with_status(404)
            .create_async()
            .await;
        server
            .mock("GET", format!("/tx/{uid}/status").as_str())
            .with_status(404)
            .create_async()
            .await;
        for vout in 0..unconf.output.len() {
            server
                .mock("GET", format!("/tx/{uid}/outspend/{vout}").as_str())
                .with_status(404)
                .create_async()
                .await;
        }
    }

    let mut confirmed_roots = vec![root.clone()];
    if case == "root-u128-overflow" {
        confirmed_roots.push(second_root.clone());
    }
    for r in &confirmed_roots {
        let rid = r.compute_txid();
        server
            .mock("GET", format!("/tx/{rid}/raw").as_str())
            .with_body(bitcoin::consensus::serialize(r))
            .create_async()
            .await;
        server
            .mock("GET", format!("/tx/{rid}/status").as_str())
            .with_body(
                serde_json::json!({
                    "confirmed": true,
                    "block_height": 100,
                    "block_hash": "00".repeat(32)
                })
                .to_string(),
            )
            .create_async()
            .await;
        server
            .mock("GET", format!("/tx/{rid}/outspend/0").as_str())
            .with_body(serde_json::json!({"spent": false}).to_string())
            .create_async()
            .await;
    }

    let root_has_only_inscription = matches!(
        case,
        "ancestor-cenotaph-without-root-runes" | "ancestor-mint" | "ancestor-etching"
    );
    if root_has_only_inscription {
        server
            .mock("GET", format!("/inscription/{inscription_id}").as_str())
            .with_body(
                serde_json::json!({
                    "id": inscription_id,
                    "number": 1,
                    "satpoint": format!("{root_id}:0:0"),
                    "value": 10_000,
                    "content_type": "text/plain"
                })
                .to_string(),
            )
            .create_async()
            .await;
    }

    let seller_addr = bitcoin::Address::from_script(&seller_script, bitcoin::Network::Regtest)
        .unwrap()
        .to_string();
    let root_amount = if case == "root-u128-overflow" {
        serde_json::Value::String(u128::MAX.to_string())
    } else {
        serde_json::json!(10_000)
    };
    let mut ord_rows = vec![serde_json::json!({
        "indexed": true,
        "outpoint": format!("{root_id}:0"),
        "transaction": root_id.to_string(),
        "value": 10_000,
        "address": seller_addr,
        "sat_ranges": [[100_000, 110_000]],
        "inscriptions": if root_has_only_inscription { vec![inscription_id.clone()] } else { vec![] },
        "runes": if root_has_only_inscription {
            serde_json::json!({})
        } else {
            serde_json::json!({"DOGTEST": {"amount": root_amount, "divisibility": 2}})
        }
    })];
    if case == "root-u128-overflow" {
        ord_rows.push(serde_json::json!({
            "indexed": true,
            "outpoint": format!("{second_root_id}:0"),
            "transaction": second_root_id.to_string(),
            "value": 10_000,
            "address": seller_addr,
            "sat_ranges": [[200_000, 210_000]],
            "inscriptions": [],
            "runes": {"DOGTEST": {"amount": u128::MAX.to_string(), "divisibility": 2}}
        }));
    }
    server
        .mock("GET", "/rune/DOGTEST")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            serde_json::json!({
                "id": dog_str,
                "entry": {
                    "spaced_rune": "DOG•TEST",
                    "divisibility": 2,
                    "symbol": "🐕"
                },
                "mintable": false
            })
            .to_string(),
        )
        .create_async()
        .await;
    server
        .mock("POST", "/outputs")
        .with_body(serde_json::to_string(&ord_rows).unwrap())
        .create_async()
        .await;

    let resolved = capture
        .resolve(
            &crate::ordinals::OrdClient::new(server.url()),
            &server.url(),
        )
        .await;

    let expected_resolve_err = match case {
        "ancestor-cenotaph"
        | "ancestor-cenotaph-without-root-runes"
        | "ancestor-mint"
        | "ancestor-etching"
        | "ancestor-burn-op-return" => Some("REVIEW_UNSUPPORTED_REQUEST"),
        "ancestor-all-to-seller-change" => Some("REVIEW_ASSET_IDENTITY_UNVERIFIED"),
        "ancestor-edict-dos" => Some("REVIEW_PARENT_RESOURCE_LIMIT"),
        "root-u128-overflow" => Some("REVIEW_EVIDENCE_INCONSISTENT"),
        _ => None,
    };
    if let Some(expected_code) = expected_resolve_err {
        let err = resolved.err().expect("resolve must fail closed");
        assert_eq!(
            crate::review_facts::parse_review_blocked_error(&err)
                .unwrap()
                .code
                .upstream_code(),
            expected_code,
            "{case}: wrong blocked code: {err}"
        );
        return;
    }

    let resolved = resolved.unwrap_or_else(|err| panic!("{case}: resolve failed: {err}"));
    let apply_res = wallet.apply_generic_psbt_review(resolved);

    if matches!(
        case,
        "checkout-default-transfer-external"
            | "checkout-zero-to-buyer"
            | "checkout-to-payment-wallet"
            | "checkout-dust-rune-output"
            | "checkout-cenotaph"
            | "checkout-burn"
            | "checkout-mixes-wallet-runes"
    ) {
        assert!(
            apply_res.is_err(),
            "{case}: unsafe checkout must fail closed"
        );
        return;
    }

    let reviewed = apply_res.unwrap_or_else(|err| panic!("{case}: apply failed: {err}"));
    let analysis = &reviewed.analysis;
    assert!(!analysis.assets_verified);
    assert!(analysis.sat_flow_reliable);
    assert_eq!(
        analysis.warning_level,
        crate::ordinals::shield::WarningLevel::Warn
    );
    assert!(analysis
        .findings
        .iter()
        .any(|f| f.code == crate::review_facts::FindingCode::UnconfirmedAncestry));

    let expected_delivered = match case {
        "diamond-dag-recombine" => "10000",
        _ => "2000",
    };
    let delivery = analysis.unconfirmed_delivery.as_ref().unwrap();
    assert_eq!(delivery.inscription_ids, Vec::<String>::new());
    assert!(delivery.incomplete_output_classification);
    assert_eq!(
        delivery.runes,
        vec![crate::ordinals::runes::RuneAmount::new(
            dog_str.clone(),
            expected_delivered.parse().unwrap()
        )]
    );
    assert_eq!(analysis.outputs[0].runes.len(), 1);
    assert_eq!(analysis.outputs[0].runes[0].rune_id, dog_str);
    assert_eq!(analysis.outputs[0].runes[0].amount, expected_delivered);
    assert_eq!(
        analysis.outputs[0].runes[0].name.as_deref(),
        Some("DOG•TEST")
    );
    if case == "checkout-split-explicit" {
        assert_eq!(analysis.outputs[1].runes.len(), 1);
        assert_eq!(analysis.outputs[1].runes[0].amount, "8000");
    }

    let request = PsbtBatchRequestV1 {
        version: 1,
        entries: vec![entry],
        review: None,
    };
    let plan = wallet.preflight_psbt_batch_plan(&request).unwrap();
    assert_eq!(
        plan.entries[0].review_facts.level,
        crate::ordinals::shield::WarningLevel::Warn
    );
    assert!(plan.entries[0]
        .review_facts
        .reasons
        .iter()
        .any(|r| r.code == crate::review_facts::ReviewReasonCodeV1::UnconfirmedAncestry));
    assert_eq!(
        plan.entries[0].review_facts.unconfirmed_delivery.as_ref(),
        Some(delivery)
    );
    plan.validate().unwrap();
}

#[tokio::test]
async fn unconfirmed_rune_seller_split_parent_succeeds() {
    run_unconfirmed_rune_case("seller-split-parent").await;
}

#[tokio::test]
async fn unconfirmed_rune_checkout_split_explicit_records_only_buyer_share() {
    run_unconfirmed_rune_case("checkout-split-explicit").await;
}

#[tokio::test]
async fn unconfirmed_rune_diamond_dag_recombine_succeeds() {
    run_unconfirmed_rune_case("diamond-dag-recombine").await;
}

#[tokio::test]
async fn unconfirmed_rune_witness_mutated_parent_is_invariant() {
    run_unconfirmed_rune_case("witness-mutated").await;
}

#[tokio::test]
async fn unconfirmed_rune_ancestor_cenotaph_is_refused() {
    run_unconfirmed_rune_case("ancestor-cenotaph").await;
}

#[tokio::test]
async fn unconfirmed_ancestor_cenotaph_even_without_root_runes_is_refused() {
    run_unconfirmed_rune_case("ancestor-cenotaph-without-root-runes").await;
}

#[tokio::test]
async fn unconfirmed_ancestor_mint_is_refused() {
    run_unconfirmed_rune_case("ancestor-mint").await;
}

#[tokio::test]
async fn unconfirmed_ancestor_etching_is_refused() {
    run_unconfirmed_rune_case("ancestor-etching").await;
}

#[tokio::test]
async fn unconfirmed_rune_ancestor_burn_to_op_return_is_refused() {
    run_unconfirmed_rune_case("ancestor-burn-op-return").await;
}

#[tokio::test]
async fn unconfirmed_rune_ancestor_all_to_seller_change_is_refused() {
    run_unconfirmed_rune_case("ancestor-all-to-seller-change").await;
}

#[tokio::test]
async fn unconfirmed_rune_checkout_default_transfer_external_is_refused() {
    run_unconfirmed_rune_case("checkout-default-transfer-external").await;
}

#[tokio::test]
async fn unconfirmed_rune_checkout_zero_to_buyer_is_refused() {
    run_unconfirmed_rune_case("checkout-zero-to-buyer").await;
}

#[tokio::test]
async fn unconfirmed_rune_checkout_to_payment_wallet_is_refused() {
    run_unconfirmed_rune_case("checkout-to-payment-wallet").await;
}

#[tokio::test]
async fn unconfirmed_rune_checkout_dust_output_is_refused() {
    run_unconfirmed_rune_case("checkout-dust-rune-output").await;
}

#[tokio::test]
async fn unconfirmed_rune_checkout_cenotaph_is_refused() {
    run_unconfirmed_rune_case("checkout-cenotaph").await;
}

#[tokio::test]
async fn unconfirmed_rune_checkout_burn_is_refused() {
    run_unconfirmed_rune_case("checkout-burn").await;
}

#[tokio::test]
async fn unconfirmed_rune_checkout_mixing_wallet_runes_is_refused() {
    run_unconfirmed_rune_case("checkout-mixes-wallet-runes").await;
}

#[tokio::test]
async fn unconfirmed_rune_ancestor_edict_dos_is_refused() {
    run_unconfirmed_rune_case("ancestor-edict-dos").await;
}

#[tokio::test]
async fn unconfirmed_rune_root_u128_overflow_is_refused() {
    run_unconfirmed_rune_case("root-u128-overflow").await;
}
