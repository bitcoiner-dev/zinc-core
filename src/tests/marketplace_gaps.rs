//! End-to-end positive and adversarial tests for the three real-world
//! marketplace shapes surfaced by the modeled corpus:
//! 1. Multi-inscription lot split postage (ord.net lot buy).
//! 2. Exact V3 (TRUC) authorization with unconfirmed plain-BTC counterparty
//!    deposit in `parent_evidence` (Satflow v3 collection bid accept).
//! 3. Staged multi-entry batch buy (`prep` -> `purchase` -> `transfer`) where
//!    later entries spend plain wallet coin-prep outputs created by `prep`.

use crate::builder::{AddressScheme, PaymentAddressType, ZincWallet};
use crate::ordinals::OrdClient;
use crate::psbt_batch::{ParentEvidenceV1, ParentTransactionV1, PsbtBatchRequestV1};
use crate::tests::scoped_signing::{batch_entry, encode, ready_utxos, setup_versioned};
use bitcoin::consensus::encode::serialize as serialize_tx;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Psbt, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use std::collections::BTreeMap;

fn seed_chain_mocks(
    server: &mut mockito::ServerGuard,
    wallet: &ZincWallet,
    height: u32,
    confirmed_txs: &[Transaction],
    ord_outputs: &[serde_json::Value],
    ord_inscriptions: &[(String, serde_json::Value)],
) -> Vec<mockito::Mock> {
    let tip_hash = wallet.vault_wallet.local_chain().tip().hash().to_string();
    let genesis = bitcoin::blockdata::constants::genesis_block(wallet.network())
        .block_hash()
        .to_string();
    let mut mocks = vec![
        server
            .mock("GET", "/blocks/tip/height")
            .with_body(height.to_string())
            .create(),
        server
            .mock("GET", "/blockheight")
            .with_body(height.to_string())
            .create(),
        server
            .mock("GET", "/block-height/0")
            .with_body(genesis)
            .create(),
        server
            .mock("GET", format!("/block-height/{height}").as_str())
            .with_body(tip_hash.clone())
            .create(),
        server
            .mock("GET", "/block-height/1")
            .with_body(tip_hash.clone())
            .create(),
    ];
    for tx in confirmed_txs {
        let txid = tx.compute_txid();
        let raw = serialize_tx(tx);
        mocks.push(
            server
                .mock("GET", format!("/tx/{txid}/status").as_str())
                .with_body(
                    serde_json::json!({
                        "confirmed": true,
                        "block_height": height,
                        "block_hash": tip_hash,
                        "block_time": 1_700_000_000u64,
                    })
                    .to_string(),
                )
                .create(),
        );
        mocks.push(
            server
                .mock("GET", format!("/tx/{txid}/raw").as_str())
                .with_body(raw)
                .create(),
        );
        mocks.push(
            server
                .mock("GET", format!("/tx/{txid}").as_str())
                .with_body(
                    serde_json::json!({
                        "txid": txid.to_string(),
                        "version": tx.version.0,
                        "locktime": tx.lock_time.to_consensus_u32(),
                        "size": 200,
                        "weight": 800,
                        "fee": 1000,
                        "vin": tx.input.iter().map(|i| serde_json::json!({
                            "txid": i.previous_output.txid.to_string(),
                            "vout": i.previous_output.vout,
                            "is_coinbase": false,
                            "scriptsig": "",
                            "witness": [],
                            "sequence": i.sequence.0,
                        })).collect::<Vec<_>>(),
                        "vout": tx.output.iter().map(|o| serde_json::json!({
                            "scriptpubkey": hex::encode(o.script_pubkey.as_bytes()),
                            "value": o.value.to_sat(),
                        })).collect::<Vec<_>>(),
                        "status": {
                            "confirmed": true,
                            "block_height": height,
                            "block_hash": tip_hash,
                            "block_time": 1_700_000_000u64,
                        }
                    })
                    .to_string(),
                )
                .create(),
        );
        for vout in 0..tx.output.len() {
            mocks.push(
                server
                    .mock("GET", format!("/tx/{txid}/outspend/{vout}").as_str())
                    .with_body(r#"{"spent":false}"#)
                    .create(),
            );
        }
    }
    let ord_map: BTreeMap<String, serde_json::Value> = ord_outputs
        .iter()
        .map(|row| (row["outpoint"].as_str().unwrap().to_string(), row.clone()))
        .collect();
    mocks.push(
        server
            .mock("POST", "/outputs")
            .with_status(200)
            .with_body_from_request(move |req| {
                let requested: Vec<String> =
                    serde_json::from_slice(req.body().unwrap()).unwrap_or_default();
                let rows: Vec<serde_json::Value> = requested
                    .into_iter()
                    .map(|op| {
                        ord_map.get(&op).cloned().unwrap_or_else(|| {
                            serde_json::json!({
                                "indexed": true,
                                "outpoint": op,
                                "transaction": op.split(':').next().unwrap_or(""),
                                "value": 0,
                                "sat_ranges": [],
                                "inscriptions": [],
                                "runes": {}
                            })
                        })
                    })
                    .collect();
                serde_json::to_vec(&rows).unwrap()
            })
            .create(),
    );
    for (id, row) in ord_inscriptions {
        mocks.push(
            server
                .mock("GET", format!("/inscription/{id}").as_str())
                .with_body(row.to_string())
                .create(),
        );
    }
    mocks
}

// ---------------------------------------------------------------------------
// 1. Multi-inscription lot split postage (ord.net lot buy)
// ---------------------------------------------------------------------------

async fn run_lot_split_case(case: &str) -> Result<(), String> {
    let (mut wallet, original, foreign) = setup_versioned(
        AddressScheme::Dual,
        PaymentAddressType::NativeSegwit,
        Version::TWO,
        1000,
    );
    ready_utxos(&mut wallet);
    let height = wallet.chain_tip_height();
    let own_op = original.unsigned_tx.input[1].previous_output;
    let own_prev = original.spend_utxo(1).unwrap().clone();
    let own_non_witness = original.inputs[1].non_witness_utxo.clone();
    let seller_script = foreign.output[0].script_pubkey.clone();
    let vault_script = wallet
        .vault_wallet
        .peek_address(bdk_wallet::KeychainKind::External, 0)
        .address
        .script_pubkey();
    let payment_script = wallet
        .payment_wallet
        .as_ref()
        .unwrap()
        .peek_address(bdk_wallet::KeychainKind::External, 0)
        .address
        .script_pubkey();

    // Two confirmed 546-sat roots carrying distinct inscriptions.
    let mut root_a = foreign.clone();
    root_a.lock_time = bitcoin::absolute::LockTime::from_consensus(11);
    root_a.output[0].value = Amount::from_sat(546);
    let mut root_b = foreign.clone();
    root_b.lock_time = bitcoin::absolute::LockTime::from_consensus(12);
    root_b.output[0].value = Amount::from_sat(546);
    let id_a = format!("{}i0", root_a.compute_txid());
    let id_b = format!("{}i0", root_b.compute_txid());

    // Unpublished TX1 merges root_a (546) + root_b (546) into one 1,092-sat lot UTXO.
    let parent_tx = Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint::new(root_a.compute_txid(), 0),
                ..Default::default()
            },
            TxIn {
                previous_output: OutPoint::new(root_b.compute_txid(), 0),
                ..Default::default()
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(1092),
            script_pubkey: seller_script.clone(),
        }],
    };
    let parent_txid = parent_tx.compute_txid();

    // Settlement splits 1,092-sat lot into two outputs (or tampers per `case`).
    let (out0_val, out1_val, out1_script, seller_val) = match case {
        "valid-lot-split" => (546u64, 546u64, vault_script.clone(), 10_000u64),
        "leak-one-sat-to-seller" => (546, 545, vault_script.clone(), 10_001),
        "payment-wallet-dest" => (546, 546, payment_script.clone(), 10_000),
        "external-dest" => (546, 546, seller_script.clone(), 10_000),
        _ => unreachable!(),
    };
    let change_val = own_prev.value.to_sat() - seller_val - 1000;
    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint::new(parent_txid, 0),
                ..Default::default()
            },
            TxIn {
                previous_output: own_op,
                ..Default::default()
            },
        ],
        output: vec![
            TxOut {
                value: Amount::from_sat(out0_val),
                script_pubkey: vault_script.clone(),
            },
            TxOut {
                value: Amount::from_sat(out1_val),
                script_pubkey: out1_script,
            },
            TxOut {
                value: Amount::from_sat(seller_val),
                script_pubkey: seller_script.clone(),
            },
            TxOut {
                value: Amount::from_sat(change_val),
                script_pubkey: payment_script,
            },
        ],
    })
    .unwrap();
    psbt.inputs[0].witness_utxo = Some(parent_tx.output[0].clone());
    psbt.inputs[1].witness_utxo = Some(own_prev);
    psbt.inputs[1].non_witness_utxo = own_non_witness;

    let mut entry = batch_entry("lot-settlement", &psbt, 1, false);
    entry.parent_evidence = Some(ParentEvidenceV1 {
        version: 1,
        transactions: vec![ParentTransactionV1 {
            txid: parent_txid.to_string(),
            raw_tx_hex: hex::encode(serialize_tx(&parent_tx)),
        }],
    });

    let mut server = mockito::Server::new_async().await;
    let url = server.url();
    let _mocks = seed_chain_mocks(
        &mut server,
        &wallet,
        height,
        &[root_a.clone(), root_b.clone()],
        &[
            serde_json::json!({
                "indexed": true,
                "outpoint": format!("{}:0", root_a.compute_txid()),
                "transaction": root_a.compute_txid().to_string(),
                "value": 546,
                "sat_ranges": [[100_000, 100_546]],
                "inscriptions": [id_a],
                "runes": {}
            }),
            serde_json::json!({
                "indexed": true,
                "outpoint": format!("{}:0", root_b.compute_txid()),
                "transaction": root_b.compute_txid().to_string(),
                "value": 546,
                "sat_ranges": [[200_000, 200_546]],
                "inscriptions": [id_b],
                "runes": {}
            }),
        ],
        &[
            (
                id_a.clone(),
                serde_json::json!({"id": id_a, "number": 1, "satpoint": format!("{}:0:0", root_a.compute_txid()), "value": 546, "content_type": "text/plain"}),
            ),
            (
                id_b.clone(),
                serde_json::json!({"id": id_b, "number": 2, "satpoint": format!("{}:0:0", root_b.compute_txid()), "value": 546, "content_type": "text/plain"}),
            ),
        ],
    );
    let _not_found = server
        .mock(
            "GET",
            mockito::Matcher::Regex(format!(r"^/tx/{parent_txid}/.*$")),
        )
        .with_status(404)
        .create();

    let ord = OrdClient::new(url.clone());
    let capture = wallet.capture_generic_psbt_review(&entry)?;
    let resolved = capture.resolve(&ord, &url).await?;
    let review = wallet.apply_generic_psbt_review(resolved)?;
    let delivery = review
        .analysis
        .unconfirmed_delivery
        .as_ref()
        .expect("unconfirmed delivery recorded");
    assert_eq!(delivery.inscription_ids.len(), 2);

    let mut request = PsbtBatchRequestV1 {
        version: 1,
        review: None,
        entries: vec![entry],
    };
    let plan = wallet.preflight_psbt_batch_plan(&request)?;
    assert_eq!(
        plan.entries[0].review_facts.level,
        crate::ordinals::shield::WarningLevel::Warn
    );
    request.review = Some(plan.review_binding());
    let signed = wallet.sign_psbt_batch(&request)?;
    assert_eq!(signed.len(), 1);
    Ok(())
}

#[tokio::test]
async fn multi_inscription_lot_split_into_vault_outputs_succeeds_and_tampering_refuses() {
    run_lot_split_case("valid-lot-split")
        .await
        .expect("clean lot split into two buyer vault outputs should succeed");
    for bad in [
        "leak-one-sat-to-seller",
        "payment-wallet-dest",
        "external-dest",
    ] {
        assert!(
            run_lot_split_case(bad).await.is_err(),
            "lot split negative case {bad} must fail closed"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Exact V3 (TRUC) bid accept with unconfirmed plain-BTC counterparty deposit
// ---------------------------------------------------------------------------

async fn run_v3_bid_accept_case(case: &str) -> Result<(), String> {
    let (mut wallet, original, foreign) = setup_versioned(
        AddressScheme::Dual,
        PaymentAddressType::NestedSegwit,
        Version::TWO,
        1000,
    );
    ready_utxos(&mut wallet);
    let height = wallet.chain_tip_height();
    let payment_op = original.unsigned_tx.input[1].previous_output;
    let payment_prev = original.spend_utxo(1).unwrap().clone();
    let payment_tx = original.inputs[1].non_witness_utxo.clone().unwrap();

    // Seed a confirmed wallet inscription UTXO on the vault (taproot) address.
    let vault_script = wallet
        .vault_wallet
        .peek_address(bdk_wallet::KeychainKind::External, 0)
        .address
        .script_pubkey();
    let payment_script = wallet
        .payment_wallet
        .as_ref()
        .unwrap()
        .peek_address(bdk_wallet::KeychainKind::External, 0)
        .address
        .script_pubkey();
    let bidder_script = foreign.output[0].script_pubkey.clone();

    let insc_funding_tx = Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::from_consensus(41),
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_slice(&[0x41; 32]).unwrap(), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(546),
            script_pubkey: vault_script.clone(),
        }],
    };
    let insc_op = OutPoint::new(insc_funding_tx.compute_txid(), 0);
    let insc_id = format!("{}i0", insc_funding_tx.compute_txid());
    {
        let mut graph =
            bdk_wallet::chain::TxGraph::<bdk_wallet::chain::ConfirmationBlockTime>::default();
        let _ = graph.insert_tx(insc_funding_tx.clone());
        let anchor = bdk_wallet::chain::ConfirmationBlockTime {
            block_id: wallet.vault_wallet.local_chain().tip().block_id(),
            confirmation_time: 1_700_000_000,
        };
        let _ = graph.insert_anchor(insc_funding_tx.compute_txid(), anchor);
        wallet
            .vault_wallet
            .apply_update(bdk_wallet::Update {
                tx_update: graph.into(),
                ..Default::default()
            })
            .unwrap();
    }
    wallet.classified_outpoints.insert(insc_op);
    wallet.inscribed_utxos.insert(insc_op);
    wallet
        .inscriptions
        .push(crate::ordinals::types::Inscription {
            id: insc_id.clone(),
            number: 1,
            satpoint: crate::ordinals::types::Satpoint {
                outpoint: insc_op,
                offset: 0,
            },
            value: Some(546),
            content_type: Some("text/plain".into()),
            content_length: None,
            timestamp: None,
        });

    // Bidder's confirmed root + unpublished v3 deposit tx.
    let mut bidder_root = Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::from_consensus(42),
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_slice(&[0x42; 32]).unwrap(), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: bidder_script.clone(),
        }],
    };
    if case == "deposit-spends-wallet-root" {
        bidder_root.output[0].script_pubkey = payment_script.clone();
    }
    let deposit_outputs = if case == "deposit-cenotaph" {
        vec![
            TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: bidder_script.clone(),
            },
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(vec![0x6a, 0x5d, 0x02, 126, 0]),
            },
        ]
    } else {
        vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: bidder_script.clone(),
        }]
    };
    let deposit_tx = Transaction {
        version: Version::non_standard(3),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(bidder_root.compute_txid(), 0),
            ..Default::default()
        }],
        output: deposit_outputs,
    };
    let deposit_txid = deposit_tx.compute_txid();

    let sighash = if case == "v3-partial-acp" {
        0x81u8
    } else {
        1u8
    };
    let mut psbt = if case == "v3-partial-acp" {
        let mut p = Psbt::from_unsigned_tx(Transaction {
            version: Version::non_standard(3),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: insc_op,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: payment_script.clone(),
            }],
        })
        .unwrap();
        p.inputs[0].witness_utxo = Some(insc_funding_tx.output[0].clone());
        p
    } else {
        let payout_sats = payment_prev.value.to_sat() + 100_000 - 2_000;
        let mut p = Psbt::from_unsigned_tx(Transaction {
            version: Version::non_standard(3),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: insc_op,
                    ..Default::default()
                },
                TxIn {
                    previous_output: payment_op,
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint::new(deposit_txid, 0),
                    ..Default::default()
                },
            ],
            output: vec![
                TxOut {
                    value: Amount::from_sat(546),
                    script_pubkey: bidder_script.clone(),
                },
                TxOut {
                    value: Amount::from_sat(payout_sats),
                    script_pubkey: payment_script.clone(),
                },
            ],
        })
        .unwrap();
        p.inputs[0].witness_utxo = Some(insc_funding_tx.output[0].clone());
        p.inputs[1].witness_utxo = Some(payment_prev);
        p.inputs[1].non_witness_utxo = Some(payment_tx.clone());
        p.inputs[2].witness_utxo = Some(deposit_tx.output[0].clone());
        p
    };
    psbt.inputs[0].sighash_type =
        Some(bitcoin::psbt::PsbtSighashType::from_u32(u32::from(sighash)));

    let mut entry = crate::psbt_batch::PsbtSigningEntryV1 {
        id: "v3-accept".into(),
        psbt: encode(&psbt),
        encoding: "base64".into(),
        options: crate::builder::SignOptions {
            sign_inputs: Some(if case == "v3-partial-acp" {
                vec![0]
            } else {
                vec![0, 1]
            }),
            sighash: Some(sighash),
            finalize: false,
            signing_addresses: None,
        },
        operations: None,
        purchase: None,
        sale: None,
        parent_evidence: if case == "v3-partial-acp" {
            None
        } else {
            Some(ParentEvidenceV1 {
                version: 1,
                transactions: vec![ParentTransactionV1 {
                    txid: deposit_txid.to_string(),
                    raw_tx_hex: hex::encode(serialize_tx(&deposit_tx)),
                }],
            })
        },
        caption: None,
    };
    if case == "v3-partial-acp" {
        entry.options.sighash = Some(0x81);
    }

    let mut request = PsbtBatchRequestV1 {
        version: 1,
        review: None,
        entries: vec![entry],
    };

    let bidder_insc_id = format!("{}i0", bidder_root.compute_txid());
    let mut ord_rows = vec![
        serde_json::json!({
            "indexed": true,
            "outpoint": insc_op.to_string(),
            "transaction": insc_op.txid.to_string(),
            "value": 546,
            "sat_ranges": [[100_000, 100_546]],
            "inscriptions": [insc_id],
            "runes": {}
        }),
        serde_json::json!({
            "indexed": true,
            "outpoint": payment_op.to_string(),
            "transaction": payment_op.txid.to_string(),
            "value": payment_tx.output[payment_op.vout as usize].value.to_sat(),
            "sat_ranges": [[200_000, 200_000 + payment_tx.output[payment_op.vout as usize].value.to_sat()]],
            "inscriptions": [],
            "runes": {}
        }),
        serde_json::json!({
            "indexed": true,
            "outpoint": format!("{}:0", bidder_root.compute_txid()),
            "transaction": bidder_root.compute_txid().to_string(),
            "value": 100_000,
            "sat_ranges": [[300_000, 400_000]],
            "inscriptions": if case == "deposit-has-inscription" { vec![bidder_insc_id.clone()] } else { vec![] },
            "runes": {}
        }),
    ];
    let mut insc_rows = vec![(
        insc_id.clone(),
        serde_json::json!({"id": insc_id, "number": 1, "satpoint": format!("{insc_op}:0"), "value": 546, "content_type": "text/plain"}),
    )];
    if case == "deposit-has-inscription" {
        insc_rows.push((
            bidder_insc_id.clone(),
            serde_json::json!({"id": bidder_insc_id, "number": 2, "satpoint": format!("{}:0:0", bidder_root.compute_txid()), "value": 100_000, "content_type": "text/plain"}),
        ));
    }

    let mut server = mockito::Server::new_async().await;
    let url = server.url();
    let _mocks = seed_chain_mocks(
        &mut server,
        &wallet,
        height,
        &[insc_funding_tx, payment_tx, bidder_root],
        &ord_rows,
        &insc_rows,
    );
    let _not_found = server
        .mock(
            "GET",
            mockito::Matcher::Regex(format!(r"^/tx/{deposit_txid}/.*$")),
        )
        .with_status(404)
        .create();
    ord_rows.clear();

    let ord = OrdClient::new(url.clone());
    assert!(wallet.signature_authorization_required(&request)?);
    let capture = wallet.capture_signature_authorization_review(&request)?;
    let resolved = capture.resolve(&ord, &url).await?;
    let batch_review = wallet.apply_signature_authorization_review(resolved)?;
    assert_eq!(batch_review.entries.len(), 1);
    assert_eq!(
        batch_review.entries[0].analysis.inputs[2].confirmation,
        Some(crate::review_facts::InputConfirmationStatus::Unconfirmed)
    );
    let plan = wallet.preflight_psbt_batch_plan(&request)?;
    assert_eq!(
        plan.entries[0].review_facts.level,
        crate::ordinals::shield::WarningLevel::Warn
    );
    request.review = Some(plan.review_binding());
    let signed = wallet.sign_psbt_batch(&request)?;
    assert_eq!(signed.len(), 1);
    Ok(())
}

#[tokio::test]
async fn v3_exact_bid_accept_with_unconfirmed_plain_btc_deposit_succeeds_and_adversarial_cases_refuse(
) {
    run_v3_bid_accept_case("valid")
        .await
        .expect("exact V3 bid accept with verified plain-BTC unconfirmed deposit should succeed");
    for bad in [
        "v3-partial-acp",
        "deposit-has-inscription",
        "deposit-cenotaph",
        "deposit-spends-wallet-root",
    ] {
        assert!(
            run_v3_bid_accept_case(bad).await.is_err(),
            "V3 bid accept adversarial case {bad} must fail closed"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Staged multi-entry batch buy (`prep` -> `purchase` -> `transfer`)
// ---------------------------------------------------------------------------

async fn run_staged_batch_buy_case(case: &str) -> Result<(), String> {
    let (mut wallet, original, foreign) = setup_versioned(
        AddressScheme::Dual,
        PaymentAddressType::NestedSegwit,
        Version::TWO,
        1000,
    );
    ready_utxos(&mut wallet);
    let height = wallet.chain_tip_height();
    let own_op = original.unsigned_tx.input[1].previous_output;
    let own_prev = original.spend_utxo(1).unwrap().clone();
    let own_tx = original.inputs[1].non_witness_utxo.clone().unwrap();
    let payment_script = own_prev.script_pubkey.clone();
    let vault_script = wallet
        .vault_wallet
        .peek_address(bdk_wallet::KeychainKind::External, 0)
        .address
        .script_pubkey();
    let seller_script = foreign.output[0].script_pubkey.clone();
    let escrow_script =
        ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_slice(&[0x77; 32]).unwrap());

    if case == "prep-spends-inscribed-coin" {
        wallet.inscribed_utxos.insert(own_op);
    }

    // Confirmed seller inscription root (546 sats).
    let mut seller_root = foreign.clone();
    seller_root.lock_time = bitcoin::absolute::LockTime::from_consensus(51);
    seller_root.output[0].value = Amount::from_sat(546);
    let insc_id = format!("{}i0", seller_root.compute_txid());

    // Entry 0 (`prep`): splits confirmed clean wallet coin into prep:0 (15,000) + prep:1 (3,000) + change.
    let mut prep_outputs = vec![
        TxOut {
            value: Amount::from_sat(15_000),
            script_pubkey: payment_script.clone(),
        },
        TxOut {
            value: Amount::from_sat(3_000),
            script_pubkey: payment_script.clone(),
        },
        TxOut {
            value: Amount::from_sat(own_prev.value.to_sat() - 19_000),
            script_pubkey: payment_script.clone(),
        },
    ];
    if case == "prep-has-runestone" {
        prep_outputs.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![0x6a, 0x5d, 0x00]),
        });
    }
    let mut prep_psbt = Psbt::from_unsigned_tx(Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: own_op,
            ..Default::default()
        }],
        output: prep_outputs,
    })
    .unwrap();
    prep_psbt.inputs[0].witness_utxo = Some(own_prev.clone());
    prep_psbt.inputs[0].non_witness_utxo = Some(own_tx.clone());
    // Later entries spend the prep as it will be broadcast: the nested
    // SegWit input's scriptSig carries the wallet's redeem script, which
    // changes the txid from the unsigned one.
    let redeem = wallet
        .own_nested_redeem_script(&payment_script)
        .expect("nested payment coin");
    let mut prep_tx = prep_psbt.unsigned_tx.clone();
    prep_tx.input[0].script_sig = bitcoin::script::Builder::new()
        .push_slice(bitcoin::script::PushBytesBuf::try_from(redeem.to_bytes()).unwrap())
        .into_script();
    let prep_txid = prep_tx.compute_txid();
    assert_ne!(prep_txid, prep_psbt.unsigned_tx.compute_txid());

    // Entry 1 (`purchase`): seller's confirmed inscription + wallet's prep:0 -> escrow (546) + seller payout (14,500).
    let mut purchase_psbt = Psbt::from_unsigned_tx(Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint::new(seller_root.compute_txid(), 0),
                ..Default::default()
            },
            TxIn {
                previous_output: OutPoint::new(prep_txid, 0),
                ..Default::default()
            },
        ],
        output: vec![
            TxOut {
                value: Amount::from_sat(546),
                script_pubkey: escrow_script.clone(),
            },
            TxOut {
                value: Amount::from_sat(14_500),
                script_pubkey: seller_script.clone(),
            },
        ],
    })
    .unwrap();
    purchase_psbt.inputs[0].witness_utxo = Some(seller_root.output[0].clone());
    purchase_psbt.inputs[1].witness_utxo = Some(prep_tx.output[0].clone());
    purchase_psbt.inputs[1].non_witness_utxo = Some(prep_tx.clone());
    let purchase_tx = purchase_psbt.unsigned_tx.clone();
    let purchase_txid = purchase_tx.compute_txid();

    // Entry 2 (`transfer`): escrow purchase:0 + wallet's prep:1 -> buyer vault (546) + marketplace fee (2,500).
    let mut transfer_psbt = Psbt::from_unsigned_tx(Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint::new(purchase_txid, 0),
                ..Default::default()
            },
            TxIn {
                previous_output: OutPoint::new(prep_txid, 1),
                ..Default::default()
            },
        ],
        output: vec![
            TxOut {
                value: Amount::from_sat(546),
                script_pubkey: vault_script,
            },
            TxOut {
                value: Amount::from_sat(2_500),
                script_pubkey: seller_script,
            },
        ],
    })
    .unwrap();
    transfer_psbt.inputs[0].witness_utxo = Some(purchase_tx.output[0].clone());
    transfer_psbt.inputs[1].witness_utxo = Some(prep_tx.output[1].clone());
    transfer_psbt.inputs[1].non_witness_utxo = Some(prep_tx.clone());

    let prep_entry = batch_entry("prep", &prep_psbt, 0, false);
    let mut purchase_entry = batch_entry("purchase", &purchase_psbt, 1, false);
    purchase_entry.parent_evidence = Some(ParentEvidenceV1 {
        version: 1,
        transactions: vec![ParentTransactionV1 {
            txid: prep_txid.to_string(),
            raw_tx_hex: hex::encode(serialize_tx(&prep_tx)),
        }],
    });
    let mut transfer_entry = batch_entry("transfer", &transfer_psbt, 1, false);
    transfer_entry.parent_evidence = Some(ParentEvidenceV1 {
        version: 1,
        transactions: vec![
            ParentTransactionV1 {
                txid: prep_txid.to_string(),
                raw_tx_hex: hex::encode(serialize_tx(&prep_tx)),
            },
            ParentTransactionV1 {
                txid: purchase_txid.to_string(),
                raw_tx_hex: hex::encode(serialize_tx(&purchase_tx)),
            },
        ],
    });

    let mut server = mockito::Server::new_async().await;
    let url = server.url();
    let _mocks = seed_chain_mocks(
        &mut server,
        &wallet,
        height,
        &[seller_root.clone(), own_tx.clone()],
        &[
            serde_json::json!({
                "indexed": true,
                "outpoint": format!("{}:0", seller_root.compute_txid()),
                "transaction": seller_root.compute_txid().to_string(),
                "value": 546,
                "sat_ranges": [[500_000, 500_546]],
                "inscriptions": [insc_id],
                "runes": {}
            }),
            serde_json::json!({
                "indexed": true,
                "outpoint": own_op.to_string(),
                "transaction": own_op.txid.to_string(),
                "value": own_prev.value.to_sat(),
                "sat_ranges": [[600_000, 600_000 + own_prev.value.to_sat()]],
                "inscriptions": [],
                "runes": {}
            }),
        ],
        &[(
            insc_id.clone(),
            serde_json::json!({"id": insc_id, "number": 1, "satpoint": format!("{}:0:0", seller_root.compute_txid()), "value": 546, "content_type": "text/plain"}),
        )],
    );
    let _nf_prep = server
        .mock(
            "GET",
            mockito::Matcher::Regex(format!(r"^/tx/{prep_txid}/.*$")),
        )
        .with_status(404)
        .create();
    let _nf_purchase = server
        .mock(
            "GET",
            mockito::Matcher::Regex(format!(r"^/tx/{purchase_txid}/.*$")),
        )
        .with_status(404)
        .create();

    let ord = OrdClient::new(url.clone());
    let cap_purchase = wallet.capture_generic_psbt_review(&purchase_entry)?;
    let res_purchase = cap_purchase.resolve(&ord, &url).await?;
    wallet.apply_generic_psbt_review(res_purchase)?;

    let cap_transfer = wallet.capture_generic_psbt_review(&transfer_entry)?;
    let res_transfer = cap_transfer.resolve(&ord, &url).await?;
    let transfer_review = wallet.apply_generic_psbt_review(res_transfer)?;
    assert_eq!(
        transfer_review
            .analysis
            .unconfirmed_delivery
            .as_ref()
            .unwrap()
            .inscription_ids,
        vec![insc_id]
    );

    let mut request = PsbtBatchRequestV1 {
        version: 1,
        review: None,
        entries: if case == "missing-prep-from-batch" {
            vec![purchase_entry, transfer_entry]
        } else {
            vec![prep_entry, purchase_entry, transfer_entry]
        },
    };
    let plan = wallet.preflight_psbt_batch_plan(&request)?;
    request.review = Some(plan.review_binding());
    let signed = wallet.sign_psbt_batch(&request)?;
    assert_eq!(signed.len(), 3);
    // The purchase and transfer spend the prep as the wallet signed it: the
    // entry is left unfinalized, and finalizing its nested input puts the
    // signed redeem script in the scriptSig.
    let signed_prep = crate::tests::scoped_signing::decode(&signed[0].psbt);
    let mut broadcast = signed_prep.unsigned_tx.clone();
    broadcast.input[0].script_sig = bitcoin::script::Builder::new()
        .push_slice(
            bitcoin::script::PushBytesBuf::try_from(
                signed_prep.inputs[0]
                    .redeem_script
                    .clone()
                    .unwrap()
                    .into_bytes(),
            )
            .unwrap(),
        )
        .into_script();
    assert_eq!(signed_prep.inputs[0].partial_sigs.len(), 1);
    assert_eq!(broadcast.compute_txid(), prep_txid);
    Ok(())
}

#[tokio::test]
async fn staged_batch_buy_prep_purchase_transfer_succeeds_and_adversarial_cases_refuse() {
    run_staged_batch_buy_case("valid")
        .await
        .expect("3-entry staged buy (prep -> purchase -> transfer) should review and sign cleanly");
    for bad in [
        "missing-prep-from-batch",
        "prep-spends-inscribed-coin",
        "prep-has-runestone",
    ] {
        assert!(
            run_staged_batch_buy_case(bad).await.is_err(),
            "staged buy adversarial case {bad} must fail closed"
        );
    }
}
