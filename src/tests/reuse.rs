//! Regression tests for one-shot funding hints and fresh ownership.
use super::{funding, update, wallet};
use crate::{current_state::fetch_esplora_with_policy, SyncRequestType, ZincWallet};
use bitcoin::{
    hashes::{sha256, Hash},
    Amount, OutPoint, ScriptBuf, Transaction, TxOut,
};
use serde_json::json;

fn funded() -> (ZincWallet, Transaction) {
    funded_with_width(2)
}

fn funded_with_width(width: usize) -> (ZincWallet, Transaction) {
    let mut w = wallet();
    let mut tx = funding(&w);
    tx.output.resize(
        width,
        TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new(),
        },
    );
    tx.input[0].witness.push([3; 64]);
    let mut u = update(&w, &tx, &[0]);
    u.update.tx_update.txouts.insert(
        tx.input[0].previous_output,
        TxOut {
            value: Amount::from_sat(951_000),
            script_pubkey: ScriptBuf::new(),
        },
    );
    w.apply_current_state(u, None).unwrap();
    (w, tx)
}

fn fresh() -> esplora_client::TxStatus {
    esplora_client::TxStatus {
        confirmed: true,
        block_height: Some(200),
        block_hash: Some(bitcoin::BlockHash::from_byte_array([7; 32])),
        block_time: Some(1000),
    }
}

#[test]
fn confirmed_body_roundtrips_witness_and_prevouts_but_never_status() {
    let (w, tx) = funded();
    let id = tx.compute_txid();
    let serialize = serde_json::to_string(&w.export_changeset().unwrap()).unwrap();
    let restored = crate::WalletBuilder::from_seed(
        bitcoin::Network::Regtest,
        crate::builder::Seed64::from_array([37; 64]),
    )
    .with_persistence(&serialize)
    .unwrap()
    .build()
    .unwrap();
    for wallet in [&w, &restored] {
        let mut requests = wallet.prepare_esplora_requests(false);
        let known = requests.taproot.bodies.remove(&id).unwrap();
        let body = known.for_status(&fresh()).unwrap();
        assert_eq!(body.tx.as_ref(), &tx);
        assert_eq!(
            body.prevouts[0].1.value.to_sat()
                - body.tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>(),
            1000
        );
        assert_eq!(body.prevouts[0].0, tx.input[0].previous_output);
        assert!(wallet
            .prepare_esplora_requests(true)
            .taproot
            .bodies
            .is_empty());
        assert!(!wallet.ordinals_verified());
        for changed in [
            esplora_client::TxStatus {
                confirmed: false,
                block_hash: None,
                block_height: None,
                block_time: None,
            },
            esplora_client::TxStatus {
                block_hash: Some(bitcoin::BlockHash::all_zeros()),
                ..fresh()
            },
            esplora_client::TxStatus {
                block_height: Some(201),
                ..fresh()
            },
            esplora_client::TxStatus {
                block_time: Some(1001),
                ..fresh()
            },
        ] {
            assert!(wallet
                .prepare_esplora_requests(false)
                .taproot
                .bodies
                .remove(&id)
                .unwrap()
                .for_status(&changed)
                .is_none());
        }
    }
}

#[test]
fn no_reuse_after_reset_output_removal_or_missing_prevouts() {
    let mut w = wallet();
    let tx = funding(&w);
    w.apply_current_state(update(&w, &tx, &[0]), None).unwrap();
    assert!(w.prepare_esplora_requests(false).taproot.bodies.is_empty());
    let (mut w, tx) = funded();
    assert_eq!(w.prepare_esplora_requests(false).taproot.bodies.len(), 1);
    w.apply_current_state(update(&w, &tx, &[]), None).unwrap();
    assert!(w.prepare_esplora_requests(false).taproot.bodies.is_empty());
    let (mut w, _) = funded();
    w.reset_sync_state().unwrap();
    assert!(w.prepare_esplora_requests(false).taproot.bodies.is_empty());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Hit,
    WideHit,
    WideMalformedSpend,
    NoBody,
    NoSpend,
    BadCoverage,
    Missing,
    ChangedValue,
    Spent,
    Incomplete,
    Reorg,
    Pending,
    TipMoved,
    Gone,
    FalseEmpty,
    LostHistory,
    Duplicate,
    Conflict,
}

async fn check_read(case: Case, batch: bool) {
    let wide = matches!(case, Case::WideHit | Case::WideMalformedSpend);
    let (w, tx) = funded_with_width(if wide { 16_385 } else { 2 });
    let script = tx.output[0].script_pubkey.clone();
    let id = tx.compute_txid();
    let original_generation = w.chain_state_generation();
    let mut sync = w.prepare_esplora_requests(false);
    assert_eq!(sync.taproot.bodies.len(), 1);
    // Isolate the current-output protocol from BDK checkpoint discovery.
    let request = bdk_chain::spk_client::SyncRequest::builder_at(2000)
        .spks_with_indexes([((bdk_wallet::KeychainKind::External, 0), script.clone())])
        .build();
    sync.taproot.request = SyncRequestType::Incremental(request);
    let path = format!("/scripthash/{}/utxo", sha256::Hash::hash(script.as_bytes()));
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let _guard = crate::backend_pacing::test_scope::isolate(&server.url());
    let status = match case {
        Case::Pending | Case::NoBody => json!({"confirmed":false}),
        _ => json!({"confirmed":true,"block_height":200,"block_time":1000,
            "block_hash": if case==Case::Reorg {"09".repeat(32)} else {"07".repeat(32)}}),
    };
    let utxos = if matches!(case, Case::Gone | Case::FalseEmpty | Case::LostHistory) {
        json!([])
    } else if matches!(case, Case::Duplicate | Case::Conflict) {
        let second = if case == Case::Duplicate {
            status.clone()
        } else {
            json!({"confirmed":false})
        };
        json!([{"txid":id,"vout":0,"value":50000,"status":status},
               {"txid":id,"vout":0,"value":50000,"status":second}])
    } else {
        json!([{"txid":id,"vout":0,"value":if case==Case::ChangedValue {50_001}else{50_000},"status":status}])
    };
    let network = matches!(case, Case::Pending | Case::Reorg | Case::NoBody);
    // The body deliberately advertises the OLD block for Pending and Reorg.
    let body = json!({
        "txid":id,"version":2,"locktime":0,
        "vin":[{"txid":tx.input[0].previous_output.txid,"vout":0,
            "prevout":{"scriptpubkey":"","value":951_000},"scriptsig":"",
            "witness":["03".repeat(64)],"sequence":u32::MAX,"is_coinbase":false}],
        "vout":tx.output.iter().map(|o|json!({"scriptpubkey":o.script_pubkey.to_hex_string(),"value":o.value.to_sat()})).collect::<Vec<_>>(),
        "size":tx.total_size(),"weight":tx.weight().to_wu(),"fee":1000,
        "status":{"confirmed":true,"block_height":200,"block_time":1000,"block_hash":"07".repeat(32)}
    });
    let mut mocks = vec![
        server
            .mock("GET", "/blocks/tip/hash")
            .with_body("07".repeat(32))
            .expect(
                if matches!(
                    case,
                    Case::Hit | Case::Gone | Case::WideHit | Case::Pending | Case::Reorg
                ) {
                    2
                } else {
                    1
                },
            )
            .create_async()
            .await,
        server
            .mock("GET", path.as_str())
            .match_header("cache-control", "no-cache")
            .with_status(if case == Case::Missing { 503 } else { 200 })
            .with_body(utxos.to_string())
            .expect(1)
            .create_async()
            .await,
        server
            .mock("GET", format!("/tx/{id}").as_str())
            .with_status(if case == Case::NoBody { 404 } else { 200 })
            .with_body(body.to_string())
            .expect(usize::from(network))
            .create_async()
            .await,
    ];
    if matches!(case, Case::Gone | Case::FalseEmpty | Case::LostHistory) {
        let zero = json!({"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,
            "spent_txo_count":0,"spent_txo_sum":0});
        let chain = if case == Case::LostHistory {
            zero.clone()
        } else {
            json!({"tx_count":1,"funded_txo_count":1,"funded_txo_sum":50000,
            "spent_txo_count":0,"spent_txo_sum":0})
        };
        let pool = if case == Case::Gone {
            json!({"tx_count":1,"funded_txo_count":0,"funded_txo_sum":0,
            "spent_txo_count":1,"spent_txo_sum":50000})
        } else {
            zero
        };
        mocks.push(
            server
                .mock("GET", path.trim_end_matches("/utxo"))
                .match_header("cache-control", "no-cache, no-store")
                .with_body(json!({"chain_stats":chain,"mempool_stats":pool}).to_string())
                .expect(1)
                .create_async()
                .await,
        );
    }
    if case == Case::TipMoved {
        mocks.push(
            server
                .mock("GET", "/blocks/tip/hash")
                .with_body("08".repeat(32))
                .expect(1)
                .create_async()
                .await,
        );
    }
    let status = match case {
        Case::Spent => {
            json!({"spent":true,"txid":"04".repeat(32),"vin":0,"status":{"confirmed":false}})
        }
        Case::Incomplete | Case::WideMalformedSpend => json!({"spent":false,"vin":0}),
        _ => json!({"spent":false}),
    };
    let body = if case == Case::BadCoverage {
        json!([[status]])
    } else if batch && !wide {
        json!([[status,{"spent":false}]])
    } else {
        status
    };
    let mut spend = if batch && !wide {
        server
            .mock("GET", "/txs/outspends")
            .match_query(mockito::Matcher::UrlEncoded("txids".into(), id.to_string()))
    } else {
        server.mock("GET", format!("/tx/{id}/outspend/0").as_str())
    };
    spend = spend
        .with_status(if case == Case::NoSpend { 404 } else { 200 })
        .with_body(body.to_string())
        .expect(usize::from(matches!(
            case,
            Case::Spent
                | Case::Incomplete
                | Case::TipMoved
                | Case::Hit
                | Case::NoSpend
                | Case::BadCoverage
                | Case::Pending
                | Case::Reorg
                | Case::WideHit
                | Case::WideMalformedSpend
        )));
    mocks.push(spend.create_async().await);
    let client = crate::builder::configured_esplora_client(&server.url()).unwrap();
    let result =
        fetch_esplora_with_policy(&client, sync.taproot, &sync.active_scripts, 20, 5, batch).await;
    match case {
        Case::Hit | Case::Pending | Case::Reorg | Case::WideHit => {
            let read = result.unwrap();
            assert_eq!(read.outputs.len(), 1);
            assert_eq!(read.outputs[&OutPoint::new(id, 0)], tx.output[0]);
            let graph = read.update.tx_update;
            assert_eq!(graph.txs[0].as_ref(), &tx);
            assert_eq!(
                graph.txouts[&tx.input[0].previous_output].value.to_sat(),
                951_000
            );
            if case == Case::Pending {
                assert!(graph.anchors.is_empty());
                assert!(graph.seen_ats.contains(&(id, 2000)));
            } else {
                let (anchor, anchored) = graph.anchors.first().unwrap();
                assert_eq!(*anchored, id);
                assert_eq!(anchor.block_id.height, 200);
                assert_eq!(anchor.confirmation_time, 1000);
                let byte = if case == Case::Reorg { 9 } else { 7 };
                assert_eq!(
                    anchor.block_id.hash,
                    bitcoin::BlockHash::from_byte_array([byte; 32])
                );
            }
        }
        Case::Gone => assert!(result.unwrap().outputs.is_empty()),
        Case::FalseEmpty | Case::LostHistory | Case::Duplicate | Case::Conflict => {
            let expected = match case {
                Case::FalseEmpty => "script statistics disagree with outputs",
                Case::LostHistory => "script activity changed during read",
                Case::Duplicate => "duplicate outpoint",
                _ => "conflicting funding status",
            };
            assert!(
                matches!(result, Err(crate::current_state::CurrentStateError::Invalid(msg)) if msg == expected),
                "{case:?}"
            );
        }
        _ => assert!(result.is_err(), "{case:?} must fail closed"),
    }
    assert_eq!(original_generation, w.chain_state_generation());
    assert_eq!(w.get_raw_balance().total().to_sat(), 50_000);
    for m in mocks {
        m.assert_async().await;
    }
}

#[tokio::test]
async fn fresh_evidence_is_required_with_and_without_outspend_batching() {
    check_read(Case::BadCoverage, true).await;
    for batch in [true, false] {
        for case in [
            Case::Hit,
            Case::NoBody,
            Case::NoSpend,
            Case::WideHit,
            Case::WideMalformedSpend,
            Case::Missing,
            Case::ChangedValue,
            Case::Spent,
            Case::Incomplete,
            Case::Reorg,
            Case::Pending,
            Case::TipMoved,
            Case::Gone,
            Case::FalseEmpty,
            Case::LostHistory,
            Case::Duplicate,
            Case::Conflict,
        ] {
            check_read(case, batch).await;
        }
    }
}

#[test]
fn stale_cache_and_late_ord_cannot_restore_a_removed_inscription() {
    use crate::ordinals::types::{Inscription, RuneBalance, Satpoint};
    let (mut w, tx) = funded();
    let op = OutPoint::new(tx.compute_txid(), 0);
    let item = Inscription {
        id: format!("{}i0", op.txid),
        number: 1,
        satpoint: Satpoint {
            outpoint: op,
            offset: 0,
        },
        content_type: None,
        value: Some(50_000),
        content_length: None,
        timestamp: None,
    };
    let mut invalid = item.clone();
    invalid.satpoint.offset = 50_000;
    assert_eq!(w.apply_unverified_inscriptions_cache(vec![invalid]), 0);
    let mut invalid = item.clone();
    invalid.value = Some(51_000);
    assert_eq!(w.apply_unverified_inscriptions_cache(vec![invalid]), 0);
    let generation = w.chain_state_generation();
    let rune = RuneBalance {
        rune: "TEST".into(),
        amount: "2".into(),
        divisibility: None,
        symbol: None,
        id: None,
    };
    w.apply_complete_verified_ordinals_update_with_rare_sats(
        vec![item.clone()],
        [op].into(),
        vec![rune],
        Default::default(),
        [(op, vec![("TEST".into(), 2)])].into(),
        Default::default(),
        [op].into(),
        generation,
    )
    .unwrap();
    // The display cache cannot overwrite a newer verified snapshot.
    assert_eq!(w.apply_unverified_inscriptions_cache(vec![]), 1);
    assert!(w.ordinals_verified());
    assert_eq!(w.inscriptions().len(), 1);
    assert_eq!(w.rune_balances().len(), 1);
    w.apply_current_state(update(&w, &tx, &[]), None).unwrap();
    // No Ord reply yet. Advertising the old item or balance is already wrong.
    assert_eq!(w.get_balance().total.total().to_sat(), 0);
    assert_eq!(w.inscriptions(), []);
    assert_eq!(w.rune_balances(), []);
    assert!(w.outpoint_runes.is_empty());
    assert!(!w.ordinals_verified());
    assert!(w
        .apply_verified_ordinals_update(
            vec![item.clone()],
            [op].into(),
            vec![],
            [op].into(),
            generation
        )
        .is_err());
    assert!(w
        .apply_verified_ordinals_update(
            vec![item.clone()],
            [op].into(),
            vec![],
            [op].into(),
            w.chain_state_generation()
        )
        .is_err());
    assert_eq!(w.apply_unverified_inscriptions_cache(vec![item]), 0);
    assert!(!w.ordinals_verified());
}

#[test]
fn orphaned_anchor_is_ignored_but_conflicting_canonical_times_are_not() {
    let (mut w, tx) = funded();
    let id = tx.compute_txid();
    let mut branch = update(&w, &tx, &[0]);
    let orphan = bdk_chain::ConfirmationBlockTime {
        block_id: bdk_chain::BlockId {
            height: 200,
            hash: bitcoin::BlockHash::from_byte_array([9; 32]),
        },
        confirmation_time: 998,
    };
    branch.update.tx_update.anchors.insert((orphan, id));
    w.apply_current_state(branch, None).unwrap();
    let mut request = w.prepare_esplora_requests(false);
    assert!(request
        .taproot
        .bodies
        .remove(&id)
        .unwrap()
        .for_status(&fresh())
        .is_some());
    let mut ambiguous = update(&w, &tx, &[0]);
    let mut anchor = *ambiguous.update.tx_update.anchors.first().unwrap();
    anchor.0.confirmation_time += 1;
    ambiguous.update.tx_update.anchors.insert(anchor);
    w.apply_current_state(ambiguous, None).unwrap();
    assert!(w.prepare_esplora_requests(false).taproot.bodies.is_empty());
}

#[test]
fn every_prevout_is_required_and_sibling_outputs_share_one_body() {
    let mut w = wallet();
    let mut tx = funding(&w);
    let mut input = tx.input[0].clone();
    input.previous_output.vout = 1;
    tx.input.push(input);
    let mut u = update(&w, &tx, &[0, 1]);
    let prev = TxOut {
        value: Amount::from_sat(500_000),
        script_pubkey: ScriptBuf::new(),
    };
    u.update
        .tx_update
        .txouts
        .insert(tx.input[0].previous_output, prev.clone());
    w.apply_current_state(u, None).unwrap();
    assert!(w.prepare_esplora_requests(false).taproot.bodies.is_empty());
    let mut u = update(&w, &tx, &[0, 1]);
    u.update
        .tx_update
        .txouts
        .insert(tx.input[1].previous_output, prev);
    w.apply_current_state(u, None).unwrap();
    let mut req = w.prepare_esplora_requests(false);
    assert_eq!(req.taproot.bodies.len(), 1);
    let id = tx.compute_txid();
    let local = req
        .taproot
        .bodies
        .remove(&id)
        .unwrap()
        .for_status(&fresh())
        .unwrap();
    assert_eq!(local.tx.as_ref(), &tx);
    assert_eq!(local.prevouts.len(), tx.input.len());
    assert!(local
        .prevouts
        .iter()
        .zip(&tx.input)
        .all(|((op, _), i)| *op == i.previous_output));
    assert_eq!(
        local
            .prevouts
            .iter()
            .map(|(_, p)| p.value.to_sat())
            .sum::<u64>()
            - local
                .tx
                .output
                .iter()
                .map(|o| o.value.to_sat())
                .sum::<u64>(),
        50_000
    );
}

#[tokio::test]
async fn new_tip_cannot_truncate_the_gap_on_a_transient_zero_summary() {
    let (w, tx) = funded();
    let script = tx.output[0].script_pubkey.clone();
    let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let _guard = crate::backend_pacing::test_scope::isolate(&server.url());
    let client = crate::builder::configured_esplora_client(&server.url()).unwrap();
    let tip = server
        .mock("GET", "/blocks/tip/hash")
        .with_body("08".repeat(32))
        .expect(1)
        .create_async()
        .await;
    let zero = json!({"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,
        "spent_txo_count":0,"spent_txo_sum":0});
    let mut replies = vec![];
    for active in [false, true] {
        let chain = if active {
            json!({"tx_count":2,"funded_txo_count":1,"funded_txo_sum":50000,
                "spent_txo_count":1,"spent_txo_sum":50000})
        } else {
            zero.clone()
        };
        replies.push(
            server
                .mock("GET", path.as_str())
                .match_header("cache-control", "no-cache, no-store")
                .with_body(json!({"chain_stats":chain,"mempool_stats":zero}).to_string())
                .expect(1)
                .create_async()
                .await,
        );
    }
    let scan = bdk_chain::spk_client::FullScanRequest::builder_at(2000)
        .chain_tip(w.vault_wallet.latest_checkpoint())
        .spks_for_keychain(bdk_wallet::KeychainKind::External, [(0, script)])
        .build();
    let result = fetch_esplora_with_policy(
        &client,
        SyncRequestType::Full(scan),
        &Default::default(),
        1,
        1,
        false,
    )
    .await;
    assert!(matches!(
        result,
        Err(crate::current_state::CurrentStateError::Invalid(
            "script activity changed during read"
        ))
    ));
    tip.assert_async().await;
    for reply in replies {
        reply.assert_async().await;
    }
}

#[tokio::test]
async fn only_a_displaced_anchor_can_erase_confirmed_history_on_a_new_tip() {
    for reorg in [false, true] {
        let (w, tx) = funded();
        let script = tx.output[0].script_pubkey.clone();
        let mut prepared = w.prepare_esplora_requests(true);
        let scan = bdk_chain::spk_client::FullScanRequest::builder_at(2000)
            .chain_tip(w.vault_wallet.latest_checkpoint())
            .spks_for_keychain(bdk_wallet::KeychainKind::External, [(0, script.clone())])
            .build();
        prepared.taproot.request = SyncRequestType::Full(scan);
        let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let _guard = crate::backend_pacing::test_scope::isolate(&server.url());
        let client = crate::builder::configured_esplora_client(&server.url()).unwrap();
        let zero = json!({"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,
            "spent_txo_count":0,"spent_txo_sum":0});
        let block = |height, id| {
            json!({"height":height,"id":id,"version":1,"timestamp":1000,
            "tx_count":1,"size":10,"weight":40,"merkle_root":"00".repeat(32),
            "mediantime":990,"nonce":0,"bits":0,"difficulty":1.0})
        };
        let tip = "08".repeat(32);
        let prev = if reorg {
            "09".repeat(32)
        } else {
            "07".repeat(32)
        };
        let genesis =
            bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).block_hash();
        let mut mocks = Vec::new();
        for (route, body, count) in [
            (
                "/blocks/tip/hash".to_owned(),
                tip.clone(),
                if reorg { 2 } else { 1 },
            ),
            (
                "/blocks".to_owned(),
                json!([block(201, tip), block(200, prev)]).to_string(),
                1,
            ),
            (
                "/block-height/0".to_owned(),
                genesis.to_string(),
                usize::from(reorg),
            ),
            (format!("{path}/utxo"), "[]".to_owned(), 1),
            (
                path,
                json!({"chain_stats":zero,"mempool_stats":zero}).to_string(),
                1,
            ),
        ] {
            mocks.push(
                server
                    .mock("GET", route.as_str())
                    .with_body(body)
                    .expect(count)
                    .create_async()
                    .await,
            );
        }
        let result = fetch_esplora_with_policy(
            &client,
            prepared.taproot,
            &prepared.active_scripts,
            1,
            1,
            true,
        )
        .await;
        if reorg {
            assert!(result.unwrap().outputs.is_empty());
        } else {
            assert!(matches!(
                result,
                Err(crate::current_state::CurrentStateError::Invalid(
                    "confirmed script history disappeared"
                ))
            ));
        }
        for mock in mocks {
            mock.assert_async().await;
        }
    }
}

#[test]
fn captures_more_than_512_confirmed_funding_hints_within_prevout_budget() {
    let mut w = wallet();
    let script = w
        .vault_wallet
        .peek_address(bdk_wallet::KeychainKind::External, 0)
        .script_pubkey();
    let mut tx_update = bdk_chain::TxUpdate::default();
    let mut outputs = std::collections::BTreeMap::new();
    let block = bdk_chain::BlockId {
        height: 200,
        hash: bitcoin::BlockHash::from_byte_array([7; 32]),
    };
    let anchor = bdk_chain::ConfirmationBlockTime {
        block_id: block,
        confirmation_time: 1000,
    };
    let chain = bdk_chain::CheckPoint::from_block_ids([
        bdk_chain::BlockId {
            height: 0,
            hash: bitcoin::constants::genesis_block(bitcoin::Network::Regtest).block_hash(),
        },
        block,
    ])
    .unwrap();

    for i in 0u32..1_000 {
        let prev_out = OutPoint::new(bitcoin::Txid::from_byte_array([9; 32]), i);
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(i),
            input: vec![bitcoin::TxIn {
                previous_output: prev_out,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(10_000 + u64::from(i)),
                script_pubkey: script.clone(),
            }],
        };
        let txid = tx.compute_txid();
        outputs.insert(OutPoint::new(txid, 0), tx.output[0].clone());
        tx_update.txs.push(std::sync::Arc::new(tx));
        tx_update.anchors.insert((anchor, txid));
        tx_update.txouts.insert(
            prev_out,
            TxOut {
                value: Amount::from_sat(11_000 + u64::from(i)),
                script_pubkey: ScriptBuf::new(),
            },
        );
    }
    let update = crate::current_state::CurrentStateUpdate::from_complete_read(
        bdk_wallet::Update {
            tx_update,
            chain: Some(chain),
            ..Default::default()
        },
        outputs,
        std::collections::BTreeSet::from([script]),
    )
    .unwrap();
    w.apply_current_state(update, None).unwrap();

    let prepared = w.prepare_esplora_requests(false);
    assert_eq!(prepared.taproot.bodies.len(), 1_000);
}

#[tokio::test]
async fn retired_hints_require_exact_fresh_status_and_preserve_prevouts() {
    let (w, tx) = funded();
    let id = tx.compute_txid();
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
    let client = crate::builder::configured_esplora_client(&server.url()).unwrap();
    for (code, hash, expected) in [(200, 7, 1), (200, 9, 0), (404, 7, 0), (501, 7, 0)] {
        server.reset();
        let call = server
            .mock("GET", format!("/tx/{id}/status").as_str())
            .with_status(code)
            .with_body(
                json!({"confirmed":true,"block_height":200,"block_time":1000,
                "block_hash":format!("{hash:02x}").repeat(32)})
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;
        let mut request = w.prepare_esplora_requests(false);
        let result = crate::current_state::reuse::refresh_retired(
            &client,
            &mut request.taproot.bodies,
            &[id],
            &Default::default(),
            2,
        )
        .await
        .unwrap();
        assert_eq!(result.txs.len(), expected);
        assert_eq!(result.anchors.len(), expected);
        assert_eq!(result.txouts.len(), expected);
        call.assert_async().await;
    }
}
