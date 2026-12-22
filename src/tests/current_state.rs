use crate::{
    builder::{Seed64, WalletBuilder},
    current_state::CurrentStateUpdate,
    ZincWallet,
};
use bdk_chain::{BlockId, ConfirmationBlockTime};
use bdk_wallet::KeychainKind;
use bitcoin::{hashes::Hash, Amount, BlockHash, Network, OutPoint, Transaction, TxIn, TxOut};
use std::collections::{BTreeMap, BTreeSet};

fn wallet() -> ZincWallet {
    WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
        .build()
        .unwrap()
}

fn funding(wallet: &ZincWallet) -> Transaction {
    let script = wallet.peek_taproot_address(0).script_pubkey();
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([3; 32]), 0),
            ..Default::default()
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: script.clone(),
            },
            TxOut {
                value: Amount::from_sat(900_000),
                script_pubkey: script,
            },
        ],
    }
}

fn update(wallet: &ZincWallet, tx: &Transaction, include: &[u32]) -> CurrentStateUpdate {
    let block = BlockId {
        height: 200,
        hash: BlockHash::from_byte_array([7; 32]),
    };
    let mut graph = bdk_chain::TxGraph::default();
    let _ = graph.insert_tx(tx.clone());
    let _ = graph.insert_anchor(
        tx.compute_txid(),
        ConfirmationBlockTime {
            block_id: block,
            confirmation_time: 1000,
        },
    );
    CurrentStateUpdate {
        esplora_provider: None,
        update: bdk_wallet::Update {
            chain: Some(wallet.vault_wallet.latest_checkpoint().insert(block)),
            tx_update: graph.into(),
            last_active_indices: BTreeMap::from([(KeychainKind::External, 0)]),
        },
        outputs: include
            .iter()
            .map(|vout| {
                (
                    OutPoint::new(tx.compute_txid(), *vout),
                    tx.output[*vout as usize].clone(),
                )
            })
            .collect(),
        active_scripts: BTreeSet::from([tx.output[0].script_pubkey.clone()]),
    }
}

#[test]
fn spent_sibling_never_appears_in_balance_assets_or_coin_selection() {
    let mut wallet = wallet();
    let tx = funding(&wallet);
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    // BDK has both outputs, but the current-output authority has just one.
    assert_eq!(wallet.vault_wallet.list_unspent().count(), 2);
    assert_eq!(wallet.list_utxos().len(), 1);
    assert_eq!(wallet.get_raw_balance().total().to_sat(), 50_000);
    assert_eq!(wallet.collect_utxo_snapshots().len(), 1);
    assert!(wallet
        .unavailable_outpoints()
        .contains(&OutPoint::new(tx.compute_txid(), 1)));
    assert!(wallet
        .current_unspent(&wallet.vault_wallet)
        .all(|u| u.outpoint.vout == 0));
    // Exercise the actual BDK selector, not just the public UTXO list. The
    // 900k sibling is in the graph but must never fund a transaction.
    wallet.ordinals_verified = true;
    let recipient = wallet.peek_taproot_address(3).to_string().parse().unwrap();
    let request = crate::builder::CreatePsbtRequest {
        recipient,
        amount: Amount::from_sat(10_000),
        fee_rate: bitcoin::FeeRate::from_sat_per_vb(1).unwrap(),
    };
    let psbt = wallet.create_psbt_tx(&request).unwrap();
    assert!(psbt
        .unsigned_tx
        .input
        .iter()
        .all(|i| i.previous_output.vout == 0));
    let excessive = crate::builder::CreatePsbtRequest {
        amount: Amount::from_sat(100_000),
        ..request
    };
    assert!(wallet.create_psbt_tx(&excessive).is_err());
}

#[test]
fn current_output_authority_survives_restart_without_authorizing_signing() {
    let mut wallet = wallet();
    let tx = funding(&wallet);
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    let json = serde_json::to_string(&wallet.export_changeset().unwrap()).unwrap();
    let restored = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
        .with_persistence(&json)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(restored.get_raw_balance().total().to_sat(), 50_000);
    assert!(!restored.ordinals_verified());
    assert!(restored.chain_observed_at_unix.is_none());
    assert!(restored
        .prepare_requests(false)
        .active_scripts
        .contains(&tx.output[0].script_pubkey));
    // An address with only old/spent activity must not be reused on restart.
    assert!(!restored
        .vault_wallet
        .list_unused_addresses(KeychainKind::External)
        .any(|a| a.index == 0));
}

#[test]
fn activity_hints_cannot_cross_descriptor_identity() {
    let mut original = wallet();
    let tx = funding(&original);
    original
        .apply_current_state(update(&original, &tx, &[]), None)
        .unwrap();
    let mut other = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([38; 64]))
        .build()
        .unwrap();
    other.restore_current_state(original.current_state.clone());
    assert!(other.prepare_requests(false).active_scripts.is_empty());
}

#[tokio::test]
async fn known_activity_skips_stats_and_spent_only_discovery_still_resets_gap() {
    use crate::builder::SyncSleeper;
    use bitcoin::hashes::sha256;
    use serde_json::json;
    let wallet = wallet();
    let scripts: Vec<_> = (0..8)
        .map(|i| wallet.peek_taproot_address(i).script_pubkey())
        .collect();
    let known = BTreeSet::from([scripts[0].clone()]);
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let tip = server
        .mock("GET", "/blocks/tip/hash")
        .with_body("07".repeat(32))
        .expect(2)
        .create_async()
        .await;
    let utxos = server
        .mock(
            "GET",
            mockito::Matcher::Regex("^/scripthash/[^/]+/utxo$".into()),
        )
        .with_body("[]")
        .expect(2)
        .create_async()
        .await;
    let mut stats_mocks = Vec::new();
    for (index, script) in scripts.iter().take(4).enumerate() {
        let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
        let count = usize::from(index == 1);
        stats_mocks.push(server.mock("GET", path.as_str()).with_body(json!({
            "chain_stats":{"tx_count":count,"funded_txo_count":count,"funded_txo_sum":0,"spent_txo_count":count,"spent_txo_sum":0},
            "mempool_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}
        }).to_string()).expect(usize::from(index != 0)).create_async().await);
    }
    let client = esplora_client::Builder::new(&server.url())
        .max_retries(0)
        .build_async_with_sleeper::<SyncSleeper>()
        .unwrap();
    let request = bdk_chain::spk_client::FullScanRequest::builder_at(1000)
        .spks_for_keychain(
            KeychainKind::External,
            scripts.into_iter().enumerate().map(|(i, s)| (i as u32, s)),
        )
        .build();
    let result = crate::current_state::fetch_esplora_with_known_activity(
        &client,
        crate::builder::SyncRequestType::Full(request),
        &known,
        2,
        1,
    )
    .await
    .unwrap();
    assert!(result.outputs.is_empty());
    assert_eq!(result.active_scripts.len(), 2);
    assert_eq!(
        result
            .update
            .last_active_indices
            .get(&KeychainKind::External),
        Some(&1)
    );
    for mock in stats_mocks.into_iter().chain([tip, utxos]) {
        mock.assert_async().await;
    }
}

#[tokio::test]
async fn known_activity_never_masks_failed_current_output_read() {
    use crate::builder::SyncSleeper;
    use bitcoin::hashes::sha256;
    let script = wallet().peek_taproot_address(0).script_pubkey();
    let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let tip = server
        .mock("GET", "/blocks/tip/hash")
        .with_body("07".repeat(32))
        .expect(1)
        .create_async()
        .await;
    let stats = server
        .mock("GET", path.as_str())
        .expect(0)
        .create_async()
        .await;
    let utxos = server
        .mock("GET", format!("{path}/utxo").as_str())
        .with_status(500)
        .expect(1)
        .create_async()
        .await;
    let client = esplora_client::Builder::new(&server.url())
        .max_retries(0)
        .build_async_with_sleeper::<SyncSleeper>()
        .unwrap();
    let request = bdk_chain::spk_client::SyncRequest::builder_at(1000)
        .spks_with_indexes([((KeychainKind::External, 0), script.clone())])
        .build();
    let result = crate::current_state::fetch_esplora_with_known_activity(
        &client,
        crate::builder::SyncRequestType::Incremental(request),
        &BTreeSet::from([script]),
        2,
        1,
    )
    .await;
    assert!(result.is_err());
    for mock in [tip, stats, utxos] {
        mock.assert_async().await;
    }
}

#[test]
fn disappearing_output_retires_asset_authority_even_without_a_spending_transaction() {
    let mut wallet = wallet();
    let tx = funding(&wallet);
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    let generation = wallet.chain_state_generation();
    wallet.ordinals_verified = true;
    wallet
        .apply_current_state(update(&wallet, &tx, &[]), None)
        .unwrap();
    assert_eq!(wallet.get_raw_balance().total().to_sat(), 0);
    assert!(wallet.chain_state_generation() > generation);
    assert!(!wallet.ordinals_verified());
}

#[test]
fn identical_snapshot_does_not_retire_asset_generation() {
    let mut wallet = wallet();
    let tx = funding(&wallet);
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    let generation = wallet.chain_state_generation();
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    assert_eq!(wallet.chain_state_generation(), generation);
}

#[test]
fn invalid_funding_output_fails_closed() {
    let mut wallet = wallet();
    let tx = funding(&wallet);
    let mut result = update(&wallet, &tx, &[0]);
    result.outputs.values_mut().next().unwrap().value = Amount::from_sat(1);
    assert!(wallet.apply_current_state(result, None).is_err());
    assert_eq!(wallet.get_raw_balance().total().to_sat(), 0);
    assert!(!wallet.ordinals_verified());
}

#[test]
fn missing_payment_read_cannot_replace_previous_authority() {
    let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
        .with_scheme(crate::AddressScheme::Dual)
        .build()
        .unwrap();
    let tx = funding(&wallet);
    assert!(wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .is_err());
    assert_eq!(wallet.vault_wallet.list_unspent().count(), 0);
}

fn spending(tx: &Transaction) -> Transaction {
    Transaction {
        input: vec![TxIn {
            previous_output: OutPoint::new(tx.compute_txid(), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(49_000),
            script_pubkey: bitcoin::ScriptBuf::new(),
        }],
        ..tx.clone()
    }
}

fn monitored_transactions(wallet: &ZincWallet) -> BTreeSet<bitcoin::Txid> {
    match wallet.prepare_requests(false).taproot {
        crate::builder::SyncRequestType::Incremental(mut request) => request.iter_txids().collect(),
        crate::builder::SyncRequestType::Full(_) => {
            panic!("an initialized wallet must sync incrementally")
        }
    }
}

#[test]
fn bdk_selects_replacement_without_forgetting_original_spend() {
    let mut wallet = wallet();
    let tx = funding(&wallet);
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    let original = crate::tests::sign_owned_spend(&wallet, spending(&tx));
    let mut pending = update(&wallet, &tx, &[]);
    pending.update.tx_update.txs.push(original.clone().into());
    pending
        .update
        .tx_update
        .seen_ats
        .insert((original.compute_txid(), 1001));
    wallet.apply_current_state(pending, None).unwrap();
    assert!(monitored_transactions(&wallet).contains(&original.compute_txid()));

    let mut replacement = original.clone();
    replacement.output[0].value = Amount::from_sat(48_000);
    replacement.output[0].script_pubkey = wallet.peek_taproot_address(0).script_pubkey();
    let replacement = crate::tests::sign_owned_spend(&wallet, replacement);
    let mut replaced = update(&wallet, &tx, &[]);
    replaced
        .update
        .tx_update
        .txs
        .push(replacement.clone().into());
    replaced
        .update
        .tx_update
        .seen_ats
        .insert((replacement.compute_txid(), 1002));
    replaced.outputs.insert(
        OutPoint::new(replacement.compute_txid(), 0),
        replacement.output[0].clone(),
    );
    wallet.apply_current_state(replaced, None).unwrap();
    assert!(wallet
        .vault_wallet
        .get_tx(original.compute_txid())
        .is_none());
    assert!(wallet
        .vault_wallet
        .tx_graph()
        .get_tx(original.compute_txid())
        .is_some());
    assert_eq!(wallet.list_utxos().len(), 1);
    assert_eq!(wallet.get_raw_balance().total().to_sat(), 48_000);
    assert!(!wallet.asset_state_is_current());
}

#[test]
fn forged_unconfirmed_spend_of_owned_output_is_rejected() {
    // A chain source can return an unsigned or forged transaction spending the
    // wallet's coins. bdk_wallet rejects unconfirmed spends of owned outputs
    // whose signatures do not verify, so it can neither hide the coin nor
    // displace a real spend; the same spend is accepted once validly signed.
    let mut wallet = wallet();
    let tx = funding(&wallet);
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    let forged = spending(&tx);
    let mut pending = update(&wallet, &tx, &[0]);
    pending.update.tx_update.txs.push(forged.clone().into());
    pending
        .update
        .tx_update
        .seen_ats
        .insert((forged.compute_txid(), 1001));
    wallet.apply_current_state(pending, None).unwrap();
    assert!(wallet
        .vault_wallet
        .tx_graph()
        .get_tx(forged.compute_txid())
        .is_none());
    assert!(!monitored_transactions(&wallet).contains(&forged.compute_txid()));
    assert_eq!(wallet.get_raw_balance().total().to_sat(), 50_000);

    let signed = crate::tests::sign_owned_spend(&wallet, forged);
    let mut pending = update(&wallet, &tx, &[]);
    pending.update.tx_update.txs.push(signed.clone().into());
    pending
        .update
        .tx_update
        .seen_ats
        .insert((signed.compute_txid(), 1002));
    wallet.apply_current_state(pending, None).unwrap();
    assert!(monitored_transactions(&wallet).contains(&signed.compute_txid()));
    assert_eq!(wallet.get_raw_balance().total().to_sat(), 0);
}

#[test]
fn confirmed_spender_cannot_be_evicted_by_a_conflicting_utxo_response() {
    let mut wallet = wallet();
    let tx = funding(&wallet);
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    let spend = spending(&tx);
    let block = BlockId {
        height: 201,
        hash: BlockHash::from_byte_array([8; 32]),
    };
    let mut confirmed = update(&wallet, &tx, &[]);
    confirmed.update.chain = Some(wallet.vault_wallet.latest_checkpoint().insert(block));
    confirmed.update.tx_update.txs.push(spend.clone().into());
    confirmed.update.tx_update.anchors.insert((
        ConfirmationBlockTime {
            block_id: block,
            confirmation_time: 1001,
        },
        spend.compute_txid(),
    ));
    wallet.apply_current_state(confirmed, None).unwrap();
    assert!(monitored_transactions(&wallet).contains(&spend.compute_txid()));
    assert!(wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .is_err());
    assert_eq!(wallet.get_raw_balance().total().to_sat(), 0);
    assert!(matches!(
        wallet
            .vault_wallet
            .get_tx(spend.compute_txid())
            .unwrap()
            .chain_position,
        bdk_chain::ChainPosition::Confirmed { .. }
    ));
    assert!(!wallet.asset_state_is_current());
}

#[test]
fn bdk_retains_pending_spend_across_restart_then_reconciles_eviction() {
    let mut wallet = wallet();
    let tx = funding(&wallet);
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    let spend = crate::tests::sign_owned_spend(&wallet, spending(&tx));
    let mut pending = update(&wallet, &tx, &[]);
    pending.update.tx_update.txs.push(spend.clone().into());
    pending
        .update
        .tx_update
        .seen_ats
        .insert((spend.compute_txid(), 1001));
    wallet.apply_current_state(pending, None).unwrap();
    assert_eq!(wallet.get_raw_balance().total().to_sat(), 0);
    let persistence = serde_json::to_string(&wallet.export_changeset().unwrap()).unwrap();
    let mut restored = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
        .with_persistence(&persistence)
        .unwrap()
        .build()
        .unwrap();
    assert!(restored.vault_wallet.get_tx(spend.compute_txid()).is_some());
    restored
        .apply_current_state(update(&restored, &tx, &[0]), None)
        .unwrap();
    assert_eq!(restored.get_raw_balance().total().to_sat(), 50_000);
    assert!(restored.vault_wallet.get_tx(spend.compute_txid()).is_none());
    assert!(
        restored
            .vault_wallet
            .tx_graph()
            .get_tx(spend.compute_txid())
            .is_some(),
        "BDK retains the historical transaction"
    );
    assert!(
        !restored.asset_state_is_current(),
        "returning coins must be reclassified by Ord"
    );
}

#[test]
fn bdk_handles_deep_reorg_without_deleting_confirmed_spend_records() {
    let mut wallet = wallet();
    let tx = funding(&wallet);
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    let spend = spending(&tx);
    let spend_block = BlockId {
        height: 201,
        hash: BlockHash::from_byte_array([8; 32]),
    };
    let old_tip = BlockId {
        height: 210,
        hash: BlockHash::from_byte_array([9; 32]),
    };
    let mut confirmed = update(&wallet, &tx, &[]);
    confirmed.update.chain = Some(
        wallet
            .vault_wallet
            .latest_checkpoint()
            .insert(spend_block)
            .insert(old_tip),
    );
    confirmed.update.tx_update.txs.push(spend.clone().into());
    confirmed.update.tx_update.anchors.insert((
        ConfirmationBlockTime {
            block_id: spend_block,
            confirmation_time: 1001,
        },
        spend.compute_txid(),
    ));
    wallet.apply_current_state(confirmed, None).unwrap();
    assert_eq!(wallet.get_raw_balance().total().to_sat(), 0);
    assert!(
        !monitored_transactions(&wallet).contains(&spend.compute_txid()),
        "six confirmations retires frequent monitoring, not the historical record"
    );
    let mut reorg = update(&wallet, &tx, &[0]);
    reorg.update.chain = Some(
        wallet
            .vault_wallet
            .latest_checkpoint()
            .insert(BlockId {
                height: 201,
                hash: BlockHash::from_byte_array([10; 32]),
            })
            .insert(BlockId {
                height: 210,
                hash: BlockHash::from_byte_array([11; 32]),
            }),
    );
    let result = wallet.apply_current_state(reorg, None);
    assert!(
        result.is_ok(),
        "{result:?}; checkpoints={:?}; spender={:?}",
        wallet
            .vault_wallet
            .latest_checkpoint()
            .iter()
            .map(|c| c.block_id())
            .collect::<Vec<_>>(),
        wallet
            .vault_wallet
            .get_tx(spend.compute_txid())
            .map(|tx| tx.chain_position)
    );
    assert_eq!(wallet.get_raw_balance().total().to_sat(), 50_000);
    assert!(wallet
        .vault_wallet
        .tx_graph()
        .get_tx(spend.compute_txid())
        .is_some());
    assert!(!wallet.asset_state_is_current());
}

#[test]
fn stale_ord_response_is_rejected_and_unclassified_returning_coins_stay_protected() {
    let mut wallet = wallet();
    let tx = funding(&wallet);
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    let before = wallet.chain_state_generation();
    wallet.mark_current_wallet_outpoints_classified_for_test();
    wallet
        .apply_current_state(update(&wallet, &tx, &[]), None)
        .unwrap();
    assert!(wallet
        .apply_verified_ordinals_update(
            vec![],
            Default::default(),
            vec![],
            Default::default(),
            before
        )
        .is_err());
    wallet
        .apply_current_state(update(&wallet, &tx, &[0]), None)
        .unwrap();
    let current = wallet.chain_state_generation();
    wallet
        .apply_verified_ordinals_update(
            vec![],
            Default::default(),
            vec![],
            Default::default(),
            current,
        )
        .unwrap();
    assert!(wallet
        .inscribed_utxos
        .contains(&OutPoint::new(tx.compute_txid(), 0)));
    assert!(!wallet
        .classified_outpoints
        .contains(&OutPoint::new(tx.compute_txid(), 0)));
    let request = crate::builder::CreatePsbtRequest {
        recipient: wallet.peek_taproot_address(3).to_string().parse().unwrap(),
        amount: Amount::from_sat(10_000),
        fee_rate: bitcoin::FeeRate::from_sat_per_vb(1).unwrap(),
    };
    assert!(wallet.create_psbt_tx(&request).is_err());
}

#[tokio::test]
async fn full_rescan_covers_revealed_addresses_before_applying_stop_gap() {
    use crate::builder::{SyncRequestType, SyncSleeper};
    use serde_json::json;
    for (last_revealed, expected_reads) in [(None, 5), (Some(12), 18)] {
        let wallet = wallet();
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let history = server
            .mock(
                "GET",
                mockito::Matcher::Regex("/scripthash/.*/txs.*".into()),
            )
            .expect(0)
            .with_status(500)
            .create_async()
            .await;
        let tip = server
            .mock("GET", "/blocks/tip/hash")
            .with_body("07".repeat(32))
            .expect(2)
            .create_async()
            .await;
        let stats = server.mock("GET", mockito::Matcher::Regex("^/scripthash/[^/]+$".into()))
            .with_body(json!({
                "chain_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0},
                "mempool_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}
            }).to_string()).expect(expected_reads).create_async().await;
        let utxos = server
            .mock(
                "GET",
                mockito::Matcher::Regex("^/scripthash/[^/]+/utxo$".into()),
            )
            .with_body("[]")
            .expect(0)
            .create_async()
            .await;
        let scripts = (0..40)
            .map(|index| (index, wallet.peek_taproot_address(index).script_pubkey()))
            .collect::<Vec<_>>();
        let mut request = bdk_chain::spk_client::FullScanRequest::builder_at(1000)
            .spks_for_keychain(KeychainKind::External, scripts);
        if let Some(index) = last_revealed {
            request = request.last_revealed_for_keychain(KeychainKind::External, index);
        }
        let client = esplora_client::Builder::new(&server.url())
            .max_retries(0)
            .build_async_with_sleeper::<SyncSleeper>()
            .unwrap();
        let result = crate::current_state::fetch_esplora(
            &client,
            SyncRequestType::Full(request.build()),
            5,
            5,
        )
        .await
        .unwrap();
        assert!(result.outputs.is_empty());
        for mock in [history, tip, stats, utxos] {
            mock.assert_async().await;
        }
    }
}

#[tokio::test]
async fn high_activity_current_state_never_requests_history() {
    use crate::builder::{SyncRequestType, SyncSleeper};
    use bitcoin::hashes::sha256;
    use serde_json::json;
    let wallet = wallet();
    let tx = funding(&wallet);
    let script = tx.output[0].script_pubkey.clone();
    let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let history = server
        .mock(
            "GET",
            mockito::Matcher::Regex("/scripthash/.*/txs.*".into()),
        )
        .expect(0)
        .with_status(500)
        .create_async()
        .await;
    let tip = server
        .mock("GET", "/blocks/tip/hash")
        .with_body("07".repeat(32))
        .expect(2)
        .create_async()
        .await;
    let stats = server.mock("GET", path.as_str()).with_body(json!({
        "chain_stats":{"tx_count":100_000,"funded_txo_count":200_000,"funded_txo_sum":999_999_999,
            "spent_txo_count":199_999,"spent_txo_sum":999_949_999},
        "mempool_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}
    }).to_string()).expect(1).create_async().await;
    let utxos = server
        .mock("GET", format!("{path}/utxo").as_str())
        .with_body(
            json!([{
                "txid":tx.compute_txid(),"vout":0,"value":50000,"status":{"confirmed":false}
            }])
            .to_string(),
        )
        .expect(1)
        .create_async()
        .await;
    let funding = server.mock("GET", format!("/tx/{}",tx.compute_txid()).as_str()).with_body(json!({
        "txid":tx.compute_txid(),"version":2,"locktime":0,
        "vin":[{"txid":tx.input[0].previous_output.txid,"vout":0,"prevout":{"scriptpubkey":"","value":951_000},
            "scriptsig":"","sequence":tx.input[0].sequence.to_consensus_u32(),"is_coinbase":false}],
        "vout":tx.output.iter().map(|out|json!({"scriptpubkey":out.script_pubkey.to_hex_string(),"value":out.value.to_sat()})).collect::<Vec<_>>(),
        "size":tx.total_size(),"weight":tx.weight().to_wu(),"fee":1000,"status":{"confirmed":false}
    }).to_string()).expect(1).create_async().await;
    let spend = server
        .mock(
            "GET",
            format!("/tx/{}/outspend/0", tx.compute_txid()).as_str(),
        )
        .with_body(r#"{"spent":false}"#)
        .expect(1)
        .create_async()
        .await;
    let client = esplora_client::Builder::new(&server.url())
        .max_retries(0)
        .build_async_with_sleeper::<SyncSleeper>()
        .unwrap();
    let request = bdk_chain::spk_client::SyncRequest::<(KeychainKind, u32)>::builder_at(1000)
        .spks_with_indexes([((KeychainKind::External, 0), script)])
        .build();
    let result =
        crate::current_state::fetch_esplora(&client, SyncRequestType::Incremental(request), 5, 5)
            .await
            .unwrap();
    assert_eq!(result.outputs.len(), 1);
    assert_eq!(
        result.outputs.values().next().unwrap().value.to_sat(),
        50000
    );
    for mock in [history, tip, stats, utxos, funding, spend] {
        mock.assert_async().await;
    }
}

#[tokio::test]
async fn bounded_outspend_batches_preserve_funding_and_reject_incomplete_evidence() {
    use crate::builder::{SyncRequestType, SyncSleeper};
    use bitcoin::hashes::sha256;
    use serde_json::json;
    for (status_code, body, valid) in [
        (
            200,
            json!([[{"spent":false},{"spent":false}]]).to_string(),
            true,
        ),
        (200, "[]".into(), false),
        (200, "[[]]".into(), false),
        (200, json!([[{"spent":false}]]).to_string(), false),
        (
            200,
            json!([[{"spent":false},{"spent":false}],[{"spent":false},{"spent":false}]])
                .to_string(),
            false,
        ),
        (
            200,
            json!([[{"spent":true},{"spent":false}]]).to_string(),
            false,
        ),
        (
            200,
            json!([[{"spent":false,"txid":"03".repeat(32)},{"spent":false}]]).to_string(),
            false,
        ),
        (200, "invalid json".into(), false),
        (200, " ".repeat(1024 * 1024 + 1), false),
        (403, "denied".into(), false),
        (429, "overloaded".into(), false),
        (503, "overloaded".into(), false),
    ] {
        let mut wallet = wallet();
        let tx = funding(&wallet);
        let script = tx.output[0].script_pubkey.clone();
        let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let history = server
            .mock(
                "GET",
                mockito::Matcher::Regex("/scripthash/.*/txs.*".into()),
            )
            .expect(0)
            .with_status(500)
            .create_async()
            .await;
        let tip = server
            .mock("GET", "/blocks/tip/hash")
            .with_body("07".repeat(32))
            .expect(if valid { 2 } else { 1 })
            .create_async()
            .await;
        let stats = server.mock("GET", path.as_str()).with_body(json!({
        "chain_stats":{"tx_count":100_000,"funded_txo_count":200_000,"funded_txo_sum":999_999_999,
            "spent_txo_count":199_999,"spent_txo_sum":999_949_999},
        "mempool_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}
    }).to_string()).expect(1).create_async().await;
        let utxos = server
            .mock("GET", format!("{path}/utxo").as_str())
            .with_body(
                json!([{
                    "txid":tx.compute_txid(),"vout":0,"value":50000,"status":{"confirmed":false}
                }])
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;
        let funding = server.mock("GET", format!("/tx/{}",tx.compute_txid()).as_str()).with_body(json!({
        "txid":tx.compute_txid(),"version":2,"locktime":0,
        "vin":[{"txid":tx.input[0].previous_output.txid,"vout":0,"prevout":{"scriptpubkey":"","value":951_000},
            "scriptsig":"","sequence":tx.input[0].sequence.to_consensus_u32(),"is_coinbase":false}],
        "vout":tx.output.iter().map(|out|json!({"scriptpubkey":out.script_pubkey.to_hex_string(),"value":out.value.to_sat()})).collect::<Vec<_>>(),
        "size":tx.total_size(),"weight":tx.weight().to_wu(),"fee":1000,"status":{"confirmed":false}
    }).to_string()).expect(1).create_async().await;
        let spend = server
            .mock(
                "GET",
                format!("/tx/{}/outspend/0", tx.compute_txid()).as_str(),
            )
            .with_body(r#"{"spent":false}"#)
            .expect(0)
            .create_async()
            .await;
        let batch = server
            .mock("GET", "/txs/outspends")
            .match_query(mockito::Matcher::UrlEncoded(
                "txids".into(),
                tx.compute_txid().to_string(),
            ))
            .with_status(status_code)
            .with_body(body)
            .expect(1)
            .create_async()
            .await;
        let client = esplora_client::Builder::new(&server.url())
            .max_retries(6)
            .build_async_with_sleeper::<SyncSleeper>()
            .unwrap();
        let request = bdk_chain::spk_client::SyncRequest::<(KeychainKind, u32)>::builder_at(1000)
            .spks_with_indexes([((KeychainKind::External, 0), script)])
            .build();
        let result = crate::current_state::fetch_esplora_with_policy(
            &client,
            SyncRequestType::Incremental(request),
            &BTreeSet::new(),
            5,
            5,
            true,
        )
        .await;
        assert_eq!(
            result.is_ok(),
            valid,
            "HTTP {status_code}: {:?}",
            result.as_ref().err()
        );
        if let Ok(result) = result {
            assert_eq!(result.outputs.len(), 1);
            assert_eq!(
                result.outputs.values().next().unwrap().value.to_sat(),
                50000
            );
            assert!(result
                .update
                .tx_update
                .txs
                .iter()
                .any(|read| read.compute_txid() == tx.compute_txid()));
            wallet.apply_current_state(result, None).unwrap();
            assert_eq!(wallet.get_raw_balance().total().to_sat(), 50000);
            assert!(!wallet.asset_state_is_current());
        }
        for mock in [history, tip, stats, utxos, funding, spend, batch] {
            mock.assert_async().await;
        }
    }
}

#[tokio::test]
async fn cached_funding_body_uses_fresh_utxo_confirmation_evidence() {
    use crate::builder::SyncRequestType;
    use bitcoin::hashes::sha256;
    use serde_json::json;
    let pending = json!({"confirmed":false});
    let old =
        json!({"confirmed":true,"block_height":100,"block_hash":"01".repeat(32),"block_time":1000});
    let new =
        json!({"confirmed":true,"block_height":200,"block_hash":"02".repeat(32),"block_time":2000});
    // Confirmation, a deep reorg to a different anchor, and removal from the
    // confirmed chain must all override even a long-lived HTTP-cache response.
    for (cached, fresh, wrong_body, wrong_id) in [
        (&pending, &new, false, false),
        (&old, &new, false, false),
        (&old, &pending, false, false),
        (&old, &new, true, false),
        (&old, &new, false, true),
    ] {
        let wallet = wallet();
        let tx = funding(&wallet);
        let invalid = wrong_body || wrong_id;
        let mut encoded_outputs = tx.output.iter().map(|o|json!({"scriptpubkey":o.script_pubkey.to_hex_string(),"value":o.value.to_sat()})).collect::<Vec<_>>();
        if wrong_body {
            encoded_outputs[0]["value"] = json!(1);
        }
        let reported_id = if wrong_id {
            bitcoin::Txid::from_byte_array([99; 32])
        } else {
            tx.compute_txid()
        };
        let script = tx.output[0].script_pubkey.clone();
        let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
        let mut server = mockito::Server::new_async().await;
        let mocks = vec![
            server.mock("GET", "/blocks/tip/hash")
                .match_header("cache-control", "no-cache")
                .with_body("07".repeat(32)).expect(if invalid {1} else {2}).create_async().await,
            server.mock("GET", path.as_str())
                .match_header("cache-control", "no-cache, no-store")
                .with_body(json!({
                    "chain_stats":{"tx_count":1,"funded_txo_count":2,"funded_txo_sum":950_000,"spent_txo_count":1,"spent_txo_sum":900_000},
                    "mempool_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}
                }).to_string()).expect(1).create_async().await,
            server.mock("GET", format!("{path}/utxo").as_str())
                .match_header("cache-control", "no-cache")
                .with_body(json!([{"txid":tx.compute_txid(),"vout":0,"value":50000,"status":fresh}]).to_string())
                .expect(1).create_async().await,
            server.mock("GET", format!("/tx/{}",tx.compute_txid()).as_str())
                .match_header("cache-control", mockito::Matcher::Missing)
                .with_header("cache-control", "public, max-age=157784630")
                .with_body(json!({
                    "txid":reported_id,"version":2,"locktime":0,
                    "vin":[{"txid":tx.input[0].previous_output.txid,"vout":0,"prevout":{"scriptpubkey":"","value":951_000},
                        "scriptsig":"","sequence":tx.input[0].sequence.to_consensus_u32(),"is_coinbase":false}],
                    "vout":encoded_outputs,
                    "size":tx.total_size(),"weight":tx.weight().to_wu(),"fee":1000,"status":cached
                }).to_string()).expect(1).create_async().await,
            server.mock("GET", "/txs/outspends")
                .match_query(mockito::Matcher::UrlEncoded("txids".into(), tx.compute_txid().to_string()))
                .match_header("cache-control", "no-cache, no-store")
                .with_body(r#"[[{"spent":false},{"spent":false}]]"#).expect(usize::from(!invalid)).create_async().await,
            // Cached status must not cause an extra per-transaction status read.
            server.mock("GET", format!("/tx/{}/status",tx.compute_txid()).as_str())
                .expect(0).create_async().await,
        ];
        let client = crate::builder::configured_esplora_client(&server.url()).unwrap();
        let request = bdk_chain::spk_client::SyncRequest::builder_at(3000)
            .spks_with_indexes([((KeychainKind::External, 0), script)])
            .build();
        let result = crate::current_state::fetch_esplora_with_policy(
            &client,
            SyncRequestType::Incremental(request),
            &BTreeSet::new(),
            5,
            5,
            true,
        )
        .await;
        if invalid {
            assert!(matches!(
                result,
                Err(crate::current_state::CurrentStateError::Invalid(
                    "funding transaction identity mismatch"
                ))
            ));
            for mock in mocks {
                mock.assert_async().await;
            }
            continue;
        }
        let result = result.unwrap();
        assert_eq!(result.outputs.len(), 1);
        let anchors = &result.update.tx_update.anchors;
        if fresh["confirmed"] == true {
            assert_eq!(anchors.len(), 1);
            let (anchor, id) = anchors.first().unwrap();
            assert_eq!(*id, tx.compute_txid());
            assert_eq!(anchor.block_id.height, 200);
            assert_eq!(anchor.block_id.hash, BlockHash::from_byte_array([2; 32]));
            assert_eq!(anchor.confirmation_time, 2000);
        } else {
            assert!(anchors.is_empty());
            assert!(result
                .update
                .tx_update
                .seen_ats
                .contains(&(tx.compute_txid(), 3000)));
        }
        for mock in mocks {
            mock.assert_async().await;
        }
    }
}

#[tokio::test]
async fn funding_body_cache_preserves_proxy_auth_and_opaque_transport() {
    use crate::builder::SyncSleeper;
    use serde_json::json;
    let tx = funding(&wallet());
    let body = json!({
        "txid":tx.compute_txid(),"version":2,"locktime":0,
        "vin":[{"txid":tx.input[0].previous_output.txid,"vout":0,
            "prevout":{"scriptpubkey":"","value":951_000},"scriptsig":"",
            "sequence":tx.input[0].sequence.to_consensus_u32(),"is_coinbase":false}],
        "vout":tx.output.iter().map(|o|json!({"scriptpubkey":o.script_pubkey.to_hex_string(),"value":o.value.to_sat()})).collect::<Vec<_>>(),
        "size":tx.total_size(),"weight":tx.weight().to_wu(),"fee":1000,"status":{"confirmed":false}
    }).to_string();
    let mut proxy = mockito::Server::new_async().await;
    let request = proxy
        .mock("GET", mockito::Matcher::Any)
        .match_header("authorization", "Bearer disposable-test-credential")
        .match_header("cache-control", mockito::Matcher::Missing)
        .with_body(&body)
        .expect(1)
        .create_async()
        .await;
    // This origin cannot resolve. Success therefore proves that the explicit
    // proxy, not a newly invented direct connection, handled the funding read.
    let client = esplora_client::Builder::new("http://zinc-funding.invalid")
        .proxy(&proxy.url())
        .header("authorization", "Bearer disposable-test-credential")
        .header("Cache-Control", "no-cache")
        .timeout(2)
        .max_retries(6)
        .build_async_with_sleeper::<SyncSleeper>()
        .unwrap();
    let loaded = client
        .for_funding_bodies()
        .get_tx_info(&tx.compute_txid())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.to_tx(), tx);
    request.assert_async().await;

    let mut server = mockito::Server::new_async().await;
    let request = server
        .mock("GET", format!("/tx/{}", tx.compute_txid()).as_str())
        .match_header("authorization", "Bearer disposable-test-credential")
        .match_header("cache-control", "no-cache")
        .with_body(&body)
        .expect(1)
        .create_async()
        .await;
    let no_store = server
        .mock("GET", format!("/tx/{}", tx.compute_txid()).as_str())
        .match_header("cache-control", "no-store")
        .with_body(&body)
        .expect(1)
        .create_async()
        .await;
    let client = esplora_client::Builder::new(&server.url())
        .header("cache-control", "no-store")
        .build_async_with_sleeper::<SyncSleeper>()
        .unwrap();
    client
        .for_funding_bodies()
        .get_tx_info(&tx.compute_txid())
        .await
        .unwrap()
        .unwrap();
    no_store.assert_async().await;
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "authorization",
        "Bearer disposable-test-credential".parse().unwrap(),
    );
    headers.insert("cache-control", "no-cache".parse().unwrap());
    let opaque = esplora_client::AsyncClient::<SyncSleeper>::from_client(
        server.url(),
        reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .unwrap(),
    );
    assert_eq!(
        opaque
            .for_funding_bodies()
            .get_tx_info(&tx.compute_txid())
            .await
            .unwrap()
            .unwrap()
            .to_tx(),
        tx
    );
    request.assert_async().await;
}

#[tokio::test]
async fn unknown_script_negative_proof_requires_complete_fresh_statistics() {
    use crate::builder::{SyncRequestType, SyncSleeper};
    use bitcoin::hashes::sha256;
    use serde_json::json;
    let zero = json!({"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,
        "spent_txo_count":0,"spent_txo_sum":0});
    let active = json!({"tx_count":1,"funded_txo_count":1,"funded_txo_sum":50000,
        "spent_txo_count":0,"spent_txo_sum":0});
    let inconsistent = json!({"tx_count":0,"funded_txo_count":1,"funded_txo_sum":50000,
        "spent_txo_count":0,"spent_txo_sum":0});
    // Valid negative evidence, spent-only/confirmed and mempool evidence,
    // contradictory counters, missing fields and transport failure.
    for (chain, mempool, status, output_status, reads, valid) in [
        (zero.clone(), zero.clone(), 200, 200, 0, true),
        (active.clone(), zero.clone(), 200, 200, 1, true),
        (active.clone(), zero.clone(), 200, 503, 1, false),
        (zero.clone(), active, 200, 200, 1, true),
        (inconsistent, zero.clone(), 200, 200, 0, false),
        (json!({"tx_count":0}), zero.clone(), 200, 200, 0, false),
        (zero.clone(), zero, 503, 200, 0, false),
    ] {
        let script = wallet().peek_taproot_address(0).script_pubkey();
        let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let tip = server
            .mock("GET", "/blocks/tip/hash")
            .with_body("07".repeat(32))
            .expect(if valid { 2 } else { 1 })
            .create_async()
            .await;
        let stats = server
            .mock("GET", path.as_str())
            .match_header("cache-control", "no-cache, no-store")
            .with_status(status)
            .with_body(json!({"chain_stats":chain,"mempool_stats":mempool}).to_string())
            .expect(1)
            .create_async()
            .await;
        let utxos = server
            .mock("GET", format!("{path}/utxo").as_str())
            .with_status(output_status)
            .with_body("[]")
            .expect(reads)
            .create_async()
            .await;
        let client = esplora_client::Builder::new(&server.url())
            .max_retries(0)
            .build_async_with_sleeper::<SyncSleeper>()
            .unwrap();
        let request = bdk_chain::spk_client::SyncRequest::builder_at(1000)
            .spks_with_indexes([((KeychainKind::External, 0), script)])
            .build();
        let result = crate::current_state::fetch_esplora(
            &client,
            SyncRequestType::Incremental(request),
            5,
            1,
        )
        .await;
        assert_eq!(result.is_ok(), valid);
        if let Ok(result) = result {
            assert!(result.outputs.is_empty());
            assert_eq!(result.active_scripts.len(), reads);
        }
        for mock in [tip, stats, utxos] {
            mock.assert_async().await;
        }
    }
}

#[tokio::test]
async fn full_scan_bounds_final_batch_but_preserves_activity_boundary_and_revealed_coverage() {
    use crate::builder::{SyncRequestType, SyncSleeper};
    use bitcoin::hashes::sha256;
    use serde_json::json;
    // Exact trailing gap, activity on the final required index, multiple resets,
    // a gap smaller/nondivisible than concurrency, and a revealed inactive frontier.
    for (stop_gap, concurrency, active, revealed, expected) in [
        (20, 5, vec![0], None, 21),
        (20, 5, vec![0, 20], None, 41),
        (7, 5, vec![], None, 7),
        (7, 5, vec![0, 7], None, 15),
        (3, 8, vec![0, 3, 6], None, 10),
        (5, 5, vec![], Some(12), 18),
        (5, 5, vec![12], Some(12), 18),
    ] {
        let wallet = wallet();
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let tip = server
            .mock("GET", "/blocks/tip/hash")
            .with_body("07".repeat(32))
            .expect(2)
            .create_async()
            .await;
        let mut mocks = vec![tip];
        let scripts: Vec<_> = (0..60)
            .map(|index| (index, wallet.peek_taproot_address(index).script_pubkey()))
            .collect();
        for (index, script) in &scripts {
            let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
            let positive = active.contains(index);
            let zero = json!({"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,
                "spent_txo_count":0,"spent_txo_sum":0});
            let spent_only = json!({"tx_count":2,"funded_txo_count":1,"funded_txo_sum":1000,
                "spent_txo_count":1,"spent_txo_sum":1000});
            mocks.push(
                server
                    .mock("GET", path.as_str())
                    .with_body(
                        json!({
                            "chain_stats": if positive { spent_only } else { zero.clone() },
                            "mempool_stats":zero
                        })
                        .to_string(),
                    )
                    .expect(usize::from(*index < expected))
                    .create_async()
                    .await,
            );
            mocks.push(
                server
                    .mock("GET", format!("{path}/utxo").as_str())
                    .with_body("[]")
                    .expect(usize::from(*index < expected && positive))
                    .create_async()
                    .await,
            );
        }
        let mut request = bdk_chain::spk_client::FullScanRequest::builder_at(1000)
            .spks_for_keychain(KeychainKind::External, scripts);
        if let Some(index) = revealed {
            request = request.last_revealed_for_keychain(KeychainKind::External, index);
        }
        let client = esplora_client::Builder::new(&server.url())
            .max_retries(0)
            .build_async_with_sleeper::<SyncSleeper>()
            .unwrap();
        let result = crate::current_state::fetch_esplora(
            &client,
            SyncRequestType::Full(request.build()),
            stop_gap,
            concurrency,
        )
        .await
        .unwrap();
        assert!(result.outputs.is_empty());
        assert_eq!(result.active_scripts.len(), active.len());
        assert_eq!(
            result
                .update
                .last_active_indices
                .get(&KeychainKind::External)
                .copied(),
            active.last().copied()
        );
        for mock in mocks {
            mock.assert_async().await;
        }
    }
}

#[tokio::test]
async fn outspend_batches_bound_chunks_and_do_not_reuse_mutable_evidence_across_refreshes() {
    use crate::builder::{SyncRequestType, SyncSleeper};
    use crate::current_state::funding::BATCH_IDS;
    use bitcoin::hashes::sha256;
    use serde_json::json;
    let count = BATCH_IDS + 1;
    let mut wallet = wallet();
    let mut transactions = (0..count)
        .map(|index| {
            let mut tx = funding(&wallet);
            tx.input[0].previous_output.txid =
                bitcoin::Txid::from_byte_array([(index + 1) as u8; 32]);
            tx
        })
        .collect::<Vec<_>>();
    transactions.sort_by_key(Transaction::compute_txid);
    let script = transactions[0].output[0].script_pubkey.clone();
    let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
    let mut mocks = vec![
        server.mock("GET", "/blocks/tip/hash").with_body("07".repeat(32)).expect(4).create_async().await,
        server.mock("GET", path.as_str()).with_body(json!({
            "chain_stats":{
                "tx_count": count,
                "funded_txo_count": count * 2,
                "funded_txo_sum": count * 950_000,
                "spent_txo_count": count,
                "spent_txo_sum": count * 900_000
            },
            "mempool_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}
        }).to_string()).expect(2).create_async().await,
        server.mock("GET", format!("{path}/utxo").as_str()).with_body(json!(transactions.iter().map(|tx|
            json!({"txid":tx.compute_txid(),"vout":0,"value":50000,"status":{"confirmed":false}})
        ).collect::<Vec<_>>()).to_string()).expect(2).create_async().await,
        server.mock("GET", mockito::Matcher::Regex("^/tx/[^/]+/outspend/.*$".into())).expect(0).create_async().await,
    ];
    for tx in &transactions {
        mocks.push(server.mock("GET", format!("/tx/{}", tx.compute_txid()).as_str()).with_body(json!({
            "txid":tx.compute_txid(),"version":2,"locktime":0,
            "vin":[{"txid":tx.input[0].previous_output.txid,"vout":0,"prevout":{"scriptpubkey":"","value":951_000},
                "scriptsig":"","sequence":tx.input[0].sequence.to_consensus_u32(),"is_coinbase":false}],
            "vout":tx.output.iter().map(|out|json!({"scriptpubkey":out.script_pubkey.to_hex_string(),"value":out.value.to_sat()})).collect::<Vec<_>>(),
            "size":tx.total_size(),"weight":tx.weight().to_wu(),"fee":1000,"status":{"confirmed":false}
        }).to_string()).expect(2).create_async().await);
    }
    for group in transactions.chunks(crate::current_state::funding::BATCH_IDS) {
        let ids = group
            .iter()
            .map(|tx| tx.compute_txid().to_string())
            .collect::<Vec<_>>()
            .join(",");
        mocks.push(
            server
                .mock("GET", "/txs/outspends")
                .match_query(mockito::Matcher::UrlEncoded("txids".into(), ids))
                .match_header("cache-control", "no-cache, no-store")
                .with_body(
                    json!(group
                        .iter()
                        .map(|_| json!([{"spent":false},{"spent":false}]))
                        .collect::<Vec<_>>())
                    .to_string(),
                )
                .expect(2)
                .create_async()
                .await,
        );
    }
    let client = esplora_client::Builder::new(&server.url())
        .max_retries(6)
        .build_async_with_sleeper::<SyncSleeper>()
        .unwrap();
    for _ in 0..2 {
        let request = bdk_chain::spk_client::SyncRequest::builder_at(1000)
            .spks_with_indexes([((KeychainKind::External, 0), script.clone())])
            .build();
        let result = crate::current_state::fetch_esplora_with_policy(
            &client,
            SyncRequestType::Incremental(request),
            &BTreeSet::new(),
            5,
            5,
            true,
        )
        .await
        .unwrap();
        assert_eq!(result.outputs.len(), count);
        wallet.apply_current_state(result, None).unwrap();
        assert_eq!(
            wallet.get_raw_balance().total().to_sat(),
            (count as u64) * 50_000
        );
        assert!(!wallet.asset_state_is_current());
    }
    for mock in mocks {
        mock.assert_async().await;
    }
    // Invalid requests make no network dispatch, even with the generic client's
    // default retry allowance. No malformed "capability probe" is sent.
    let id = transactions[0].compute_txid();
    let distinct_over_cap: Vec<_> = transactions.iter().map(Transaction::compute_txid).collect();
    assert_eq!(distinct_over_cap.len(), BATCH_IDS + 1);
    assert!(client.get_outspends_batch(&[]).await.is_err());
    assert!(client.get_outspends_batch(&[id, id]).await.is_err());
    assert!(client
        .get_outspends_batch(&distinct_over_cap)
        .await
        .is_err());
}

#[tokio::test]
async fn full_scan_shares_window_across_keychains_with_exact_coverage() {
    use crate::builder::{SyncRequestType, SyncSleeper};
    use bitcoin::hashes::sha256;
    use serde_json::json;
    // Receive and change share one bounded window; each keeps its own exact
    // trailing gap, activity resets and revealed frontier. No surplus reads.
    for (
        stop_gap,
        concurrency,
        external_active,
        internal_active,
        internal_revealed,
        external_expected,
        internal_expected,
    ) in [
        (20, 5, vec![0u32], vec![], None, 21u32, 20u32),
        (5, 5, vec![0, 5], vec![2], Some(9), 11, 15),
        (3, 8, vec![], vec![0, 3, 6], None, 3, 10),
    ] {
        let wallet = wallet();
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let tip = server
            .mock("GET", "/blocks/tip/hash")
            .with_body("07".repeat(32))
            .expect(2)
            .create_async()
            .await;
        let mut mocks = vec![tip];
        let mut request = bdk_chain::spk_client::FullScanRequest::builder_at(1000);
        for (keychain, offset, active, expected) in [
            (
                KeychainKind::External,
                0u32,
                &external_active,
                external_expected,
            ),
            (
                KeychainKind::Internal,
                100,
                &internal_active,
                internal_expected,
            ),
        ] {
            let scripts: Vec<_> = (0..40u32)
                .map(|index| {
                    (
                        index,
                        wallet.peek_taproot_address(offset + index).script_pubkey(),
                    )
                })
                .collect();
            for (index, script) in &scripts {
                let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
                let positive = active.contains(index);
                let zero = json!({"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,
                    "spent_txo_count":0,"spent_txo_sum":0});
                let spent_only = json!({"tx_count":2,"funded_txo_count":1,"funded_txo_sum":1000,
                    "spent_txo_count":1,"spent_txo_sum":1000});
                mocks.push(
                    server
                        .mock("GET", path.as_str())
                        .with_body(
                            json!({
                                "chain_stats": if positive { spent_only } else { zero.clone() },
                                "mempool_stats":zero
                            })
                            .to_string(),
                        )
                        .expect(usize::from(*index < expected))
                        .create_async()
                        .await,
                );
                mocks.push(
                    server
                        .mock("GET", format!("{path}/utxo").as_str())
                        .with_body("[]")
                        .expect(usize::from(*index < expected && positive))
                        .create_async()
                        .await,
                );
            }
            request = request.spks_for_keychain(keychain, scripts);
        }
        if let Some(index) = internal_revealed {
            request = request.last_revealed_for_keychain(KeychainKind::Internal, index);
        }
        let client = esplora_client::Builder::new(&server.url())
            .max_retries(0)
            .build_async_with_sleeper::<SyncSleeper>()
            .unwrap();
        let result = crate::current_state::fetch_esplora(
            &client,
            SyncRequestType::Full(request.build()),
            stop_gap,
            concurrency,
        )
        .await
        .unwrap();
        assert!(result.outputs.is_empty());
        assert_eq!(
            result.active_scripts.len(),
            external_active.len() + internal_active.len()
        );
        let last = &result.update.last_active_indices;
        assert_eq!(
            last.get(&KeychainKind::External).copied(),
            external_active.last().copied()
        );
        assert_eq!(
            last.get(&KeychainKind::Internal).copied(),
            internal_active.last().copied()
        );
        for mock in mocks {
            mock.assert_async().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_scan_replenishes_window_without_waiting_for_a_slow_read() {
    use crate::builder::{SyncRequestType, SyncSleeper};
    use bitcoin::hashes::sha256;
    use std::{
        collections::HashMap,
        io::{Read, Write},
        net::TcpListener,
        sync::{Arc, Condvar, Mutex},
        time::{Duration, Instant},
    };
    let wallet = wallet();
    let scripts: Vec<_> = (0..40u32)
        .map(|index| (index, wallet.peek_taproot_address(index).script_pubkey()))
        .collect();
    let paths: HashMap<String, u32> = scripts
        .iter()
        .map(|(index, script)| {
            (
                format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes())),
                *index,
            )
        })
        .collect();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    // (requested indices, reads currently held by the server, peak held)
    let state = Arc::new((
        Mutex::new((Vec::<u32>::new(), 0usize, 0usize)),
        Condvar::new(),
    ));
    let shared = state.clone();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut handlers = Vec::new();
        // Two tip reads plus exactly the 20 required script reads.
        while handlers.len() < 22 && Instant::now() < deadline {
            let Ok((mut socket, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            socket.set_nonblocking(false).unwrap();
            let shared = shared.clone();
            let paths = paths.clone();
            handlers.push(std::thread::spawn(move || {
                socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut bytes = Vec::new(); let mut byte = [0u8; 1];
                while !bytes.ends_with(b"\r\n\r\n") { socket.read_exact(&mut byte).unwrap(); bytes.push(byte[0]); }
                let request = String::from_utf8(bytes).unwrap();
                let path = request.split_whitespace().nth(1).unwrap().split('?').next().unwrap().to_string();
                let response = if path == "/blocks/tip/hash" {
                    Some("07".repeat(32))
                } else {
                    let index = paths[&path];
                    let (lock, wake) = &*shared;
                    let mut guard = lock.lock().unwrap();
                    guard.0.push(index);
                    guard.1 += 1;
                    guard.2 = guard.2.max(guard.1);
                    wake.notify_all();
                    if index == 0 {
                        // Hold the first read until the sixth address is requested.
                        // A whole-batch barrier of five could never get there.
                        guard = wake.wait_timeout_while(guard, Duration::from_secs(3), |held| !held.0.contains(&5)).unwrap().0;
                    }
                    let released = index != 0 || guard.0.contains(&5);
                    guard.1 -= 1;
                    drop(guard);
                    let zero = r#"{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}"#;
                    released.then(|| format!(r#"{{"chain_stats":{zero},"mempool_stats":{zero}}}"#))
                };
                match response {
                    Some(body) => socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).as_bytes()).unwrap(),
                    None => socket.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap(),
                }
            }));
        }
        for handler in handlers {
            handler.join().unwrap();
        }
    });
    let request = bdk_chain::spk_client::FullScanRequest::builder_at(1000)
        .spks_for_keychain(KeychainKind::External, scripts)
        .build();
    let client = esplora_client::Builder::new(&url)
        .max_retries(0)
        .build_async_with_sleeper::<SyncSleeper>()
        .unwrap();
    let result =
        crate::current_state::fetch_esplora(&client, SyncRequestType::Full(request), 20, 5).await;
    server.join().unwrap();
    let result = result.unwrap();
    assert!(result.active_scripts.is_empty());
    let (requested, _, peak) = state.0.lock().unwrap().clone();
    let mut requested = requested;
    requested.sort_unstable();
    assert_eq!(requested, (0..20).collect::<Vec<_>>());
    assert!(peak <= 5, "window exceeded its bound: {peak}");
}

fn full_scan_lengths(request: crate::builder::SyncRequestType) -> Vec<(KeychainKind, usize)> {
    match request {
        crate::builder::SyncRequestType::Full(mut request) => request
            .keychains()
            .into_iter()
            .map(|keychain| (keychain, request.iter_spks(keychain).take(50).count()))
            .collect(),
        crate::builder::SyncRequestType::Incremental(_) => panic!("expected a full scan"),
    }
}

#[test]
fn primary_address_scope_limits_initial_full_scans_to_child_zero_and_revealed() {
    use crate::builder::{AddressScheme, DerivationMode};
    let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
        .with_scheme(AddressScheme::Dual)
        .build()
        .unwrap();
    let gap = vec![(KeychainKind::External, 50), (KeychainKind::Internal, 50)];
    let primary = vec![(KeychainKind::External, 1), (KeychainKind::Internal, 1)];
    // Default remains the unbounded gap walk.
    assert_eq!(
        full_scan_lengths(wallet.prepare_requests(false).taproot),
        gap
    );

    wallet.set_primary_address_scope(true);
    let request = wallet.prepare_requests(false);
    assert_eq!(full_scan_lengths(request.taproot), primary);
    assert_eq!(
        full_scan_lengths(request.payment.expect("dual payment role")),
        primary
    );
    // An explicit rescan still walks the full unused gap.
    assert_eq!(
        full_scan_lengths(wallet.prepare_requests(true).taproot),
        gap
    );
    // Children this wallet revealed are always covered.
    for _ in 0..3 {
        wallet.next_taproot_address().unwrap();
    }
    // Index zero is revealed at build, so three more reveal children 0..=3.
    assert_eq!(
        full_scan_lengths(wallet.prepare_requests(false).taproot),
        vec![(KeychainKind::External, 4), (KeychainKind::Internal, 1)]
    );

    // Index-mode descriptors already have one child; the scope does not alter them.
    let indexed = || {
        WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
            .with_derivation_mode(DerivationMode::Index)
            .with_account_index(2)
            .build()
            .unwrap()
    };
    let mut scoped = indexed();
    scoped.set_primary_address_scope(true);
    assert_eq!(
        full_scan_lengths(scoped.prepare_requests(false).taproot),
        full_scan_lengths(indexed().prepare_requests(false).taproot)
    );
}

#[tokio::test]
async fn primary_address_scope_scan_reads_only_child_zero_of_each_branch() {
    use crate::builder::{AddressScheme, SyncRequestType, SyncSleeper};
    use bitcoin::hashes::sha256;
    use serde_json::json;
    let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
        .with_scheme(AddressScheme::Dual)
        .build()
        .unwrap();
    wallet.set_primary_address_scope(true);
    let request = wallet.prepare_requests(false);
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let zero = json!({"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0});
    let mut mocks = vec![
        server
            .mock("GET", "/blocks/tip/hash")
            .with_body("07".repeat(32))
            .expect(4)
            .create_async()
            .await,
    ];
    let client = esplora_client::Builder::new(&server.url())
        .max_retries(0)
        .build_async_with_sleeper::<SyncSleeper>()
        .unwrap();
    let mut reads = 0;
    for role in [Some(request.taproot), request.payment] {
        let Some(SyncRequestType::Full(mut role)) = role else {
            panic!("expected a full scan")
        };
        // The same finite lists, without the chain-tip block reads of BDK's funding sync.
        let mut scan = bdk_chain::spk_client::FullScanRequest::builder_at(1000);
        for keychain in role.keychains() {
            let spks: Vec<_> = role.iter_spks(keychain).collect();
            for (_, script) in &spks {
                reads += 1;
                mocks.push(
                    server
                        .mock(
                            "GET",
                            format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()))
                                .as_str(),
                        )
                        .with_body(json!({"chain_stats": zero, "mempool_stats": zero}).to_string())
                        .expect(1)
                        .create_async()
                        .await,
                );
            }
            scan = scan.spks_for_keychain(keychain, spks);
        }
        // Even with a 20-address gap configured, the finite lists end the scan.
        crate::current_state::fetch_esplora(&client, SyncRequestType::Full(scan.build()), 20, 5)
            .await
            .unwrap();
    }
    assert_eq!(reads, 4);
    for mock in mocks {
        mock.assert_async().await;
    }
}

// Exercise the transport policy against the same independently constructed
// funding outputs. Larger collections must not silently lose the batch path.
#[tokio::test]
async fn large_funding_collections_batch_with_identical_legacy_state() {
    for count in [64, 65, 300] {
        let batched = funding_collection(count, true).await;
        let legacy = funding_collection(count, false).await;
        assert_eq!(batched.outputs, legacy.outputs);
        assert_eq!(batched.active_scripts, legacy.active_scripts);
        let mut batch_wallet = wallet();
        batch_wallet.apply_current_state(batched, None).unwrap();
        let mut legacy_wallet = wallet();
        legacy_wallet.apply_current_state(legacy, None).unwrap();
        assert_eq!(
            batch_wallet
                .list_utxos()
                .iter()
                .map(|u| serde_json::to_string(u).unwrap())
                .collect::<BTreeSet<_>>(),
            legacy_wallet
                .list_utxos()
                .iter()
                .map(|u| serde_json::to_string(u).unwrap())
                .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            batch_wallet.get_raw_balance(),
            legacy_wallet.get_raw_balance()
        );
        assert_eq!(
            batch_wallet.get_raw_balance().total().to_sat(),
            count as u64 * 50_000
        );
        assert!(!batch_wallet.asset_state_is_current());
    }
}

async fn funding_collection(count: usize, batch_enabled: bool) -> CurrentStateUpdate {
    use crate::builder::{SyncRequestType, SyncSleeper};
    use bitcoin::hashes::sha256;
    use serde_json::json;
    let wallet = wallet();
    let mut transactions = (0..count)
        .map(|index| {
            let mut tx = funding(&wallet);
            tx.input[0].previous_output.vout = index as u32;
            tx
        })
        .collect::<Vec<_>>();
    transactions.sort_by_key(Transaction::compute_txid);
    let script = transactions[0].output[0].script_pubkey.clone();
    let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
    let use_batch = batch_enabled;
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let mut mocks = vec![
        server.mock("GET", "/blocks/tip/hash").with_body("07".repeat(32)).expect(2).create_async().await,
        server.mock("GET", path.as_str()).with_body(json!({
            "chain_stats":{"tx_count":count,"funded_txo_count":count * 2,"funded_txo_sum":count * 950_000,
                "spent_txo_count":count,"spent_txo_sum":count * 900_000},
            "mempool_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}
        }).to_string()).expect(1).create_async().await,
        server.mock("GET", format!("{path}/utxo").as_str()).with_body(json!(transactions.iter().map(|tx|
            json!({"txid":tx.compute_txid(),"vout":0,"value":50000,"status":{"confirmed":false}})
        ).collect::<Vec<_>>()).to_string()).expect(1).create_async().await,
        server.mock("GET", mockito::Matcher::Regex("/scripthash/.*/txs.*".into())).expect(0).create_async().await,
    ];
    for tx in &transactions {
        mocks.push(server.mock("GET", format!("/tx/{}", tx.compute_txid()).as_str()).with_body(json!({
            "txid":tx.compute_txid(),"version":2,"locktime":0,
            "vin":[{"txid":tx.input[0].previous_output.txid,"vout":tx.input[0].previous_output.vout,
                "prevout":{"scriptpubkey":"","value":951_000},"scriptsig":"",
                "sequence":tx.input[0].sequence.to_consensus_u32(),"is_coinbase":false}],
            "vout":tx.output.iter().map(|out|json!({"scriptpubkey":out.script_pubkey.to_hex_string(),"value":out.value.to_sat()})).collect::<Vec<_>>(),
            "size":tx.total_size(),"weight":tx.weight().to_wu(),"fee":1000,"status":{"confirmed":false}
        }).to_string()).expect(1).create_async().await);
        mocks.push(
            server
                .mock(
                    "GET",
                    format!("/tx/{}/outspend/0", tx.compute_txid()).as_str(),
                )
                .with_body(r#"{"spent":false}"#)
                .expect(usize::from(!use_batch))
                .create_async()
                .await,
        );
    }
    for group in transactions.chunks(crate::current_state::funding::BATCH_IDS) {
        let ids = group
            .iter()
            .map(|tx| tx.compute_txid().to_string())
            .collect::<Vec<_>>()
            .join(",");
        mocks.push(
            server
                .mock("GET", "/txs/outspends")
                .match_query(mockito::Matcher::UrlEncoded("txids".into(), ids))
                .with_body(
                    json!(group
                        .iter()
                        .map(|_| json!([{"spent":false},{"spent":false}]))
                        .collect::<Vec<_>>())
                    .to_string(),
                )
                .expect(usize::from(use_batch))
                .create_async()
                .await,
        );
    }
    let client = esplora_client::Builder::new(&server.url())
        .max_retries(0)
        .build_async_with_sleeper::<SyncSleeper>()
        .unwrap();
    let request = bdk_chain::spk_client::SyncRequest::builder_at(1000)
        .spks_with_indexes([((KeychainKind::External, 0), script)])
        .build();
    let result = crate::current_state::fetch_esplora_with_policy(
        &client,
        SyncRequestType::Incremental(request),
        &BTreeSet::new(),
        5,
        5,
        batch_enabled,
    )
    .await
    .unwrap();
    for mock in mocks {
        mock.assert_async().await;
    }
    result
}

#[tokio::test]
async fn funding_collection_beyond_old_snapshot_limit_reads_each_transaction_once() {
    let result = funding_collection(513, true).await;
    assert_eq!(result.outputs.len(), 513);
    assert_eq!(result.update.tx_update.txs.len(), 513);
    assert_eq!(result.update.tx_update.seen_ats.len(), 513);
    let mut wallet = wallet();
    wallet.apply_current_state(result, None).unwrap();
    assert_eq!(wallet.get_raw_balance().total().to_sat(), 513 * 50_000);
    assert!(!wallet.asset_state_is_current());
}

#[tokio::test]
async fn streaming_never_hides_invalid_transaction_evidence() {
    use crate::builder::SyncSleeper;
    use crate::current_state::funding;
    use serde_json::json;
    let tx = funding(&wallet());
    let id = tx.compute_txid();
    for corrupt_identity in [false, true] {
        let mut expected = tx.output[0].clone();
        if !corrupt_identity {
            expected.value = Amount::from_sat(50_001);
        }
        let outputs = BTreeMap::from([(OutPoint::new(id, 0), expected)]);
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let funding = server.mock("GET", format!("/tx/{id}").as_str()).with_body(json!({
            "txid":id,"version":if corrupt_identity {3} else {2},"locktime":0,
            "vin":[{"txid":tx.input[0].previous_output.txid,"vout":0,
                "prevout":{"scriptpubkey":"","value":951_000},"scriptsig":"",
                "sequence":tx.input[0].sequence.to_consensus_u32(),"is_coinbase":false}],
            "vout":tx.output.iter().map(|out|json!({"scriptpubkey":out.script_pubkey.to_hex_string(),"value":out.value.to_sat()})).collect::<Vec<_>>(),
            "size":tx.total_size(),"weight":tx.weight().to_wu(),"fee":1000,"status":{"confirmed":false}
        }).to_string()).expect(1).create_async().await;
        let no_replay = server
            .mock("GET", mockito::Matcher::Regex("outspend".into()))
            .expect(0)
            .create_async()
            .await;
        let client = esplora_client::Builder::new(&server.url())
            .max_retries(0)
            .build_async_with_sleeper::<SyncSleeper>()
            .unwrap();
        let error = funding::read(
            Default::default(),
            true,
            &client,
            &outputs,
            &std::collections::HashMap::new(),
            1,
            1000,
        )
        .await
        .unwrap_err();
        let expected_error = if corrupt_identity {
            "funding transaction identity mismatch"
        } else {
            "funding output mismatch"
        };
        assert!(error.to_string().contains(expected_error), "{error}");
        funding.assert_async().await;
        no_replay.assert_async().await;
    }
}

#[test]
fn from_complete_read_validates_2000_outputs_linearly() {
    let w = wallet();
    let script = w
        .vault_wallet
        .peek_address(KeychainKind::External, 0)
        .script_pubkey();
    let mut tx_update = bdk_chain::TxUpdate::default();
    let mut outputs = BTreeMap::new();
    for i in 0u32..2_000 {
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(i),
            input: vec![TxIn {
                previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([1; 32]), i),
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
    }
    let update = bdk_wallet::Update {
        tx_update,
        ..Default::default()
    };
    let active_scripts = BTreeSet::from([script.clone()]);
    let built =
        CurrentStateUpdate::from_complete_read(update, outputs.clone(), active_scripts.clone())
            .unwrap();
    assert_eq!(built.outputs.len(), 2_000);

    // Verify missing funding transaction is rejected.
    let err = CurrentStateUpdate::from_complete_read(
        bdk_wallet::Update::default(),
        outputs.clone(),
        active_scripts.clone(),
    )
    .err()
    .unwrap();
    assert!(
        err.contains("Missing current-output funding transaction"),
        "{err}"
    );

    // Verify mismatched output value is rejected.
    let mut mismatched = outputs;
    let first_op = *mismatched.keys().next().unwrap();
    let mut single_tx_update = bdk_chain::TxUpdate::default();
    single_tx_update.txs = built.update.tx_update.txs;
    mismatched.get_mut(&first_op).unwrap().value = Amount::from_sat(1);
    let err = CurrentStateUpdate::from_complete_read(
        bdk_wallet::Update {
            tx_update: single_tx_update,
            ..Default::default()
        },
        mismatched,
        active_scripts,
    )
    .err()
    .unwrap();
    assert!(
        err.contains("Current-output funding transaction mismatch"),
        "{err}"
    );
}

#[tokio::test]
async fn bounded_scripthash_chain_prefetch_batches_eligible_and_skips_deep_history() {
    use crate::builder::SyncRequestType;
    use bitcoin::hashes::sha256;
    use serde_json::json;

    let wallet = wallet();
    let txs: Vec<Transaction> = (0..30u32)
        .map(|i| {
            let mut tx = funding(&wallet);
            tx.input[0].previous_output.vout = i;
            tx
        })
        .collect();
    let script = txs[0].output[0].script_pubkey.clone();
    let sh = sha256::Hash::hash(script.as_bytes()).to_string();
    let path = format!("/scripthash/{sh}");
    let block_hash = "07".repeat(32);
    let tx_json = |tx: &Transaction, corrupt_version: bool| {
        json!({
            "txid": tx.compute_txid(),
            "version": if corrupt_version { 3 } else { 2 },
            "locktime": 0,
            "vin": [{
                "txid": tx.input[0].previous_output.txid,
                "vout": tx.input[0].previous_output.vout,
                "prevout": {"scriptpubkey": "", "value": 951_000},
                "scriptsig": "",
                "sequence": tx.input[0].sequence.to_consensus_u32(),
                "is_coinbase": false
            }],
            "vout": tx.output.iter().map(|out| json!({
                "scriptpubkey": out.script_pubkey.to_hex_string(),
                "value": out.value.to_sat()
            })).collect::<Vec<_>>(),
            "size": tx.total_size(),
            "weight": tx.weight().to_wu(),
            "fee": 1000,
            "status": {"confirmed": true, "block_height": 200, "block_hash": block_hash, "block_time": 1000}
        })
    };
    let utxos_json = json!(txs
        .iter()
        .map(|tx| json!({
            "txid": tx.compute_txid(),
            "vout": 0,
            "value": 50_000,
            "status": {"confirmed": true, "block_height": 200, "block_hash": block_hash, "block_time": 1000}
        }))
        .collect::<Vec<_>>())
    .to_string();
    let blocks_json = json!([{
        "height": 200, "id": block_hash, "version": 1, "timestamp": 1000,
        "tx_count": 30, "size": 100, "weight": 400, "merkle_root": "00".repeat(32),
        "mediantime": 990, "nonce": 0, "bits": 0, "difficulty": 1.0
    }])
    .to_string();
    let genesis_hash = bitcoin::constants::genesis_block(Network::Regtest)
        .block_hash()
        .to_string();

    // Case 1: Eligible (30 confirmed UTXOs, tx_count=30 <= 30*8) -> 2 /txs/chain pages, 0 GET /tx/{id}.
    {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
        let tip = server
            .mock("GET", "/blocks/tip/hash")
            .with_body(&block_hash)
            .expect(2)
            .create_async()
            .await;
        let blocks = server
            .mock("GET", "/blocks")
            .with_body(&blocks_json)
            .expect(1)
            .create_async()
            .await;
        let gen = server
            .mock("GET", "/block-height/0")
            .with_body(&genesis_hash)
            .expect(1)
            .create_async()
            .await;
        let stats = server.mock("GET", path.as_str()).with_body(json!({
            "chain_stats": {"tx_count": 30, "funded_txo_count": 60, "funded_txo_sum": 28_500_000, "spent_txo_count": 30, "spent_txo_sum": 27_000_000},
            "mempool_stats": {"tx_count": 0, "funded_txo_count": 0, "funded_txo_sum": 0, "spent_txo_count": 0, "spent_txo_sum": 0}
        }).to_string()).expect(2).create_async().await;
        let utxos = server
            .mock("GET", format!("{path}/utxo").as_str())
            .with_body(&utxos_json)
            .expect(1)
            .create_async()
            .await;
        let page1 = server
            .mock("GET", format!("{path}/txs/chain").as_str())
            .with_body(
                json!(txs[..25]
                    .iter()
                    .map(|t| tx_json(t, false))
                    .collect::<Vec<_>>())
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;
        let page2 = server
            .mock(
                "GET",
                format!("{path}/txs/chain/{}", txs[24].compute_txid()).as_str(),
            )
            .with_body(
                json!(txs[25..]
                    .iter()
                    .map(|t| tx_json(t, false))
                    .collect::<Vec<_>>())
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;
        let no_single_tx = server
            .mock("GET", mockito::Matcher::Regex("^/tx/[0-9a-f]{64}$".into()))
            .expect(0)
            .create_async()
            .await;
        let outspends = server
            .mock("GET", "/txs/outspends")
            .match_query(mockito::Matcher::Any)
            .with_body(json!(vec![json!([{"spent":false},{"spent":false}]); 30]).to_string())
            .expect(1)
            .create_async()
            .await;

        let client = crate::builder::configured_esplora_client(&server.url()).unwrap();
        let req = bdk_chain::spk_client::SyncRequest::builder_at(1000)
            .chain_tip(wallet.vault_wallet.latest_checkpoint())
            .spks_with_indexes([((KeychainKind::External, 0), script.clone())])
            .build();
        let result = crate::current_state::fetch_esplora_with_policy(
            &client,
            SyncRequestType::Incremental(req),
            &BTreeSet::new(),
            5,
            5,
            true,
        )
        .await
        .unwrap();
        assert_eq!(result.outputs.len(), 30);
        assert_eq!(result.update.tx_update.txs.len(), 30);
        for m in [
            tip,
            blocks,
            gen,
            stats,
            utxos,
            page1,
            page2,
            no_single_tx,
            outspends,
        ] {
            m.assert_async().await;
        }
    }

    // Case 2: Deep spent history (tx_count=10_000 > 30*8) -> 0 /txs/chain calls, uses GET /tx/{id}.
    {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
        let tip = server
            .mock("GET", "/blocks/tip/hash")
            .with_body(&block_hash)
            .expect(2)
            .create_async()
            .await;
        let blocks = server
            .mock("GET", "/blocks")
            .with_body(&blocks_json)
            .expect(1)
            .create_async()
            .await;
        let gen = server
            .mock("GET", "/block-height/0")
            .with_body(&genesis_hash)
            .expect(1)
            .create_async()
            .await;
        let stats = server.mock("GET", path.as_str()).with_body(json!({
            "chain_stats": {"tx_count": 10_000, "funded_txo_count": 20_000, "funded_txo_sum": 9_500_000_000u64, "spent_txo_count": 19_970, "spent_txo_sum": 9_498_500_000u64},
            "mempool_stats": {"tx_count": 0, "funded_txo_count": 0, "funded_txo_sum": 0, "spent_txo_count": 0, "spent_txo_sum": 0}
        }).to_string()).expect(2).create_async().await;
        let utxos = server
            .mock("GET", format!("{path}/utxo").as_str())
            .with_body(&utxos_json)
            .expect(1)
            .create_async()
            .await;
        let no_history = server
            .mock(
                "GET",
                mockito::Matcher::Regex("/scripthash/.*/txs.*".into()),
            )
            .expect(0)
            .create_async()
            .await;
        let mut tx_mocks = Vec::new();
        for tx in &txs {
            tx_mocks.push(
                server
                    .mock("GET", format!("/tx/{}", tx.compute_txid()).as_str())
                    .with_body(tx_json(tx, false).to_string())
                    .expect(1)
                    .create_async()
                    .await,
            );
        }
        let outspends = server
            .mock("GET", "/txs/outspends")
            .match_query(mockito::Matcher::Any)
            .with_body(json!(vec![json!([{"spent":false},{"spent":false}]); 30]).to_string())
            .expect(1)
            .create_async()
            .await;

        let client = crate::builder::configured_esplora_client(&server.url()).unwrap();
        let req = bdk_chain::spk_client::SyncRequest::builder_at(1000)
            .chain_tip(wallet.vault_wallet.latest_checkpoint())
            .spks_with_indexes([((KeychainKind::External, 0), script.clone())])
            .build();
        let result = crate::current_state::fetch_esplora_with_policy(
            &client,
            SyncRequestType::Incremental(req),
            &BTreeSet::new(),
            5,
            5,
            true,
        )
        .await
        .unwrap();
        assert_eq!(result.outputs.len(), 30);
        for m in [tip, blocks, gen, stats, utxos, no_history, outspends] {
            m.assert_async().await;
        }
        for m in tx_mocks {
            m.assert_async().await;
        }
    }

    // Case 3: Tampered transaction bytes inside /txs/chain must fail closed.
    {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
        let _tip = server
            .mock("GET", "/blocks/tip/hash")
            .with_body(&block_hash)
            .create_async()
            .await;
        let _stats = server.mock("GET", path.as_str()).with_body(json!({
            "chain_stats": {"tx_count": 30, "funded_txo_count": 60, "funded_txo_sum": 28_500_000, "spent_txo_count": 30, "spent_txo_sum": 27_000_000},
            "mempool_stats": {"tx_count": 0, "funded_txo_count": 0, "funded_txo_sum": 0, "spent_txo_count": 0, "spent_txo_sum": 0}
        }).to_string()).create_async().await;
        let _utxos = server
            .mock("GET", format!("{path}/utxo").as_str())
            .with_body(&utxos_json)
            .create_async()
            .await;
        let _page1 = server
            .mock("GET", format!("{path}/txs/chain").as_str())
            .with_body(
                json!(txs[..25]
                    .iter()
                    .enumerate()
                    .map(|(i, t)| tx_json(t, i == 0))
                    .collect::<Vec<_>>())
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let client = crate::builder::configured_esplora_client(&server.url()).unwrap();
        let req = bdk_chain::spk_client::SyncRequest::builder_at(1000)
            .chain_tip(wallet.vault_wallet.latest_checkpoint())
            .spks_with_indexes([((KeychainKind::External, 0), script.clone())])
            .build();
        let err = crate::current_state::fetch_esplora_with_policy(
            &client,
            SyncRequestType::Incremental(req),
            &BTreeSet::new(),
            5,
            5,
            true,
        )
        .await
        .err()
        .unwrap();
        assert!(
            err.to_string()
                .contains("funding transaction identity mismatch"),
            "{err}"
        );
    }
}

#[tokio::test]
async fn dual_wallet_esplora_sync_deduplicates_tip_blocks_and_shared_heights() {
    use crate::builder::AddressScheme;
    use bitcoin::hashes::sha256;
    use serde_json::json;

    let mut dual = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([77; 64]))
        .with_scheme(AddressScheme::Dual)
        .build()
        .unwrap();
    dual.set_primary_address_scope(true);
    let tap_spk = dual.peek_taproot_address(0).script_pubkey();
    let pay_spk = dual.peek_payment_address(0).unwrap().script_pubkey();
    let tap_sh = sha256::Hash::hash(tap_spk.as_bytes()).to_string();
    let pay_sh = sha256::Hash::hash(pay_spk.as_bytes()).to_string();

    // Shared height 120 across both Taproot and Payment; Payment also has unique height 121.
    let hash_for = |h: u8| format!("{h:02x}").repeat(32);
    let tip_hash = hash_for(0x20);
    let h120_hash = hash_for(0x10);
    let h121_hash = hash_for(0x11);
    let genesis_hash = bitcoin::constants::genesis_block(Network::Regtest)
        .block_hash()
        .to_string();

    let make_tx = |vout_seed: u32, spk: &bitcoin::ScriptBuf| Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([9; 32]), vout_seed),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: spk.clone(),
        }],
    };
    let tap_tx = make_tx(1, &tap_spk);
    let pay_tx_shared = make_tx(2, &pay_spk);
    let pay_tx_unique = make_tx(3, &pay_spk);

    let body_json = |tx: &Transaction, height: u32, bhash: &str| {
        json!({
            "txid": tx.compute_txid(),
            "version": 2,
            "locktime": 0,
            "vin": [{
                "txid": tx.input[0].previous_output.txid,
                "vout": tx.input[0].previous_output.vout,
                "prevout": {"scriptpubkey": "", "value": 51_000},
                "scriptsig": "",
                "sequence": u32::MAX,
                "is_coinbase": false
            }],
            "vout": [{"scriptpubkey": tx.output[0].script_pubkey.to_hex_string(), "value": 50_000}],
            "size": tx.total_size(),
            "weight": tx.weight().to_wu(),
            "fee": 1000,
            "status": {"confirmed": true, "block_height": height, "block_hash": bhash, "block_time": 1000}
        })
        .to_string()
    };

    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());

    // Key assertions: tip checked 2x (not 4x), /blocks 1x (not 2x), genesis 1x (not 2x),
    // shared height 120 1x (not 2x), payment-only height 121 1x.
    let tip = server
        .mock("GET", "/blocks/tip/hash")
        .with_body(&tip_hash)
        .expect(2)
        .create_async()
        .await;
    let blocks = server
        .mock("GET", "/blocks")
        .with_body(
            json!([{
                "height": 200, "id": tip_hash, "version": 1, "timestamp": 2000,
                "tx_count": 1, "size": 100, "weight": 400, "merkle_root": "00".repeat(32),
                "mediantime": 1990, "nonce": 0, "bits": 0, "difficulty": 1.0
            }])
            .to_string(),
        )
        .expect(1)
        .create_async()
        .await;
    let gen = server
        .mock("GET", "/block-height/0")
        .with_body(&genesis_hash)
        .expect(1)
        .create_async()
        .await;
    let b120 = server
        .mock("GET", "/block-height/120")
        .with_body(&h120_hash)
        .expect(1)
        .create_async()
        .await;
    let b121 = server
        .mock("GET", "/block-height/121")
        .with_body(&h121_hash)
        .expect(1)
        .create_async()
        .await;

    let tap_stats = server.mock("GET", format!("/scripthash/{tap_sh}").as_str()).with_body(json!({
        "chain_stats": {"tx_count": 1, "funded_txo_count": 1, "funded_txo_sum": 50_000, "spent_txo_count": 0, "spent_txo_sum": 0},
        "mempool_stats": {"tx_count": 0, "funded_txo_count": 0, "funded_txo_sum": 0, "spent_txo_count": 0, "spent_txo_sum": 0}
    }).to_string()).expect(2).create_async().await;
    let pay_stats = server.mock("GET", format!("/scripthash/{pay_sh}").as_str()).with_body(json!({
        "chain_stats": {"tx_count": 2, "funded_txo_count": 2, "funded_txo_sum": 100_000, "spent_txo_count": 0, "spent_txo_sum": 0},
        "mempool_stats": {"tx_count": 0, "funded_txo_count": 0, "funded_txo_sum": 0, "spent_txo_count": 0, "spent_txo_sum": 0}
    }).to_string()).expect(2).create_async().await;
    // Empty change scripts return zero stats.
    let _empty_stats = server.mock("GET", mockito::Matcher::Regex("^/scripthash/[0-9a-f]{64}$".into())).with_body(json!({
        "chain_stats": {"tx_count": 0, "funded_txo_count": 0, "funded_txo_sum": 0, "spent_txo_count": 0, "spent_txo_sum": 0},
        "mempool_stats": {"tx_count": 0, "funded_txo_count": 0, "funded_txo_sum": 0, "spent_txo_count": 0, "spent_txo_sum": 0}
    }).to_string()).expect_at_least(1).create_async().await;

    let _tap_utxos = server.mock("GET", format!("/scripthash/{tap_sh}/utxo").as_str()).with_body(json!([{
        "txid": tap_tx.compute_txid(), "vout": 0, "value": 50_000,
        "status": {"confirmed": true, "block_height": 120, "block_hash": h120_hash, "block_time": 1000}
    }]).to_string()).create_async().await;
    let _pay_utxos = server.mock("GET", format!("/scripthash/{pay_sh}/utxo").as_str()).with_body(json!([
        {"txid": pay_tx_shared.compute_txid(), "vout": 0, "value": 50_000,
         "status": {"confirmed": true, "block_height": 120, "block_hash": h120_hash, "block_time": 1000}},
        {"txid": pay_tx_unique.compute_txid(), "vout": 0, "value": 50_000,
         "status": {"confirmed": true, "block_height": 121, "block_hash": h121_hash, "block_time": 1000}}
    ]).to_string()).create_async().await;

    let _tx1 = server
        .mock("GET", format!("/tx/{}", tap_tx.compute_txid()).as_str())
        .with_body(body_json(&tap_tx, 120, &h120_hash))
        .create_async()
        .await;
    let _tx2 = server
        .mock(
            "GET",
            format!("/tx/{}", pay_tx_shared.compute_txid()).as_str(),
        )
        .with_body(body_json(&pay_tx_shared, 120, &h120_hash))
        .create_async()
        .await;
    let _tx3 = server
        .mock(
            "GET",
            format!("/tx/{}", pay_tx_unique.compute_txid()).as_str(),
        )
        .with_body(body_json(&pay_tx_unique, 121, &h121_hash))
        .create_async()
        .await;
    let _out1 = server
        .mock("GET", "/txs/outspends")
        .match_query(mockito::Matcher::UrlEncoded(
            "txids".into(),
            tap_tx.compute_txid().to_string(),
        ))
        .with_body(r#"[[{"spent":false}]]"#)
        .create_async()
        .await;
    let mut pay_ids = [pay_tx_shared.compute_txid(), pay_tx_unique.compute_txid()];
    pay_ids.sort();
    let _out2 = server
        .mock("GET", "/txs/outspends")
        .match_query(mockito::Matcher::UrlEncoded(
            "txids".into(),
            format!("{},{}", pay_ids[0], pay_ids[1]),
        ))
        .with_body(r#"[[{"spent":false}],[{"spent":false}]]"#)
        .create_async()
        .await;

    let client = crate::builder::configured_esplora_client(&server.url()).unwrap();
    let sync = dual.prepare_esplora_requests(false);
    let (vault_update, payment_update) =
        crate::current_state::fetch_esplora_wallet_with_policy(&client, sync, 20, 5, true)
            .await
            .unwrap();
    dual.apply_current_state(vault_update, payment_update)
        .unwrap();
    assert_eq!(dual.list_utxos().len(), 3);
    assert_eq!(dual.get_raw_balance().total().to_sat(), 150_000);
    for m in [tip, blocks, gen, b120, b121, tap_stats, pay_stats] {
        m.assert_async().await;
    }
}

#[path = "reuse.rs"]
mod reuse;

#[path = "taproot_watch.rs"]
mod taproot_watch;

#[path = "sync_reads.rs"]
mod sync_reads;

#[path = "rune_cache.rs"]
mod rune_cache;

#[path = "inscription_cache.rs"]
mod inscription_cache;

#[path = "perf_scorecard.rs"]
mod perf_scorecard;
