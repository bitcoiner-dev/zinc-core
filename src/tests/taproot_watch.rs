use super::{funding, monitored_transactions, spending, update, wallet};
use crate::{SyncRequestType, WalletBuilder, ZincWallet};
use bdk_wallet::KeychainKind;
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, TxOut};

fn watch(address: &Address, saved: Option<&str>) -> ZincWallet {
    let mut builder = WalletBuilder::from_watch_only(Network::Regtest)
        .with_watch_address(&address.to_string())
        .unwrap();
    if let Some(saved) = saved {
        builder = builder.with_persistence(saved).unwrap();
    }
    builder.build().unwrap()
}

fn check_request(w: &ZincWallet, expected: &Address, force: bool) {
    let r = w.prepare_requests(force);
    assert!(r.payment.is_none());
    let scripts: Vec<_> = match r.taproot {
        SyncRequestType::Full(mut req) => {
            assert!(force || w.needs_full_scan());
            assert!(req.next_spk(KeychainKind::Internal).is_none());
            req.iter_spks(KeychainKind::External)
                .map(|(_, s)| s)
                .collect()
        }
        SyncRequestType::Incremental(mut req) => {
            assert!(!force && !w.needs_full_scan());
            req.iter_spks_with_expected_txids().map(|i| i.spk).collect()
        }
    };
    assert_eq!(scripts, vec![expected.script_pubkey()]);
}

#[test]
fn only_imported_output_is_owned_even_with_retweaked_sibling() {
    let source = wallet();
    let address = source.peek_taproot_address(0);
    let mut w = watch(&address, None);
    let wrong = w
        .vault_wallet
        .peek_address(KeychainKind::External, 0)
        .address;
    assert_ne!(wrong, address);
    let mut tx = funding(&source);
    tx.output[1].script_pubkey = wrong.script_pubkey();
    let mut u = update(&w, &tx, &[0]);
    u.update.tx_update.txouts.insert(
        tx.input[0].previous_output,
        TxOut {
            value: Amount::from_sat(951_000),
            script_pubkey: ScriptBuf::new(),
        },
    );
    check_request(&w, &address, false);
    w.set_primary_address_scope(true);
    check_request(&w, &address, false);
    w.apply_current_state(u, None).unwrap();
    let saved = serde_json::to_string(&w.export_changeset().unwrap()).unwrap();
    let mut restored = watch(&address, Some(&saved));
    for current in [&w, &restored] {
        assert!(!current.needs_full_scan());
        check_request(current, &address, false);
        check_request(current, &address, true);
        assert_eq!(
            current.prepare_esplora_requests(false).taproot.bodies.len(),
            1
        );
        assert!(current
            .prepare_esplora_requests(true)
            .taproot
            .bodies
            .is_empty());
        assert_eq!(current.get_raw_balance().confirmed.to_sat(), 50_000);
        let utxos = current.list_utxos();
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].address, Some(address.to_string()));
        assert_eq!(utxos[0].vout, 0);
        assert!(monitored_transactions(current).contains(&tx.compute_txid()));
        assert_eq!(current.collect_utxo_snapshots().len(), 1);
        assert_eq!(
            current.get_revealed_addresses(KeychainKind::External),
            vec![address.to_string()]
        );
        assert_eq!(
            current.get_revealed_addresses(KeychainKind::Internal),
            Vec::<String>::new()
        );
        assert_eq!(
            current
                .indexed_address_ownership(&[address.to_string(), wrong.to_string()])
                .unwrap(),
            [true, false]
        );
        let choices = current.dapp_address_candidates(Some(10));
        assert_eq!(choices.len(), 1);
        assert_eq!(choices[0].address, address.to_string());
        assert!(!current.ordinals_verified());
        assert!(current.sign_message(&address.to_string(), "test").is_err());
    }
    assert!(restored
        .apply_current_state(update(&restored, &tx, &[1]), None)
        .is_err());
    assert!(restored.list_utxos().is_empty());
    restored.reset_sync_state().unwrap();
    assert!(restored.needs_full_scan());
    assert_eq!(
        restored.get_transactions(10),
        Vec::<crate::history::TxItem>::new()
    );
    check_request(&restored, &address, false);
}

#[test]
fn legacy_foreign_or_incomplete_snapshot_requires_clean_scan() {
    let source = wallet();
    let address = source.peek_taproot_address(0);
    let mut w = watch(&address, None);
    let tx = funding(&source);
    w.apply_current_state(update(&w, &tx, &[0]), None).unwrap();
    let mut saved = w.export_changeset().unwrap();
    let foreign = source.peek_taproot_address(1);
    let json = serde_json::to_string(&saved).unwrap();
    let other = watch(&foreign, Some(&json));
    assert!(other.needs_full_scan() && other.list_utxos().is_empty());
    check_request(&other, &foreign, false);
    saved.current_state.as_mut().unwrap().identity = "old descriptor identity".into();
    for legacy in [saved.clone(), {
        saved.current_state = None;
        saved
    }] {
        let old = watch(&address, Some(&serde_json::to_string(&legacy).unwrap()));
        assert!(old.needs_full_scan());
        assert_eq!(
            old.get_transactions(10),
            Vec::<crate::history::TxItem>::new()
        );
        assert!(old.list_utxos().is_empty());
        check_request(&old, &address, false);
    }
}

#[test]
fn verifies_watched_pending_spends_before_changing_balance() {
    let mut source = wallet();
    let mut w = watch(&source.peek_taproot_address(0), None);
    let tx = funding(&source);
    source
        .apply_current_state(update(&source, &tx, &[0]), None)
        .unwrap();
    w.apply_current_state(update(&w, &tx, &[0]), None).unwrap();
    let signed = crate::tests::sign_owned_spend(&source, spending(&tx));
    let mut forged = signed.clone();
    forged.output[0].value = Amount::from_sat(1);
    let mut missing = signed.clone();
    missing.input.push(bitcoin::TxIn::default());
    for spend in [forged, missing, signed.clone()] {
        let mut u = update(&w, &tx, &[]);
        u.update.tx_update.txs.push(spend.clone().into());
        u.update
            .tx_update
            .seen_ats
            .insert((spend.compute_txid(), 1001));
        let result = w.apply_current_state(u, None);
        if spend == signed {
            result.unwrap();
        } else {
            assert!(result.is_err());
            assert_eq!(w.get_raw_balance().confirmed.to_sat(), 50_000);
            assert!(w.vault_wallet.get_tx(spend.compute_txid()).is_none());
        }
    }
    assert!(monitored_transactions(&w).contains(&signed.compute_txid()));
    assert!(w.list_utxos().is_empty());
    // Current-output reads deliberately leave the paginated Activity cache alone.
    assert_eq!(w.get_transactions(10), Vec::<crate::history::TxItem>::new());
    w.apply_current_state(update(&w, &tx, &[0]), None).unwrap();
    assert_eq!(w.get_raw_balance().confirmed.to_sat(), 50_000);
}

#[test]
fn removal_retires_watched_assets_even_before_ord_response() {
    use crate::ordinals::types::{Inscription, Satpoint};
    let source = wallet();
    let mut w = watch(&source.peek_taproot_address(0), None);
    let tx = funding(&source);
    w.apply_current_state(update(&w, &tx, &[0]), None).unwrap();
    let op = OutPoint::new(tx.compute_txid(), 0);
    let item = Inscription {
        id: format!("{}i0", op.txid),
        number: 1,
        satpoint: Satpoint {
            outpoint: op,
            offset: 0,
        },
        value: Some(50_000),
        content_length: None,
        content_type: None,
        timestamp: None,
    };
    let generation = w.chain_state_generation();
    w.apply_verified_ordinals_update(
        vec![item.clone()],
        [op].into(),
        vec![],
        [op].into(),
        generation,
    )
    .unwrap();
    assert_eq!(w.list_utxos()[0].inscription_ids, vec![item.id.clone()]);
    assert_eq!(w.get_balance().inscribed, 50_000);
    w.apply_current_state(update(&w, &tx, &[]), None).unwrap();
    assert!(!w.ordinals_verified());
    assert!(w.inscriptions().is_empty() && w.list_utxos().is_empty());
    assert!(w
        .apply_verified_ordinals_update(vec![item], [op].into(), vec![], [op].into(), generation)
        .is_err());
    let saved = serde_json::to_string(&w.export_changeset().unwrap()).unwrap();
    let reopened = watch(&source.peek_taproot_address(0), Some(&saved));
    assert!(reopened.list_utxos().is_empty());
    assert_eq!(reopened.get_raw_balance().total().to_sat(), 0);
}

#[test]
fn graph_only_history_filters_foreign_outputs_and_accounts_for_spends() {
    let mut source = wallet();
    let mut w = watch(&source.peek_taproot_address(0), None);
    let mut tx = funding(&source);
    tx.output[1].script_pubkey = w
        .vault_wallet
        .peek_address(KeychainKind::External, 0)
        .script_pubkey();
    source
        .apply_current_state(update(&source, &tx, &[0]), None)
        .unwrap();
    w.apply_sync(update(&w, &tx, &[0]).update, None::<bdk_wallet::Update>)
        .unwrap();
    assert_eq!(w.get_transactions(10)[0].amount_sats, 50_000);
    let spend = crate::tests::sign_owned_spend(&source, spending(&tx));
    let mut u = update(&w, &tx, &[]).update;
    u.tx_update.seen_ats.insert((spend.compute_txid(), 1002));
    u.tx_update.txs.push(spend.into());
    w.apply_sync(u, None::<bdk_wallet::Update>).unwrap();
    assert!(w
        .get_transactions(10)
        .iter()
        .any(|t| t.amount_sats == -50_000));
}

#[test]
fn watch_rechecks_pending_confirmation_and_reorg_status() {
    use bitcoin::{hashes::Hash, BlockHash};
    let source = wallet();
    let mut w = watch(&source.peek_taproot_address(0), None);
    let tx = funding(&source);
    let mut pending = update(&w, &tx, &[0]);
    pending.update.tx_update.anchors.clear();
    pending
        .update
        .tx_update
        .seen_ats
        .insert((tx.compute_txid(), 1_000));
    w.apply_current_state(pending, None).unwrap();
    assert_eq!(w.get_raw_balance().confirmed.to_sat(), 0);
    assert_eq!(w.get_raw_balance().untrusted_pending.to_sat(), 50_000);
    assert!(!w.list_utxos()[0].confirmed);
    assert!(w.prepare_esplora_requests(false).taproot.bodies.is_empty());

    w.apply_current_state(update(&w, &tx, &[0]), None).unwrap();
    assert!(w.list_utxos()[0].confirmed);
    assert_eq!(w.get_raw_balance().confirmed.to_sat(), 50_000);

    // Replace the confirming block with a competing block at the same height.
    let mut orphan = update(&w, &tx, &[]);
    let block = bdk_chain::BlockId {
        height: 200,
        hash: BlockHash::from_byte_array([8; 32]),
    };
    orphan.update.chain = Some(w.vault_wallet.latest_checkpoint().insert(block));
    orphan.update.tx_update = Default::default();
    w.apply_current_state(orphan, None).unwrap();
    assert!(w.list_utxos().is_empty());
    assert_eq!(w.get_raw_balance().total().to_sat(), 0);
    check_request(&w, &source.peek_taproot_address(0), false);

    let mut mined = update(&w, &tx, &[0]);
    mined.update.chain = Some(w.vault_wallet.latest_checkpoint());
    mined.update.tx_update.anchors.clear();
    mined.update.tx_update.anchors.insert((
        bdk_chain::ConfirmationBlockTime {
            block_id: block,
            confirmation_time: 1100,
        },
        tx.compute_txid(),
    ));
    w.apply_current_state(mined, None).unwrap();
    assert_eq!(w.list_utxos().len(), 1);
    assert_eq!(w.get_raw_balance().confirmed.to_sat(), 50_000);
}
