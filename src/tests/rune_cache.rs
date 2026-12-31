use super::{funding, update, wallet, BlockHash, BlockId, Hash, OutPoint, Transaction, ZincWallet};
use crate::ordinals::{OrdClient, OrdError, ReconciledOrdHoldings};
use mockito::Server;
use serde_json::{json, Value};

fn funded() -> (ZincWallet, Transaction) {
    let mut wallet = wallet();
    let tx = funding(&wallet);
    wallet
        .apply_current_state(update(&wallet, &tx, &[0, 1]), None)
        .unwrap();
    (wallet, tx)
}

fn entries(tx: &Transaction, first: Value, second: Value) -> Value {
    let txid = tx.compute_txid();
    json!([first, second]
        .into_iter()
        .enumerate()
        .map(|(i, runes)| {
            let value = tx.output[i].value.to_sat();
            json!({"indexed":true,"outpoint":format!("{txid}:{i}"),"transaction":txid,
            "value":value,"sat_ranges":[[100,100+value]],"inscriptions":[],"runes":runes})
        })
        .collect::<Vec<_>>())
}

fn held(amount: u128) -> Value {
    json!({"TESTRUNE":{"amount":amount.to_string(),"divisibility":2,"symbol":"R"}})
}

fn etching(id: &str, name: &str) -> Value {
    json!({"id":id,"entry":{"spaced_rune":name,"divisibility":2,"symbol":"R",
        "terms":{"amount":123,"cap":456}},"mintable":true,"parent":null})
}

async fn prepare(server: &mut Server, height: u32, hash: Option<u8>, outputs: Value) {
    server.reset();
    server
        .mock("GET", "/blockheight")
        .with_body(height.to_string())
        .create_async()
        .await;
    server
        .mock("POST", "/outputs")
        .with_body(outputs.to_string())
        .create_async()
        .await;
    if let Some(byte) = hash {
        server
            .mock("GET", format!("/blockhash/{height}").as_str())
            .with_body(format!("{byte:02x}").repeat(32))
            .create_async()
            .await;
    }
}

async fn metadata(server: &mut Server, name: &str, data: Value, calls: usize) -> mockito::Mock {
    server
        .mock("GET", format!("/rune/{name}").as_str())
        .with_body(data.to_string())
        .expect(calls)
        .create_async()
        .await
}

async fn read(wallet: &ZincWallet, server: &Server) -> Result<ReconciledOrdHoldings, OrdError> {
    OrdClient::new(server.url())
        .reconcile_chain_holdings(wallet.ord_chain_context())
        .await
}

async fn prime(wallet: &mut ZincWallet, tx: &Transaction, server: &mut Server) {
    prepare(server, 200, Some(7), entries(tx, held(1), json!({}))).await;
    let first = metadata(server, "TESTRUNE", etching("100:1", "TEST•RUNE"), 1).await;
    let result = read(wallet, server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    first.assert_async().await;
    assert!(wallet.ordinals_verified());
    assert!(wallet.verified_etchings.is_some());
    let info = wallet.rune_info("100:1").unwrap();
    assert!(!info.mintable);
    assert_eq!(info.terms_amount.as_deref(), Some("123"));
}

#[tokio::test]
async fn warm_etching_only_reuses_identity_and_rebuilds_each_holding() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    prime(&mut wallet, &tx, &mut server).await;
    let other = json!({"NEW":{"amount":42,"divisibility":2}});
    prepare(
        &mut server,
        200,
        Some(7),
        entries(&tx, other, held(u128::MAX)),
    )
    .await;
    let known = metadata(&mut server, "TESTRUNE", json!({}), 0).await;
    let new = metadata(&mut server, "NEW", etching("150:1", "NEW"), 1).await;
    let resolved = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(resolved).unwrap();
    known.assert_async().await;
    new.assert_async().await;
    assert_eq!(
        wallet.outpoint_runes[&OutPoint::new(tx.compute_txid(), 0)],
        [("150:1".into(), 42)]
    );
    assert_eq!(
        wallet.outpoint_runes[&OutPoint::new(tx.compute_txid(), 1)],
        [("100:1".into(), u128::MAX)]
    );
    assert_eq!(
        wallet
            .rune_balances()
            .iter()
            .find(|b| b.id.as_deref() == Some("100:1"))
            .unwrap()
            .amount,
        u128::MAX.to_string()
    );
    // Disappearing holdings never survive a successful refresh.
    prepare(&mut server, 200, None, entries(&tx, json!({}), json!({}))).await;
    wallet
        .sync_ordinals_protection(&server.url())
        .await
        .unwrap();
    assert!(wallet.outpoint_runes.is_empty() && wallet.rune_balances().is_empty());
    assert!(wallet.verified_etchings.is_none());
    assert!(wallet.rune_info("100:1").is_none());
}

#[tokio::test]
async fn chain_extension_reuses_but_same_height_replacement_refetches() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    prime(&mut wallet, &tx, &mut server).await;
    for (byte, reads, id) in [(8, 0, "100:1"), (9, 1, "100:2")] {
        let block = BlockId {
            height: 201,
            hash: BlockHash::from_byte_array([byte; 32]),
        };
        let chain = wallet
            .vault_wallet
            .latest_checkpoint()
            .get(200)
            .unwrap()
            .insert(block);
        wallet
            .apply_sync(
                bdk_wallet::Update {
                    chain: Some(chain),
                    ..Default::default()
                },
                None::<bdk_wallet::Update>,
            )
            .unwrap();
        prepare(
            &mut server,
            201,
            Some(byte),
            entries(&tx, held(3), json!({})),
        )
        .await;
        let call = metadata(&mut server, "TESTRUNE", etching(id, "TEST•RUNE"), reads).await;
        wallet
            .sync_ordinals_protection(&server.url())
            .await
            .unwrap();
        call.assert_async().await;
        assert_eq!(wallet.rune_balances()[0].id.as_deref(), Some(id));
    }
    assert!(wallet.rune_info("100:1").is_none());
}

#[tokio::test]
async fn provider_switch_and_unsupported_checkpoint_always_require_fresh_identity() {
    let (mut wallet, tx) = funded();
    let mut first = Server::new_with_opts_async(Default::default()).await;
    prime(&mut wallet, &tx, &mut first).await;
    let mut other = Server::new_with_opts_async(Default::default()).await;
    for _ in 0..2 {
        prepare(&mut other, 200, None, entries(&tx, held(5), json!({}))).await;
        other
            .mock("GET", "/blockhash/200")
            .with_status(404)
            .create_async()
            .await;
        let call = metadata(&mut other, "TESTRUNE", etching("100:3", "TEST•RUNE"), 1).await;
        let result = read(&wallet, &other).await.unwrap();
        wallet.apply_reconciled_ord_holdings(result).unwrap();
        call.assert_async().await;
        assert!(wallet.verified_etchings.is_none());
        assert_eq!(wallet.rune_balances()[0].id.as_deref(), Some("100:3"));
    }
}

#[tokio::test]
async fn host_metadata_and_unapplied_reads_cannot_seed_verified_etchings() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    prepare(&mut server, 200, Some(7), entries(&tx, held(4), json!({}))).await;
    let call = metadata(&mut server, "TESTRUNE", etching("100:1", "TEST•RUNE"), 2).await;
    let stale = read(&wallet, &server).await.unwrap();
    wallet.chain_state_generation += 1;
    assert!(wallet.apply_reconciled_ord_holdings(stale).is_err());
    assert!(wallet.verified_etchings.is_none());
    wallet.cache_rune_infos([crate::ordinals::RuneInfo {
        id: "99:9".into(),
        spaced_rune: "TEST•RUNE".into(),
        divisibility: 2,
        symbol: Some("R".into()),
        terms_amount: None,
        terms_cap: None,
        parent: None,
        mintable: true,
    }]);
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    call.assert_async().await;
    assert_eq!(wallet.rune_balances()[0].id.as_deref(), Some("100:1"));
    let saved = serde_json::to_string(&wallet.export_changeset().unwrap()).unwrap();
    assert!(!saved.contains("TEST•RUNE") && !saved.contains("mintable"));
}

#[tokio::test]
async fn incomplete_or_inconsistent_read_cannot_publish_cached_assets() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    prime(&mut wallet, &tx, &mut server).await;
    for (hash, outputs) in [
        (Some(8), entries(&tx, held(9), json!({}))),
        (None, entries(&tx, held(9), json!({}))),
        (
            Some(7),
            entries(
                &tx,
                held(9),
                json!({"TESTRUNE":{"amount":1,"divisibility":3}}),
            ),
        ),
        (
            Some(7),
            entries(
                &tx,
                json!({"TESTRUNE":{"amount":1,"symbol":"X"}}),
                json!({}),
            ),
        ),
        (Some(7), entries(&tx, json!({"T•ESTRUNE":1}), json!({}))),
        (
            Some(7),
            entries(&tx, json!({"TESTRUNE":1,"TEST•RUNE":1}), json!({})),
        ),
        (Some(7), json!([])),
    ] {
        prepare(&mut server, 200, hash, outputs).await;
        assert!(read(&wallet, &server).await.is_err());
        assert_eq!(wallet.rune_balances()[0].amount, "1");
    }
    wallet.mark_ordinals_unverified();
    assert!(wallet.verified_etchings.is_none());
    assert!(!wallet.ordinals_verified());
    prime(&mut wallet, &tx, &mut server).await;
}

#[tokio::test]
async fn malformed_identity_and_id_collisions_fail_closed() {
    let (wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    for data in [
        etching("0:0", "TEST•RUNE"),
        etching("not-an-id", "TEST•RUNE"),
        etching("010:01", "TEST•RUNE"),
        etching("201:0", "TEST•RUNE"),
        etching("101:0", "DIFFERENT"),
        json!({"id":"100:1"}),
        json!({"id":"100:1","entry":{"spaced_rune":"TEST•RUNE","divisibility":39}}),
    ] {
        prepare(&mut server, 200, Some(7), entries(&tx, held(1), json!({}))).await;
        metadata(&mut server, "TESTRUNE", data, 1).await;
        assert!(read(&wallet, &server).await.is_err());
    }
    prepare(
        &mut server,
        200,
        Some(7),
        entries(&tx, held(1), json!({"OTHER":1})),
    )
    .await;
    metadata(&mut server, "TESTRUNE", etching("100:1", "TEST•RUNE"), 1).await;
    metadata(&mut server, "OTHER", etching("100:1", "OTHER"), 1).await;
    assert!(read(&wallet, &server).await.is_err());
}

#[tokio::test]
async fn live_mintability_is_independent_of_static_holdings_cache() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    prime(&mut wallet, &tx, &mut server).await;
    let client = OrdClient::new(server.url());
    for live in [true, false] {
        let mut data = etching("100:1", "TEST•RUNE");
        data["mintable"] = json!(live);
        let call = metadata(&mut server, "100:1", data, 1).await;
        let fresh = client.get_rune_info("100:1").await.unwrap();
        assert_eq!(fresh.mintable, live);
        wallet.apply_outpoint_rune_holdings(
            wallet.outpoint_runes.clone(),
            [(fresh.id.clone(), fresh)].into(),
        );
        assert!(!wallet.rune_info("100:1").unwrap().mintable);
        call.assert_async().await;
        call.remove_async().await;
    }
}

#[tokio::test]
async fn missing_checkpoint_proof_never_silently_downgrades_a_hit() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    prime(&mut wallet, &tx, &mut server).await;
    for (status, body) in [
        (404, String::new()),
        (200, "z".repeat(64)),
        (200, "07".repeat(34)),
    ] {
        prepare(&mut server, 200, None, entries(&tx, held(5), json!({}))).await;
        let proof = server
            .mock("GET", "/blockhash/200")
            .with_status(status)
            .with_body(body)
            .expect(1)
            .create_async()
            .await;
        let miss = metadata(&mut server, "TESTRUNE", json!({}), 0).await;
        assert!(read(&wallet, &server).await.is_err());
        proof.assert_async().await;
        miss.assert_async().await;
    }
}

#[tokio::test]
async fn lagging_indexer_bypasses_even_a_retained_checkpoint_and_does_not_seed_reuse() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    prime(&mut wallet, &tx, &mut server).await;
    let next = BlockId {
        height: 201,
        hash: BlockHash::from_byte_array([8; 32]),
    };
    let chain = wallet.vault_wallet.latest_checkpoint().insert(next);
    wallet
        .apply_sync(
            bdk_wallet::Update {
                chain: Some(chain),
                ..Default::default()
            },
            None::<bdk_wallet::Update>,
        )
        .unwrap();
    for (height, proof, calls) in [(200, None, 1), (201, Some(8), 1), (201, Some(8), 0)] {
        prepare(&mut server, height, proof, entries(&tx, held(9), json!({}))).await;
        let request = metadata(
            &mut server,
            "TESTRUNE",
            etching("100:1", "TEST•RUNE"),
            calls,
        )
        .await;
        let resolved = read(&wallet, &server).await.unwrap();
        wallet.apply_reconciled_ord_holdings(resolved).unwrap();
        request.assert_async().await;
        assert_eq!(wallet.verified_etchings.is_some(), proof.is_some());
        assert_eq!(wallet.rune_balances()[0].amount, "9");
    }
}

#[cfg(feature = "vault")]
#[tokio::test]
async fn sealed_etchings_recheck_amount_location_and_mintability_after_reopening() {
    let (mut original, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    prime(&mut original, &tx, &mut server).await;
    let url = server.url();
    let key = [42u8; 32];
    let record = original.seal_ord_details(&url, "account", &key).unwrap();
    let (mut reopened, _) = funded();
    let mut context = reopened.ord_chain_context();
    assert!(context.open_ord_details(&url, "account", &key, &record));
    assert_eq!(reopened.rune_balances(), []);
    assert!(!reopened.ordinals_verified());
    prepare(&mut server, 200, Some(7), entries(&tx, json!({}), held(81))).await;
    let info = metadata(&mut server, "TESTRUNE", json!({}), 0).await;
    let result = OrdClient::new(url)
        .reconcile_chain_holdings(context)
        .await
        .unwrap();
    reopened.apply_reconciled_ord_holdings(result).unwrap();
    info.assert_async().await;
    assert_eq!(reopened.rune_balances()[0].amount, "81");
    assert_eq!(
        reopened.outpoint_runes[&OutPoint::new(tx.compute_txid(), 1)],
        [("100:1".into(), 81)]
    );
    assert!(!reopened.rune_info("100:1").unwrap().mintable);
}

#[tokio::test]
async fn incremental_rebuilds_rune_totals_and_rechecks_replaced_checkpoint() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
    let apply = |wallet: &mut ZincWallet, include: &[u32], byte| {
        let mut base = update(wallet, &tx, include);
        base.provider = Some(crate::current_state::ReadProvider::Esplora("base".into()));
        base.update.chain = Some(
            wallet
                .vault_wallet
                .latest_checkpoint()
                .get(200)
                .unwrap()
                .insert(BlockId {
                    height: 201,
                    hash: BlockHash::from_byte_array([byte; 32]),
                }),
        );
        wallet.apply_current_state(base, None).unwrap();
    };
    apply(&mut wallet, &[0, 1], 8);
    prepare(&mut server, 201, Some(8), entries(&tx, held(4), held(9))).await;
    let first = metadata(&mut server, "TESTRUNE", etching("100:1", "TEST•RUNE"), 1).await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    first.assert_async().await;
    assert_eq!(wallet.rune_balances()[0].amount, "13");

    apply(&mut wallet, &[1], 8);
    prepare(&mut server, 201, Some(8), json!([])).await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    assert_eq!(wallet.rune_balances()[0].amount, "9");
    assert_eq!(wallet.outpoint_runes.len(), 1);

    apply(&mut wallet, &[1], 9);
    let empty = entries(&tx, json!({}), json!({}));
    prepare(&mut server, 201, Some(9), json!([empty[1]])).await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    assert_eq!(wallet.rune_balances(), []);
    assert!(wallet.outpoint_runes.is_empty());
}
