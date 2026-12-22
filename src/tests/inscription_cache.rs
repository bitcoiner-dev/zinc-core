use super::{funding, update, wallet, BlockHash, BlockId, Hash, Transaction, ZincWallet};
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

fn insc_id(n: u32) -> String {
    format!("{}i{n}", "11".repeat(32))
}

fn insc_detail(id: &str, number: i64, tx: &Transaction, vout: u32, offset: u64) -> Value {
    let txid = tx.compute_txid();
    let value = tx.output[vout as usize].value.to_sat();
    json!({
        "id": id,
        "number": number,
        "satpoint": format!("{txid}:{vout}:{offset}"),
        "content_type": "image/webp",
        "value": value,
        "content_length": 1024,
        "timestamp": 1_700_000_000u64,
    })
}

fn entries(tx: &Transaction, first: &[String], second: &[String]) -> Value {
    let txid = tx.compute_txid();
    json!([first, second]
        .into_iter()
        .enumerate()
        .map(|(i, inscs)| {
            let value = tx.output[i].value.to_sat();
            json!({
                "indexed": true,
                "outpoint": format!("{txid}:{i}"),
                "transaction": txid,
                "value": value,
                "sat_ranges": [[100, 100 + value]],
                "inscriptions": inscs,
                "runes": {}
            })
        })
        .collect::<Vec<_>>())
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

async fn read(wallet: &ZincWallet, server: &Server) -> Result<ReconciledOrdHoldings, OrdError> {
    OrdClient::new(server.url())
        .with_bulk_inscriptions()
        .reconcile_chain_holdings(wallet.ord_chain_context())
        .await
}

async fn prime(wallet: &mut ZincWallet, tx: &Transaction, server: &mut Server) {
    let a = insc_id(0);
    prepare(
        server,
        200,
        Some(7),
        entries(tx, std::slice::from_ref(&a), &[]),
    )
    .await;
    let first = server
        .mock("POST", "/inscriptions")
        .match_body(json!([a]).to_string().as_str())
        .with_body(json!([insc_detail(&a, 10, tx, 0, 0)]).to_string())
        .expect(1)
        .create_async()
        .await;
    let result = read(wallet, server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    first.assert_async().await;
    assert!(wallet.ordinals_verified());
    assert!(wallet.verified_inscriptions.is_some());
    assert_eq!(wallet.inscriptions.len(), 1);
    assert_eq!(wallet.inscriptions[0].id, a);
}

#[tokio::test]
async fn warm_inscription_cache_reuses_unchanged_and_fetches_only_new_or_moved() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
    prime(&mut wallet, &tx, &mut server).await;

    let a = insc_id(0);
    let b = insc_id(1);

    // 1. A stays on tx:0, B appears on tx:1 -> ONLY B is fetched from Ord; A hits cache.
    prepare(
        &mut server,
        200,
        Some(7),
        entries(&tx, std::slice::from_ref(&a), std::slice::from_ref(&b)),
    )
    .await;
    let fetch_b = server
        .mock("POST", "/inscriptions")
        .match_body(json!([b]).to_string().as_str())
        .with_body(json!([insc_detail(&b, 11, &tx, 1, 0)]).to_string())
        .expect(1)
        .create_async()
        .await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    fetch_b.assert_async().await;
    assert_eq!(
        wallet
            .inscriptions
            .iter()
            .map(|i| i.id.as_str())
            .collect::<Vec<_>>(),
        vec![a.as_str(), b.as_str()]
    );

    // 2. Both unchanged -> ZERO POST /inscriptions calls!
    prepare(
        &mut server,
        200,
        Some(7),
        entries(&tx, std::slice::from_ref(&a), std::slice::from_ref(&b)),
    )
    .await;
    let zero_fetch = server
        .mock("POST", "/inscriptions")
        .expect(0)
        .create_async()
        .await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    zero_fetch.assert_async().await;
    assert_eq!(wallet.inscriptions.len(), 2);

    // 3. A moves from tx:0 to tx:1 (different outpoint & value) -> A misses cache and fetches live; B stays cached!
    prepare(
        &mut server,
        200,
        Some(7),
        entries(&tx, &[], &[b.clone(), a.clone()]),
    )
    .await;
    let fetch_a = server
        .mock("POST", "/inscriptions")
        .match_body(json!([a]).to_string().as_str())
        .with_body(json!([insc_detail(&a, 10, &tx, 1, 546)]).to_string())
        .expect(1)
        .create_async()
        .await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    fetch_a.assert_async().await;
    assert_eq!(
        wallet
            .inscriptions
            .iter()
            .map(|i| i.id.as_str())
            .collect::<Vec<_>>(),
        vec![b.as_str(), a.as_str()]
    );
    assert_eq!(wallet.inscriptions[1].satpoint.outpoint.vout, 1);
    assert_eq!(wallet.inscriptions[1].satpoint.offset, 546);

    // 4. All inscriptions disappear from live POST /outputs -> cleared immediately.
    prepare(&mut server, 200, None, entries(&tx, &[], &[])).await;
    let zero_fetch = server
        .mock("POST", "/inscriptions")
        .expect(0)
        .create_async()
        .await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    zero_fetch.assert_async().await;
    assert_eq!(wallet.inscriptions.len(), 0);
    assert!(wallet.verified_inscriptions.is_none());
}

#[tokio::test]
async fn chain_extension_reuses_but_reorg_and_provider_switch_refetch() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
    prime(&mut wallet, &tx, &mut server).await;
    let a = insc_id(0);

    // Extend 200 -> 201 (hash 8): cache hit (0 fetches).
    // Replace 201 -> 201 (hash 9): reorg invalidates anchor -> cache miss (1 fetch).
    for (byte, expected_calls, number) in [(8u8, 0usize, 10i64), (9u8, 1usize, 12i64)] {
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
            entries(&tx, std::slice::from_ref(&a), &[]),
        )
        .await;
        let call = server
            .mock("POST", "/inscriptions")
            .with_body(json!([insc_detail(&a, number, &tx, 0, 0)]).to_string())
            .expect(expected_calls)
            .create_async()
            .await;
        let result = read(&wallet, &server).await.unwrap();
        wallet.apply_reconciled_ord_holdings(result).unwrap();
        call.assert_async().await;
        assert_eq!(wallet.inscriptions[0].number, number);
    }

    // Provider switch always forces a live fetch.
    let mut other = Server::new_with_opts_async(Default::default()).await;
    let _scope2 = crate::backend_pacing::test_scope::isolate(&other.url());
    prepare(
        &mut other,
        201,
        Some(9),
        entries(&tx, std::slice::from_ref(&a), &[]),
    )
    .await;
    let call = other
        .mock("POST", "/inscriptions")
        .with_body(json!([insc_detail(&a, 15, &tx, 0, 0)]).to_string())
        .expect(1)
        .create_async()
        .await;
    let result = read(&wallet, &other).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    call.assert_async().await;
    assert_eq!(wallet.inscriptions[0].number, 15);
}

#[tokio::test]
async fn missing_checkpoint_proof_and_lagging_indexer_fail_closed_or_bypass() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
    prime(&mut wallet, &tx, &mut server).await;
    let a = insc_id(0);

    // 1. Missing or mismatched /blockhash/200 MUST reject a cache hit (never silently downgrade).
    for (status, body) in [(404, String::new()), (200, "08".repeat(32))] {
        prepare(
            &mut server,
            200,
            None,
            entries(&tx, std::slice::from_ref(&a), &[]),
        )
        .await;
        let proof = server
            .mock("GET", "/blockhash/200")
            .with_status(status)
            .with_body(body)
            .expect(1)
            .create_async()
            .await;
        let miss = server
            .mock("POST", "/inscriptions")
            .expect(0)
            .create_async()
            .await;
        assert!(read(&wallet, &server).await.is_err());
        proof.assert_async().await;
        miss.assert_async().await;
    }

    // 2. Lagging indexer (ord_height=200 < wallet_height=201) bypasses cache and clears verified_inscriptions.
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
    prepare(
        &mut server,
        200,
        None,
        entries(&tx, std::slice::from_ref(&a), &[]),
    )
    .await;
    let live = server
        .mock("POST", "/inscriptions")
        .with_body(json!([insc_detail(&a, 10, &tx, 0, 0)]).to_string())
        .expect(1)
        .create_async()
        .await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    live.assert_async().await;
    assert!(wallet.verified_inscriptions.is_none());
}

#[tokio::test]
async fn export_changeset_and_unverified_reset_never_persist_or_retain_inscription_cache() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
    prime(&mut wallet, &tx, &mut server).await;
    let a = insc_id(0);

    // Persisted changeset must never carry cached inscription metadata.
    let saved = serde_json::to_string(&wallet.export_changeset().unwrap()).unwrap();
    assert!(!saved.contains(&a));

    // mark_ordinals_unverified drops verified_inscriptions immediately.
    wallet.mark_ordinals_unverified();
    assert!(wallet.verified_inscriptions.is_none());

    // Unapplied stale reconciliation cannot seed verified_inscriptions.
    prepare(
        &mut server,
        200,
        Some(7),
        entries(&tx, std::slice::from_ref(&a), &[]),
    )
    .await;
    let call = server
        .mock("POST", "/inscriptions")
        .with_body(json!([insc_detail(&a, 10, &tx, 0, 0)]).to_string())
        .expect(1)
        .create_async()
        .await;
    let stale = read(&wallet, &server).await.unwrap();
    wallet.chain_state_generation += 1;
    assert!(wallet.apply_reconciled_ord_holdings(stale).is_err());
    call.assert_async().await;
    assert!(wallet.verified_inscriptions.is_none());
}
