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

#[cfg(feature = "vault")]
#[tokio::test]
async fn sealed_inscriptions_require_authentication_and_live_proof_after_reopening() {
    let (mut original, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
    let url = server.url();
    let key = [17u8; 32];
    assert!(original.seal_ord_details(&url, "acct", &key).is_none());
    prime(&mut original, &tx, &mut server).await;
    let record = original.seal_ord_details(&url, "acct", &key).unwrap();
    assert_ne!(
        record,
        original.seal_ord_details(&url, "acct", &key).unwrap()
    );
    assert!(!record.windows(10).any(|v| v == b"image/webp"));
    let (mut reopened, _) = funded();
    complete_base(&mut reopened, &tx, &[0, 1], "base");
    let mut context = reopened.ord_chain_context();
    assert!(!context.open_ord_details(&url, "other", &key, &record));
    assert!(!context.open_ord_details("another-provider", "acct", &key, &record));
    assert!(!context.open_ord_details(&url, "acct", &[18; 32], &record));
    assert!(!context.open_ord_details(&url, "acct", &key, &record[..17]));
    let mut tampered = record.clone();
    tampered[13] ^= 1;
    assert!(!context.open_ord_details(&url, "acct", &key, &tampered));
    assert!(context.open_ord_details(&url, "acct", &key, &record));
    assert!(!reopened.ordinals_verified());
    assert_eq!(reopened.inscriptions(), []);
    let outputs = entries(&tx, &[insc_id(0)], &[]);
    prepare(&mut server, 200, Some(8), outputs.clone()).await;
    let client = OrdClient::new(url.clone()).with_bulk_inscriptions();
    assert!(client.reconcile_chain_holdings(context).await.is_err());
    assert!(!reopened.ordinals_verified());
    let mut context = reopened.ord_chain_context();
    assert!(context.open_ord_details(&url, "acct", &key, &record));
    prepare(&mut server, 200, Some(7), outputs).await;
    let details = server
        .mock("POST", "/inscriptions")
        .expect(0)
        .create_async()
        .await;
    let result = client.reconcile_chain_holdings(context).await.unwrap();
    assert_eq!(reopened.inscriptions(), []);
    reopened.apply_reconciled_ord_holdings(result).unwrap();
    details.assert_async().await;
    assert_eq!(reopened.inscriptions(), original.inscriptions());

    // Only the live reconciliation after reopening can seed incremental
    // classification. A fresh base read and matching Ord hash are still
    // required, even though this refresh needs no output or detail POST.
    complete_base(&mut reopened, &tx, &[0, 1], "base");
    prepare(&mut server, 200, None, json!([])).await;
    assert!(read(&reopened, &server).await.is_err());
    server.reset();
    server
        .mock("GET", "/blockheight")
        .with_body("200")
        .create_async()
        .await;
    let proof = server
        .mock("GET", "/blockhash/200")
        .with_body("07".repeat(32))
        .expect(1)
        .create_async()
        .await;
    let incremental = read(&reopened, &server).await.unwrap();
    reopened.apply_reconciled_ord_holdings(incremental).unwrap();
    proof.assert_async().await;
    assert_eq!(reopened.inscriptions(), original.inscriptions());
    assert!(reopened.ordinals_verified());
    assert!(reopened.seal_ord_details(&url, "acct", &key).is_some());

    let (mut moved, _) = funded();
    let mut context = moved.ord_chain_context();
    assert!(context.open_ord_details(&url, "acct", &key, &record));
    prepare(&mut server, 200, Some(7), entries(&tx, &[], &[insc_id(0)])).await;
    let changed = server
        .mock("POST", "/inscriptions")
        .with_body(json!([insc_detail(&insc_id(0), 10, &tx, 1, 3)]).to_string())
        .expect(1)
        .create_async()
        .await;
    moved
        .apply_reconciled_ord_holdings(client.reconcile_chain_holdings(context).await.unwrap())
        .unwrap();
    changed.assert_async().await;
    assert_eq!(moved.inscriptions()[0].satpoint.outpoint.vout, 1);
}

fn complete_base(wallet: &mut ZincWallet, tx: &Transaction, include: &[u32], provider: &str) {
    let mut base = update(wallet, tx, include);
    base.provider = Some(crate::current_state::ReadProvider::Esplora(provider.into()));
    wallet.apply_current_state(base, None).unwrap();
}

#[tokio::test]
async fn incremental_requires_fresh_base_and_matching_checkpoint_even_without_delta() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
    complete_base(&mut wallet, &tx, &[0, 1], "base");
    prime(&mut wallet, &tx, &mut server).await;
    // No response rows: a second Ord-only read must fail coverage.
    prepare(&mut server, 200, Some(7), json!([])).await;
    assert!(read(&wallet, &server).await.is_err());

    complete_base(&mut wallet, &tx, &[0, 1], "base");
    for hash in [None, Some(8)] {
        prepare(&mut server, 200, hash, json!([])).await;
        assert!(read(&wallet, &server).await.is_err());
    }
    prepare(&mut server, 200, Some(7), json!([])).await;
    let late = read(&wallet, &server).await.unwrap();
    let current = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(current).unwrap();
    assert_eq!(wallet.inscriptions.len(), 1);
    assert!(wallet.apply_reconciled_ord_holdings(late).is_err());

    // Even a same-height read from another provider must start fresh.
    complete_base(&mut wallet, &tx, &[0, 1], "other");
    assert!(read(&wallet, &server).await.is_err());
    prepare(&mut server, 200, Some(7), entries(&tx, &[], &[])).await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    assert_eq!(wallet.inscriptions, []);
}

#[tokio::test]
async fn incremental_retires_spent_assets_and_validates_delta_against_survivors() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
    complete_base(&mut wallet, &tx, &[0, 1], "base");
    prime(&mut wallet, &tx, &mut server).await;
    complete_base(&mut wallet, &tx, &[0], "base");
    prepare(&mut server, 200, Some(7), json!([])).await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    assert_eq!(wallet.classified_outpoints.len(), 1);
    assert_eq!(wallet.inscriptions.len(), 1);

    complete_base(&mut wallet, &tx, &[0, 1], "base");
    let duplicate = entries(&tx, &[], &[insc_id(0)]);
    for invalid in [json!([]), json!([duplicate[0]]), json!([duplicate[1]])] {
        prepare(&mut server, 200, Some(7), invalid).await;
        assert!(read(&wallet, &server).await.is_err());
    }
    let valid = entries(&tx, &[], &[]);
    prepare(&mut server, 200, Some(7), json!([valid[1]])).await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    assert_eq!(wallet.classified_outpoints.len(), 2);
    complete_base(&mut wallet, &tx, &[1], "base");
    prepare(&mut server, 200, Some(7), json!([])).await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    assert_eq!(wallet.inscriptions, []);
    assert!(wallet.inscribed_utxos.is_empty());
    assert_eq!(wallet.classified_outpoints.len(), 1);
}

fn sat_entries(wallet: &ZincWallet, tx: &Transaction) -> Value {
    let mut rows = entries(tx, &[], &[]);
    for row in rows.as_array_mut().unwrap() {
        row["spent"] = json!(false);
        row["address"] = json!(wallet.peek_taproot_address(0).to_string());
    }
    // Keep the first output deliberately out of numerical order. Its only
    // subsidy boundary is exactly 37 sats into the original stream.
    rows[0]["sat_ranges"] = json!([
        [9_000_000_000u64, 9_000_000_037u64],
        [5_000_000_000u64, 5_000_049_963u64]
    ]);
    rows
}

#[tokio::test]
async fn verified_sat_ranges_follow_checkpoint_bound_deltas_without_extra_output_reads() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let url = server.url();
    let _scope = crate::backend_pacing::test_scope::isolate(&url);
    let rows = sat_entries(&wallet, &tx);
    let txid = tx.compute_txid();
    assert!(wallet.verified_sat_ranges(&url, "base").is_none());

    for (include, delta) in [
        (vec![0], vec![0_u32]),
        (vec![0], vec![]),
        (vec![0, 1], vec![1]),
        (vec![0, 1], vec![]),
        (vec![1], vec![]),
    ] {
        complete_base(&mut wallet, &tx, &include, "base");
        assert!(wallet.verified_sat_ranges(&url, "base").is_none());
        server.reset();
        let height = server
            .mock("GET", "/blockheight")
            .with_body("200")
            .expect(1)
            .create_async()
            .await;
        let proof = server
            .mock("GET", "/blockhash/200")
            .with_body("07".repeat(32))
            .expect(1)
            .create_async()
            .await;
        let ids = delta
            .iter()
            .map(|vout| format!("{txid}:{vout}"))
            .collect::<Vec<_>>();
        let returned = delta
            .iter()
            .map(|vout| &rows[*vout as usize])
            .collect::<Vec<_>>();
        let outputs = server
            .mock("POST", "/outputs")
            .match_body(if delta.is_empty() {
                mockito::Matcher::Any
            } else {
                mockito::Matcher::Exact(json!(ids).to_string())
            })
            .with_body(json!(returned).to_string())
            .expect(usize::from(!delta.is_empty()))
            .create_async()
            .await;
        let result = read(&wallet, &server).await.unwrap();
        wallet.apply_reconciled_ord_holdings(result).unwrap();
        let encoded = wallet.verified_sat_ranges(&url, "base").unwrap();
        let ranges: Value = serde_json::from_str(&encoded).unwrap();
        let expected = include
            .iter()
            .map(|vout| {
                json!({
                    "outpoint":format!("{txid}:{vout}"), "ranges":rows[*vout as usize]["sat_ranges"]
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(ranges, json!(expected));
        assert_eq!(wallet.verified_sat_ranges(&url, "base").unwrap(), encoded);
        assert!(wallet.verified_sat_ranges("other", "base").is_none());
        assert!(wallet.verified_sat_ranges(&url, "other").is_none());
        assert!(wallet.verified_sat_ranges(&url, "").is_none());
        assert_eq!(wallet.verified_sat_ranges(&url, "base/").unwrap(), encoded);
        if include.contains(&0) {
            let coin = wallet
                .list_utxos()
                .into_iter()
                .find(|c| c.vout == 0)
                .unwrap();
            assert_eq!(coin.rare_sats[0].offset, 37);
            assert!(!serde_json::to_string(&coin).unwrap().contains("9000000037"));
        }
        outputs.assert_async().await;
        height.assert_async().await;
        proof.assert_async().await;
    }

    // A new tip must still have a matching current checkpoint to reuse the
    // surviving coin. An interrupted or disagreeing read never publishes.
    let mut base = update(&wallet, &tx, &[1]);
    base.provider = Some(crate::current_state::ReadProvider::Esplora("base".into()));
    base.update.chain = Some(base.update.chain.take().unwrap().insert(BlockId {
        height: 201,
        hash: BlockHash::from_byte_array([8; 32]),
    }));
    wallet.apply_current_state(base, None).unwrap();
    for proof in [None, Some(7), Some(9)] {
        prepare(&mut server, 201, proof, json!([])).await;
        assert!(read(&wallet, &server).await.is_err());
        assert!(wallet.verified_sat_ranges(&url, "base").is_none());
    }
    prepare(&mut server, 201, Some(8), json!([])).await;
    wallet
        .apply_reconciled_ord_holdings(read(&wallet, &server).await.unwrap())
        .unwrap();
    assert!(wallet.verified_sat_ranges(&url, "base").is_some());
    wallet.mark_ordinals_unverified();
    assert!(wallet.verified_sat_ranges(&url, "base").is_none());
}

#[tokio::test]
async fn verified_sat_ranges_require_stronger_evidence_than_a_classification() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let url = server.url();
    let _scope = crate::backend_pacing::test_scope::isolate(&url);
    for (index, field, value) in [
        (0, "spent", Value::Null),
        (0, "spent", json!(true)),
        (0, "spent", json!("false")),
        (1, "address", Value::Null),
        (
            1,
            "sat_ranges",
            json!([[5_000_000_000u64, 5_000_900_000u64]]),
        ),
    ] {
        let mut rows = sat_entries(&wallet, &tx);
        rows[index][field] = value;
        complete_base(&mut wallet, &tx, &[0, 1], "base");
        prepare(&mut server, 200, Some(7), rows).await;
        let result = read(&wallet, &server).await.unwrap();
        wallet.apply_reconciled_ord_holdings(result).unwrap();
        assert!(wallet.ordinals_verified());
        assert!(wallet.verified_sat_ranges(&url, "base").is_none());
        wallet.mark_ordinals_unverified();
    }
}

#[tokio::test]
async fn verified_sat_ranges_bind_current_inscriptions_points_and_generations() {
    let (mut wallet, tx) = funded();
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let url = server.url();
    let _scope = crate::backend_pacing::test_scope::isolate(&url);
    let mut rows = sat_entries(&wallet, &tx);
    let id = insc_id(0);
    rows[0]["inscriptions"] = json!([id]);
    complete_base(&mut wallet, &tx, &[0, 1], "base");
    prepare(&mut server, 200, Some(7), rows).await;
    server
        .mock("POST", "/inscriptions")
        .with_body(json!([insc_detail(&id, 10, &tx, 0, 37)]).to_string())
        .create_async()
        .await;
    let result = read(&wallet, &server).await.unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    assert!(wallet.verified_sat_ranges(&url, "base").is_some());

    // Simulate projection skew even if a host missed changing the generation.
    let inscription = wallet.inscriptions.pop().unwrap();
    assert!(wallet.verified_sat_ranges(&url, "base").is_none());
    wallet.inscriptions.push(inscription);
    let op = bitcoin::OutPoint::new(tx.compute_txid(), 0);
    let original = wallet.rare_sat_outpoints[&op].clone();
    wallet.rare_sat_outpoints.get_mut(&op).unwrap().sats[0].offset += 1;
    assert!(wallet.verified_sat_ranges(&url, "base").is_none());
    wallet.rare_sat_outpoints.insert(op, original);
    assert!(wallet.verified_sat_ranges(&url, "base").is_some());
    wallet.account_generation += 1;
    assert!(wallet.verified_sat_ranges(&url, "base").is_none());
    wallet.account_generation -= 1;
    wallet.asset_data_generation += 1;
    assert!(wallet.verified_sat_ranges(&url, "base").is_none());
    wallet.asset_data_generation -= 1;
    wallet.chain_state_generation += 1;
    assert!(wallet.verified_sat_ranges(&url, "base").is_none());
}
// A complete script read opens one live reconciliation. Count actual Ord
// requests through the public Electrum adapter, including both wallet roles.
#[tokio::test]
async fn electrum_delta_is_bound_to_transport_roles_endpoint_and_checkpoint() {
    use crate::current_state::{CurrentStateUpdate, ReadProvider};
    use crate::{AddressScheme, Network, Seed64, WalletBuilder};
    let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
        .with_scheme(AddressScheme::Dual)
        .build()
        .unwrap();
    let tx = funding(&wallet);
    let txid = tx.compute_txid();
    let rows = sat_entries(&wallet, &tx);
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let url = server.url();
    let _scope = crate::backend_pacing::test_scope::isolate(&url);
    let a = "ssl://first.example:50002";
    let b = "tcp://second.example:50001";
    let as_electrum = |read: CurrentStateUpdate, endpoint: &str| {
        CurrentStateUpdate::from_complete_electrum_read(
            read.update,
            read.outputs,
            read.active_scripts,
            endpoint,
        )
        .unwrap()
    };
    // All checkpoints extend 200. Different hashes at 201 are competing tips.
    for (endpoint, payment_endpoint, hash, include, delta) in [
        (a, a, 8, vec![0], vec![0]),
        (a, a, 8, vec![0], vec![]),
        (a, a, 8, vec![0, 1], vec![1]),
        (a, a, 8, vec![1], vec![]),
        (a, a, 9, vec![1], vec![1]),
        (b, b, 9, vec![1], vec![1]),
        (b, b, 9, vec![1], vec![]),
        (b, a, 9, vec![1], vec![1]),
        (b, b, 9, vec![1], vec![1]),
    ] {
        let mut vault = as_electrum(update(&wallet, &tx, &include), endpoint);
        let checkpoint = vault
            .update
            .chain
            .take()
            .unwrap()
            .get(200)
            .unwrap()
            .insert(BlockId {
                height: 201,
                hash: BlockHash::from_byte_array([hash; 32]),
            });
        vault.update.chain = Some(checkpoint.clone());
        let payment = CurrentStateUpdate::from_complete_electrum_read(
            bdk_wallet::Update {
                chain: Some(checkpoint),
                ..Default::default()
            },
            Default::default(),
            Default::default(),
            payment_endpoint,
        )
        .unwrap();
        wallet.apply_current_state(vault, Some(payment)).unwrap();
        assert!(wallet
            .verified_electrum_sat_ranges(&url, endpoint)
            .is_none());
        server.reset();
        let height = server
            .mock("GET", "/blockheight")
            .with_body("201")
            .expect(1)
            .create_async()
            .await;
        let proof = server
            .mock("GET", "/blockhash/201")
            .with_body(format!("{hash:02x}").repeat(32))
            // Mixed providers use a full read with no reusable evidence.
            .expect(usize::from(payment_endpoint == endpoint))
            .create_async()
            .await;
        let ids = delta
            .iter()
            .map(|i| format!("{txid}:{i}"))
            .collect::<Vec<_>>();
        let body = delta.iter().map(|i| &rows[*i as usize]).collect::<Vec<_>>();
        let outputs = server
            .mock("POST", "/outputs")
            .match_body(if delta.is_empty() {
                mockito::Matcher::Any
            } else {
                mockito::Matcher::Exact(json!(ids).to_string())
            })
            .with_body(json!(body).to_string())
            .expect(usize::from(!delta.is_empty()))
            .create_async()
            .await;
        let result = read(&wallet, &server).await.unwrap();
        wallet.apply_reconciled_ord_holdings(result).unwrap();
        assert!(wallet.verified_sat_ranges(&url, endpoint).is_none());
        assert!(wallet
            .verified_electrum_sat_ranges("other", endpoint)
            .is_none());
        assert!(wallet
            .verified_electrum_sat_ranges(&url, if endpoint == a { b } else { a })
            .is_none());
        let ranges = wallet.verified_electrum_sat_ranges(&url, endpoint);
        if payment_endpoint == endpoint {
            let expected=include.iter().map(|i|json!({"outpoint":format!("{txid}:{i}"),"ranges":rows[*i as usize]["sat_ranges"]})).collect::<Vec<_>>();
            assert_eq!(
                serde_json::from_str::<Value>(&ranges.unwrap()).unwrap(),
                json!(expected)
            );
        } else {
            assert!(ranges.is_none());
        }
        height.assert_async().await;
        proof.assert_async().await;
        outputs.assert_async().await;
    }

    // Even identical endpoint strings cannot unify distinct transports.
    let vault = as_electrum(update(&wallet, &tx, &[1]), b);
    let payment = CurrentStateUpdate {
        provider: Some(ReadProvider::Esplora(b.into())),
        update: bdk_wallet::Update {
            chain: vault.update.chain.clone(),
            ..Default::default()
        },
        outputs: Default::default(),
        active_scripts: Default::default(),
    };
    wallet.apply_current_state(vault, Some(payment)).unwrap();
    prepare(&mut server, 201, Some(9), json!([rows[1]])).await;
    wallet
        .apply_reconciled_ord_holdings(read(&wallet, &server).await.unwrap())
        .unwrap();
    assert!(wallet.verified_electrum_sat_ranges(&url, b).is_none());
    assert!(wallet.verified_sat_ranges(&url, b).is_none());
}

#[tokio::test]
async fn electrum_rejects_incomplete_input_and_wrong_ord_anchor() {
    use crate::current_state::CurrentStateUpdate;
    let (mut wallet, tx) = funded();
    let endpoint = "ssl://node.example:50002";
    let mut server = Server::new_with_opts_async(Default::default()).await;
    let url = server.url();
    let _scope = crate::backend_pacing::test_scope::isolate(&url);
    for address in ["", " ", " endpoint", endpoint] {
        let mut data = update(&wallet, &tx, &[0]);
        if address == endpoint {
            data.update.tx_update.txs.clear();
        }
        assert!(CurrentStateUpdate::from_complete_electrum_read(
            data.update,
            data.outputs,
            data.active_scripts,
            address
        )
        .is_err());
    }
    assert!(CurrentStateUpdate::from_complete_electrum_read(
        Default::default(),
        Default::default(),
        Default::default(),
        endpoint
    )
    .is_err());
    for hash in [7, 8] {
        let data = update(&wallet, &tx, &[0]);
        let base = CurrentStateUpdate::from_complete_electrum_read(
            data.update,
            data.outputs,
            data.active_scripts,
            endpoint,
        )
        .unwrap();
        wallet.apply_current_state(base, None).unwrap();
        let mut rows = sat_entries(&wallet, &tx);
        if hash == 7 {
            rows.as_array_mut().unwrap().truncate(1);
        } else {
            rows = json!([]);
        }
        prepare(&mut server, 200, Some(hash), rows).await;
        if hash == 7 {
            wallet
                .apply_reconciled_ord_holdings(read(&wallet, &server).await.unwrap())
                .unwrap();
            assert!(wallet
                .verified_electrum_sat_ranges(&url, endpoint)
                .is_some());
        } else {
            assert!(read(&wallet, &server).await.is_err());
            assert!(wallet
                .verified_electrum_sat_ranges(&url, endpoint)
                .is_none());
        }
    }
}
