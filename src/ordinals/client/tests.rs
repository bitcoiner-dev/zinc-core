use super::{
    classify_rare_sats, parse_offers_payload, parse_runes_balances_value, validate_sat_ranges,
    OrdClient, OrdError, OutputResponse, OUTPUTS_MAX_CONCURRENCY,
};
use crate::backend_error::{BackendFailureCategoryV1, BackendOperationV1};
use futures_util::{StreamExt, TryStreamExt};

fn bulk_id(n: u32) -> String {
    format!("{}i{n}", "11".repeat(32))
}
fn bulk_detail(n: u32) -> serde_json::Value {
    serde_json::json!({"id": bulk_id(n), "number": n,
        "satpoint": format!("{}:0:0", "22".repeat(32)), "value": 330})
}

#[tokio::test]
async fn bulk_inscriptions_chunks_and_preserves_explicit_selection_across_clones() {
    use super::INSCRIPTIONS_BATCH;
    let total = INSCRIPTIONS_BATCH + 1;
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let probe = server
        .mock("POST", "/inscriptions")
        .match_body("[]")
        .with_body("[]")
        .expect(0)
        .create_async()
        .await;
    let ids: Vec<_> = (0..total as u32).map(bulk_id).collect();
    let first = server
        .mock("POST", "/inscriptions")
        .match_body(
            serde_json::to_string(&ids[..INSCRIPTIONS_BATCH])
                .unwrap()
                .as_str(),
        )
        .with_body(
            serde_json::to_string(
                &(0..INSCRIPTIONS_BATCH as u32)
                    .rev()
                    .map(bulk_detail)
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
        )
        .expect(1)
        .create_async()
        .await;
    let last = server
        .mock("POST", "/inscriptions")
        .match_body(
            serde_json::to_string(&ids[INSCRIPTIONS_BATCH..])
                .unwrap()
                .as_str(),
        )
        .with_body(serde_json::to_string(&vec![bulk_detail(INSCRIPTIONS_BATCH as u32)]).unwrap())
        .expect(2)
        .create_async()
        .await;
    let client = OrdClient::new(server.url()).with_bulk_inscriptions();
    assert_eq!(
        client.get_inscriptions_bounded(&ids).await.unwrap().len(),
        total
    );
    client
        .clone()
        .get_inscriptions_bounded(&ids[INSCRIPTIONS_BATCH..])
        .await
        .unwrap();
    probe.assert_async().await;
    first.assert_async().await;
    last.assert_async().await;
}

#[tokio::test]
async fn bulk_inscriptions_unknown_provider_never_probes_or_requires_bulk() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let post = server
        .mock("POST", "/inscriptions")
        .with_status(403)
        .expect(0)
        .create_async()
        .await;
    let get = server
        .mock("GET", format!("/inscription/{}", bulk_id(0)).as_str())
        .with_body(bulk_detail(0).to_string())
        .expect(2)
        .create_async()
        .await;
    let client = OrdClient::new(server.url());
    for _ in 0..2 {
        client
            .get_inscriptions_bounded(&[bulk_id(0)])
            .await
            .unwrap();
    }
    post.assert_async().await;
    get.assert_async().await;
}

#[tokio::test]
async fn bulk_inscriptions_errors_never_fall_back_or_retry() {
    for status in [400, 401, 403, 404, 405, 429, 500, 501, 503] {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let post = server
            .mock("POST", "/inscriptions")
            .with_status(status)
            .expect(1)
            .create_async()
            .await;
        let get = server
            .mock("GET", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        assert!(OrdClient::new(server.url())
            .with_bulk_inscriptions()
            .get_inscriptions_bounded(&[bulk_id(0)])
            .await
            .is_err());
        post.assert_async().await;
        get.assert_async().await;
    }
}

#[tokio::test]
async fn bulk_inscriptions_rejects_bad_coverage_and_payloads() {
    for body in [
        "[]".to_owned(),
        "null".to_owned(),
        "invalid".to_owned(),
        serde_json::json!([bulk_detail(1)]).to_string(),
        serde_json::json!([bulk_detail(0), bulk_detail(0)]).to_string(),
        " ".repeat(super::INSCRIPTIONS_RESPONSE_LIMIT + 1),
    ] {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        server
            .mock("POST", "/inscriptions")
            .match_body("[]")
            .with_body("[]")
            .create_async()
            .await;
        let bad = server
            .mock("POST", "/inscriptions")
            .match_body(serde_json::json!([bulk_id(0)]).to_string().as_str())
            .with_body(body)
            .expect(1)
            .create_async()
            .await;
        let get = server
            .mock("GET", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        assert!(OrdClient::new(server.url())
            .with_bulk_inscriptions()
            .get_inscriptions_bounded(&[bulk_id(0)])
            .await
            .is_err());
        bad.assert_async().await;
        get.assert_async().await;
    }
}

#[tokio::test]
async fn bulk_inscriptions_data_404_is_not_capability_failure() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    server
        .mock("POST", "/inscriptions")
        .match_body("[]")
        .with_body("[]")
        .create_async()
        .await;
    let bad = server
        .mock("POST", "/inscriptions")
        .match_body(serde_json::json!([bulk_id(0)]).to_string().as_str())
        .with_status(404)
        .expect(1)
        .create_async()
        .await;
    let get = server
        .mock("GET", mockito::Matcher::Any)
        .expect(0)
        .create_async()
        .await;
    assert!(OrdClient::new(server.url())
        .with_bulk_inscriptions()
        .get_inscriptions_bounded(&[bulk_id(0)])
        .await
        .is_err());
    bad.assert_async().await;
    get.assert_async().await;
}

#[tokio::test]
async fn bulk_inscriptions_resolver_binds_details_to_validated_outputs() {
    for case in [
        "valid",
        "wrong-output",
        "offset-outside",
        "wrong-value",
        "duplicate-output-id",
    ] {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let op = format!("{}:0", "22".repeat(32));
        let ids = if case == "duplicate-output-id" {
            vec![bulk_id(0), bulk_id(0)]
        } else {
            vec![bulk_id(0)]
        };
        server
            .mock("POST", "/outputs")
            .with_body(
                serde_json::json!([{"indexed":true, "outpoint":op,
                "transaction":"22".repeat(32), "value":330, "sat_ranges":[[10,340]],
                "inscriptions":ids, "runes":{}}])
                .to_string(),
            )
            .create_async()
            .await;
        server
            .mock("POST", "/inscriptions")
            .match_body("[]")
            .with_body("[]")
            .create_async()
            .await;
        let mut detail = bulk_detail(0);
        if case == "wrong-output" {
            detail["satpoint"] = format!("{}:1:0", "22".repeat(32)).into();
        }
        if case == "offset-outside" {
            detail["satpoint"] = format!("{}:0:330", "22".repeat(32)).into();
        }
        if case == "wrong-value" {
            detail["value"] = 331.into();
        }
        server
            .mock("POST", "/inscriptions")
            .match_body(serde_json::json!([bulk_id(0)]).to_string().as_str())
            .with_body(serde_json::json!([detail]).to_string())
            .create_async()
            .await;
        let result = OrdClient::new(server.url())
            .with_bulk_inscriptions()
            .resolve_assets_for_utxos(&[(op, 330)])
            .await;
        if case == "valid" {
            assert_eq!(result.unwrap().inscriptions.len(), 1);
        } else {
            assert!(result.is_err(), "{case}");
        }
    }
}

#[tokio::test]
async fn bulk_inscriptions_rejects_oversized_chunked_response() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let post = server
        .mock("POST", "/inscriptions")
        .match_body(serde_json::json!([bulk_id(0)]).to_string().as_str())
        .with_chunked_body(|writer| {
            writer.write_all(&vec![b' '; super::INSCRIPTIONS_RESPONSE_LIMIT + 1])
        })
        .expect(1)
        .create_async()
        .await;
    let get = server
        .mock("GET", mockito::Matcher::Any)
        .expect(0)
        .create_async()
        .await;
    assert!(OrdClient::new(server.url())
        .with_bulk_inscriptions()
        .get_inscriptions_bounded(&[bulk_id(0)])
        .await
        .is_err());
    post.assert_async().await;
    get.assert_async().await;
}

#[tokio::test]
async fn owned_outputs_reconcile_provided_address_and_preserve_legacy_omission() {
    use crate::{WalletBuilder, ZincMnemonic};
    use bitcoin::{Address, Network};
    let mnemonic = ZincMnemonic::parse("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
    let wallet = WalletBuilder::from_mnemonic(Network::Regtest, &mnemonic)
        .build()
        .unwrap();
    let address = wallet.peek_taproot_address(0);
    let op = format!("{}:0", "22".repeat(32));
    let scripts = [(op.clone(), address.script_pubkey())].into();
    for case in [
        "valid",
        "absent",
        "different",
        "wrong-network",
        "wrong-value",
        "missing",
        "duplicate",
    ] {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let mut entry = serde_json::json!({"indexed":true,"outpoint":op,"transaction":"22".repeat(32),
            "value":330,"sat_ranges":[[10,340]],"inscriptions":[],"runes":{},"address":address.to_string()});
        if case == "absent" {
            entry.as_object_mut().unwrap().remove("address");
        }
        if case == "different" {
            entry["address"] = wallet.peek_taproot_address(1).to_string().into();
        }
        if case == "wrong-network" {
            entry["address"] = Address::from_script(&address.script_pubkey(), Network::Bitcoin)
                .unwrap()
                .to_string()
                .into();
        }
        if case == "wrong-value" {
            entry["value"] = 331.into();
        }
        let entries = match case {
            "missing" => vec![],
            "duplicate" => vec![entry.clone(), entry],
            _ => vec![entry],
        };
        server
            .mock("POST", "/outputs")
            .with_body(serde_json::to_string(&entries).unwrap())
            .create_async()
            .await;
        let result = OrdClient::new(server.url())
            .resolve_assets_for_owned_utxos(&[(op.clone(), 330)], &scripts, Network::Regtest)
            .await;
        assert_eq!(result.is_ok(), matches!(case, "valid" | "absent"), "{case}");
    }
}

// Real sockets prove both endpoint families dispatch before either completes.
// Each delayed handler fails if its sibling never arrives; no timing speedup is inferred.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn output_metadata_families_overlap_without_a_chunk_barrier() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{Arc, Condvar, Mutex},
        time::{Duration, Instant},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let _pacing = crate::backend_pacing::test_scope::isolate(&url);
    listener.set_nonblocking(true).unwrap();
    let arrivals = Arc::new((Mutex::new(0usize), Condvar::new()));
    let shared = arrivals.clone();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut handlers = Vec::new();
        while handlers.len() < 3 && Instant::now() < deadline {
            let Ok((mut socket, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            // Accepted sockets inherit O_NONBLOCK on macOS. The handlers
            // use blocking reads with a deadline on every platform.
            socket.set_nonblocking(false).unwrap();
            let shared = shared.clone();
            handlers.push(std::thread::spawn(move || {
                socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut bytes = Vec::new(); let mut byte = [0u8;1];
                while !bytes.ends_with(b"\r\n\r\n") { socket.read_exact(&mut byte).unwrap(); bytes.push(byte[0]); }
                let request = String::from_utf8(bytes).unwrap();
                let body = if request.starts_with("POST /outputs ") {
                    serde_json::json!([{"indexed":true,"outpoint":format!("{}:0","22".repeat(32)),
                        "transaction":"22".repeat(32),"value":330,"sat_ranges":[[10,340]],
                        "inscriptions":[bulk_id(0)],"runes":{"TEST":{"amount":1,"divisibility":0}}}]).to_string()
                } else {
                    let (lock, wake) = &*shared;
                    let mut count = lock.lock().unwrap(); *count += 1; wake.notify_all();
                    let (count, _) = wake.wait_timeout_while(count, Duration::from_secs(2), |n| *n < 2).unwrap();
                    if *count < 2 { socket.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap(); return; }
                    if request.starts_with("GET /rune/TEST ") { serde_json::json!({"id":"1:0","entry":{"spaced_rune":"TEST","divisibility":0}}).to_string() }
                    else { assert!(request.starts_with(&format!("GET /inscription/{} ",bulk_id(0)))); bulk_detail(0).to_string() }
                };
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).as_bytes()).unwrap();
            }));
        }
        for handler in handlers {
            handler.join().unwrap();
        }
    });
    let result = OrdClient::new(url)
        .resolve_assets_for_utxos(&[(format!("{}:0", "22".repeat(32)), 330)])
        .await;
    server.join().unwrap();
    assert_eq!(*arrivals.0.lock().unwrap(), 2);
    let assets = result.unwrap();
    assert_eq!(assets.inscriptions.len(), 1);
    assert_eq!(
        assets.outpoint_runes.values().next().unwrap()[0],
        ("1:0".into(), 1)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_details_replenish_bounded_reads_and_keep_input_order() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{Arc, Condvar, Mutex},
        time::{Duration, Instant},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let _pacing = crate::backend_pacing::test_scope::isolate(&url);
    listener.set_nonblocking(true).unwrap();
    // (active, maximum, fifth-started): the first request waits for the fifth.
    // A chunk barrier or ordered buffer would fail instead of progressing.
    let state = Arc::new((Mutex::new((0usize, 0usize, false)), Condvar::new()));
    let shared = state.clone();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut handlers = Vec::new();
        while handlers.len() < 5 && Instant::now() < deadline {
            let Ok((mut socket, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            // Match the blocking handler contract on macOS as well as Linux.
            socket.set_nonblocking(false).unwrap();
            let shared = shared.clone();
            handlers.push(std::thread::spawn(move || {
                socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut bytes = Vec::new(); let mut byte = [0u8;1];
                while !bytes.ends_with(b"\r\n\r\n") { socket.read_exact(&mut byte).unwrap(); bytes.push(byte[0]); }
                let request = String::from_utf8(bytes).unwrap();
                let n: u32 = request.split_whitespace().nth(1).unwrap().rsplit_once('i').unwrap().1.parse().unwrap();
                let (lock,wake) = &*shared;
                let mut counters = lock.lock().unwrap(); counters.0 += 1; counters.1 = counters.1.max(counters.0);
                if n==4 { counters.2=true; wake.notify_all(); }
                if n==0 {
                    let (next,_) = wake.wait_timeout_while(counters,Duration::from_secs(2),|s| !s.2).unwrap();counters=next;
                    if !counters.2 { counters.0-=1; socket.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap(); return; }
                }
                let body = bulk_detail(n).to_string();
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).as_bytes()).unwrap();
                counters.0-=1;
            }));
        }
        for handler in handlers {
            handler.join().unwrap();
        }
    });
    let ids: Vec<String> = (0..5).map(bulk_id).collect();
    let result = OrdClient::new(url)
        .get_inscriptions_bounded_with_concurrency(&ids, 4)
        .await;
    server.join().unwrap();
    let state = state.0.lock().unwrap();
    assert!(state.2);
    assert!(state.1 <= 4);
    assert_eq!(
        result
            .unwrap()
            .into_iter()
            .map(|i| i.id)
            .collect::<Vec<_>>(),
        ids
    );
}

async fn try_collect_bounded<I, F, Fut, T, E>(
    items: I,
    max_concurrency: usize,
    fetch: F,
) -> Result<Vec<T>, E>
where
    I: IntoIterator,
    F: FnMut(I::Item) -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    futures_util::stream::iter(items)
        .map(fetch)
        .buffer_unordered(max_concurrency.max(1))
        .try_collect()
        .await
}

#[tokio::test]
async fn outputs_scheduler_never_exceeds_its_request_bound() {
    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
    let collector = tokio::spawn(async move {
        try_collect_bounded(0_u8..10, OUTPUTS_MAX_CONCURRENCY, move |item| {
            let started_tx = started_tx.clone();
            async move {
                let (release_tx, release_rx) = tokio::sync::oneshot::channel();
                started_tx.send(release_tx).expect("observer remains alive");
                release_rx.await.expect("request released");
                Ok::<u8, ()>(item)
            }
        })
        .await
    });

    let mut active = Vec::new();
    for _ in 0..OUTPUTS_MAX_CONCURRENCY {
        active.push(started_rx.recv().await.expect("initial request starts"));
    }
    assert!(matches!(
        started_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));

    for _ in OUTPUTS_MAX_CONCURRENCY..10 {
        active
            .pop()
            .expect("active request")
            .send(())
            .expect("release succeeds");
        active.push(started_rx.recv().await.expect("one replacement starts"));
        assert!(active.len() <= OUTPUTS_MAX_CONCURRENCY);
    }
    for release in active {
        release.send(()).expect("release succeeds");
    }

    let mut values = collector
        .await
        .expect("collector task joins")
        .expect("requests succeed");
    values.sort_unstable();
    assert_eq!(values, (0_u8..10).collect::<Vec<_>>());
}

#[tokio::test]
async fn address_404_is_characterized_as_an_empty_asset_snapshot() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let mock = server
        .mock("GET", "/address/bc1ptest")
        .with_status(404)
        .expect(1)
        .create_async()
        .await;

    let snapshot = OrdClient::new(server.url())
        .get_address_asset_snapshot("bc1ptest")
        .await
        .expect("address 404 is currently treated as empty");

    assert_eq!(snapshot.inscription_ids.len(), 0);
    assert_eq!(snapshot.outputs.len(), 0);
    assert_eq!(snapshot.rune_balances.len(), 0);
    mock.assert_async().await;
}

#[tokio::test]
async fn ord_rate_limit_preserves_status_and_bounded_retry_after() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let mock = server
        .mock("GET", "/blockheight")
        .with_status(429)
        .with_header("retry-after", "90")
        .expect(1)
        .create_async()
        .await;

    let error = OrdClient::new(server.url())
        .get_indexing_height()
        .await
        .expect_err("429 must fail");

    let OrdError::Backend(failure) = error else {
        panic!("expected typed backend failure");
    };
    assert_eq!(failure.category, BackendFailureCategoryV1::RateLimited);
    assert_eq!(failure.operation, BackendOperationV1::BlockHeight);
    assert_eq!(failure.upstream_status, Some(429));
    assert_eq!(failure.retry_after_ms, Some(90_000));
    mock.assert_async().await;
}

#[tokio::test]
async fn ord_service_unavailable_is_not_retried_by_the_client() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let mock = server
        .mock("GET", "/blockheight")
        .with_status(503)
        .expect(1)
        .create_async()
        .await;

    let error = OrdClient::new(server.url())
        .get_indexing_height()
        .await
        .expect_err("503 must fail");

    let OrdError::Backend(failure) = error else {
        panic!("expected typed backend failure");
    };
    assert_eq!(failure.category, BackendFailureCategoryV1::Unavailable);
    assert_eq!(failure.upstream_status, Some(503));
    mock.assert_async().await;
}

#[tokio::test]
async fn malformed_blockheight_is_typed_invalid_response() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let mock = server
        .mock("GET", "/blockheight")
        .with_status(200)
        .with_body("not-a-height")
        .expect(1)
        .create_async()
        .await;

    let error = OrdClient::new(server.url())
        .get_indexing_height()
        .await
        .expect_err("invalid height must fail");

    let OrdError::Backend(failure) = error else {
        panic!("expected typed backend failure");
    };
    assert_eq!(failure.category, BackendFailureCategoryV1::InvalidResponse);
    mock.assert_async().await;
}

#[tokio::test]
async fn malformed_address_json_is_typed_invalid_response() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let mock = server
        .mock("GET", "/address/bc1ptest")
        .with_status(200)
        .with_body("not-json")
        .expect(1)
        .create_async()
        .await;

    let error = OrdClient::new(server.url())
        .get_address_asset_snapshot("bc1ptest")
        .await
        .expect_err("malformed JSON must fail");

    let OrdError::Backend(failure) = error else {
        panic!("expected typed backend failure");
    };
    assert_eq!(failure.category, BackendFailureCategoryV1::InvalidResponse);
    mock.assert_async().await;
}

#[tokio::test]
async fn incomplete_bulk_outputs_fail_closed() {
    let outpoint = "6fb976ab49dcec017f1e201e84395983204ae1a7c2abf7ced0a85d692e442799:0";
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let mock = server
        .mock("POST", "/outputs")
        .with_status(200)
        .with_body("[]")
        .expect(1)
        .create_async()
        .await;

    let error = OrdClient::new(server.url())
        .resolve_assets_for_outpoints(&[outpoint.to_string()])
        .await
        .expect_err("missing requested output must fail closed");

    let OrdError::Backend(failure) = error else {
        panic!("expected typed backend failure");
    };
    assert_eq!(failure.category, BackendFailureCategoryV1::InvalidResponse);
    mock.assert_async().await;
}

#[tokio::test]
async fn ord_transport_failure_is_typed_offline() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral listener");
    let address = listener.local_addr().expect("listener address");
    drop(listener);
    let base_url = format!("http://{address}");

    let error = OrdClient::new(base_url)
        .get_indexing_height()
        .await
        .expect_err("closed server must fail");

    let OrdError::Backend(failure) = error else {
        panic!("expected typed backend failure");
    };
    assert_eq!(failure.category, BackendFailureCategoryV1::Offline);
}

#[test]
fn classifies_non_common_sats_without_scanning_the_range() {
    let uncommon = classify_rare_sats(&[(5_000_000_000, 10_000_000_000)])
        .expect("block-one first sat is uncommon");
    assert_eq!(uncommon.count, 1);
    assert_eq!(uncommon.highest_rarity, "uncommon");

    let mixed = classify_rare_sats(&[(0, 10_000_000_001)])
        .expect("genesis and later block boundaries are protected");
    assert_eq!(mixed.count, 3);
    assert_eq!(mixed.highest_rarity, "mythic");

    assert!(classify_rare_sats(&[(1, 5_000_000_000)]).is_none());
}

#[test]
fn strict_sat_range_validation_matches_the_wallet_value() {
    let summary = validate_sat_ranges(
        "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098:0",
        Some(&[(5_000_000_000, 10_000_000_000)]),
        Some(5_000_000_000),
        5_000_000_000,
    )
    .expect("complete ranges");
    assert_eq!(summary.highest_rarity, "uncommon");

    for (ranges, returned, trusted, expected_reason) in [
        (None, Some(330), 330, "sat-ranges-missing"),
        (Some(&[][..]), Some(330), 330, "sat-ranges-empty"),
        (Some(&[(10, 20)][..]), Some(9), 10, "wallet-value-mismatch"),
        (
            Some(&[(10, 19)][..]),
            Some(10),
            10,
            "sat-range-coverage-mismatch",
        ),
        (
            Some(&[(10, 20), (19, 21)][..]),
            Some(12),
            12,
            "sat-ranges-overlap",
        ),
    ] {
        let error = validate_sat_ranges("00:0", ranges, returned, trusted)
            .expect_err("unsafe response must fail closed");
        assert_eq!(error.to_string(), "ORD_RARE_SAT_PROTECTION_UNVERIFIED");
        match error {
            OrdError::RareSatProtectionUnverified { reason } => {
                assert_eq!(reason, expected_reason);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }
}

#[test]
fn output_response_accepts_null_asset_fields() {
    let output: OutputResponse =
        serde_json::from_str(r#"{"inscriptions":null,"runes":null}"#).unwrap();

    assert!(output.inscriptions.is_none());
    assert!(!output.has_protected_assets());
}

#[test]
fn validate_sat_ranges_fails_closed_without_oom_on_epoch_32_range() {
    // Epoch 32 has subsidy == 1 sat/block (210,000 non-common sats in a single
    // 210,000-sat range). Must fail closed immediately without materializing 210k entries.
    let epoch32_start = ordinals::Epoch(32).starting_sat().n();
    let epoch32_end = ordinals::Epoch(33).starting_sat().n();
    let value = epoch32_end - epoch32_start;
    assert_eq!(value, 210_000);

    let started = std::time::Instant::now();
    let err = validate_sat_ranges(
        "00:0",
        Some(&[(epoch32_start, epoch32_end)]),
        Some(value),
        value,
    )
    .expect_err("Epoch 32 giant range must fail closed instead of allocating 210k entries");
    assert!(
        started.elapsed() < std::time::Duration::from_millis(50),
        "OOM guard must reject in O(1), took {:?}",
        started.elapsed()
    );
    match err {
        OrdError::RareSatProtectionUnverified { reason } => {
            assert_eq!(reason, "rare-sat-count-exceeds-limit");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // OutputResponse::has_protected_assets stays allocation-free and returns true.
    let output = OutputResponse {
        indexed: Some(true),
        address: None,
        outpoint: None,
        transaction: None,
        value: Some(value),
        sat_ranges: Some(vec![(epoch32_start, epoch32_end)]),
        inscriptions: Some(Vec::new()),
        eligible_for_reuse: false,
        runes: serde_json::Value::Null,
    };
    assert!(output.has_protected_assets());
}

#[test]
fn output_response_treats_non_empty_runes_array_as_protected() {
    let output: OutputResponse =
        serde_json::from_str(r#"{"inscriptions":[],"runes":["abc"]}"#).unwrap();

    assert!(output.has_protected_assets());
}

#[test]
fn offers_payload_supports_wrapped_object_shape() {
    let offers = parse_offers_payload(r#"{"offers":["bG...==","aG...=="]}"#)
        .expect("wrapped payload should parse");

    assert_eq!(offers, vec!["bG...==".to_string(), "aG...==".to_string()]);
}

#[test]
fn offers_payload_supports_bare_array_shape() {
    let offers =
        parse_offers_payload(r#"["bG...==","aG...=="]"#).expect("bare payload should parse");

    assert_eq!(offers, vec!["bG...==".to_string(), "aG...==".to_string()]);
}

#[test]
fn offers_payload_rejects_non_string_entries() {
    let err = parse_offers_payload(r#"{"offers":["ok", 1]}"#).expect_err("must fail");
    let OrdError::Backend(failure) = err else {
        panic!("expected typed backend failure");
    };
    assert_eq!(failure.category, BackendFailureCategoryV1::InvalidResponse);
    assert_eq!(failure.operation, BackendOperationV1::Offers);
}

#[test]
fn output_response_maps_to_output_details() {
    let output: OutputResponse = serde_json::from_str(
        r#"{
            "address":"bcrt1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8m3djv",
            "value":330,
            "outpoint":"6fb976ab49dcec017f1e201e84395983204ae1a7c2abf7ced0a85d692e442799:0",
            "inscriptions":["abc123i0"],
            "runes":{}
        }"#,
    )
    .expect("valid output");

    let details = output
        .into_output_details("6fb976ab49dcec017f1e201e84395983204ae1a7c2abf7ced0a85d692e442799:0")
        .expect("details");
    assert_eq!(
        details.outpoint,
        "6fb976ab49dcec017f1e201e84395983204ae1a7c2abf7ced0a85d692e442799:0"
    );
    assert_eq!(details.value, 330);
    assert_eq!(
        details.address,
        "bcrt1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8m3djv"
    );
    assert_eq!(details.inscriptions, vec!["abc123i0".to_string()]);
}

#[test]
fn output_response_requires_address_and_value_for_details() {
    let output: OutputResponse =
        serde_json::from_str(r#"{"inscriptions":[],"runes":[]}"#).expect("parse response");
    let err = output
        .into_output_details("6fb976ab49dcec017f1e201e84395983204ae1a7c2abf7ced0a85d692e442799:0")
        .expect_err("must fail");
    let OrdError::Backend(failure) = err else {
        panic!("expected typed backend failure");
    };
    assert_eq!(failure.category, BackendFailureCategoryV1::InvalidResponse);
    assert_eq!(failure.operation, BackendOperationV1::Outputs);
}

#[test]
fn parse_runes_balances_supports_address_tuple_shape() {
    let value: serde_json::Value = serde_json::json!([
        ["NO•ORDINARY•KIND", "150000", "🚪"],
        ["NO•ORDINARY•KIND", "50000", "🚪"],
        ["SECOND", 5]
    ]);

    let balances = parse_runes_balances_value(&value);
    assert_eq!(balances.len(), 2);
    assert_eq!(balances[0].rune, "NO•ORDINARY•KIND");
    assert_eq!(balances[0].amount, "200000");
    assert_eq!(balances[0].symbol.as_deref(), Some("🚪"));
    assert_eq!(balances[1].rune, "SECOND");
    assert_eq!(balances[1].amount, "5");
}

#[test]
fn parse_runes_balances_supports_output_object_shape() {
    let value: serde_json::Value = serde_json::json!({
        "NO•ORDINARY•KIND": {
            "amount": 150_000,
            "divisibility": 0,
            "symbol": "🚪"
        },
        "SECOND": {
            "amount": "42"
        }
    });

    let balances = parse_runes_balances_value(&value);
    assert_eq!(balances.len(), 2);
    assert_eq!(balances[0].rune, "NO•ORDINARY•KIND");
    assert_eq!(balances[0].amount, "150000");
    assert_eq!(balances[0].divisibility, Some(0));
    assert_eq!(balances[0].symbol.as_deref(), Some("🚪"));
    assert_eq!(balances[1].rune, "SECOND");
    assert_eq!(balances[1].amount, "42");
}

#[test]
fn parse_runes_balances_handles_null_and_empty_shapes() {
    let null_balances = parse_runes_balances_value(&serde_json::Value::Null);
    assert_eq!(null_balances.len(), 0);

    let empty_array_balances = parse_runes_balances_value(&serde_json::json!([]));
    assert_eq!(empty_array_balances.len(), 0);

    let empty_object_balances = parse_runes_balances_value(&serde_json::json!({}));
    assert_eq!(empty_object_balances.len(), 0);
}

#[test]
fn parse_runes_balances_ignores_malformed_entries() {
    let tuple_shape: serde_json::Value = serde_json::json!([
        ["NO•ORDINARY•KIND", "not-a-number", "🚪"],
        ["", "10"],
        ["GOOD•RUNE", "25"]
    ]);

    let tuple_balances = parse_runes_balances_value(&tuple_shape);
    assert_eq!(tuple_balances.len(), 1);
    assert_eq!(tuple_balances[0].rune, "GOOD•RUNE");
    assert_eq!(tuple_balances[0].amount, "25");

    let object_shape: serde_json::Value = serde_json::json!({
        "BAD•RUNE": { "amount": "oops" },
        "": { "amount": "10" },
        "GOOD•RUNE": { "amount": 7, "divisibility": 0 }
    });

    let object_balances = parse_runes_balances_value(&object_shape);
    assert_eq!(object_balances.len(), 1);
    assert_eq!(object_balances[0].rune, "GOOD•RUNE");
    assert_eq!(object_balances[0].amount, "7");
    assert_eq!(object_balances[0].divisibility, Some(0));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn get_inscription_content_fetches_body_and_content_type() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let _mock = server
        .mock("GET", "/content/abc123i0")
        .with_status(200)
        .with_header("content-type", "image/png")
        .with_body(vec![0u8, 1, 2, 3])
        .create_async()
        .await;

    let client = OrdClient::new(server.url());
    let content = client
        .get_inscription_content("abc123i0")
        .await
        .expect("content");

    assert_eq!(content.content_type.as_deref(), Some("image/png"));
    assert_eq!(content.bytes, vec![0u8, 1, 2, 3]);
}

// Ord serializes u128 rune quantities as bare JSON numbers. A mainnet rune
// such as BESADA (divisibility 16, premine 2.1e23) exceeds u64; without exact
// handling the amount became `2.1e23`, was dropped, and failed wallet sync.
const WIDE_AMOUNT: &str = "210000000000000000000000";

#[test]
fn wide_json_integers_are_quoted_exactly_and_nothing_else_changes() {
    use super::quote_wide_json_integers;
    use std::borrow::Cow;
    let unchanged = br#"{"value":18446744073709551615,"n":-9223372036854775808,"f":1.5e300,"s":"210000000000000000000000","e":"\"99999999999999999999"}"#;
    assert!(matches!(
        quote_wide_json_integers(unchanged),
        Cow::Borrowed(_)
    ));

    let wide = format!(
        r#"{{"a":{WIDE_AMOUNT},"b":[18446744073709551616, -9223372036854775809],"c":"x\"{WIDE_AMOUNT}","d":1}}"#
    );
    let quoted = quote_wide_json_integers(wide.as_bytes());
    let value: serde_json::Value = serde_json::from_slice(&quoted).unwrap();
    assert_eq!(value["a"], WIDE_AMOUNT);
    assert_eq!(value["b"][0], "18446744073709551616");
    assert_eq!(value["b"][1], "-9223372036854775809");
    assert_eq!(value["c"], format!("x\"{WIDE_AMOUNT}"));
    assert_eq!(value["d"], 1);

    // Typed in-range integers still deserialize as numbers.
    let output: OutputResponse = super::from_ord_json_slice(
        format!(r#"{{"value":330,"inscriptions":[],"runes":{{"BESADA":{{"amount":{WIDE_AMOUNT},"divisibility":16}}}}}}"#).as_bytes(),
    )
    .unwrap();
    assert_eq!(output.value, Some(330));
    assert_eq!(
        parse_runes_balances_value(&output.runes)[0].amount,
        WIDE_AMOUNT
    );
}

#[test]
fn wide_integer_conversion_preserves_invalid_json_errors() {
    for body in [
        format!(r#"{{"amount":0{WIDE_AMOUNT}}}"#),
        format!("[-0{WIDE_AMOUNT}]"),
        format!("{{{WIDE_AMOUNT} : null}}"),
        format!(r#"{{"ok":1,-{WIDE_AMOUNT}:2}}"#),
    ] {
        assert!(super::from_ord_json_slice::<serde_json::Value>(body.as_bytes()).is_err());
    }
}

#[tokio::test]
async fn owned_outputs_keep_rune_amounts_wider_than_u64() {
    use crate::{WalletBuilder, ZincMnemonic};
    use bitcoin::Network;
    let mnemonic = ZincMnemonic::parse("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
    let wallet = WalletBuilder::from_mnemonic(Network::Regtest, &mnemonic)
        .build()
        .unwrap();
    let address = wallet.peek_taproot_address(0);
    let op = format!("{}:0", "22".repeat(32));
    let scripts = [(op.clone(), address.script_pubkey())].into();
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    // Raw bodies: serde_json::json! cannot express the wide literal.
    server
        .mock("POST", "/outputs")
        .with_body(format!(
            r#"[{{"indexed":true,"outpoint":"{op}","transaction":"{tx}","value":330,"sat_ranges":[[10,340]],"inscriptions":[],"runes":{{"BESADA":{{"amount":{WIDE_AMOUNT},"divisibility":16,"symbol":"$"}}}},"address":"{address}"}}]"#,
            tx = "22".repeat(32),
        ))
        .create_async()
        .await;
    server
        .mock("GET", "/rune/BESADA")
        .with_body(format!(
            r#"{{"entry":{{"divisibility":16,"premine":{WIDE_AMOUNT},"spaced_rune":"BESADA","symbol":"$","terms":{{"amount":{WIDE_AMOUNT},"cap":340282366920938463463374607431768211455}}}},"id":"979739:1133","mintable":true}}"#
        ))
        .create_async()
        .await;

    let assets = OrdClient::new(server.url())
        .resolve_assets_for_owned_utxos(&[(op.clone(), 330)], &scripts, Network::Regtest)
        .await
        .expect("wide rune amounts must not fail ord sync");

    let wide: u128 = WIDE_AMOUNT.parse().unwrap();
    assert_eq!(
        assets.outpoint_runes[&op.parse().unwrap()],
        vec![("979739:1133".to_string(), wide)]
    );
    assert_eq!(assets.rune_balances.len(), 1);
    assert_eq!(assets.rune_balances[0].amount, WIDE_AMOUNT);
    let info = &assets.rune_infos["979739:1133"];
    assert_eq!(info.terms_amount.as_deref(), Some(WIDE_AMOUNT));
    assert_eq!(
        info.terms_cap.as_deref(),
        Some("340282366920938463463374607431768211455")
    );
}

#[tokio::test]
async fn address_snapshot_keeps_rune_amounts_wider_than_u64() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    server
        .mock("GET", "/address/bc1qtest")
        .with_body(format!(
            r#"{{"inscriptions":[],"outputs":[],"runes_balances":[["BESADA",{WIDE_AMOUNT},"$"]]}}"#
        ))
        .create_async()
        .await;
    let snapshot = OrdClient::new(server.url())
        .get_address_asset_snapshot("bc1qtest")
        .await
        .unwrap();
    assert_eq!(snapshot.rune_balances[0].amount, WIDE_AMOUNT);
}

#[test]
fn rune_terms_never_expose_a_rounded_float() {
    assert_eq!(
        super::json_amount_to_decimal_string(&serde_json::json!(2.1e23)),
        None
    );
    assert_eq!(
        super::json_amount_to_decimal_string(&serde_json::json!("0042")).as_deref(),
        Some("42")
    );
}
