//! Loopback tests hold multiple requests open and complete them in reverse.
//! The timeout is a deadlock guard, never a performance threshold.
use super::{funding, update, wallet};
use crate::{
    builder::configured_esplora_client, current_state::funding::read as read_funding, OrdClient,
    SyncSleeper,
};
use bdk_chain::{spk_client::SyncRequest, BlockId, CheckPoint};
use bdk_esplora::EsploraAsyncExt;
use bitcoin::{hashes::Hash, Amount, BlockHash, OutPoint, ScriptBuf, TxOut, Txid};
use serde_json::json;
use std::{
    collections::{BTreeSet, HashMap},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(10);

async fn listener() -> (
    TcpListener,
    String,
    crate::backend_pacing::test_scope::Guard,
) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", tcp.local_addr().unwrap());
    let guard = crate::backend_pacing::test_scope::isolate(&url);
    (tcp, url, guard)
}

async fn read(socket: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(socket.read_u8().await.unwrap());
        assert!(bytes.len() < 16384);
    }
    let header = String::from_utf8(bytes).unwrap();
    let size = header
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or_default();
    assert!(size <= 16384);
    let mut body = vec![0; size];
    socket.read_exact(&mut body).await.unwrap();
    (header, body)
}

async fn reply(socket: &mut TcpStream, body: &str, keep: bool) {
    let connection = if keep { "keep-alive" } else { "close" };
    let frame = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: {connection}\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(frame.as_bytes()).await.unwrap();
}

async fn accept(tcp: &TcpListener) -> (TcpStream, String, Vec<u8>) {
    let (mut stream, _) = tcp.accept().await.unwrap();
    let (header, body) = read(&mut stream).await;
    (stream, header, body)
}

#[tokio::test]
async fn parallel_outspends_bind_each_reply_to_its_own_ids() {
    use crate::current_state::funding::BATCH_IDS;
    let total = BATCH_IDS + 1;
    for broken in [false, true] {
        let (tcp, url, _scope) = listener().await;
        let client = configured_esplora_client(&url).unwrap();
        let mut w = wallet();
        let mut first = funding(&w);
        first.input[0].previous_output.vout = 0;
        let mut u = update(&w, &first, &[0]);
        for n in 0..total as u32 {
            let mut tx = first.clone();
            tx.input[0].previous_output.vout = n;
            let id = tx.compute_txid();
            u.update.tx_update.txouts.insert(
                tx.input[0].previous_output,
                TxOut {
                    value: Amount::from_sat(951_000),
                    script_pubkey: ScriptBuf::new(),
                },
            );
            if n != 0 {
                let anchor = u.update.tx_update.anchors.first().unwrap().0;
                u.update.tx_update.anchors.insert((anchor, id));
                u.update.tx_update.txs.push(tx.clone().into());
                u.outputs.insert(OutPoint::new(id, 0), tx.output[0].clone());
            }
        }
        let outputs = u.outputs.clone();
        w.apply_current_state(u, None).unwrap();
        let bodies = w.prepare_esplora_requests(false).taproot.bodies;
        assert_eq!(bodies.len(), total);
        let statuses = outputs
            .keys()
            .map(|op| {
                (
                    op.txid,
                    esplora_client::TxStatus {
                        confirmed: true,
                        block_height: Some(200),
                        block_time: Some(1000),
                        block_hash: Some(BlockHash::from_byte_array([7; 32])),
                    },
                )
            })
            .collect();
        let server = async {
            let mut pending = Vec::new();
            let mut sizes = Vec::new();
            let mut ids = BTreeSet::new();
            for _ in 0..2 {
                let (stream, h, _) = accept(&tcp).await;
                assert!(h.starts_with("GET /txs/outspends?txids="));
                assert!(h
                    .to_lowercase()
                    .contains("cache-control: no-cache, no-store"));
                let query = h
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .split_once('=')
                    .unwrap()
                    .1;
                let mut rows = Vec::new();
                for id in query.split(',') {
                    assert!(ids.insert(id.parse::<Txid>().unwrap()));
                    rows.push(json!([{"spent":false},{"spent":false}]));
                }
                sizes.push(rows.len());
                if broken && rows.len() == 1 {
                    rows[0] = json!([{"spent":false}]);
                }
                pending.push((stream, json!(rows).to_string()));
            }
            sizes.sort_unstable();
            assert_eq!(sizes, [1, BATCH_IDS]);
            assert_eq!(ids, outputs.keys().map(|op| op.txid).collect());
            for (mut stream, body) in pending.into_iter().rev() {
                reply(&mut stream, &body, false).await;
            }
        };
        let fetch = read_funding(bodies, true, &client, &outputs, &statuses, 2, 1000);
        let ((), result) = timeout(LIMIT, async { tokio::join!(server, fetch) })
            .await
            .unwrap();
        if broken {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap().txs.len(), total);
        }
    }
}

#[tokio::test]
async fn historical_hashes_overlap_and_skip_known_duplicate_and_future_heights() {
    let (tcp, url, _scope) = listener().await;
    let hash = |n: u8| BlockHash::from_byte_array([n; 32]);
    let mut txs = HashMap::new();
    for (n, h) in [2u8, 3, 3, 4, 9, 11].into_iter().enumerate() {
        let id = Txid::from_byte_array([n as u8 + 1; 32]);
        let tx = esplora_client::Tx {
            txid: id,
            version: 2,
            locktime: 0,
            vin: vec![],
            vout: vec![],
            size: 10,
            weight: 40,
            fee: 0,
            status: esplora_client::TxStatus {
                confirmed: true,
                block_height: Some(u32::from(h)),
                block_hash: Some(hash(h)),
                block_time: Some(1000),
            },
        };
        txs.insert(id, tx);
    }
    let cp = CheckPoint::new(BlockId {
        height: 2,
        hash: hash(2),
    });
    let req = SyncRequest::<()>::builder_at(1000)
        .chain_tip(cp)
        .txids(txs.keys().copied().collect::<Vec<_>>())
        .build();
    let client = configured_esplora_client(&url)
        .unwrap()
        .with_read_snapshot(txs, HashMap::new());
    let server = async {
        let (mut stream, h, _) = accept(&tcp).await;
        assert!(h.starts_with("GET /blocks "));
        let blocks: Vec<_> = [10u8, 9]
            .into_iter()
            .map(|n| {
                json!({
                    "height": n, "id": hash(n), "version": 1, "timestamp": 1000,
                    "tx_count": 1, "size": 10, "weight": 40, "merkle_root": "00".repeat(32),
                    "mediantime": 990, "nonce": 0, "bits": 0, "difficulty": 1.0
                })
            })
            .collect();
        reply(&mut stream, &json!(blocks).to_string(), false).await;
        let (mut stream, h, _) = accept(&tcp).await;
        assert!(h.starts_with("GET /block-height/2 "));
        reply(&mut stream, &hash(2).to_string(), false).await;
        let mut pending = Vec::new();
        for _ in 0..2 {
            let (stream, h, _) = accept(&tcp).await;
            let height = h
                .split_whitespace()
                .nth(1)
                .unwrap()
                .strip_prefix("/block-height/")
                .unwrap()
                .parse::<u8>()
                .unwrap();
            pending.push((height, stream));
        }
        pending.sort_by_key(|r| r.0);
        assert_eq!((pending[0].0, pending[1].0), (3, 4));
        for (n, mut stream) in pending.into_iter().rev() {
            reply(&mut stream, &hash(n).to_string(), false).await;
        }
    };
    let ((), result) = timeout(LIMIT, async { tokio::join!(server, client.sync(req, 2)) })
        .await
        .unwrap();
    let chain = result.unwrap().chain_update.unwrap();
    assert_eq!(chain.height(), 10);
    assert!(chain.get(11).is_none());
    for n in [2u8, 3, 4, 9, 10] {
        assert_eq!(chain.get(n.into()).unwrap().hash(), hash(n));
    }
}

#[tokio::test]
async fn parallel_ord_batches_keep_order_and_reject_partial_coverage() {
    use crate::ordinals::client::INSCRIPTIONS_BATCH;
    let total = INSCRIPTIONS_BATCH * 2 + 1;
    for broken in [false, true] {
        let (tcp, url, _scope) = listener().await;
        let client = OrdClient::new(url).with_bulk_inscriptions();
        let op = format!("{}:0", "22".repeat(32));
        let ids: Vec<_> = (0..total)
            .map(|n| format!("{}i{n}", "11".repeat(32)))
            .collect();
        let server = async {
            let (mut stream, h, _) = accept(&tcp).await;
            assert!(h.starts_with("POST /outputs "));
            reply(
                &mut stream,
                &json!([{"indexed":true,"outpoint":op,"transaction":"22".repeat(32),"value":330,
                "sat_ranges":[[10,340]],"inscriptions":ids,"runes":{}}])
                .to_string(),
                false,
            )
            .await;
            let mut pending = Vec::new();
            let mut seen = BTreeSet::new();
            for _ in 0..3 {
                let (stream, h, body) = accept(&tcp).await;
                assert!(h.starts_with("POST /inscriptions "));
                let batch: Vec<String> = serde_json::from_slice(&body).unwrap();
                let start = ids.iter().position(|i| i == &batch[0]).unwrap();
                assert!(seen.insert(start));
                assert_eq!(
                    batch,
                    &ids[start..(start + INSCRIPTIONS_BATCH).min(ids.len())]
                );
                let details: Vec<_> = batch
                    .iter()
                    .enumerate()
                    .map(|(i, id)| {
                        json!({
                            "id": id, "number": start + i,
                            "satpoint": format!("{op}:{}", start + i), "value": 330
                        })
                    })
                    .collect();
                pending.push((start, stream, details));
            }
            assert_eq!(
                seen,
                BTreeSet::from([0, INSCRIPTIONS_BATCH, INSCRIPTIONS_BATCH * 2])
            );
            pending.sort_by_key(|v| v.0);
            for (start, mut stream, mut details) in pending.into_iter().rev() {
                if broken && start == INSCRIPTIONS_BATCH {
                    details.pop();
                }
                reply(&mut stream, &json!(details).to_string(), false).await;
            }
        };
        let outputs = [(op.clone(), 330)];
        let fetch = client.resolve_assets_for_utxos(&outputs);
        let ((), result) = timeout(LIMIT, async { tokio::join!(server, fetch) })
            .await
            .unwrap();
        if broken {
            assert!(result.is_err());
        } else {
            assert_eq!(
                result
                    .unwrap()
                    .inscriptions
                    .into_iter()
                    .map(|i| i.id)
                    .collect::<Vec<_>>(),
                ids
            );
        }
    }
}

#[tokio::test]
async fn native_pools_reuse_connections_without_sharing_headers_or_observations() {
    let (tcp, url, _scope) = listener().await;
    // Repeated ordinary reads must return the new body on the same socket.
    // Distinct policies at exactly the same URL must use isolated connections.
    let server = async {
        let mut sockets = Vec::new();
        for (path, header) in [
            ("/blocks/tip/height", "cache-control: no-cache"),
            ("/blocks/tip/height", ""),
            ("/blockheight", ""),
            ("/blocks/tip/height", "x-test: isolated"),
            ("/blocks/tip/height", ""),
        ] {
            let (mut socket, h, _) = accept(&tcp).await;
            let check = |h: &str| {
                assert!(h.starts_with(&format!("GET {path} ")));
                let lower = h.to_lowercase();
                for name in ["cache-control:", "x-test:"] {
                    assert_eq!(lower.contains(name), header.starts_with(name));
                }
                assert!(lower.contains(header));
            };
            check(&h);
            reply(&mut socket, "100", true).await;
            if sockets.len() < 3 {
                let (h, _) = read(&mut socket).await;
                check(&h);
                reply(&mut socket, "101", true).await;
            }
            sockets.push(socket);
        }
    };
    let fetch = async {
        for expected in [100, 101] {
            assert_eq!(
                configured_esplora_client(&url)
                    .unwrap()
                    .get_height()
                    .await
                    .unwrap(),
                expected
            );
        }
        for expected in [100, 101] {
            let client = configured_esplora_client(&url)
                .unwrap()
                .for_funding_bodies();
            assert_eq!(client.get_height().await.unwrap(), expected);
        }
        for expected in [100, 101] {
            assert_eq!(
                OrdClient::new(url.clone())
                    .get_indexing_height()
                    .await
                    .unwrap(),
                expected
            );
        }
        for builder in [
            esplora_client::Builder::new(&url)
                .timeout(20)
                .header("x-test", "isolated"),
            esplora_client::Builder::new(&url).timeout(2),
        ] {
            let client = builder
                .max_retries(0)
                .build_async_with_sleeper::<SyncSleeper>()
                .unwrap();
            assert!(!client.supports_default_transport());
            assert_eq!(client.get_height().await.unwrap(), 100);
        }
    };
    timeout(LIMIT, async { tokio::join!(server, fetch) })
        .await
        .unwrap();
}

#[tokio::test]
async fn trusted_ranges_keep_original_offsets_and_reject_invalid_coverage() {
    let mut server = mockito::Server::new_async().await;
    let txid = "22".repeat(32);
    let op = format!("{txid}:0");
    let client = OrdClient::new(server.url());
    for (ranges, valid) in [
        (json!([[30, 40], [0, 20]]), true),
        (json!([[0, 20], [10, 20]]), false),
        (json!([[0, 29]]), false),
    ] {
        let mock = server
            .mock("POST", "/outputs")
            .with_body(
                json!([{"indexed":true,"outpoint":op,"transaction":txid,"value":30,
            "inscriptions":[],"runes":{},"sat_ranges":ranges}])
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;
        let outputs = [(op.clone(), 30)];
        let result = client.resolve_assets_for_utxos(&outputs).await;
        if valid {
            let assets = result.unwrap();
            let key = op.parse::<OutPoint>().unwrap();
            assert!(assets.protected_outpoints.contains(&key));
            let summary = &assets.rare_sat_outpoints[&key];
            assert_eq!(summary.count, 1);
            assert_eq!(summary.sats[0].offset, 10);
            assert_eq!(summary.sats[0].number, 0);
        } else {
            assert!(result.is_err());
        }
        mock.assert_async().await;
    }
}

#[test]
fn display_index_keeps_reinscription_pairs_and_rebuilds_after_removal() {
    use crate::ordinals::{Inscription, Satpoint};
    let mut w = wallet();
    let tx = funding(&w);
    w.apply_current_state(update(&w, &tx, &[0, 1]), None)
        .unwrap();
    let op = OutPoint::new(tx.compute_txid(), 0);
    let item = |n: u32, offset| Inscription {
        id: format!("{}i{n}", op.txid),
        number: 1,
        satpoint: Satpoint {
            outpoint: op,
            offset,
        },
        content_type: None,
        value: Some(50_000),
        content_length: None,
        timestamp: None,
    };
    let a = item(2, 17);
    let b = item(1, 5);
    w.apply_verified_ordinals_update(
        vec![a.clone(), b.clone()],
        [op].into(),
        vec![],
        [op, OutPoint::new(op.txid, 1)].into(),
        w.chain_state_generation(),
    )
    .unwrap();
    let rows = w.list_utxos();
    let owned = rows.iter().find(|u| u.vout == 0).unwrap();
    assert_eq!(owned.inscription_ids, [a.id.clone(), b.id.clone()]);
    assert_eq!(owned.inscription_offsets, [17, 5]);
    assert_eq!(
        rows.iter().find(|u| u.vout == 1).unwrap().inscription_ids,
        Vec::<String>::new()
    );
    let candidates = w.dapp_address_candidates(Some(2));
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].inscription_ids, [b.id, a.id]);
    assert_eq!(candidates[0].protected_asset_count, 2);
    assert_eq!(candidates[0].clean_confirmed_btc_sats, 900_000);
    assert!(!candidates[0].eligible_payment && !candidates[0].eligible_ordinals);
    assert_eq!(candidates[1].inscription_ids, Vec::<String>::new());
    w.apply_current_state(update(&w, &tx, &[1]), None).unwrap();
    assert_eq!(w.list_utxos()[0].inscription_ids, Vec::<String>::new());
    assert_eq!(
        w.dapp_address_candidates(Some(2))[0].inscription_ids,
        Vec::<String>::new()
    );
}

#[test]
fn native_split_phase_reads_remain_send() {
    fn require_send<T: Send>(_: T) {}
    let w = wallet();
    let url = "http://127.0.0.1:1";
    let ord = OrdClient::new(url.into()).with_bulk_inscriptions();
    require_send(ord.reconcile_chain_holdings(w.ord_chain_context()));
    let client = configured_esplora_client(url).unwrap();
    let req = w.prepare_esplora_requests(false);
    require_send(crate::current_state::fetch_esplora_with_policy(
        &client,
        req.taproot,
        &req.active_scripts,
        20,
        5,
        true,
    ));
}

// Exercise the old aggregate capacity cliff, a single giant payment, and
// the exact 2,048-output boundary in one operation. A transaction with
// multiple wallet outputs must have one body and evidence for both outputs.
#[tokio::test]
async fn mixed_fanout_preserves_all_wallet_outputs_and_rejects_partial_evidence() {
    use crate::current_state::funding::BATCH_OUTPUTS;
    use std::collections::BTreeMap;
    let w = wallet();
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let _scope = crate::backend_pacing::test_scope::isolate(&server.url());
    let client = configured_esplora_client(&server.url()).unwrap();
    let mut widths = BTreeMap::new();
    let mut outputs = BTreeMap::new();
    let mut statuses = HashMap::new();
    let mut mocks = vec![];
    let mut big = None;
    for i in 0..10 {
        let mut tx = funding(&w);
        tx.input[0].previous_output.vout = i;
        let last = tx.output.pop().unwrap();
        let width = if i == 0 { 16_385 } else { BATCH_OUTPUTS / 2 };
        tx.output.resize(
            width - 1,
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new(),
            },
        );
        tx.output.push(last);
        let id = tx.compute_txid();
        widths.insert(id, width);
        for j in [0, width - 1] {
            outputs.insert(OutPoint::new(id, j as u32), tx.output[j].clone());
        }
        if i == 0 {
            big = Some(id);
        }
        statuses.insert(
            id,
            esplora_client::TxStatus {
                confirmed: false,
                block_height: None,
                block_time: None,
                block_hash: None,
            },
        );
        let body = json!({
            "txid":id,"version":2,"locktime":0,
            "vin":[{"txid":tx.input[0].previous_output.txid,"vout":i,
                "prevout":{"scriptpubkey":"","value":951_000},"scriptsig":"",
                "sequence":u32::MAX,"is_coinbase":false}],
            "vout":tx.output.iter().map(|o|json!({
                "value":o.value.to_sat(),"scriptpubkey":o.script_pubkey.to_hex_string()
            })).collect::<Vec<_>>(),
            "size":tx.total_size(),"weight":tx.weight().to_wu(),"fee":1000,
            "status":{"confirmed":true,"block_height":3,"block_time":50,"block_hash":"08".repeat(32)}
        });
        mocks.push(
            server
                .mock("GET", format!("/tx/{id}").as_str())
                .with_body(body.to_string())
                .expect(2)
                .create_async()
                .await,
        );
    }
    let big = big.unwrap();
    for j in [0, 16_384] {
        mocks.push(
            server
                .mock("GET", format!("/tx/{big}/outspend/{j}").as_str())
                .match_header("cache-control", "no-cache, no-store")
                .with_body(r#"{"spent":false}"#)
                .expect(2)
                .create_async()
                .await,
        );
    }
    let smaller: Vec<_> = widths.keys().filter(|id| **id != big).collect();
    for group in smaller.chunks(2) {
        let query = group
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let rows: Vec<_> = group
            .iter()
            .map(|id| vec![json!({"spent":false}); widths[*id]])
            .collect();
        let last = group.len() == 1;
        mocks.push(
            server
                .mock("GET", "/txs/outspends")
                .match_query(mockito::Matcher::UrlEncoded("txids".into(), query.clone()))
                .with_body(json!(rows).to_string())
                .expect(if last { 1 } else { 2 })
                .create_async()
                .await,
        );
        if last {
            let mut bad = rows;
            bad[0].pop();
            mocks.push(
                server
                    .mock("GET", "/txs/outspends")
                    .match_query(mockito::Matcher::UrlEncoded("txids".into(), query))
                    .with_body(json!(bad).to_string())
                    .expect(1)
                    .create_async()
                    .await,
            );
        }
    }
    // A single in-flight job makes the final batch fail after every other
    // spend read has succeeded, rather than relying on network timing.
    let run = || {
        read_funding(
            Default::default(),
            true,
            &client,
            &outputs,
            &statuses,
            1,
            1234,
        )
    };
    let ok = run().await.unwrap();
    assert_eq!(ok.txs.len(), 10);
    assert_eq!(ok.txouts.len(), 10);
    assert!(ok.anchors.is_empty());
    for tx in ok.txs {
        let id = tx.compute_txid();
        assert_eq!(tx.output.len(), widths[&id]);
        assert!(ok.seen_ats.contains(&(id, 1234)));
    }
    let err = run().await.unwrap_err();
    assert!(
        err.to_string().contains("incomplete outspend coverage"),
        "{err}"
    );
    for mock in mocks {
        mock.assert_async().await;
    }
}

// Funding txids often appear in the confirmation monitor too. Seeded
// transactions should be read only once and must not hide a separate
// monitored transaction that contradicts the unspent observation.
#[tokio::test]
async fn monitored_spend_overrides_a_positive_funding_check() {
    use crate::current_state::fetch_esplora_with_policy;
    use bitcoin::hashes::sha256;
    let w = wallet();
    let tx = funding(&w);
    let id = tx.compute_txid();
    let script = tx.output[0].script_pubkey.clone();
    let path = format!("/scripthash/{}/utxo", sha256::Hash::hash(script.as_bytes()));
    let mut spend = tx.clone();
    spend.input[0].previous_output = OutPoint::new(id, 0);
    spend.output.truncate(1);
    spend.output[0].value = Amount::from_sat(49_000);
    let spend_id = spend.compute_txid();
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let client = configured_esplora_client(&server.url()).unwrap();
    let mut mocks = vec![
        server
            .mock("GET", "/blocks/tip/hash")
            .with_body("07".repeat(32))
            .expect(1)
            .create_async()
            .await,
        server
            .mock("GET", path.as_str())
            .with_body(
                json!([{
                    "txid":id,"vout":0,"value":50000,"status":{"confirmed":false}
                }])
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await,
        server
            .mock("GET", "/txs/outspends")
            .match_query(mockito::Matcher::UrlEncoded("txids".into(), id.to_string()))
            .with_body(r#"[[{"spent":false},{"spent":false}]]"#)
            .expect(1)
            .create_async()
            .await,
    ];
    for (t, prev) in [(&tx, 951_000), (&spend, 50_000)] {
        let txid = t.compute_txid();
        let data = json!({
            "txid":txid,"version":2,"locktime":0,"size":t.total_size(),"weight":t.weight().to_wu(),
            "fee":1000,"status":{"confirmed":false},
            "vin":[{"txid":t.input[0].previous_output.txid,"vout":0,
                "prevout":{"scriptpubkey":script.to_hex_string(),"value":prev},
                "scriptsig":"","sequence":u32::MAX,"is_coinbase":false}],
            "vout":t.output.iter().map(|o|json!({
                "value":o.value.to_sat(),"scriptpubkey":o.script_pubkey.to_hex_string()
            })).collect::<Vec<_>>()
        });
        mocks.push(
            server
                .mock("GET", format!("/tx/{txid}").as_str())
                .with_body(data.to_string())
                .expect(1)
                .create_async()
                .await,
        );
    }
    let req = SyncRequest::builder_at(1000)
        .spks_with_indexes([((bdk_wallet::KeychainKind::External, 0), script.clone())])
        .txids([id, spend_id])
        .build();
    let err = fetch_esplora_with_policy(
        &client,
        crate::SyncRequestType::Incremental(req),
        &[script].into(),
        5,
        5,
        true,
    )
    .await
    .err()
    .expect("monitored spend must fail the entire read");
    assert!(
        err.to_string().contains("output spent during read"),
        "{err}"
    );
    for mock in mocks {
        mock.assert_async().await;
    }
}

#[tokio::test]
async fn fresh_single_checks_ignore_injected_snapshot_and_enforce_size_bounds() {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let id = Txid::from_byte_array([42; 32]);
    let client = configured_esplora_client(&server.url())
        .unwrap()
        .with_read_snapshot(
            HashMap::new(),
            [(
                (id, 0),
                esplora_client::OutputStatus {
                    spent: false,
                    vin: None,
                    txid: None,
                    status: None,
                },
            )]
            .into(),
        );
    let actual = server
        .mock("GET", format!("/tx/{id}/outspend/0").as_str())
        .match_header("cache-control", "no-cache, no-store")
        .with_body(
            json!({"spent":true,"txid":"11".repeat(32),"vin":0,
            "status":{"confirmed":false}})
            .to_string(),
        )
        .expect(1)
        .create_async()
        .await;
    assert!(client.fresh_output_status(&id, 0).await.unwrap().spent);
    actual.assert_async().await;

    // Even syntactically valid JSON without a Content-Length is too large.
    let oversized = server
        .mock("GET", format!("/tx/{id}/outspend/1").as_str())
        .with_chunked_body(|w| {
            w.write_all(br#"{"spent":false}"#)?;
            w.write_all(&vec![b' '; 16 * 1024])
        })
        .expect(1)
        .create_async()
        .await;
    assert!(matches!(
        client.fresh_output_status(&id, 1).await,
        Err(esplora_client::Error::InvalidResponse)
    ));
    oversized.assert_async().await;

    // Stop on an oversized advertised body before waiting for its payload.
    let (tcp, url, _guard) = listener().await;
    let body_client = configured_esplora_client(&url).unwrap();
    let server = async {
        let (mut socket, header, _) = accept(&tcp).await;
        assert!(header.starts_with(&format!("GET /tx/{id} ")));
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\n\r\n")
            .await
            .unwrap();
        let mut scratch = [0];
        let _ = socket.read(&mut scratch).await;
    };
    let ((), result) = timeout(LIMIT, async {
        tokio::join!(server, body_client.funding_body(&id))
    })
    .await
    .unwrap();
    assert!(matches!(
        result,
        Err(esplora_client::Error::InvalidResponse)
    ));
}
