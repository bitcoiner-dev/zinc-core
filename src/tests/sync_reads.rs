//! Loopback tests hold multiple requests open and complete them in reverse.
//! The timeout is a deadlock guard, never a performance threshold.
use super::{funding, update, wallet};
use crate::{
    builder::configured_esplora_client,
    current_state::{funding_snapshot, FundingSnapshotLimits},
    OrdClient, SyncSleeper,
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
    for broken in [false, true] {
        let (tcp, url, _scope) = listener().await;
        let client = configured_esplora_client(&url).unwrap();
        let mut w = wallet();
        let mut first = funding(&w);
        first.input[0].previous_output.vout = 0;
        let mut u = update(&w, &first, &[0]);
        for n in 0..9 {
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
        assert_eq!(bodies.len(), 9);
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
            assert_eq!(sizes, [1, 8]);
            assert_eq!(ids, outputs.keys().map(|op| op.txid).collect());
            for (mut stream, body) in pending.into_iter().rev() {
                reply(&mut stream, &body, false).await;
            }
        };
        let fetch = funding_snapshot(
            bodies,
            true,
            &client,
            &outputs,
            &statuses,
            2,
            FundingSnapshotLimits::DEFAULT,
        );
        let ((), result) = timeout(LIMIT, async { tokio::join!(server, fetch) })
            .await
            .unwrap();
        if broken {
            assert!(result.is_err());
        } else {
            assert!(result.unwrap().is_some());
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
    for broken in [false, true] {
        let (tcp, url, _scope) = listener().await;
        let client = OrdClient::new(url).with_bulk_inscriptions();
        let op = format!("{}:0", "22".repeat(32));
        let ids: Vec<_> = (0..65)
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
                assert_eq!(batch, &ids[start..(start + 32).min(ids.len())]);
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
            assert_eq!(seen, BTreeSet::from([0, 32, 64]));
            pending.sort_by_key(|v| v.0);
            for (start, mut stream, mut details) in pending.into_iter().rev() {
                if broken && start == 32 {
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
    assert!(rows
        .iter()
        .find(|u| u.vout == 1)
        .unwrap()
        .inscription_ids
        .is_empty());
    let candidates = w.dapp_address_candidates(Some(2));
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].inscription_ids, [b.id, a.id]);
    assert_eq!(candidates[0].protected_asset_count, 2);
    assert_eq!(candidates[0].clean_confirmed_btc_sats, 900_000);
    assert!(!candidates[0].eligible_payment && !candidates[0].eligible_ordinals);
    assert!(candidates[1].inscription_ids.is_empty());
    w.apply_current_state(update(&w, &tx, &[1]), None).unwrap();
    assert!(w.list_utxos()[0].inscription_ids.is_empty());
    assert!(w.dapp_address_candidates(Some(2))[0]
        .inscription_ids
        .is_empty());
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
