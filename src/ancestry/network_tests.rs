//! Synthetic graph reads only. These tests have no wallet signer or broadcaster.
use super::*;
use crate::psbt_batch::{ParentEvidenceV1, ParentTransactionV1};
use bitcoin::hashes::Hash;
use bitcoin::{absolute, transaction, Amount, ScriptBuf, TxIn};

fn tx(inputs: Vec<OutPoint>, values: &[u64]) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: inputs
            .into_iter()
            .map(|previous_output| TxIn {
                previous_output,
                ..Default::default()
            })
            .collect(),
        output: values
            .iter()
            .map(|value| TxOut {
                value: Amount::from_sat(*value),
                script_pubkey: ScriptBuf::new(),
            })
            .collect(),
    }
}
fn sidecar(txs: &[Transaction]) -> SuppliedParents {
    SuppliedParents::collect(
        &bitcoin::Psbt::from_unsigned_tx(tx(vec![OutPoint::null()], &[1])).unwrap(),
        Some(&ParentEvidenceV1 {
            version: 1,
            transactions: txs
                .iter()
                .map(|tx| ParentTransactionV1 {
                    txid: tx.compute_txid().to_string(),
                    raw_tx_hex: hex::encode(bitcoin::consensus::serialize(tx)),
                })
                .collect(),
        }),
    )
    .unwrap()
}
struct Fixture {
    root: Transaction,
    parent: Transaction,
    target: OutPoint,
}
impl Fixture {
    fn new() -> Self {
        let root = tx(
            vec![OutPoint::new(Txid::from_byte_array([9; 32]), 0)],
            &[10_000, 10_000],
        );
        let parent = tx(
            vec![
                OutPoint::new(root.compute_txid(), 0),
                OutPoint::new(root.compute_txid(), 1),
            ],
            &[5_000, 14_000],
        );
        let target = OutPoint::new(parent.compute_txid(), 0);
        Self {
            root,
            parent,
            target,
        }
    }
    async fn resolve(
        &self,
        case: &str,
        supplied: &SuppliedParents,
    ) -> std::result::Result<AncestryEvidence, ResolveFailure> {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let unpublished = case != "published" && case != "published-unspent-root";
        let parent_id = self.parent.compute_txid();
        let root_id = self.root.compute_txid();
        server
            .mock("GET", format!("/tx/{parent_id}/raw").as_str())
            .with_status(if unpublished { 404 } else { 200 })
            .with_body(bitcoin::consensus::serialize(&self.parent))
            .create_async()
            .await;
        server.mock("GET",format!("/tx/{parent_id}/status").as_str()).with_status(if case=="missing-status" {404}else{200})
            .with_body(if case=="confirmed-without-raw" {serde_json::json!({"confirmed":true,"block_height":100,"block_hash":"00".repeat(32)}).to_string()} else {"{\"confirmed\":false}".into()}).create_async().await;
        server
            .mock("GET", format!("/tx/{parent_id}/outspend/0").as_str())
            .with_status(if unpublished { 404 } else { 200 })
            .with_body("{\"spent\":false}")
            .create_async()
            .await;
        server
            .mock("GET", format!("/tx/{root_id}/raw").as_str())
            .with_status(if case == "missing-root" { 404 } else { 200 })
            .with_body(bitcoin::consensus::serialize(&self.root))
            .create_async()
            .await;
        server.mock("GET",format!("/tx/{root_id}/status").as_str()).with_body(serde_json::json!({"confirmed":true,"block_height":100,"block_hash":if case=="wrong-root-block" {"11".repeat(32)}else{"00".repeat(32)}}).to_string()).create_async().await;
        server
            .mock("GET", "/block-height/100")
            .with_body("00".repeat(32))
            .create_async()
            .await;
        for vout in 0..self.root.output.len() {
            let spent = case == "conflict" || case == "wrong-vin" || case == "published";
            let spender = if case == "conflict" {
                Txid::from_byte_array([99; 32])
            } else {
                parent_id
            };
            server.mock("GET",format!("/tx/{root_id}/outspend/{vout}").as_str()).with_status(if case=="missing-root-status" {404}else{200})
                .with_body(serde_json::json!({"spent":spent,"txid":spender.to_string(),"vin":if case=="wrong-vin" {99}else{vout}}).to_string()).create_async().await;
        }
        let chain = crate::builder::configured_esplora_client(&server.url()).unwrap();
        let mut expected = self.parent.output[0].clone();
        if case == "wrong-value" {
            expected.value = Amount::from_sat(1);
        }
        AncestryEvidence::resolve(
            &chain,
            &[(self.target, expected)].into_iter().collect(),
            100,
            100,
            supplied,
        )
        .await
    }
}
#[tokio::test]
async fn unpublished_supplied_parent_traces_to_current_unspent_confirmed_roots() {
    let f = Fixture::new();
    let graph = f
        .resolve("unpublished", &sidecar(std::slice::from_ref(&f.parent)))
        .await
        .unwrap();
    assert_eq!(graph.unpublished.len(), 1);
    assert_eq!(graph.unconfirmed.len(), 1);
    assert_eq!(graph.roots.len(), 2);
    assert_eq!(
        graph
            .trace(
                OutPoint::new(f.root.compute_txid(), 0),
                333,
                &[(f.target, f.parent.output[0].clone())]
                    .into_iter()
                    .collect()
            )
            .unwrap(),
        Some((f.target, 333))
    );
}
#[tokio::test]
async fn published_parent_requires_exact_observed_child_relationship() {
    let f = Fixture::new();
    let empty = SuppliedParents {
        bodies: BTreeMap::new(),
        required: BTreeSet::new(),
    };
    let graph = f.resolve("published", &empty).await.unwrap();
    assert!(graph.unpublished.is_empty());
    assert_eq!(graph.unconfirmed.len(), 1);
    assert_eq!(graph.roots.len(), 2);
}
#[tokio::test]
async fn missing_parent_bytes_do_not_become_authority_from_status_false() {
    let f = Fixture::new();
    let empty = SuppliedParents {
        bodies: BTreeMap::new(),
        required: BTreeSet::new(),
    };
    let error = f.resolve("unpublished", &empty).await.unwrap_err();
    assert_eq!(error.code, "parent_unavailable");
    assert_eq!(error.origin, Some(f.target));
}
macro_rules! refusal {
    ($name:ident,$case:literal,$code:literal) => {
        #[tokio::test]
        async fn $name() {
            let f = Fixture::new();
            let provided = sidecar(std::slice::from_ref(&f.parent));
            let error = f.resolve($case, &provided).await.unwrap_err();
            assert_eq!(error.code, $code);
            assert_eq!(error.origin, Some(f.target));
        }
    };
}
refusal!(different_spender_refuses, "conflict", "outpoint_spent");
refusal!(wrong_child_input_refuses, "wrong-vin", "outpoint_spent");
refusal!(
    confirmed_root_missing_body_refuses,
    "missing-root",
    "evidence_inconsistent"
);
refusal!(
    wrong_root_block_refuses,
    "wrong-root-block",
    "chain_mismatch"
);
refusal!(
    root_spend_observation_missing_refuses,
    "missing-root-status",
    "status_unavailable"
);
refusal!(
    wrong_target_amount_refuses,
    "wrong-value",
    "prevout_mismatch"
);
refusal!(
    confirmed_candidate_missing_body_refuses,
    "confirmed-without-raw",
    "evidence_inconsistent"
);
refusal!(
    published_child_missing_spend_relationship_refuses,
    "published-unspent-root",
    "outpoint_spent"
);
#[tokio::test]
async fn missing_candidate_status_is_allowed_only_with_supplied_body_and_confirmed_roots() {
    let f = Fixture::new();
    assert!(f
        .resolve("missing-status", &sidecar(std::slice::from_ref(&f.parent)))
        .await
        .is_ok());
}
#[tokio::test]
async fn unrelated_supplied_body_is_rejected_without_widening_the_graph() {
    let f = Fixture::new();
    let unrelated = tx(vec![OutPoint::new(Txid::from_byte_array([8; 32]), 0)], &[5]);
    let error = f
        .resolve("unpublished", &sidecar(&[f.parent.clone(), unrelated]))
        .await
        .unwrap_err();
    assert_eq!(error.code, "evidence_inconsistent");
}

async fn linear_graph(
    depth: usize,
) -> (
    std::result::Result<AncestryEvidence, ResolveFailure>,
    Vec<mockito::Mock>,
) {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let root = tx(
        vec![OutPoint::new(Txid::from_byte_array([18; 32]), 0)],
        &[50_000],
    );
    let mut all = vec![root];
    for i in 0..depth {
        all.push(tx(
            vec![OutPoint::new(all.last().unwrap().compute_txid(), 0)],
            &[49_999 - i as u64],
        ));
    }
    let mut mocks = Vec::new();
    server
        .mock("GET", "/block-height/100")
        .with_body("00".repeat(32))
        .create_async()
        .await;
    for (i, t) in all.iter().enumerate() {
        let id = t.compute_txid();
        let raw = server
            .mock("GET", format!("/tx/{id}/raw").as_str())
            .with_body(bitcoin::consensus::serialize(t))
            .expect(usize::from(!(depth == 26 && i <= 1)))
            .create_async()
            .await;
        mocks.push(raw);
        server.mock("GET",format!("/tx/{id}/status").as_str()).with_body(serde_json::json!({"confirmed":i==0,"block_height":100,"block_hash":"00".repeat(32)}).to_string()).create_async().await;
        server
            .mock("GET", format!("/tx/{id}/outspend/0").as_str())
            .with_body(if i == all.len() - 1 {
                "{\"spent\":false}".into()
            } else {
                serde_json::json!({"spent":true,"txid":all[i+1].compute_txid().to_string(),"vin":0})
                    .to_string()
            })
            .create_async()
            .await;
    }
    let end = all.last().unwrap();
    let chain = crate::builder::configured_esplora_client(&server.url()).unwrap();
    let result = AncestryEvidence::resolve(
        &chain,
        &[(OutPoint::new(end.compute_txid(), 0), end.output[0].clone())]
            .into_iter()
            .collect(),
        100,
        100,
        &SuppliedParents {
            bodies: BTreeMap::new(),
            required: BTreeSet::new(),
        },
    )
    .await;
    for mock in &mocks {
        mock.assert_async().await;
    }
    (result, mocks)
}
#[tokio::test]
async fn exact_25_pending_ancestor_boundary_is_admitted() {
    let (result, _) = linear_graph(25).await;
    assert_eq!(result.unwrap().unconfirmed.len(), 25);
}
#[tokio::test]
async fn ancestor_26_is_refused_before_fetching_its_body() {
    let (result, _) = linear_graph(26).await;
    assert_eq!(result.unwrap_err().code, "parent_resource_limit");
}
#[tokio::test]
async fn duplicate_spends_are_refused_even_for_unpublished_candidates() {
    let mut f = Fixture::new();
    f.parent.input[1].previous_output = f.parent.input[0].previous_output;
    f.target = OutPoint::new(f.parent.compute_txid(), 0);
    let error = f
        .resolve("unpublished", &sidecar(std::slice::from_ref(&f.parent)))
        .await
        .unwrap_err();
    assert_eq!(error.code, "evidence_inconsistent");
}
#[tokio::test]
async fn streamed_raw_body_is_bounded_without_a_content_length() {
    let f = Fixture::new();
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let id = f.parent.compute_txid();
    server
        .mock("GET", format!("/tx/{id}/status").as_str())
        .with_body("{\"confirmed\":false}")
        .create_async()
        .await;
    server
        .mock("GET", format!("/tx/{id}/raw").as_str())
        .with_chunked_body(|writer| {
            let body = vec![0u8; MAX_BODY + 1];
            let _ = writer.write_all(&body);
            Ok(())
        })
        .create_async()
        .await;
    let chain = crate::builder::configured_esplora_client(&server.url()).unwrap();
    let empty = SuppliedParents {
        bodies: BTreeMap::new(),
        required: BTreeSet::new(),
    };
    let result = AncestryEvidence::resolve(
        &chain,
        &[(f.target, f.parent.output[0].clone())]
            .into_iter()
            .collect(),
        100,
        100,
        &empty,
    )
    .await;
    assert_eq!(result.unwrap_err().code, "parent_resource_limit");
}

async fn root_budget_case(
    count: usize,
    large_bodies: bool,
) -> std::result::Result<AncestryEvidence, ResolveFailure> {
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let mut roots = Vec::new();
    if large_bodies {
        for i in 0..count {
            let mut root = tx(
                vec![OutPoint::new(Txid::from_byte_array([55; 32]), i as u32)],
                &[1000],
            );
            root.input[0].witness = bitcoin::Witness::from_slice(&[vec![0; 399_000]]);
            roots.push(root);
        }
    } else {
        roots.push(tx(
            vec![OutPoint::new(Txid::from_byte_array([55; 32]), 0)],
            &vec![1000; count],
        ));
    }
    let points: Vec<_> = if large_bodies {
        roots
            .iter()
            .map(|root| OutPoint::new(root.compute_txid(), 0))
            .collect()
    } else {
        (0..count)
            .map(|vout| OutPoint::new(roots[0].compute_txid(), vout as u32))
            .collect()
    };
    let parent = tx(points.clone(), &[count as u64 * 1000 - 1]);
    let id = parent.compute_txid();
    server
        .mock("GET", "/block-height/100")
        .with_body("00".repeat(32))
        .create_async()
        .await;
    server
        .mock("GET", format!("/tx/{id}/status").as_str())
        .with_body("{\"confirmed\":false}")
        .create_async()
        .await;
    server
        .mock("GET", format!("/tx/{id}/raw").as_str())
        .with_status(404)
        .create_async()
        .await;
    server
        .mock("GET", format!("/tx/{id}/outspend/0").as_str())
        .with_status(404)
        .create_async()
        .await;
    for root in &roots {
        let rid = root.compute_txid();
        server.mock("GET",format!("/tx/{rid}/status").as_str()).with_body(serde_json::json!({"confirmed":true,"block_height":100,"block_hash":"00".repeat(32)}).to_string()).create_async().await;
        server
            .mock("GET", format!("/tx/{rid}/raw").as_str())
            .with_body(bitcoin::consensus::serialize(root))
            .create_async()
            .await;
    }
    for op in points {
        server
            .mock(
                "GET",
                format!("/tx/{}/outspend/{}", op.txid, op.vout).as_str(),
            )
            .with_body("{\"spent\":false}")
            .create_async()
            .await;
    }
    let chain = crate::builder::configured_esplora_client(&server.url()).unwrap();
    AncestryEvidence::resolve(
        &chain,
        &[(OutPoint::new(id, 0), parent.output[0].clone())]
            .into_iter()
            .collect(),
        100,
        100,
        &sidecar(&[parent]),
    )
    .await
}
#[tokio::test]
async fn exact_64_confirmed_root_outputs_are_admitted() {
    assert_eq!(root_budget_case(64, false).await.unwrap().roots.len(), 64);
}
#[tokio::test]
async fn root_65_refuses_before_indexer_materialization() {
    assert_eq!(
        root_budget_case(65, false).await.unwrap_err().code,
        "parent_resource_limit"
    );
}
#[tokio::test]
async fn aggregate_raw_body_budget_includes_confirmed_roots() {
    assert_eq!(
        root_budget_case(11, true).await.unwrap_err().code,
        "parent_resource_limit"
    );
}

#[tokio::test]
async fn limited_review_direct_statuses_distinguish_confirmed_pending_absent_and_failed_reads() {
    use crate::review_facts::InputConfirmationStatus::*;
    use bitcoin::hashes::Hash;
    let mut server = mockito::Server::new_async().await;
    let ids: Vec<_> = (1u8..=7).map(|n| Txid::from_byte_array([n; 32])).collect();
    let bodies = [
        (
            200,
            serde_json::json!({"confirmed":true,"block_height":100,"block_hash":"00".repeat(32)})
                .to_string(),
        ),
        (200, "{\"confirmed\":false}".into()),
        (404, "not found".into()),
        (503, "temporarily unavailable".into()),
        (200, "invalid json".into()),
        (
            200,
            serde_json::json!({"confirmed":true,"block_height":101,"block_hash":"00".repeat(32)})
                .to_string(),
        ),
        (
            200,
            serde_json::json!({"confirmed":true,"block_height":100,"block_hash":"11".repeat(32)})
                .to_string(),
        ),
    ];
    let mut mocks = Vec::new();
    for (id, (code, body)) in ids.iter().zip(bodies) {
        mocks.push(
            server
                .mock("GET", format!("/tx/{id}/status").as_str())
                .with_status(code)
                .with_body(body)
                .expect(1)
                .create_async()
                .await,
        );
    }
    server
        .mock("GET", "/block-height/100")
        .with_body("00".repeat(32))
        .create_async()
        .await;
    let txout = TxOut {
        value: Amount::from_sat(546),
        script_pubkey: bitcoin::ScriptBuf::new(),
    };
    let mut targets: BTreeMap<_, _> = ids
        .iter()
        .map(|id| (OutPoint::new(*id, 0), txout.clone()))
        .collect();
    targets.insert(OutPoint::new(ids[2], 1), txout);
    let chain = crate::builder::configured_esplora_client(&server.url()).unwrap();
    let observed = AncestryEvidence::observe_direct_confirmations(&chain, &targets, 100).await;
    for (id, expected) in ids.iter().zip([
        Confirmed,
        Unconfirmed,
        Unconfirmed,
        Unknown,
        Unknown,
        Unknown,
        Unknown,
    ]) {
        assert_eq!(observed.get(id), Some(&expected));
    }
    for m in mocks {
        m.assert_async().await;
    }
}

#[tokio::test]
#[ignore = "latency benchmark — run with --ignored --nocapture"]
async fn psbt_review_latency_benchmark() {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn run_case(
        name: &str,
        root_count: usize,
        shared_blocks: usize,
        rtt_ms: u64,
        use_batch_outspends: bool,
    ) {
        let mut routes: HashMap<String, Vec<u8>> = HashMap::new();
        let mut targets = BTreeMap::new();

        for h in 0..shared_blocks {
            let height = 800_000 + h as u32;
            let mut hash_bytes = [0u8; 32];
            hash_bytes[0] = (h + 1) as u8;
            let hash = bitcoin::BlockHash::from_byte_array(hash_bytes);
            routes.insert(
                format!("/block-height/{height}"),
                hash.to_string().into_bytes(),
            );
        }

        for i in 0..root_count {
            let mut seed = [0u8; 32];
            seed[0] = (i & 0xff) as u8;
            seed[1] = ((i >> 8) + 1) as u8;
            let parent_tx = tx(
                vec![OutPoint::new(Txid::from_byte_array(seed), 0)],
                &[50_000 + i as u64],
            );
            let id = parent_tx.compute_txid();
            let block_idx = i % shared_blocks;
            let height = 800_000 + block_idx as u32;
            let mut hash_bytes = [0u8; 32];
            hash_bytes[0] = (block_idx + 1) as u8;
            let block_hash = bitcoin::BlockHash::from_byte_array(hash_bytes).to_string();

            routes.insert(
                format!("/tx/{id}/raw"),
                bitcoin::consensus::serialize(&parent_tx),
            );
            routes.insert(
                format!("/tx/{id}/status"),
                serde_json::json!({
                    "confirmed": true,
                    "block_height": height,
                    "block_hash": block_hash
                })
                .to_string()
                .into_bytes(),
            );
            routes.insert(
                format!("/tx/{id}/outspend/0"),
                b"{\"spent\":false}".to_vec(),
            );
            targets.insert(OutPoint::new(id, 0), parent_tx.output[0].clone());
        }

        let routes = Arc::new(routes);
        let reqs = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes_srv = routes.clone();
        let reqs_srv = reqs.clone();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = routes_srv.clone();
                let reqs = reqs_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        let Ok(n) = stream.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let path = req_str
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("/");
                        reqs.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(std::time::Duration::from_millis(rtt_ms)).await;
                        let dynamic_body: Option<Vec<u8>> =
                            if let Some(txids_q) = path.strip_prefix("/txs/outspends?txids=") {
                                let count = txids_q.split(',').filter(|s| !s.is_empty()).count();
                                let entries: Vec<&str> = vec!["[{\"spent\":false}]"; count];
                                Some(format!("[{}]", entries.join(",")).into_bytes())
                            } else {
                                None
                            };
                        let (status, body) = if let Some(ref bytes) = dynamic_body {
                            ("200 OK", bytes.as_slice())
                        } else {
                            match routes.get(path) {
                                Some(bytes) => ("200 OK", bytes.as_slice()),
                                None => ("404 Not Found", b"not found".as_slice()),
                            }
                        };
                        let header = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        );
                        if stream.write_all(header.as_bytes()).await.is_err()
                            || stream.write_all(body).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let url = format!("http://{addr}");
        let chain = crate::builder::configured_esplora_client(&url).unwrap();
        let supplied = SuppliedParents {
            bodies: BTreeMap::new(),
            required: BTreeSet::new(),
        };
        let mut origin = None;
        let started = std::time::Instant::now();
        let evidence = AncestryEvidence::resolve_inner(
            &chain,
            &targets,
            800_100,
            800_100,
            &supplied,
            &BTreeSet::new(),
            use_batch_outspends,
            &mut origin,
        )
        .await
        .expect("ancestry resolve should succeed");
        let elapsed_ms = started.elapsed().as_millis();
        assert_eq!(evidence.roots.len(), root_count);
        let total_reqs = reqs.load(Ordering::Relaxed);
        let mode = if use_batch_outspends {
            "hosted-batch"
        } else {
            "custom      "
        };
        println!(
            "{name:<38} | {mode} | reqs={total_reqs:>3} | wall={elapsed_ms:>5} ms ({rtt_ms}ms RTT)"
        );
        server_task.abort();
    }

    println!("\n=== PSBT REVIEW (ANCESTRY) LATENCY BENCHMARK ===");
    for rtt_ms in [25, 80] {
        for use_batch in [false, true] {
            run_case("1-input Purchase PSBT", 1, 1, rtt_ms, use_batch).await;
            run_case(
                "10-input Marketplace Sweep (3 blocks)",
                10,
                3,
                rtt_ms,
                use_batch,
            )
            .await;
            run_case(
                "25-input Heavy Batch PSBT (5 blocks)",
                25,
                5,
                rtt_ms,
                use_batch,
            )
            .await;
        }
    }
}

#[tokio::test]
async fn fetch_outspends_wave_batches_when_enabled_and_falls_back_on_error() {
    let mut server = mockito::Server::new_async().await;
    let tx_a = Txid::from_byte_array([0xaa; 32]);
    let tx_b = Txid::from_byte_array([0xbb; 32]);
    let ops = [OutPoint::new(tx_a, 0), OutPoint::new(tx_b, 1)];

    // 1. Batch success: 1 `/txs/outspends?txids=...` request covers both outpoints.
    let batch_mock = server
        .mock(
            "GET",
            format!("/txs/outspends?txids={tx_a},{tx_b}").as_str(),
        )
        .with_body(r#"[[{"spent":false}],[{"spent":true},{"spent":false}]]"#)
        .expect(1)
        .create_async()
        .await;
    let chain = crate::builder::configured_esplora_client(&server.url()).unwrap();
    let res = fetch_outspends_wave(&chain, &ops, true).await;
    batch_mock.assert_async().await;
    assert!(!res[&ops[0]].as_ref().unwrap().as_ref().unwrap().spent);
    assert!(!res[&ops[1]].as_ref().unwrap().as_ref().unwrap().spent);

    // 2. Batch error (e.g. 404 or >1 MiB): seamlessly falls back to per-outpoint reads.
    let mut fallback_server = mockito::Server::new_async().await;
    let fail_batch = fallback_server
        .mock(
            "GET",
            format!("/txs/outspends?txids={tx_a},{tx_b}").as_str(),
        )
        .with_status(404)
        .expect(1)
        .create_async()
        .await;
    let single_a = fallback_server
        .mock("GET", format!("/tx/{tx_a}/outspend/0").as_str())
        .with_body(r#"{"spent":false}"#)
        .expect(1)
        .create_async()
        .await;
    let single_b = fallback_server
        .mock("GET", format!("/tx/{tx_b}/outspend/1").as_str())
        .with_body(r#"{"spent":true}"#)
        .expect(1)
        .create_async()
        .await;
    let fallback_chain = crate::builder::configured_esplora_client(&fallback_server.url()).unwrap();
    let fallback_res = fetch_outspends_wave(&fallback_chain, &ops, true).await;
    fail_batch.assert_async().await;
    single_a.assert_async().await;
    single_b.assert_async().await;
    assert!(
        !fallback_res[&ops[0]]
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .spent
    );
    assert!(
        fallback_res[&ops[1]]
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .spent
    );
}
