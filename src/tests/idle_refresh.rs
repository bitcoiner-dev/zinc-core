use super::*;
use crate::{
    builder::{Seed64, WalletBuilder},
    current_state::CurrentStateUpdate,
    ordinals::OrdClient,
};
use bdk_chain::{BlockId, ConfirmationBlockTime};
use bdk_wallet::KeychainKind;
use bitcoin::{Amount, Network, OutPoint, Transaction, TxIn, TxOut};
use serde_json::json;

// Each fixture keeps the real shared-origin pacing rules without sharing the
// process registry overflow with unrelated negative HTTP fixtures.
struct TestServer {
    _pacing: crate::backend_pacing::test_scope::Guard,
    server: mockito::Server,
}
impl TestServer {
    async fn new() -> Self {
        let server = mockito::Server::new_with_opts_async(Default::default()).await;
        let pacing = crate::backend_pacing::test_scope::isolate(&server.url());
        Self {
            _pacing: pacing,
            server,
        }
    }
}
impl std::ops::Deref for TestServer {
    type Target = mockito::Server;
    fn deref(&self) -> &Self::Target {
        &self.server
    }
}
impl std::ops::DerefMut for TestServer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.server
    }
}

fn tip() -> BlockHash {
    BlockHash::from_byte_array([7; 32])
}
fn wallet() -> ZincWallet {
    WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
        .build()
        .unwrap()
}
fn funding(wallet: &ZincWallet) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([3; 32]), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: wallet.peek_taproot_address(0).script_pubkey(),
        }],
    }
}
fn apply_base(
    wallet: &mut ZincWallet,
    provider: Option<&str>,
    tx: Option<&Transaction>,
    include: bool,
) {
    let block = BlockId {
        height: 200,
        hash: tip(),
    };
    let mut graph = bdk_chain::TxGraph::default();
    let mut outputs = BTreeMap::new();
    if let Some(tx) = tx {
        let _ = graph.insert_tx(tx.clone());
        let _ = graph.insert_anchor(
            tx.compute_txid(),
            ConfirmationBlockTime {
                block_id: block,
                confirmation_time: 1000,
            },
        );
        if include {
            outputs.insert(OutPoint::new(tx.compute_txid(), 0), tx.output[0].clone());
        }
    }
    let payment = wallet
        .payment_wallet
        .as_ref()
        .map(|branch| CurrentStateUpdate {
            provider: provider.map(|p| crate::current_state::ReadProvider::Esplora(p.to_owned())),
            update: bdk_wallet::Update {
                chain: Some(branch.latest_checkpoint().insert(block)),
                last_active_indices: BTreeMap::from([(KeychainKind::External, 0)]),
                ..Default::default()
            },
            outputs: BTreeMap::new(),
            active_scripts: BTreeSet::new(),
        });
    wallet
        .apply_current_state(
            CurrentStateUpdate {
                provider: provider
                    .map(|p| crate::current_state::ReadProvider::Esplora(p.to_owned())),
                update: bdk_wallet::Update {
                    chain: Some(wallet.vault_wallet.latest_checkpoint().insert(block)),
                    tx_update: graph.into(),
                    last_active_indices: BTreeMap::from([(KeychainKind::External, 0)]),
                },
                outputs,
                active_scripts: BTreeSet::new(),
            },
            payment,
        )
        .unwrap();
}
async fn apply_ord(wallet: &mut ZincWallet, server: &mut mockito::Server, asset: &str) {
    let height = server
        .mock("GET", "/blockheight")
        .with_body("200")
        .expect(1)
        .create_async()
        .await;
    let mut rows = Vec::new();
    let mut details = Vec::new();
    for (op, output) in wallet.current_state.as_ref().unwrap().outputs() {
        let id = format!("{}i0", op.txid);
        let has_inscription = matches!(asset, "inscription" | "mixed");
        let has_rune = matches!(asset, "rune" | "mixed");
        rows.push(json!({"indexed":true,"outpoint":op.to_string(),"transaction":op.txid.to_string(),
            "value":output.value.to_sat(),"sat_ranges":[[if asset == "rare" {0} else {10}, if asset == "rare" {0} else {10} + output.value.to_sat()]],
            "inscriptions":if has_inscription {vec![id.clone()]} else {vec![]},
            "runes":if has_rune {json!({"TEST":{"amount":7,"divisibility":0}})} else {json!({})} }));
        if has_inscription {
            details.push(server.mock("GET", format!("/inscription/{id}").as_str())
                .with_body(json!({"id":id,"number":1,"satpoint":format!("{op}:0"),"value":output.value.to_sat(),"content_type":"image/png"}).to_string())
                .expect(1).create_async().await);
        }
    }
    let outputs = server
        .mock("POST", "/outputs")
        .with_body(serde_json::Value::Array(rows.clone()).to_string())
        .expect(usize::from(!rows.is_empty()))
        .create_async()
        .await;
    let rune = server
        .mock("GET", "/rune/TEST")
        .with_body(json!({"id":"1:0","entry":{"spaced_rune":"TEST","divisibility":0}}).to_string())
        .expect(usize::from(
            !rows.is_empty() && matches!(asset, "rune" | "mixed"),
        ))
        .create_async()
        .await;
    let result = OrdClient::new(server.url())
        .reconcile_chain_holdings(wallet.ord_chain_context())
        .await
        .unwrap();
    wallet.apply_reconciled_ord_holdings(result).unwrap();
    height.assert_async().await;
    outputs.assert_async().await;
    rune.assert_async().await;
    height.remove_async().await;
    outputs.remove_async().await;
    rune.remove_async().await;
    for detail in details {
        detail.assert_async().await;
        detail.remove_async().await;
    }
}
async fn prepared(asset: &str) -> (ZincWallet, TestServer, Option<Transaction>) {
    let mut server = TestServer::new().await;
    let mut wallet = wallet();
    let tx = (asset != "empty").then(|| funding(&wallet));
    apply_base(&mut wallet, Some(&server.url()), tx.as_ref(), true);
    apply_ord(&mut wallet, &mut server, asset).await;
    (wallet, server, tx)
}
async fn prepared_dual(asset: &str) -> (ZincWallet, TestServer, Option<Transaction>) {
    let mut server = TestServer::new().await;
    let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
        .with_scheme(crate::builder::AddressScheme::Dual)
        .build()
        .unwrap();
    let tx = (asset != "empty").then(|| funding(&wallet));
    apply_base(&mut wallet, Some(&server.url()), tx.as_ref(), true);
    apply_ord(&mut wallet, &mut server, asset).await;
    (wallet, server, tx)
}
async fn probe(wallet: &mut ZincWallet, server: &mut mockito::Server, bad: &str) -> bool {
    let url = server.url();
    let Some(capture) = wallet.capture_idle_refresh(&url, &url) else {
        return false;
    };
    let scripts = capture.context.binding.scripts.clone();
    let context = capture.context.clone();
    let tip_body = if bad == "malformed-tip" {
        "broken".to_owned()
    } else if bad == "new-tip" {
        "09".repeat(32)
    } else {
        tip().to_string()
    };
    let tip_index = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let racing_tip = bad == "tip-race";
    let tip_read = server
        .mock("GET", "/blocks/tip/hash")
        .match_header("cache-control", "no-cache")
        .with_body_from_request(move |_| {
            let index = tip_index.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if racing_tip && index > 0 {
                "09".repeat(32).into_bytes()
            } else {
                tip_body.clone().into_bytes()
            }
        })
        .expect(
            if bad == "malformed-tip"
                || bad == "new-tip"
                || bad == "ord-ahead"
                || bad == "ord-behind"
            {
                1
            } else {
                2
            },
        )
        .create_async()
        .await;
    let ord_read = server
        .mock("GET", "/blockhash")
        .match_header("cache-control", "no-cache")
        .with_body(
            if bad == "ord-ahead" || bad == "ord-behind" || bad == "new-tip" {
                "09".repeat(32)
            } else {
                tip().to_string()
            },
        )
        .expect(usize::from(bad != "malformed-tip" && bad != "new-tip"))
        .create_async()
        .await;
    let mut reads = Vec::new();
    for script in &scripts {
        let (count, sum) = context.totals[script];
        let body = json!({"chain_stats":{"tx_count":u32::from(count > 0),"funded_txo_count":count,"funded_txo_sum":sum,"spent_txo_count":0,"spent_txo_sum":0},
            "mempool_stats":{"tx_count":u32::from(bad == "mempool"),"funded_txo_count":u32::from(bad == "inconsistent-mempool"),"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}});
        reads.push(
            server
                .mock(
                    "GET",
                    format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes())).as_str(),
                )
                .match_header("cache-control", "no-cache")
                .with_status(if bad == "http-failure" { 500 } else { 200 })
                .with_body(if bad == "malformed-stats" {
                    "{}".to_owned()
                } else {
                    body.to_string()
                })
                .expect_at_most(usize::from(bad != "new-tip"))
                .create_async()
                .await,
        );
    }
    let observed = capture.fetch().await;
    // A failure may stop before the final tip read, so only successful paths
    // assert the exact request budget (all scripts plus tip twice plus Ord hash).
    if bad.is_empty() || bad == "new-tip" {
        tip_read.assert_async().await;
        ord_read.assert_async().await;
        for read in &reads {
            read.assert_async().await;
        }
    }
    tip_read.remove_async().await;
    ord_read.remove_async().await;
    for read in reads {
        read.remove_async().await;
    }
    wallet.apply_idle_refresh_observation(observed)
}
async fn establish(
    wallet: &mut ZincWallet,
    server: &mut mockito::Server,
    tx: Option<&Transaction>,
    asset: &str,
) {
    assert!(!probe(wallet, server, "").await);
    apply_base(wallet, Some(&server.url()), tx, true);
    apply_ord(wallet, server, asset).await;
    assert!(wallet.finish_idle_refresh());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultTarget {
    OpeningTip,
    OrdHash,
    Script(usize),
    ClosingTip,
}

#[derive(Clone, Copy, Debug)]
enum ProbeFault {
    Http(usize),
    Malformed,
    Oversized,
    Disconnect,
    Timeout,
}

// Fail a particular observation while keeping every other endpoint real HTTP
// and healthy. In particular a failure of one script cannot be hidden by the
// other role, an Ord success, or the first successful chain-tip observation.
async fn faulted_probe(
    wallet: &mut ZincWallet,
    server: &mut mockito::Server,
    faults: &[(FaultTarget, ProbeFault)],
) -> (bool, Vec<usize>) {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let capture = wallet
        .capture_idle_refresh(&server.url(), &server.url())
        .unwrap();
    let context = &capture.context;
    assert!(context.binding.scripts.len() >= 2);
    let find = |target| faults.iter().find(|(t, _)| *t == target).map(|(_, f)| *f);
    let mut responses = vec![
        (
            "/blocks/tip/hash".to_owned(),
            tip().to_string().into_bytes(),
            128,
            vec![find(FaultTarget::OpeningTip), find(FaultTarget::ClosingTip)],
        ),
        (
            "/blockhash".to_owned(),
            tip().to_string().into_bytes(),
            128,
            vec![find(FaultTarget::OrdHash)],
        ),
    ];
    for (index, script) in context.binding.scripts.iter().enumerate() {
        let (count, sum) = context.totals[script];
        let body = json!({"chain_stats":{"tx_count":u32::from(count>0),"funded_txo_count":count,
            "funded_txo_sum":sum,"spent_txo_count":0,"spent_txo_sum":0},
            "mempool_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}});
        responses.push((
            format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes())),
            body.to_string().into_bytes(),
            4_096,
            vec![find(FaultTarget::Script(index))],
        ));
    }
    let mut mocks = Vec::new();
    let mut requests = Vec::new();
    for (path, body, limit, failures) in responses {
        let status_calls = Arc::new(AtomicUsize::new(0));
        let body_calls = Arc::new(AtomicUsize::new(0));
        requests.push(status_calls.clone());
        let status_failures = failures.clone();
        mocks.push(
            server
                .mock("GET", path.as_str())
                .match_header("cache-control", "no-cache")
                .with_header("retry-after", "0")
                .with_status_code_from_request(move |_| {
                    let index = status_calls.fetch_add(1, Ordering::SeqCst);
                    match status_failures.get(index).copied().flatten() {
                        Some(ProbeFault::Http(code)) => code,
                        _ => 200,
                    }
                })
                .with_chunked_body(move |writer| {
                    let index = body_calls.fetch_add(1, Ordering::SeqCst);
                    match failures.get(index).copied().flatten() {
                        Some(ProbeFault::Malformed) => writer.write_all(b"broken"),
                        Some(ProbeFault::Oversized) => writer.write_all(&vec![b'x'; limit + 1]),
                        Some(ProbeFault::Disconnect) => {
                            writer.write_all(b"{")?;
                            Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionReset,
                                "fixture disconnect",
                            ))
                        }
                        Some(ProbeFault::Timeout) => {
                            std::thread::sleep(Duration::from_secs(PROBE_TIMEOUT + 1));
                            writer.write_all(&body)
                        }
                        _ => writer.write_all(&body),
                    }
                })
                .expect_at_most(2)
                .create_async()
                .await,
        );
    }
    let observed = capture.fetch().await;
    let skip = wallet.apply_idle_refresh_observation(observed);
    let hits = requests.iter().map(|n| n.load(Ordering::SeqCst)).collect();
    for mock in mocks {
        mock.remove_async().await;
    }
    (skip, hits)
}

#[tokio::test]
async fn individual_probe_endpoint_failures_preserve_assets_and_require_sealed_recovery() {
    for target in [
        FaultTarget::OpeningTip,
        FaultTarget::OrdHash,
        FaultTarget::Script(0),
        FaultTarget::ClosingTip,
    ] {
        for fault in [
            ProbeFault::Http(500),
            ProbeFault::Http(429),
            ProbeFault::Http(503),
            ProbeFault::Malformed,
            ProbeFault::Oversized,
            ProbeFault::Disconnect,
            ProbeFault::Timeout,
        ] {
            let (mut wallet, mut server, tx) = prepared_dual("mixed").await;
            establish(&mut wallet, &mut server, tx.as_ref(), "mixed").await;
            let before = (
                wallet.chain_observed_at_unix,
                wallet.ordinals_observed_at_unix,
                wallet.chain_state_generation(),
                wallet.wallet_data_generation(),
                wallet.asset_data_generation(),
                wallet.inscribed_utxos.clone(),
                wallet.inscriptions.clone(),
                wallet.rune_balances.clone(),
                wallet.rare_sat_outpoints.clone(),
            );
            let (skip, hits) = faulted_probe(&mut wallet, &mut server, &[(target, fault)]).await;
            assert!(!skip, "{target:?} {fault:?}: {hits:?}");
            assert!(
                !wallet.finish_idle_refresh(),
                "failed observations cannot seal a baseline"
            );
            assert_eq!(
                before,
                (
                    wallet.chain_observed_at_unix,
                    wallet.ordinals_observed_at_unix,
                    wallet.chain_state_generation(),
                    wallet.wallet_data_generation(),
                    wallet.asset_data_generation(),
                    wallet.inscribed_utxos.clone(),
                    wallet.inscriptions.clone(),
                    wallet.rune_balances.clone(),
                    wallet.rare_sat_outpoints.clone()
                ),
                "{target:?} {fault:?}"
            );
            assert!(
                !probe(&mut wallet, &mut server, "").await,
                "healthy probe alone cannot replace full reconciliation after {target:?} {fault:?}"
            );
            assert!(!wallet.finish_idle_refresh());
            establish(&mut wallet, &mut server, tx.as_ref(), "mixed").await;
            assert!(
                probe(&mut wallet, &mut server, "").await,
                "fresh sealed base and Ord reads restore optimization after {target:?} {fault:?}"
            );
        }
    }
}

#[tokio::test]
async fn multiple_faulty_script_roles_fail_closed_and_recover_only_after_full_reads() {
    let (mut wallet, mut server, tx) = prepared_dual("mixed").await;
    establish(&mut wallet, &mut server, tx.as_ref(), "mixed").await;
    let (skip, hits) = faulted_probe(
        &mut wallet,
        &mut server,
        &[
            (FaultTarget::Script(0), ProbeFault::Malformed),
            (FaultTarget::Script(1), ProbeFault::Http(503)),
        ],
    )
    .await;
    assert!(!skip);
    // The stream is deliberately fail-fast: an error may cancel the other
    // request before it reaches the server. Both roles are configured faulty;
    // do not require consuming every bad response before refusing to skip.
    assert!(
        hits[2] + hits[3] >= 1,
        "A failed role must actually be observed: {hits:?}"
    );
    assert!(!wallet.finish_idle_refresh());
    establish(&mut wallet, &mut server, tx.as_ref(), "mixed").await;
    assert!(probe(&mut wallet, &mut server, "").await);
}

#[tokio::test]
async fn unchanged_display_probe_preserves_every_authority_clock_and_asset_family() {
    for asset in ["empty", "btc", "rare", "inscription", "rune", "mixed"] {
        let (mut wallet, mut server, tx) = prepared(asset).await;
        establish(&mut wallet, &mut server, tx.as_ref(), asset).await;
        let before = (
            wallet.chain_observed_at_unix,
            wallet.ordinals_observed_at_unix,
            wallet.chain_state_generation(),
            wallet.wallet_data_generation(),
            wallet.asset_data_generation(),
            wallet.inscribed_utxos.clone(),
            wallet.inscriptions.clone(),
            wallet.rune_balances.clone(),
            wallet.rare_sat_outpoints.clone(),
        );
        assert!(probe(&mut wallet, &mut server, "").await, "{asset}");
        assert_eq!(
            before,
            (
                wallet.chain_observed_at_unix,
                wallet.ordinals_observed_at_unix,
                wallet.chain_state_generation(),
                wallet.wallet_data_generation(),
                wallet.asset_data_generation(),
                wallet.inscribed_utxos.clone(),
                wallet.inscriptions.clone(),
                wallet.rune_balances.clone(),
                wallet.rare_sat_outpoints.clone()
            ),
            "{asset}"
        );
        assert!(wallet.asset_state_is_current());
        if asset != "empty" && asset != "btc" {
            assert!(!wallet.inscribed_utxos.is_empty(), "{asset}");
        }
    }
}

#[tokio::test]
async fn all_uncertain_or_pending_observations_require_full_reads() {
    for bad in [
        "mempool",
        "inconsistent-mempool",
        "malformed-stats",
        "malformed-tip",
        "http-failure",
        "ord-ahead",
        "ord-behind",
        "tip-race",
        "new-tip",
    ] {
        let (mut wallet, mut server, tx) = prepared("empty").await;
        establish(&mut wallet, &mut server, tx.as_ref(), "empty").await;
        assert!(!probe(&mut wallet, &mut server, bad).await, "{bad}");
        assert!(
            !wallet.finish_idle_refresh(),
            "failed probe cannot create a new baseline: {bad}"
        );
    }
}

#[tokio::test]
async fn baseline_requires_new_sealed_base_and_ord_successes_on_exact_providers() {
    for stage in [
        "neither",
        "base-only",
        "ord-only",
        "electrum",
        "different-base",
        "different-ord",
        "both",
    ] {
        let (mut wallet, mut server, tx) = prepared("empty").await;
        assert!(!probe(&mut wallet, &mut server, "").await);
        if matches!(
            stage,
            "base-only" | "electrum" | "different-base" | "both" | "different-ord"
        ) {
            // Own the normal provider string across the apply call.
            let normal = server.url();
            let provider = if stage == "electrum" {
                None
            } else if stage == "different-base" {
                Some("https://different.example")
            } else {
                Some(normal.as_str())
            };
            apply_base(&mut wallet, provider, tx.as_ref(), true);
        }
        if matches!(stage, "ord-only" | "electrum" | "different-base" | "both") {
            apply_ord(&mut wallet, &mut server, "empty").await;
        }
        if stage == "different-ord" {
            let mut other = TestServer::new().await;
            apply_ord(&mut wallet, &mut other, "empty").await;
        }
        assert_eq!(wallet.finish_idle_refresh(), stage == "both", "{stage}");
    }
}

#[tokio::test]
async fn transient_mempool_spend_then_eviction_cannot_memorize_an_incomplete_applied_snapshot() {
    let (mut wallet, mut server, tx) = prepared("btc").await;
    assert!(!probe(&mut wallet, &mut server, "").await);
    // Start stats saw one confirmed 10k output and no mempool. A transient
    // spend during the full read hides that output without ever entering BDK's
    // graph. By the next probe it is evicted: tip and confirmed stats match.
    apply_base(&mut wallet, Some(&server.url()), tx.as_ref(), false);
    apply_ord(&mut wallet, &mut server, "empty").await;
    assert!(wallet.vault_wallet.transactions().all(|tx| matches!(
        tx.chain_position,
        bdk_chain::ChainPosition::Confirmed { .. }
    )));
    assert!(
        !wallet.finish_idle_refresh(),
        "start confirmed count/sum must agree with applied current outputs"
    );
}

#[tokio::test]
async fn stale_captures_and_context_changes_never_skip() {
    for changed in [
        "account",
        "chain",
        "wallet-data",
        "assets",
        "scope",
        "policy",
        "script",
        "rescan",
        "unverified",
    ] {
        let (mut wallet, mut server, tx) = prepared("empty").await;
        establish(&mut wallet, &mut server, tx.as_ref(), "empty").await;
        let capture = wallet
            .capture_idle_refresh(&server.url(), &server.url())
            .unwrap();
        let observed = IdleRefreshObservation {
            context: capture.context.clone(),
            capture_id: capture.capture_id,
            fingerprint: wallet
                .idle_refresh
                .baseline
                .as_ref()
                .map(|b| b.fingerprint.clone()),
        };
        match changed {
            "account" => wallet.account_generation += 1,
            "chain" => wallet.chain_state_generation += 1,
            "wallet-data" => wallet.wallet_data_generation += 1,
            "assets" => wallet.asset_data_generation += 1,
            "scope" => wallet.primary_address_scope = !wallet.primary_address_scope,
            "policy" => wallet.scan_policy.address_scan_depth += 1,
            "script" => {
                wallet.next_taproot_address().unwrap();
            }
            "rescan" => wallet.request_full_rescan(),
            "unverified" => wallet.mark_ordinals_unverified(),
            _ => unreachable!(),
        }
        assert!(
            !wallet.apply_idle_refresh_observation(observed),
            "{changed}"
        );
    }
}

#[tokio::test]
async fn provider_round_trip_and_explicit_clear_retire_the_baseline() {
    let (mut wallet, mut server, tx) = prepared("empty").await;
    establish(&mut wallet, &mut server, tx.as_ref(), "empty").await;
    let _ = wallet.capture_idle_refresh("https://replacement.example", &server.url());
    assert!(!probe(&mut wallet, &mut server, "").await);
    apply_base(&mut wallet, Some(&server.url()), tx.as_ref(), true);
    apply_ord(&mut wallet, &mut server, "empty").await;
    assert!(wallet.finish_idle_refresh());
    wallet.clear_idle_refresh();
    assert!(!probe(&mut wallet, &mut server, "").await);
}

#[tokio::test]
async fn identical_recreated_wallet_cannot_consume_another_instances_observation() {
    let (mut first, mut server, tx) = prepared("empty").await;
    establish(&mut first, &mut server, tx.as_ref(), "empty").await;
    let capture = first
        .capture_idle_refresh(&server.url(), &server.url())
        .unwrap();
    let observed = IdleRefreshObservation {
        context: capture.context,
        capture_id: capture.capture_id,
        fingerprint: first
            .idle_refresh
            .baseline
            .as_ref()
            .map(|b| b.fingerprint.clone()),
    };
    let mut replacement = wallet();
    apply_base(&mut replacement, Some(&server.url()), None, true);
    apply_ord(&mut replacement, &mut server, "empty").await;
    // All public descriptors, account numbers and material generations can
    // coincide after reconstruction. The private live-instance identity cannot.
    assert!(!replacement.apply_idle_refresh_observation(observed));
}

#[tokio::test]
async fn every_revealed_external_and_internal_script_of_both_roles_is_covered() {
    let mut server = TestServer::new().await;
    let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
        .with_scheme(crate::builder::AddressScheme::Dual)
        .build()
        .unwrap();
    for branch in std::iter::once(&mut wallet.vault_wallet).chain(wallet.payment_wallet.iter_mut())
    {
        for keychain in [KeychainKind::External, KeychainKind::Internal] {
            let _ = branch.reveal_addresses_to(keychain, 7).collect::<Vec<_>>();
        }
    }
    // Construct complete empty reads for both roles; empty stats still have to
    // cover all32 scripts, rather than just child zero or one keychain.
    let empty = |branch: &bdk_wallet::Wallet| CurrentStateUpdate {
        provider: Some(crate::current_state::ReadProvider::Esplora(server.url())),
        update: bdk_wallet::Update {
            chain: Some(branch.latest_checkpoint().insert(BlockId {
                height: 200,
                hash: tip(),
            })),
            ..Default::default()
        },
        outputs: BTreeMap::new(),
        active_scripts: BTreeSet::new(),
    };
    let vault = empty(&wallet.vault_wallet);
    let payment = empty(wallet.payment_wallet.as_ref().unwrap());
    wallet.apply_current_state(vault, Some(payment)).unwrap();
    apply_ord(&mut wallet, &mut server, "empty").await;
    let capture = wallet
        .capture_idle_refresh(&server.url(), &server.url())
        .unwrap();
    assert_eq!(capture.context.binding.scripts.len(), 32);
    assert!(!probe(&mut wallet, &mut server, "").await);
}

#[tokio::test]
async fn pending_transaction_eviction_requires_fresh_reconciliation_before_any_skip() {
    let (mut wallet, mut server, tx) = prepared("btc").await;
    establish(&mut wallet, &mut server, tx.as_ref(), "btc").await;
    let mut pending = funding(&wallet);
    pending.input[0].previous_output.vout = 1;
    let pending_id = pending.compute_txid();
    let mut graph = bdk_chain::TxGraph::default();
    let _ = graph.insert_tx(pending);
    let _ = graph.insert_seen_at(pending_id, crate::builder::wasm_now_secs());
    wallet
        .apply_sync(
            bdk_wallet::Update {
                tx_update: graph.into(),
                ..Default::default()
            },
            None::<bdk_wallet::Update>,
        )
        .unwrap();
    assert!(wallet
        .capture_idle_refresh(&server.url(), &server.url())
        .is_none());
    wallet
        .vault_wallet
        .apply_evicted_txs([(pending_id, crate::builder::wasm_now_secs())]);
    apply_base(&mut wallet, Some(&server.url()), tx.as_ref(), true);
    apply_ord(&mut wallet, &mut server, "btc").await;
    assert!(
        !probe(&mut wallet, &mut server, "").await,
        "the old baseline was retired, even after eviction"
    );
}

#[tokio::test]
async fn explicit_clear_retires_in_flight_observations_without_clobbering_newer_evidence() {
    for newer_capture in [false, true] {
        let (mut wallet, mut server, tx) = prepared("empty").await;
        establish(&mut wallet, &mut server, tx.as_ref(), "empty").await;
        let old = wallet
            .capture_idle_refresh(&server.url(), &server.url())
            .unwrap();
        let fingerprint = wallet
            .idle_refresh
            .baseline
            .as_ref()
            .unwrap()
            .fingerprint
            .clone();
        let observed = IdleRefreshObservation {
            context: old.context,
            capture_id: old.capture_id,
            fingerprint: Some(fingerprint.clone()),
        };
        wallet.clear_idle_refresh();
        if newer_capture {
            let fresh = wallet
                .capture_idle_refresh(&server.url(), &server.url())
                .unwrap();
            assert!(
                !wallet.apply_idle_refresh_observation(IdleRefreshObservation {
                    context: fresh.context,
                    capture_id: fresh.capture_id,
                    fingerprint: Some(fingerprint),
                })
            );
        }
        assert!(!wallet.apply_idle_refresh_observation(observed));
        apply_base(&mut wallet, Some(&server.url()), tx.as_ref(), true);
        apply_ord(&mut wallet, &mut server, "empty").await;
        assert_eq!(
            wallet.finish_idle_refresh(),
            newer_capture,
            "old replies must not recreate cleared evidence or destroy the newer pending candidate"
        );
    }
}

#[tokio::test]
async fn non_http_or_unmatched_providers_are_ineligible_before_any_probe_read() {
    for provider in [None, Some("https://different.example")] {
        let (mut wallet, mut server, tx) = prepared("empty").await;
        apply_base(&mut wallet, provider, tx.as_ref(), true);
        apply_ord(&mut wallet, &mut server, "empty").await;
        assert!(wallet
            .capture_idle_refresh(&server.url(), &server.url())
            .is_none());
    }
    let (mut wallet, server, _) = prepared("empty").await;
    let mut different_ord = TestServer::new().await;
    apply_ord(&mut wallet, &mut different_ord, "empty").await;
    assert!(wallet
        .capture_idle_refresh(&server.url(), &server.url())
        .is_none());
}

#[tokio::test]
async fn custom_transport_provenance_never_seals_a_direct_probe_provider() {
    for policy in [
        "normal", "proxy", "auth", "opaque", "no-store", "header", "timeout", "url-auth",
    ] {
        let mut server = TestServer::new().await;
        let mut wallet = wallet();
        // A complete empty read through each actual transport. The proxy case
        // uses an unresolvable origin, proving the caller's route is retained.
        let origin = if policy == "proxy" {
            "http://zinc-idle-direct.invalid".to_owned()
        } else if policy == "url-auth" {
            server
                .url()
                .replacen("http://", "http://disposable:user@", 1)
        } else {
            server.url()
        };
        let all = server.mock("GET", mockito::Matcher::Any).with_body_from_request(|request| {
            if request.path().contains("tip/hash") { tip().to_string().into_bytes() }
            else { json!({"chain_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0},
                "mempool_stats":{"tx_count":0,"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}}).to_string().into_bytes() }
        }).expect(3).create_async().await;
        let mut builder = esplora_client::Builder::new(&origin).max_retries(0);
        builder = match policy {
            "proxy" => builder.proxy(&server.url()),
            "auth" => builder.header("authorization", "Bearer disposable-test-credential"),
            "no-store" => builder.header("cache-control", "no-store"),
            "header" => builder.header("x-private-routing", "test"),
            "timeout" => builder.timeout(2),
            _ => builder,
        };
        let _proxy_pacing =
            (policy == "proxy").then(|| crate::backend_pacing::test_scope::isolate(&origin));
        let client = if policy == "opaque" {
            esplora_client::AsyncClient::<SyncSleeper>::from_client(
                origin.clone(),
                reqwest::Client::new(),
            )
        } else {
            builder.build_async_with_sleeper::<SyncSleeper>().unwrap()
        };
        assert_eq!(
            client.supports_default_transport(),
            policy == "normal",
            "{policy}"
        );
        let script = wallet.peek_taproot_address(0).script_pubkey();
        let request = bdk_chain::spk_client::SyncRequest::builder_at(1000)
            .spks_with_indexes([((KeychainKind::External, 0), script)])
            .build();
        let update = crate::current_state::fetch_esplora(
            &client,
            SyncRequestType::Incremental(request),
            5,
            1,
        )
        .await
        .unwrap();
        assert_eq!(
            update
                .provider
                .as_ref()
                .and_then(crate::current_state::ReadProvider::esplora),
            (policy == "normal").then_some(origin.as_str()),
            "{policy}"
        );
        all.assert_async().await;
        all.remove_async().await;
        // Prime a real stable local chain while retaining only the provider
        // proof produced by the actual read, then reconcile Ord normally.
        let provider = update
            .provider
            .as_ref()
            .and_then(crate::current_state::ReadProvider::esplora);
        apply_base(&mut wallet, provider, None, false);
        apply_ord(&mut wallet, &mut server, "empty").await;
        assert_eq!(
            wallet
                .capture_idle_refresh(&origin, &server.url())
                .is_some(),
            policy == "normal",
            "{policy}"
        );
    }
}

#[tokio::test]
async fn confirmed_activity_preserves_probes_but_changed_or_pending_history_retires_them() {
    let (mut wallet, mut server, tx) = prepared("empty").await;
    establish(&mut wallet, &mut server, tx.as_ref(), "empty").await;
    let generation = wallet.wallet_data_generation();
    let chain_generation = wallet.chain_state_generation();
    let asset_generation = wallet.asset_data_generation();
    let page = crate::history::TransactionPage {
        items: vec![],
        next_cursor: None,
        has_more: false,
    };
    let pager = wallet.prepare_activity_page(&server.url(), None).unwrap();
    wallet.retain_activity_page(pager, &page).unwrap();
    assert!(wallet.wallet_data_generation() > generation);
    assert_eq!(wallet.chain_state_generation(), chain_generation);
    assert_eq!(wallet.asset_data_generation(), asset_generation);
    assert!(probe(&mut wallet, &mut server, "").await);
    let pager = wallet.prepare_activity_page(&server.url(), None).unwrap();
    wallet.retain_activity_page(pager, &page).unwrap();
    assert!(probe(&mut wallet, &mut server, "").await);
    let mut changed = page;
    changed.items.push(crate::history::TxItem {
        txid: "00".repeat(32),
        amount_sats: 10,
        fee_sats: 0,
        confirmation_time: Some(1),
        tx_type: "receive".into(),
        inscriptions: vec![],
        parent_txids: vec![],
        index: 0,
    });
    let pager = wallet.prepare_activity_page(&server.url(), None).unwrap();
    wallet.retain_activity_page(pager, &changed).unwrap();
    assert!(!probe(&mut wallet, &mut server, "").await);
    establish(&mut wallet, &mut server, tx.as_ref(), "empty").await;
    changed.items[0].confirmation_time = None;
    let pager = wallet.prepare_activity_page(&server.url(), None).unwrap();
    wallet.retain_activity_page(pager, &changed).unwrap();
    assert!(!probe(&mut wallet, &mut server, "").await);
}

#[tokio::test]
async fn coherent_dual_role_reads_from_different_transports_still_apply_but_cannot_skip() {
    for transport in ["different-http", "one-custom", "both-non-http"] {
        let mut server = TestServer::new().await;
        let mut wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
            .with_scheme(crate::builder::AddressScheme::Dual)
            .build()
            .unwrap();
        let empty = |branch: &bdk_wallet::Wallet, provider: Option<String>| CurrentStateUpdate {
            provider: provider.map(crate::current_state::ReadProvider::Esplora),
            update: bdk_wallet::Update {
                chain: Some(branch.latest_checkpoint().insert(BlockId {
                    height: 200,
                    hash: tip(),
                })),
                ..Default::default()
            },
            outputs: BTreeMap::new(),
            active_scripts: BTreeSet::new(),
        };
        let vault_provider = (transport != "both-non-http").then(|| server.url());
        let payment_provider =
            (transport == "different-http").then(|| "https://different.example".to_owned());
        let vault = empty(&wallet.vault_wallet, vault_provider);
        let payment = empty(wallet.payment_wallet.as_ref().unwrap(), payment_provider);
        assert!(
            wallet.apply_current_state(vault, Some(payment)).is_ok(),
            "optimization provenance must not change coherent full-read acceptance: {transport}"
        );
        apply_ord(&mut wallet, &mut server, "empty").await;
        assert!(
            wallet
                .capture_idle_refresh(&server.url(), &server.url())
                .is_none(),
            "{transport}"
        );
    }
}

#[tokio::test]
async fn authenticated_ord_urls_keep_full_reconciliation_but_never_capture_idle_work() {
    let (mut wallet, mut server, _) = prepared("empty").await;
    let height = server
        .mock("GET", "/blockheight")
        .with_body("200")
        .expect(1)
        .create_async()
        .await;
    // Public dummy BasicAuth fixture, never a user credential.
    let authenticated = server
        .url()
        .replacen("http://", "http://public:fixture@", 1);
    let result = OrdClient::new(authenticated.clone())
        .reconcile_chain_holdings(wallet.ord_chain_context())
        .await
        .unwrap();
    assert!(wallet.apply_reconciled_ord_holdings(result).is_ok());
    height.assert_async().await;
    assert!(
        wallet.asset_state_is_current(),
        "ordinary full reconciliation remains valid"
    );
    assert!(wallet
        .capture_idle_refresh(&server.url(), &authenticated)
        .is_none());
}

#[tokio::test]
async fn notification_checkpoint_requires_new_base_and_ord_applies_for_every_asset_family() {
    for asset in ["empty", "bitcoin", "inscription", "rune", "mixed", "rare"] {
        for advances in ["neither", "base", "ord", "both"] {
            let (mut wallet, mut server, tx) = prepared_dual(asset).await;
            let capture = wallet
                .capture_notification_reconciliation(&server.url(), &server.url())
                .unwrap();
            if matches!(advances, "base" | "both") {
                apply_base(&mut wallet, Some(&server.url()), tx.as_ref(), true);
            }
            if matches!(advances, "ord" | "both") {
                apply_ord(&mut wallet, &mut server, asset).await;
            }
            let checkpoint = wallet.finish_notification_reconciliation(capture);
            assert_eq!(
                checkpoint.is_some(),
                advances == "both",
                "{asset}/{advances}"
            );
            if let Some(checkpoint) = checkpoint {
                assert!(wallet.notification_checkpoint_is_current(&checkpoint));
                wallet.clear_idle_refresh();
                assert!(!wallet.notification_checkpoint_is_current(&checkpoint));
            }
        }
    }
}

#[tokio::test]
async fn notification_capture_rejects_context_provider_and_scope_changes() {
    for change in [
        "instance",
        "account",
        "scope",
        "clear",
        "provider",
        "ord-provider",
    ] {
        let (mut wallet, mut server, tx) = prepared_dual("mixed").await;
        let capture = wallet
            .capture_notification_reconciliation(&server.url(), &server.url())
            .unwrap();
        match change {
            "instance" => {
                wallet = WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([37; 64]))
                    .with_scheme(crate::builder::AddressScheme::Dual)
                    .build()
                    .unwrap();
            }
            "account" => {
                wallet.account_generation += 1;
            }
            "scope" => {
                wallet.next_taproot_address().unwrap();
                wallet.next_taproot_address().unwrap();
            }
            "clear" => wallet.clear_idle_refresh(),
            _ => {}
        }
        let provider = server.url();
        apply_base(
            &mut wallet,
            Some(if change == "provider" {
                "https://other.example"
            } else {
                &provider
            }),
            tx.as_ref(),
            true,
        );
        apply_ord(&mut wallet, &mut server, "mixed").await;
        if change == "ord-provider" {
            wallet.idle_refresh.ord_provider = Some("https://other.example".to_owned());
        }
        assert!(
            wallet.finish_notification_reconciliation(capture).is_none(),
            "{change}"
        );
    }
}

#[tokio::test]
async fn notification_checkpoint_is_retired_by_later_data_or_incomplete_asset_state() {
    for change in [
        "base",
        "ord",
        "unverified",
        "full-scan",
        "account",
        "provider",
    ] {
        let (mut wallet, mut server, tx) = prepared("mixed").await;
        let capture = wallet
            .capture_notification_reconciliation(&server.url(), &server.url())
            .unwrap();
        apply_base(&mut wallet, Some(&server.url()), tx.as_ref(), true);
        apply_ord(&mut wallet, &mut server, "mixed").await;
        let checkpoint = wallet.finish_notification_reconciliation(capture).unwrap();
        match change {
            "base" => apply_base(&mut wallet, Some(&server.url()), tx.as_ref(), true),
            "ord" => apply_ord(&mut wallet, &mut server, "mixed").await,
            "unverified" => wallet.ordinals_verified = false,
            "full-scan" => wallet.force_next_full = true,
            "account" => wallet.account_generation += 1,
            "provider" => wallet.idle_refresh.base_provider = None,
            _ => unreachable!(),
        }
        assert!(
            !wallet.notification_checkpoint_is_current(&checkpoint),
            "{change}"
        );
    }
}

#[tokio::test]
async fn impossible_probe_drops_baseline_without_touching_verified_wallet_state() {
    let (mut wallet, mut server, tx) = prepared("btc").await;
    establish(&mut wallet, &mut server, tx.as_ref(), "btc").await;
    assert!(wallet.idle_refresh.baseline.is_some());
    let url = server.url();
    let prior = (
        wallet.chain_observed_at_unix,
        wallet.ordinals_observed_at_unix,
        wallet.wallet_data_generation(),
        wallet.asset_data_generation(),
    );
    server.reset();
    let opening = server
        .mock("GET", "/blocks/tip/hash")
        .expect(0)
        .create_async()
        .await;
    crate::backend_pacing::after_response(&url, 429, Some("60"));
    let cap = wallet.capture_idle_refresh(&url, &url).unwrap();
    let observation = tokio::time::timeout(Duration::from_secs(1), cap.fetch())
        .await
        .unwrap();
    assert!(!wallet.apply_idle_refresh_observation(observation));
    assert!(wallet.idle_refresh.baseline.is_none());
    assert!(!wallet.finish_idle_refresh());
    assert_eq!(
        prior,
        (
            wallet.chain_observed_at_unix,
            wallet.ordinals_observed_at_unix,
            wallet.wallet_data_generation(),
            wallet.asset_data_generation()
        )
    );
    assert!(wallet.asset_state_is_current());
    opening.assert_async().await;
}

#[tokio::test]
async fn electrum_read_retires_esplora_idle_and_notification_eligibility() {
    let (mut wallet, mut server, _) = prepared("empty").await;
    let url = server.url();
    assert!(wallet.capture_idle_refresh(&url, &url).is_some());
    let pending = wallet
        .capture_notification_reconciliation(&url, &url)
        .unwrap();
    // Deliberately use identical text for both protocols.
    let electrum = CurrentStateUpdate::from_complete_electrum_read(
        bdk_wallet::Update {
            chain: Some(wallet.vault_wallet.latest_checkpoint()),
            ..Default::default()
        },
        Default::default(),
        Default::default(),
        &url,
    )
    .unwrap();
    wallet.apply_current_state(electrum, None).unwrap();
    apply_ord(&mut wallet, &mut server, "empty").await;
    assert!(wallet.finish_notification_reconciliation(pending).is_none());
    assert!(wallet.capture_idle_refresh(&url, &url).is_none());
    apply_base(&mut wallet, Some(&url), None, false);
    apply_ord(&mut wallet, &mut server, "empty").await;
    assert!(wallet.capture_idle_refresh(&url, &url).is_some());
}
