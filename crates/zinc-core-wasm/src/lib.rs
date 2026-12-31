//! WebAssembly (`wasm-bindgen`) bindings for `zinc-core`.

use serde::{Deserialize, Serialize};
#[cfg(any(target_arch = "wasm32", test))]
use std::future::Future;
use wasm_bindgen::prelude::*;

pub use zinc_core::*;

mod diagnostics;
#[cfg(any(target_arch = "wasm32", test))]
mod discovery_activity_memo;
#[cfg(feature = "sign-intent")]
mod sign_intent_bindings;
#[cfg(any(target_arch = "wasm32", test))]
mod sync_read_cancellation;

#[cfg(feature = "sign-intent")]
pub use sign_intent_bindings::*;

macro_rules! zinc_log_error {
    (target: $target:expr, $($arg:tt)+) => {{
        if zinc_core::logging::should_log(zinc_core::logging::LogLevel::Error) {
            tracing::error!(target: $target, $($arg)+);
        }
    }};
    ($($arg:tt)+) => { zinc_log_error!(target: "zinc_core", $($arg)+) };
}

macro_rules! zinc_log_warn {
    (target: $target:expr, $($arg:tt)+) => {{
        if zinc_core::logging::should_log(zinc_core::logging::LogLevel::Warn) {
            tracing::warn!(target: $target, $($arg)+);
        }
    }};
    ($($arg:tt)+) => { zinc_log_warn!(target: "zinc_core", $($arg)+) };
}

macro_rules! zinc_log_info {
    (target: $target:expr, $($arg:tt)+) => {{
        if zinc_core::logging::should_log(zinc_core::logging::LogLevel::Info) {
            tracing::info!(target: $target, $($arg)+);
        }
    }};
    ($($arg:tt)+) => { zinc_log_info!(target: "zinc_core", $($arg)+) };
}

macro_rules! zinc_log_debug {
    (target: $target:expr, $($arg:tt)+) => {{
        if zinc_core::logging::should_log(zinc_core::logging::LogLevel::Debug) {
            tracing::debug!(target: $target, $($arg)+);
        }
    }};
    ($($arg:tt)+) => { zinc_log_debug!(target: "zinc_core", $($arg)+) };
}

macro_rules! zinc_log_trace {
    (target: $target:expr, $($arg:tt)+) => {{
        if zinc_core::logging::should_log(zinc_core::logging::LogLevel::Trace) {
            tracing::trace!(target: $target, $($arg)+);
        }
    }};
    ($($arg:tt)+) => { zinc_log_trace!(target: "zinc_core", $($arg)+) };
}

/// Non-blocking admission delay for shell HTTP requests.
#[wasm_bindgen]
pub fn backend_request_delay(url: &str) -> u32 {
    zinc_core::backend_pacing::backend_request_delay(url)
}

/// Persistent background admission for shell presentation reads.
#[wasm_bindgen]
pub fn backend_request_begin(url: &str) -> u32 {
    zinc_core::backend_pacing::backend_request_begin(url)
}

/// Selected-screen reads share the same origin budget and cooldown.
#[wasm_bindgen]
pub fn backend_request_begin_foreground(url: &str) -> u32 {
    zinc_core::backend_pacing::backend_request_begin_foreground(url)
}

/// Poll an admitted shell request slot.
#[wasm_bindgen]
pub fn backend_request_poll(url: &str, id: u32) -> u32 {
    zinc_core::backend_pacing::backend_request_poll(url, id)
}

/// Cancel a waiting shell request slot.
#[wasm_bindgen]
pub fn backend_request_cancel(url: &str, id: u32) {
    zinc_core::backend_pacing::backend_request_cancel(url, id);
}

/// Report an observed HTTP response status/Retry-After into the shared pacer.
#[wasm_bindgen]
pub fn backend_response_observed(url: &str, status: u16, retry_after: Option<String>) {
    zinc_core::backend_pacing::backend_response_observed(url, status, retry_after);
}

#[cfg(target_arch = "wasm32")]
fn backend_failure_to_js(failure: &BackendFailureV1) -> JsValue {
    serde_wasm_bindgen::to_value(failure)
        .unwrap_or_else(|_| JsValue::from_str("ZINC_BACKEND_FAILURE_V1"))
}

#[cfg(target_arch = "wasm32")]
fn backend_scan_failure_to_js(
    failure: BackendFailureV1,
    last_complete_tip: Option<u32>,
    operation_generation: u64,
    completed_keychains: u8,
    total_keychains: u8,
) -> JsValue {
    let retryable = failure.is_scan_retryable();
    backend_failure_to_js(&failure.with_scan_outcome(BackendScanOutcomeV1::incomplete(
        retryable,
        last_complete_tip,
        operation_generation,
        completed_keychains,
        total_keychains,
    )))
}

#[cfg(target_arch = "wasm32")]
fn ord_failure_to_js(error: zinc_core::ordinals::OrdError) -> JsValue {
    match error {
        zinc_core::ordinals::OrdError::Backend(failure) => backend_failure_to_js(&failure),
        other => JsValue::from_str(&other.to_string()),
    }
}

#[cfg(target_arch = "wasm32")]
fn ord_scan_failure_to_js(
    error: zinc_core::ordinals::OrdError,
    operation_generation: u64,
) -> JsValue {
    match error {
        zinc_core::ordinals::OrdError::Backend(failure) => {
            backend_scan_failure_to_js(failure, None, operation_generation, 0, 1)
        }
        other => ord_failure_to_js(other),
    }
}

// ============================================================================
// WASM Bindings
// ============================================================================

use std::sync::Once;

static INIT: Once = Once::new();
const LOG_TARGET_WASM: &str = "zinc_core::wasm";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InscriptionPreview {
    pub id: String,
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountDiscoveryReport {
    pub index: u32,
    pub path_type: String, // "standard" | "legacy"
    pub primary_address: String,
    pub spendable_sats: u64,
    pub postage_sats: u64,
    pub inscription_count: u32,
    pub inscriptions: Vec<InscriptionPreview>,
    pub taproot_external: String,
    pub taproot_internal: String,
    pub payment_external: Option<String>,
    pub payment_internal: Option<String>,
}

#[cfg(any(target_arch = "wasm32", test))]
#[allow(dead_code)]
async fn probe_single_account(
    client: &reqwest::Client,
    esplora_url: &str,
    ord_url: &str,
    network: Network,
    fingerprint_hex: &str,
    index: u32,
    taproot_xpub: &str,
    payment_xpub: Option<&String>,
    path_type: &str,
    include_empty: bool,
) -> Option<AccountDiscoveryReport> {
    // 1. Build descriptors for this specific index
    let (t_ext, t_int) = if path_type == "legacy" {
        let path = format!("86'/{}'/0'", i32::from(network != Network::Bitcoin));
        (
            format!("tr([{fingerprint_hex}/{path}]{taproot_xpub}/0/{index})"),
            format!("tr([{fingerprint_hex}/{path}]{taproot_xpub}/1/{index})"),
        )
    } else {
        let path = format!("86'/{}'/{index}'", i32::from(network != Network::Bitcoin));
        (
            format!("tr([{fingerprint_hex}/{path}]{taproot_xpub}/0/*)"),
            format!("tr([{fingerprint_hex}/{path}]{taproot_xpub}/1/*)"),
        )
    };

    let (p_ext, p_int) = if let Some(xpub) = payment_xpub {
        if path_type == "legacy" {
            let path = format!("84'/{}'/0'", i32::from(network != Network::Bitcoin));
            (
                Some(format!("wpkh([{fingerprint_hex}/{path}]{xpub}/0/{index})")),
                Some(format!("wpkh([{fingerprint_hex}/{path}]{xpub}/1/{index})")),
            )
        } else {
            let path = format!("84'/{}'/{index}'", i32::from(network != Network::Bitcoin));
            (
                Some(format!("wpkh([{fingerprint_hex}/{path}]{xpub}/0/*)")),
                Some(format!("wpkh([{fingerprint_hex}/{path}]{xpub}/1/*)")),
            )
        }
    } else {
        (None, None)
    };

    // 2. Initialize a temporary wallet to derive addresses
    let builder = WalletBuilder::new(network);
    let Ok(wallet) = builder.build_hardware(
        fingerprint_hex,
        t_ext.clone(),
        t_int.clone(),
        p_ext.clone(),
        p_int.clone(),
    ) else {
        return None;
    };

    let vault_addr = wallet.peek_taproot_address(0).to_string();
    let payment_addr = wallet.peek_payment_address(0).map(|a| a.to_string());

    // 3. Probing
    let mut spendable_sats = 0u64;
    let mut postage_sats = 0u64;
    let mut total_inscriptions = 0u32;
    let mut inscriptions = Vec::new();
    let mut has_activity = false;

    // Check Vault Address (Postage + Inscriptions)
    if let Some((bal, ins_list, active)) =
        fetch_addr_stats(client, esplora_url, ord_url, &vault_addr).await
    {
        postage_sats += bal;
        total_inscriptions += ins_list.len() as u32;
        inscriptions.extend(ins_list);
        if active {
            has_activity = true;
        }
    }

    // Check Payment Address (Spendable BTC)
    if let Some(p_addr) = payment_addr {
        if let Some((bal, ins_list, active)) =
            fetch_addr_stats(client, esplora_url, ord_url, &p_addr).await
        {
            spendable_sats += bal;
            total_inscriptions += ins_list.len() as u32;
            inscriptions.extend(ins_list);
            if active {
                has_activity = true;
            }
        }
    }

    // Bulk legacy discovery always includes index 0; exact account probing
    // includes the requested account even when it is still empty.
    if has_activity || index == 0 || include_empty {
        Some(AccountDiscoveryReport {
            index,
            path_type: path_type.to_string(),
            primary_address: vault_addr,
            spendable_sats,
            postage_sats,
            inscription_count: total_inscriptions,
            inscriptions,
            taproot_external: t_ext,
            taproot_internal: t_int,
            payment_external: p_ext,
            payment_internal: p_int,
        })
    } else {
        None
    }
}

#[cfg(any(target_arch = "wasm32", test))]
#[allow(dead_code)]
async fn fetch_addr_stats(
    client: &reqwest::Client,
    esplora_url: &str,
    ord_url: &str,
    address: &str,
) -> Option<(u64, Vec<InscriptionPreview>, bool)> {
    // 1. Get Balance from Esplora
    let url = format!("{esplora_url}/address/{address}");
    let mut balance = 0u64;
    let mut has_history = false;

    if let Ok(resp) = zinc_core::backend_pacing::send_background(client.get(&url)).await {
        if let Ok(json) = resp.json::<serde_json::Value>().await {
            let chain_stats = &json["chain_stats"];
            let mempool_stats = &json["mempool_stats"];

            let chain_funded = chain_stats["funded_txo_sum"].as_u64().unwrap_or(0);
            let chain_spent = chain_stats["spent_txo_sum"].as_u64().unwrap_or(0);
            let confirmed_balance = chain_funded.saturating_sub(chain_spent);

            let mempool_funded = mempool_stats["funded_txo_sum"].as_u64().unwrap_or(0);
            let mempool_spent = mempool_stats["spent_txo_sum"].as_u64().unwrap_or(0);
            let unconfirmed_balance = mempool_funded.saturating_sub(mempool_spent);

            balance = confirmed_balance.saturating_add(unconfirmed_balance);

            let tx_count = chain_stats["tx_count"].as_u64().unwrap_or(0)
                + mempool_stats["tx_count"].as_u64().unwrap_or(0);
            if tx_count > 0 {
                has_history = true;
            }
        }
    }

    // 2. Get Inscriptions from Ord
    let mut inscriptions = Vec::new();
    let ord_addr_url = format!("{ord_url}/address/{address}");
    if let Ok(resp) = zinc_core::backend_pacing::send_background(
        client
            .get(&ord_addr_url)
            .header("Accept", "application/json"),
    )
    .await
    {
        if let Ok(json) = resp.json::<serde_json::Value>().await {
            // Handle different JSON structures: { "inscriptions": [...] } or direct array [...]
            let list_opt = if let Some(list) = json["inscriptions"].as_array() {
                Some(list)
            } else {
                json.as_array()
            };

            if let Some(list) = list_opt {
                for item in list.iter().take(10) {
                    if let Some(id) = item.as_str() {
                        inscriptions.push(InscriptionPreview {
                            id: id.to_string(),
                            content_type: None,
                        });
                    } else if let Some(obj) = item.as_object() {
                        // Extract ID from object (handle various field names)
                        let id_opt = obj
                            .get("id")
                            .or(obj.get("inscription_id"))
                            .or(obj.get("inscriptionId"));
                        if let Some(id) = id_opt.and_then(|v| v.as_str()) {
                            let ct = obj
                                .get("content_type")
                                .or(obj.get("contentType"))
                                .and_then(|v| v.as_str())
                                .map(std::string::ToString::to_string);
                            inscriptions.push(InscriptionPreview {
                                id: id.to_string(),
                                content_type: ct,
                            });
                        }
                    }
                }
            }
        }
    }

    if has_history || balance > 0 || !inscriptions.is_empty() {
        Some((balance, inscriptions, true))
    } else {
        Some((0, Vec::new(), false))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
async fn first_active_receive_index_from_scan<F, Fut>(
    address_scan_depth: u32,
    mut has_activity_at: F,
) -> Option<u32>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = bool>,
{
    let depth = address_scan_depth.max(1);
    const ADDRESS_SCAN_BATCH_SIZE: u32 = 20;

    let mut batch_start = 0;
    while batch_start < depth {
        let batch_end = (batch_start + ADDRESS_SCAN_BATCH_SIZE).min(depth);
        let mut checks = Vec::with_capacity((batch_end - batch_start) as usize);
        for address_index in batch_start..batch_end {
            checks.push(has_activity_at(address_index));
        }

        let results = futures_util::future::join_all(checks).await;
        if let Some(offset) = results.iter().position(|is_active| *is_active) {
            return Some(batch_start + offset as u32);
        }

        batch_start = batch_end;
    }

    None
}

#[cfg(all(test, not(target_arch = "wasm32")))]
async fn account_is_active_from_receive_scan<F, Fut>(
    address_scan_depth: u32,
    has_activity_at: F,
) -> bool
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = bool>,
{
    first_active_receive_index_from_scan(address_scan_depth, has_activity_at)
        .await
        .is_some()
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum AccountDiscoveryProbeError {
    Deadline,
    #[cfg(target_arch = "wasm32")]
    RetiredScope,
    /// Retained for pure helper tests that do not construct a transport error.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    Backend,
    #[cfg(target_arch = "wasm32")]
    BackendFailure(BackendFailureV1),
}

#[cfg(target_arch = "wasm32")]
const ACCOUNT_DISCOVERY_ADDRESS_BATCH_SIZE: u32 = 4;
#[cfg(target_arch = "wasm32")]
const ACCOUNT_DISCOVERY_ADDRESS_REQUEST_TIMEOUT_MS: u32 = 10_000;

#[cfg(target_arch = "wasm32")]
async fn probe_esplora_address_activity(
    client: &reqwest::Client,
    url: String,
    deadline_ms: f64,
) -> Result<bool, AccountDiscoveryProbeError> {
    let remaining_ms = deadline_ms - js_sys::Date::now();
    if remaining_ms <= 0.0 {
        return Err(AccountDiscoveryProbeError::Deadline);
    }
    let request_timeout_ms = remaining_ms
        .min(f64::from(ACCOUNT_DISCOVERY_ADDRESS_REQUEST_TIMEOUT_MS))
        .ceil() as u32;
    let request = zinc_core::backend_pacing::send_background(client.get(&url));
    let timeout = gloo_timers::future::TimeoutFuture::new(request_timeout_ms.max(1));
    futures_util::pin_mut!(request);
    futures_util::pin_mut!(timeout);

    let response = match futures_util::future::select(request, timeout).await {
        futures_util::future::Either::Left((result, _)) => result.map_err(|error| {
            AccountDiscoveryProbeError::BackendFailure(
                BackendFailureV1::from_reqwest(
                    &error,
                    BackendDependencyV1::Esplora,
                    BackendOperationV1::Sync,
                )
                .with_upstream_code("account_discovery_probe_transport"),
            )
        })?,
        futures_util::future::Either::Right((_timed_out, _)) => {
            if js_sys::Date::now() >= deadline_ms {
                return Err(AccountDiscoveryProbeError::Deadline);
            }
            return Err(AccountDiscoveryProbeError::BackendFailure(
                BackendFailureV1::new(
                    BackendDependencyV1::Esplora,
                    BackendOperationV1::Sync,
                    BackendFailureCategoryV1::Timeout,
                )
                .with_upstream_code("account_discovery_probe_timeout"),
            ));
        }
    };

    if !response.status().is_success() {
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok());
        return Err(AccountDiscoveryProbeError::BackendFailure(
            BackendFailureV1::from_http_status(
                BackendDependencyV1::Esplora,
                BackendOperationV1::Sync,
                status,
                retry_after,
            )
            .with_upstream_code("account_discovery_probe_http"),
        ));
    }

    let json = response.json::<serde_json::Value>().await.map_err(|_| {
        AccountDiscoveryProbeError::BackendFailure(
            BackendFailureV1::invalid_response(
                BackendDependencyV1::Esplora,
                BackendOperationV1::Sync,
            )
            .with_upstream_code("account_discovery_probe_invalid_response"),
        )
    })?;
    let invalid_response = || {
        AccountDiscoveryProbeError::BackendFailure(
            BackendFailureV1::invalid_response(
                BackendDependencyV1::Esplora,
                BackendOperationV1::Sync,
            )
            .with_upstream_code("account_discovery_probe_invalid_response"),
        )
    };
    let chain_txs = json["chain_stats"]["tx_count"]
        .as_u64()
        .ok_or_else(&invalid_response)?;
    let mempool_txs = json["mempool_stats"]["tx_count"]
        .as_u64()
        .ok_or_else(invalid_response)?;
    Ok(chain_txs > 0 || mempool_txs > 0)
}

#[cfg(any(target_arch = "wasm32", test))]
async fn account_is_active_from_receive_scan_strict<F, Fut>(
    address_scan_depth: u32,
    has_activity_at: F,
) -> Result<bool, AccountDiscoveryProbeError>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<bool, AccountDiscoveryProbeError>>,
{
    first_active_receive_index_from_scan_strict(address_scan_depth, has_activity_at)
        .await
        .map(|index| index.is_some())
}

#[cfg(any(target_arch = "wasm32", test))]
async fn first_active_receive_index_from_scan_strict<F, Fut>(
    address_scan_depth: u32,
    mut has_activity_at: F,
) -> Result<Option<u32>, AccountDiscoveryProbeError>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<bool, AccountDiscoveryProbeError>>,
{
    let depth = address_scan_depth.max(1);
    #[cfg(target_arch = "wasm32")]
    const ADDRESS_SCAN_BATCH_SIZE: u32 = ACCOUNT_DISCOVERY_ADDRESS_BATCH_SIZE;
    #[cfg(not(target_arch = "wasm32"))]
    const ADDRESS_SCAN_BATCH_SIZE: u32 = 20;

    let mut batch_start = 0;
    while batch_start < depth {
        let batch_end = (batch_start + ADDRESS_SCAN_BATCH_SIZE).min(depth);
        let mut checks = Vec::with_capacity((batch_end - batch_start) as usize);
        for address_index in batch_start..batch_end {
            checks.push(has_activity_at(address_index));
        }

        let results = futures_util::future::join_all(checks).await;
        if let Some(offset) = results.iter().position(|result| matches!(result, Ok(true))) {
            return Ok(Some(batch_start + offset as u32));
        }
        if let Some(error) = results.into_iter().find_map(Result::err) {
            return Err(error);
        }

        batch_start = batch_end;
    }

    Ok(None)
}

/// Plan how many consecutive accounts can be probed together in one
/// `restore_batch` group without ever crossing `account_gap_limit`,
/// `max_accounts`, or `max_group_addrs` (300). Account 0 is probed solo so the
/// common single-account wallet skips binary splitting on `[0..gap]`.
#[cfg(any(target_arch = "wasm32", test))]
fn plan_restore_account_batch_len(
    account_index: u32,
    max_accounts: u32,
    current_gap: u32,
    account_gap_limit: u32,
    addrs_per_account: usize,
    max_group_addrs: usize,
) -> u32 {
    let remaining_accounts = max_accounts.saturating_sub(account_index);
    let gap_needed = account_gap_limit.saturating_sub(current_gap);
    if remaining_accounts == 0 || gap_needed == 0 {
        return 0;
    }
    if account_index == 0 {
        return 1;
    }
    let max_by_addrs = (max_group_addrs / addrs_per_account.max(1)).max(1) as u32;
    gap_needed.min(remaining_accounts).min(max_by_addrs)
}

/// Binary-search the lowest active index within `batches[start..end)` when the
/// caller has already established that at least one address in `batches[start..end)`
/// is active. Skips the redundant top-level group check (~ceil(log2(len)) calls).
#[cfg(any(target_arch = "wasm32", test))]
async fn bisect_first_active_index<G, GFut>(
    batches: &[Vec<String>],
    start: usize,
    end: usize,
    mut check_group: G,
) -> Result<u32, AccountDiscoveryProbeError>
where
    G: FnMut(Vec<String>) -> GFut,
    GFut: Future<Output = Result<bool, AccountDiscoveryProbeError>>,
{
    let mut left = start;
    let mut right = end;
    while left + 1 < right {
        let mid = left + (right - left) / 2;
        let left_flat: Vec<String> = batches[left..mid]
            .iter()
            .flat_map(|addrs| addrs.iter().cloned())
            .collect();
        if !left_flat.is_empty() && check_group(left_flat).await? {
            right = mid;
        } else {
            left = mid;
        }
    }
    Ok(left as u32)
}

/// Find the lowest active index across `batches` using group probes (up to
/// `max_group_addrs` addresses per call) and binary search on the first active
/// chunk. Empty ranges resolve in `ceil(total_addrs / max_group_addrs)` calls;
/// an active chunk pinpoints its exact minimum active index in `ceil(log2(len))`
/// calls. Every backend error fails closed immediately.
#[cfg(any(target_arch = "wasm32", test))]
async fn find_first_active_index_batched<G, GFut>(
    batches: &[Vec<String>],
    max_group_addrs: usize,
    mut check_group: G,
) -> Result<Option<u32>, AccountDiscoveryProbeError>
where
    G: FnMut(Vec<String>) -> GFut,
    GFut: Future<Output = Result<bool, AccountDiscoveryProbeError>>,
{
    let cap = max_group_addrs.max(1);
    let mut chunk_start = 0usize;
    while chunk_start < batches.len() {
        let mut chunk_end = chunk_start;
        let mut count = 0usize;
        while chunk_end < batches.len() {
            let next_len = batches[chunk_end].len();
            if chunk_end > chunk_start && count + next_len > cap {
                break;
            }
            count += next_len;
            chunk_end += 1;
        }
        let flat: Vec<String> = batches[chunk_start..chunk_end]
            .iter()
            .flat_map(|addrs| addrs.iter().cloned())
            .collect();
        if !flat.is_empty() && check_group(flat).await? {
            let idx = bisect_first_active_index(batches, chunk_start, chunk_end, &mut check_group)
                .await?;
            return Ok(Some(idx));
        }
        chunk_start = chunk_end;
    }
    Ok(None)
}

/// Determine the exact active flag for every account in `account_batches`
/// (whose combined address count fits in one `restore_batch` group) via
/// recursive binary splitting. Empty batches finish in 1 call; empty sub-ranges
/// are pruned in 1 call. Any error fails closed immediately.
#[cfg(any(target_arch = "wasm32", test))]
async fn find_active_accounts_in_batch<G, GFut>(
    account_batches: &[Vec<String>],
    mut check_group: G,
) -> Result<Vec<bool>, AccountDiscoveryProbeError>
where
    G: FnMut(Vec<String>) -> GFut,
    GFut: Future<Output = Result<bool, AccountDiscoveryProbeError>>,
{
    let mut active = vec![false; account_batches.len()];
    if account_batches.is_empty() {
        return Ok(active);
    }
    let mut stack = vec![(0usize, account_batches.len())];
    while let Some((lo, hi)) = stack.pop() {
        let flat: Vec<String> = account_batches[lo..hi]
            .iter()
            .flat_map(|addrs| addrs.iter().cloned())
            .collect();
        if flat.is_empty() {
            continue;
        }
        if !check_group(flat).await? {
            continue;
        }
        if hi - lo == 1 {
            active[lo] = true;
        } else {
            let mid = lo + (hi - lo) / 2;
            stack.push((mid, hi));
            stack.push((lo, mid));
        }
    }
    Ok(active)
}

#[cfg(any(target_arch = "wasm32", test))]
fn combine_strict_role_probe_results(
    vault_res: Result<bool, AccountDiscoveryProbeError>,
    payment_res: Result<bool, AccountDiscoveryProbeError>,
) -> Result<bool, AccountDiscoveryProbeError> {
    let vault_active = vault_res?;
    let payment_active = payment_res?;
    Ok(vault_active || payment_active)
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, Default)]
struct AccountDiscoveryTracker {
    max_active_index: Option<u32>,
    current_gap: u32,
    scanned_accounts: u32,
}

#[cfg(any(target_arch = "wasm32", test))]
impl AccountDiscoveryTracker {
    fn record_probe(&mut self, account_index: u32, active: bool) -> u32 {
        self.scanned_accounts = self.scanned_accounts.saturating_add(1);
        if active {
            self.max_active_index = Some(
                self.max_active_index
                    .map_or(account_index, |current| current.max(account_index)),
            );
            self.current_gap = 0;
        } else {
            self.current_gap = self.current_gap.saturating_add(1);
        }
        // A completed empty probe is progress too. Consumers use the callback
        // as an inactivity heartbeat while scanning the trailing unused gap;
        // only the discovered count controls which accounts may be published.
        self.discovered_count()
    }

    fn discovered_count(&self) -> u32 {
        self.max_active_index
            .map_or(1, |index| index.saturating_add(1))
    }

    fn gap_reached(&self, gap_limit: u32) -> bool {
        self.current_gap >= gap_limit
    }
}

#[cfg(target_arch = "wasm32")]
const ACCOUNT_DISCOVERY_SCHEMA_V1: u8 = 1;

#[cfg(target_arch = "wasm32")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountDiscoveryProgressV1 {
    version: u8,
    scanned_account_index: u32,
    discovered_count: u32,
}

#[cfg(target_arch = "wasm32")]
#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum AccountDiscoveryStopReasonV1 {
    GapLimit,
    Deadline,
    MaxAccounts,
}

#[cfg(target_arch = "wasm32")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountDiscoveryResponseV1 {
    version: u8,
    discovered_count: u32,
    scanned_accounts: u32,
    complete: bool,
    stop_reason: AccountDiscoveryStopReasonV1,
}

#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
enum ImportDiscoveryBranch {
    Both,
    Taproot,
    Payment,
}

#[cfg(target_arch = "wasm32")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportPathAccountHit {
    index: u32,
    first_active_address_index: u32,
}

#[cfg(target_arch = "wasm32")]
#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum ImportPathDiscoveryStopReasonV1 {
    GapLimit,
    Deadline,
    MaxAccounts,
}

#[cfg(target_arch = "wasm32")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportPathDiscoveryResponse {
    version: u8,
    active_accounts: Vec<ImportPathAccountHit>,
    scanned_accounts: u32,
    complete: bool,
    stop_reason: ImportPathDiscoveryStopReasonV1,
}

/// Initialize WASM module (call once on load).
#[wasm_bindgen(start)]
pub fn init() {
    zinc_log_trace!(target: LOG_TARGET_WASM, "init invoked");
    INIT.call_once(|| {
        // Better panic messages in the console
        console_error_panic_hook::set_once();
        diagnostics::install();
        zinc_log_info!(target: LOG_TARGET_WASM, "WASM module initialized");
    });
}

/// Set runtime log level for zinc-core internals.
#[wasm_bindgen]
pub fn set_log_level(level: &str) -> Result<(), JsValue> {
    let Some(parsed) = zinc_core::logging::parse_level(level) else {
        zinc_log_warn!(
            target: LOG_TARGET_WASM,
            "rejected invalid log level request ({})",
            zinc_core::logging::redacted_field("requested_level", level)
        );
        zinc_log_error!(
            target: LOG_TARGET_WASM,
            "invalid runtime log level request rejected"
        );
        return Err(JsValue::from_str(
            "Invalid log level. Use one of: off, error, warn, info, debug, trace",
        ));
    };

    zinc_core::logging::set_log_level(parsed);
    zinc_log_info!(
        target: LOG_TARGET_WASM,
        "runtime log level updated to {}",
        parsed.as_str()
    );
    Ok(())
}

/// Enable or disable zinc-core logging at runtime.
#[wasm_bindgen]
pub fn set_logging_enabled(enabled: bool) {
    zinc_core::logging::set_logging_enabled(enabled);
    zinc_log_info!(
        target: LOG_TARGET_WASM,
        "runtime logging {}",
        if enabled { "enabled" } else { "disabled" }
    );
}

/// Get current runtime log level.
#[wasm_bindgen]
pub fn get_log_level() -> String {
    zinc_core::logging::get_log_level().as_str().to_string()
}

/// Validate a mnemonic phrase.
#[wasm_bindgen]
pub fn validate_mnemonic(phrase: &str) -> bool {
    zinc_core::keys::validate_mnemonic(phrase)
}

/// Derive a Taproot address from a mnemonic.
#[wasm_bindgen]
pub fn derive_address(phrase: &str, network: &str) -> Result<String, JsValue> {
    let network = match network {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "signet" => Network::Signet,
        "testnet" => Network::Testnet,
        "regtest" => Network::Regtest,
        _ => return Err(JsValue::from_str("Invalid network")),
    };

    zinc_core::keys::derive_address(phrase, network).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[derive(Serialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
/// WASM response payload for mnemonic decryption.
pub struct DecryptResponse {
    /// Whether decryption succeeded.
    pub success: bool,
    /// Decrypted BIP-39 phrase.
    pub phrase: String,
    /// Decrypted phrase split into words.
    pub words: Vec<String>,
}

#[derive(Serialize)]
/// Borrow the zeroizing result while copying the required response into JavaScript-owned memory.
struct BorrowedDecryptResponse<'a> {
    success: bool,
    phrase: &'a str,
    words: &'a [String],
}

/// Generate a fresh random 256-bit vault key (hex) for the hardware-keystore (v3) flow.
///
/// The caller stores the returned hex in the platform hardware keystore (iOS keychain/Secure
/// Enclave, Android Keystore) and passes it back to `encrypt_wallet_with_key`. It is never
/// derived from the PIN, so a leaked vault blob cannot be brute-forced offline.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn generate_vault_key() -> js_sys::JsString {
    let key = zinc_core::vault::generate_vault_key_hex();
    // Copy directly into a JavaScript-owned string while `key` remains zeroizing. Returning a
    // Rust `String` would transfer its allocation to wasm-bindgen, which frees it without wiping.
    js_sys::JsString::from(key.as_str())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn generate_vault_key() -> zeroize::Zeroizing<String> {
    zinc_core::vault::generate_vault_key_hex()
}

/// Derive a raw key using Argon2id v0x13 in compiled WebAssembly.
///
/// Copies the derived bytes directly into a JS-owned `Uint8Array` while the
/// Rust buffers (`password`, `salt`, and derived key) remain wrapped in
/// `Zeroizing` and are wiped on drop.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn derive_argon2id_key(
    password: Vec<u8>,
    salt: Vec<u8>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_len: usize,
) -> Result<js_sys::Uint8Array, JsValue> {
    let password = zeroize::Zeroizing::new(password);
    let salt = zeroize::Zeroizing::new(salt);
    let derived = zinc_core::vault::derive_argon2id_key(
        &password,
        &salt,
        memory_kib,
        iterations,
        parallelism,
        output_len,
    )
    .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(js_sys::Uint8Array::from(derived.as_slice()))
}

#[cfg(not(target_arch = "wasm32"))]
pub fn derive_argon2id_key(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_len: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ZincError> {
    zinc_core::vault::derive_argon2id_key(
        password,
        salt,
        memory_kib,
        iterations,
        parallelism,
        output_len,
    )
}

/// Encrypt a mnemonic under a hardware-keystore vault key (hex), producing a version-3 vault.
#[wasm_bindgen]
pub fn encrypt_wallet_with_key(mnemonic: &str, key_hex: &str) -> Result<String, JsValue> {
    zinc_core::vault::encrypt_wallet_with_key(mnemonic, key_hex)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Encrypt a mnemonic and optional BIP-39 passphrase into a version-3 vault.
///
/// An empty passphrase produces the same vault as `encrypt_wallet_with_key`.
#[wasm_bindgen]
pub fn encrypt_wallet_secret_with_key(
    mnemonic: &str,
    passphrase: &str,
    key_hex: &str,
) -> Result<String, JsValue> {
    zinc_core::vault::encrypt_wallet_secret_with_key(mnemonic, passphrase, key_hex)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BorrowedDecryptSecretResponse<'a> {
    success: bool,
    phrase: &'a str,
    words: &'a [String],
    passphrase: &'a str,
    has_passphrase: bool,
}

/// Decrypt a version-3 vault into its mnemonic and BIP-39 passphrase.
///
/// Reads vaults with and without a passphrase; `passphrase` is empty for the latter.
#[wasm_bindgen]
pub fn decrypt_wallet_secret_with_key(
    encrypted_json: &str,
    key_hex: &str,
) -> Result<JsValue, JsValue> {
    let result = zinc_core::vault::decrypt_wallet_secret_with_key(encrypted_json, key_hex)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let response = BorrowedDecryptSecretResponse {
        success: true,
        phrase: &result.phrase,
        words: &result.words,
        passphrase: &result.passphrase,
        has_passphrase: result.has_passphrase(),
    };
    serde_wasm_bindgen::to_value(&response).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Whether `passphrase` is an acceptable BIP-39 passphrase (bounded length; never trimmed).
#[wasm_bindgen]
pub fn validate_bip39_passphrase(passphrase: &str) -> bool {
    zinc_core::keys::validate_bip39_passphrase(passphrase).is_ok()
}

/// Decrypt a version-3 vault with the hardware-keystore vault key (hex) and recover the mnemonic.
///
/// Refuses a vault that holds a BIP-39 passphrase; use `decrypt_wallet_secret_with_key`.
#[wasm_bindgen]
pub fn decrypt_wallet_with_key(encrypted_json: &str, key_hex: &str) -> Result<JsValue, JsValue> {
    let result = zinc_core::vault::decrypt_wallet_with_key(encrypted_json, key_hex)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let response = BorrowedDecryptResponse {
        success: true,
        phrase: &result.phrase,
        words: &result.words,
    };
    serde_wasm_bindgen::to_value(&response).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Encrypt arbitrary UTF-8 secret material under a version-3 vault key.
#[wasm_bindgen]
pub fn encrypt_secret_with_key(secret: &str, key_hex: &str) -> Result<String, JsValue> {
    zinc_core::vault::encrypt_secret_with_key(secret, key_hex)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Decrypt version-3 arbitrary secret material and return plaintext UTF-8.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn decrypt_secret_with_key(
    encrypted_json: &str,
    key_hex: &str,
) -> Result<js_sys::JsString, JsValue> {
    let secret = zinc_core::vault::decrypt_secret_with_key(encrypted_json, key_hex)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(js_sys::JsString::from(secret.as_str()))
}

#[cfg(not(target_arch = "wasm32"))]
pub fn decrypt_secret_with_key(
    encrypted_json: &str,
    key_hex: &str,
) -> Result<zeroize::Zeroizing<String>, JsValue> {
    zinc_core::vault::decrypt_secret_with_key(encrypted_json, key_hex)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

// ============================================================================
// Stateful Wallet Interface
// ============================================================================

use std::cell::{Cell, RefCell};
use std::rc::Rc;

const VITALITY_MAGIC: u32 = 0x005a_11ad;
#[cfg(target_arch = "wasm32")]
const SYNC_STALE_ERROR: &str = "Wallet state changed during sync; stale result discarded";
#[cfg(target_arch = "wasm32")]
const ORD_SYNC_STALE_ERROR: &str =
    "Wallet state changed during ordinals sync; stale result discarded";

#[derive(Clone, Copy)]
struct WalletState {
    network: Network,
    scheme: AddressScheme,
    derivation_mode: DerivationMode,
    payment_address_type: PaymentAddressType,
    account_index: u32,
}

#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
enum WalletMaterial {
    /// Seed wallet: BIP-39 phrase and its passphrase (empty when the wallet has none).
    MnemonicPhrase {
        phrase: String,
        passphrase: String,
    },
    WatchAddress(String),
    Hardware {
        fingerprint: [u8; 4],
    },
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
/// Memory-only, backend-owned evidence for one restore discovery job.
/// No balances, payloads, getters or externally writable evidence are exposed.
pub struct ZincWasmImportProbeScope {
    memo: Rc<RefCell<discovery_activity_memo::DiscoveryActivityMemo>>,
}
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
impl ZincWasmImportProbeScope {
    /// Fork a handle for one consuming async discovery call.
    pub fn fork(&self) -> ZincWasmImportProbeScope {
        Self {
            memo: self.memo.clone(),
        }
    }
    /// Retire every fork on cancellation, context transition or job completion.
    pub fn retire(&self) {
        self.memo.borrow_mut().retire();
    }
}

/// Parse the sign options and signer capabilities that every external
/// signing preparation takes.
fn external_signing_inputs(
    options: JsValue,
    capabilities: JsValue,
) -> Result<
    (
        Option<zinc_core::builder::SignOptions>,
        zinc_core::external_signing::ExternalSignerCapabilitiesV2,
    ),
    JsValue,
> {
    let sign_opts = if options.is_null() || options.is_undefined() {
        None
    } else {
        Some(
            serde_wasm_bindgen::from_value(options)
                .map_err(|error| JsValue::from_str(&format!("Invalid options: {error}")))?,
        )
    };
    let capabilities = serde_wasm_bindgen::from_value(capabilities)
        .map_err(|error| JsValue::from_str(&format!("Invalid signer capabilities: {error}")))?;
    Ok((sign_opts, capabilities))
}

/// Serialize a prepared external signing request, or its typed error.
fn external_signing_result(
    result: Result<
        zinc_core::external_signing::PreparedExternalSigningRequestV2,
        zinc_core::external_signing::PrepareExternalSigningErrorV2,
    >,
) -> Result<JsValue, JsValue> {
    match result {
        Ok(request) => serde_wasm_bindgen::to_value(&request).map_err(|error| {
            JsValue::from_str(&format!(
                "Failed to serialize external signing request: {error}"
            ))
        }),
        Err(error) => Err(serde_wasm_bindgen::to_value(&error)
            .unwrap_or_else(|_| JsValue::from_str(&error.to_string()))),
    }
}

#[wasm_bindgen]
/// WASM-safe stateful wallet handle wrapping the core `ZincWallet`.
pub struct ZincWasmWallet {
    inner: Rc<RefCell<ZincWallet>>,
    #[cfg(any(target_arch = "wasm32", test))]
    sync_reads: sync_read_cancellation::SyncReadCancellation,
    material: WalletMaterial,
    state: Cell<WalletState>,
    vitality: u32,
}

// Release a sync latch on every exit, including cancellation before apply.
// A retired operation must never clear a newer account generation's latch.
#[cfg(any(target_arch = "wasm32", test))]
struct SyncLatchGuard {
    inner: Rc<RefCell<ZincWallet>>,
    generation: u64,
}
#[cfg(any(target_arch = "wasm32", test))]
impl Drop for SyncLatchGuard {
    fn drop(&mut self) {
        if let Ok(mut wallet) = self.inner.try_borrow_mut() {
            if wallet.account_generation() == self.generation {
                wallet.release_sync_latch();
            }
        }
    }
}

#[wasm_bindgen]
impl ZincWasmWallet {
    /// Probe only an eligible periodic display refresh; uncertainty requires the existing full path.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = probeIdleRefresh)]
    pub fn probe_idle_refresh_for_host(
        &self,
        esplora_url: String,
        ord_url: String,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        let capture = self
            .inner
            .try_borrow_mut()
            .map_err(|_| JsValue::from_str("Wallet busy preparing idle refresh"))?
            .capture_idle_refresh(&esplora_url, &ord_url);
        let inner = self.inner.clone();
        let reads = self.sync_reads.clone();
        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let Some(capture) = capture else {
                return Ok(JsValue::FALSE);
            };
            let observed = match reads.run(capture.fetch()).await {
                Ok(observed) => observed,
                Err(_) => return Ok(JsValue::FALSE),
            };
            let unchanged = inner
                .try_borrow_mut()
                .map(|mut wallet| wallet.apply_idle_refresh_observation(observed))
                .unwrap_or(false);
            Ok(JsValue::from_bool(unchanged))
        }))
    }

    /// Read-only account-scoped mempool hint; null requires the normal fresh path.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = probeActivityMempool)]
    pub fn probe_activity_mempool_for_host(
        &self,
        esplora_url: String,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        let capture = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy preparing mempool read"))?
            .capture_activity_mempool(&esplora_url);
        let inner = self.inner.clone();
        let reads = self.sync_reads.clone();
        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let Some(capture) = capture else {
                return Ok(JsValue::NULL);
            };
            let observed = match reads.run_display(capture.fetch()).await {
                Ok(value) => value,
                Err(_) => return Ok(JsValue::NULL),
            };
            let txids = inner
                .try_borrow()
                .ok()
                .and_then(|wallet| wallet.activity_mempool_result(observed));
            serde_wasm_bindgen::to_value(&txids)
                .map_err(|_| JsValue::from_str("Invalid mempool hint"))
        }))
    }

    /// Finalize a private pre-sync candidate only after sealed successful base and Ord applies.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = finishIdleRefresh)]
    pub fn finish_idle_refresh_for_host(&self) -> Result<bool, JsValue> {
        self.check_vitality()?;
        self.inner
            .try_borrow_mut()
            .map(|mut wallet| wallet.finish_idle_refresh())
            .map_err(|_| JsValue::from_str("Wallet busy finishing idle refresh"))
    }

    /// Retire periodic optimization evidence, without changing data or signing authority.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = clearIdleRefresh)]
    pub fn clear_idle_refresh_for_host(&self) -> Result<(), JsValue> {
        self.check_vitality()?;
        self.inner
            .try_borrow_mut()
            .map(|mut wallet| wallet.clear_idle_refresh())
            .map_err(|_| JsValue::from_str("Wallet busy clearing idle refresh"))
    }

    /// Private worker input for local collector classification. Never forward
    /// raw range evidence to a renderer or save it with wallet state.
    #[cfg(feature = "network")]
    #[wasm_bindgen(js_name = verifiedSatRanges)]
    pub fn verified_sat_ranges_for_host(
        &self,
        ord_url: &str,
        esplora_url: &str,
    ) -> Result<Option<String>, JsValue> {
        self.check_vitality()?;
        self.inner
            .try_borrow()
            .map(|wallet| wallet.verified_sat_ranges(ord_url, esplora_url))
            .map_err(|_| JsValue::from_str("Wallet busy reading sat ranges"))
    }

    /// Version of the wallet's material asset projection, paired with
    /// chainStateGeneration by the worker when checking async ownership.
    #[wasm_bindgen(js_name = assetDataGeneration)]
    pub fn asset_data_generation_for_host(&self) -> Result<String, JsValue> {
        self.check_vitality()?;
        self.inner
            .try_borrow()
            .map(|wallet| wallet.asset_data_generation().to_string())
            .map_err(|_| JsValue::from_str("Wallet busy reading asset generation"))
    }

    /// Snapshot the chain generation before a trusted asynchronous transaction build.
    #[wasm_bindgen(js_name = chainStateGeneration)]
    pub fn chain_state_generation_for_host(&self) -> Result<String, JsValue> {
        self.check_vitality()?;
        self.inner
            .try_borrow()
            .map(|inner| inner.chain_state_generation().to_string())
            .map_err(|error| {
                JsValue::from_str(&format!("Wallet busy (chainStateGeneration): {error}"))
            })
    }

    /// Refresh a pending anchor through Core. Unknown outputs require a clean
    /// ancestry proof; already-classified protected outputs stay protected.
    #[wasm_bindgen(js_name = refreshCpfpAnchor)]
    pub async fn refresh_cpfp_anchor_for_host(
        &self,
        outpoint: String,
        expected_chain_generation: String,
        ord_url: String,
        esplora_url: String,
        transfer_child: Option<String>,
        inscription_change: Option<bool>,
    ) -> Result<(), JsValue> {
        self.check_vitality()?;
        let outpoint = outpoint
            .parse()
            .map_err(|_| JsValue::from_str("cpfp.anchor_provenance_unavailable"))?;
        let generation = expected_chain_generation
            .parse::<u64>()
            .map_err(|_| JsValue::from_str("cpfp.anchor_stale"))?;
        let capture = {
            let wallet = self
                .inner
                .try_borrow()
                .map_err(|_| JsValue::from_str("Wallet busy (CPFP capture)"))?;
            let inscription = inscription_change.unwrap_or(false);
            if let Some(encoded) = transfer_child {
                use base64::Engine;
                let invalid = || {
                    JsValue::from_str(if inscription {
                        "cpfp.anchor_protected"
                    } else {
                        "cpfp.anchor_rune_route"
                    })
                };
                if encoded.len() > 16384 {
                    return Err(invalid());
                }
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .map_err(|_| invalid())?;
                let child = bitcoin::Psbt::deserialize(&bytes).map_err(|_| invalid())?;
                if inscription {
                    wallet.capture_inscription_cpfp_anchor(outpoint, generation, &child)
                } else {
                    wallet.capture_rune_cpfp_anchor(outpoint, generation, &child)
                }
            } else if inscription {
                return Err(JsValue::from_str("cpfp.anchor_provenance_unavailable"));
            } else {
                wallet.capture_cpfp_anchor(outpoint, generation)
            }
        }
        .map_err(|error| JsValue::from_str(&error))?;
        let proof = capture
            .resolve(&ord_url, &esplora_url)
            .await
            .map_err(|error| JsValue::from_str(&error))?;
        self.check_vitality()?;
        self.inner
            .try_borrow_mut()
            .map_err(|_| JsValue::from_str("Wallet busy (CPFP apply)"))?
            .apply_verified_cpfp_anchor(proof)
            .map_err(|error| JsValue::from_str(&error))
    }

    /// Irreversibly remove live private material from this handle.
    ///
    /// Unlike dropping the JavaScript wrapper, this also scrubs the shared core wallet retained by
    /// outstanding async futures. The handle becomes unusable immediately after this succeeds.
    #[wasm_bindgen(js_name = lockPrivateMaterial)]
    pub fn lock_private_material(&mut self) -> Result<(), JsValue> {
        self.check_vitality()?;
        {
            let mut inner = self.inner.try_borrow_mut().map_err(|e| {
                JsValue::from_str(&format!("Wallet busy (lockPrivateMaterial): {e}"))
            })?;
            inner.lock_private_material();
        }
        #[cfg(any(target_arch = "wasm32", test))]
        self.sync_reads.cancel();
        zeroize::Zeroize::zeroize(&mut self.material);
        self.vitality = 0;
        Ok(())
    }

    fn parse_network_label(network: &str) -> Result<Network, JsValue> {
        match network {
            "mainnet" | "bitcoin" => Ok(Network::Bitcoin),
            "signet" => Ok(Network::Signet),
            "testnet" => Ok(Network::Testnet),
            "regtest" => Ok(Network::Regtest),
            _ => Err(JsValue::from_str("Invalid network")),
        }
    }

    fn parse_scheme_label(scheme: Option<&str>) -> AddressScheme {
        match scheme {
            Some("dual") => AddressScheme::Dual,
            _ => AddressScheme::Unified,
        }
    }

    fn parse_derivation_mode_label(mode: Option<&str>) -> Result<DerivationMode, JsValue> {
        match mode {
            Some("index") => Ok(DerivationMode::Index),
            Some("account") | None => Ok(DerivationMode::Account),
            _ => Err(JsValue::from_str("Invalid derivation mode")),
        }
    }

    fn parse_payment_address_type_label(
        address_type: Option<&str>,
    ) -> Result<PaymentAddressType, JsValue> {
        match address_type {
            Some("nested") => Ok(PaymentAddressType::NestedSegwit),
            Some("legacy") => Ok(PaymentAddressType::Legacy),
            Some("native") | None => Ok(PaymentAddressType::NativeSegwit),
            _ => Err(JsValue::from_str("Invalid payment address type")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_seed_wallet(
        network: Network,
        phrase: &str,
        passphrase: &str,
        scheme: AddressScheme,
        derivation_mode: DerivationMode,
        payment_address_type: PaymentAddressType,
        account_index: u32,
        persistence_json: Option<&str>,
    ) -> Result<ZincWallet, JsValue> {
        let mnemonic =
            ZincMnemonic::parse(phrase).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let mut builder =
            WalletBuilder::from_mnemonic_with_passphrase(network, &mnemonic, passphrase)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
        builder = builder
            .with_scheme(scheme)
            .with_derivation_mode(derivation_mode)
            .with_payment_address_type(payment_address_type)
            .with_account_index(account_index);

        if let Some(json) = persistence_json {
            builder = builder
                .with_persistence(json)
                .map_err(|e| JsValue::from_str(&e))?;
        }

        builder.build().map_err(|e| JsValue::from_str(&e))
    }

    #[wasm_bindgen]
    pub fn new_hardware(
        network: &str,
        fingerprint_hex: &str,
        taproot_external_desc: &str,
        taproot_internal_desc: &str,
        payment_external_desc: Option<String>,
        payment_internal_desc: Option<String>,
        account_index: u32,
        persistence_json: Option<String>,
        derivation_mode: Option<String>,
    ) -> Result<ZincWasmWallet, JsValue> {
        let network_enum = match network {
            "mainnet" | "bitcoin" => Network::Bitcoin,
            "signet" => Network::Signet,
            "testnet" => Network::Testnet,
            "regtest" => Network::Regtest,
            _ => return Err(JsValue::from_str("Invalid network")),
        };

        // Parse 4-byte fingerprint from hex or ignore depending on what we configured
        let mut fingerprint = [0u8; 4];
        if let Ok(fp_bytes) = hex::decode(fingerprint_hex) {
            if fp_bytes.len() == 4 {
                fingerprint.copy_from_slice(&fp_bytes);
            }
        }

        let persistence = if let Some(json) = persistence_json {
            Some(
                serde_json::from_str::<ZincPersistence>(&json)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?,
            )
        } else {
            None
        };

        let derivation_mode = Self::parse_derivation_mode_label(derivation_mode.as_deref())?;
        let mut builder = WalletBuilder::from_watch_only(network_enum)
            .with_account_index(account_index)
            .with_derivation_mode(derivation_mode);

        if let Some(p) = persistence {
            builder = builder.persistence(p);
        }

        let wallet = builder
            .build_hardware(
                fingerprint_hex,
                taproot_external_desc.to_string(),
                taproot_internal_desc.to_string(),
                payment_external_desc.clone(),
                payment_internal_desc.clone(),
            )
            .map_err(|e| JsValue::from_str(&e))?;

        zinc_log_debug!(
            target: LOG_TARGET_WASM,
            "new_hardware - network: {:?}, fp: {:?}, tap_ext: {}, pay_ext: {:?}",
            network_enum,
            fingerprint,
            taproot_external_desc,
            payment_external_desc
        );

        let scheme = wallet.scheme();
        Ok(ZincWasmWallet {
            inner: std::rc::Rc::new(std::cell::RefCell::new(wallet)),
            material: WalletMaterial::Hardware { fingerprint },
            state: std::cell::Cell::new(WalletState {
                network: network_enum,
                scheme,
                derivation_mode,
                payment_address_type: PaymentAddressType::NativeSegwit,
                account_index,
            }),
            vitality: VITALITY_MAGIC,
            #[cfg(any(target_arch = "wasm32", test))]
            sync_reads: Default::default(),
        })
    }

    fn build_watch_wallet(
        network: Network,
        watch_address: &str,
        scheme: AddressScheme,
        derivation_mode: DerivationMode,
        payment_address_type: PaymentAddressType,
        account_index: u32,
        persistence_json: Option<&str>,
    ) -> Result<ZincWallet, JsValue> {
        let mut builder = WalletBuilder::from_watch_only(network)
            .with_watch_address(watch_address)
            .map_err(|e| JsValue::from_str(&e))?;
        builder = builder
            .with_scheme(scheme)
            .with_derivation_mode(derivation_mode)
            .with_payment_address_type(payment_address_type)
            .with_account_index(account_index);

        if let Some(json) = persistence_json {
            builder = builder
                .with_persistence(json)
                .map_err(|e| JsValue::from_str(&e))?;
        }

        builder.build().map_err(|e| JsValue::from_str(&e))
    }

    fn build_wallet_for_state(
        material: &WalletMaterial,
        next_state: WalletState,
    ) -> Result<ZincWallet, JsValue> {
        match material {
            WalletMaterial::MnemonicPhrase { phrase, passphrase } => Self::build_seed_wallet(
                next_state.network,
                phrase,
                passphrase,
                next_state.scheme,
                next_state.derivation_mode,
                next_state.payment_address_type,
                next_state.account_index,
                None,
            ),
            WalletMaterial::WatchAddress(address) => Self::build_watch_wallet(
                next_state.network,
                address,
                next_state.scheme,
                next_state.derivation_mode,
                next_state.payment_address_type,
                next_state.account_index,
                None,
            ),
            WalletMaterial::Hardware { .. } => Err(JsValue::from_str(
                "Dynamic state updates are not yet supported for hardware wallets in this handle",
            )),
        }
    }

    /// BIP-39 seed of this seed wallet, derived with its passphrase.
    #[allow(dead_code)]
    fn seed(&self) -> Result<zinc_core::builder::Seed64, JsValue> {
        match &self.material {
            WalletMaterial::MnemonicPhrase { phrase, passphrase } => {
                let mnemonic = zinc_core::keys::ZincMnemonic::parse(phrase)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                let seed = mnemonic
                    .to_seed_with_passphrase(passphrase)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                Ok(zinc_core::builder::Seed64::from_array(*seed))
            }
            WalletMaterial::WatchAddress(_) | WalletMaterial::Hardware { .. } => {
                Err(JsValue::from_str(
                    "Operation is unavailable for watch-address and hardware profiles",
                ))
            }
        }
    }

    #[wasm_bindgen(constructor)]
    #[allow(clippy::needless_pass_by_value)]
    /// Create a wallet from a plaintext mnemonic phrase and optional BIP-39 passphrase.
    ///
    /// `network` accepts: `mainnet`, `bitcoin`, `testnet`, `signet`, `regtest`.
    /// `passphrase` is used exactly as given (never trimmed); omitted or empty means none.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: &str,
        phrase: &str,
        scheme_str: Option<String>,
        persistence_json: Option<String>,
        account_index: Option<u32>,
        derivation_mode_str: Option<String>,
        payment_address_type_str: Option<String>,
        passphrase: Option<String>,
    ) -> Result<ZincWasmWallet, JsValue> {
        let passphrase = passphrase.unwrap_or_default();
        let network_enum = Self::parse_network_label(network)?;
        let scheme = Self::parse_scheme_label(scheme_str.as_deref());
        let derivation_mode = Self::parse_derivation_mode_label(derivation_mode_str.as_deref())?;
        let payment_address_type =
            Self::parse_payment_address_type_label(payment_address_type_str.as_deref())?;
        let active_index = account_index.unwrap_or(0);
        let wallet = Self::build_seed_wallet(
            network_enum,
            phrase,
            &passphrase,
            scheme,
            derivation_mode,
            payment_address_type,
            active_index,
            persistence_json.as_deref(),
        )?;

        Ok(ZincWasmWallet {
            inner: Rc::new(RefCell::new(wallet)),
            material: WalletMaterial::MnemonicPhrase {
                phrase: phrase.to_string(),
                passphrase,
            },
            state: Cell::new(WalletState {
                network: network_enum,
                scheme,
                derivation_mode,
                payment_address_type,
                account_index: active_index,
            }),
            vitality: VITALITY_MAGIC,
            #[cfg(any(target_arch = "wasm32", test))]
            sync_reads: Default::default(),
        })
    }

    /// Initialize a wallet directly from a version-3 encrypted payload and its keystore DEK.
    #[wasm_bindgen]
    pub fn new_encrypted_with_key(
        network: &str,
        encrypted_json: &str,
        key_hex: &str,
        scheme_str: Option<String>,
        persistence_json: Option<String>,
        account_index: Option<u32>,
        derivation_mode_str: Option<String>,
        payment_address_type_str: Option<String>,
    ) -> Result<ZincWasmWallet, JsValue> {
        let network_enum = Self::parse_network_label(network)?;
        let scheme = Self::parse_scheme_label(scheme_str.as_deref());
        let derivation_mode = Self::parse_derivation_mode_label(derivation_mode_str.as_deref())?;
        let payment_address_type =
            Self::parse_payment_address_type_label(payment_address_type_str.as_deref())?;
        let active_index = account_index.unwrap_or(0);

        let mut result = zinc_core::vault::decrypt_wallet_secret_with_key(encrypted_json, key_hex)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let wallet = Self::build_seed_wallet(
            network_enum,
            &result.phrase,
            &result.passphrase,
            scheme,
            derivation_mode,
            payment_address_type,
            active_index,
            persistence_json.as_deref(),
        )?;

        // Transfer the existing allocation into the long-lived zeroizing owner without cloning it.
        let phrase = std::mem::take(&mut result.phrase);
        let passphrase = std::mem::take(&mut result.passphrase);

        Ok(ZincWasmWallet {
            inner: Rc::new(RefCell::new(wallet)),
            material: WalletMaterial::MnemonicPhrase { phrase, passphrase },
            state: Cell::new(WalletState {
                network: network_enum,
                scheme,
                derivation_mode,
                payment_address_type,
                account_index: active_index,
            }),
            vitality: VITALITY_MAGIC,
            #[cfg(any(target_arch = "wasm32", test))]
            sync_reads: Default::default(),
        })
    }

    /// Initialize wallet from a watch-only single-address profile.
    #[wasm_bindgen]
    pub fn new_watch_address(
        network: &str,
        watch_address: &str,
        persistence_json: Option<String>,
        account_index: Option<u32>,
    ) -> Result<ZincWasmWallet, JsValue> {
        let network_enum = Self::parse_network_label(network)?;
        let active_index = account_index.unwrap_or(0);
        let wallet = Self::build_watch_wallet(
            network_enum,
            watch_address,
            AddressScheme::Unified,
            DerivationMode::Account,
            PaymentAddressType::NativeSegwit,
            active_index,
            persistence_json.as_deref(),
        )?;

        Ok(ZincWasmWallet {
            inner: Rc::new(RefCell::new(wallet)),
            material: WalletMaterial::WatchAddress(watch_address.to_string()),
            state: Cell::new(WalletState {
                network: network_enum,
                scheme: AddressScheme::Unified,
                derivation_mode: DerivationMode::Account,
                payment_address_type: PaymentAddressType::NativeSegwit,
                account_index: active_index,
            }),
            vitality: VITALITY_MAGIC,
            #[cfg(any(target_arch = "wasm32", test))]
            sync_reads: Default::default(),
        })
    }

    fn check_vitality(&self) -> Result<(), JsValue> {
        if self.vitality != VITALITY_MAGIC {
            return Err(JsValue::from_str("Wallet handle is stale or corrupted due to context destruction. Please reload the extension."));
        }
        // Defensive check: ensure the Rc's strong count is sane.
        // A count of 0 would trigger UB in Rc::clone / try_borrow.
        let sc = Rc::strong_count(&self.inner);
        if sc == 0 {
            return Err(JsValue::from_str(
                "Internal error: Rc strong count is 0 (memory corruption). Please reload the extension."
            ));
        }
        Ok(())
    }

    fn state_snapshot(&self) -> WalletState {
        self.state.get()
    }

    fn replace_wallet(
        &self,
        mut next_wallet: ZincWallet,
        next_state: WalletState,
        busy_context: &str,
    ) -> Result<(), JsValue> {
        match self.inner.try_borrow_mut() {
            Ok(mut inner) => {
                next_wallet.set_account_generation(inner.account_generation().wrapping_add(1));
                *inner = next_wallet;
                self.state.set(next_state);
                #[cfg(any(target_arch = "wasm32", test))]
                self.sync_reads.cancel();
                Ok(())
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy ({busy_context}): {e}"
            ))),
        }
    }

    #[cfg(target_arch = "wasm32")]
    fn generation_mismatch_error(
        inner_rc: &Rc<RefCell<ZincWallet>>,
        expected_generation: u64,
        message: &str,
    ) -> Option<JsValue> {
        match inner_rc.try_borrow() {
            Ok(inner) if inner.account_generation() != expected_generation => {
                Some(JsValue::from_str(message))
            }
            _ => None,
        }
    }

    #[cfg(target_arch = "wasm32")]
    fn clear_syncing_if_generation_matches(
        inner_rc: &Rc<RefCell<ZincWallet>>,
        expected_generation: u64,
    ) {
        if let Ok(mut inner) = inner_rc.try_borrow_mut() {
            if inner.account_generation() == expected_generation {
                inner.release_sync_latch();
            }
        }
    }

    /// Export current in-memory wallet changesets as serialized JSON.
    pub fn export_changeset(&self) -> Result<String, JsValue> {
        self.check_vitality()?;
        zinc_log_debug!(target: LOG_TARGET_WASM, "export_changeset called (wrapper)");
        let res = match self.inner.try_borrow() {
            Ok(inner) => inner
                .export_changeset()
                .map_err(|e| JsValue::from_str(&e))
                .and_then(|p| {
                    serde_json::to_string(&p).map_err(|e| JsValue::from_str(&e.to_string()))
                }),
            Err(e) => {
                zinc_log_debug!(target: LOG_TARGET_WASM, "export_changeset failed to borrow: {:?}", e);
                Err(JsValue::from_str(&format!(
                    "Wallet busy (export_changeset): {e}"
                )))
            }
        };
        zinc_log_debug!(target: LOG_TARGET_WASM, "export_changeset finished (wrapper)");
        res
    }

    /// Reveal and return the next UNUSED taproot receive address (Sparrow-style). Idempotent until
    /// used; may reveal a fresh address, so the caller should persist the changeset afterwards.
    #[wasm_bindgen(js_name = nextUnusedTaprootAddress)]
    pub fn next_unused_taproot_address(&self) -> Result<String, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow_mut() {
            Ok(mut inner) => inner
                .next_unused_taproot_address()
                .map(|a| a.to_string())
                .map_err(|e| JsValue::from_str(&e)),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (next address): {e}"
            ))),
        }
    }

    /// Change the address scheme (Unified <-> Dual) on the fly.
    /// This rebuilds the internal wallet using the stored phrase.
    pub fn set_scheme(&self, scheme_str: &str) -> Result<(), JsValue> {
        self.check_vitality()?;
        let new_scheme = match scheme_str {
            "dual" => AddressScheme::Dual,
            "unified" => AddressScheme::Unified,
            _ => return Err(JsValue::from_str("Invalid scheme")),
        };

        let state = self.state_snapshot();
        if state.scheme == new_scheme {
            return Ok(());
        }

        let next_state = WalletState {
            scheme: new_scheme,
            ..state
        };
        let next_wallet = Self::build_wallet_for_state(&self.material, next_state)?;
        self.replace_wallet(next_wallet, next_state, "set_scheme")
    }

    /// Switch the active account index.
    /// This rebuilds the internal wallet logic for the new account.
    /// Note: Persistence is NOT carried over automatically for clear separation.
    pub fn set_active_account(&self, account_index: u32) -> Result<(), JsValue> {
        self.check_vitality()?;
        let state = self.state_snapshot();
        if state.account_index == account_index {
            return Ok(());
        }

        // A single watched address cannot derive another account. Allow
        // existing profiles with a legacy index to reopen and return to zero.
        if account_index != 0 && matches!(self.material, WalletMaterial::WatchAddress(_)) {
            return Err(JsValue::from_str(
                "Address watch profiles support account index 0 only",
            ));
        }

        let next_state = WalletState {
            account_index,
            ..state
        };
        let next_wallet = Self::build_wallet_for_state(&self.material, next_state)?;
        self.replace_wallet(next_wallet, next_state, "set_active_account")
    }

    /// Restore an account's public snapshot using this handle's already-unlocked
    /// seed owner. No secret material crosses the WASM boundary. The builder
    /// checks descriptor identity and filters current-output snapshots by their
    /// network/descriptors; restored data never restores chain/Ord authority.
    /// Construction completes before replacement, so malformed snapshots leave
    /// the source account intact. Replacement retires the old read generation.
    /// Returns whether the target's descriptor-bound current state was restored.
    pub fn set_active_account_with_persistence(
        &self,
        account_index: u32,
        persistence_json: Option<String>,
    ) -> Result<bool, JsValue> {
        self.check_vitality()?;
        let state = self.state_snapshot();
        let WalletMaterial::MnemonicPhrase { phrase, passphrase } = &self.material else {
            return Err(JsValue::from_str(
                "Account snapshot restore requires an unlocked seed wallet",
            ));
        };
        if state.account_index == account_index {
            return self
                .inner
                .try_borrow()
                .map(|inner| inner.has_current_state())
                .map_err(|e| JsValue::from_str(&format!("Wallet busy (account restore): {e}")));
        }
        let next_state = WalletState {
            account_index,
            ..state
        };
        if let Some(json) = persistence_json.as_deref() {
            let snapshot: builder::ZincPersistence = serde_json::from_str(json)
                .map_err(|_| JsValue::from_str("Invalid account snapshot"))?;
            if snapshot
                .taproot
                .as_ref()
                .and_then(|s| s.network)
                .is_some_and(|n| n != next_state.network)
                || snapshot
                    .payment
                    .as_ref()
                    .and_then(|s| s.network)
                    .is_some_and(|n| n != next_state.network)
            {
                return Err(JsValue::from_str("Account snapshot network mismatch"));
            }
        }
        let next_wallet = Self::build_seed_wallet(
            next_state.network,
            phrase,
            passphrase,
            next_state.scheme,
            next_state.derivation_mode,
            next_state.payment_address_type,
            next_state.account_index,
            persistence_json.as_deref(),
        )?;
        if next_wallet.network() != next_state.network
            || next_wallet
                .payment_network()
                .is_some_and(|net| net != next_state.network)
        {
            return Err(JsValue::from_str("Account snapshot network mismatch"));
        }
        let restored = next_wallet.has_current_state();
        self.replace_wallet(next_wallet, next_state, "account restore")?;
        Ok(restored)
    }

    /// Change the network on the fly.
    pub fn set_network(&self, network_str: &str) -> Result<(), JsValue> {
        self.check_vitality()?;
        let new_network = match network_str {
            "mainnet" => Network::Bitcoin,
            "testnet" => Network::Testnet,
            "signet" => Network::Signet,
            "regtest" => Network::Regtest,
            _ => return Err(JsValue::from_str("Invalid network")),
        };

        let state = self.state_snapshot();
        if state.network == new_network {
            return Ok(());
        }

        let next_state = WalletState {
            network: new_network,
            ..state
        };
        let next_wallet = Self::build_wallet_for_state(&self.material, next_state)?;
        self.replace_wallet(next_wallet, next_state, "set_network")
    }

    /// Switch logical account derivation mode.
    pub fn set_derivation_mode(&self, mode_str: &str) -> Result<(), JsValue> {
        self.check_vitality()?;
        let new_mode = match mode_str {
            "account" => DerivationMode::Account,
            "index" => DerivationMode::Index,
            _ => return Err(JsValue::from_str("Invalid derivation mode")),
        };
        let state = self.state_snapshot();
        if state.derivation_mode == new_mode {
            return Ok(());
        }

        let next_state = WalletState {
            derivation_mode: new_mode,
            ..state
        };
        let next_wallet = Self::build_wallet_for_state(&self.material, next_state)?;
        self.replace_wallet(next_wallet, next_state, "set_derivation_mode")
    }

    /// Get the current derivation mode label.
    pub fn get_derivation_mode(&self) -> String {
        match self.state_snapshot().derivation_mode {
            DerivationMode::Account => "account".to_string(),
            DerivationMode::Index => "index".to_string(),
        }
    }

    /// Switch payment address type for dual scheme wallets.
    pub fn set_payment_address_type(&self, address_type_str: &str) -> Result<(), JsValue> {
        self.check_vitality()?;
        let new_type = match address_type_str {
            "native" => PaymentAddressType::NativeSegwit,
            "nested" => PaymentAddressType::NestedSegwit,
            "legacy" => PaymentAddressType::Legacy,
            _ => return Err(JsValue::from_str("Invalid payment address type")),
        };
        let state = self.state_snapshot();
        if state.payment_address_type == new_type {
            return Ok(());
        }

        let next_state = WalletState {
            payment_address_type: new_type,
            ..state
        };
        let next_wallet = Self::build_wallet_for_state(&self.material, next_state)?;
        self.replace_wallet(next_wallet, next_state, "set_payment_address_type")
    }

    /// Get the current payment address type label.
    pub fn get_payment_address_type(&self) -> String {
        match self.state_snapshot().payment_address_type {
            PaymentAddressType::NativeSegwit => "native".to_string(),
            PaymentAddressType::NestedSegwit => "nested".to_string(),
            PaymentAddressType::Legacy => "legacy".to_string(),
        }
    }

    #[wasm_bindgen(js_name = get_accounts)]
    /// Enumerate account previews from index `0..count` for the active seed.
    pub fn get_accounts(&self, count: u32) -> Result<JsValue, JsValue> {
        self.check_vitality()?;

        let inner = self
            .inner
            .try_borrow()
            .map_err(|e| JsValue::from_str(&format!("Wallet busy (get_accounts): {e}")))?;

        let accounts = inner.get_accounts(count);
        Ok(serde_wasm_bindgen::to_value(&accounts)?)
    }
    #[wasm_bindgen(js_name = getAccountRange)]
    /// Bounded local identity derivation, independent of network discovery.
    pub fn get_account_range(&self, start: u32, count: u32) -> Result<JsValue, JsValue> {
        self.check_vitality()?;
        let inner = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy (getAccountRange)"))?;
        let accounts = inner
            .get_account_range(start, count)
            .map_err(|error| JsValue::from_str(&error))?;
        serde_wasm_bindgen::to_value(&accounts).map_err(Into::into)
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = probeHardwareAccounts)]
    /// High-performance parallel probing of hardware account ranges.
    /// Checks both Standard and Legacy paths for balances and inscriptions.
    pub fn probe_hardware_accounts(
        network: String,
        fingerprint_hex: String,
        esplora_url: String,
        ord_url: String,
        standard_taproot_xpub: String,
        standard_payment_xpub: String,
        legacy_taproot_xpub: String,
        legacy_payment_xpub: String,
        start_index: u32,
        end_index: u32,
    ) -> Result<js_sys::Promise, JsValue> {
        let network_enum = match network.as_str() {
            "mainnet" | "bitcoin" => Network::Bitcoin,
            "signet" => Network::Signet,
            "testnet" => Network::Testnet,
            "regtest" => Network::Regtest,
            _ => return Err(JsValue::from_str("Invalid network")),
        };

        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let client = reqwest::Client::new();
            let mut reports = Vec::new();

            // Parallelism configuration
            const ACCOUNT_BATCH_SIZE: usize = 5;

            for batch_start in (start_index..=end_index).step_by(ACCOUNT_BATCH_SIZE) {
                let batch_end = (batch_start + ACCOUNT_BATCH_SIZE as u32).min(end_index + 1);
                let mut batch_futures = Vec::new();

                for idx in batch_start..batch_end {
                    let client = client.clone();
                    let esplora = esplora_url.clone();
                    let ord = ord_url.clone();
                    let s_t_xpub = standard_taproot_xpub.clone();
                    let s_p_xpub = standard_payment_xpub.clone();
                    let l_t_xpub = legacy_taproot_xpub.clone();
                    let l_p_xpub = legacy_payment_xpub.clone();
                    let fp = fingerprint_hex.clone();

                    batch_futures.push(async move {
                        // 1. Probe Standard Path (m/86'/0'/idx' and m/84'/0'/idx')
                        // The bulk compatibility API receives only the
                        // account-0 standard xpub, so it cannot derive other
                        // hardened accounts. Exact account-N probes use the
                        // dedicated API below with an xpub exported at N.
                        let standard_report = if idx == 0 {
                            probe_single_account(
                                &client,
                                &esplora,
                                &ord,
                                network_enum,
                                &fp,
                                idx,
                                &s_t_xpub,
                                Some(&s_p_xpub),
                                "standard",
                                false,
                            )
                            .await
                        } else {
                            None
                        };

                        // 2. Probe Legacy Path (m/86'/0'/0'/0/idx and m/84'/0'/0'/0/idx)
                        let legacy_report = probe_single_account(
                            &client,
                            &esplora,
                            &ord,
                            network_enum,
                            &fp,
                            idx,
                            &l_t_xpub,
                            Some(&l_p_xpub),
                            "legacy",
                            false,
                        )
                        .await;

                        (standard_report, legacy_report)
                    });
                }

                let batch_results = futures_util::future::join_all(batch_futures).await;
                for (s, l) in batch_results {
                    if let Some(r) = s {
                        reports.push(r);
                    }
                    if let Some(r) = l {
                        reports.push(r);
                    }
                }
            }

            Ok(serde_wasm_bindgen::to_value(&reports)?)
        }))
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = probeHardwareAccount)]
    /// Probe one standard BIP84/BIP86 hardened account. The supplied xpubs
    /// must have been exported at the exact requested account index.
    pub fn probe_hardware_account(
        network: String,
        fingerprint_hex: String,
        esplora_url: String,
        ord_url: String,
        account_index: u32,
        taproot_xpub: String,
        payment_xpub: String,
    ) -> Result<js_sys::Promise, JsValue> {
        let network_enum = match network.as_str() {
            "mainnet" | "bitcoin" => Network::Bitcoin,
            "signet" => Network::Signet,
            "testnet" => Network::Testnet,
            "regtest" => Network::Regtest,
            _ => return Err(JsValue::from_str("Invalid network")),
        };

        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let client = reqwest::Client::new();
            let report = probe_single_account(
                &client,
                &esplora_url,
                &ord_url,
                network_enum,
                &fingerprint_hex,
                account_index,
                &taproot_xpub,
                Some(&payment_xpub),
                "standard",
                true,
            )
            .await
            .ok_or_else(|| JsValue::from_str("Unable to build hardware account descriptors"))?;

            Ok(serde_wasm_bindgen::to_value(&report)?)
        }))
    }

    /// Return cached inscription list currently loaded in wallet state.
    pub fn get_inscriptions(&self) -> Result<JsValue, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => serde_wasm_bindgen::to_value(inner.inscriptions())
                .map_err(|e| JsValue::from_str(&format!("Failed to serialize inscriptions: {e}"))),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (get_inscriptions): {e}"
            ))),
        }
    }

    /// List all wallet UTXOs across keychains, annotated with inscription/rune info and an estimate
    /// of salvageable cardinal sats (for the Sparrow full-screen coin-control view).
    #[wasm_bindgen(js_name = getDappUtxos)]
    pub fn get_dapp_utxos(&self, request_json: &str) -> Result<String, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::dapp_utxos::DappUtxoRequestV1::from_json(request_json)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let page = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("utxos.unavailable"))?
            .dapp_cardinal_utxos(&request)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        serde_json::to_string(&page).map_err(|_| JsValue::from_str("utxos.unavailable"))
    }

    #[wasm_bindgen(js_name = getUtxos)]
    pub fn get_utxos(&self) -> Result<JsValue, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => serde_wasm_bindgen::to_value(&inner.list_utxos())
                .map_err(|e| JsValue::from_str(&format!("Failed to serialize utxos: {e}"))),
            Err(e) => Err(JsValue::from_str(&format!("Wallet busy (get_utxos): {e}"))),
        }
    }

    /// Bounded read-only ownership queries against the active account index.
    #[wasm_bindgen(js_name = getIndexedAddressOwnership)]
    pub fn get_indexed_address_ownership(&self, addresses: JsValue) -> Result<JsValue, JsValue> {
        self.check_vitality()?;
        let addresses: Vec<String> = serde_wasm_bindgen::from_value(addresses)
            .map_err(|_| JsValue::from_str("Invalid ownership address batch"))?;
        let inner = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy (get_indexed_address_ownership)"))?;
        let owned = inner
            .indexed_address_ownership(&addresses)
            .map_err(|error| JsValue::from_str(&error))?;
        serde_wasm_bindgen::to_value(&owned)
            .map_err(|_| JsValue::from_str("Failed to serialize address ownership"))
    }

    /// Return address-level candidates for dApp payment/ordinals role selection.
    #[wasm_bindgen(js_name = getDappAddressCandidates)]
    pub fn get_dapp_address_candidates(&self, scan_depth: Option<u32>) -> Result<JsValue, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => serde_wasm_bindgen::to_value(&inner.dapp_address_candidates(scan_depth))
                .map_err(|e| {
                    JsValue::from_str(&format!("Failed to serialize dApp address candidates: {e}"))
                }),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (get_dapp_address_candidates): {e}"
            ))),
        }
    }

    /// Reveal selected dApp addresses so unused external addresses are persisted for scanning.
    #[wasm_bindgen(js_name = confirmDappAddressSelection)]
    pub fn confirm_dapp_address_selection(
        &self,
        payment_address: String,
        ordinals_address: String,
        scan_depth: Option<u32>,
    ) -> Result<(), JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow_mut() {
            Ok(mut inner) => inner
                .confirm_dapp_address_selection(&payment_address, &ordinals_address, scan_depth)
                .map_err(|e| JsValue::from_str(&e)),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (confirm_dapp_address_selection): {e}"
            ))),
        }
    }

    /// Return cached read-only rune balances currently loaded in wallet state.
    #[wasm_bindgen(js_name = getRuneBalances)]
    pub fn get_rune_balances(&self) -> Result<JsValue, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => inner
                .rune_balances_for_display()
                .serialize(
                    &serde_wasm_bindgen::Serializer::new()
                        .serialize_maps_as_objects(true)
                        .serialize_missing_as_null(true),
                )
                .map_err(|e| JsValue::from_str(&format!("Failed to serialize rune balances: {e}"))),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (get_rune_balances): {e}"
            ))),
        }
    }

    /// Resolve rune metadata (name, symbol, divisibility, parent inscription,
    /// mint terms) for the given rune IDs or names.
    ///
    /// Serves hits from the wallet's cache and fetches misses from the ord
    /// server, writing them back to the cache. Returns a JSON object
    /// `{ resolved: { [id]: RuneInfo }, failed: string[] }` so callers can
    /// degrade gracefully on partial network failures.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = resolveRuneInfo)]
    pub fn resolve_rune_info(
        &self,
        ord_url: String,
        ids: Vec<String>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        let inner_rc = self.inner.clone();

        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let mut resolved: std::collections::HashMap<
                String,
                zinc_core::ordinals::types::RuneInfo,
            > = std::collections::HashMap::new();
            let mut misses: Vec<String> = Vec::new();

            {
                let inner = inner_rc.try_borrow().map_err(|e| {
                    JsValue::from_str(&format!("Wallet busy (resolve_rune_info): {e}"))
                })?;
                for id in &ids {
                    if let Some(info) = inner.rune_info(id) {
                        resolved.insert(info.id.clone(), info);
                    } else {
                        misses.push(id.clone());
                    }
                }
            }

            let mut failed: Vec<String> = Vec::new();
            if !misses.is_empty() {
                let client = zinc_core::ordinals::client::OrdClient::new(ord_url);
                let mut fetched: Vec<zinc_core::ordinals::types::RuneInfo> = Vec::new();
                for id in &misses {
                    match client.get_rune_info(id).await {
                        Ok(info) => fetched.push(info),
                        Err(_) => failed.push(id.clone()),
                    }
                }
                if !fetched.is_empty() {
                    if let Ok(mut inner) = inner_rc.try_borrow_mut() {
                        inner.cache_rune_infos(fetched.clone());
                    }
                    for info in fetched {
                        resolved.insert(info.id.clone(), info);
                    }
                }
            }

            let payload = serde_json::json!({
                "resolved": resolved,
                "failed": failed,
            });
            let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
            use serde::Serialize;
            payload
                .serialize(&serializer)
                .map_err(|e| JsValue::from_str(&e.to_string()))
        }))
    }

    /// Return total, spendable, display-spendable, and inscribed balances.
    pub fn get_balance(&self) -> Result<JsValue, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => {
                let balance = inner.get_balance();
                let json = serde_json::json!({
                    "total": {
                        "confirmed": balance.total.confirmed.to_sat(),
                        "trusted_pending": balance.total.trusted_pending.to_sat(),
                        "untrusted_pending": balance.total.untrusted_pending.to_sat(),
                        "immature": balance.total.immature.to_sat(),
                    },
                    "spendable": {
                        "confirmed": balance.spendable.confirmed.to_sat(),
                        "trusted_pending": balance.spendable.trusted_pending.to_sat(),
                        "untrusted_pending": balance.spendable.untrusted_pending.to_sat(),
                        "immature": balance.spendable.immature.to_sat(),
                    },
                    "display_spendable": {
                        "confirmed": balance.display_spendable.confirmed.to_sat(),
                        "trusted_pending": balance.display_spendable.trusted_pending.to_sat(),
                        "untrusted_pending": balance.display_spendable.untrusted_pending.to_sat(),
                        "immature": balance.display_spendable.immature.to_sat(),
                    },
                    "inscribed": balance.inscribed
                });

                // Use explicit serializer to ensure maps are converted to JS objects, not Map class
                let serializer =
                    serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
                json.serialize(&serializer)
                    .map_err(|e| JsValue::from_str(&e.to_string()))
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (get_balance): {e}"
            ))),
        }
    }

    /// Return recent wallet transactions ordered by pending-first then newest-first.
    pub fn get_transactions(&self, limit: usize) -> Result<JsValue, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => {
                let txs = inner.get_transactions(limit);
                serde_wasm_bindgen::to_value(&txs)
                    .map_err(|e| JsValue::from(format!("Failed to serialize transactions: {e}")))
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (get_transactions): {e}"
            ))),
        }
    }

    /// Return one bounded transaction-history page and an opaque continuation cursor.
    pub fn get_transaction_page(
        &self,
        limit: usize,
        cursor: Option<String>,
    ) -> Result<JsValue, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => {
                let page = inner
                    .get_transaction_page(limit, cursor.as_deref())
                    .map_err(|error| JsValue::from_str(&error))?;
                serde_wasm_bindgen::to_value(&page).map_err(|error| {
                    JsValue::from(format!("Failed to serialize transaction page: {error}"))
                })
            }
            Err(error) => Err(JsValue::from_str(&format!(
                "Wallet busy (get_transaction_page): {error}"
            ))),
        }
    }

    /// Fetch a backend-paginated Activity page without a full wallet scan.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = fetchTransactionPage)]
    pub fn fetch_transaction_page(
        &self,
        esplora_url: String,
        limit: usize,
        cursor: Option<String>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        let pager = self
            .inner
            .try_borrow_mut()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .prepare_activity_page(&esplora_url, cursor.as_deref())
            .map_err(|e| JsValue::from_str(&e))?;
        let inner = self.inner.clone();
        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let client = zinc_core::builder::configured_esplora_client(&esplora_url)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let (pager, mut page) = pager
                .fetch(&client, limit)
                .await
                .map_err(|e| JsValue::from_str(&e))?;
            let mut wallet = inner
                .try_borrow_mut()
                .map_err(|_| JsValue::from_str("Wallet busy"))?;
            wallet
                .retain_activity_page(pager, &page)
                .map_err(|e| JsValue::from_str(&e))?;
            wallet.annotate_activity_page(&mut page);
            serde_wasm_bindgen::to_value(&page).map_err(|e| JsValue::from_str(&e.to_string()))
        }))
    }

    /// Return first receive addresses/public keys for taproot/payment roles.
    ///
    /// In unified mode, `payment*` mirrors the same taproot branch.
    pub fn get_addresses(&self) -> Result<JsValue, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => {
                let account_idx = inner.active_account_index();
                let vault_addr = inner.peek_taproot_address(0);
                let vault_pubkey = inner
                    .get_taproot_public_key(0)
                    .unwrap_or_else(|_| String::new());

                zinc_log_debug!(
                    target: LOG_TARGET_WASM,
                    "get_addresses - account: {}, taproot: {}",
                    account_idx,
                    vault_addr
                );

                // We use inner.is_unified() so address behavior follows active inner wallet state.
                let (payment_addr, payment_pubkey) = if inner.is_unified() {
                    (Some(vault_addr.to_string()), Some(vault_pubkey.clone()))
                } else {
                    let addr = inner
                        .peek_payment_address(0)
                        .ok_or_else(|| JsValue::from_str("Payment wallet missing in dual mode"))?;
                    let pubkey = inner
                        .get_payment_public_key(0)
                        .unwrap_or_else(|_| String::new());
                    zinc_log_debug!(target: LOG_TARGET_WASM, "get_addresses - payment: {}", addr);
                    (Some(addr.to_string()), Some(pubkey))
                };

                let json = serde_json::json!({
                    "account_index": account_idx,
                    "taproot": vault_addr.to_string(),
                    "taprootPublicKey": vault_pubkey,
                    "payment": payment_addr,
                    "paymentPublicKey": payment_pubkey
                });
                serde_wasm_bindgen::to_value(&json).map_err(|e| JsValue::from(e.to_string()))
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (get_addresses): {e}"
            ))),
        }
    }

    #[cfg(target_arch = "wasm32")]
    /// Force the next `sync` to perform a full gap-limit scan (then revert to incremental). Use for an
    /// explicit "rescan" to discover funds on addresses past the currently-revealed frontier.
    #[wasm_bindgen(js_name = requestFullRescan)]
    pub fn request_full_rescan(&self) -> Result<(), JsValue> {
        match self.inner.try_borrow_mut() {
            Ok(mut inner) => {
                inner.request_full_rescan();
                Ok(())
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Failed to borrow wallet inner state: {}",
                e
            ))),
        }
    }

    /// Retire an in-flight sync generation after the shell cancels or times out.
    /// Abort the owned network read as well as fencing its apply step. Already
    /// dispatched server work cannot be recalled; no later queued read proceeds.
    /// Shells enable this for profiles that never rotate addresses (Zinc-created
    /// seeds and named single-address providers). See the Core method.
    #[wasm_bindgen(js_name = setPrimaryAddressScope)]
    pub fn set_primary_address_scope(&self, enabled: bool) -> Result<(), JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow_mut() {
            Ok(mut inner) => {
                inner.set_primary_address_scope(enabled);
                Ok(())
            }
            Err(error) => Err(JsValue::from_str(&format!(
                "Wallet busy (set_primary_address_scope): {error}"
            ))),
        }
    }

    #[wasm_bindgen(js_name = retireSyncGeneration)]
    pub fn retire_sync_generation(&self) -> Result<(), JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow_mut() {
            Ok(mut inner) => {
                inner.retire_inflight_sync();
                #[cfg(any(target_arch = "wasm32", test))]
                self.sync_reads.cancel();
                Ok(())
            }
            Err(error) => Err(JsValue::from_str(&format!(
                "Wallet busy (retire_sync_generation): {error}"
            ))),
        }
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = sync)]
    pub fn sync(
        &self,
        esplora_url: String,
        batch_outspends: Option<bool>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        use zinc_core::builder::configured_esplora_client;

        let batch_outspends = batch_outspends.unwrap_or_else(|| {
            esplora_url.trim_end_matches('/') == "https://esplora.zincwallet.app"
        });
        let inner_rc = self.inner.clone();
        let sync_reads = self.sync_reads.clone();
        let network = self.state_snapshot().network;
        let requested_generation = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy preparing sync"))?
            .account_generation();

        Ok(wasm_bindgen_futures::future_to_promise(async move {
            zinc_log_debug!(
                target: LOG_TARGET_WASM,
                "sync start ({})",
                zinc_core::logging::redacted_field("esplora_url", &esplora_url)
            );

            // 1. Prepare Request (lock briefly)
            let (sync_req, sync_generation, last_complete_tip, total_keychains) = {
                match inner_rc.try_borrow_mut() {
                    Ok(mut inner) => {
                        if inner.account_generation() != requested_generation {
                            return Err(JsValue::from_str(SYNC_STALE_ERROR));
                        }
                        if !inner.try_begin_sync(js_sys::Date::now()) {
                            zinc_log_debug!(target: LOG_TARGET_WASM, "Sync already in progress, skipping.");
                            return Err(JsValue::from_str("Wallet Busy: Sync already in progress"));
                        }
                        zinc_log_debug!(target: LOG_TARGET_WASM, "borrow successful, preparing requests");
                        // Consume any pending full-rescan request: full scan once, then incremental.
                        let force_full = inner.take_force_next_full();
                        let request = inner.prepare_esplora_requests(force_full);
                        let total_keychains = 1 + u8::from(request.payment.is_some());
                        (
                            request,
                            inner.account_generation(),
                            (inner.chain_tip_height() > 0).then(|| inner.chain_tip_height()),
                            total_keychains,
                        )
                    }
                    Err(e) => {
                        zinc_log_debug!(target: LOG_TARGET_WASM, "sync: FAILED TO BORROW INNER: {:?}", e);
                        return Err(JsValue::from_str(&format!(
                            "Failed to borrow wallet inner state: {}",
                            e
                        )));
                    }
                }
            };

            let _sync_latch = SyncLatchGuard {
                inner: inner_rc.clone(),
                generation: sync_generation,
            };
            let client = match configured_esplora_client(&esplora_url) {
                Ok(c) => c,
                Err(e) => {
                    zinc_log_error!(target: LOG_TARGET_WASM, "failed to create esplora client");
                    zinc_log_debug!(
                        target: LOG_TARGET_WASM,
                        "failed to create esplora client: {:?}",
                        e
                    );
                    ZincWasmWallet::clear_syncing_if_generation_matches(&inner_rc, sync_generation);
                    if let Some(stale) = ZincWasmWallet::generation_mismatch_error(
                        &inner_rc,
                        sync_generation,
                        SYNC_STALE_ERROR,
                    ) {
                        return Err(stale);
                    }
                    return Err(backend_scan_failure_to_js(
                        BackendFailureV1::from_esplora(&e, BackendOperationV1::Connect),
                        last_complete_tip,
                        sync_generation,
                        0,
                        total_keychains,
                    ));
                }
            };

            // Share one atomic tip-checked session across Taproot and Payment so
            // `/blocks/tip/hash`, `/blocks`, and shared `/block-height/{h}` reads
            // are deduplicated; one cancellation owner covers the whole sync.
            let pair = sync_reads
                .run(
                    zinc_core::current_state::fetch_esplora_wallet_with_policy_and_progress(
                        &client,
                        sync_req,
                        20,
                        5,
                        batch_outspends,
                    ),
                )
                .await
                .map_err(|_| JsValue::from_str(SYNC_STALE_ERROR))?;
            let (vault_update, payment_update) = match pair {
                Ok(updates) => updates,
                Err((error, completed)) => {
                    ZincWasmWallet::clear_syncing_if_generation_matches(&inner_rc, sync_generation);
                    if let Some(stale) = ZincWasmWallet::generation_mismatch_error(
                        &inner_rc,
                        sync_generation,
                        SYNC_STALE_ERROR,
                    ) {
                        return Err(stale);
                    }
                    return Err(backend_scan_failure_to_js(
                        error.backend_failure(),
                        last_complete_tip,
                        sync_generation,
                        completed,
                        total_keychains,
                    ));
                }
            };
            zinc_log_debug!(target: LOG_TARGET_WASM, "sync: chain client returned");

            // 3. Apply (lock briefly)
            let (events, observed_tip) = {
                match inner_rc.try_borrow_mut() {
                    Ok(mut inner) => {
                        if inner.account_generation() != sync_generation {
                            return Err(JsValue::from_str(SYNC_STALE_ERROR));
                        }
                        zinc_log_debug!(target: LOG_TARGET_WASM, "sync: applying updates");
                        let res = inner
                            .apply_current_state(vault_update, payment_update)
                            .map_err(|e| {
                                inner.release_sync_latch();
                                zinc_log_error!(target: LOG_TARGET_WASM, "failed to apply sync");
                                zinc_log_debug!(
                                    target: LOG_TARGET_WASM,
                                    "failed to apply sync update: {}",
                                    e
                                );
                                JsValue::from(e)
                            })?;
                        inner.release_sync_latch();
                        zinc_log_debug!(target: LOG_TARGET_WASM, "sync: updates applied");
                        let observed_tip = inner.chain_tip_height();
                        (res, observed_tip)
                    }
                    Err(e) => {
                        zinc_log_debug!(target: LOG_TARGET_WASM, "FAILED TO BORROW MUT INNER: {:?}", e);
                        ZincWasmWallet::clear_syncing_if_generation_matches(
                            &inner_rc,
                            sync_generation,
                        );
                        return Err(JsValue::from_str(&format!(
                            "Failed to borrow wallet inner state (mut): {}",
                            e
                        )));
                    }
                }
            };
            zinc_log_debug!(target: LOG_TARGET_WASM, "sync: finished. events: {:?}", events);

            let receipt = BackendSyncReceiptV1::complete(
                network,
                BackendDependencyV1::Esplora,
                BackendCapabilityV1::BaseChain,
                esplora_url,
                observed_tip,
                sync_generation,
            )
            .with_total_keychains(total_keychains);
            serde_wasm_bindgen::to_value(&receipt).map_err(|e| JsValue::from(e.to_string()))
        }))
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = discoverAccounts)]
    pub fn discover_accounts(
        &self,
        esplora_url: String,
        account_gap_limit: u32,
        address_scan_depth: Option<u32>,
        timeout_ms: Option<u32>,
        max_accounts: Option<u32>,
        on_progress: Option<js_sys::Function>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;

        let seed = self.seed()?;
        let state = self.state_snapshot();
        let network = state.network;
        let scheme = state.scheme;
        let derivation_mode = state.derivation_mode;
        let payment_address_type = state.payment_address_type;
        const MAX_ACCOUNT_GAP_LIMIT: u32 = 100;
        const MAX_ADDRESS_SCAN_DEPTH: u32 = 200;
        let account_gap_limit = account_gap_limit.clamp(1, MAX_ACCOUNT_GAP_LIMIT);
        let requested_address_scan_depth = address_scan_depth.unwrap_or(20).max(1);
        let address_scan_depth = requested_address_scan_depth;
        let address_scan_depth = address_scan_depth.min(MAX_ADDRESS_SCAN_DEPTH);
        const MAX_DISCOVERY_TIMEOUT_MS: u32 = 300_000;
        let timeout_ms = timeout_ms
            .unwrap_or(120_000)
            .clamp(1, MAX_DISCOVERY_TIMEOUT_MS);
        let max_accounts = max_accounts
            .unwrap_or(MAX_DISCOVERY_ACCOUNTS)
            .clamp(1, MAX_DISCOVERY_ACCOUNTS);

        Ok(wasm_bindgen_futures::future_to_promise(async move {
            zinc_log_debug!(
                target: LOG_TARGET_WASM,
                "discover_accounts start ({}, account_gap_limit={}, requested_scan_depth={}, effective_scan_depth={}, timeout_ms={}, max_accounts={})",
                zinc_core::logging::redacted_field("esplora_url", &esplora_url),
                account_gap_limit,
                requested_address_scan_depth,
                address_scan_depth,
                timeout_ms,
                max_accounts
            );

            let client = reqwest::Client::new();
            let mut tracker = AccountDiscoveryTracker::default();
            let mut account_index: u32 = 0;
            let start_ms = js_sys::Date::now();
            let deadline_ms = start_ms + f64::from(timeout_ms);
            let mut stop_reason = AccountDiscoveryStopReasonV1::MaxAccounts;
            let use_batched_lookup =
                zinc_core::restore_batch::restore_batch_lookup_supported(&esplora_url);
            let mut batched_lookup_failed = false;

            while account_index < max_accounts {
                if js_sys::Date::now() >= deadline_ms {
                    zinc_log_warn!(
                        target: LOG_TARGET_WASM,
                        "discover_accounts reached timeout budget after {}ms (discovered_count={})",
                        timeout_ms,
                        tracker.discovered_count()
                    );
                    stop_reason = AccountDiscoveryStopReasonV1::Deadline;
                    break;
                }

                if tracker.gap_reached(account_gap_limit) {
                    stop_reason = AccountDiscoveryStopReasonV1::GapLimit;
                    break;
                }

                let mut builder = WalletBuilder::from_seed(network, seed.clone());
                builder = builder
                    .with_scheme(scheme)
                    .with_derivation_mode(derivation_mode)
                    .with_payment_address_type(payment_address_type)
                    .with_account_index(account_index);

                let zwallet = builder.build().map_err(|e| JsValue::from_str(&e))?;

                // On reviewed hosted Esplora, check the entire account's receive
                // window in one group lookup (confirmed + mempool) before falling
                // back to per-address probes on any group error.
                let mut batched_activity: Option<Result<bool, AccountDiscoveryProbeError>> = None;
                if use_batched_lookup && !batched_lookup_failed {
                    let depth = address_scan_depth.max(1);
                    let mut group_addrs = Vec::with_capacity(
                        depth as usize * if scheme == AddressScheme::Dual { 2 } else { 1 },
                    );
                    for address_index in 0..depth {
                        group_addrs.push(zwallet.peek_taproot_address(address_index).to_string());
                        if scheme == AddressScheme::Dual {
                            if let Some(addr) = zwallet.peek_payment_address(address_index) {
                                group_addrs.push(addr.to_string());
                            }
                        }
                    }
                    if group_addrs.len() >= 2 {
                        let mut any_active = false;
                        let mut chunk_failed = false;
                        let mut hit_deadline = false;
                        for chunk in group_addrs
                            .chunks(zinc_core::restore_batch::RESTORE_BATCH_MAX_ADDRESSES)
                        {
                            let remaining_ms = deadline_ms - js_sys::Date::now();
                            if remaining_ms <= 0.0 {
                                hit_deadline = true;
                                break;
                            }
                            #[allow(clippy::cast_sign_loss)]
                            let timeout_ms_u64 = remaining_ms.ceil().max(1.0) as u64;
                            let timeout = zinc_core::restore_batch::RESTORE_BATCH_REQUEST_TIMEOUT
                                .min(std::time::Duration::from_millis(timeout_ms_u64));
                            match zinc_core::restore_batch::restore_group_has_activity(
                                &client,
                                &esplora_url,
                                chunk,
                                zinc_core::restore_batch::RestoreActivityScope::ConfirmedAndUnconfirmed,
                                timeout,
                            )
                            .await
                            {
                                Ok(true) => {
                                    any_active = true;
                                    break;
                                }
                                Ok(false) => {}
                                Err(_) => {
                                    if js_sys::Date::now() >= deadline_ms {
                                        hit_deadline = true;
                                    } else {
                                        chunk_failed = true;
                                        batched_lookup_failed = true;
                                    }
                                    break;
                                }
                            }
                        }
                        if hit_deadline {
                            batched_activity = Some(Err(AccountDiscoveryProbeError::Deadline));
                        } else if !chunk_failed {
                            batched_activity = Some(Ok(any_active));
                        }
                    }
                }

                let has_activity = if let Some(res) = batched_activity {
                    res
                } else {
                    let check_activity = |addr_str: String| {
                        let client = client.clone();
                        let url = format!("{esplora_url}/address/{addr_str}");
                        async move { probe_esplora_address_activity(&client, url, deadline_ms).await }
                    };

                    // Scan each account's receive chain deeply enough to catch funds parked
                    // on later derived addresses during recovery.
                    account_is_active_from_receive_scan_strict(
                        address_scan_depth,
                        |address_index| {
                            let vault_addr =
                                zwallet.peek_taproot_address(address_index).to_string();

                            let payment_addr = if scheme == AddressScheme::Dual {
                                zwallet
                                    .peek_payment_address(address_index)
                                    .map(|addr| addr.to_string())
                            } else {
                                None
                            };

                            async {
                                if js_sys::Date::now() >= deadline_ms {
                                    return Err(AccountDiscoveryProbeError::Deadline);
                                }
                                if let Some(payment_addr) = payment_addr {
                                    let (v_res, p_res) = futures_util::future::join(
                                        check_activity(vault_addr),
                                        check_activity(payment_addr),
                                    )
                                    .await;
                                    combine_strict_role_probe_results(v_res, p_res)
                                } else {
                                    check_activity(vault_addr).await
                                }
                            }
                        },
                    )
                    .await
                };

                let has_activity = match has_activity {
                    Ok(active) => active,
                    Err(AccountDiscoveryProbeError::Deadline) => {
                        zinc_log_warn!(
                            target: LOG_TARGET_WASM,
                            "discover_accounts stopped at deadline (account_index={})",
                            account_index
                        );
                        stop_reason = AccountDiscoveryStopReasonV1::Deadline;
                        break;
                    }
                    #[cfg(all(test, not(target_arch = "wasm32")))]
                    Err(AccountDiscoveryProbeError::Backend) => {
                        return Err(JsValue::from_str(
                            "Account discovery backend request failed",
                        ));
                    }
                    Err(AccountDiscoveryProbeError::RetiredScope) => {
                        return Err(JsValue::from_str(SYNC_STALE_ERROR));
                    }
                    Err(AccountDiscoveryProbeError::BackendFailure(failure)) => {
                        return Err(backend_failure_to_js(&failure));
                    }
                };

                let discovered_count = tracker.record_probe(account_index, has_activity);
                if let Some(callback) = on_progress.as_ref() {
                    let progress = AccountDiscoveryProgressV1 {
                        version: ACCOUNT_DISCOVERY_SCHEMA_V1,
                        scanned_account_index: account_index,
                        discovered_count,
                    };
                    if let Ok(value) = serde_wasm_bindgen::to_value(&progress) {
                        if callback.call1(&JsValue::UNDEFINED, &value).is_err() {
                            zinc_log_warn!(
                                target: LOG_TARGET_WASM,
                                "discover_accounts progress callback failed"
                            );
                        }
                    }
                }

                account_index = account_index
                    .checked_add(1)
                    .ok_or_else(|| JsValue::from_str("Account discovery index overflow"))?;
            }

            if tracker.gap_reached(account_gap_limit) {
                stop_reason = AccountDiscoveryStopReasonV1::GapLimit;
            }
            let complete = matches!(stop_reason, AccountDiscoveryStopReasonV1::GapLimit);
            let response = AccountDiscoveryResponseV1 {
                version: ACCOUNT_DISCOVERY_SCHEMA_V1,
                discovered_count: tracker.discovered_count(),
                scanned_accounts: tracker.scanned_accounts,
                complete,
                stop_reason,
            };

            zinc_log_debug!(target: LOG_TARGET_WASM,
                "discover_accounts finished. discovered_count={}, scanned_accounts={}, complete={}",
                response.discovered_count,
                response.scanned_accounts,
                response.complete
            );

            serde_wasm_bindgen::to_value(&response)
                .map_err(|error| JsValue::from(error.to_string()))
        }))
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = createImportProbeScope)]
    pub fn create_import_probe_scope(
        &self,
        esplora_url: String,
    ) -> Result<ZincWasmImportProbeScope, JsValue> {
        self.check_vitality()?;
        let wallet = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Recovery wallet busy"))?;
        Ok(ZincWasmImportProbeScope {
            memo: Rc::new(RefCell::new(
                discovery_activity_memo::DiscoveryActivityMemo::new(
                    discovery_activity_memo::context(&wallet),
                    esplora_url,
                ),
            )),
        })
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = discoverImportPath)]
    pub fn discover_import_path(
        &self,
        branch_str: &str,
        esplora_url: String,
        account_gap_limit: u32,
        address_scan_depth: Option<u32>,
        timeout_ms: Option<u32>,
        on_progress: Option<js_sys::Function>,
        probe_scope: Option<ZincWasmImportProbeScope>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;

        let branch = match branch_str {
            "both" => ImportDiscoveryBranch::Both,
            "taproot" => ImportDiscoveryBranch::Taproot,
            "payment" => ImportDiscoveryBranch::Payment,
            _ => return Err(JsValue::from_str("Invalid import discovery branch")),
        };

        let seed = self.seed()?;
        let state = self.state_snapshot();
        let network = state.network;
        let scheme = state.scheme;
        let derivation_mode = state.derivation_mode;
        let payment_address_type = state.payment_address_type;
        const MAX_IMPORT_ACCOUNT_GAP_LIMIT: u32 = 100;
        const MAX_IMPORT_ADDRESS_SCAN_DEPTH: u32 = 200;
        const MAX_IMPORT_ACCOUNTS: u32 = 100;
        const MAX_IMPORT_TIMEOUT_MS: u32 = 300_000;
        let account_gap_limit = account_gap_limit.clamp(1, MAX_IMPORT_ACCOUNT_GAP_LIMIT);
        let address_scan_depth = address_scan_depth
            .unwrap_or(20)
            .clamp(1, MAX_IMPORT_ADDRESS_SCAN_DEPTH);
        let timeout_ms = timeout_ms.unwrap_or(45_000).clamp(1, MAX_IMPORT_TIMEOUT_MS);
        let branch_label = branch_str.to_string();
        let inner = self.inner.clone();
        let generation = inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy (discoverImportPath)"))?
            .account_generation();
        let context = discovery_activity_memo::context(&inner.borrow());
        let memo = probe_scope.map(|scope| scope.memo);
        if let Some(memo) = &memo {
            memo.borrow()
                .validate(&context, &esplora_url, web_time::Instant::now())
                .map_err(|_| JsValue::from_str(SYNC_STALE_ERROR))?;
        }

        Ok(wasm_bindgen_futures::future_to_promise(async move {
            zinc_log_debug!(
                target: LOG_TARGET_WASM,
                "discover_import_path start ({}, branch={}, account_gap_limit={}, address_scan_depth={}, timeout_ms={})",
                zinc_core::logging::redacted_field("esplora_url", &esplora_url),
                branch_label,
                account_gap_limit,
                address_scan_depth,
                timeout_ms
            );

            let client = reqwest::Client::new();
            let mut active_accounts = Vec::new();
            let mut current_gap = 0;
            let mut account_index: u32 = 0;
            let mut scanned_accounts: u32 = 0;
            let start_ms = js_sys::Date::now();
            let deadline_ms = start_ms + f64::from(timeout_ms);
            let mut stop_reason = ImportPathDiscoveryStopReasonV1::MaxAccounts;

            let publish = |event: serde_json::Value| -> Result<(), JsValue> {
                if inner
                    .try_borrow()
                    .map_err(|_| JsValue::from_str("Recovery wallet busy"))?
                    .account_generation()
                    != generation
                {
                    return Err(JsValue::from_str(SYNC_STALE_ERROR));
                }
                if let Some(callback) = &on_progress {
                    callback.call1(&JsValue::NULL, &serde_wasm_bindgen::to_value(&event)?)?;
                }
                Ok(())
            };
            let use_restore_batch =
                zinc_core::restore_batch::restore_batch_lookup_supported(&esplora_url);
            let scan_depth = if derivation_mode == DerivationMode::Index {
                1
            } else {
                address_scan_depth
            };
            let addrs_per_account = scan_depth as usize
                * if matches!(branch, ImportDiscoveryBranch::Both) && scheme == AddressScheme::Dual
                {
                    2
                } else {
                    1
                };
            let batch_group_check = |group: Vec<String>| {
                let client = client.clone();
                let esplora_url = esplora_url.clone();
                let inner = inner.clone();
                async move {
                    let current = inner
                        .try_borrow()
                        .ok()
                        .is_some_and(|wallet| wallet.account_generation() == generation);
                    if !current {
                        return Err(AccountDiscoveryProbeError::RetiredScope);
                    }
                    let remaining_ms = deadline_ms - js_sys::Date::now();
                    if remaining_ms <= 0.0 {
                        return Err(AccountDiscoveryProbeError::Deadline);
                    }
                    let timeout = zinc_core::restore_batch::RESTORE_BATCH_REQUEST_TIMEOUT
                        .min(web_time::Duration::from_millis(remaining_ms.ceil() as u64));
                    let active = zinc_core::restore_batch::restore_group_has_activity(
                        &client,
                        &esplora_url,
                        &group,
                        zinc_core::restore_batch::RestoreActivityScope::ConfirmedAndUnconfirmed,
                        timeout,
                    )
                    .await
                    .map_err(|failure| {
                        if matches!(
                            failure.category,
                            zinc_core::BackendFailureCategoryV1::Timeout
                        ) && js_sys::Date::now() >= deadline_ms
                        {
                            AccountDiscoveryProbeError::Deadline
                        } else {
                            AccountDiscoveryProbeError::BackendFailure(failure)
                        }
                    })?;
                    let current_after = inner
                        .try_borrow()
                        .ok()
                        .is_some_and(|wallet| wallet.account_generation() == generation);
                    if !current_after {
                        return Err(AccountDiscoveryProbeError::RetiredScope);
                    }
                    Ok(active)
                }
            };

            while account_index < MAX_IMPORT_ACCOUNTS {
                if inner
                    .try_borrow()
                    .map_err(|_| JsValue::from_str("Recovery wallet busy"))?
                    .account_generation()
                    != generation
                {
                    return Err(JsValue::from_str(SYNC_STALE_ERROR));
                }
                if js_sys::Date::now() >= deadline_ms {
                    zinc_log_warn!(
                        target: LOG_TARGET_WASM,
                        "discover_import_path reached timeout budget after {}ms (active_accounts={})",
                        timeout_ms,
                        active_accounts.len()
                    );
                    stop_reason = ImportPathDiscoveryStopReasonV1::Deadline;
                    break;
                }

                if current_gap >= account_gap_limit {
                    stop_reason = ImportPathDiscoveryStopReasonV1::GapLimit;
                    break;
                }

                if use_restore_batch
                    && addrs_per_account <= zinc_core::restore_batch::RESTORE_BATCH_MAX_ADDRESSES
                {
                    let batch_len = plan_restore_account_batch_len(
                        account_index,
                        MAX_IMPORT_ACCOUNTS,
                        current_gap,
                        account_gap_limit,
                        addrs_per_account,
                        zinc_core::restore_batch::RESTORE_BATCH_MAX_ADDRESSES,
                    );
                    let mut batch_identities = Vec::with_capacity(batch_len as usize);
                    let mut batch_per_index_addrs: Vec<Vec<Vec<String>>> =
                        Vec::with_capacity(batch_len as usize);
                    let mut batch_flat_addrs: Vec<Vec<String>> =
                        Vec::with_capacity(batch_len as usize);
                    for offset in 0..batch_len {
                        let idx = account_index + offset;
                        let zwallet = WalletBuilder::from_seed(network, seed.clone())
                            .with_scheme(scheme)
                            .with_derivation_mode(derivation_mode)
                            .with_payment_address_type(payment_address_type)
                            .with_account_index(idx)
                            .build()
                            .map_err(|e| JsValue::from_str(&e))?;
                        let ordinals_address = zwallet.peek_taproot_address(0).to_string();
                        let payment_address = zwallet
                            .peek_payment_address(0)
                            .map(|address| address.to_string())
                            .unwrap_or_else(|| ordinals_address.clone());
                        batch_identities.push((idx, payment_address, ordinals_address));
                        let mut per_index = Vec::with_capacity(scan_depth as usize);
                        let mut flat = Vec::with_capacity(addrs_per_account);
                        for address_index in 0..scan_depth {
                            let mut pair = Vec::new();
                            if matches!(
                                branch,
                                ImportDiscoveryBranch::Taproot | ImportDiscoveryBranch::Both
                            ) {
                                let addr = zwallet.peek_taproot_address(address_index).to_string();
                                flat.push(addr.clone());
                                pair.push(addr);
                            }
                            if matches!(
                                branch,
                                ImportDiscoveryBranch::Payment | ImportDiscoveryBranch::Both
                            ) && scheme == AddressScheme::Dual
                            {
                                if let Some(address) = zwallet.peek_payment_address(address_index) {
                                    let addr = address.to_string();
                                    flat.push(addr.clone());
                                    pair.push(addr);
                                }
                            }
                            per_index.push(pair);
                        }
                        batch_per_index_addrs.push(per_index);
                        batch_flat_addrs.push(flat);
                    }

                    let batch_active =
                        match find_active_accounts_in_batch(&batch_flat_addrs, &batch_group_check)
                            .await
                        {
                            Ok(flags) => flags,
                            Err(AccountDiscoveryProbeError::Deadline) => {
                                zinc_log_warn!(
                                    target: LOG_TARGET_WASM,
                                    "discover_import_path stopped at deadline (account_index={})",
                                    account_index
                                );
                                stop_reason = ImportPathDiscoveryStopReasonV1::Deadline;
                                break;
                            }
                            #[cfg(all(test, not(target_arch = "wasm32")))]
                            Err(AccountDiscoveryProbeError::Backend) => {
                                return Err(JsValue::from_str(
                                    "Import discovery backend request failed",
                                ));
                            }
                            Err(AccountDiscoveryProbeError::RetiredScope) => {
                                return Err(JsValue::from_str(SYNC_STALE_ERROR));
                            }
                            Err(AccountDiscoveryProbeError::BackendFailure(failure)) => {
                                return Err(backend_failure_to_js(&failure));
                            }
                        };

                    let mut hit_deadline = false;
                    for (
                        ((idx, payment_address, ordinals_address), is_active),
                        (per_index, flat),
                    ) in batch_identities
                        .into_iter()
                        .zip(batch_active)
                        .zip(batch_per_index_addrs.into_iter().zip(batch_flat_addrs))
                    {
                        publish(serde_json::json!({
                            "version": 1, "kind": "identity", "index": idx,
                            "paymentAddress": payment_address, "ordinalsAddress": ordinals_address,
                        }))?;
                        let first_active_address_index = if !is_active {
                            if let Some(memo) = &memo {
                                let now = web_time::Instant::now();
                                for addr in flat {
                                    memo.borrow_mut()
                                        .record(&context, &esplora_url, addr, false, now)
                                        .map_err(|_| JsValue::from_str(SYNC_STALE_ERROR))?;
                                }
                            }
                            None
                        } else if scan_depth <= 1 {
                            Some(0)
                        } else {
                            // `find_active_accounts_in_batch` already proved this account active,
                            // so bisect directly without a redundant top-level group check.
                            match bisect_first_active_index(
                                &per_index,
                                0,
                                per_index.len(),
                                &batch_group_check,
                            )
                            .await
                            {
                                Ok(found_idx) => Some(found_idx),
                                Err(AccountDiscoveryProbeError::Deadline) => {
                                    zinc_log_warn!(
                                        target: LOG_TARGET_WASM,
                                        "discover_import_path stopped at deadline (account_index={})",
                                        idx
                                    );
                                    stop_reason = ImportPathDiscoveryStopReasonV1::Deadline;
                                    hit_deadline = true;
                                    break;
                                }
                                #[cfg(all(test, not(target_arch = "wasm32")))]
                                Err(AccountDiscoveryProbeError::Backend) => {
                                    return Err(JsValue::from_str(
                                        "Import discovery backend request failed",
                                    ));
                                }
                                Err(AccountDiscoveryProbeError::RetiredScope) => {
                                    return Err(JsValue::from_str(SYNC_STALE_ERROR));
                                }
                                Err(AccountDiscoveryProbeError::BackendFailure(failure)) => {
                                    return Err(backend_failure_to_js(&failure));
                                }
                            }
                        };

                        if let Some(first_active_address_index) = first_active_address_index {
                            active_accounts.push(ImportPathAccountHit {
                                index: idx,
                                first_active_address_index,
                            });
                            current_gap = 0;
                        } else {
                            current_gap += 1;
                        }
                        publish(serde_json::json!({
                            "version": 1, "kind": "coverage", "scannedThrough": idx,
                            "trailingInactive": current_gap, "requiredGap": account_gap_limit,
                            "complete": current_gap >= account_gap_limit,
                            "firstActiveAddressIndex": first_active_address_index,
                        }))?;
                        scanned_accounts = scanned_accounts.saturating_add(1);
                        account_index = idx
                            .checked_add(1)
                            .ok_or_else(|| JsValue::from_str("Import discovery index overflow"))?;
                    }
                    if hit_deadline {
                        break;
                    }
                    continue;
                }

                let mut builder = WalletBuilder::from_seed(network, seed.clone());
                builder = builder
                    .with_scheme(scheme)
                    .with_derivation_mode(derivation_mode)
                    .with_payment_address_type(payment_address_type)
                    .with_account_index(account_index);

                let zwallet = builder.build().map_err(|e| JsValue::from_str(&e))?;
                let ordinals_address = zwallet.peek_taproot_address(0).to_string();
                let payment_address = zwallet
                    .peek_payment_address(0)
                    .map(|address| address.to_string())
                    .unwrap_or_else(|| ordinals_address.clone());
                publish(serde_json::json!({
                    "version": 1, "kind": "identity", "index": account_index,
                    "paymentAddress": payment_address, "ordinalsAddress": ordinals_address,
                }))?;
                let check_activity = |addr_str: String| {
                    let client = client.clone();
                    let url = format!("{}/address/{}", esplora_url, addr_str);
                    let memo = memo.clone();
                    let context = context.clone();
                    let backend = esplora_url.clone();
                    let inner = inner.clone();
                    async move {
                        let current = || {
                            inner
                                .try_borrow()
                                .ok()
                                .is_some_and(|wallet| wallet.account_generation() == generation)
                        };
                        if !current() {
                            return Err(AccountDiscoveryProbeError::RetiredScope);
                        }
                        if let Some(memo) = &memo {
                            if let Some(activity) = memo
                                .borrow()
                                .lookup(&context, &backend, &addr_str, web_time::Instant::now())
                                .map_err(|_| AccountDiscoveryProbeError::RetiredScope)?
                            {
                                return Ok(activity);
                            }
                        }
                        let activity =
                            probe_esplora_address_activity(&client, url, deadline_ms).await?;
                        if !current() {
                            return Err(AccountDiscoveryProbeError::RetiredScope);
                        }
                        if let Some(memo) = &memo {
                            memo.borrow_mut()
                                .record(
                                    &context,
                                    &backend,
                                    addr_str,
                                    activity,
                                    web_time::Instant::now(),
                                )
                                .map_err(|_| AccountDiscoveryProbeError::RetiredScope)?;
                        }
                        Ok(activity)
                    }
                };

                let first_active_address_index =
                    first_active_receive_index_from_scan_strict(scan_depth, |address_index| {
                        let mut addresses = Vec::new();
                        if matches!(
                            branch,
                            ImportDiscoveryBranch::Taproot | ImportDiscoveryBranch::Both
                        ) {
                            addresses.push(zwallet.peek_taproot_address(address_index).to_string());
                        }
                        if matches!(
                            branch,
                            ImportDiscoveryBranch::Payment | ImportDiscoveryBranch::Both
                        ) && scheme == AddressScheme::Dual
                        {
                            if let Some(address) = zwallet.peek_payment_address(address_index) {
                                addresses.push(address.to_string());
                            }
                        }
                        let check_activity = &check_activity;
                        async move {
                            if js_sys::Date::now() >= deadline_ms {
                                return Err(AccountDiscoveryProbeError::Deadline);
                            }
                            let results = futures_util::future::join_all(
                                addresses.into_iter().map(check_activity),
                            )
                            .await;
                            let mut failure = None;
                            for res in results {
                                match res {
                                    Ok(true) => return Ok(true),
                                    Ok(false) => {}
                                    Err(error) => failure = Some(error),
                                }
                            }
                            failure.map_or(Ok(false), Err)
                        }
                    })
                    .await;

                let first_active_address_index = match first_active_address_index {
                    Ok(index) => index,
                    Err(AccountDiscoveryProbeError::Deadline) => {
                        zinc_log_warn!(
                            target: LOG_TARGET_WASM,
                            "discover_import_path stopped at deadline (account_index={})",
                            account_index
                        );
                        stop_reason = ImportPathDiscoveryStopReasonV1::Deadline;
                        break;
                    }
                    #[cfg(all(test, not(target_arch = "wasm32")))]
                    Err(AccountDiscoveryProbeError::Backend) => {
                        return Err(JsValue::from_str("Import discovery backend request failed"));
                    }
                    Err(AccountDiscoveryProbeError::RetiredScope) => {
                        return Err(JsValue::from_str(SYNC_STALE_ERROR));
                    }
                    Err(AccountDiscoveryProbeError::BackendFailure(failure)) => {
                        return Err(backend_failure_to_js(&failure));
                    }
                };

                if let Some(first_active_address_index) = first_active_address_index {
                    active_accounts.push(ImportPathAccountHit {
                        index: account_index,
                        first_active_address_index,
                    });
                    current_gap = 0;
                } else {
                    current_gap += 1;
                }

                publish(serde_json::json!({
                    "version": 1, "kind": "coverage", "scannedThrough": account_index,
                    "trailingInactive": current_gap, "requiredGap": account_gap_limit,
                    "complete": current_gap >= account_gap_limit,
                    "firstActiveAddressIndex": first_active_address_index,
                }))?;
                scanned_accounts = scanned_accounts.saturating_add(1);
                account_index = account_index
                    .checked_add(1)
                    .ok_or_else(|| JsValue::from_str("Import discovery index overflow"))?;
            }

            if current_gap >= account_gap_limit {
                stop_reason = ImportPathDiscoveryStopReasonV1::GapLimit;
            }
            let complete = matches!(stop_reason, ImportPathDiscoveryStopReasonV1::GapLimit);
            serde_wasm_bindgen::to_value(&ImportPathDiscoveryResponse {
                version: ACCOUNT_DISCOVERY_SCHEMA_V1,
                active_accounts,
                scanned_accounts,
                complete,
                stop_reason,
            })
            .map_err(|e| JsValue::from(e.to_string()))
        }))
    }

    /// Restore evidence: whether hardened account 0 of this wallet's purpose
    /// has ever used its change chain (`/1/*`). Wallets that give each account
    /// one fixed address (indexed layouts) send change back to that address,
    /// so change history marks a wallet that rotated addresses within one
    /// account. Probes change indices `0..address_scan_depth` for every owned
    /// role and stops at the first address with history.
    ///
    /// Response: `{ version: 1, complete: true, firstActiveChangeIndex }`, with
    /// `firstActiveChangeIndex` null when no change address had history. A
    /// deadline or backend failure rejects; it never reports "no change".
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = probeChangeActivity)]
    pub fn probe_change_activity(
        &self,
        esplora_url: String,
        address_scan_depth: u32,
        timeout_ms: u32,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        // The wallet's own seed, with its BIP-39 passphrase.
        let seed = self.seed()?;
        let state = self.state_snapshot();
        const MAX_CHANGE_SCAN_DEPTH: u32 = 200;
        const MAX_TIMEOUT_MS: u32 = 300_000;
        let scan_depth = address_scan_depth.clamp(1, MAX_CHANGE_SCAN_DEPTH);
        let deadline_ms = js_sys::Date::now() + f64::from(timeout_ms.clamp(1, MAX_TIMEOUT_MS));
        let zwallet = WalletBuilder::from_seed(state.network, seed)
            .with_scheme(state.scheme)
            .with_derivation_mode(DerivationMode::Account)
            .with_payment_address_type(state.payment_address_type)
            .with_account_index(0)
            .build()
            .map_err(|e| JsValue::from_str(&e))?;
        let batches: Vec<Vec<String>> = (0..scan_depth)
            .map(|index| {
                zwallet
                    .peek_change_addresses(index)
                    .into_iter()
                    .map(|address| address.to_string())
                    .collect()
            })
            .collect();

        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let client = reqwest::Client::new();
            let found = if zinc_core::restore_batch::restore_batch_lookup_supported(&esplora_url) {
                find_first_active_index_batched(
                    &batches,
                    zinc_core::restore_batch::RESTORE_BATCH_MAX_ADDRESSES,
                    |group| {
                        let client = client.clone();
                        let esplora_url = esplora_url.clone();
                        async move {
                            let remaining_ms = deadline_ms - js_sys::Date::now();
                            if remaining_ms <= 0.0 {
                                return Err(AccountDiscoveryProbeError::Deadline);
                            }
                            let timeout = zinc_core::restore_batch::RESTORE_BATCH_REQUEST_TIMEOUT
                                .min(web_time::Duration::from_millis(remaining_ms.ceil() as u64));
                            zinc_core::restore_batch::restore_group_has_activity(
                                &client,
                                &esplora_url,
                                &group,
                                zinc_core::restore_batch::RestoreActivityScope::ConfirmedAndUnconfirmed,
                                timeout,
                            )
                            .await
                            .map_err(|failure| {
                                if matches!(
                                    failure.category,
                                    zinc_core::BackendFailureCategoryV1::Timeout
                                ) && js_sys::Date::now() >= deadline_ms
                                {
                                    AccountDiscoveryProbeError::Deadline
                                } else {
                                    AccountDiscoveryProbeError::BackendFailure(failure)
                                }
                            })
                        }
                    },
                )
                .await
            } else {
                first_active_receive_index_from_scan_strict(scan_depth, |index| {
                    let addresses = batches[index as usize].clone();
                    let client = client.clone();
                    let esplora_url = esplora_url.clone();
                    async move {
                        let results =
                            futures_util::future::join_all(addresses.into_iter().map(|address| {
                                let client = client.clone();
                                let url = format!("{esplora_url}/address/{address}");
                                async move {
                                    probe_esplora_address_activity(&client, url, deadline_ms).await
                                }
                            }))
                            .await;
                        let mut found = false;
                        for res in results {
                            if res? {
                                found = true;
                            }
                        }
                        Ok(found)
                    }
                })
                .await
            };
            let first_active_change_index = match found {
                Ok(index) => index,
                Err(AccountDiscoveryProbeError::Deadline) => {
                    return Err(JsValue::from_str("Change probe reached its deadline"));
                }
                Err(AccountDiscoveryProbeError::RetiredScope) => {
                    return Err(JsValue::from_str(SYNC_STALE_ERROR));
                }
                Err(AccountDiscoveryProbeError::BackendFailure(failure)) => {
                    return Err(backend_failure_to_js(&failure));
                }
                #[cfg(all(test, not(target_arch = "wasm32")))]
                Err(AccountDiscoveryProbeError::Backend) => {
                    return Err(JsValue::from_str("Change probe backend request failed"));
                }
            };
            Ok(serde_wasm_bindgen::to_value(&serde_json::json!({
                "version": ACCOUNT_DISCOVERY_SCHEMA_V1,
                "complete": true,
                "firstActiveChangeIndex": first_active_change_index,
            }))?)
        }))
    }

    /// Restore-only batched scan for the wallet search. It shares no state with
    /// `discoverImportPath`, keeps that method's response and progress contract,
    /// and answers each account with one group lookup instead of per-address
    /// stats, so address history length cannot slow or stall the search.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = discoverRestorePathBatched)]
    pub fn discover_restore_path_batched(
        &self,
        branch_str: &str,
        esplora_url: String,
        account_gap_limit: u32,
        address_scan_depth: u32,
        timeout_ms: u32,
        scope_str: &str,
        on_progress: Option<js_sys::Function>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        if !zinc_core::restore_batch::restore_batch_lookup_supported(&esplora_url) {
            return Err(JsValue::from_str(
                "Batched restore lookup is not available for this backend",
            ));
        }
        let branch = match branch_str {
            "both" => ImportDiscoveryBranch::Both,
            "taproot" => ImportDiscoveryBranch::Taproot,
            "payment" => ImportDiscoveryBranch::Payment,
            _ => return Err(JsValue::from_str("Invalid import discovery branch")),
        };
        let scope = zinc_core::restore_batch::RestoreActivityScope::parse(scope_str)
            .ok_or_else(|| JsValue::from_str("Invalid restore lookup scope"))?;
        let seed = self.seed()?;
        let state = self.state_snapshot();
        let network = state.network;
        let wallet_scheme = state.scheme;
        let derivation_mode = state.derivation_mode;
        let payment_address_type = state.payment_address_type;
        const MAX_ACCOUNTS: u32 = 100;
        const MAX_GAP_LIMIT: u32 = 100;
        const MAX_ADDRESS_SCAN_DEPTH: u32 = 150;
        const MAX_TIMEOUT_MS: u32 = 300_000;
        let account_gap_limit = account_gap_limit.clamp(1, MAX_GAP_LIMIT);
        let scan_depth = if derivation_mode == DerivationMode::Index {
            1
        } else {
            address_scan_depth.clamp(1, MAX_ADDRESS_SCAN_DEPTH)
        };
        let deadline_ms = js_sys::Date::now() + f64::from(timeout_ms.clamp(1, MAX_TIMEOUT_MS));
        let inner = self.inner.clone();
        let generation = inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy (discoverRestorePathBatched)"))?
            .account_generation();

        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let client = reqwest::Client::new();
            let mut active_accounts = Vec::new();
            let mut current_gap = 0;
            let mut account_index: u32 = 0;
            let mut stop_reason = ImportPathDiscoveryStopReasonV1::MaxAccounts;
            let publish = |event: serde_json::Value| -> Result<(), JsValue> {
                if inner
                    .try_borrow()
                    .map_err(|_| JsValue::from_str("Recovery wallet busy"))?
                    .account_generation()
                    != generation
                {
                    return Err(JsValue::from_str(SYNC_STALE_ERROR));
                }
                if let Some(callback) = &on_progress {
                    callback.call1(&JsValue::NULL, &serde_wasm_bindgen::to_value(&event)?)?;
                }
                Ok(())
            };
            let addrs_per_account = scan_depth as usize
                * if matches!(branch, ImportDiscoveryBranch::Both)
                    && wallet_scheme == AddressScheme::Dual
                {
                    2
                } else {
                    1
                };
            while account_index < MAX_ACCOUNTS {
                if current_gap >= account_gap_limit {
                    stop_reason = ImportPathDiscoveryStopReasonV1::GapLimit;
                    break;
                }
                if deadline_ms - js_sys::Date::now() <= 0.0 {
                    stop_reason = ImportPathDiscoveryStopReasonV1::Deadline;
                    break;
                }
                let batch_len = plan_restore_account_batch_len(
                    account_index,
                    MAX_ACCOUNTS,
                    current_gap,
                    account_gap_limit,
                    addrs_per_account,
                    zinc_core::restore_batch::RESTORE_BATCH_MAX_ADDRESSES,
                );
                let mut batch_identities = Vec::with_capacity(batch_len as usize);
                let mut batch_addresses = Vec::with_capacity(batch_len as usize);
                for offset in 0..batch_len {
                    let idx = account_index + offset;
                    let wallet = WalletBuilder::from_seed(network, seed.clone())
                        .with_scheme(wallet_scheme)
                        .with_derivation_mode(derivation_mode)
                        .with_payment_address_type(payment_address_type)
                        .with_account_index(idx)
                        .build()
                        .map_err(|e| JsValue::from_str(&e))?;
                    let ordinals_address = wallet.peek_taproot_address(0).to_string();
                    let payment_address = wallet
                        .peek_payment_address(0)
                        .map(|address| address.to_string())
                        .unwrap_or_else(|| ordinals_address.clone());
                    batch_identities.push((idx, payment_address, ordinals_address));
                    let mut addresses = Vec::with_capacity(addrs_per_account);
                    for address_index in 0..scan_depth {
                        if matches!(
                            branch,
                            ImportDiscoveryBranch::Taproot | ImportDiscoveryBranch::Both
                        ) {
                            addresses.push(wallet.peek_taproot_address(address_index).to_string());
                        }
                        if matches!(
                            branch,
                            ImportDiscoveryBranch::Payment | ImportDiscoveryBranch::Both
                        ) && wallet_scheme == AddressScheme::Dual
                        {
                            if let Some(address) = wallet.peek_payment_address(address_index) {
                                addresses.push(address.to_string());
                            }
                        }
                    }
                    batch_addresses.push(addresses);
                }

                let batch_active = match find_active_accounts_in_batch(&batch_addresses, |group| {
                    let client = client.clone();
                    let esplora_url = esplora_url.clone();
                    async move {
                        let remaining_ms = deadline_ms - js_sys::Date::now();
                        if remaining_ms <= 0.0 {
                            return Err(AccountDiscoveryProbeError::Deadline);
                        }
                        let timeout = zinc_core::restore_batch::RESTORE_BATCH_REQUEST_TIMEOUT
                            .min(web_time::Duration::from_millis(remaining_ms.ceil() as u64));
                        zinc_core::restore_batch::restore_group_has_activity(
                            &client,
                            &esplora_url,
                            &group,
                            scope,
                            timeout,
                        )
                        .await
                        .map_err(|failure| {
                            if matches!(
                                failure.category,
                                zinc_core::BackendFailureCategoryV1::Timeout
                            ) && js_sys::Date::now() >= deadline_ms
                            {
                                AccountDiscoveryProbeError::Deadline
                            } else {
                                AccountDiscoveryProbeError::BackendFailure(failure)
                            }
                        })
                    }
                })
                .await
                {
                    Ok(flags) => flags,
                    Err(AccountDiscoveryProbeError::Deadline) => {
                        stop_reason = ImportPathDiscoveryStopReasonV1::Deadline;
                        break;
                    }
                    Err(AccountDiscoveryProbeError::RetiredScope) => {
                        return Err(JsValue::from_str(SYNC_STALE_ERROR));
                    }
                    Err(AccountDiscoveryProbeError::BackendFailure(failure)) => {
                        return Err(backend_failure_to_js(&failure));
                    }
                    #[cfg(all(test, not(target_arch = "wasm32")))]
                    Err(AccountDiscoveryProbeError::Backend) => {
                        return Err(JsValue::from_str(
                            "Restore discovery backend request failed",
                        ));
                    }
                };

                for ((idx, payment_address, ordinals_address), active) in
                    batch_identities.into_iter().zip(batch_active)
                {
                    publish(serde_json::json!({
                        "version": 1, "kind": "identity", "index": idx,
                        "paymentAddress": payment_address, "ordinalsAddress": ordinals_address,
                    }))?;
                    if active {
                        // A group answer does not identify the address, and the
                        // search only needs to know that the account was used.
                        active_accounts.push(ImportPathAccountHit {
                            index: idx,
                            first_active_address_index: 0,
                        });
                        current_gap = 0;
                    } else {
                        current_gap += 1;
                    }
                    publish(serde_json::json!({
                        "version": 1, "kind": "coverage", "scannedThrough": idx,
                        "trailingInactive": current_gap, "requiredGap": account_gap_limit,
                        "complete": current_gap >= account_gap_limit,
                    }))?;
                    account_index = idx + 1;
                }
            }
            if current_gap >= account_gap_limit {
                stop_reason = ImportPathDiscoveryStopReasonV1::GapLimit;
            }
            let complete = matches!(stop_reason, ImportPathDiscoveryStopReasonV1::GapLimit);
            serde_wasm_bindgen::to_value(&ImportPathDiscoveryResponse {
                version: ACCOUNT_DISCOVERY_SCHEMA_V1,
                active_accounts,
                scanned_accounts: account_index,
                complete,
                stop_reason,
            })
            .map_err(|e| JsValue::from(e.to_string()))
        }))
    }

    #[wasm_bindgen(js_name = loadInscriptions)]
    /// Replace wallet inscription cache from a JS value of `Inscription[]`.
    ///
    /// Security: this is treated as unverified metadata cache only. Call
    /// `syncOrdinals` before spend flows that require verified protection state.
    pub fn load_inscriptions(&self, val: JsValue) -> Result<u32, JsValue> {
        self.check_vitality()?;
        zinc_log_debug!(target: LOG_TARGET_WASM, "load_inscriptions called with JsValue");

        let inscriptions: Vec<zinc_core::ordinals::types::Inscription> =
            serde_wasm_bindgen::from_value(val).map_err(|e| {
                JsValue::from_str(&format!("Failed to parse inscriptions from JsValue: {e}"))
            })?;

        zinc_log_debug!(target: LOG_TARGET_WASM,
            "Parsed {} inscriptions from JsValue. Updating wallet state...",
            inscriptions.len()
        );

        match self.inner.try_borrow_mut() {
            Ok(mut inner) => {
                let count = inner.apply_unverified_inscriptions_cache(inscriptions);
                zinc_log_debug!(target: LOG_TARGET_WASM, "Inscriptions applied. New count: {}", count);
                Ok(count as u32)
            }
            Err(e) => {
                zinc_log_debug!(target: LOG_TARGET_WASM, "load_inscriptions FAILED to borrow mutable: {}", e);
                Err(JsValue::from_str(&format!(
                    "Wallet busy (load_inscriptions): {e}"
                )))
            }
        }
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = syncOrdinals)]
    pub fn sync_ordinals(
        &self,
        ord_url: String,
        bulk_inscriptions: Option<bool>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        let inner_rc = self.inner.clone();
        let sync_reads = self.sync_reads.clone();
        let network = self.state_snapshot().network;
        let requested_generation = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy preparing sync"))?
            .account_generation();

        Ok(wasm_bindgen_futures::future_to_promise(async move {
            zinc_log_debug!(target: LOG_TARGET_WASM, "sync_ordinals start");
            // Capture trusted ownership once, without holding a borrow during IO.
            let (context, sync_generation) = {
                let mut inner = inner_rc
                    .try_borrow_mut()
                    .map_err(|_| JsValue::from_str("Wallet busy preparing Ord sync"))?;
                if inner.account_generation() != requested_generation {
                    return Err(JsValue::from_str(ORD_SYNC_STALE_ERROR));
                }
                if !inner.try_begin_sync(js_sys::Date::now()) {
                    return Err(JsValue::from_str(
                        "Wallet Busy: Operation already in progress",
                    ));
                }
                (inner.ord_chain_context(), inner.account_generation())
            };
            let _sync_latch = SyncLatchGuard {
                inner: inner_rc.clone(),
                generation: sync_generation,
            };
            let client = zinc_core::ordinals::OrdClient::new(ord_url.clone());
            let client = if bulk_inscriptions == Some(true) {
                client.with_bulk_inscriptions()
            } else {
                client
            };
            // One cancellation owner covers every dependent read and both metadata
            // branches. A context switch drops the whole graph before publication.
            let resolved = match sync_reads
                .run(client.reconcile_chain_holdings(context))
                .await
                .map_err(|_| JsValue::from_str(ORD_SYNC_STALE_ERROR))?
            {
                Ok(result) => result,
                Err(error) => {
                    if let Ok(mut inner) = inner_rc.try_borrow_mut() {
                        if inner.account_generation() != sync_generation {
                            return Err(JsValue::from_str(ORD_SYNC_STALE_ERROR));
                        }
                        inner.mark_ordinals_unverified();
                        inner.release_sync_latch();
                    } else {
                        ZincWasmWallet::clear_syncing_if_generation_matches(
                            &inner_rc,
                            sync_generation,
                        );
                    }
                    return Err(ord_scan_failure_to_js(error, sync_generation));
                }
            };
            let ord_height = resolved.indexed_height();
            {
                let mut inner = inner_rc
                    .try_borrow_mut()
                    .map_err(|_| JsValue::from_str("Wallet busy applying Ord sync"))?;
                if inner.account_generation() != sync_generation {
                    return Err(JsValue::from_str(ORD_SYNC_STALE_ERROR));
                }
                let applied = inner.apply_reconciled_ord_holdings(resolved);
                inner.release_sync_latch();
                applied.map_err(|error| JsValue::from_str(&error))?;
            }

            let receipt = BackendSyncReceiptV1::complete(
                network,
                BackendDependencyV1::Ord,
                BackendCapabilityV1::Ord,
                ord_url,
                ord_height,
                sync_generation,
            );
            serde_wasm_bindgen::to_value(&receipt).map_err(|error| JsValue::from(error.to_string()))
        }))
    }
    // ========================================================================
    // Send Flow
    // ========================================================================

    /// Refresh original pending-payment inputs without publishing them as holdings.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = refreshCancellationInputs)]
    pub fn refresh_cancellation_inputs(
        &self,
        original_txid: String,
        ord_url: String,
        esplora_url: String,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        let original_txid = original_txid
            .parse::<bitcoin::Txid>()
            .map_err(|_| JsValue::from_str("Invalid cancellation target"))?;
        let inner_rc = self.inner.clone();
        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let (account, chain, needs_target) = {
                let inner = inner_rc
                    .try_borrow()
                    .map_err(|_| JsValue::from_str("Wallet busy"))?;
                (
                    inner.account_generation(),
                    inner.chain_state_generation(),
                    inner.cancellation_input_snapshot(original_txid).is_err(),
                )
            };
            if needs_target {
                let client = zinc_core::builder::configured_esplora_client(&esplora_url)
                    .map_err(|error| JsValue::from_str(&error.to_string()))?;
                let target =
                    zinc_core::cancellation::CancellationTargetRead::fetch(&client, original_txid)
                        .await
                        .map_err(|error| JsValue::from_str(&error))?;
                inner_rc
                    .try_borrow_mut()
                    .map_err(|_| JsValue::from_str("Wallet busy"))?
                    .retain_cancellation_target(target, account, chain)
                    .map_err(|error| JsValue::from_str(&error))?;
            }
            let (snapshot, generation) = {
                let inner = inner_rc.try_borrow().map_err(|_| {
                    JsValue::from_str("Wallet busy during cancellation verification")
                })?;
                (
                    inner
                        .cancellation_input_snapshot(original_txid)
                        .map_err(|error| JsValue::from_str(&error))?,
                    inner.account_generation(),
                )
            };
            let proof = snapshot
                .verify(&ord_url)
                .await
                .map_err(|error| ord_scan_failure_to_js(error, generation))?;
            let mut inner = inner_rc.try_borrow_mut().map_err(|_| {
                JsValue::from_str("Wallet busy publishing cancellation verification")
            })?;
            inner
                .apply_verified_cancellation_inputs(proof)
                .map_err(|error| JsValue::from_str(&error))?;
            Ok(JsValue::UNDEFINED)
        }))
    }

    fn create_psbt_with_transport(
        &self,
        transport: zinc_core::builder::CreatePsbtTransportRequest,
        busy_label: &str,
    ) -> Result<String, JsValue> {
        let request = zinc_core::builder::CreatePsbtRequest::try_from(transport)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;

        match self.inner.try_borrow_mut() {
            Ok(mut inner) => inner
                .create_psbt_base64(&request)
                .map_err(|e| JsValue::from_str(&e.to_string())),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy ({busy_label}): {e}"
            ))),
        }
    }

    /// Create an unsigned PSBT for sending BTC from an object request.
    ///
    /// Request shape:
    /// - `recipient: string`
    /// - `amountSats: number`
    /// - `feeRateSatVb: number`
    #[wasm_bindgen(js_name = createPsbt)]
    pub fn create_psbt_request(&self, request: JsValue) -> Result<String, JsValue> {
        self.check_vitality()?;

        let transport: zinc_core::builder::CreatePsbtTransportRequest =
            serde_wasm_bindgen::from_value(request)
                .map_err(|e| JsValue::from_str(&format!("Invalid request: {e}")))?;

        self.create_psbt_with_transport(transport, "createPsbt")
    }

    /// Create an ordinary Bitcoin transfer and return its engine-issued intent.
    #[wasm_bindgen(js_name = createBitcoinTransfer)]
    pub fn create_bitcoin_transfer_request(&self, request: JsValue) -> Result<JsValue, JsValue> {
        self.check_vitality()?;
        let transport: zinc_core::builder::CreatePsbtTransportRequest =
            serde_wasm_bindgen::from_value(request)
                .map_err(|error| JsValue::from_str(&format!("Invalid request: {error}")))?;
        let request = zinc_core::builder::CreatePsbtRequest::try_from(transport)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        match self.inner.try_borrow_mut() {
            Ok(mut inner) => {
                let result = inner
                    .create_bitcoin_transfer(&request)
                    .map_err(|error| JsValue::from_str(&error.to_string()))?;
                serde_wasm_bindgen::to_value(&result).map_err(|error| {
                    JsValue::from_str(&format!(
                        "Failed to serialize Bitcoin transfer result: {error}"
                    ))
                })
            }
            Err(error) => Err(JsValue::from_str(&format!(
                "Wallet busy (createBitcoinTransfer): {error}"
            ))),
        }
    }

    /// Build and fully audit an unsigned Rune transfer.
    ///
    /// Raw Rune quantities are decimal strings and never cross the WASM
    /// boundary as JavaScript numbers.
    /// For hardware profiles, pass the returned PSBT and intent to
    /// `prepareExternalRuneTransferSigningRequest` before device signing.
    #[wasm_bindgen(js_name = createRuneTransfer)]
    pub fn create_rune_transfer_request(&self, request: JsValue) -> Result<JsValue, JsValue> {
        self.check_vitality()?;

        let request: zinc_core::builder::CreateRuneTransferRequest =
            serde_wasm_bindgen::from_value(request)
                .map_err(|e| JsValue::from_str(&format!("Invalid Rune transfer request: {e}")))?;
        match self.inner.try_borrow() {
            Ok(inner) => {
                let result = if matches!(self.material, WalletMaterial::Hardware { .. }) {
                    inner.create_external_rune_transfer(&request)
                } else {
                    inner.create_rune_transfer(&request)
                }
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
                serde_wasm_bindgen::to_value(&result).map_err(|e| {
                    JsValue::from_str(&format!("Failed to serialize Rune transfer result: {e}"))
                })
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (createRuneTransfer): {e}"
            ))),
        }
    }

    /// Build and fully audit one unsigned transaction sending several Runes
    /// to one recipient, each Rune on its own recipient output.
    ///
    /// Fails when the Runes do not fit one transaction; use
    /// `runeBatchTransferCapacity` to split a larger selection first.
    /// For hardware profiles, pass the returned PSBT and intent to
    /// `prepareExternalRuneBatchTransferSigningRequest` before device signing.
    #[wasm_bindgen(js_name = createRuneBatchTransfer)]
    pub fn create_rune_batch_transfer_request(&self, request: JsValue) -> Result<JsValue, JsValue> {
        self.check_vitality()?;

        let request: zinc_core::builder::CreateRuneBatchTransferRequest =
            serde_wasm_bindgen::from_value(request).map_err(|e| {
                JsValue::from_str(&format!("Invalid Rune batch transfer request: {e}"))
            })?;
        match self.inner.try_borrow() {
            Ok(inner) => {
                let result = if matches!(self.material, WalletMaterial::Hardware { .. }) {
                    inner.create_external_rune_batch_transfer(&request)
                } else {
                    inner.create_rune_batch_transfer(&request)
                }
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
                serde_wasm_bindgen::to_value(&result).map_err(|e| {
                    JsValue::from_str(&format!(
                        "Failed to serialize Rune batch transfer result: {e}"
                    ))
                })
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (createRuneBatchTransfer): {e}"
            ))),
        }
    }

    /// How many of the given `{ runeId, amount }` transfers, taken in
    /// canonical Rune ID order, fit in one batch transfer.
    #[wasm_bindgen(js_name = runeBatchTransferCapacity)]
    pub fn rune_batch_transfer_capacity(&self, transfers: JsValue) -> Result<u32, JsValue> {
        self.check_vitality()?;

        let transfers: Vec<zinc_core::builder::RuneBatchTransferItem> =
            serde_wasm_bindgen::from_value(transfers).map_err(|e| {
                JsValue::from_str(&format!("Invalid Rune batch transfer list: {e}"))
            })?;
        let capacity = zinc_core::builder::ZincWallet::rune_batch_transfer_capacity(&transfers)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        u32::try_from(capacity).map_err(|_| JsValue::from_str("Rune batch capacity overflow"))
    }

    /// Per-Rune balances split into what a transfer can move now and what is
    /// held on outputs that also carry an inscription or a protected rare sat.
    /// Amounts are decimal strings.
    #[wasm_bindgen(js_name = runeSendableBalances)]
    pub fn rune_sendable_balances(&self) -> Result<JsValue, JsValue> {
        self.check_vitality()?;

        match self.inner.try_borrow() {
            Ok(inner) => {
                let balances = inner
                    .rune_sendable_balances()
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                serde_wasm_bindgen::to_value(&balances).map_err(|e| {
                    JsValue::from_str(&format!("Failed to serialize Rune balances: {e}"))
                })
            }
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (runeSendableBalances): {e}"
            ))),
        }
    }

    /// Build an unsigned "sat surgery" / salvage PSBT (base64): recover cardinal sats from the given
    /// inscription UTXOs, keeping each inscription padded. The caller MUST verify the result with
    /// `analyzePsbt` (Ordinal Shield) before signing.
    ///
    /// Request shape (camelCase): `{ outpoints: string[], feeRateSatVb: number, targetPostage: number,
    /// ordinalsAddress: string, destination: string }`.
    #[wasm_bindgen(js_name = planSalvage)]
    pub fn plan_salvage_request(&self, request: JsValue) -> Result<String, JsValue> {
        self.check_vitality()?;

        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct PlanSalvageRequest {
            outpoints: Vec<String>,
            fee_rate_sat_vb: f64,
            target_postage: u64,
            ordinals_address: String,
            destination: String,
        }

        let req: PlanSalvageRequest = serde_wasm_bindgen::from_value(request)
            .map_err(|e| JsValue::from_str(&format!("Invalid salvage request: {e}")))?;

        match self.inner.try_borrow() {
            Ok(inner) => inner
                .plan_salvage_base64(
                    &req.outpoints,
                    req.fee_rate_sat_vb,
                    req.target_postage,
                    &req.ordinals_address,
                    &req.destination,
                )
                .map_err(|e| JsValue::from_str(&e.to_string())),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (planSalvage): {e}"
            ))),
        }
    }

    /// Build an unsigned rare-sat extraction PSBT. The exact sat positions
    /// come from the last verified ord sync; a clean confirmed UTXO funds fees.
    #[wasm_bindgen(js_name = planExtractRareSats)]
    pub fn plan_extract_rare_sats_request(&self, request: JsValue) -> Result<String, JsValue> {
        self.check_vitality()?;

        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct PlanExtractRareSatsRequest {
            outpoint: String,
            fee_rate_sat_vb: f64,
            target_postage: u64,
            protected_address: String,
            change_address: String,
        }

        let req: PlanExtractRareSatsRequest = serde_wasm_bindgen::from_value(request)
            .map_err(|error| JsValue::from_str(&format!("Invalid extraction request: {error}")))?;

        match self.inner.try_borrow() {
            Ok(inner) => inner
                .plan_extract_rare_sats_base64(
                    &req.outpoint,
                    req.fee_rate_sat_vb,
                    req.target_postage,
                    &req.protected_address,
                    &req.change_address,
                )
                .map_err(|error| JsValue::from_str(&error.to_string())),
            Err(error) => Err(JsValue::from_str(&format!(
                "Wallet busy (planExtractRareSats): {error}"
            ))),
        }
    }

    /// Build an unsigned consolidation PSBT (base64): sweep the given clean UTXOs into one output.
    ///
    /// Request shape (camelCase): `{ outpoints: string[], feeRateSatVb: number, destination: string }`.
    #[wasm_bindgen(js_name = planConsolidate)]
    pub fn plan_consolidate_request(&self, request: JsValue) -> Result<String, JsValue> {
        self.check_vitality()?;

        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct PlanConsolidateRequest {
            outpoints: Vec<String>,
            fee_rate_sat_vb: f64,
            destination: String,
        }

        let req: PlanConsolidateRequest = serde_wasm_bindgen::from_value(request)
            .map_err(|e| JsValue::from_str(&format!("Invalid consolidate request: {e}")))?;

        match self.inner.try_borrow() {
            Ok(inner) => inner
                .plan_consolidate_base64(&req.outpoints, req.fee_rate_sat_vb, &req.destination)
                .map_err(|e| JsValue::from_str(&e.to_string())),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (planConsolidate): {e}"
            ))),
        }
    }

    /// Build an unsigned smart-send PSBT (base64): pay a recipient, auto-salvaging inscription UTXOs
    /// among the inputs to help fund it. Caller MUST verify with `analyzePsbt` before signing.
    ///
    /// Request shape (camelCase): `{ inputOutpoints: string[], recipient: string, amountSats: number,
    /// feeRateSatVb: number, targetPostage: number, ordinalsAddress: string, changeAddress: string }`.
    #[wasm_bindgen(js_name = planSendWithSalvage)]
    pub fn plan_send_with_salvage_request(&self, request: JsValue) -> Result<String, JsValue> {
        self.check_vitality()?;

        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct PlanSendWithSalvageRequest {
            input_outpoints: Vec<String>,
            recipient: String,
            amount_sats: u64,
            fee_rate_sat_vb: f64,
            target_postage: u64,
            ordinals_address: String,
            change_address: String,
        }

        let req: PlanSendWithSalvageRequest = serde_wasm_bindgen::from_value(request)
            .map_err(|e| JsValue::from_str(&format!("Invalid send request: {e}")))?;

        match self.inner.try_borrow() {
            Ok(inner) => inner
                .plan_send_with_salvage_base64(
                    &req.input_outpoints,
                    &req.recipient,
                    req.amount_sats,
                    req.fee_rate_sat_vb,
                    req.target_postage,
                    &req.ordinals_address,
                    &req.change_address,
                )
                .map_err(|e| JsValue::from_str(&e.to_string())),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (planSendWithSalvage): {e}"
            ))),
        }
    }

    /// Authenticate foreign input facts independently of the requesting site.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = prepareGenericPsbtReview)]
    pub fn prepare_generic_psbt_review(
        &self,
        entry_json: &str,
        ord_url: String,
        esplora_url: String,
        bulk_inscriptions: Option<bool>,
        known_account_indices_json: Option<String>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.prepare_generic_psbt_review_for_signer(
            entry_json,
            ord_url,
            esplora_url,
            bulk_inscriptions,
            known_account_indices_json,
            false,
        )
    }
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = prepareExternalGenericPsbtReview)]
    pub fn prepare_external_generic_psbt_review(
        &self,
        entry_json: &str,
        ord_url: String,
        esplora_url: String,
        bulk_inscriptions: Option<bool>,
        known_account_indices_json: Option<String>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.prepare_generic_psbt_review_for_signer(
            entry_json,
            ord_url,
            esplora_url,
            bulk_inscriptions,
            known_account_indices_json,
            true,
        )
    }
    #[cfg(target_arch = "wasm32")]
    fn prepare_generic_psbt_review_for_signer(
        &self,
        entry_json: &str,
        ord_url: String,
        esplora_url: String,
        bulk_inscriptions: Option<bool>,
        known_account_indices_json: Option<String>,
        external: bool,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        let known_account_indices: Vec<u32> = match known_account_indices_json {
            Some(json) if json.len() <= 1024 => serde_json::from_str(&json)
                .map_err(|_| JsValue::from_str("generic.invalid_review_accounts"))?,
            None => Vec::new(),
            _ => return Err(JsValue::from_str("generic.invalid_review_accounts")),
        };
        zinc_core::review_facts::validate_review_account_indices(&known_account_indices)
            .map_err(JsValue::from)?;
        if entry_json.len() > zinc_core::psbt_batch::MAX_BATCH_REQUEST_BYTES.saturating_sub(32) {
            return Err(JsValue::from_str("Generic request exceeds size bound"));
        }
        let request_json = format!("{{\"version\":1,\"entries\":[{entry_json}]}}");
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(&request_json)
            .map_err(JsValue::from)?;
        let capture = {
            let mut wallet = self
                .inner
                .try_borrow_mut()
                .map_err(|_| JsValue::from_str("Wallet busy"))?;
            if external {
                wallet.capture_external_generic_psbt_review(&request.entries[0])
            } else {
                wallet.capture_generic_psbt_review(&request.entries[0])
            }
        }
        .map_err(JsValue::from)?;
        let inner = self.inner.clone();
        let reads = self.sync_reads.clone();
        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let ord = zinc_core::ordinals::OrdClient::new(ord_url);
            let ord = if bulk_inscriptions == Some(true) {
                ord.with_bulk_inscriptions()
            } else {
                ord
            };
            let resolved = reads
                .run(capture.resolve(&ord, &esplora_url))
                .await
                .map_err(|_| JsValue::from_str("generic.stale_review"))?
                .map_err(|error| JsValue::from_str(&error.replacen("purchase.", "generic.", 1)))?;
            let review = inner
                .try_borrow_mut()
                .map_err(|_| JsValue::from_str("Wallet busy"))?
                .apply_generic_psbt_review_with_accounts(resolved, &known_account_indices)
                .map_err(JsValue::from)?;
            serde_json::to_string(&review)
                .map(JsValue::from)
                .map_err(|_| JsValue::from_str("Generic review serialization failed"))
        }))
    }
    #[wasm_bindgen(js_name = getGenericPsbtReview)]
    pub fn get_generic_psbt_review(
        &self,
        entry_json: &str,
        ord_url: &str,
        esplora_url: &str,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let request_json = format!("{{\"version\":1,\"entries\":[{entry_json}]}}");
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(&request_json)
            .map_err(JsValue::from)?;
        let review = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .generic_psbt_review_for_sources(&request.entries[0], ord_url, esplora_url)
            .map_err(JsValue::from)?;
        serde_json::to_string(&review)
            .map_err(|_| JsValue::from_str("Generic review serialization failed"))
    }

    /// Resolve purchase facts for the software signing profile.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = preparePurchaseReview)]
    pub fn prepare_purchase_review(
        &self,
        entry_json: &str,
        ord_url: String,
        esplora_url: String,
        bulk_inscriptions: Option<bool>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.prepare_purchase_review_for_signer(
            entry_json,
            ord_url,
            esplora_url,
            bulk_inscriptions,
            false,
        )
    }

    /// Resolve the same facts for a public hardware profile. No signer is invoked.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = prepareExternalPurchaseReview)]
    pub fn prepare_external_purchase_review(
        &self,
        entry_json: &str,
        ord_url: String,
        esplora_url: String,
        bulk_inscriptions: Option<bool>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.prepare_purchase_review_for_signer(
            entry_json,
            ord_url,
            esplora_url,
            bulk_inscriptions,
            true,
        )
    }

    #[cfg(target_arch = "wasm32")]
    fn prepare_purchase_review_for_signer(
        &self,
        entry_json: &str,
        ord_url: String,
        esplora_url: String,
        bulk_inscriptions: Option<bool>,
        external: bool,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        if entry_json.len() > zinc_core::psbt_batch::MAX_BATCH_REQUEST_BYTES.saturating_sub(32) {
            return Err(JsValue::from_str("Purchase request exceeds size bound"));
        }
        let request_json = format!("{{\"version\":1,\"entries\":[{entry_json}]}}");
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(&request_json)
            .map_err(JsValue::from)?;
        let capture = {
            let mut inner = self
                .inner
                .try_borrow_mut()
                .map_err(|_| JsValue::from_str("Wallet busy"))?;
            if external {
                inner.capture_external_purchase_review(&request.entries[0])
            } else {
                inner.capture_purchase_review(&request.entries[0])
            }
        }
        .map_err(JsValue::from)?;
        let inner = self.inner.clone();
        let reads = self.sync_reads.clone();
        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let ord = zinc_core::ordinals::OrdClient::new(ord_url);
            let ord = if bulk_inscriptions == Some(true) {
                ord.with_bulk_inscriptions()
            } else {
                ord
            };
            let resolved = reads
                .run(capture.resolve(&ord, &esplora_url))
                .await
                .map_err(|_| JsValue::from_str("purchase.stale_review"))?
                .map_err(JsValue::from)?;
            let review = inner
                .try_borrow_mut()
                .map_err(|_| JsValue::from_str("Wallet busy"))?
                .apply_purchase_review(resolved)
                .map_err(JsValue::from)?;
            serde_json::to_string(&review)
                .map(JsValue::from)
                .map_err(|_| JsValue::from_str("Purchase serialization failed"))
        }))
    }

    #[wasm_bindgen(js_name = requiresPsbtAuthorizationReview)]
    pub fn requires_psbt_authorization_review(&self, request_json: &str) -> Result<bool, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(request_json)
            .map_err(JsValue::from)?;
        self.inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .signature_authorization_required(&request)
            .map_err(JsValue::from)
    }
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = preparePsbtAuthorizationReview)]
    pub fn prepare_psbt_authorization_review(
        &self,
        request_json: &str,
        ord_url: String,
        esplora_url: String,
        bulk_inscriptions: Option<bool>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(request_json)
            .map_err(JsValue::from)?;
        let capture = self
            .inner
            .try_borrow_mut()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .capture_signature_authorization_review(&request)
            .map_err(JsValue::from)?;
        let inner = self.inner.clone();
        let reads = self.sync_reads.clone();
        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let ord = zinc_core::ordinals::OrdClient::new(ord_url);
            let ord = if bulk_inscriptions == Some(true) {
                ord.with_bulk_inscriptions()
            } else {
                ord
            };
            let resolved = reads
                .run(capture.resolve(&ord, &esplora_url))
                .await
                .map_err(|_| JsValue::from_str("authorization.stale_review"))?
                .map_err(JsValue::from)?;
            let review = inner
                .try_borrow_mut()
                .map_err(|_| JsValue::from_str("Wallet busy"))?
                .apply_signature_authorization_review(resolved)
                .map_err(JsValue::from)?;
            serde_json::to_string(&review)
                .map(JsValue::from)
                .map_err(|_| JsValue::from_str("Authorization serialization failed"))
        }))
    }
    #[wasm_bindgen(js_name = getPsbtAuthorizationReview)]
    pub fn get_psbt_authorization_review(
        &self,
        request_json: &str,
        ord_url: &str,
        esplora_url: &str,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(request_json)
            .map_err(JsValue::from)?;
        let review = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .signature_authorization_review_for_sources(&request, ord_url, esplora_url)
            .map_err(JsValue::from)?;
        serde_json::to_string(&review)
            .map_err(|_| JsValue::from_str("Authorization serialization failed"))
    }

    /// Resolve the complete bounded sale package using configured observations.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = prepareSaleReview)]
    pub fn prepare_sale_review(
        &self,
        request_json: &str,
        ord_url: String,
        esplora_url: String,
        bulk_inscriptions: Option<bool>,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(request_json)
            .map_err(JsValue::from)?;
        let capture = self
            .inner
            .try_borrow_mut()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .capture_sale_review(&request)
            .map_err(JsValue::from)?;
        let inner = self.inner.clone();
        let reads = self.sync_reads.clone();
        Ok(wasm_bindgen_futures::future_to_promise(async move {
            let ord = zinc_core::ordinals::OrdClient::new(ord_url);
            let ord = if bulk_inscriptions == Some(true) {
                ord.with_bulk_inscriptions()
            } else {
                ord
            };
            let resolved = reads
                .run(capture.resolve(&ord, &esplora_url))
                .await
                .map_err(|_| JsValue::from_str("sale.stale_review"))?
                .map_err(JsValue::from)?;
            let review = inner
                .try_borrow_mut()
                .map_err(|_| JsValue::from_str("Wallet busy"))?
                .apply_sale_review(resolved)
                .map_err(JsValue::from)?;
            serde_json::to_string(&review)
                .map(JsValue::from)
                .map_err(|_| JsValue::from_str("Sale serialization failed"))
        }))
    }

    #[wasm_bindgen(js_name = getSaleReview)]
    pub fn get_sale_review(
        &self,
        request_json: &str,
        ord_url: &str,
        esplora_url: &str,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(request_json)
            .map_err(JsValue::from)?;
        let inner = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy"))?;
        if !inner
            .sale_review_sources_match(&request, ord_url, esplora_url)
            .map_err(JsValue::from)?
        {
            return Err(JsValue::from_str("sale.sources_changed"));
        }
        serde_json::to_string(&inner.get_sale_review(&request).map_err(JsValue::from)?)
            .map_err(|_| JsValue::from_str("Sale serialization failed"))
    }

    #[wasm_bindgen(js_name = invalidateInteroperabilityReviews)]
    pub fn invalidate_interoperability_reviews(&self) -> Result<(), JsValue> {
        self.check_vitality()?;
        self.inner
            .try_borrow_mut()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .invalidate_interoperability_reviews();
        Ok(())
    }

    #[wasm_bindgen(js_name = getPurchaseReview)]
    pub fn get_purchase_review(
        &self,
        entry_json: &str,
        ord_url: &str,
        esplora_url: &str,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let request_json = format!("{{\"version\":1,\"entries\":[{entry_json}]}}");
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(&request_json)
            .map_err(JsValue::from)?;
        let review = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .purchase_review_for_sources(&request.entries[0], ord_url, esplora_url)
            .map_err(JsValue::from)?;
        serde_json::to_string(&review)
            .map_err(|_| JsValue::from_str("Purchase serialization failed"))
    }

    #[wasm_bindgen(js_name = preflightPsbtBatch)]
    pub fn preflight_psbt_batch(&self, request_json: &str) -> Result<String, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(request_json)
            .map_err(JsValue::from)?;
        let plan = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .preflight_psbt_batch_plan(&request)
            .map_err(JsValue::from)?;
        serde_json::to_string(&plan).map_err(|_| JsValue::from_str("Plan serialization failed"))
    }

    /// Ids of batch entries that reveal an inscription from a plain commit in
    /// the same batch. Hosts skip the backend generic review for exactly these
    /// entries; Core reviews them from the wallet's own classification.
    #[wasm_bindgen(js_name = batchRevealEntryIds)]
    pub fn batch_reveal_entry_ids(&self, request_json: &str) -> Result<String, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(request_json)
            .map_err(JsValue::from)?;
        let ids = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .batch_reveal_entry_ids(&request)
            .map_err(JsValue::from)?;
        serde_json::to_string(&ids).map_err(|_| JsValue::from_str("Id serialization failed"))
    }

    /// Review-only external counterpart. A software review cannot be reused.
    #[wasm_bindgen(js_name = preflightExternalPsbtBatch)]
    pub fn preflight_external_psbt_batch(&self, request_json: &str) -> Result<String, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(request_json)
            .map_err(JsValue::from)?;
        let plan = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .preflight_external_psbt_batch_plan(&request)
            .map_err(JsValue::from)?;
        serde_json::to_string(&plan).map_err(|_| JsValue::from_str("Plan serialization failed"))
    }

    /// Check every entry against immutable adapter capabilities before device work.
    #[wasm_bindgen(js_name = prepareExternalPsbtBatchSigningRequest)]
    pub fn prepare_external_psbt_batch_signing_request(
        &self,
        request_json: &str,
        capabilities_json: &str,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(request_json)
            .map_err(JsValue::from)?;
        let caps = zinc_core::external_batch_transport::capabilities(capabilities_json)
            .map_err(JsValue::from)?;
        let prepared = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .prepare_external_psbt_batch_signing_request(&request, &caps)
            .map_err(|error| {
                serde_wasm_bindgen::to_value(&error)
                    .unwrap_or_else(|_| JsValue::from_str("Device batch rejected"))
            })?;
        serde_json::to_string(&prepared)
            .map_err(|_| JsValue::from_str("Device batch serialization failed"))
    }

    /// Reconstruct from the approved original and current sealed facts. A returned
    /// device envelope never becomes authority and a late failure returns no batch.
    #[wasm_bindgen(js_name = verifyExternalPsbtBatchSigningPasses)]
    pub fn verify_external_psbt_batch_signing_passes(
        &self,
        request_json: &str,
        returned_json: &str,
        capabilities_json: &str,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(request_json)
            .map_err(JsValue::from)?;
        let caps = zinc_core::external_batch_transport::capabilities(capabilities_json)
            .map_err(JsValue::from)?;
        let returned =
            zinc_core::external_batch_transport::returns(returned_json).map_err(JsValue::from)?;
        let verified = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .verify_external_psbt_batch_signing_passes(&request, &returned, &caps)
            .map_err(JsValue::from)?;
        serde_json::to_string(&verified)
            .map_err(|_| JsValue::from_str("Device result serialization failed"))
    }

    #[wasm_bindgen(js_name = signPsbtBatch)]
    pub fn sign_psbt_batch(&self, request_json: &str) -> Result<String, JsValue> {
        self.check_vitality()?;
        let request = zinc_core::psbt_batch::PsbtBatchRequestV1::from_json(request_json)
            .map_err(JsValue::from)?;
        let results = self
            .inner
            .try_borrow_mut()
            .map_err(|_| JsValue::from_str("Wallet busy"))?
            .sign_psbt_batch(&request)
            .map_err(JsValue::from)?;
        serde_json::to_string(&results).map_err(|_| JsValue::from_str("Batch serialization failed"))
    }

    #[wasm_bindgen(js_name = signPsbt)]
    pub fn sign_psbt(&self, psbt_base64: &str, options: JsValue) -> Result<String, JsValue> {
        self.check_vitality()?;

        let sign_opts: Option<zinc_core::builder::SignOptions> =
            if options.is_null() || options.is_undefined() {
                None
            } else {
                match serde_wasm_bindgen::from_value(options) {
                    Ok(opts) => Some(opts),
                    Err(e) => return Err(JsValue::from_str(&format!("Invalid options: {e}"))),
                }
            };

        match self.inner.try_borrow_mut() {
            Ok(mut inner) => inner
                .sign_psbt(psbt_base64, sign_opts)
                .map_err(JsValue::from),
            Err(e) => Err(JsValue::from_str(&format!("Wallet busy (sign_psbt): {e}"))),
        }
    }

    /// Sign an ordinary Bitcoin transfer only after revalidating its exact intent.
    #[wasm_bindgen(js_name = signBitcoinTransferPsbt)]
    pub fn sign_bitcoin_transfer_psbt(
        &self,
        psbt_base64: &str,
        intent: JsValue,
        options: JsValue,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let intent: zinc_core::builder::BitcoinTransferIntent =
            serde_wasm_bindgen::from_value(intent).map_err(|error| {
                JsValue::from_str(&format!("Invalid Bitcoin transfer intent: {error}"))
            })?;
        let sign_options: Option<zinc_core::builder::SignOptions> =
            if options.is_null() || options.is_undefined() {
                None
            } else {
                Some(
                    serde_wasm_bindgen::from_value(options)
                        .map_err(|error| JsValue::from_str(&format!("Invalid options: {error}")))?,
                )
            };
        match self.inner.try_borrow_mut() {
            Ok(mut inner) => inner
                .sign_bitcoin_transfer_psbt(psbt_base64, &intent, sign_options)
                .map_err(JsValue::from),
            Err(error) => Err(JsValue::from_str(&format!(
                "Wallet busy (signBitcoinTransferPsbt): {error}"
            ))),
        }
    }

    /// Validate an ordinary transfer intent without signing (for browser hardware flows).
    #[wasm_bindgen(js_name = validateBitcoinTransferPsbt)]
    pub fn validate_bitcoin_transfer_psbt(
        &self,
        psbt_base64: &str,
        intent: JsValue,
    ) -> Result<(), JsValue> {
        use base64::Engine;

        self.check_vitality()?;
        let intent: zinc_core::builder::BitcoinTransferIntent =
            serde_wasm_bindgen::from_value(intent).map_err(|error| {
                JsValue::from_str(&format!("Invalid Bitcoin transfer intent: {error}"))
            })?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| JsValue::from_str(&format!("Invalid base64: {error}")))?;
        let psbt = bitcoin::Psbt::deserialize(&bytes)
            .map_err(|error| JsValue::from_str(&format!("Invalid PSBT: {error}")))?;
        self.inner
            .try_borrow()
            .map_err(|error| {
                JsValue::from_str(&format!(
                    "Wallet busy (validateBitcoinTransferPsbt): {error}"
                ))
            })?
            .validate_bitcoin_transfer_psbt(&psbt, &intent)
            .map_err(|error| JsValue::from_str(&format!("Security Violation: {error}")))
    }

    /// Create an exact operation-specific intent for a PSBT returned by a
    /// first-party Zinc/Singularity builder.
    #[wasm_bindgen(js_name = createConstructedTransactionIntent)]
    pub fn create_constructed_transaction_intent(
        &self,
        psbt_base64: &str,
        request: JsValue,
    ) -> Result<JsValue, JsValue> {
        use base64::Engine;

        self.check_vitality()?;
        let request: zinc_core::builder::ConstructedTransactionIntentRequest =
            serde_wasm_bindgen::from_value(request).map_err(|error| {
                JsValue::from_str(&format!("Invalid constructed transaction request: {error}"))
            })?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| JsValue::from_str(&format!("Invalid base64: {error}")))?;
        let psbt = bitcoin::Psbt::deserialize(&bytes)
            .map_err(|error| JsValue::from_str(&format!("Invalid PSBT: {error}")))?;
        let intent = self
            .inner
            .try_borrow()
            .map_err(|error| {
                JsValue::from_str(&format!(
                    "Wallet busy (createConstructedTransactionIntent): {error}"
                ))
            })?
            .create_constructed_transaction_intent(&psbt, request)
            .map_err(|error| JsValue::from_str(&format!("Security Violation: {error}")))?;
        serde_wasm_bindgen::to_value(&intent).map_err(|error| {
            JsValue::from_str(&format!(
                "Failed to serialize constructed transaction intent: {error}"
            ))
        })
    }

    /// Validate a first-party constructed transaction without signing. Browser
    /// hardware flows use this immediately before device preparation.
    #[wasm_bindgen(js_name = validateConstructedTransactionPsbt)]
    pub fn validate_constructed_transaction_psbt(
        &self,
        psbt_base64: &str,
        intent: JsValue,
    ) -> Result<(), JsValue> {
        use base64::Engine;

        self.check_vitality()?;
        let intent: zinc_core::builder::ConstructedTransactionIntent =
            serde_wasm_bindgen::from_value(intent).map_err(|error| {
                JsValue::from_str(&format!("Invalid constructed transaction intent: {error}"))
            })?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| JsValue::from_str(&format!("Invalid base64: {error}")))?;
        let psbt = bitcoin::Psbt::deserialize(&bytes)
            .map_err(|error| JsValue::from_str(&format!("Invalid PSBT: {error}")))?;
        self.inner
            .try_borrow()
            .map_err(|error| {
                JsValue::from_str(&format!(
                    "Wallet busy (validateConstructedTransactionPsbt): {error}"
                ))
            })?
            .validate_constructed_transaction_psbt(&psbt, &intent)
            .map_err(|error| JsValue::from_str(&format!("Security Violation: {error}")))
    }

    /// Sign a first-party constructed transaction only after revalidating its
    /// exact template and operation-specific intent.
    #[wasm_bindgen(js_name = signConstructedTransactionPsbt)]
    pub fn sign_constructed_transaction_psbt(
        &self,
        psbt_base64: &str,
        intent: JsValue,
        options: JsValue,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let intent: zinc_core::builder::ConstructedTransactionIntent =
            serde_wasm_bindgen::from_value(intent).map_err(|error| {
                JsValue::from_str(&format!("Invalid constructed transaction intent: {error}"))
            })?;
        let sign_options: Option<zinc_core::builder::SignOptions> =
            if options.is_null() || options.is_undefined() {
                None
            } else {
                Some(
                    serde_wasm_bindgen::from_value(options)
                        .map_err(|error| JsValue::from_str(&format!("Invalid options: {error}")))?,
                )
            };
        match self.inner.try_borrow_mut() {
            Ok(mut inner) => inner
                .sign_constructed_transaction_psbt(psbt_base64, &intent, sign_options)
                .map_err(JsValue::from),
            Err(error) => Err(JsValue::from_str(&format!(
                "Wallet busy (signConstructedTransactionPsbt): {error}"
            ))),
        }
    }

    /// Sign a Rune transfer only after revalidating its exact engine-issued
    /// intent against the current PSBT bytes.
    #[wasm_bindgen(js_name = signRuneTransferPsbt)]
    pub fn sign_rune_transfer_psbt(
        &self,
        psbt_base64: &str,
        intent: JsValue,
        options: JsValue,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;

        let intent: zinc_core::builder::RuneTransferIntent = serde_wasm_bindgen::from_value(intent)
            .map_err(|e| JsValue::from_str(&format!("Invalid Rune transfer intent: {e}")))?;
        let sign_options: Option<zinc_core::builder::SignOptions> =
            if options.is_null() || options.is_undefined() {
                None
            } else {
                Some(
                    serde_wasm_bindgen::from_value(options)
                        .map_err(|e| JsValue::from_str(&format!("Invalid options: {e}")))?,
                )
            };

        match self.inner.try_borrow_mut() {
            Ok(mut inner) => inner
                .sign_rune_transfer_psbt(psbt_base64, &intent, sign_options)
                .map_err(JsValue::from),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (signRuneTransferPsbt): {e}"
            ))),
        }
    }

    /// Sign a batch Rune transfer only after revalidating its exact
    /// engine-issued intent against the current PSBT bytes.
    #[wasm_bindgen(js_name = signRuneBatchTransferPsbt)]
    pub fn sign_rune_batch_transfer_psbt(
        &self,
        psbt_base64: &str,
        intent: JsValue,
        options: JsValue,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;

        let intent: zinc_core::builder::RuneBatchTransferIntent =
            serde_wasm_bindgen::from_value(intent).map_err(|e| {
                JsValue::from_str(&format!("Invalid Rune batch transfer intent: {e}"))
            })?;
        let sign_options: Option<zinc_core::builder::SignOptions> =
            if options.is_null() || options.is_undefined() {
                None
            } else {
                Some(
                    serde_wasm_bindgen::from_value(options)
                        .map_err(|e| JsValue::from_str(&format!("Invalid options: {e}")))?,
                )
            };

        match self.inner.try_borrow_mut() {
            Ok(mut inner) => inner
                .sign_rune_batch_transfer_psbt(psbt_base64, &intent, sign_options)
                .map_err(JsValue::from),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (signRuneBatchTransferPsbt): {e}"
            ))),
        }
    }

    /// Prepare a PSBT for external hardware signing.
    #[wasm_bindgen(js_name = prepareExternalSignPsbt)]
    pub fn prepare_external_sign_psbt(
        &self,
        psbt_base64: &str,
        options: JsValue,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;

        let sign_opts: Option<zinc_core::builder::SignOptions> =
            if options.is_null() || options.is_undefined() {
                None
            } else {
                match serde_wasm_bindgen::from_value(options) {
                    Ok(opts) => Some(opts),
                    Err(e) => return Err(JsValue::from_str(&format!("Invalid options: {e}"))),
                }
            };

        match self.inner.try_borrow() {
            Ok(inner) => inner
                .prepare_external_sign_psbt(psbt_base64, sign_opts)
                .map_err(JsValue::from),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (prepare_external_sign_psbt): {e}"
            ))),
        }
    }

    /// Prepare a PSBT and reject it unless the adapter's effective capabilities
    /// cover every requirement derived from the exact prepared transaction.
    #[wasm_bindgen(js_name = prepareExternalSigningRequest)]
    pub fn prepare_external_signing_request(
        &self,
        psbt_base64: &str,
        options: JsValue,
        capabilities: JsValue,
    ) -> Result<JsValue, JsValue> {
        self.check_vitality()?;

        let sign_opts: Option<zinc_core::builder::SignOptions> =
            if options.is_null() || options.is_undefined() {
                None
            } else {
                Some(
                    serde_wasm_bindgen::from_value(options)
                        .map_err(|error| JsValue::from_str(&format!("Invalid options: {error}")))?,
                )
            };
        let capabilities: zinc_core::external_signing::ExternalSignerCapabilitiesV2 =
            serde_wasm_bindgen::from_value(capabilities).map_err(|error| {
                JsValue::from_str(&format!("Invalid signer capabilities: {error}"))
            })?;

        match self.inner.try_borrow() {
            Ok(inner) => {
                match inner.prepare_external_signing_request(psbt_base64, sign_opts, &capabilities)
                {
                    Ok(request) => serde_wasm_bindgen::to_value(&request).map_err(|error| {
                        JsValue::from_str(&format!(
                            "Failed to serialize external signing request: {error}"
                        ))
                    }),
                    Err(error) => Err(serde_wasm_bindgen::to_value(&error)
                        .unwrap_or_else(|_| JsValue::from_str(&error.to_string()))),
                }
            }
            Err(error) => Err(JsValue::from_str(&format!(
                "Wallet busy (prepareExternalSigningRequest): {error}"
            ))),
        }
    }

    /// Prepare a Rune transfer for a hardware signer. Core checks the PSBT
    /// against its exact engine-issued intent first, then derives the device
    /// requirements as `prepareExternalSigningRequest` does.
    #[wasm_bindgen(js_name = prepareExternalRuneTransferSigningRequest)]
    pub fn prepare_external_rune_transfer_signing_request(
        &self,
        psbt_base64: &str,
        intent: JsValue,
        options: JsValue,
        capabilities: JsValue,
    ) -> Result<JsValue, JsValue> {
        self.check_vitality()?;

        let intent: zinc_core::builder::RuneTransferIntent = serde_wasm_bindgen::from_value(intent)
            .map_err(|e| JsValue::from_str(&format!("Invalid Rune transfer intent: {e}")))?;
        let (sign_opts, capabilities) = external_signing_inputs(options, capabilities)?;

        match self.inner.try_borrow() {
            Ok(inner) => {
                external_signing_result(inner.prepare_external_rune_transfer_signing_request(
                    psbt_base64,
                    &intent,
                    sign_opts,
                    &capabilities,
                ))
            }
            Err(error) => Err(JsValue::from_str(&format!(
                "Wallet busy (prepareExternalRuneTransferSigningRequest): {error}"
            ))),
        }
    }

    /// Prepare a batch Rune transfer for a hardware signer. Core checks the
    /// PSBT against its exact engine-issued batch intent first.
    #[wasm_bindgen(js_name = prepareExternalRuneBatchTransferSigningRequest)]
    pub fn prepare_external_rune_batch_transfer_signing_request(
        &self,
        psbt_base64: &str,
        intent: JsValue,
        options: JsValue,
        capabilities: JsValue,
    ) -> Result<JsValue, JsValue> {
        self.check_vitality()?;

        let intent: zinc_core::builder::RuneBatchTransferIntent =
            serde_wasm_bindgen::from_value(intent).map_err(|e| {
                JsValue::from_str(&format!("Invalid Rune batch transfer intent: {e}"))
            })?;
        let (sign_opts, capabilities) = external_signing_inputs(options, capabilities)?;

        match self.inner.try_borrow() {
            Ok(inner) => {
                external_signing_result(inner.prepare_external_rune_batch_transfer_signing_request(
                    psbt_base64,
                    &intent,
                    sign_opts,
                    &capabilities,
                ))
            }
            Err(error) => Err(JsValue::from_str(&format!(
                "Wallet busy (prepareExternalRuneBatchTransferSigningRequest): {error}"
            ))),
        }
    }

    /// Merge the final script data from a raw transaction signed externally.
    #[wasm_bindgen(js_name = applyExternalSignedTransaction)]
    pub fn apply_external_signed_transaction(
        &self,
        prepared_psbt_base64: &str,
        signed_transaction_hex: &str,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;

        match self.inner.try_borrow() {
            Ok(inner) => inner
                .apply_external_signed_transaction(prepared_psbt_base64, signed_transaction_hex)
                .map_err(JsValue::from),
            Err(error) => Err(JsValue::from_str(&format!(
                "Wallet busy (applyExternalSignedTransaction): {error}"
            ))),
        }
    }

    /// Verify a PSBT signed externally by a hardware wallet.
    #[wasm_bindgen(js_name = verifyExternalSigningPasses)]
    pub fn verify_external_signing_passes(
        &self,
        canonical_psbt_base64: &str,
        signed_passes: JsValue,
        required_input_indices: JsValue,
        finalize: bool,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;
        let passes: Vec<String> = serde_wasm_bindgen::from_value(signed_passes)
            .map_err(|_| JsValue::from_str("Invalid device signing passes"))?;
        let indices: Option<Vec<usize>> =
            if required_input_indices.is_null() || required_input_indices.is_undefined() {
                None
            } else {
                Some(
                    serde_wasm_bindgen::from_value(required_input_indices)
                        .map_err(|_| JsValue::from_str("Invalid required device input indices"))?,
                )
            };
        self.inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy (verifyExternalSigningPasses)"))?
            .verify_external_signing_passes(
                canonical_psbt_base64,
                &passes,
                indices.as_deref(),
                finalize,
            )
            .map_err(JsValue::from)
    }

    /// Verify a PSBT signed externally by a hardware wallet.
    #[wasm_bindgen(js_name = verifyExternalSignedPsbt)]
    pub fn verify_external_signed_psbt(
        &self,
        original_psbt_base64: &str,
        signed_psbt_base64: &str,
        required_input_indices: JsValue,
        finalize: bool,
    ) -> Result<String, JsValue> {
        self.check_vitality()?;

        let indices: Option<Vec<usize>> =
            if required_input_indices.is_null() || required_input_indices.is_undefined() {
                None
            } else {
                match serde_wasm_bindgen::from_value(required_input_indices) {
                    Ok(val) => Some(val),
                    Err(e) => {
                        return Err(JsValue::from_str(&format!(
                            "Invalid required_input_indices: {e}"
                        )))
                    }
                }
            };

        match self.inner.try_borrow() {
            Ok(inner) => inner
                .verify_external_signed_psbt(
                    original_psbt_base64,
                    signed_psbt_base64,
                    indices.as_deref(),
                    finalize,
                )
                .map_err(JsValue::from),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (verify_external_signed_psbt): {e}"
            ))),
        }
    }

    /// Analyzes a PSBT for Ordinal Shield protection.
    /// Returns a JSON string containing the `AnalysisResult`.
    #[wasm_bindgen(js_name = analyzePsbt)]
    pub fn analyze_psbt(&self, psbt_base64: &str) -> Result<String, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => inner.analyze_psbt(psbt_base64).map_err(JsValue::from),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (analyze_psbt): {e}"
            ))),
        }
    }

    /// Audits a PSBT under the warn-only Ordinal Shield policy.
    /// Returns `Ok(())` when analysis succeeds, or an `Error` for malformed/unanalyzable payloads.
    #[wasm_bindgen(js_name = auditPsbt)]
    pub fn audit_psbt(&self, psbt_base64: &str, options: JsValue) -> Result<(), JsValue> {
        self.check_vitality()?;

        let sign_opts: Option<zinc_core::builder::SignOptions> =
            if options.is_null() || options.is_undefined() {
                None
            } else {
                match serde_wasm_bindgen::from_value(options) {
                    Ok(opts) => Some(opts),
                    Err(e) => return Err(JsValue::from_str(&format!("Invalid options: {e}"))),
                }
            };

        use base64::Engine;
        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|e| JsValue::from_str(&format!("Invalid base64: {e}")))?;

        let psbt = bitcoin::psbt::Psbt::deserialize(&psbt_bytes)
            .map_err(|e| JsValue::from_str(&format!("Invalid PSBT: {e}")))?;

        let inner = self
            .inner
            .try_borrow()
            .map_err(|e| JsValue::from_str(&format!("Wallet busy (audit_psbt): {e}")))?;

        // 1. Build known_inscriptions map
        let mut known_inscriptions: std::collections::HashMap<
            (bitcoin::Txid, u32),
            Vec<(String, u64)>,
        > = std::collections::HashMap::with_capacity(inner.inscriptions().len());
        for ins in inner.inscriptions() {
            known_inscriptions
                .entry((ins.satpoint.outpoint.txid, ins.satpoint.outpoint.vout))
                .or_default()
                .push((ins.id.clone(), ins.satpoint.offset));
        }

        // 2. Perform Audit
        //
        // NOTE: this is the warn-only pre-popup gate — it only decides whether
        // the PSBT is analyzable at all, so the wallet's `ordinals_verified`
        // state cannot change its Ok/Err outcome. The verification state is
        // surfaced to the approval UI through `analyzePsbt`, whose
        // `AnalysisResult.assets_verified` distinguishes "verified clean" from
        // "nothing known". Do not treat an Ok here as a clean bill of health.
        let allowed_inputs = sign_opts.as_ref().and_then(|o| o.sign_inputs.as_deref());

        zinc_core::ordinals::shield::audit_psbt(
            &psbt,
            &known_inscriptions,
            allowed_inputs,
            inner.network(),
        )
        .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Sign a message using the private key corresponding to the address.
    /// Exact BIP-322 request JSON; no PSBT or secret crosses this boundary.
    pub fn sign_message_proof(&self, request_json: &str) -> Result<String, JsValue> {
        self.check_vitality()?;
        if request_json.len() > 32_768 {
            return Err(JsValue::from_str("message.invalid_request"));
        }
        let request: zinc_core::message_signing::Bip322MessageRequestV1 =
            serde_json::from_str(request_json)
                .map_err(|_| JsValue::from_str("message.invalid_request"))?;
        let inner = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy (sign_message_proof)"))?;
        match &request {
            zinc_core::message_signing::Bip322MessageRequestV1::Simple(request) => {
                inner.sign_message_simple(request)
            }
            zinc_core::message_signing::Bip322MessageRequestV1::Full(request) => {
                inner.sign_message_full(request)
            }
        }
        .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Prepare explicit disclosure facts without holding a wallet or wrapper
    /// borrow across backend work. No secret material enters the future.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = prepareMessageFundsProof)]
    pub fn prepare_message_funds_proof(
        &self,
        request_json: &str,
        esplora_url: String,
    ) -> Result<js_sys::Promise, JsValue> {
        self.message_funds_future(request_json, esplora_url, false)
    }

    /// Repeat the fresh UTXO observation after consent and before signing.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = signMessageFundsProof)]
    pub fn sign_message_funds_proof(
        &self,
        request_json: &str,
        esplora_url: String,
    ) -> Result<js_sys::Promise, JsValue> {
        self.message_funds_future(request_json, esplora_url, true)
    }

    #[cfg(target_arch = "wasm32")]
    fn message_funds_future(
        &self,
        request_json: &str,
        esplora_url: String,
        sign: bool,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        if request_json.len() > 32_768 {
            return Err(JsValue::from_str("message.invalid_request"));
        }
        let request: zinc_core::message_signing::full::FullMessageRequestV1 =
            serde_json::from_str(request_json)
                .map_err(|_| JsValue::from_str("message.invalid_request"))?;
        let capture = self
            .inner
            .try_borrow()
            .map_err(|_| JsValue::from_str("Wallet busy (message_funds_proof)"))?
            .capture_message_funds(&request)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let inner = self.inner.clone();
        let reads = self.sync_reads.clone();
        Ok(wasm_bindgen_futures::future_to_promise(async move {
            // A lock may occur before this future is first polled. Check that
            // capture too, before registering a new cancellable read operation.
            let current = {
                let wallet = inner
                    .try_borrow()
                    .map_err(|_| JsValue::from_str("Wallet busy (message_funds_proof)"))?;
                capture.is_current(&wallet)
            };
            if !current {
                return Err(JsValue::from_str("message.funds_spent_or_stale"));
            }
            let resolved = reads
                .run(capture.resolve(&esplora_url))
                .await
                .map_err(|_| JsValue::from_str("message.funds_spent_or_stale"))?
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            let wallet = inner
                .try_borrow()
                .map_err(|_| JsValue::from_str("Wallet busy (message_funds_proof)"))?;
            if sign {
                wallet
                    .sign_message_funds_observed(&request, resolved, &esplora_url)
                    .map(JsValue::from)
                    .map_err(|e| JsValue::from_str(&e.to_string()))
            } else {
                wallet
                    .validate_message_funds_observed(&request, &resolved, &esplora_url)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
                serde_json::to_string(resolved.observation())
                    .map(JsValue::from)
                    .map_err(|_| JsValue::from_str("message.invalid_proof"))
            }
        }))
    }

    /// Sign a legacy recoverable ECDSA message.
    /// Returns signature string (base64).
    pub fn sign_message(&self, address: &str, message: &str) -> Result<String, JsValue> {
        self.check_vitality()?;
        match self.inner.try_borrow() {
            Ok(inner) => inner
                .sign_message(address, message)
                .map_err(|e| JsValue::from_str(&e)),
            Err(e) => Err(JsValue::from_str(&format!(
                "Wallet busy (sign_message): {e}"
            ))),
        }
    }

    /// Broadcast a signed PSBT to the network.
    /// Returns the transaction ID (txid) as a hex string.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = broadcast)]
    pub fn broadcast(
        &self,
        signed_psbt_base64: String,
        esplora_url: String,
    ) -> Result<js_sys::Promise, JsValue> {
        self.check_vitality()?;
        use zinc_core::builder::configured_esplora_client;

        Ok(wasm_bindgen_futures::future_to_promise(async move {
            // Decode PSBT - no borrow needed
            use base64::Engine;
            let psbt_bytes = base64::engine::general_purpose::STANDARD
                .decode(&signed_psbt_base64)
                .map_err(|e| JsValue::from_str(&format!("Invalid base64: {e}")))?;

            let psbt = bitcoin::psbt::Psbt::deserialize(&psbt_bytes)
                .map_err(|e| JsValue::from_str(&format!("Invalid PSBT: {e}")))?;

            // Extract the finalized transaction
            let tx = psbt
                .extract_tx()
                .map_err(|e| JsValue::from_str(&format!("Failed to extract tx: {e}")))?;

            // Broadcast via Esplora (no RefCell borrow needed)
            let client = configured_esplora_client(&esplora_url).map_err(|e| {
                backend_failure_to_js(&BackendFailureV1::from_esplora(
                    &e,
                    BackendOperationV1::Connect,
                ))
            })?;

            zinc_core::builder::broadcast_esplora_transaction(&client, &tx)
                .await
                .map(|txid| JsValue::from(txid.to_string()))
                .map_err(|failure| backend_failure_to_js(&failure))
        }))
    }
}

// Integration tests under src/tests/.

#[cfg(all(test, not(target_arch = "wasm32")))]
mod sync_latch_guard_tests {
    use super::*;
    use std::{
        future::Future,
        task::{Context, Poll},
    };
    fn wallet() -> Rc<RefCell<ZincWallet>> {
        Rc::new(RefCell::new(
            WalletBuilder::from_seed(
                Network::Regtest,
                zinc_core::builder::Seed64::from_array([0; 64]),
            )
            .build()
            .unwrap(),
        ))
    }
    #[test]
    fn cancelled_read_releases_current_latch_without_waiting_for_stale_timeout() {
        let wallet = wallet();
        assert!(wallet.borrow_mut().try_begin_sync(0.0));
        let guard = SyncLatchGuard {
            generation: wallet.borrow().account_generation(),
            inner: wallet.clone(),
        };
        let owner = sync_read_cancellation::SyncReadCancellation::default();
        let read = owner.run(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        futures_util::pin_mut!(read);
        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        assert!(read.as_mut().poll(&mut cx).is_pending());
        owner.cancel();
        assert!(matches!(read.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
        assert!(wallet.borrow_mut().try_begin_sync(1.0));
    }
    #[test]
    fn old_completion_cannot_release_a_replacement_generation_latch() {
        let wallet = wallet();
        assert!(wallet.borrow_mut().try_begin_sync(0.0));
        let guard = SyncLatchGuard {
            generation: wallet.borrow().account_generation(),
            inner: wallet.clone(),
        };
        wallet.borrow_mut().retire_inflight_sync();
        assert!(wallet.borrow_mut().try_begin_sync(1.0));
        drop(guard);
        assert!(!wallet.borrow_mut().try_begin_sync(2.0));
    }
}

#[cfg(test)]
mod secret_lifetime_wasm_tests {
    use super::*;
    use zeroize::ZeroizeOnDrop;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn wasm_secret_owners_zeroize_automatically() {
        assert_zeroize_on_drop::<DecryptResponse>();
        assert_zeroize_on_drop::<WalletMaterial>();
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(target_arch = "wasm32"))]
    pub mod discovery_scan;
    #[cfg(target_arch = "wasm32")]
    pub mod external_batch_wasm_tests;
    #[cfg(target_arch = "wasm32")]
    pub mod rune_display_wasm;
    pub mod wasm_wallet_state;
}
