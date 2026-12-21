//! Chain/Esplora and Ordinals synchronization, broadcast, and sleepers.

use super::{ScanPolicy, SyncRequestType, ZincSyncRequest, ZincWallet, LOG_TARGET_BUILDER};
#[cfg(feature = "network")]
use crate::backend_error::{
    is_ambiguous_esplora_broadcast, is_duplicate_esplora_broadcast, BackendFailureV1,
    BackendOperationV1,
};
use bdk_chain::spk_client::{FullScanRequest, SyncRequest};
use bdk_wallet::{KeychainKind, Wallet};
#[cfg(feature = "network")]
use bitcoin::psbt::Psbt;
#[cfg(feature = "network")]
use bitcoin::Transaction;

#[cfg(feature = "network")]
fn serialize_backend_failure(failure: &BackendFailureV1) -> String {
    serde_json::to_string(failure).unwrap_or_else(|_| {
        "{\"version\":1,\"dependency\":\"esplora\",\"operation\":\"sync\",\"category\":\"unknown\"}".to_string()
    })
}

#[cfg(feature = "network")]
fn serialize_ord_error(error: crate::ordinals::OrdError) -> String {
    match error {
        crate::ordinals::OrdError::Backend(failure) => serialize_backend_failure(&failure),
        other => other.to_string(),
    }
}

/// Broadcast one exact transaction and reconcile only outcomes that may have
/// occurred after the upstream accepted it. No second broadcast is performed.
#[cfg(feature = "network")]
#[doc(hidden)]
pub async fn broadcast_esplora_transaction<S: esplora_client::Sleeper>(
    client: &esplora_client::AsyncClient<S>,
    tx: &Transaction,
) -> Result<bitcoin::Txid, BackendFailureV1> {
    let txid = tx.compute_txid();
    match client.broadcast(tx).await {
        Ok(()) => Ok(txid),
        Err(error) if is_duplicate_esplora_broadcast(&error) => Ok(txid),
        Err(error) if is_ambiguous_esplora_broadcast(&error) => match client.get_tx(&txid).await {
            Ok(Some(found)) if found.compute_txid() == txid => Ok(txid),
            _ => Err(BackendFailureV1::from_esplora_broadcast(&error)),
        },
        Err(error) => Err(BackendFailureV1::from_esplora_broadcast(&error)),
    }
}

/// Platform-safe current-time-in-seconds for BDK sync request start times.
///
/// `FullScanRequest::builder()` (the parameterless variant) calls
/// `std::time::UNIX_EPOCH.elapsed()` internally, which panics on
/// `wasm32-unknown-unknown` with "time not implemented on this platform".
/// This helper uses `web_time::SystemTime`, which delegates to `Date.now()`
/// on WASM and `std::time::SystemTime` on native targets.
pub(crate) fn wasm_now_secs() -> u64 {
    now_unix()
}

#[cfg(all(target_arch = "wasm32", feature = "network"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct WasmSleeper;

#[cfg(all(target_arch = "wasm32", feature = "network"))]
pub struct WasmSleep(gloo_timers::future::TimeoutFuture);

#[cfg(all(target_arch = "wasm32", feature = "network"))]
impl std::future::Future for WasmSleep {
    type Output = ();
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(cx)
    }
}

#[cfg(all(target_arch = "wasm32", feature = "network"))]
// SAFETY: WASM is single-threaded, so we can safely implement Send
#[allow(unsafe_code)]
unsafe impl Send for WasmSleep {}

#[cfg(all(target_arch = "wasm32", feature = "network"))]
impl esplora_client::Sleeper for WasmSleeper {
    fn before_request(
        url: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(crate::backend_pacing::before_request(url))
    }
    fn after_response(url: &str, status: u16, retry_after: Option<&str>) {
        crate::backend_pacing::after_response(url, status, retry_after);
    }
    type Sleep = WasmSleep;
    fn sleep(dur: std::time::Duration) -> Self::Sleep {
        WasmSleep(gloo_timers::future::TimeoutFuture::new(
            dur.as_millis() as u32
        ))
    }
}

#[cfg(all(target_arch = "wasm32", feature = "network"))]
pub type SyncSleeper = WasmSleeper;

/// Native async sleeper used by Esplora clients on non-WASM targets.
#[cfg(all(not(target_arch = "wasm32"), feature = "network"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioSleeper;

#[cfg(all(not(target_arch = "wasm32"), feature = "network"))]
impl esplora_client::Sleeper for TokioSleeper {
    fn before_request(
        url: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(crate::backend_pacing::before_request(url))
    }
    fn after_response(url: &str, status: u16, retry_after: Option<&str>) {
        crate::backend_pacing::after_response(url, status, retry_after);
    }
    type Sleep = tokio::time::Sleep;
    fn sleep(dur: std::time::Duration) -> Self::Sleep {
        tokio::time::sleep(dur)
    }
}

/// Platform-specific async sleeper used for sync calls.
#[cfg(all(not(target_arch = "wasm32"), feature = "network"))]
pub type SyncSleeper = TokioSleeper;

/// Zinc owns operation-level retries and provider failover. Keep the Esplora
/// client itself single-attempt so one logical attempt cannot silently expand
/// into the crate default of seven HTTP requests.
#[cfg(feature = "network")]
const ESPLORA_INTERNAL_MAX_RETRIES: usize = 0;
#[cfg(feature = "network")]
const ESPLORA_REQUEST_TIMEOUT_SECS: u64 = 20;

#[cfg(feature = "network")]
#[doc(hidden)]
pub fn configured_esplora_client(
    esplora_url: &str,
) -> Result<esplora_client::AsyncClient<SyncSleeper>, esplora_client::Error> {
    esplora_client::Builder::new(esplora_url.trim_end_matches('/'))
        // A completed wallet refresh must consult the backend even when a
        // browser cached an empty history moments earlier. Revalidation keeps
        // conditional HTTP responses available without accepting fresh cached
        // chain state as a new synchronization result.
        .header("Cache-Control", "no-cache")
        .max_retries(ESPLORA_INTERNAL_MAX_RETRIES)
        .timeout(ESPLORA_REQUEST_TIMEOUT_SECS)
        .build_async_with_sleeper::<SyncSleeper>()
}

/// Return the current UNIX epoch seconds for the active target.
pub fn now_unix() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl ZincWallet {
    /// Check whether the configured Esplora endpoint is reachable.
    #[cfg(feature = "network")]
    pub async fn check_connection(esplora_url: &str) -> bool {
        let client = configured_esplora_client(esplora_url);

        match client {
            Ok(c) => c.get_height().await.is_ok(),
            Err(_) => false,
        }
    }

    /// Build sync requests for taproot/payment wallets.
    pub fn prepare_requests(&self, force_full: bool) -> ZincSyncRequest {
        let now = wasm_now_secs();
        // Full (gap-limit) scan only when we must: the first-ever sync (no chain tip yet) or an
        // explicit rescan. Otherwise an incremental sync over already-revealed spks — far fewer
        // requests, so routine syncs and the post-unlock refresh land quickly. Newly-revealed
        // receive addresses are included automatically (they're part of the revealed set); funds on
        // addresses past the revealed frontier are picked up by a forced rescan.
        let full = force_full || self.needs_full_scan();
        let policy = self.scan_policy;
        // Index-mode descriptors already have exactly one child per branch.
        let primary_only =
            full && !force_full && self.primary_address_scope && self.fixed_index().is_none();

        let build = |w: &Wallet| -> SyncRequestType {
            if let Some(index) = &self.watch_index {
                let script = index
                    .all_spks()
                    .values()
                    .next()
                    .expect("single watch script")
                    .clone();
                if full {
                    SyncRequestType::Full(
                        FullScanRequest::builder_at(now)
                            .chain_tip(w.latest_checkpoint())
                            .spks_for_keychain(KeychainKind::External, [(0, script)])
                            .build(),
                    )
                } else {
                    SyncRequestType::Incremental(self.flexible_sync_request(w, now))
                }
            } else if primary_only {
                SyncRequestType::Full(Self::primary_scope_full_scan_request(w, now))
            } else if full {
                SyncRequestType::Full(Self::flexible_full_scan_request(w, policy, now))
            } else {
                SyncRequestType::Incremental(self.flexible_sync_request(w, now))
            }
        };

        let vault = build(&self.vault_wallet);
        let payment = self.payment_wallet.as_ref().map(build);

        ZincSyncRequest {
            taproot: vault,
            payment,
            active_scripts: self
                .current_state
                .as_ref()
                .map(|state| state.active_scripts().clone())
                .unwrap_or_default(),
        }
    }

    /// Restrict initial full scans to child zero of each branch plus revealed
    /// children. Only for profiles that never rotate addresses: Zinc-created
    /// seeds and named single-address providers. Explicit rescans stay full.
    pub fn set_primary_address_scope(&mut self, enabled: bool) {
        #[cfg(feature = "network")]
        if self.primary_address_scope != enabled {
            self.idle_refresh.clear();
        }
        self.primary_address_scope = enabled;
    }

    /// Request that the next `prepare_requests` performs a full gap-limit scan (it then reverts to
    /// incremental). Use for an explicit "rescan" to discover funds beyond the revealed frontier.
    pub fn request_full_rescan(&mut self) {
        #[cfg(feature = "network")]
        self.idle_refresh.clear();
        self.force_next_full = true;
    }

    /// Retire every in-flight read generation without changing wallet identity
    /// or descriptors. Legacy WASM fetches cannot always be physically aborted;
    /// their apply step observes this generation change and fails stale instead.
    pub fn retire_inflight_sync(&mut self) {
        self.account_generation = self.account_generation.wrapping_add(1);
        self.is_syncing = false;
        self.sync_latch_started_at_ms = 0.0;
    }

    /// Apply taproot/payment updates and return merged event strings.
    pub fn apply_sync(
        &mut self,
        vault_update: impl Into<bdk_wallet::Update>,
        payment_update: Option<impl Into<bdk_wallet::Update>>,
    ) -> Result<Vec<String>, String> {
        let vault_update = vault_update.into();
        let payment_update = payment_update.map(Into::into);

        if self.payment_wallet.is_some() && payment_update.is_none() {
            // An incomplete dual-wallet sync cannot establish a coherent spend
            // view. Retire the previous verified snapshot even though no update
            // is applied.
            self.chain_state_generation = self.chain_state_generation.wrapping_add(1);
            self.chain_observed_at_unix = None;
            self.invalidate_asset_state();
            return Err("Payment wallet update is required for a coherent sync".to_string());
        }

        // A construction snapshot only becomes stale when the best-chain tip or an
        // owned output actually changes. Esplora may return a valid but identical
        // update on every poll; treating that as a new generation needlessly retires
        // verified Ordinals state and every transaction prepared from it.
        let construction_state = |owner: &Self, wallet: &Wallet| {
            let tip = wallet.latest_checkpoint().block_id();
            let mut outputs: Vec<_> = owner.role_unspent(wallet).collect();
            outputs.sort_by_key(|output| output.outpoint);
            (tip, outputs)
        };
        let vault_before = construction_state(self, &self.vault_wallet);
        let payment_before = self
            .payment_wallet
            .as_ref()
            .map(|w| construction_state(self, w));
        let balance_before = self.get_raw_balance();
        let history_before = self.get_transaction_page(20, None).ok();

        // `Wallet::apply_update` can only fail while connecting its chain update;
        // preflight both chains on clones before mutating either wallet. This makes
        // the two-keychain apply boundary atomic without cloning signer state.
        let preflight = |wallet: &Wallet, update: &bdk_wallet::Update| -> Result<(), String> {
            if let Some(chain_update) = update.chain.clone() {
                wallet
                    .local_chain()
                    .clone()
                    .apply_update(chain_update)
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        };
        if self.watch_index.is_some() {
            self.check_watch_spends(&vault_update)?;
        } else {
            preflight(&self.vault_wallet, &vault_update)?;
        }
        if let (Some(wallet), Some(update)) = (&self.payment_wallet, &payment_update) {
            preflight(wallet, update)?;
        }

        let mut all_events = Vec::new();

        // 1. Apply Vault Update
        let vault_events = match self.vault_wallet.apply_update_events(vault_update) {
            Ok(events) => events,
            Err(error) => {
                self.chain_state_generation = self.chain_state_generation.wrapping_add(1);
                self.wallet_data_generation = self.wallet_data_generation.wrapping_add(1);
                self.chain_observed_at_unix = None;
                self.invalidate_asset_state();
                return Err(error.to_string());
            }
        };

        self.rebuild_watch_index();
        for event in vault_events {
            all_events.push(format!("taproot:{event:?}"));
        }

        // 2. Apply Payment Update
        match (&mut self.payment_wallet, payment_update) {
            (Some(w), Some(u)) => {
                let payment_events = match w.apply_update_events(u) {
                    Ok(events) => events,
                    Err(error) => {
                        self.chain_state_generation = self.chain_state_generation.wrapping_add(1);
                        self.wallet_data_generation = self.wallet_data_generation.wrapping_add(1);
                        self.chain_observed_at_unix = None;
                        self.invalidate_asset_state();
                        return Err(error.to_string());
                    }
                };
                for event in payment_events {
                    all_events.push(format!("payment:{event:?}"));
                }
            }
            (Some(_), None) => unreachable!("coherent payment update checked before mutation"),
            (None, _) => {}
        }

        let vault_after = construction_state(self, &self.vault_wallet);
        let payment_after = self
            .payment_wallet
            .as_ref()
            .map(|w| construction_state(self, w));
        let balance_after = self.get_raw_balance();
        let history_after = self.get_transaction_page(20, None).ok();
        let vault_confirmation_view_changed = vault_before.0 != vault_after.0
            && (!vault_before.1.is_empty() || !vault_after.1.is_empty());
        let payment_confirmation_view_changed = match (&payment_before, &payment_after) {
            (Some(before), Some(after)) => {
                before.0 != after.0 && (!before.1.is_empty() || !after.1.is_empty())
            }
            _ => false,
        };
        if vault_confirmation_view_changed
            || payment_confirmation_view_changed
            || vault_before.1 != vault_after.1
            || payment_before.as_ref().map(|state| &state.1)
                != payment_after.as_ref().map(|state| &state.1)
            || balance_before != balance_after
            || history_before != history_after
        {
            self.wallet_data_generation = self.wallet_data_generation.wrapping_add(1);
        }
        if vault_before != vault_after || payment_before != payment_after {
            // Chain data and asset classifications form one coherent snapshot.
            // Only a material spend-state change retires that snapshot.
            self.chain_state_generation = self.chain_state_generation.wrapping_add(1);
            self.invalidate_asset_state();
        }
        self.chain_observed_at_unix = Some(wasm_now_secs());

        Ok(all_events)
    }

    /// Rebuild wallet state from current public descriptors, clearing cached sync state.
    pub fn reset_sync_state(&mut self) -> Result<(), String> {
        self.current_state = None;
        #[cfg(feature = "network")]
        {
            self.activity_pager = None;
        }
        self.activity_first_page = None;
        self.activity_pages.clear();
        self.activity_serial = self.activity_serial.wrapping_add(1);
        zinc_log_info!(
            target: LOG_TARGET_BUILDER,
            "resetting wallet sync state (chain mismatch recovery)"
        );

        // 1. Reset Vault Wallet
        let vault_desc = self
            .vault_wallet
            .public_descriptor(KeychainKind::External)
            .to_string();
        let network = self.vault_wallet.network();
        self.vault_wallet = if self.signer.is_watch_address() {
            Wallet::create_single(vault_desc)
                .network(network)
                .create_wallet_no_persist()
                .map_err(|e| format!("Failed to reset taproot wallet: {e}"))?
        } else {
            let vault_change_desc = self
                .vault_wallet
                .public_descriptor(KeychainKind::Internal)
                .to_string();
            Wallet::create(vault_desc, vault_change_desc)
                .network(network)
                .create_wallet_no_persist()
                .map_err(|e| format!("Failed to reset taproot wallet: {e}"))?
        };
        self.rebuild_watch_index();
        self.loaded_vault_changeset = bdk_wallet::ChangeSet::default();

        // 2. Reset Payment Wallet (if exists)
        if let Some(w) = &self.payment_wallet {
            let pay_desc = w.public_descriptor(KeychainKind::External).to_string();
            let pay_change_desc = w.public_descriptor(KeychainKind::Internal).to_string();

            self.payment_wallet = Some(
                Wallet::create(pay_desc, pay_change_desc)
                    .network(network)
                    .create_wallet_no_persist()
                    .map_err(|e| format!("Failed to reset payment wallet: {e}"))?,
            );
            self.loaded_payment_changeset = Some(bdk_wallet::ChangeSet::default());
        }

        // 3. Increment account generation to invalidate any in-flight syncs
        self.account_generation = self.account_generation.wrapping_add(1);
        self.chain_state_generation = self.chain_state_generation.wrapping_add(1);
        self.wallet_data_generation = self.wallet_data_generation.wrapping_add(1);
        self.chain_observed_at_unix = None;
        self.invalidate_asset_state();
        // In-flight syncs of the old generation bail on the generation check without clearing
        // the latch, so release it here or the new account could never sync.
        self.is_syncing = false;
        // The rebuilt wallets start with nothing revealed; restore the primary-receive
        // invariant so incremental syncs keep covering the selected receive index.
        self.ensure_primary_spks_revealed();

        Ok(())
    }

    /// Refresh current UTXOs against Esplora; Activity is fetched separately.
    #[cfg(feature = "network")]
    pub async fn sync(&mut self, esplora_url: &str) -> Result<Vec<String>, String> {
        let client = configured_esplora_client(esplora_url).map_err(|error| {
            serialize_backend_failure(&BackendFailureV1::from_esplora(
                &error,
                BackendOperationV1::Connect,
            ))
        })?;

        let requests = self.prepare_esplora_requests(self.force_next_full);
        self.force_next_full = false;
        let stop_gap = self.scan_policy.account_gap_limit as usize;
        let parallel_requests = 5;

        // 1. Sync Vault
        let vault_update = crate::current_state::fetch_esplora_with_known_activity(
            &client,
            requests.taproot,
            &requests.active_scripts,
            stop_gap,
            parallel_requests,
        )
        .await
        .map_err(|error| serialize_backend_failure(&error.backend_failure()))?;

        // 2. Sync Payment (if exists)
        let payment_update = if let Some(req) = requests.payment {
            Some(
                crate::current_state::fetch_esplora_with_known_activity(
                    &client,
                    req,
                    &requests.active_scripts,
                    stop_gap,
                    parallel_requests,
                )
                .await
                .map_err(|error| serialize_backend_failure(&error.backend_failure()))?,
            )
        } else {
            None
        };

        self.apply_current_state(vault_update, payment_update)
    }

    /// Collect the wallet's main receive addresses for ordinals sync.
    ///
    /// Strict scan policy intentionally limits this to index `0` receive paths:
    /// taproot external/0 and (when dual) payment external/0.
    /// Collect the wallet's main receive addresses for ordinals sync.
    ///
    /// The scan policy determines how many addresses are checked:
    /// - `address_scan_depth`: Ensuring at least N addresses are scanned.
    /// - Discovered active addresses from incremental sync.
    pub fn collect_active_addresses(&self) -> Vec<String> {
        if let Some(address) = self.watched_address() {
            return vec![address.to_string()];
        }

        let mut addresses = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let mut collect_from_wallet = |wallet: &Wallet| {
            // 1. Always include up to address_scan_depth
            for i in 0..self.scan_policy.address_scan_depth {
                let addr = wallet
                    .peek_address(KeychainKind::External, i)
                    .address
                    .to_string();
                if seen.insert(addr.clone()) {
                    addresses.push(addr);
                }
            }

            // 2. CRITICAL for ordinal safety: include every address that currently holds a UTXO
            // (these are USED addresses, which list_unused_addresses omits). Multi-address HD wallets
            // like Sparrow hold inscriptions across many used addresses; without this the ordinals scan
            // never sees them, inscribed_utxos stays empty for those outpoints, and a normal send would
            // happily select an inscription UTXO. Covers both external and internal keychains.
            for u in self.current_unspent(wallet) {
                let addr = wallet
                    .peek_address(u.keychain, u.derivation_index)
                    .address
                    .to_string();
                if seen.insert(addr.clone()) {
                    addresses.push(addr);
                }
            }

            // 3. Include revealed-but-unused addresses too (gap addresses), for completeness.
            for info in wallet.list_unused_addresses(KeychainKind::External) {
                let addr = info.address.to_string();
                if seen.insert(addr.clone()) {
                    addresses.push(addr);
                }
            }
        };

        collect_from_wallet(&self.vault_wallet);
        if let Some(w) = &self.payment_wallet {
            collect_from_wallet(w);
        }

        addresses
    }

    /// Addresses that currently hold a UTXO (across vault + payment keychains). Inscriptions and runes
    /// are UTXO-bound, so this is the complete, minimal set the ordinals sync needs — it skips the
    /// empty gap/unused addresses `collect_active_addresses` includes (each costs an ord round-trip
    /// but can never hold an asset). This is what makes "digital artifacts" populate quickly.
    pub fn collect_utxo_addresses(&self) -> Vec<String> {
        if let Some(address) = self.watched_address() {
            return vec![address.to_string()];
        }

        let mut addresses = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let mut collect_from_wallet = |wallet: &Wallet| {
            for u in self.current_unspent(wallet) {
                let addr = wallet
                    .peek_address(u.keychain, u.derivation_index)
                    .address
                    .to_string();
                if seen.insert(addr.clone()) {
                    addresses.push(addr);
                }
            }
        };

        collect_from_wallet(&self.vault_wallet);
        if let Some(w) = &self.payment_wallet {
            collect_from_wallet(w);
        }

        addresses
    }

    /// All wallet outpoints ("txid:vout") across vault + payment keychains, from the BDK UTXO set,
    /// each paired with its confirmation height (`None` while unconfirmed).
    /// These are the only outputs that can hold our inscriptions/runes, so the ordinals sync can
    /// bulk-query exactly these via `POST /outputs` — one request instead of per-address/per-output.
    /// Callers must restrict the ord query to outpoints confirmed at heights ord has indexed:
    /// ord 404s the whole bulk request when ANY requested outpoint is unknown to it.
    pub fn collect_utxo_outpoints(&self) -> Vec<(String, Option<u32>)> {
        self.collect_utxo_snapshots()
            .into_iter()
            .map(|(outpoint, confirmation_height, _)| (outpoint, confirmation_height))
            .collect()
    }

    /// Wallet-owned UTXO outpoints paired with confirmation height and the
    /// trusted BDK value used to validate ord sat-range responses.
    pub fn collect_utxo_snapshots(&self) -> Vec<(String, Option<u32>, u64)> {
        let mut outpoints = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let mut collect_from_wallet = |wallet: &Wallet| {
            for u in self.current_unspent(wallet) {
                let op = u.outpoint.to_string();
                if seen.insert(op.clone()) {
                    // Ord only indexes confirmed outputs, so callers need each outpoint's
                    // confirmation height to know whether ord can be expected to know it.
                    let confirmation_height = match &u.chain_position {
                        bdk_chain::ChainPosition::Confirmed { anchor, .. } => {
                            Some(anchor.block_id.height)
                        }
                        bdk_chain::ChainPosition::Unconfirmed { .. } => None,
                    };
                    outpoints.push((op, confirmation_height, u.txout.value.to_sat()));
                }
            }
        };

        collect_from_wallet(&self.vault_wallet);
        if let Some(w) = &self.payment_wallet {
            collect_from_wallet(w);
        }

        outpoints
    }

    /// Update the wallet's internal inscription state.
    /// Call this AFTER fetching inscriptions successfully.
    pub fn apply_verified_ordinals_update(
        &mut self,
        inscriptions: Vec<crate::ordinals::types::Inscription>,
        protected_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        rune_balances: Vec<crate::ordinals::types::RuneBalance>,
        classified_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        expected_chain_generation: u64,
    ) -> Result<usize, String> {
        self.apply_verified_ordinals_update_with_rare_sats(
            inscriptions,
            protected_outpoints,
            rune_balances,
            std::collections::HashMap::new(),
            classified_outpoints,
            expected_chain_generation,
        )
    }

    /// Atomically apply verified inscriptions, runes, and rare-sat protection
    /// for the exact chain generation that produced the classification.
    pub fn apply_verified_ordinals_update_with_rare_sats(
        &mut self,
        inscriptions: Vec<crate::ordinals::types::Inscription>,
        protected_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        rune_balances: Vec<crate::ordinals::types::RuneBalance>,
        rare_sat_outpoints: std::collections::HashMap<
            bitcoin::OutPoint,
            crate::ordinals::types::RareSatSummary,
        >,
        classified_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        expected_chain_generation: u64,
    ) -> Result<usize, String> {
        // Preserve the legacy two-step API's rune state. Existing callers may
        // still publish per-outpoint rune holdings in a subsequent call.
        let outpoint_runes = self.outpoint_runes.clone();
        let rune_infos = self.rune_info_cache.clone();
        self.apply_complete_verified_ordinals_update_with_rare_sats(
            inscriptions,
            protected_outpoints,
            rune_balances,
            rare_sat_outpoints,
            outpoint_runes,
            rune_infos,
            classified_outpoints,
            expected_chain_generation,
        )
    }

    /// Atomically apply the complete verified Ordinals publication state.
    ///
    /// Hosts that resolve outpoint rune holdings separately must still join
    /// them here so [`Self::asset_data_generation`] advances only after the
    /// complete coherent asset snapshot has landed.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_complete_verified_ordinals_update_with_rare_sats(
        &mut self,
        inscriptions: Vec<crate::ordinals::types::Inscription>,
        mut protected_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        mut rune_balances: Vec<crate::ordinals::types::RuneBalance>,
        rare_sat_outpoints: std::collections::HashMap<
            bitcoin::OutPoint,
            crate::ordinals::types::RareSatSummary,
        >,
        outpoint_runes: std::collections::HashMap<bitcoin::OutPoint, Vec<(String, u128)>>,
        rune_infos: std::collections::HashMap<String, crate::ordinals::types::RuneInfo>,
        classified_outpoints: std::collections::HashSet<bitcoin::OutPoint>,
        expected_chain_generation: u64,
    ) -> Result<usize, String> {
        if expected_chain_generation != self.chain_state_generation {
            return Err(format!(
                "Stale ordinals update: expected chain generation {expected_chain_generation}, current generation is {}",
                self.chain_state_generation
            ));
        }
        if !inscriptions
            .iter()
            .all(|item| self.inscription_is_current(item))
        {
            return Err("Inscription does not match current wallet output".into());
        }
        zinc_log_info!(
            target: LOG_TARGET_BUILDER,
            "applying ordinals update: {} inscriptions received",
            inscriptions.len()
        );
        for inscription in &inscriptions {
            zinc_log_debug!(
                target: LOG_TARGET_BUILDER,
                "inscribed outpoint updated: {}",
                inscription.satpoint.outpoint
            );
        }

        // Ord cannot classify unconfirmed outputs (or confirmed outputs above its tip).
        // Treat every current wallet outpoint absent from the verified response as
        // protected until a later sync classifies it. This preserves the core safety
        // invariant without letting one unindexable output unlock the rest of the wallet.
        for (outpoint, _) in self.collect_utxo_outpoints() {
            if let Ok(outpoint) = outpoint.parse::<bitcoin::OutPoint>() {
                if !classified_outpoints.contains(&outpoint) {
                    protected_outpoints.insert(outpoint);
                }
            }
        }

        for balance in &mut rune_balances {
            if balance.id.is_none() {
                balance.id = rune_infos
                    .values()
                    .find(|info| info.spaced_rune == balance.rune)
                    .map(|info| info.id.clone());
            }
        }
        let mut rune_info_cache = self.rune_info_cache.clone();
        rune_info_cache.extend(rune_infos);
        let changed = self.inscribed_utxos != protected_outpoints
            || self.rare_sat_outpoints != rare_sat_outpoints
            || self.inscriptions != inscriptions
            || self.rune_balances != rune_balances
            || self.outpoint_runes != outpoint_runes
            || self.rune_info_cache != rune_info_cache
            || self.classified_outpoints != classified_outpoints
            || !self.ordinals_verified
            || !self.ordinals_metadata_complete
            || self.ordinals_verified_generation != Some(expected_chain_generation);

        self.inscribed_utxos = protected_outpoints;
        self.rare_sat_outpoints = rare_sat_outpoints;
        self.inscriptions = inscriptions;
        self.rune_balances = rune_balances;
        self.outpoint_runes = outpoint_runes;
        self.rune_info_cache = rune_info_cache;
        self.classified_outpoints = classified_outpoints;
        self.ordinals_verified = true;
        self.ordinals_metadata_complete = true;
        self.ordinals_verified_generation = Some(expected_chain_generation);
        self.ordinals_observed_at_unix = Some(wasm_now_secs());
        if changed {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }

        zinc_log_info!(
            target: LOG_TARGET_BUILDER,
            "total inscribed_utxos set size: {}",
            self.inscribed_utxos.len()
        );
        Ok(self.inscriptions.len())
    }

    /// Apply per-outpoint rune holdings and rune metadata from a verified ord
    /// sync. Also back-fills canonical rune IDs onto the aggregated balances.
    pub fn apply_outpoint_rune_holdings(
        &mut self,
        outpoint_runes: std::collections::HashMap<bitcoin::OutPoint, Vec<(String, u128)>>,
        rune_infos: std::collections::HashMap<String, crate::ordinals::types::RuneInfo>,
    ) {
        zinc_log_info!(
            target: LOG_TARGET_BUILDER,
            "applying rune holdings: {} outpoints, {} rune infos",
            outpoint_runes.len(),
            rune_infos.len()
        );
        let mut rune_balances = self.rune_balances.clone();
        for balance in &mut rune_balances {
            if balance.id.is_none() {
                balance.id = rune_infos
                    .values()
                    .find(|info| info.spaced_rune == balance.rune)
                    .map(|info| info.id.clone());
            }
        }
        // Merge rather than replace: infos for runes no longer held remain
        // useful for resolveRuneInfo lookups.
        let mut rune_info_cache = self.rune_info_cache.clone();
        rune_info_cache.extend(rune_infos);
        if self.rune_balances != rune_balances
            || self.outpoint_runes != outpoint_runes
            || self.rune_info_cache != rune_info_cache
        {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }
        self.rune_balances = rune_balances;
        self.outpoint_runes = outpoint_runes;
        self.rune_info_cache = rune_info_cache;
    }

    fn inscription_is_current(&self, item: &crate::ordinals::types::Inscription) -> bool {
        self.current_state.as_ref().is_none_or(|state| {
            state
                .outputs()
                .get(&item.satpoint.outpoint)
                .is_some_and(|output| {
                    let value = output.value.to_sat();
                    item.satpoint.offset < value && item.value.is_none_or(|v| v == value)
                })
        })
    }

    /// Apply cached inscription metadata from an untrusted caller boundary.
    ///
    /// This method updates metadata for UI rendering but intentionally does not
    /// mark the wallet's ordinals protection state as verified.
    pub fn apply_unverified_inscriptions_cache(
        &mut self,
        mut inscriptions: Vec<crate::ordinals::types::Inscription>,
    ) -> usize {
        // A delayed display-cache load cannot restore an already spent asset.
        if self.ordinals_verified
            && self.ordinals_metadata_complete
            && self.ordinals_verified_generation == Some(self.chain_state_generation)
        {
            return self.inscriptions.len();
        }
        inscriptions.retain(|item| self.inscription_is_current(item));
        zinc_log_info!(
            target: LOG_TARGET_BUILDER,
            "applying unverified inscription cache: {} inscriptions received",
            inscriptions.len()
        );

        let changed = !self.inscribed_utxos.is_empty()
            || !self.rare_sat_outpoints.is_empty()
            || self.inscriptions != inscriptions
            || !self.rune_balances.is_empty()
            || !self.outpoint_runes.is_empty()
            || self.ordinals_verified
            || !self.ordinals_metadata_complete
            || self.ordinals_verified_generation.is_some()
            || !self.classified_outpoints.is_empty();
        self.inscribed_utxos.clear();
        self.rare_sat_outpoints.clear();
        self.inscriptions = inscriptions;
        self.rune_balances.clear();
        self.outpoint_runes.clear();
        self.ordinals_verified = false;
        self.ordinals_metadata_complete = true;
        self.ordinals_verified_generation = None;
        self.ordinals_observed_at_unix = None;
        self.classified_outpoints.clear();
        if changed {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }

        self.inscriptions.len()
    }

    #[cfg(feature = "network")]
    fn verify_ord_indexer_is_current(
        &mut self,
        ord_height: u32,
        wallet_height: u32,
    ) -> Result<(), String> {
        if ord_height < wallet_height.saturating_sub(1) {
            self.mark_ordinals_unverified();
            return Err(format!(
                "Ord Indexer is lagging! Ord: {ord_height}, Wallet: {wallet_height}. Safety lock engaged."
            ));
        }
        Ok(())
    }

    /// Refresh only ordinals protection outpoints (no inscription metadata details).
    #[cfg(feature = "network")]
    pub async fn sync_ordinals_protection(&mut self, ord_url: &str) -> Result<usize, String> {
        self.invalidate_asset_state();
        let chain_generation = self.chain_state_generation;
        let client = crate::ordinals::OrdClient::new(ord_url.to_string());

        // 0. Fetch Ord Indexer Tip to check for lag
        let ord_height = client
            .get_indexing_height()
            .await
            .map_err(serialize_ord_error)?;

        // Get Wallet Tip (from Vault, which is always present)
        let wallet_height = self.vault_wallet.local_chain().tip().height();

        self.verify_ord_indexer_is_current(ord_height, wallet_height)?;

        let queryable_outpoints: Vec<String> = self
            .collect_utxo_outpoints()
            .into_iter()
            .filter_map(
                |(outpoint, confirmation_height)| match confirmation_height {
                    Some(height) if height <= ord_height => Some(outpoint),
                    _ => None,
                },
            )
            .collect();
        let classified_outpoints = queryable_outpoints
            .iter()
            .filter_map(|outpoint| outpoint.parse::<bitcoin::OutPoint>().ok())
            .collect();
        let resolved = client
            .resolve_assets_for_outpoints(&queryable_outpoints)
            .await
            .map_err(serialize_ord_error)?;

        let count = self.apply_complete_verified_ordinals_update_with_rare_sats(
            resolved.inscriptions,
            resolved.protected_outpoints,
            resolved.rune_balances,
            resolved.rare_sat_outpoints,
            resolved.outpoint_runes,
            resolved.rune_infos,
            classified_outpoints,
            chain_generation,
        )?;
        Ok(count)
    }

    /// Refresh inscription metadata used by UI and PSBT analysis.
    #[cfg(feature = "network")]
    pub async fn sync_ordinals_metadata(&mut self, ord_url: &str) -> Result<usize, String> {
        let previous_metadata_complete = self.ordinals_metadata_complete;
        let previous_inscriptions = self.inscriptions.clone();
        let previous_rune_balances = self.rune_balances.clone();
        let generation_before = self.asset_data_generation;
        self.ordinals_metadata_complete = false;
        let addresses = self.collect_active_addresses();
        let client = crate::ordinals::OrdClient::new(ord_url.to_string());

        let fetched = async {
            let ord_height = client
                .get_indexing_height()
                .await
                .map_err(serialize_ord_error)?;
            let wallet_height = self.vault_wallet.local_chain().tip().height();
            self.verify_ord_indexer_is_current(ord_height, wallet_height)?;
            let rune_balances = client
                .get_rune_balances_for_addresses(&addresses)
                .await
                .map_err(serialize_ord_error)?;

            let mut all_inscriptions = Vec::new();
            for addr_str in addresses {
                let snapshot = client
                    .get_address_asset_snapshot(&addr_str)
                    .await
                    .map_err(serialize_ord_error)?;

                for inscription_id in snapshot.inscription_ids {
                    let inscription = client
                        .get_inscription_details(&inscription_id)
                        .await
                        .map_err(serialize_ord_error)?;
                    all_inscriptions.push(inscription);
                }
            }
            if !all_inscriptions
                .iter()
                .all(|item| self.inscription_is_current(item))
            {
                return Err("Inscription does not match current wallet output".into());
            }
            Ok::<_, String>((all_inscriptions, rune_balances))
        }
        .await;

        let (all_inscriptions, rune_balances) = match fetched {
            Ok(values) => values,
            Err(error) => {
                if previous_metadata_complete && self.asset_data_generation == generation_before {
                    self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
                }
                return Err(error);
            }
        };
        let changed = !previous_metadata_complete
            || previous_inscriptions != all_inscriptions
            || previous_rune_balances != rune_balances;
        self.inscriptions = all_inscriptions;
        self.rune_balances = rune_balances;
        self.ordinals_metadata_complete = true;
        if changed && self.asset_data_generation == generation_before {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }

        Ok(self.inscriptions.len())
    }

    /// Sync Ordinals (Inscriptions) to build the Shield logic.
    /// This keeps the legacy behavior by running protection and metadata refresh.
    #[cfg(feature = "network")]
    pub async fn sync_ordinals(&mut self, ord_url: &str) -> Result<usize, String> {
        self.sync_ordinals_protection(ord_url).await?;
        self.sync_ordinals_metadata(ord_url).await
    }

    /// Broadcast a signed PSBT to the network.
    /// Returns the transaction ID (txid) as a hex string.
    #[cfg(feature = "network")]
    pub async fn broadcast(
        &mut self,
        signed_psbt_base64: &str,
        esplora_url: &str,
    ) -> Result<String, String> {
        use base64::Engine;

        // Decode PSBT from base64
        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(signed_psbt_base64)
            .map_err(|e| format!("Invalid base64: {e}"))?;

        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|e| format!("Invalid PSBT: {e}"))?;

        // Extract the finalized transaction
        let tx: Transaction = psbt
            .extract_tx()
            .map_err(|e| format!("Failed to extract tx: {e}"))?;

        // Broadcast via Esplora
        let client = configured_esplora_client(esplora_url).map_err(|error| {
            serialize_backend_failure(&BackendFailureV1::from_esplora(
                &error,
                BackendOperationV1::Connect,
            ))
        })?;

        broadcast_esplora_transaction(&client, &tx)
            .await
            .map(|txid| txid.to_string())
            .map_err(|failure| serialize_backend_failure(&failure))
    }

    /// Return recently revealed addresses for the given keychain.
    pub fn get_revealed_addresses(&self, keychain: KeychainKind) -> Vec<String> {
        if self.watch_index.is_some() {
            return (keychain == KeychainKind::External)
                .then(|| self.peek_taproot_address(0).to_string())
                .into_iter()
                .collect();
        }
        let wallet = match keychain {
            KeychainKind::External | KeychainKind::Internal => &self.vault_wallet,
        };
        wallet
            .list_unused_addresses(keychain)
            .map(|info| info.address.to_string())
            .collect()
    }

    pub(crate) fn flexible_full_scan_request(
        wallet: &Wallet,
        _policy: ScanPolicy,
        now: u64,
    ) -> FullScanRequest<KeychainKind> {
        // Proper BIP-32 gap-limit scan. `start_full_scan_at` pre-loads each keychain's UNBOUNDED spk
        // iterator (via `spks_from_indexer`), so `client.full_scan(req, stop_gap, ..)` walks addresses
        // until `stop_gap` consecutive unused — essential for multi-address HD wallets like Sparrow
        // (a fresh address per receive). We use the explicit `start_time` variant to avoid the
        // std-time panic on wasm32-unknown-unknown.
        //
        // Do NOT call `spks_for_keychain` here: it REPLACES the unbounded iterator with a finite list,
        // which previously (with address_scan_depth=1) capped the scan to address index 0 — so only
        // funds on the first address were ever discovered.
        wallet.start_full_scan_at(now).build()
    }

    /// Full scan of a non-rotating profile: child zero of every branch plus any
    /// revealed children. The finite lists end the scan without an unused-gap
    /// walk; every listed script still gets the same fresh coverage reads.
    fn primary_scope_full_scan_request(wallet: &Wallet, now: u64) -> FullScanRequest<KeychainKind> {
        let mut request = wallet.start_full_scan_at(now);
        let keychains: Vec<KeychainKind> =
            wallet.keychains().map(|(keychain, _)| keychain).collect();
        for keychain in keychains {
            let last = wallet.derivation_index(keychain).unwrap_or(0);
            let spks: Vec<_> = (0..=last)
                .map(|index| (index, wallet.peek_address(keychain, index).script_pubkey()))
                .collect();
            request = request.spks_for_keychain(keychain, spks);
        }
        request.build()
    }

    /// Build an incremental sync request over the wallet's already-revealed spks. Much cheaper than a
    /// full scan (it doesn't walk the gap), so it's the default for routine syncs. Uses the explicit
    /// `start_time` variant to avoid the std-time panic on wasm32-unknown-unknown.
    fn flexible_sync_request(&self, wallet: &Wallet, now: u64) -> SyncRequest<(KeychainKind, u32)> {
        // BDK remains the owner of pending/confirmed state. Reconcile only
        // locally known pending and shallow-confirmed transactions, not every
        // historical payment. Deeper records remain in BDK for reorg recovery.
        let height = wallet.latest_checkpoint().height();
        let monitored = self
            .role_transactions(wallet)
            .filter_map(|tx| {
                let track = match tx.chain_position {
                    bdk_chain::ChainPosition::Unconfirmed { .. } => true,
                    bdk_chain::ChainPosition::Confirmed { anchor, .. } => {
                        height.saturating_sub(anchor.block_id.height) < 5
                    }
                };
                track.then_some(tx.tx_node.txid)
            })
            .collect::<Vec<_>>();
        if let Some(index) = &self.watch_index {
            return SyncRequest::builder_at(now)
                .chain_tip(wallet.latest_checkpoint())
                .spks_with_indexes(index.all_spks().clone())
                .txids(monitored)
                .build();
        }
        wallet
            .start_sync_with_revealed_spks_at(now)
            .txids(monitored)
            .build()
    }
}
