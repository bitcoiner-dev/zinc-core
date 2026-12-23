//! Session-only evidence for skipping an unchanged periodic display refresh.
//! These observations never refresh chain/Ord signing authority or issue receipts.
use crate::builder::{ScanPolicy, SyncRequestType, SyncSleeper, ZincWallet};
use crate::wallet::sync::configured_client_with_sleeper;
use bitcoin::{
    hashes::{sha256, Hash},
    BlockHash, ScriptBuf,
};
use esplora_client::{AddressTxsSummary, Sleeper};
use futures_util::{
    future::{select, Either},
    stream, StreamExt, TryStreamExt,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
    time::Duration,
};

const MAX_SCRIPTS: usize = 2_048;
const PROBE_TIMEOUT: u64 = 8;

#[derive(Clone, Debug)]
struct Instance(std::sync::Arc<()>);
impl PartialEq for Instance {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Instance {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    instance: Instance,
    identity: String,
    account_generation: u64,
    account: u32,
    primary_scope: bool,
    scan_policy: ScanPolicy,
    scripts: BTreeSet<ScriptBuf>,
    esplora: String,
    ord: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Context {
    binding: Binding,
    invalidation_epoch: u64,
    chain_generation: u64,
    // The presentation generation also changes for a new Activity cursor.
    // Only confirmed display-only publication may advance a matching baseline.
    wallet_generation: u64,
    asset_generation: u64,
    base_serial: u64,
    ord_serial: u64,
    tip: BlockHash,
    totals: BTreeMap<ScriptBuf, (u32, u64)>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Fingerprint {
    tip: BlockHash,
    confirmed: BTreeMap<ScriptBuf, AddressTxsSummary>,
}
#[derive(Clone, Debug)]
struct Candidate {
    context: Context,
    fingerprint: Fingerprint,
}
#[derive(Clone, Debug)]
struct Baseline {
    context: Context,
    fingerprint: Fingerprint,
}

/// Host-owned async capture; fields and script coverage cannot be supplied by a renderer.
pub struct IdleRefreshCapture {
    context: Context,
    capture_id: u64,
}
/// Opaque network result, accepted only by the wallet instance that captured it.
pub struct IdleRefreshObservation {
    context: Context,
    capture_id: u64,
    fingerprint: Option<Fingerprint>,
}

/// Native transport optimization capture. Not serializable, clonable or a
/// signing receipt; only real base and Ord applies can complete this capture.
#[cfg(not(target_arch = "wasm32"))]
pub struct NotificationReconciliationCapture {
    instance: Instance,
    identity: String,
    account_generation: u64,
    invalidation_epoch: u64,
    base_serial: u64,
    ord_serial: u64,
    esplora: String,
    ord: String,
    scope: crate::wallet_watch_scope::WatchScope,
}

/// Session-only state known after a coherent display refresh. It expires on
/// any wallet/context/data mutation and says nothing about unseen network work.
#[cfg(not(target_arch = "wasm32"))]
pub struct NotificationReconciliationCheckpoint(Context);

#[cfg(not(target_arch = "wasm32"))]
impl ZincWallet {
    pub fn capture_notification_reconciliation(
        &self,
        esplora: &str,
        ord: &str,
    ) -> Option<NotificationReconciliationCapture> {
        if esplora.is_empty() || ord.is_empty() {
            return None;
        }
        Some(NotificationReconciliationCapture {
            instance: Instance(self.idle_refresh.instance.clone()),
            identity: self.current_state_identity(),
            account_generation: self.account_generation(),
            invalidation_epoch: self.idle_refresh.invalidation_epoch,
            base_serial: self.idle_refresh.base_serial,
            ord_serial: self.idle_refresh.ord_serial,
            esplora: esplora.trim_end_matches('/').to_owned(),
            ord: ord.trim_end_matches('/').to_owned(),
            scope: crate::wallet_watch_scope::WatchScope::from_wallet(self, 0).ok()?,
        })
    }

    /// A notification cannot complete this operation. Both fresh backend apply
    /// serials must advance on this exact wallet/context, followed by the same
    /// conservative eligibility checks as the HTTP idle-refresh path.
    pub fn finish_notification_reconciliation(
        &self,
        capture: NotificationReconciliationCapture,
    ) -> Option<NotificationReconciliationCheckpoint> {
        let current = self.idle_context(&capture.esplora, &capture.ord)?;
        if current.binding.instance != capture.instance
            || current.binding.identity != capture.identity
            || current.binding.account_generation != capture.account_generation
            || current.invalidation_epoch != capture.invalidation_epoch
            || current.base_serial <= capture.base_serial
            || current.ord_serial <= capture.ord_serial
            || crate::wallet_watch_scope::WatchScope::from_wallet(self, 0)
                .ok()
                .as_ref()
                != Some(&capture.scope)
        {
            return None;
        }
        Some(NotificationReconciliationCheckpoint(current))
    }

    /// The host must additionally require a healthy, completely subscribed
    /// owner, an unchanged pre-read notification token, and its heartbeat age.
    pub fn notification_checkpoint_is_current(
        &self,
        checkpoint: &NotificationReconciliationCheckpoint,
    ) -> bool {
        let context = &checkpoint.0;
        self.idle_context(&context.binding.esplora, &context.binding.ord)
            .as_ref()
            == Some(context)
    }
}

#[derive(Default)]
pub(crate) struct IdleRefreshState {
    instance: std::sync::Arc<()>,
    invalidation_epoch: u64,
    next_capture: u64,
    active_capture: u64,
    base_serial: u64,
    ord_serial: u64,
    base_provider: Option<String>,
    ord_provider: Option<String>,
    baseline: Option<Baseline>,
    pending: Option<Candidate>,
}
impl IdleRefreshState {
    pub(crate) fn read_identity(&self) -> (std::sync::Arc<()>, u64) {
        (self.instance.clone(), self.invalidation_epoch)
    }
    // Do not modify an in-flight capture, candidate or notification checkpoint.
    // The next periodic probe must still verify both tips and every script.
    pub(crate) fn published_confirmed_page(&mut self, endpoint: &str, previous: u64) {
        if let Some(baseline) = &mut self.baseline {
            if baseline.context.wallet_generation == previous
                && baseline.context.binding.esplora == endpoint.trim_end_matches('/')
            {
                baseline.context.wallet_generation = previous.wrapping_add(1);
            }
        }
    }

    pub(crate) fn base_applied(&mut self, provider: Option<String>) {
        self.base_serial = self.base_serial.wrapping_add(1);
        self.base_provider = provider;
        self.baseline = None;
    }
    pub(crate) fn ord_applied(&mut self, provider: String) {
        self.ord_serial = self.ord_serial.wrapping_add(1);
        self.ord_provider = Some(provider.trim_end_matches('/').to_owned());
        self.baseline = None;
    }
    pub(crate) fn clear(&mut self) {
        self.invalidation_epoch = self.invalidation_epoch.wrapping_add(1);
        self.active_capture = 0;
        self.baseline = None;
        self.pending = None;
    }
}

impl ZincWallet {
    fn idle_context(&self, esplora: &str, ord: &str) -> Option<Context> {
        if self.is_syncing
            || self.needs_full_scan()
            || self.force_next_full
            || self.current_state.is_none()
            || !self.asset_state_is_current()
            || esplora.is_empty()
            || ord.is_empty()
        {
            return None;
        }
        // Ord reconciliation is sealed by its controlled default client, but
        // authenticated URL policy still opts out of reconstructed probe I/O.
        let ord_transport = reqwest::Url::parse(ord).ok()?;
        if !ord_transport.username().is_empty() || ord_transport.password().is_some() {
            return None;
        }
        if self.idle_refresh.base_provider.as_deref() != Some(esplora.trim_end_matches('/'))
            || self.idle_refresh.ord_provider.as_deref() != Some(ord.trim_end_matches('/'))
        {
            return None;
        }
        let request = self.prepare_requests(false);
        let mut scripts = BTreeSet::new();
        for request in std::iter::once(request.taproot).chain(request.payment) {
            let SyncRequestType::Incremental(mut request) = request else {
                return None;
            };
            for item in request.iter_spks_with_expected_txids() {
                scripts.insert(item.spk);
            }
        }
        if scripts.is_empty() || scripts.len() > MAX_SCRIPTS {
            return None;
        }
        let mut outputs = BTreeMap::new();
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.iter()) {
            if self.role_transactions(wallet).any(|tx| {
                matches!(
                    tx.chain_position,
                    bdk_chain::ChainPosition::Unconfirmed { .. }
                )
            }) {
                return None;
            }
            for output in self.current_unspent(wallet) {
                if !matches!(
                    output.chain_position,
                    bdk_chain::ChainPosition::Confirmed { .. }
                ) || !self.classified_outpoints.contains(&output.outpoint)
                    || !scripts.contains(&output.txout.script_pubkey)
                {
                    return None;
                }
                outputs.insert(output.outpoint, output.txout);
            }
        }
        if self.current_state.as_ref()?.outputs() != &outputs {
            return None;
        }
        let mut totals: BTreeMap<_, _> = scripts
            .iter()
            .cloned()
            .map(|script| (script, (0u32, 0u64)))
            .collect();
        for output in outputs.into_values() {
            let total = totals.get_mut(&output.script_pubkey)?;
            total.0 = total.0.checked_add(1)?;
            total.1 = total.1.checked_add(output.value.to_sat())?;
        }
        Some(Context {
            binding: Binding {
                instance: Instance(self.idle_refresh.instance.clone()),
                identity: self.current_state_identity(),
                account_generation: self.account_generation(),
                account: self.account_index,
                primary_scope: self.primary_address_scope,
                scan_policy: self.scan_policy,
                scripts,
                esplora: esplora.trim_end_matches('/').to_owned(),
                ord: ord.trim_end_matches('/').to_owned(),
            },
            invalidation_epoch: self.idle_refresh.invalidation_epoch,
            chain_generation: self.chain_state_generation(),
            wallet_generation: self.wallet_data_generation(),
            asset_generation: self.asset_data_generation(),
            base_serial: self.idle_refresh.base_serial,
            ord_serial: self.idle_refresh.ord_serial,
            tip: self.vault_wallet.latest_checkpoint().block_id().hash,
            totals,
        })
    }
    /// Capture every revealed script from Core ownership. An ineligible wallet must run its normal full read.
    pub fn capture_idle_refresh(&mut self, esplora: &str, ord: &str) -> Option<IdleRefreshCapture> {
        self.idle_refresh.pending = None;
        let Some(mut context) = self.idle_context(esplora, ord) else {
            self.idle_refresh.clear();
            return None;
        };
        if self
            .idle_refresh
            .baseline
            .as_ref()
            .is_some_and(|baseline| baseline.context != context)
        {
            self.idle_refresh.clear();
            context = self.idle_context(esplora, ord)?;
        }
        self.idle_refresh.next_capture = self.idle_refresh.next_capture.wrapping_add(1).max(1);
        let capture_id = self.idle_refresh.next_capture;
        self.idle_refresh.active_capture = capture_id;
        Some(IdleRefreshCapture {
            context,
            capture_id,
        })
    }
    /// Return true only for unchanged periodic display data; this never grants fresh signing authority.
    pub fn apply_idle_refresh_observation(&mut self, observed: IdleRefreshObservation) -> bool {
        // A late cancelled/older capture must not clear or replace evidence
        // established by a newer job in the same otherwise-identical wallet.
        if observed.capture_id != self.idle_refresh.active_capture {
            return false;
        }
        self.idle_refresh.active_capture = 0;
        let context = &observed.context;
        let current = self.idle_context(&context.binding.esplora, &context.binding.ord);
        if current.as_ref() != Some(context) {
            self.idle_refresh.clear();
            return false;
        }
        let Some(fingerprint) = observed.fingerprint else {
            self.idle_refresh.clear();
            return false;
        };
        if self.idle_refresh.baseline.as_ref().is_some_and(|baseline| {
            baseline.context == *context && baseline.fingerprint == fingerprint
        }) {
            return true;
        }
        self.idle_refresh.baseline = None;
        self.idle_refresh.pending = Some(Candidate {
            context: observed.context,
            fingerprint,
        });
        false
    }
    /// Finalize only a pre-read candidate followed by real, sealed base-chain AND Ord applies.
    /// No success flags or externally supplied script lists can substitute for those operations.
    pub fn finish_idle_refresh(&mut self) -> bool {
        let Some(candidate) = self.idle_refresh.pending.take() else {
            return false;
        };
        let binding = &candidate.context.binding;
        let Some(current) = self.idle_context(&binding.esplora, &binding.ord) else {
            self.idle_refresh.clear();
            return false;
        };
        let complete = current.binding == *binding
            && current.invalidation_epoch == candidate.context.invalidation_epoch
            && current.tip == candidate.fingerprint.tip
            && current.tip == candidate.context.tip
            && current.chain_generation == candidate.context.chain_generation
            && current.wallet_generation == candidate.context.wallet_generation
            && current.asset_generation == candidate.context.asset_generation
            && current.base_serial > candidate.context.base_serial
            && current.ord_serial > candidate.context.ord_serial
            && self.idle_refresh.base_provider.as_deref() == Some(binding.esplora.as_str())
            && self.idle_refresh.ord_provider.as_deref() == Some(binding.ord.as_str())
            && current.totals.iter().all(|(script, actual)| {
                candidate
                    .fingerprint
                    .confirmed
                    .get(script)
                    .is_some_and(|stats| {
                        stats.funded_txo_count.checked_sub(stats.spent_txo_count) == Some(actual.0)
                            && stats.funded_txo_sum.checked_sub(stats.spent_txo_sum)
                                == Some(actual.1)
                    })
            });
        if !complete {
            self.idle_refresh.clear();
            return false;
        }
        self.idle_refresh.baseline = Some(Baseline {
            context: current,
            fingerprint: candidate.fingerprint,
        });
        true
    }
    /// Retire optimization evidence on explicit/context-changing operations, without changing wallet data.
    pub fn clear_idle_refresh(&mut self) {
        self.idle_refresh.clear();
    }
}

fn empty(stats: &AddressTxsSummary) -> bool {
    stats.tx_count == 0
        && stats.funded_txo_count == 0
        && stats.funded_txo_sum == 0
        && stats.spent_txo_count == 0
        && stats.spent_txo_sum == 0
}
// Optional observations must yield to foreground sync and selected-screen
// work. Keep exactly the same client, retry policy, clock and origin budget.
struct ProbeSleeper;
impl Sleeper for ProbeSleeper {
    type Sleep = <SyncSleeper as Sleeper>::Sleep;
    fn sleep(duration: Duration) -> Self::Sleep {
        SyncSleeper::sleep(duration)
    }

    fn before_request(
        url: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(crate::backend_pacing::before_request_with_priority(
            url,
            crate::work_admission::Priority::Background,
        ))
    }

    fn after_response(url: &str, status: u16, retry_after: Option<&str>) {
        SyncSleeper::after_response(url, status, retry_after);
    }
}

async fn read_hash(
    client: &esplora_client::AsyncClient<ProbeSleeper>,
    path: &str,
) -> Result<BlockHash, ()> {
    let bytes = client
        .get_bounded_bytes(path, 128)
        .await
        .map_err(|_| ())?
        .ok_or(())?;
    BlockHash::from_str(std::str::from_utf8(&bytes).map_err(|_| ())?.trim()).map_err(|_| ())
}
async fn fingerprint(context: &Context) -> Result<Fingerprint, ()> {
    const WINDOW: usize = 5;
    let started = web_time::Instant::now();
    let binding = &context.binding;
    let scripts = binding.scripts.len();
    let check_budget = |remaining, initial: bool| {
        // This estimates dispatch, not completion. Allow some transport time
        // and keep the independent hard timeout for slow or contended reads.
        let cost = crate::backend_pacing::probe_delay(
            &binding.esplora,
            initial.then_some(binding.ord.as_str()),
            remaining,
        );
        if started.elapsed() + cost + Duration::from_millis(250)
            > Duration::from_secs(PROBE_TIMEOUT)
        {
            Err(())
        } else {
            Ok(())
        }
    };
    check_budget(scripts, true)?;
    let chain = configured_client_with_sleeper::<ProbeSleeper>(&binding.esplora).map_err(|_| ())?;
    let ord = configured_client_with_sleeper::<ProbeSleeper>(&binding.ord).map_err(|_| ())?;
    let before = read_hash(&chain, "/blocks/tip/hash").await?;
    // Both baseline verification and candidate completion require tip == context.tip.
    // Abort immediately on a new block instead of reading every script just to discard it.
    if before != context.tip || read_hash(&ord, "/blockhash").await? != before {
        return Err(());
    }
    check_budget(scripts, false)?;
    let reads = stream::iter(binding.scripts.iter().cloned())
        .map(|script| {
            let chain = &chain;
            async move {
                let path = format!("/scripthash/{}", sha256::Hash::hash(script.as_bytes()));
                let bytes = chain
                    .get_bounded_bytes(&path, 4_096)
                    .await
                    .map_err(|_| ())?
                    .ok_or(())?;
                let stats: esplora_client::ScriptHashStats =
                    serde_json::from_slice(&bytes).map_err(|_| ())?;
                if !empty(&stats.mempool_stats)
                    || (stats.chain_stats.tx_count == 0 && !empty(&stats.chain_stats))
                    || stats.chain_stats.spent_txo_count > stats.chain_stats.funded_txo_count
                    || stats.chain_stats.spent_txo_sum > stats.chain_stats.funded_txo_sum
                {
                    return Err(());
                }
                Ok((script, stats.chain_stats))
            }
        })
        .buffer_unordered(WINDOW);
    let mut confirmed = BTreeMap::new();
    futures_util::pin_mut!(reads);
    while let Some((script, stats)) = reads.try_next().await? {
        confirmed.insert(script, stats);
        // Recheck long probes as contention changes. Discount already
        // dispatched reads in the bounded window to avoid charging twice.
        if confirmed.len() % 16 == 0 {
            check_budget(scripts.saturating_sub(confirmed.len() + WINDOW - 1), false)?;
        }
    }
    if read_hash(&chain, "/blocks/tip/hash").await? != before {
        return Err(());
    }
    Ok(Fingerprint {
        tip: before,
        confirmed,
    })
}
impl IdleRefreshCapture {
    /// Read bounded, fresh observations without holding a wallet borrow/lock.
    /// Any transport, parse, coverage or deadline uncertainty means a full refresh.
    pub async fn fetch(self) -> IdleRefreshObservation {
        let fingerprint = {
            let result = select(
                Box::pin(fingerprint(&self.context)),
                Box::pin(SyncSleeper::sleep(Duration::from_secs(PROBE_TIMEOUT))),
            )
            .await;
            match result {
                Either::Left((value, _)) => value.ok(),
                Either::Right(_) => None,
            }
        };
        IdleRefreshObservation {
            context: self.context,
            capture_id: self.capture_id,
            fingerprint,
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "tests/idle_refresh.rs"]
mod tests;
