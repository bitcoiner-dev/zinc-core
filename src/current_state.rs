//! Current-output synchronization. Address discovery asks for activity counts,
//! never transaction history; transaction reads are limited to current funding
//! outpoints. History is a separate, paginated read path.

#[cfg(all(test, not(target_arch = "wasm32"), feature = "network"))]
#[path = "tests/current_state.rs"]
mod tests;

#[cfg(feature = "network")]
mod consistency;
#[cfg(feature = "network")]
mod reuse;
#[cfg(feature = "network")]
pub use reuse::{EsploraRequest, EsploraSyncRequest};

use crate::builder::ZincWallet;
#[cfg(feature = "network")]
use crate::builder::{SyncRequestType, SyncSleeper};
#[cfg(feature = "network")]
use bdk_chain::spk_client::SyncRequest;
#[cfg(feature = "network")]
mod funding;
use bdk_wallet::KeychainKind;
use bitcoin::{OutPoint, ScriptBuf, TxOut};
#[cfg(feature = "network")]
pub(crate) use funding::check_unspent;
#[cfg(feature = "network")]
use futures_util::{stream, StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
#[cfg(feature = "network")]
use std::collections::HashMap;
use std::collections::{BTreeMap, BTreeSet};

/// Persisted current-output authority, separate from the additive BDK graph.
/// This is cached data, not permission to sign: a fresh chain/Ord receipt is
/// still required after unlock. Descriptor identity prevents cross-wallet use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentStateSnapshot {
    identity: String,
    outputs: BTreeMap<OutPoint, TxOut>,
    active_scripts: BTreeSet<ScriptBuf>,
}

impl CurrentStateSnapshot {
    pub(crate) fn matches_watch(&self, identity: &str, script: &bitcoin::Script) -> bool {
        self.identity == identity
            && self
                .outputs
                .values()
                .all(|output| output.script_pubkey.as_script() == script)
            && self.active_scripts.iter().all(|spk| spk == script)
    }
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    pub(crate) fn outputs(&self) -> &BTreeMap<OutPoint, TxOut> {
        &self.outputs
    }
    pub(crate) fn active_scripts(&self) -> &BTreeSet<ScriptBuf> {
        &self.active_scripts
    }
}

impl ZincWallet {
    #[doc(hidden)]
    pub fn current_state_identity(&self) -> String {
        if self.watch_index.is_some() {
            return crate::wallet::watch::identity(
                self.vault_wallet.network(),
                self.watched_address().expect("watch profile"),
            );
        }
        let describe = |wallet: &bdk_wallet::Wallet| {
            format!(
                "{}:{}:{}",
                wallet.network(),
                wallet.public_descriptor(KeychainKind::External),
                wallet.public_descriptor(KeychainKind::Internal)
            )
        };
        format!(
            "{}|{}",
            describe(&self.vault_wallet),
            self.payment_wallet
                .as_ref()
                .map(describe)
                .unwrap_or_default()
        )
    }

    pub(crate) fn restore_current_state(&mut self, snapshot: Option<CurrentStateSnapshot>) {
        self.current_state = snapshot.filter(|s| s.identity == self.current_state_identity());
        self.mark_current_scripts_used();
    }

    fn mark_current_scripts_used(&mut self) {
        if let Some(snapshot) = &self.current_state {
            for wallet in
                std::iter::once(&mut self.vault_wallet).chain(self.payment_wallet.iter_mut())
            {
                for script in &snapshot.active_scripts {
                    if let Some((keychain, index)) = wallet.derivation_of_spk(script.clone()) {
                        wallet.mark_used(keychain, index);
                    }
                }
            }
        }
    }

    // Published BTC may precede Ord. Remove display records for outputs that
    // demonstrably left the wallet even if the following Ord read fails. Do
    // not infer anything about newly received outputs or grant spend authority.
    fn prune_retired_assets(&mut self, previous: Option<&CurrentStateSnapshot>) {
        let Some(state) = &self.current_state else {
            return;
        };
        let count = self.inscriptions.len();
        self.inscriptions
            .retain(|item| state.outputs.contains_key(&item.satpoint.outpoint));
        let before = self.outpoint_runes.len();
        self.outpoint_runes
            .retain(|op, _| state.outputs.contains_key(op));
        // Older callers may provide aggregate balances without their sources.
        let untracked = before == 0 && !self.rune_balances.is_empty();
        let lost_runes = before != self.outpoint_runes.len()
            || (untracked
                && previous.is_none_or(|old| {
                    old.outputs.keys().any(|op| !state.outputs.contains_key(op))
                }));
        if lost_runes {
            // Aggregated balances may span multiple outputs. Wait for Ord.
            self.rune_balances.clear();
        }
        if count != self.inscriptions.len() || lost_runes {
            self.asset_data_generation = self.asset_data_generation.wrapping_add(1);
        }
    }

    /// BDK's graph is additive. A funding transaction can contain other owned
    /// outputs spent years ago; only the complete UTXO read can authorize them.
    pub(crate) fn current_unspent<'a>(
        &'a self,
        wallet: &'a bdk_wallet::Wallet,
    ) -> impl Iterator<Item = bdk_wallet::LocalOutput> + 'a {
        self.role_unspent(wallet).filter(|u| {
            self.current_state
                .as_ref()
                .is_none_or(|s| s.outputs.get(&u.outpoint) == Some(&u.txout))
        })
    }

    pub(crate) fn current_balance(&self, wallet: &bdk_wallet::Wallet) -> bdk_wallet::Balance {
        wallet.tx_graph().balance(
            wallet.local_chain(),
            wallet.latest_checkpoint().block_id(),
            bdk_chain::CanonicalizationParams::default(),
            self.role_index(wallet)
                .outpoints()
                .iter()
                .copied()
                .filter(|(_, op)| {
                    self.current_state
                        .as_ref()
                        .is_none_or(|s| s.outputs.contains_key(op))
                }),
            |&(keychain, _), _| keychain == KeychainKind::Internal,
        )
    }

    /// The automatic BDK coin selector must exclude stale graph outputs too.
    pub(crate) fn unavailable_outpoints(&self) -> Vec<OutPoint> {
        let mut result: BTreeSet<_> = self.inscribed_utxos.iter().copied().collect();
        if let Some(snapshot) = &self.current_state {
            for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.iter()) {
                result.extend(
                    self.role_unspent(wallet)
                        .filter(|u| snapshot.outputs.get(&u.outpoint) != Some(&u.txout))
                        .map(|u| u.outpoint),
                );
            }
        }
        result.into_iter().collect()
    }

    /// Apply both keychains atomically at the existing generation boundary.
    /// Incomplete fetches never produce this type and cannot clear balances.
    pub fn apply_current_state(
        &mut self,
        vault: CurrentStateUpdate,
        payment: Option<CurrentStateUpdate>,
    ) -> Result<Vec<String>, String> {
        let timing =
            crate::startup_diagnostics::Span::phase(crate::startup_diagnostics::Phase::Apply);
        #[cfg(feature = "network")]
        let prior = std::mem::take(&mut self.ord_state);
        if self.payment_wallet.is_some() != payment.is_some() {
            return Err("Current-state update must cover both wallet roles".into());
        }
        if let Some(payment) = &payment {
            if vault
                .update
                .chain
                .as_ref()
                .map(bdk_chain::CheckPoint::block_id)
                != payment
                    .update
                    .chain
                    .as_ref()
                    .map(bdk_chain::CheckPoint::block_id)
            {
                return Err("Wallet roles were read at different chain tips".into());
            }
        }
        // Provider provenance only controls optimization eligibility. Existing
        // coherent full reads from different/custom role transports remain valid.
        let provider = vault.provider.filter(|provider| {
            payment
                .as_ref()
                .is_none_or(|payment| payment.provider.as_ref() == Some(provider))
        });
        let mut outputs = vault.outputs;
        let mut active_scripts = self
            .current_state
            .as_ref()
            .map(|s| s.active_scripts.clone())
            .unwrap_or_default();
        active_scripts.extend(vault.active_scripts);
        let payment_update = if let Some(payment) = payment {
            for (op, output) in payment.outputs {
                if let Some(previous) = outputs.insert(op, output.clone()) {
                    if previous != output {
                        return Err("Conflicting wallet-role output".into());
                    }
                }
            }
            active_scripts.extend(payment.active_scripts);
            Some(payment.update)
        } else {
            None
        };
        let events = self.apply_sync(vault.update, payment_update)?;
        // A fresh complete UTXO response can contradict an old pending spend
        // retained in BDK (eviction, replacement, or a reorg). Tell BDK about
        // the eviction; never implement our own conflict winner or delete its
        // history. A still-confirmed spender is NOT evicted: validation below
        // rejects that inconsistent provider response instead.
        let observed_at = crate::builder::wasm_now_secs();
        for wallet in std::iter::once(&mut self.vault_wallet).chain(self.payment_wallet.iter_mut())
        {
            let evicted: BTreeSet<_> = outputs
                .keys()
                .flat_map(|op| wallet.tx_graph().outspends(*op))
                .filter(|txid| {
                    wallet.get_tx(**txid).is_some_and(|tx| {
                        matches!(
                            tx.chain_position,
                            bdk_chain::ChainPosition::Unconfirmed { .. }
                        )
                    })
                })
                .map(|txid| {
                    (
                        *txid,
                        observed_at.max(
                            wallet
                                .tx_graph()
                                .get_tx_node(*txid)
                                .and_then(|tx| tx.last_seen)
                                .unwrap_or(0),
                        ),
                    )
                })
                .collect();
            wallet.apply_evicted_txs(evicted);
        }
        let old = self.current_state.replace(CurrentStateSnapshot {
            identity: self.current_state_identity(),
            outputs,
            active_scripts,
        });
        // Every advertised output must actually be owned and canonical in BDK.
        // A server race or malformed response fails closed, never exposing a
        // partly verified spendable balance or keeping old Ord authority alive.
        let canonical: BTreeMap<_, _> = std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .flat_map(|w| self.role_unspent(w))
            .map(|u| (u.outpoint, u.txout))
            .collect();
        let valid = self
            .current_state
            .as_ref()
            .unwrap()
            .outputs
            .iter()
            .all(|(op, output)| canonical.get(op) == Some(output));
        if old != self.current_state || !valid {
            self.chain_state_generation = self.chain_state_generation.wrapping_add(1);
            self.wallet_data_generation = self.wallet_data_generation.wrapping_add(1);
            self.invalidate_asset_state();
        }
        if !valid {
            self.current_state.as_mut().unwrap().outputs.clear();
            self.prune_retired_assets(old.as_ref());
            self.chain_observed_at_unix = None;
            return Err("Current outputs disagree with canonical wallet state".into());
        }
        self.prune_retired_assets(old.as_ref());
        self.mark_current_scripts_used();
        #[cfg(feature = "network")]
        {
            // Only qualified HTTP reads establish Esplora idle/notification
            // eligibility. Electrum provenance is limited to Ord reconciliation.
            self.idle_refresh.base_applied(
                provider
                    .as_ref()
                    .and_then(ReadProvider::esplora)
                    .map(str::to_owned),
            );
            self.ord_state = prior.after_read(provider);
        }
        #[cfg(not(feature = "network"))]
        let _ = provider;
        timing.finish();
        Ok(events)
    }
}

// Transport is part of the identity, even for identical endpoint strings.
// No serialization: only a new live read may open an Ord reconciliation.
#[derive(PartialEq, Eq)]
pub(crate) enum ReadProvider {
    #[cfg(feature = "network")]
    Esplora(String),
    Electrum(String),
}

#[cfg(feature = "network")]
impl ReadProvider {
    pub(crate) fn esplora(&self) -> Option<&str> {
        match self {
            Self::Esplora(base) => Some(base),
            Self::Electrum(_) => None,
        }
    }
}

/// A complete keychain read. Transport adapters must finish the entire request
/// before constructing this; failed/partial reads must not become empty sets.
pub struct CurrentStateUpdate {
    pub(crate) provider: Option<ReadProvider>,
    pub(crate) update: bdk_wallet::Update,
    pub(crate) outputs: BTreeMap<OutPoint, TxOut>,
    pub(crate) active_scripts: BTreeSet<ScriptBuf>,
}

impl CurrentStateUpdate {
    /// Complete read from the trusted native Electrum adapter. Pass its exact
    /// endpoint after verifying the tip, current outputs and funding bodies.
    /// A matching endpoint on every role enables checkpoint-bound Ord reuse.
    /// This cannot establish an Esplora refresh baseline or authorize spending.
    pub fn from_complete_electrum_read(
        update: bdk_wallet::Update,
        outputs: BTreeMap<OutPoint, TxOut>,
        active_scripts: BTreeSet<ScriptBuf>,
        endpoint: &str,
    ) -> Result<Self, String> {
        if endpoint.is_empty()
            || endpoint
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            || update.chain.is_none()
        {
            return Err("Electrum read requires an endpoint and checkpoint".into());
        }
        let mut read = Self::from_complete_read(update, outputs, active_scripts)?;
        read.provider = Some(ReadProvider::Electrum(endpoint.to_owned()));
        Ok(read)
    }

    /// Adapter boundary for non-HTTP transports. The caller must have completed
    /// every requested script read. Core still checks each claimed output
    /// against its funding transaction and canonical owned state on apply.
    ///
    /// Include the prevouts of every input of the update's transactions in
    /// `update.tx_update.txouts`. An unconfirmed spend of a wallet-owned output
    /// is applied only when its signatures verify, and a Taproot signature
    /// commits to all prevouts, so a pending spend with foreign inputs whose
    /// prevouts are missing is not shown until it confirms.
    pub fn from_complete_read(
        update: bdk_wallet::Update,
        outputs: BTreeMap<OutPoint, TxOut>,
        active_scripts: BTreeSet<ScriptBuf>,
    ) -> Result<Self, String> {
        if !outputs.is_empty() {
            let mut txs_by_id: std::collections::HashMap<bitcoin::Txid, &bitcoin::Transaction> =
                std::collections::HashMap::with_capacity(update.tx_update.txs.len());
            for tx in &update.tx_update.txs {
                txs_by_id.entry(tx.compute_txid()).or_insert(tx.as_ref());
            }
            for (op, output) in &outputs {
                let tx = txs_by_id
                    .get(&op.txid)
                    .ok_or("Missing current-output funding transaction")?;
                if tx.output.get(op.vout as usize) != Some(output) {
                    return Err("Current-output funding transaction mismatch".into());
                }
            }
        }
        Ok(Self {
            provider: None,
            update,
            outputs,
            active_scripts,
        })
    }
}

/// Network or malformed-response failure. Hosts retain their existing retry
/// scheduler and must never publish a completeness receipt on failure.
#[cfg(feature = "network")]
#[derive(Debug, thiserror::Error)]
pub enum CurrentStateError {
    #[error(transparent)]
    Backend(#[from] esplora_client::Error),
    #[error("Invalid current-output response: {0}")]
    Invalid(&'static str),
}

#[cfg(feature = "network")]
impl CurrentStateError {
    /// Preserve transport/error categories for the host's bounded retry policy.
    pub fn backend_failure(&self) -> crate::BackendFailureV1 {
        match self {
            Self::Backend(error) => {
                crate::BackendFailureV1::from_esplora(error, crate::BackendOperationV1::Sync)
            }
            Self::Invalid(_) => crate::BackendFailureV1::invalid_response(
                crate::BackendDependencyV1::Esplora,
                crate::BackendOperationV1::Sync,
            ),
        }
    }
}

#[cfg(feature = "network")]
struct ScriptRead {
    script: ScriptBuf,
    active: bool,
    chain_tx_count: Option<u32>,
    outputs: Vec<esplora_client::Utxo>,
}

#[cfg(feature = "network")]
fn has_activity(stats: esplora_client::ScriptHashStats) -> Result<bool, CurrentStateError> {
    let mut active = false;
    for summary in [stats.chain_stats, stats.mempool_stats] {
        let has_outputs = summary.funded_txo_count != 0
            || summary.funded_txo_sum != 0
            || summary.spent_txo_count != 0
            || summary.spent_txo_sum != 0;
        if summary.tx_count == 0 && has_outputs {
            return Err(CurrentStateError::Invalid("inconsistent script statistics"));
        }
        active |= summary.tx_count != 0;
    }
    Ok(active)
}

#[cfg(feature = "network")]
async fn read_script(
    client: &esplora_client::AsyncClient<SyncSleeper>,
    script: ScriptBuf,
    known_active: bool,
) -> Result<ScriptRead, CurrentStateError> {
    // Historical hints are positive-only: they never authorize cached outputs.
    // For an unknown script, a fresh all-zero chain AND mempool summary proves
    // absence at this read without a redundant UTXO request. Nonzero summaries
    // are gap evidence only; their counts/sums never populate balances or BDK.
    let (active, chain_tx_count) = if known_active {
        (true, None)
    } else {
        let stats = client.get_scripthash_stats_fresh(&script).await?;
        let chain_tx_count = stats.chain_stats.tx_count;
        (has_activity(stats)?, Some(chain_tx_count))
    };
    let outputs = if active {
        client.get_scripthash_utxos(&script).await?
    } else {
        Vec::new()
    };
    Ok(ScriptRead {
        script,
        active,
        chain_tx_count,
        outputs,
    })
}

/// Gap-limit state for one keychain of a full scan. Slots are kept in dispatch
/// (index) order; `None` marks a read still in flight.
#[cfg(feature = "network")]
struct ScanBranch {
    keychain: KeychainKind,
    last_revealed: Option<u32>,
    slots: Vec<(u32, Option<bool>)>,
    settled: usize,
    settled_gap: usize,
    exhausted: bool,
}

#[cfg(feature = "network")]
impl ScanBranch {
    fn new(keychain: KeychainKind, last_revealed: Option<u32>) -> Self {
        Self {
            keychain,
            last_revealed,
            slots: Vec::new(),
            settled: 0,
            settled_gap: 0,
            exhausted: false,
        }
    }

    /// Activity and every already-revealed index reset the trailing gap.
    fn resets(&self, index: u32, active: Option<bool>) -> bool {
        active == Some(true) || self.last_revealed.is_some_and(|last| index <= last)
    }

    /// Whether the next address is required, treating pending reads as unused.
    /// Activity can only shorten the trailing gap, so this never over-reads.
    fn may_dispatch(&mut self, stop_gap: usize) -> bool {
        if self.exhausted {
            return false;
        }
        // Fold the completed in-order prefix once; it can never change again.
        while self.settled_gap < stop_gap {
            let Some(&(index, Some(active))) = self.slots.get(self.settled) else {
                break;
            };
            self.settled_gap = if self.resets(index, Some(active)) {
                0
            } else {
                self.settled_gap + 1
            };
            self.settled += 1;
        }
        let mut gap = self.settled_gap;
        if gap >= stop_gap {
            return false;
        }
        for &(index, active) in &self.slots[self.settled..] {
            gap = if self.resets(index, active) {
                0
            } else {
                gap + 1
            };
            if gap >= stop_gap {
                return false;
            }
        }
        true
    }

    fn dispatch(&mut self, index: u32) -> usize {
        self.slots.push((index, None));
        self.slots.len() - 1
    }

    fn complete(&mut self, slot: usize, active: bool) {
        self.slots[slot].1 = Some(active);
    }
}

/// Fetch a current-state update with bounded concurrency and no `/txs` calls.
/// A full scan retains gap-limit discovery, including spent-only addresses and
/// change. An incremental scan covers every already-revealed script.
#[cfg(feature = "network")]
pub async fn fetch_esplora(
    client: &esplora_client::AsyncClient<SyncSleeper>,
    request: impl Into<EsploraRequest>,
    stop_gap: usize,
    parallel_requests: usize,
) -> Result<CurrentStateUpdate, CurrentStateError> {
    fetch_esplora_with_known_activity(
        client,
        request,
        &BTreeSet::new(),
        stop_gap,
        parallel_requests,
    )
    .await
}

/// Reuse descriptor-bound, previously observed activity as conservative gap
/// evidence. These hints never supply outputs, confirmation state or signing
/// authority. The caller obtains them from `ZincWallet::prepare_requests`.
#[cfg(feature = "network")]
pub async fn fetch_esplora_with_known_activity(
    client: &esplora_client::AsyncClient<SyncSleeper>,
    request: impl Into<EsploraRequest>,
    known_active_scripts: &BTreeSet<ScriptBuf>,
    stop_gap: usize,
    parallel_requests: usize,
) -> Result<CurrentStateUpdate, CurrentStateError> {
    // Only this exact public service has been qualified. Unknown/custom and
    // other network providers remain legacy unless their trusted host opts in.
    let batches = client.url().trim_end_matches('/') == "https://esplora.zincwallet.app";
    fetch_esplora_with_policy(
        client,
        request,
        known_active_scripts,
        stop_gap,
        parallel_requests,
        batches,
    )
    .await
}

/// Sync both Taproot and optional Payment roles in one atomic tip-checked
/// session, deduplicating `/blocks/tip/hash`, `/blocks`, and shared
/// `/block-height/{h}` reads across roles.
#[cfg(feature = "network")]
pub async fn fetch_esplora_wallet(
    client: &esplora_client::AsyncClient<SyncSleeper>,
    requests: EsploraSyncRequest,
    stop_gap: usize,
    parallel_requests: usize,
) -> Result<(CurrentStateUpdate, Option<CurrentStateUpdate>), CurrentStateError> {
    let batches = client.url().trim_end_matches('/') == "https://esplora.zincwallet.app";
    fetch_esplora_wallet_with_policy(client, requests, stop_gap, parallel_requests, batches).await
}

/// Sync both Taproot and optional Payment roles in one atomic tip-checked
/// session with an explicit batch-outspends policy.
#[cfg(feature = "network")]
pub async fn fetch_esplora_wallet_with_policy(
    client: &esplora_client::AsyncClient<SyncSleeper>,
    requests: EsploraSyncRequest,
    stop_gap: usize,
    parallel_requests: usize,
    batch_outspends: bool,
) -> Result<(CurrentStateUpdate, Option<CurrentStateUpdate>), CurrentStateError> {
    fetch_esplora_wallet_with_policy_and_progress(
        client,
        requests,
        stop_gap,
        parallel_requests,
        batch_outspends,
    )
    .await
    .map_err(|(error, _)| error)
}

/// Like [`fetch_esplora_wallet_with_policy`], returning how many roles completed
/// before a failure so hosts can populate `BackendScanOutcomeV1::incomplete`.
#[cfg(feature = "network")]
pub async fn fetch_esplora_wallet_with_policy_and_progress(
    client: &esplora_client::AsyncClient<SyncSleeper>,
    requests: EsploraSyncRequest,
    stop_gap: usize,
    parallel_requests: usize,
    batch_outspends: bool,
) -> Result<(CurrentStateUpdate, Option<CurrentStateUpdate>), (CurrentStateError, u8)> {
    if stop_gap == 0 || parallel_requests == 0 {
        return Err((CurrentStateError::Invalid("zero scan bound"), 0));
    }
    let initial_timing =
        crate::startup_diagnostics::Span::phase(crate::startup_diagnostics::Phase::InitialTip);
    let initial_tip = client
        .get_tip_hash()
        .await
        .map_err(|error| (CurrentStateError::Backend(error), 0))?;
    initial_timing.finish();
    let mut shared = bdk_esplora::SharedChainReads::default();
    let taproot = fetch_role_with_shared_chain(
        client,
        requests.taproot,
        &requests.active_scripts,
        stop_gap,
        parallel_requests,
        batch_outspends,
        initial_tip,
        &mut shared,
    )
    .await
    .map_err(|error| (error, 0))?;
    let payment = match requests.payment {
        Some(req) => Some(
            fetch_role_with_shared_chain(
                client,
                req,
                &requests.active_scripts,
                stop_gap,
                parallel_requests,
                batch_outspends,
                initial_tip,
                &mut shared,
            )
            .await
            .map_err(|error| (error, 1))?,
        ),
        None => None,
    };
    let final_timing =
        crate::startup_diagnostics::Span::phase(crate::startup_diagnostics::Phase::FinalTip);
    let final_tip = client
        .get_tip_hash()
        .await
        .map_err(|error| (CurrentStateError::Backend(error), 0))?;
    if final_tip != initial_tip {
        return Err((CurrentStateError::Invalid("chain changed during read"), 0));
    }
    final_timing.finish();
    Ok((taproot, payment))
}

/// Current-state read policy for an explicitly qualified batch provider.
/// The flag changes transport only, never address coverage or signing authority.
#[cfg(feature = "network")]
pub async fn fetch_esplora_with_policy(
    client: &esplora_client::AsyncClient<SyncSleeper>,
    request: impl Into<EsploraRequest>,
    known_active_scripts: &BTreeSet<ScriptBuf>,
    stop_gap: usize,
    parallel_requests: usize,
    batch_outspends: bool,
) -> Result<CurrentStateUpdate, CurrentStateError> {
    if stop_gap == 0 || parallel_requests == 0 {
        return Err(CurrentStateError::Invalid("zero scan bound"));
    }
    let initial_timing =
        crate::startup_diagnostics::Span::phase(crate::startup_diagnostics::Phase::InitialTip);
    let initial_tip = client.get_tip_hash().await?;
    initial_timing.finish();
    let mut shared = bdk_esplora::SharedChainReads::default();
    let update = fetch_role_with_shared_chain(
        client,
        request.into(),
        known_active_scripts,
        stop_gap,
        parallel_requests,
        batch_outspends,
        initial_tip,
        &mut shared,
    )
    .await?;
    let final_timing =
        crate::startup_diagnostics::Span::phase(crate::startup_diagnostics::Phase::FinalTip);
    if client.get_tip_hash().await? != initial_tip {
        return Err(CurrentStateError::Invalid("chain changed during read"));
    }
    final_timing.finish();
    Ok(update)
}

#[cfg(feature = "network")]
#[allow(clippy::too_many_arguments)]
async fn fetch_role_with_shared_chain(
    client: &esplora_client::AsyncClient<SyncSleeper>,
    request: EsploraRequest,
    known_active_scripts: &BTreeSet<ScriptBuf>,
    stop_gap: usize,
    parallel_requests: usize,
    batch_outspends: bool,
    initial_tip: bitcoin::BlockHash,
    shared: &mut bdk_esplora::SharedChainReads,
) -> Result<CurrentStateUpdate, CurrentStateError> {
    let EsploraRequest {
        request,
        mut bodies,
        previous,
    } = request;
    let parallel_requests = parallel_requests.min(8);
    let (chain_tip, start_time) = match &request {
        SyncRequestType::Full(r) => (r.chain_tip(), r.start_time()),
        SyncRequestType::Incremental(r) => (r.chain_tip(), r.start_time()),
    };
    let mut reads = Vec::new();
    let mut monitored_txids = Vec::new();
    let mut last_active_indices = BTreeMap::<KeychainKind, u32>::new();
    let coverage_timing =
        crate::startup_diagnostics::Span::phase(crate::startup_diagnostics::Phase::Coverage);
    match request {
        SyncRequestType::Full(mut request) => {
            // Replenish the role's bounded window as each read completes rather
            // than waiting for a whole batch. An address is dispatched only when
            // it is required even if every read still in flight proves unused,
            // so the scanned set equals an in-order scan that stops after
            // `stop_gap` consecutive unused, unrevealed addresses. Keychains
            // share the bound; earlier keychains fill free slots first.
            let mut branches: Vec<_> = request
                .keychains()
                .into_iter()
                .map(|keychain| ScanBranch::new(keychain, request.last_revealed(&keychain)))
                .collect();
            let mut in_flight = futures_util::stream::FuturesUnordered::new();
            loop {
                for (branch_index, branch) in branches.iter_mut().enumerate() {
                    while in_flight.len() < parallel_requests && branch.may_dispatch(stop_gap) {
                        let Some((index, script)) = request.next_spk(branch.keychain) else {
                            branch.exhausted = true;
                            break;
                        };
                        let slot = branch.dispatch(index);
                        let known_active = known_active_scripts.contains(&script);
                        in_flight.push(async move {
                            read_script(client, script, known_active)
                                .await
                                .map(|read| (branch_index, slot, index, read))
                        });
                    }
                }
                let Some(result) = in_flight.next().await else {
                    break;
                };
                let (branch_index, slot, index, read) = result?;
                let branch = &mut branches[branch_index];
                branch.complete(slot, read.active);
                if read.active {
                    last_active_indices
                        .entry(branch.keychain)
                        .and_modify(|last| *last = (*last).max(index))
                        .or_insert(index);
                }
                reads.push(read);
            }
        }
        SyncRequestType::Incremental(mut request) => {
            monitored_txids.extend(request.iter_txids());
            reads = stream::iter(request.iter_spks_with_expected_txids().map(|item| {
                let known_active = known_active_scripts.contains(&item.spk);
                read_script(client, item.spk, known_active)
            }))
            .buffer_unordered(parallel_requests)
            .try_collect()
            .await?;
        }
    }
    let changed_tip = chain_tip
        .as_ref()
        .is_some_and(|tip| tip.block_id().hash != initial_tip);
    let lost_history = previous
        .verify(client, &reads, changed_tip, parallel_requests)
        .await?;
    coverage_timing.finish();
    let mut outputs = BTreeMap::new();
    let mut funding_statuses = HashMap::new();
    let mut active_scripts = BTreeSet::new();
    let mut script_candidates = Vec::new();
    for read in reads {
        if read.active {
            active_scripts.insert(read.script.clone());
        }
        let mut script_outpoints = BTreeSet::new();
        let mut confirmed_txids = std::collections::HashSet::new();
        for output in read.outputs {
            // Unlike transaction bytes, confirmation state is mutable. Capture
            // it from this operation's fresh UTXO read, never cached /tx JSON.
            let status = esplora_client::TxStatus {
                confirmed: output.status.confirmed,
                block_height: output.status.block_height,
                block_hash: output.status.block_hash,
                block_time: output.status.block_time,
            };
            if status.confirmed != status.block_height.is_some()
                || status.confirmed != status.block_hash.is_some()
                || status.confirmed != status.block_time.is_some()
            {
                return Err(CurrentStateError::Invalid("incomplete funding status"));
            }
            if status.confirmed {
                confirmed_txids.insert(output.txid);
            }
            if let Some(previous) = funding_statuses.insert(output.txid, status.clone()) {
                if previous != status {
                    return Err(CurrentStateError::Invalid("conflicting funding status"));
                }
            }
            let outpoint = OutPoint::new(output.txid, output.vout);
            if !script_outpoints.insert(outpoint) {
                return Err(CurrentStateError::Invalid("duplicate outpoint"));
            }
            let txout = TxOut {
                value: output.value,
                script_pubkey: read.script.clone(),
            };
            if let Some(previous) = outputs.insert(outpoint, txout.clone()) {
                if previous != txout {
                    return Err(CurrentStateError::Invalid("conflicting outpoint"));
                }
            }
        }
        if let Some(chain_tx_count) = read.chain_tx_count {
            if !confirmed_txids.is_empty() {
                script_candidates.push(funding::ScriptFundingCandidate {
                    script: read.script,
                    chain_tx_count,
                    confirmed_txids,
                });
            }
        }
    }

    // Deliberately do NOT put scripts into this BDK request: doing so invokes
    // its unbounded address-history traversal even for an incremental sync.
    let retired = reuse::refresh_retired(
        client,
        &mut bodies,
        &monitored_txids,
        &funding_statuses,
        parallel_requests,
    )
    .await?;
    let mut funding = SyncRequest::<()>::builder_at(start_time).txids(monitored_txids);
    if let Some(tip) = chain_tip {
        funding = funding.chain_tip(tip);
    }
    let funding_timing =
        crate::startup_diagnostics::Span::phase(crate::startup_diagnostics::Phase::Funding);
    // Each funding outpoint already has a fresh positive spend check.
    // BDK still reads other monitored txids and reconciles the complete set
    // of anchors in one chain update. Nothing is applied on partial success.
    let mut update = funding::read_with_script_candidates(
        bodies,
        &script_candidates,
        batch_outspends,
        client,
        &outputs,
        &funding_statuses,
        parallel_requests,
        start_time,
    )
    .await?;
    update.extend(retired);
    let response = bdk_esplora::sync_with_funding_shared(
        client,
        funding.build(),
        parallel_requests,
        update,
        shared,
    )
    .await
    .map_err(|error| CurrentStateError::Backend(*error))?;
    funding_timing.finish();
    let validation_timing =
        crate::startup_diagnostics::Span::phase(crate::startup_diagnostics::Phase::Validation);
    lost_history.check(response.chain_update.as_ref())?;
    // Require the final graph to reflect every fresh UTXO observation.
    for (id, status) in &funding_statuses {
        let matches = match (status.block_height, status.block_hash, status.block_time) {
            (Some(height), Some(hash), Some(confirmation_time)) => {
                let anchor = bdk_chain::ConfirmationBlockTime {
                    block_id: bdk_chain::BlockId { height, hash },
                    confirmation_time,
                };
                response.tx_update.anchors.contains(&(anchor, *id))
            }
            _ => response.tx_update.seen_ats.contains(&(*id, start_time)),
        };
        if !matches {
            return Err(CurrentStateError::Invalid("funding status mismatch"));
        }
    }
    // Hash each returned transaction once, even when many current outputs
    // share a funding transaction. Check every input, including spenders BDK
    // fetched for separately monitored transactions.
    let mut by_id = HashMap::new();
    for tx in &response.tx_update.txs {
        by_id.insert(tx.compute_txid(), tx);
        if tx
            .input
            .iter()
            .any(|input| outputs.contains_key(&input.previous_output))
        {
            return Err(CurrentStateError::Invalid("output spent during read"));
        }
    }
    for (outpoint, expected) in &outputs {
        let tx = by_id
            .get(&outpoint.txid)
            .ok_or(CurrentStateError::Invalid("missing funding transaction"))?;
        if tx.output.get(outpoint.vout as usize) != Some(expected) {
            return Err(CurrentStateError::Invalid("funding output mismatch"));
        }
    }
    validation_timing.finish();
    let mut update: bdk_wallet::Update = response.into();
    update.last_active_indices = last_active_indices;
    Ok(CurrentStateUpdate {
        provider: client
            .supports_default_transport()
            .then(|| ReadProvider::Esplora(client.url().trim_end_matches('/').to_owned())),
        update,
        outputs,
        active_scripts,
    })
}
