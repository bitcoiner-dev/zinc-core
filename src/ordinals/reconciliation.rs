//! Sealed reconciliation of Ord classification with a trusted current-chain snapshot.
//! No host-provided observation can construct or mutate this proof.
#[cfg(all(feature = "vault", not(target_arch = "wasm32")))]
mod persistent;
mod transaction_scope;

use super::client::Classifications;
use super::inscription_cache::{self, InscriptionCache};
use super::rune_cache::{self, RuneCache};
use super::{OrdClient, OrdError, ResolvedAssets};
use crate::backend_error::{
    BackendDependencyV1, BackendFailureCategoryV1, BackendFailureV1, BackendOperationV1,
};
use crate::builder::{wasm_now_secs, ZincWallet};
use crate::current_state::ReadProvider;
use bdk_wallet::KeychainKind;
use bitcoin::{Network, OutPoint, ScriptBuf};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

type Coin = (Option<u32>, u64, ScriptBuf);

// A successful complete base apply opens one reconciliation. A new apply,
// reset or invalidation retires its token even at the same tip and timestamp.
#[derive(Default, Clone)]
pub(crate) struct OrdState {
    read: Option<Arc<ReadProvider>>,
    previous: Option<Arc<Snapshot>>,
    // Never retained for incremental sync or installed as an account snapshot.
    scoped: Option<Arc<Snapshot>>,
    scope_batch: bool,
}

struct Snapshot {
    base: Arc<ReadProvider>,
    ord: String,
    network: Network,
    account_generation: u64,
    chain_generation: u64,
    asset_generation: u64,
    anchor: bdk_chain::BlockId,
    coins: HashMap<String, Coin>,
    classes: Classifications,
}

impl OrdState {
    pub(crate) fn after_read(self, provider: Option<ReadProvider>) -> Self {
        let Some(base) = provider else {
            return Self::default();
        };
        Self {
            previous: self
                .previous
                .filter(|snapshot| self.read.is_none() && snapshot.base.as_ref() == &base),
            read: Some(Arc::new(base)),
            scoped: None,
            scope_batch: false,
        }
    }

    fn same_read(&self, other: &Self) -> bool {
        match (&self.read, &other.read) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
}

impl OrdChainContext {
    fn retained(&self, provider: &str) -> Classifications {
        let Some(previous) = &self.state.previous else {
            return Vec::new();
        };
        if self.state.read.is_none()
            || previous.ord != provider
            || previous.network != self.network
            || previous.account_generation != self.account_generation
            || self
                .tip
                .get(previous.anchor.height)
                .is_none_or(|cp| cp.block_id() != previous.anchor)
        {
            return Vec::new();
        }
        previous
            .classes
            .iter()
            .filter(|class| {
                self.outputs.get(&class.outpoint).is_some_and(|coin| {
                    coin.0
                        .is_some_and(|height| height <= previous.anchor.height)
                        && previous.coins.get(&class.outpoint) == Some(coin)
                })
            })
            .cloned()
            .collect()
    }
}

/// Opaque owned-output context captured by the trusted wallet, not a display cache.
/// It deliberately has no serialization, Debug output or public constructor.
pub struct OrdChainContext {
    network: Network,
    identity: (String, Option<String>),
    account_generation: u64,
    chain_generation: u64,
    observed_at: Option<u64>,
    wallet_height: u32,
    tip: bdk_chain::CheckPoint,
    etchings: Option<Arc<RuneCache>>,
    inscriptions: Option<Arc<InscriptionCache>>,
    outputs: HashMap<String, Coin>,
    selection: Option<std::collections::BTreeMap<OutPoint, Option<String>>>,
    state: OrdState,
}

/// Complete classification bound to the chain context that requested it.
pub struct ReconciledOrdHoldings {
    provider: String,
    context: OrdChainContext,
    assets: ResolvedAssets,
    classes: Classifications,
    classified: HashSet<OutPoint>,
    ord_height: u32,
    verified_etchings: Option<Arc<RuneCache>>,
    verified_inscriptions: Option<Arc<InscriptionCache>>,
}

impl OrdChainContext {
    /// Output count for bounded progress reporting; no wallet identifiers are exposed.
    pub fn output_count(&self) -> usize {
        self.outputs.len()
    }
}
impl ReconciledOrdHoldings {
    /// Height of the indexer observation used for this result.
    pub fn indexed_height(&self) -> u32 {
        self.ord_height
    }
    /// Number of resolved inscriptions, for progress reporting only.
    pub fn inscription_count(&self) -> usize {
        self.assets.inscriptions.len()
    }
}

impl ZincWallet {
    /// Ordered, confirmed, wallet-owned ranges from the latest sealed Ord sync.
    /// For the privileged in-process collector only. Never send these ranges
    /// to a renderer, persist them, or treat them as permission to spend.
    /// Missing, incomplete or stale evidence requires independent verification.
    /// A new base read suspends access until the index checkpoint matches again.
    pub fn verified_sat_ranges(&self, ord_url: &str, esplora_url: &str) -> Option<String> {
        let base = esplora_url.trim_end_matches('/');
        if base.is_empty() {
            return None;
        }
        self.verified_ranges_for(ord_url, ReadProvider::Esplora(base.to_owned()))
    }

    /// Ordered ranges for a complete Electrum read of all wallet roles.
    /// The endpoint must exactly match the native adapter's live read.
    /// For in-process inventory only, with the same restrictions as
    /// [`Self::verified_sat_ranges`].
    pub fn verified_electrum_sat_ranges(&self, ord_url: &str, endpoint: &str) -> Option<String> {
        self.verified_ranges_for(ord_url, ReadProvider::Electrum(endpoint.to_owned()))
    }

    fn verified_ranges_for(&self, ord_url: &str, expected: ReadProvider) -> Option<String> {
        #[derive(serde::Serialize)]
        struct Evidence<'a> {
            outpoint: OutPoint,
            ranges: &'a [(u64, u64)],
        }

        let snapshot = if self.transaction_scope_verified() {
            self.ord_state.scoped.as_ref()?
        } else {
            let snapshot = self.ord_state.previous.as_ref()?;
            if !self.asset_state_is_current()
                || snapshot.anchor != self.vault_wallet.latest_checkpoint().block_id()
            {
                return None;
            }
            snapshot
        };
        if self.ord_state.read.is_some()
            || ord_url.trim_end_matches('/').is_empty()
            || snapshot.ord.trim_end_matches('/') != ord_url.trim_end_matches('/')
            || snapshot.base.as_ref() != &expected
            || snapshot.network != self.vault_wallet.network()
            || snapshot.account_generation != self.account_generation()
            || snapshot.chain_generation != self.chain_state_generation()
            || snapshot.asset_generation != self.asset_data_generation()
            || snapshot.classes.len() != self.classified_outpoints.len()
            || snapshot.classes.len()
                != snapshot
                    .coins
                    .values()
                    .filter(|(height, _, _)| height.is_some())
                    .count()
        {
            return None;
        }

        let mut inscriptions: HashSet<_> = self
            .inscriptions
            .iter()
            .map(|i| (i.satpoint.outpoint, i.id.as_str()))
            .collect();
        if inscriptions.len() != self.inscriptions.len() {
            return None;
        }
        let mut all = Vec::new();
        let mut rows = Vec::with_capacity(snapshot.classes.len());
        for class in &snapshot.classes {
            let outpoint = class.outpoint.parse::<OutPoint>().ok()?;
            let ranges = class.ranges.as_deref()?;
            // validate_sat_ranges derived the exact non-common count, rarity,
            // number and offset from this same immutable FIFO stream. Require
            // agreement with the complete published wallet projection.
            if !self.classified_outpoints.contains(&outpoint)
                || self.rare_sat_outpoints.get(&outpoint) != class.rare.as_ref()
                || class
                    .inscriptions
                    .iter()
                    .any(|id| !inscriptions.remove(&(outpoint, id.as_str())))
            {
                return None;
            }
            all.extend_from_slice(ranges);
            rows.push(Evidence { outpoint, ranges });
        }
        // Cross-check even retained and new classifications together. Sorting
        // the scratch copy never changes an output's offset-bearing order.
        all.sort_unstable();
        rows.sort_unstable_by_key(|row| row.outpoint);
        if !inscriptions.is_empty()
            || all.windows(2).any(|pair| pair[0].1 > pair[1].0)
            || rows
                .windows(2)
                .any(|pair| pair[0].outpoint == pair[1].outpoint)
        {
            return None;
        }
        serde_json::to_string(&rows).ok()
    }

    fn ord_context_identity(&self) -> (String, Option<String>) {
        (
            self.vault_wallet
                .public_descriptor(KeychainKind::External)
                .to_string(),
            self.payment_wallet
                .as_ref()
                .map(|w| w.public_descriptor(KeychainKind::External).to_string()),
        )
    }
    /// Capture complete current ownership and value evidence before releasing the wallet lock.
    pub fn ord_chain_context(&self) -> OrdChainContext {
        let mut outputs = HashMap::new();
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.iter()) {
            for u in self.current_unspent(wallet) {
                let height = match u.chain_position {
                    bdk_chain::ChainPosition::Confirmed { anchor, .. } => {
                        Some(anchor.block_id.height)
                    }
                    bdk_chain::ChainPosition::Unconfirmed { .. } => None,
                };
                outputs.insert(
                    u.outpoint.to_string(),
                    (height, u.txout.value.to_sat(), u.txout.script_pubkey),
                );
            }
        }
        OrdChainContext {
            network: self.vault_wallet.network(),
            identity: self.ord_context_identity(),
            account_generation: self.account_generation(),
            chain_generation: self.chain_state_generation(),
            observed_at: self.chain_observed_at_unix,
            wallet_height: self.chain_tip_height(),
            tip: self.vault_wallet.latest_checkpoint(),
            etchings: self.verified_etchings.clone(),
            inscriptions: self.verified_inscriptions.clone(),
            outputs,
            selection: None,
            state: self.ord_state.clone(),
        }
    }
    /// Atomically apply only the sealed result for this exact wallet and current chain observation.
    pub fn apply_reconciled_ord_holdings(
        &mut self,
        result: ReconciledOrdHoldings,
    ) -> Result<usize, String> {
        let current = self.ord_chain_context();
        let context = result.context;
        if context.network != current.network
            || context.identity != current.identity
            || context.account_generation != current.account_generation
            || context.chain_generation != current.chain_generation
            || context.observed_at.is_none()
            || context.observed_at != current.observed_at
            || context.wallet_height != current.wallet_height
            || context.tip.block_id() != current.tip.block_id()
            || !context.state.same_read(&current.state)
            || context.outputs != current.outputs
        {
            return Err("Stale Ord reconciliation result".into());
        }
        let provider = result.provider;
        let assets = result.assets;
        let count = self.apply_complete_verified_ordinals_update_with_rare_sats(
            assets.inscriptions,
            assets.protected_outpoints,
            assets.rune_balances,
            assets.rare_sat_outpoints,
            assets.outpoint_runes,
            assets.rune_infos,
            result.classified,
            context.chain_generation,
        )?;
        self.verified_etchings = result.verified_etchings;
        self.verified_inscriptions = result.verified_inscriptions;
        self.ord_state = OrdState::default();
        if let Some(base) = context.state.read.filter(|_| !result.classes.is_empty()) {
            self.ord_state.previous = Some(Arc::new(Snapshot {
                base,
                ord: provider.clone(),
                network: context.network,
                account_generation: context.account_generation,
                chain_generation: context.chain_generation,
                asset_generation: self.asset_data_generation(),
                anchor: context.tip.block_id(),
                coins: context.outputs,
                classes: result.classes,
            }));
        }
        self.idle_refresh.ord_applied(provider);
        Ok(count)
    }
}

impl OrdClient {
    /// Resolve exactly the trusted current outputs; lagging or unconfirmed outputs stay protected.
    /// This proves classification of the chain-owned set, not independent address-inventory agreement.
    pub async fn reconcile_chain_holdings(
        &self,
        context: OrdChainContext,
    ) -> Result<ReconciledOrdHoldings, OrdError> {
        let ord_height = self.get_indexing_height().await?;
        self.reconcile_at_height(context, ord_height).await
    }

    pub(crate) async fn reconcile_at_height(
        &self,
        context: OrdChainContext,
        ord_height: u32,
    ) -> Result<ReconciledOrdHoldings, OrdError> {
        if ord_height < context.wallet_height.saturating_sub(2) {
            return Err(BackendFailureV1::new(
                BackendDependencyV1::Ord,
                BackendOperationV1::BlockHeight,
                BackendFailureCategoryV1::Unavailable,
            )
            .with_upstream_code("index_lag")
            .into());
        }
        // A newly constructed / failed-sync wallet is not evidence of empty holdings.
        if context.observed_at.is_none_or(|at| at > wasm_now_secs()) {
            return Err(OrdError::RareSatProtectionUnverified {
                reason: "chain-not-observed",
            });
        }
        let mut queryable = Vec::new();
        let mut scripts = HashMap::new();
        let mut pending: HashSet<OutPoint> = HashSet::new();
        for (op, (height, value, script)) in &context.outputs {
            if height.is_some_and(|h| h <= ord_height) {
                queryable.push((op.clone(), *value));
                scripts.insert(op.clone(), script.clone());
            } else {
                pending.insert(op.parse().map_err(|_| OrdError::InvalidRequest)?);
            }
        }
        let classified: HashSet<OutPoint> = queryable
            .iter()
            .map(|(op, _)| op.parse().map_err(|_| OrdError::InvalidRequest))
            .collect::<Result<_, _>>()?;
        let provider = self.configured_base_url();
        let at_tip = context.wallet_height > 0 && ord_height >= context.wallet_height;
        let incremental = at_tip && context.state.read.is_some() && !queryable.is_empty();
        let mut classes = if incremental {
            context.retained(provider)
        } else {
            Vec::new()
        };
        let reused = !classes.is_empty();
        if reused {
            for class in &classes {
                scripts
                    .remove(&class.outpoint)
                    .ok_or(OrdError::InvalidRequest)?;
            }
            queryable.retain(|(op, _)| scripts.contains_key(op));
        }
        // Sort only the delta for reproducible requests.
        queryable.sort_by(|a, b| a.0.cmp(&b.0));
        let cached_etchings = context
            .etchings
            .as_ref()
            .and_then(|cache| cache.eligible(provider, context.network, &context.tip))
            .filter(|_| at_tip);
        let cached_inscriptions = context
            .inscriptions
            .as_ref()
            .and_then(|cache| cache.eligible(provider, context.network, &context.tip))
            .filter(|_| at_tip);
        let empty = HashMap::new();
        let mut assets = self
            .resolve_wallet_outputs(
                &queryable,
                &scripts,
                context.network,
                super::client::ResolutionHints {
                    identities: Some(cached_etchings.unwrap_or(&empty)),
                    cached_inscriptions,
                    selection: context.selection.as_ref(),
                },
                &mut classes,
            )
            .await?;
        if classes.len() != classified.len() {
            return Err(OrdError::InvalidRequest);
        }
        // An etching cannot postdate the confirmed output that holds it.
        for (op, held) in &assets.outpoint_runes {
            let height = context
                .outputs
                .get(&op.to_string())
                .and_then(|v| v.0)
                .ok_or_else(rune_cache::invalid)?;
            let mut seen = HashSet::new();
            for (id, _) in held {
                if !seen.insert(id) {
                    return Err(rune_cache::invalid());
                }
                let parsed = id
                    .parse::<ordinals::RuneId>()
                    .map_err(|_| rune_cache::invalid())?;
                if parsed.block == 0
                    || parsed.block > u64::from(height)
                    || parsed.to_string() != *id
                {
                    return Err(rune_cache::invalid());
                }
            }
        }
        // A checkpoint at or above every etching/inscription commits to their positions.
        // Require Ord and the captured BDK chain to agree after resolving the
        // live outputs. Never publish a cache hit on missing or conflicting proof.
        let need_checkpoint = at_tip
            && (incremental || !assets.rune_infos.is_empty() || !assets.inscriptions.is_empty());
        let checkpoint_matched =
            need_checkpoint && self.matches_checkpoint(context.tip.block_id()).await?;
        if reused && !checkpoint_matched {
            return Err(OrdError::RareSatProtectionUnverified {
                reason: "missing-chain-checkpoint",
            });
        }
        if !incremental || !checkpoint_matched {
            classes.clear();
        }
        let verified_etchings = if at_tip && !assets.rune_infos.is_empty() {
            if checkpoint_matched {
                Some(Arc::new(RuneCache::new(
                    provider,
                    context.network,
                    context.tip.block_id(),
                    &assets.rune_infos,
                )?))
            } else if cached_etchings.is_some() {
                return Err(rune_cache::invalid());
            } else {
                None
            }
        } else {
            None
        };
        let verified_inscriptions = if at_tip && !assets.inscriptions.is_empty() {
            if checkpoint_matched {
                Some(Arc::new(InscriptionCache::new(
                    provider,
                    context.network,
                    context.tip.block_id(),
                    &assets.inscriptions,
                    &context.outputs,
                )?))
            } else if cached_inscriptions.is_some() {
                return Err(inscription_cache::invalid());
            } else {
                None
            }
        } else {
            None
        };
        assets.protected_outpoints.extend(pending);
        Ok(ReconciledOrdHoldings {
            provider: provider.to_owned(),
            verified_etchings,
            verified_inscriptions,
            context,
            assets,
            classified,
            classes,
            ord_height,
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{WalletBuilder, ZincMnemonic};
    fn wallet() -> ZincWallet {
        let mnemonic = ZincMnemonic::parse("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
        let mut wallet = WalletBuilder::from_mnemonic(Network::Regtest, &mnemonic)
            .build()
            .unwrap();
        wallet.chain_observed_at_unix = Some(wasm_now_secs());
        wallet
    }
    async fn empty_result(wallet: &ZincWallet) -> ReconciledOrdHoldings {
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        let height = server
            .mock("GET", "/blockheight")
            .with_body("0")
            .expect(1)
            .create_async()
            .await;
        let outputs = server
            .mock("POST", "/outputs")
            .expect(0)
            .create_async()
            .await;
        let result = OrdClient::new(server.url())
            .reconcile_chain_holdings(wallet.ord_chain_context())
            .await
            .unwrap();
        height.assert_async().await;
        outputs.assert_async().await;
        result
    }
    #[tokio::test]
    async fn reconciliation_empty_observed_chain_is_valid_but_unsynced_is_not() {
        let mut wallet = wallet();
        let result = empty_result(&wallet).await;
        assert_eq!(wallet.apply_reconciled_ord_holdings(result).unwrap(), 0);
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        server
            .mock("GET", "/blockheight")
            .with_body("0")
            .create_async()
            .await;
        let outputs = server
            .mock("POST", "/outputs")
            .expect(0)
            .create_async()
            .await;
        wallet.chain_observed_at_unix = None;
        assert!(OrdClient::new(server.url())
            .reconcile_chain_holdings(wallet.ord_chain_context())
            .await
            .is_err());
        outputs.assert_async().await;
    }
    #[tokio::test]
    async fn reconciliation_rejects_changed_account_chain_identity_and_observation() {
        for change in [
            "account",
            "chain",
            "identity",
            "network",
            "observation",
            "ownership",
        ] {
            let mut wallet = wallet();
            let mut result = empty_result(&wallet).await;
            match change {
                "account" => result.context.account_generation += 1,
                "chain" => result.context.chain_generation += 1,
                "identity" => result.context.identity.0.push('x'),
                "network" => result.context.network = Network::Bitcoin,
                "observation" => result.context.observed_at = None,
                "ownership" => {
                    result.context.outputs.insert(
                        format!("{}:0", "22".repeat(32)),
                        (Some(0), 330, ScriptBuf::new()),
                    );
                }
                _ => unreachable!(),
            }
            assert!(
                wallet.apply_reconciled_ord_holdings(result).is_err(),
                "{change}"
            );
            assert!(!wallet.ordinals_verified);
        }
    }
    #[tokio::test]
    async fn reconciliation_preserves_pending_and_above_indexer_outputs() {
        let wallet = wallet();
        let mut context = wallet.ord_chain_context();
        let pending = format!("{}:0", "22".repeat(32));
        let ahead = format!("{}:0", "33".repeat(32));
        context
            .outputs
            .insert(pending.clone(), (None, 330, ScriptBuf::new()));
        context
            .outputs
            .insert(ahead.clone(), (Some(1), 330, ScriptBuf::new()));
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        server
            .mock("GET", "/blockheight")
            .with_body("0")
            .create_async()
            .await;
        let outputs = server
            .mock("POST", "/outputs")
            .expect(0)
            .create_async()
            .await;
        let result = OrdClient::new(server.url())
            .reconcile_chain_holdings(context)
            .await
            .unwrap();
        assert!(result.classified.is_empty());
        assert_eq!(
            result.assets.protected_outpoints,
            [pending.parse().unwrap(), ahead.parse().unwrap()].into()
        );
        outputs.assert_async().await;
    }
    #[tokio::test]
    async fn reconciliation_lag_fails_without_fetching_outputs() {
        let mut context = wallet().ord_chain_context();
        context.wallet_height = 3;
        let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
        server
            .mock("GET", "/blockheight")
            .with_body("0")
            .create_async()
            .await;
        let outputs = server
            .mock("POST", "/outputs")
            .expect(0)
            .create_async()
            .await;
        let error = OrdClient::new(server.url())
            .reconcile_chain_holdings(context)
            .await
            .err()
            .unwrap();
        assert!(matches!(error, OrdError::Backend(_)));
        outputs.assert_async().await;
    }
}
