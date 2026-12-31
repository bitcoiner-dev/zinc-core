//! In-memory evidence for selected outputs of an isolated software signer.
//! These observations authorize neither sync nor persistence and do not
//! establish account-wide verification.
use super::{
    wasm_now_secs, OrdChainContext, OrdClient, OrdState, OutPoint, ReadProvider, Snapshot,
    ZincWallet,
};
use crate::{
    ancestry, builder::configured_esplora_client, review_authority::review_evidence_is_fresh,
};
use bdk_chain::{BlockId, ChainPosition};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

const INVALID: &str = "scope.invalid_selection";
const STALE: &str = "scope.stale_checkpoint";
const UNAVAILABLE: &str = "scope.unavailable";
const UNSAFE: &str = "scope.assets_unverified";

impl ZincWallet {
    /// Reverify selected confirmed outputs of an isolated software signer.
    /// Supply 1–32 distinct outpoints, including at least one carrier.
    /// `Some(id)` requires exactly that inscription. `None` requires a clean
    /// fee input. Use a disposable wallet restored from an authenticated
    /// checkpoint. Never install or persist it, even after failure or cancellation.
    ///
    /// This grants no generic signing or construction authority. A signature
    /// still requires the normal independent authorization review of its PSBT.
    pub async fn verify_transaction_scope(
        &mut self,
        inputs: &[(OutPoint, Option<String>)],
        ord: &OrdClient,
        esplora_url: &str,
        batch_outspends: bool,
    ) -> Result<(), String> {
        self.transaction_inputs = Some(Box::default());
        self.invalidate_interoperability_reviews();
        self.invalidate_asset_state();
        if self.is_syncing || !self.signer.is_seed() || !(1..=32).contains(&inputs.len()) {
            return Err(INVALID.into());
        }
        let mut selected = BTreeMap::new();
        let mut ids = HashSet::new();
        for (op, id) in inputs {
            if selected.insert(*op, id.as_deref()).is_some() {
                return Err(INVALID.into());
            }
            if let Some(id) = id {
                if id.len() > 75
                    || !id.split_once('i').is_some_and(|(tx, index)| {
                        tx.parse::<bitcoin::Txid>()
                            .is_ok_and(|txid| txid.to_string() == tx)
                            && index.parse::<u32>().is_ok_and(|n| n.to_string() == index)
                    })
                    || !ids.insert(id.as_str())
                {
                    return Err(INVALID.into());
                }
            }
        }
        if ids.is_empty() {
            return Err(INVALID.into());
        }

        // Reuse authenticated parent bytes and confirmations only when the old
        // chain checkpoint still belongs to this backend's chain. Unspentness
        // is never inferred from the checkpoint.
        self.transaction_inputs = Some(selected.keys().copied().collect());
        let previous = self.vault_wallet.latest_checkpoint();
        let mut outputs = HashMap::new();
        let mut widths = BTreeMap::new();
        let mut txouts = BTreeMap::new();
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.iter()) {
            if wallet.latest_checkpoint().block_id() != previous.block_id() {
                return Err(STALE.into());
            }
            for u in self.current_unspent(wallet) {
                let ChainPosition::Confirmed { anchor, .. } = u.chain_position else {
                    return Err(STALE.into());
                };
                let block = anchor.block_id;
                let parent = wallet.tx_graph().get_tx(u.outpoint.txid).ok_or(STALE)?;
                if previous
                    .get(block.height)
                    .is_none_or(|cp| cp.block_id() != block)
                    || (widths
                        .insert(u.outpoint.txid, parent.output.len())
                        .is_none()
                        && parent.compute_txid() != u.outpoint.txid)
                    || txouts.insert(u.outpoint, u.txout.clone()).is_some()
                    || parent.output.get(u.outpoint.vout as usize) != Some(&u.txout)
                    || !wallet.is_mine(u.txout.script_pubkey.clone())
                    || (parent.is_coinbase() && previous.height().saturating_sub(block.height) < 99)
                    || outputs
                        .insert(
                            u.outpoint.to_string(),
                            (
                                Some(block.height),
                                u.txout.value.to_sat(),
                                u.txout.script_pubkey,
                            ),
                        )
                        .is_some()
                {
                    return Err(STALE.into());
                }
            }
        }
        if outputs.len() != selected.len() {
            return Err(STALE.into());
        }

        let observed = wasm_now_secs();
        let base = esplora_url.trim_end_matches('/');
        let chain = configured_esplora_client(base).map_err(|_| UNAVAILABLE)?;
        let (height, indexed) =
            futures_util::future::join(ancestry::height(&chain), ord.get_indexing_height()).await;
        let height = height.map_err(|_| UNAVAILABLE)?;
        let indexed = indexed.map_err(|_| UNAVAILABLE)?;
        if height < previous.height() || indexed < height {
            return Err(STALE.into());
        }
        let hash = ancestry::block_hash(&chain, previous.height())
            .await
            .map_err(|_| UNAVAILABLE)?;
        if hash != previous.hash() {
            return Err(STALE.into());
        }
        let tip = if height == previous.height() {
            previous
        } else {
            let hash = ancestry::block_hash(&chain, height)
                .await
                .map_err(|_| UNAVAILABLE)?;
            previous.push(BlockId { height, hash }).map_err(|_| STALE)?
        };

        crate::current_state::check_unspent(
            &chain,
            &widths,
            &txouts,
            batch_outspends && txouts.len() > 1,
            4,
        )
        .await
        .map_err(|_| STALE)?;

        let provider = Arc::new(ReadProvider::Esplora(base.to_owned()));
        let context = OrdChainContext {
            network: self.network(),
            identity: self.ord_context_identity(),
            account_generation: self.account_generation(),
            chain_generation: self.chain_state_generation(),
            observed_at: Some(observed),
            wallet_height: height,
            tip,
            etchings: None,
            inscriptions: None,
            selection: Some(inputs.iter().cloned().collect()),
            outputs,
            state: OrdState {
                read: Some(provider.clone()),
                ..Default::default()
            },
        };
        let result = ord
            .clone()
            .with_bounded_ancestry_assets()
            .reconcile_at_height(context, indexed)
            .await
            .map_err(|_| UNSAFE)?;
        let assets = result.assets;
        if result.classes.len() != selected.len()
            || !assets.rare_sat_outpoints.is_empty()
            || !assets.outpoint_runes.is_empty()
            || !assets.rune_balances.is_empty()
            || assets.inscriptions.len() != ids.len()
            || assets.protected_outpoints.len() != ids.len()
            || assets.inscriptions.iter().any(|i| {
                !ids.remove(i.id.as_str())
                    || selected.get(&i.satpoint.outpoint) != Some(&Some(i.id.as_str()))
                    || !assets.protected_outpoints.contains(&i.satpoint.outpoint)
            })
        {
            return Err(UNSAFE.into());
        }
        let context = result.context;
        self.apply_complete_verified_ordinals_update_with_rare_sats(
            assets.inscriptions,
            assets.protected_outpoints,
            assets.rune_balances,
            assets.rare_sat_outpoints,
            assets.outpoint_runes,
            assets.rune_infos,
            result.classified,
            context.chain_generation,
        )?;
        self.ordinals_observed_at_unix = Some(observed);
        self.ord_state.scope_batch = batch_outspends;
        self.ord_state.scoped = Some(Arc::new(Snapshot {
            base: provider,
            ord: result.provider,
            network: context.network,
            account_generation: context.account_generation,
            chain_generation: context.chain_generation,
            asset_generation: self.asset_data_generation(),
            anchor: context.tip.block_id(),
            coins: context.outputs,
            classes: result.classes,
        }));
        if self
            .verified_sat_ranges(ord.configured_base_url(), base)
            .is_none()
        {
            self.invalidate_asset_state();
            return Err(UNSAFE.into());
        }
        Ok(())
    }

    /// True only for the short-lived, selected inputs on a detached signer.
    pub fn transaction_scope_verified(&self) -> bool {
        self.transaction_scope_tip().is_some()
    }

    /// Tip checked against both chain and Ord, independent of the persisted
    /// account's (potentially older) discovery checkpoint.
    pub fn transaction_scope_tip(&self) -> Option<(u32, bitcoin::BlockHash)> {
        let snapshot = self.ord_state.scoped.as_ref()?;
        let at = self.ordinals_observed_at_unix?;
        (self.signer.is_seed()
            && !self.is_syncing
            && review_evidence_is_fresh(at, wasm_now_secs())
            && snapshot.network == self.network()
            && snapshot.account_generation == self.account_generation()
            && snapshot.chain_generation == self.chain_state_generation()
            && snapshot.asset_generation == self.asset_data_generation()
            && snapshot.classes.len() == self.classified_outpoints.len())
        .then_some((snapshot.anchor.height, snapshot.anchor.hash))
    }

    pub(crate) fn scope_policy(&self) -> Option<(String, bool)> {
        let snapshot = self.ord_state.scoped.as_ref()?;
        Some((
            crate::sale::sources(&snapshot.ord, snapshot.base.esplora()?),
            self.ord_state.scope_batch,
        ))
    }
}
