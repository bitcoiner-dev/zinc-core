//! One-shot hints for the Esplora transport. BDK owns transaction history.
//! A hint cannot add an outpoint, supply a status or authorize a spend.
use super::{funding::Body, CurrentStateSnapshot};
use crate::builder::{SyncRequestType, ZincWallet};
use bdk_chain::ConfirmationBlockTime;
use bitcoin::{ScriptBuf, Txid};
use esplora_client::TxStatus;
use std::collections::{BTreeMap, BTreeSet};

/// Prepared Esplora reads. No wallet guard is held during network I/O.
pub struct EsploraSyncRequest {
    pub taproot: EsploraRequest,
    pub payment: Option<EsploraRequest>,
    pub active_scripts: BTreeSet<ScriptBuf>,
}

/// A role's request and its optional, bounded funding bodies. Construct via
/// [`ZincWallet::prepare_esplora_requests`]. Bare requests remain supported.
pub struct EsploraRequest {
    pub(super) request: SyncRequestType,
    pub(super) bodies: Bodies,
    pub(super) previous: super::consistency::Previous,
}

impl From<SyncRequestType> for EsploraRequest {
    fn from(request: SyncRequestType) -> Self {
        Self {
            request,
            bodies: Bodies::new(),
            previous: Default::default(),
        }
    }
}

impl ZincWallet {
    /// Like [`Self::prepare_requests`], with transaction hints for Esplora.
    /// Only previously current outputs in this wallet role are candidates.
    /// Full scans and wallets without an authoritative previous snapshot
    /// use the ordinary network path.
    pub fn prepare_esplora_requests(&self, force_full: bool) -> EsploraSyncRequest {
        let requests = self.prepare_requests(force_full);
        let prepare = |role: &bdk_wallet::Wallet, request: SyncRequestType| {
            let bodies = match (&request, self.current_state.as_ref()) {
                (SyncRequestType::Incremental(_), Some(state)) => capture(self, role, state),
                _ => Bodies::new(),
            };
            let previous = self
                .current_state
                .as_ref()
                .map(|state| super::consistency::Previous::capture(role, state))
                .unwrap_or_default();
            EsploraRequest {
                request,
                bodies,
                previous,
            }
        };
        EsploraSyncRequest {
            taproot: prepare(&self.vault_wallet, requests.taproot),
            payment: requests
                .payment
                .zip(self.payment_wallet.as_ref())
                .map(|(req, role)| prepare(role, req)),
            active_scripts: requests.active_scripts,
        }
    }
}

pub(super) type Bodies = BTreeMap<Txid, KnownBody>;

pub(super) struct KnownBody {
    body: Body,
    anchor: ConfirmationBlockTime,
}

// The transaction is shared with BDK. Charge only the new prevout storage
// against the original 8 MiB preparation budget, never unrelated outputs.
// A missing hint means one network read. It cannot invalidate other hits.
const MAX_HINTS: usize = 16_384;
const PREVOUT_BUDGET: usize = 8 * 1024 * 1024;
fn capture(owner: &ZincWallet, role: &bdk_wallet::Wallet, state: &CurrentStateSnapshot) -> Bodies {
    let mut bodies = Bodies::new();
    let graph = role.tx_graph();
    let mut budget = PREVOUT_BUDGET;
    let mut previous = None;
    for (op, output) in &state.outputs {
        if bodies.len() >= MAX_HINTS {
            break;
        }
        if previous == Some(op.txid)
            || owner
                .role_index(role)
                .index_of_spk(output.script_pubkey.clone())
                .is_none()
        {
            continue;
        }
        previous = Some(op.txid);
        let Some(node) = graph.get_tx_node(op.txid) else {
            continue;
        };
        // BDK keeps orphaned anchors after a reorg. Require a single
        // matching checkpoint on today's chain and bound historical lookups.
        if node.anchors.len() > 8 {
            continue;
        }
        let mut canonical = node.anchors.iter().filter(|a| {
            role.local_chain()
                .get(a.block_id.height)
                .is_some_and(|cp| cp.block_id() == a.block_id)
        });
        let Some(&anchor) = canonical.next() else {
            continue;
        };
        if canonical.next().is_some()
            || node.tx.output.get(op.vout as usize) != Some(output)
            || node.tx.is_coinbase()
        {
            continue;
        }
        let tx = node.tx;
        let cost = tx
            .input
            .len()
            .saturating_mul(std::mem::size_of::<(bitcoin::OutPoint, bitcoin::TxOut)>());
        let Some(mut remaining) = budget.checked_sub(cost) else {
            continue;
        };
        if graph.calculate_fee(&tx).is_err() {
            continue;
        }
        let Some(prevouts) = tx
            .input
            .iter()
            .map(|i| {
                let prev = graph.get_txout(i.previous_output)?;
                remaining = remaining.checked_sub(prev.script_pubkey.len())?;
                Some((i.previous_output, prev.clone()))
            })
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        budget = remaining;
        bodies.insert(
            op.txid,
            KnownBody {
                body: Body { tx, prevouts },
                anchor,
            },
        );
    }
    bodies
}

impl KnownBody {
    pub(super) fn matches_status(&self, fresh: &TxStatus) -> bool {
        let a = self.anchor;
        fresh.confirmed
            && fresh.block_height == Some(a.block_id.height)
            && fresh.block_hash == Some(a.block_id.hash)
            && fresh.block_time == Some(a.confirmation_time)
    }

    // A txid does not commit to witness data. This is not Ord or signing evidence.
    pub(super) fn for_status(self, fresh: &TxStatus) -> Option<Body> {
        self.matches_status(fresh).then_some(self.body)
    }
}

/// Shallow transactions remain monitored after their last output disappears.
/// Reuse the BDK body only when a fresh status confirms the exact old anchor.
/// Anything omitted here stays on BDK's ordinary full-transaction path.
pub(super) async fn refresh_retired(
    client: &esplora_client::AsyncClient<super::SyncSleeper>,
    bodies: &mut Bodies,
    monitored: &[Txid],
    current: &std::collections::HashMap<Txid, TxStatus>,
    parallel: usize,
) -> Result<bdk_chain::TxUpdate<ConfirmationBlockTime>, super::CurrentStateError> {
    use futures_util::{stream, StreamExt, TryStreamExt};
    let mut update = bdk_chain::TxUpdate::default();
    let retired = monitored
        .iter()
        .copied()
        .filter(|id| !current.contains_key(id))
        .filter_map(|id| bodies.remove(&id).map(|known| (id, known)))
        .collect::<Vec<_>>();
    let reads = stream::iter(retired)
        .map(|(id, known)| async move {
            match client.get_tx_status(&id).await {
                Ok(status) if known.matches_status(&status) => Ok(Some((id, known))),
                Ok(_)
                | Err(esplora_client::Error::HttpResponse {
                    status: 404 | 405 | 501,
                    ..
                }) => Ok(None),
                Err(error) => Err(super::CurrentStateError::from(error)),
            }
        })
        .buffer_unordered(parallel);
    futures_util::pin_mut!(reads);
    while let Some(result) = reads.try_next().await? {
        if let Some((id, known)) = result {
            if known.body.tx.compute_txid() != id {
                return Err(super::CurrentStateError::Invalid(
                    "monitored transaction identity mismatch",
                ));
            }
            update.txs.push(known.body.tx);
            update.txouts.extend(known.body.prevouts);
            update.anchors.insert((known.anchor, id));
        }
    }
    Ok(update)
}
