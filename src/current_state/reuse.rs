//! One-shot hints for the Esplora transport. BDK owns transaction history.
//! A hint cannot add an outpoint, supply a status or authorize a spend.
use super::{CurrentStateSnapshot, FundingSnapshotLimits};
use crate::builder::{SyncRequestType, ZincWallet};
use bdk_chain::ConfirmationBlockTime;
use bitcoin::{ScriptBuf, Transaction, Txid};
use esplora_client::{PrevOut, Tx, TxStatus, Vin, Vout};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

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
}

impl From<SyncRequestType> for EsploraRequest {
    fn from(request: SyncRequestType) -> Self {
        Self {
            request,
            bodies: Bodies::new(),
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
            EsploraRequest { request, bodies }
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
    tx: Arc<Transaction>,
    anchor: ConfirmationBlockTime,
    prevouts: Vec<PrevOut>,
    fee: u64,
}

// Cap preparation independently of the fetched snapshot. Keep only Arc handles
// to full transactions. Bound the prevout copies made under the wallet lock as
// well as the decoded witness vectors constructed later outside that lock.
fn capture(owner: &ZincWallet, role: &bdk_wallet::Wallet, state: &CurrentStateSnapshot) -> Bodies {
    let limits = FundingSnapshotLimits::DEFAULT;
    let mut bodies = Bodies::new();
    if state.outputs.len() > limits.outputs {
        return bodies;
    }
    let graph = role.tx_graph();
    let mut budget = limits.retained_bytes / 4;
    let mut previous = None;
    for (op, output) in &state.outputs {
        if bodies.len() >= limits.transactions {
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
            .total_size()
            .saturating_add(tx.input.len().saturating_mul(std::mem::size_of::<Vin>()))
            .saturating_add(tx.output.len().saturating_mul(std::mem::size_of::<Vout>()));
        let Some(mut remaining) = budget.checked_sub(cost) else {
            continue;
        };
        let Ok(fee) = graph.calculate_fee(&tx) else {
            continue;
        };
        let Some(prevouts) = tx
            .input
            .iter()
            .map(|i| {
                let prev = graph.get_txout(i.previous_output)?;
                remaining = remaining
                    .checked_sub(
                        i.witness
                            .len()
                            .checked_mul(std::mem::size_of::<Vec<u8>>())?,
                    )?
                    .checked_sub(prev.script_pubkey.len())?;
                Some(PrevOut {
                    value: prev.value.to_sat(),
                    scriptpubkey: prev.script_pubkey.clone(),
                })
            })
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        budget = remaining;
        bodies.insert(
            op.txid,
            KnownBody {
                tx,
                anchor,
                prevouts,
                fee: fee.to_sat(),
            },
        );
    }
    bodies
}

impl KnownBody {
    // Adapt to the operation-local BDK Esplora snapshot. The caller rechecks
    // the computed txid and every requested output exactly as for remote data.
    // A txid does not commit to witness data. This is not Ord or signing evidence.
    pub(super) fn for_status(self, id: Txid, fresh: &TxStatus) -> Option<Tx> {
        let a = self.anchor;
        if !fresh.confirmed
            || fresh.block_height != Some(a.block_id.height)
            || fresh.block_hash != Some(a.block_id.hash)
            || fresh.block_time != Some(a.confirmation_time)
        {
            return None;
        }
        let tx = self.tx;
        Some(Tx {
            txid: id,
            version: tx.version.0,
            locktime: tx.lock_time.to_consensus_u32(),
            vin: tx
                .input
                .iter()
                .zip(self.prevouts)
                .map(|(i, prevout)| Vin {
                    txid: i.previous_output.txid,
                    vout: i.previous_output.vout,
                    prevout: Some(prevout),
                    scriptsig: i.script_sig.clone(),
                    witness: i.witness.to_vec(),
                    sequence: i.sequence.to_consensus_u32(),
                    is_coinbase: false,
                })
                .collect(),
            vout: tx
                .output
                .iter()
                .map(|o| Vout {
                    value: o.value.to_sat(),
                    scriptpubkey: o.script_pubkey.clone(),
                })
                .collect(),
            size: tx.total_size(),
            weight: tx.weight().to_wu(),
            status: fresh.clone(),
            fee: self.fee,
        })
    }
}
