//! Single-address profiles already contain a Taproot *output* key. The
//! descriptor wallet supplies persistence, `LocalChain` and `TxGraph`, but its
//! `tr()` descriptor would tweak that key again. Use BDK's exact-script index
//! for these profiles, including history and canonical output selection.
use super::ZincWallet;
use bdk_chain::{spk_txout::SpkTxOutIndex, CanonicalizationParams};
use bdk_wallet::{KeychainKind, LocalOutput, Wallet, WalletTx};
use bitcoin::{Address, Network};

pub(crate) type ScriptIndex = SpkTxOutIndex<(KeychainKind, u32)>;

pub(crate) fn identity(network: Network, address: &Address) -> String {
    format!(
        "{network}:watch-script-v1:{}",
        address.script_pubkey().to_hex_string()
    )
}

impl ZincWallet {
    pub(crate) fn role_index<'a>(&'a self, wallet: &'a Wallet) -> &'a ScriptIndex {
        // A single-address watch has exactly one role. A locked seed wallet
        // can have a watch signer too, but must retain its own HD indexes.
        self.watch_index
            .as_deref()
            .unwrap_or_else(|| wallet.spk_index().inner())
    }

    pub(super) fn rebuild_watch_index(&mut self) {
        let Some(index) = self.watch_index.as_mut() else {
            return;
        };
        let mut exact = ScriptIndex::default();
        exact.insert_spk(
            (KeychainKind::External, 0),
            self.signer
                .watched_address()
                .expect("watch profile")
                .script_pubkey(),
        );
        for (op, output) in self.vault_wallet.tx_graph().all_txouts() {
            exact.scan_txout(op, output);
        }
        **index = exact;
    }

    pub(crate) fn role_transactions<'a>(
        &'a self,
        wallet: &'a Wallet,
    ) -> impl Iterator<Item = WalletTx<'a>> + 'a {
        let index = self.role_index(wallet);
        wallet
            .tx_graph()
            .list_canonical_txs(
                wallet.local_chain(),
                wallet.latest_checkpoint().block_id(),
                CanonicalizationParams::default(),
            )
            .filter(move |tx| index.is_relevant(&tx.tx_node.tx))
    }

    pub(crate) fn role_unspent<'a>(
        &'a self,
        wallet: &'a Wallet,
    ) -> impl Iterator<Item = LocalOutput> + 'a {
        // Narrow at the BDK index so repeated reads of the detached signer
        // never materialize, annotate or derive addresses for unrelated coins.
        let index = self.role_index(wallet);
        let all = self
            .transaction_inputs
            .is_none()
            .then(|| index.outpoints().iter().copied());
        let selected = self.transaction_inputs.iter().flat_map(|inputs| {
            inputs
                .iter()
                .filter_map(|op| index.txout(*op).map(|(key, _)| (*key, *op)))
        });
        wallet
            .tx_graph()
            .filter_chain_unspents(
                wallet.local_chain(),
                wallet.latest_checkpoint().block_id(),
                CanonicalizationParams::default(),
                all.into_iter().flatten().chain(selected),
            )
            .map(|((keychain, derivation_index), out)| LocalOutput {
                outpoint: out.outpoint,
                txout: out.txout,
                chain_position: out.chain_position,
                keychain,
                derivation_index,
                is_spent: out.spent_by.is_some(),
            })
    }
}

// BDK's descriptor-based input check cannot see raw watched scripts. Verify
// their pending spends against the same public prevouts before mutating the
// graph. Reject the entire read on failure, including any conflicting evictions.
impl ZincWallet {
    pub(super) fn check_watch_spends(&self, update: &bdk_wallet::Update) -> Result<(), String> {
        use bdk_wallet::miniscript::Interpreter;
        use bitcoin::{secp256k1::Secp256k1, sighash::Prevouts};
        use std::collections::{BTreeMap, BTreeSet};

        let Some(index) = self.watch_index.as_ref() else {
            return Ok(());
        };
        let graph = self.vault_wallet.tx_graph();
        let mut chain = self.vault_wallet.local_chain().clone();
        if let Some(cp) = update.chain.clone() {
            chain.apply_update(cp).map_err(|e| e.to_string())?;
        }
        let delta = &update.tx_update;
        let anchored = |a: &bdk_chain::ConfirmationBlockTime| {
            chain
                .get(a.block_id.height)
                .is_some_and(|cp| cp.block_id() == a.block_id)
        };
        let confirmed: BTreeSet<_> = delta
            .anchors
            .iter()
            .filter(|(a, _)| anchored(a))
            .map(|(_, id)| *id)
            .collect();
        let mut candidates: BTreeMap<_, _> = delta
            .txs
            .iter()
            .map(|tx| (tx.compute_txid(), tx.clone()))
            .collect();
        for (id, _) in &delta.seen_ats {
            if let Some(tx) = graph.get_tx(*id) {
                candidates.entry(*id).or_insert(tx);
            }
        }
        let secp = Secp256k1::verification_only();
        for (id, tx) in &candidates {
            if confirmed.contains(id)
                || graph
                    .all_anchors()
                    .get(id)
                    .is_some_and(|anchors| anchors.iter().any(anchored))
            {
                continue;
            }
            let prev: Vec<_> = tx
                .input
                .iter()
                .map(|input| {
                    let op = input.previous_output;
                    graph
                        .get_txout(op)
                        .or_else(|| candidates.get(&op.txid)?.output.get(op.vout as usize))
                        .or_else(|| delta.txouts.get(&op))
                })
                .collect();
            let all: Option<Vec<_>> = prev.iter().copied().collect();
            for (vin, (input, output)) in tx.input.iter().zip(prev).enumerate() {
                let Some(output) = output else { continue };
                if index.index_of_spk(output.script_pubkey.clone()).is_none() {
                    continue;
                }
                let error = "Unverified pending spend of watched Taproot output";
                let interpreter = Interpreter::from_txdata(
                    &output.script_pubkey,
                    &input.script_sig,
                    &input.witness,
                    input.sequence,
                    tx.lock_time,
                )
                .map_err(|_| error)?;
                let prevouts = match &all {
                    Some(outputs) => Prevouts::All(outputs),
                    None => Prevouts::One(vin, output),
                };
                if !interpreter
                    .iter(&secp, tx, vin, &prevouts)
                    .all(|step| step.is_ok())
                {
                    return Err(error.into());
                }
            }
        }
        Ok(())
    }
}
