//! Direct transfers may use only a separate, independently proven BTC return.
#[cfg(feature = "network")]
use super::{json_read, SyncSleeper};
use super::{
    rune_change, unavailable, CpfpAnchorCapture, OutPoint, TransferChange, ZincWallet, MAX_ROOTS,
};
#[cfg(any(feature = "network", test))]
use super::{BTreeMap, HashSet, Transaction, TxOut};

impl ZincWallet {
    /// Capture a proposed one-input child. Neither the caller nor the child
    /// supplies the parent body, ownership, allocation or clean classification.
    pub fn capture_rune_cpfp_anchor(
        &self,
        anchor: OutPoint,
        generation: u64,
        child: &bitcoin::Psbt,
    ) -> Result<CpfpAnchorCapture, String> {
        self.capture_transfer_change(anchor, generation, child, TransferChange::Rune)
    }

    /// Propose a child funded exclusively from post-transfer BTC change.
    pub fn capture_inscription_cpfp_anchor(
        &self,
        anchor: OutPoint,
        generation: u64,
        child: &bitcoin::Psbt,
    ) -> Result<CpfpAnchorCapture, String> {
        self.capture_transfer_change(anchor, generation, child, TransferChange::Inscription)
    }

    fn capture_transfer_change(
        &self,
        anchor: OutPoint,
        generation: u64,
        child: &bitcoin::Psbt,
        kind: TransferChange,
    ) -> Result<CpfpAnchorCapture, String> {
        let route = || match kind {
            TransferChange::Rune => "cpfp.anchor_rune_route".to_string(),
            TransferChange::Inscription => "cpfp.anchor_protected".to_string(),
        };
        let mut capture = self.capture_cpfp_anchor(anchor, generation)?;
        let tx = &capture.graph.get(&anchor.txid).ok_or_else(unavailable)?.tx;
        let output = tx
            .output
            .get(anchor.vout as usize)
            .ok_or_else(unavailable)?;
        let [input] = child.unsigned_tx.input.as_slice() else {
            return Err(route());
        };
        let [payment] = child.unsigned_tx.output.as_slice() else {
            return Err(route());
        };
        if capture.preserve_classified
            || input.previous_output != anchor
            || child.inputs.first().and_then(|i| i.witness_utxo.as_ref()) != Some(output)
            || !self.owns_output_script(&payment.script_pubkey)
            || payment.value < payment.script_pubkey.minimal_non_dust()
            || payment.value >= output.value
        {
            return Err(route());
        }
        match kind {
            TransferChange::Rune => rune_change::validate_layout(tx, anchor.vout, &capture.owned)?,
            TransferChange::Inscription => {
                if anchor.vout == 0
                    || anchor.vout as usize + 1 != tx.output.len()
                    || tx.input.len() < tx.output.len()
                    || tx.input.len() > MAX_ROOTS
                    || tx.output.iter().any(|out| out.script_pubkey.is_op_return())
                    || !capture.owned.contains(&output.script_pubkey)
                {
                    return Err(route());
                }
            }
        }
        capture.transfer_change = Some(kind);
        Ok(capture)
    }
}

#[cfg(feature = "network")]
pub(super) async fn verify(
    capture: &CpfpAnchorCapture,
    roots: &BTreeMap<OutPoint, TxOut>,
    clean: &BTreeMap<OutPoint, TxOut>,
    chain: &esplora_client::AsyncClient<SyncSleeper>,
    ord_url: &str,
) -> Result<(), String> {
    let tx = &capture
        .graph
        .get(&capture.anchor.txid)
        .ok_or_else(unavailable)?
        .tx;
    if roots.len() != tx.input.len() || clean.is_empty() {
        return Err(unavailable());
    }
    let utxos = roots
        .iter()
        .map(|(op, out)| (op.to_string(), out.value.to_sat()))
        .collect::<Vec<_>>();
    let scripts = roots
        .iter()
        .map(|(op, out)| (op.to_string(), out.script_pubkey.clone()))
        .collect();
    let assets = crate::ordinals::OrdClient::new(ord_url.to_owned())
        .with_bounded_ancestry_assets()
        .resolve_assets_for_owned_utxos(&utxos, &scripts, capture.network)
        .await
        .map_err(|_| unavailable())?;
    if !assets.rare_sat_outpoints.is_empty()
        || clean
            .keys()
            .any(|op| assets.protected_outpoints.contains(op))
    {
        return Err("cpfp.anchor_protected".into());
    }
    match capture.transfer_change.ok_or_else(unavailable)? {
        TransferChange::Rune => rune_change::verify(capture, tx, roots, &assets)?,
        TransferChange::Inscription => {
            verify_postage(tx, roots, &assets)?;
        }
    }
    let status: esplora_client::OutputStatus = json_read(
        chain,
        &format!(
            "/tx/{}/outspend/{}",
            capture.anchor.txid, capture.anchor.vout
        ),
    )
    .await?;
    if status.spent || status.txid.is_some() || status.vin.is_some() {
        return Err("cpfp.anchor_no_longer_pending".into());
    }
    Ok(())
}

// Zinc emits one equal-value output per carrier, in input order. This
// preserves the entire interval (including nonzero offsets) by induction.
// All trailing inputs must be clean, even if only used to pay the parent fee.
#[cfg(any(feature = "network", test))]
fn verify_postage(
    tx: &Transaction,
    roots: &BTreeMap<OutPoint, TxOut>,
    assets: &crate::ordinals::ResolvedAssets,
) -> Result<(), String> {
    let protected = || "cpfp.anchor_protected".to_string();
    let carriers: HashSet<_> = assets
        .inscriptions
        .iter()
        .map(|item| item.satpoint.outpoint)
        .collect();
    if carriers.is_empty()
        || carriers.len() + 1 != tx.output.len()
        || carriers != assets.protected_outpoints
        || !assets.outpoint_runes.is_empty()
        || !assets.rune_balances.is_empty()
        || !assets.rare_sat_outpoints.is_empty()
        || tx.input.len() <= carriers.len()
    {
        return Err(protected());
    }
    for (index, input) in tx.input.iter().enumerate() {
        let op = input.previous_output;
        let prev = roots.get(&op).ok_or_else(unavailable)?;
        if index < carriers.len() {
            let output = &tx.output[index];
            if !carriers.contains(&op)
                || output.value != prev.value
                || !output.script_pubkey.is_p2tr()
            {
                return Err(protected());
            }
        } else if carriers.contains(&op) {
            return Err(protected());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{hashes::Hash, Amount, ScriptBuf, TxIn, Txid};

    #[test]
    fn inscription_cpfp_requires_exact_carriers_before_clean_change() {
        let mut script = vec![0x51, 32];
        script.extend([1; 32]);
        let coin = |sats| TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::from_bytes(script.clone()),
        };
        let op = |n| OutPoint::new(Txid::all_zeros(), n);
        let roots = [
            (op(0), coin(10000)),
            (op(1), coin(8000)),
            (op(2), coin(20000)),
        ]
        .into();
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: (0..3)
                .map(|i| TxIn {
                    previous_output: op(i),
                    ..Default::default()
                })
                .collect(),
            output: vec![coin(10000), coin(8000), coin(19000)],
        };
        let mut assets = crate::ordinals::ResolvedAssets::default();
        for i in 0..2 {
            assets.protected_outpoints.insert(op(i));
            assets.inscriptions.push(serde_json::from_value(serde_json::json!({
                "id":format!("{}i{i}",op(i).txid), "number":i, "satpoint":format!("{}:123",op(i)),
            })).unwrap());
        }
        assert!(verify_postage(&tx, &roots, &assets).is_ok());
        tx.output[0].value -= Amount::from_sat(1);
        tx.output[1].value += Amount::from_sat(1);
        assert!(verify_postage(&tx, &roots, &assets).is_err());
        tx.output[0].value += Amount::from_sat(1);
        tx.output[1].value -= Amount::from_sat(1);
        tx.input.swap(1, 2);
        assert!(verify_postage(&tx, &roots, &assets).is_err());
        tx.input.swap(1, 2);
        assets.outpoint_runes.insert(op(0), vec![("1:0".into(), 1)]);
        assert!(verify_postage(&tx, &roots, &assets).is_err());
        assets.outpoint_runes.clear();
        assets.inscriptions.pop();
        assert!(verify_postage(&tx, &roots, &assets).is_err());
    }
}
