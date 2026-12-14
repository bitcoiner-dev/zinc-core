//! Strictly separate the Rune transfer from the sats used to pay the child.
//! Only the last BTC output of a direct single-Rune send is eligible.
use super::*;
use ordinals::{Artifact, Runestone};

fn route() -> String {
    "cpfp.anchor_rune_route".into()
}

impl ZincWallet {
    /// Capture a proposed one-input child. Neither the caller nor the child
    /// supplies the parent body, ownership, allocation or clean classification.
    pub fn capture_rune_cpfp_anchor(
        &self,
        anchor: OutPoint,
        generation: u64,
        child: &bitcoin::Psbt,
    ) -> Result<CpfpAnchorCapture, String> {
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
        validate_layout(tx, anchor.vout, &capture.owned)?;
        capture.rune_change = true;
        Ok(capture)
    }
}

// Match Zinc's single-transfer grammar independently of the actual balances.
// Even an inconsistent index cannot make the anchor an edict or default target.
fn validate_layout(tx: &Transaction, vout: u32, owned: &HashSet<ScriptBuf>) -> Result<(), String> {
    if tx.input.len() < 2 || tx.input.len() > MAX_ROOTS {
        return Err(route());
    }
    match (tx.output.as_slice(), vout, Runestone::decipher(tx)) {
        ([recipient, change], 1, None)
            if !recipient.script_pubkey.is_op_return() && owned.contains(&change.script_pubkey) =>
        {
            Ok(())
        }
        ([marker, remainder, recipient, change], 3, Some(Artifact::Runestone(rs)))
            if marker.value == bitcoin::Amount::ZERO
                && marker.script_pubkey == rs.encipher()
                && rs.etching.is_none()
                && rs.mint.is_none()
                && rs.pointer.is_none()
                && matches!(rs.edicts.as_slice(),[e] if e.output==2 && e.amount>0 && e.id!=ordinals::RuneId::default())
                && owned.contains(&remainder.script_pubkey)
                && owned.contains(&change.script_pubkey)
                && !recipient.script_pubkey.is_op_return()
                && remainder.value == recipient.value =>
        {
            Ok(())
        }
        _ => Err(route()),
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
        return Err(route());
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
    if !assets.inscriptions.is_empty()
        || !assets.rare_sat_outpoints.is_empty()
        || clean
            .keys()
            .any(|op| assets.protected_outpoints.contains(op))
        || assets.outpoint_runes.is_empty()
        || assets.rune_infos.len() != 1
        || assets
            .protected_outpoints
            .iter()
            .any(|op| !assets.outpoint_runes.contains_key(op))
    {
        return Err("cpfp.anchor_protected".into());
    }
    let allocations =
        crate::ancestry::AncestryEvidence::trace_direct_transfer(tx, roots, &assets.outpoint_runes)
            .map_err(|_| route())?;
    let balance = |vout| allocations.get(&OutPoint::new(capture.anchor.txid, vout));
    if balance(capture.anchor.vout).is_some() {
        return Err(route());
    }
    match Runestone::decipher(tx) {
        None if balance(0).is_some() => {}
        Some(Artifact::Runestone(rs))
            if balance(1).is_some()
                && balance(2).is_some_and(|held| {
                    held.as_slice() == [(rs.edicts[0].id.to_string(), rs.edicts[0].amount)]
                }) => {}
        _ => return Err(route()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{Amount, TxIn};
    use ordinals::{Edict, RuneId};
    #[test]
    fn direct_transfer_never_accepts_rune_change_or_ambiguous_routes() {
        let wallet = ScriptBuf::from_bytes(vec![0x51]);
        let owned = [wallet.clone()].into();
        let coin = TxOut {
            value: Amount::from_sat(546),
            script_pubkey: wallet,
        };
        let id = RuneId {
            block: 840000,
            tx: 1,
        };
        let stone = || Runestone {
            edicts: vec![Edict {
                id,
                amount: 60,
                output: 2,
            }],
            ..Default::default()
        };
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn::default(); 2],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: stone().encipher(),
                },
                coin.clone(),
                coin.clone(),
                coin,
            ],
        };
        assert!(validate_layout(&tx, 3, &owned).is_ok());
        for index in [0, 1, 2, 4] {
            assert!(validate_layout(&tx, index, &owned).is_err());
        }
        for case in [
            "pointer",
            "edict",
            "split",
            "zero",
            "mint",
            "etch",
            "extra",
            "malformed",
        ] {
            let mut changed = stone();
            match case {
                "pointer" => changed.pointer = Some(3),
                "edict" => changed.edicts[0].output = 3,
                "split" => changed.edicts[0].output = 4,
                "zero" => changed.edicts[0].amount = 0,
                "mint" => changed.mint = Some(id),
                "etch" => changed.etching = Some(Default::default()),
                "extra" => changed.edicts.extend(stone().edicts),
                _ => {}
            }
            tx.output[0].script_pubkey = if case == "malformed" {
                ScriptBuf::from_bytes(vec![0x6a, 0x5d, 1, 0x80])
            } else {
                changed.encipher()
            };
            assert!(validate_layout(&tx, 3, &owned).is_err(), "{case}");
        }
        tx.output.drain(0..2);
        assert!(validate_layout(&tx, 1, &owned).is_ok());
        assert!(validate_layout(&tx, 0, &owned).is_err());
        tx.output.pop();
        assert!(validate_layout(&tx, 0, &owned).is_err());
    }
}
