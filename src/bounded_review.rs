//! A deliberately narrow review when a counterparty withholds parent evidence.
//! ALL/DEFAULT fixes every input outpoint and output. Independently authenticated
//! clean wallet funding bounds wallet debit even when foreign values are false.
//! This proves no incoming asset, foreign value, total fee, or transaction validity.
use crate::builder::{wasm_now_secs, ZincWallet, ABSURD_FEE_SATS};
use bitcoin::Psbt;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WalletBoundV1 {
    pub version: u8,
    pub wallet_inputs_sats: u64,
    pub wallet_outputs_sats: u64,
    pub maximum_debit_sats: u64,
    pub unverified_input_indices: Vec<usize>,
    /// Arithmetic using request-supplied foreign amounts; never a verified fee.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_fee_sats: Option<u64>,
}
impl WalletBoundV1 {
    pub(crate) fn validate(&self, inputs: usize) -> Result<(), String> {
        if self.version != 1
            || self.wallet_inputs_sats == 0
            || self.wallet_inputs_sats > 2_100_000_000_000_000
            || self.wallet_outputs_sats > 2_100_000_000_000_000
            || self.maximum_debit_sats
                != self
                    .wallet_inputs_sats
                    .saturating_sub(self.wallet_outputs_sats)
            || self.maximum_debit_sats > ABSURD_FEE_SATS
            || self
                .reported_fee_sats
                .is_some_and(|n| n > 2_100_000_000_000_000)
            || self.unverified_input_indices.is_empty()
            || self.unverified_input_indices.len() >= inputs
            || self.unverified_input_indices.iter().any(|i| *i >= inputs)
            || self
                .unverified_input_indices
                .windows(2)
                .any(|w| w[0] >= w[1])
        {
            return Err("generic.invalid_wallet_bound".into());
        }
        Ok(())
    }
}
impl ZincWallet {
    pub(crate) fn derive_wallet_bound(
        &self,
        psbt: &Psbt,
        scope: &[usize],
    ) -> Result<WalletBoundV1, String> {
        let refused = || crate::review_facts::blocked("unsupported_request", None, false);
        // Device signing and arbitrary scripts need separate qualification.
        if !matches!(self.kind, crate::WalletKind::Seed { .. })
            || !self.asset_state_is_current()
            || self
                .chain_observed_at_unix
                .is_none_or(|at| at > wasm_now_secs() || wasm_now_secs().saturating_sub(at) > 120)
            || scope.is_empty()
            || psbt.inputs.len() > 256
            || psbt.inputs.len() != psbt.unsigned_tx.input.len()
            || psbt.unsigned_tx.output.is_empty()
            || psbt.unsigned_tx.output.len() > 256
            || psbt
                .unsigned_tx
                .output
                .iter()
                .any(|out| out.script_pubkey.is_op_return())
        {
            return Err(refused());
        }
        let snapshots = self.collect_utxo_snapshots();
        let own_txouts: std::collections::HashMap<_, _> = std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .flat_map(|wallet| self.current_unspent(wallet).map(|u| (u.outpoint, u.txout)))
            .collect();
        let mut wallet_inputs = 0u64;
        let mut foreign = Vec::new();
        let mut selected = 0;
        let mut seen = std::collections::HashSet::new();
        for (index, txin) in psbt.unsigned_tx.input.iter().enumerate() {
            if !seen.insert(txin.previous_output) {
                return Err(refused());
            }
            let prevout = psbt.spend_utxo(index).map_err(|_| refused())?;
            if !self.owns_output_script(&prevout.script_pubkey) {
                if scope.contains(&index) {
                    return Err(refused());
                }
                foreign.push(index);
                continue;
            }
            let record = &psbt.inputs[index];
            let mode = record.sighash_type.map(|s| s.to_u32()).unwrap_or(
                if prevout.script_pubkey.is_p2tr() {
                    0
                } else {
                    1
                },
            );
            if own_txouts.get(&txin.previous_output) != Some(prevout)
                || !scope.contains(&index)
                || !(mode == 1 || mode == 0 && prevout.script_pubkey.is_p2tr())
                || record.final_script_sig.is_some()
                || record.final_script_witness.is_some()
                || !record.tap_scripts.is_empty()
                || !record.tap_script_sigs.is_empty()
                || record.tap_merkle_root.is_some()
                || record.witness_script.is_some()
                || !(prevout.script_pubkey.is_p2tr()
                    || prevout.script_pubkey.is_p2wpkh()
                    || prevout.script_pubkey.is_p2sh()
                        && record
                            .redeem_script
                            .as_ref()
                            .is_some_and(|s| s.is_p2wpkh() && s.to_p2sh() == prevout.script_pubkey))
                || !snapshots.iter().any(|(op, height, value)| {
                    *op == txin.previous_output.to_string()
                        && height.is_some()
                        && *value == prevout.value.to_sat()
                })
                || !self.signing_input_is_classified(&txin.previous_output)
                || self.inscribed_utxos.contains(&txin.previous_output)
                || self.outpoint_runes.contains_key(&txin.previous_output)
                || self.rare_sat_outpoints.contains_key(&txin.previous_output)
            {
                return Err(refused());
            }
            // SegWit v0 commits its own amount, but still require the independent
            // wallet parent proof. Foreign amounts remain explicitly unverified.
            if !prevout.script_pubkey.is_p2tr()
                && record.non_witness_utxo.as_ref().is_none_or(|parent| {
                    parent.compute_txid() != txin.previous_output.txid
                        || parent.output.get(txin.previous_output.vout as usize) != Some(prevout)
                })
            {
                return Err(refused());
            }
            selected += 1;
            wallet_inputs = wallet_inputs
                .checked_add(prevout.value.to_sat())
                .filter(|v| *v <= 2_100_000_000_000_000)
                .ok_or_else(refused)?;
        }
        if selected != scope.len() {
            return Err(refused());
        }
        let wallet_outputs = psbt
            .unsigned_tx
            .output
            .iter()
            .filter(|out| self.owns_output_script(&out.script_pubkey))
            .try_fold(0u64, |sum, out| {
                sum.checked_add(out.value.to_sat())
                    .filter(|v| *v <= 2_100_000_000_000_000)
            })
            .ok_or_else(refused)?;
        let supplied_inputs = (0..psbt.inputs.len()).try_fold(0u64, |sum, index| {
            sum.checked_add(psbt.spend_utxo(index).ok()?.value.to_sat())
                .filter(|value| *value <= 2_100_000_000_000_000)
        });
        let supplied_outputs = psbt.unsigned_tx.output.iter().try_fold(0u64, |sum, out| {
            sum.checked_add(out.value.to_sat())
                .filter(|value| *value <= 2_100_000_000_000_000)
        });
        let reported_fee_sats = supplied_inputs
            .zip(supplied_outputs)
            .and_then(|(inputs, outputs)| inputs.checked_sub(outputs));
        let bound = WalletBoundV1 {
            version: 1,
            wallet_inputs_sats: wallet_inputs,
            wallet_outputs_sats: wallet_outputs,
            maximum_debit_sats: wallet_inputs.saturating_sub(wallet_outputs),
            unverified_input_indices: foreign,
            reported_fee_sats,
        };
        // With no verified foreign values we cannot bound total fee. Conservatively
        // cap the wallet's entire potential fee contribution at the ordinary
        // absolute fee threshold; do not invent a fee rate or verified fee.
        bound.validate(psbt.inputs.len())?;
        Ok(bound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::{AddressScheme, PaymentAddressType};
    use crate::tests::scoped_signing::{ready_utxos, setup_versioned};
    fn fixture(scheme: AddressScheme, payment: PaymentAddressType) -> (ZincWallet, Psbt) {
        let (mut wallet, mut psbt, _) =
            setup_versioned(scheme, payment, bitcoin::transaction::Version::TWO, 1000);
        ready_utxos(&mut wallet);
        wallet.enrich_and_validate_prevouts(&mut psbt).unwrap();
        psbt = crate::tests::scoped_signing::decode(
            &wallet
                .enrich_psbt_key_origins(&crate::tests::scoped_signing::encode(&psbt))
                .unwrap(),
        );
        (wallet, psbt)
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn all_output_commitments_bound_clean_taproot_native_and_nested_funding() {
        for (scheme, payment) in [
            (AddressScheme::Unified, PaymentAddressType::NativeSegwit),
            (AddressScheme::Dual, PaymentAddressType::NativeSegwit),
            (AddressScheme::Dual, PaymentAddressType::NestedSegwit),
        ] {
            let (wallet, psbt) = fixture(scheme, payment);
            let indices: Vec<_> = (0..psbt.inputs.len())
                .filter(|i| wallet.owns_output_script(&psbt.spend_utxo(*i).unwrap().script_pubkey))
                .collect();
            let bound = wallet.derive_wallet_bound(&psbt, &indices).unwrap();
            assert_eq!(bound.unverified_input_indices, vec![0]);
            assert_eq!(bound.wallet_inputs_sats, 40000);
            assert!(bound.maximum_debit_sats <= 40000);
            // A foreign amount is not authenticated or included in the debit proof.
            for amount in [0, 1, 1_000_000_000] {
                let mut alternate = psbt.clone();
                alternate.inputs[0].non_witness_utxo = None;
                alternate.inputs[0].witness_utxo.as_mut().unwrap().value =
                    bitcoin::Amount::from_sat(amount);
                let changed = wallet.derive_wallet_bound(&alternate, &indices).unwrap();
                assert_eq!(changed.wallet_inputs_sats, bound.wallet_inputs_sats);
                assert_eq!(changed.wallet_outputs_sats, bound.wallet_outputs_sats);
                assert_eq!(changed.maximum_debit_sats, bound.maximum_debit_sats);
                assert_eq!(
                    changed.unverified_input_indices,
                    bound.unverified_input_indices
                );
                let supplied_inputs: u64 = (0..alternate.inputs.len())
                    .map(|i| alternate.spend_utxo(i).unwrap().value.to_sat())
                    .sum();
                let supplied_outputs: u64 = alternate
                    .unsigned_tx
                    .output
                    .iter()
                    .map(|o| o.value.to_sat())
                    .sum();
                assert_eq!(
                    changed.reported_fee_sats,
                    supplied_inputs.checked_sub(supplied_outputs)
                );
            }
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn refuses_weak_scope_protected_stale_unconfirmed_and_unproven_wallet_values() {
        let (mut wallet, psbt) = fixture(AddressScheme::Dual, PaymentAddressType::NativeSegwit);
        let indices = vec![1, 2];
        for mode in [2, 3, 0x81, 0x82, 0x83] {
            let mut bad = psbt.clone();
            bad.inputs[1].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(mode));
            assert!(wallet.derive_wallet_bound(&bad, &indices).is_err());
        }
        assert!(wallet.derive_wallet_bound(&psbt, &[0, 1, 2]).is_err());
        assert!(wallet.derive_wallet_bound(&psbt, &[1]).is_err());
        assert!(wallet.derive_wallet_bound(&psbt, &[1, 1, 2]).is_err());
        let mut bad = psbt.clone();
        bad.inputs[1].non_witness_utxo = None;
        assert!(wallet.derive_wallet_bound(&bad, &indices).is_err());
        let outpoint = psbt.unsigned_tx.input[1].previous_output;
        wallet.inscribed_utxos.insert(outpoint);
        assert!(wallet.derive_wallet_bound(&psbt, &indices).is_err());
        wallet.inscribed_utxos.remove(&outpoint);
        wallet.chain_observed_at_unix = Some(0);
        assert!(wallet.derive_wallet_bound(&psbt, &indices).is_err());
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn sighash_proof_separates_unknown_foreign_amounts_from_fixed_wallet_debit() {
        use bitcoin::hashes::Hash;
        use bitcoin::sighash::{Prevouts, SighashCache};
        for payment in [
            PaymentAddressType::NativeSegwit,
            PaymentAddressType::NestedSegwit,
        ] {
            let (wallet, psbt) = fixture(AddressScheme::Dual, payment);
            let prevout = psbt.spend_utxo(1).unwrap();
            let script = if payment == PaymentAddressType::NestedSegwit {
                psbt.inputs[1].redeem_script.as_ref().unwrap()
            } else {
                &prevout.script_pubkey
            };
            let hash = SighashCache::new(&psbt.unsigned_tx)
                .p2wpkh_signature_hash(1, script, prevout.value, bitcoin::EcdsaSighashType::All)
                .unwrap();
            let mut alternative = psbt.clone();
            alternative.inputs[0].non_witness_utxo = None;
            alternative.inputs[0].witness_utxo.as_mut().unwrap().value =
                bitcoin::Amount::from_sat(1);
            assert_eq!(
                hash,
                SighashCache::new(&alternative.unsigned_tx)
                    .p2wpkh_signature_hash(1, script, prevout.value, bitcoin::EcdsaSighashType::All)
                    .unwrap()
            );
            let expected = wallet.derive_wallet_bound(&psbt, &[1, 2]).unwrap();
            let changed = wallet.derive_wallet_bound(&alternative, &[1, 2]).unwrap();
            assert_eq!(expected.maximum_debit_sats, changed.maximum_debit_sats);
            assert_eq!(expected.wallet_inputs_sats, changed.wallet_inputs_sats);
            assert_eq!(expected.wallet_outputs_sats, changed.wallet_outputs_sats);
            assert_eq!(expected.reported_fee_sats, Some(1000));
            assert_eq!(changed.reported_fee_sats, None);
            alternative.unsigned_tx.output[0].value = bitcoin::Amount::from_sat(58000);
            assert_ne!(
                hash,
                SighashCache::new(&alternative.unsigned_tx)
                    .p2wpkh_signature_hash(1, script, prevout.value, bitcoin::EcdsaSighashType::All)
                    .unwrap()
            );
        }
        let (_, psbt) = fixture(AddressScheme::Unified, PaymentAddressType::NativeSegwit);
        let prevouts: Vec<_> = (0..psbt.inputs.len())
            .map(|i| psbt.spend_utxo(i).unwrap().clone())
            .collect();
        let hash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_key_spend_signature_hash(
                1,
                &Prevouts::All(&prevouts),
                bitcoin::TapSighashType::Default,
            )
            .unwrap();
        let mut alternative = prevouts.clone();
        alternative[0].value = bitcoin::Amount::from_sat(1);
        assert_ne!(
            hash.to_byte_array(),
            SighashCache::new(&psbt.unsigned_tx)
                .taproot_key_spend_signature_hash(
                    1,
                    &Prevouts::All(&alternative),
                    bitcoin::TapSighashType::Default
                )
                .unwrap()
                .to_byte_array()
        );
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn wallet_bound_shape_and_debit_ceiling_fail_closed() {
        let good = WalletBoundV1 {
            version: 1,
            wallet_inputs_sats: 40000,
            wallet_outputs_sats: 19000,
            maximum_debit_sats: 21000,
            unverified_input_indices: vec![0],
            reported_fee_sats: Some(1000),
        };
        good.validate(3).unwrap();
        let mut bad = good.clone();
        bad.maximum_debit_sats -= 1;
        assert!(bad.validate(3).is_err());
        let mut bad = good.clone();
        bad.wallet_inputs_sats = 2_000_000;
        bad.maximum_debit_sats = 1_981_000;
        assert!(bad.validate(3).is_err());
        let mut bad = good.clone();
        bad.unverified_input_indices = vec![0, 0];
        assert!(bad.validate(3).is_err());
        let mut bad = good;
        bad.unverified_input_indices = vec![3];
        assert!(bad.validate(3).is_err());
    }
}
