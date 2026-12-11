//! Batch Rune transfer: several Runes to one recipient in one transaction.
//!
//! Each Rune lands on its own recipient output, allocated by an explicit
//! edict. Anything not approved returns to the wallet. The single-Rune path in
//! [`super::runes`] is unchanged and remains the only one that uses Rune
//! default transfer.

use super::fees::fee_rate_from_sat_per_vb_f64;
use super::intents::{
    CreateRuneBatchTransferRequest, RuneBatchTransferIntent, RuneBatchTransferItem,
    RuneBatchTransferOutput, RuneBatchTransferResult, RuneSendableBalance,
};
use crate::error::ZincError;
use crate::wallet::ZincWallet;
use bitcoin::psbt::Psbt;
use bitcoin::{Address, Amount, Transaction};
use ordinals::{Edict, RuneId, Runestone};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

/// Largest runestone script a batch transfer may carry: the 80-byte data
/// carrier rule (83 bytes of script) that nodes relayed before it became
/// configurable. Staying inside it keeps a batch relayable everywhere.
pub const MAX_STANDARD_RUNESTONE_SCRIPT_BYTES: usize = 83;

/// Work bound on a request. The script limit above is reached well before it.
const MAX_RUNE_BATCH_TRANSFERS: usize = 32;

/// Largest transaction nodes relay by default: 400,000 weight units.
const MAX_STANDARD_TX_VSIZE: u64 = 100_000;

/// Refuse a transaction too large to relay. A Rune spread over very many
/// coins is the only way a batch gets there.
fn ensure_standard_size(vsize: u64) -> Result<(), ZincError> {
    if vsize > MAX_STANDARD_TX_VSIZE {
        return Err(ZincError::WalletError(format!(
            "Rune batch transfer is too large for one transaction: {vsize} vB, limit {MAX_STANDARD_TX_VSIZE} vB. Send fewer Runes at a time."
        )));
    }
    Ok(())
}

/// Parse request items into canonical `RuneId` order, refusing zero amounts
/// and repeated Runes.
fn parse_batch_items(items: &[RuneBatchTransferItem]) -> Result<Vec<(RuneId, u128)>, ZincError> {
    if items.len() > MAX_RUNE_BATCH_TRANSFERS {
        return Err(ZincError::ConfigError(format!(
            "A Rune batch transfer accepts at most {MAX_RUNE_BATCH_TRANSFERS} Runes"
        )));
    }
    let mut parsed: BTreeMap<RuneId, u128> = BTreeMap::new();
    for item in items {
        let rune_id = item.rune_id.parse::<RuneId>().map_err(|e| {
            ZincError::ConfigError(format!("Invalid Rune ID `{}`: {e}", item.rune_id))
        })?;
        let amount = item.amount.parse::<u128>().map_err(|e| {
            ZincError::ConfigError(format!("Invalid Rune amount `{}`: {e}", item.amount))
        })?;
        if amount == 0 {
            return Err(ZincError::ConfigError(
                "Rune amount must be greater than zero".to_string(),
            ));
        }
        if parsed.insert(rune_id, amount).is_some() {
            return Err(ZincError::ConfigError(format!(
                "Rune {rune_id} appears more than once in the batch"
            )));
        }
    }
    Ok(parsed.into_iter().collect())
}

/// One edict per Rune, in canonical order, each to its own output starting at
/// `first_recipient_vout`.
fn batch_runestone(transfers: &[(RuneId, u128)], first_recipient_vout: u32) -> Runestone {
    Runestone {
        edicts: transfers
            .iter()
            .zip(first_recipient_vout..)
            .map(|((id, amount), output)| Edict {
                id: *id,
                amount: *amount,
                output,
            })
            .collect(),
        ..Runestone::default()
    }
}

fn fitting_prefix(transfers: &[(RuneId, u128)]) -> usize {
    // The recipient outputs start at 1 or 2; both encode in one byte, so the
    // script size does not depend on whether a Rune change output exists.
    (1..=transfers.len())
        .take_while(|count| {
            batch_runestone(&transfers[..*count], 2).encipher().len()
                <= MAX_STANDARD_RUNESTONE_SCRIPT_BYTES
        })
        .last()
        .unwrap_or(0)
}

impl ZincWallet {
    /// How many of these transfers, taken in canonical Rune ID order, fit in
    /// one batch transfer. Callers use it to split a larger selection.
    pub fn rune_batch_transfer_capacity(
        transfers: &[RuneBatchTransferItem],
    ) -> Result<usize, ZincError> {
        Ok(fitting_prefix(&parse_batch_items(transfers)?))
    }

    /// Per-Rune balances split by whether a transfer can move them now.
    ///
    /// The transfer builders never spend a Rune output that also holds an
    /// inscription or a protected rare sat, so only `sendable` can be offered
    /// as a maximum.
    pub fn rune_sendable_balances(&self) -> Result<Vec<RuneSendableBalance>, ZincError> {
        #[derive(Default)]
        struct Split {
            total: u128,
            sendable: u128,
            held_with_inscriptions: u128,
            held_with_rare_sats: u128,
        }
        let overflow = || ZincError::WalletError("Rune balance overflow".to_string());

        let mut owned: BTreeSet<bitcoin::OutPoint> = self
            .current_unspent(&self.vault_wallet)
            .map(|utxo| utxo.outpoint)
            .collect();
        if let Some(wallet) = &self.payment_wallet {
            owned.extend(self.current_unspent(wallet).map(|utxo| utxo.outpoint));
        }
        let inscription_outpoints: BTreeSet<bitcoin::OutPoint> = self
            .inscriptions
            .iter()
            .map(|inscription| inscription.satpoint.outpoint)
            .collect();

        let mut balances: BTreeMap<RuneId, Split> = BTreeMap::new();
        for (outpoint, held) in &self.outpoint_runes {
            for (id, value) in held {
                let rune_id = id.parse::<RuneId>().map_err(|e| {
                    ZincError::WalletError(format!(
                        "Verified Rune cache contains invalid ID `{id}` on {outpoint}: {e}"
                    ))
                })?;
                let split = balances.entry(rune_id).or_default();
                split.total = split.total.checked_add(*value).ok_or_else(overflow)?;
                // Same order of checks as the builders.
                let bucket = if self.rare_sat_outpoints.contains_key(outpoint) {
                    Some(&mut split.held_with_rare_sats)
                } else if inscription_outpoints.contains(outpoint) {
                    Some(&mut split.held_with_inscriptions)
                } else if owned.contains(outpoint) {
                    Some(&mut split.sendable)
                } else {
                    // Not a current wallet coin: counted in `total` only.
                    None
                };
                if let Some(bucket) = bucket {
                    *bucket = bucket.checked_add(*value).ok_or_else(overflow)?;
                }
            }
        }
        Ok(balances
            .into_iter()
            .map(|(rune_id, split)| RuneSendableBalance {
                rune_id: rune_id.to_string(),
                total: split.total.to_string(),
                sendable: split.sendable.to_string(),
                held_with_inscriptions: split.held_with_inscriptions.to_string(),
                held_with_rare_sats: split.held_with_rare_sats.to_string(),
            })
            .collect())
    }

    /// Construct one transaction sending several Runes to one recipient and
    /// prove its allocation before returning it.
    ///
    /// Rune outputs are accumulated per Rune in outpoint order; outputs holding
    /// an inscription or a protected rare sat are never spent. The transaction
    /// always carries a runestone with one edict per Rune, each to its own
    /// recipient output. A wallet-owned Rune change output is added when any
    /// selected balance is not sent in full.
    pub fn create_rune_batch_transfer(
        &self,
        request: &CreateRuneBatchTransferRequest,
    ) -> Result<RuneBatchTransferResult, ZincError> {
        self.create_rune_batch_transfer_with_signer_policy(request, false)
    }

    /// Construct a batch Rune transfer for a wallet whose keys live on an
    /// external signer, such as a hardware device.
    ///
    /// Such a wallet holds the complete public descriptors and verified
    /// Ordinals state, so the transaction is built and validated exactly as
    /// [`Self::create_rune_batch_transfer`] does. The result must go through
    /// [`Self::prepare_external_rune_batch_transfer_signing_request`] before
    /// it reaches the device. A wallet that only watches a single address is
    /// refused.
    pub fn create_external_rune_batch_transfer(
        &self,
        request: &CreateRuneBatchTransferRequest,
    ) -> Result<RuneBatchTransferResult, ZincError> {
        self.create_rune_batch_transfer_with_signer_policy(request, true)
    }

    fn create_rune_batch_transfer_with_signer_policy(
        &self,
        request: &CreateRuneBatchTransferRequest,
        allow_external_signer: bool,
    ) -> Result<RuneBatchTransferResult, ZincError> {
        use bitcoin::{ScriptBuf, Sequence, TxIn, TxOut, Witness};
        use ordinals::Artifact;

        if !self.ordinals_verified {
            return Err(ZincError::WalletError(
                "Ordinals verification failed - safety lock engaged. Please retry sync."
                    .to_string(),
            ));
        }
        if self.signer.is_watch() && !(allow_external_signer && self.signer.is_hardware()) {
            return Err(ZincError::CapabilityMissing);
        }

        let transfers = parse_batch_items(&request.transfers)?;
        if transfers.len() < 2 {
            return Err(ZincError::ConfigError(
                "A Rune batch transfer needs at least two Runes".to_string(),
            ));
        }
        let fitting = fitting_prefix(&transfers);
        if fitting < transfers.len() {
            return Err(ZincError::ConfigError(format!(
                "Too many Runes for one transfer: {fitting} of {} fit in one transaction",
                transfers.len()
            )));
        }
        let fee_rate = fee_rate_from_sat_per_vb_f64(request.fee_rate_sat_vb)?;
        let recipient = Address::from_str(&request.recipient)
            .map_err(|e| ZincError::ConfigError(format!("Invalid recipient address: {e}")))?
            .require_network(self.vault_wallet.network())
            .map_err(|e| ZincError::ConfigError(format!("Recipient network mismatch: {e}")))?;

        let mut owned: BTreeMap<bitcoin::OutPoint, TxOut> = BTreeMap::new();
        for utxo in self.current_unspent(&self.vault_wallet) {
            owned.insert(utxo.outpoint, utxo.txout.clone());
        }
        if let Some(wallet) = &self.payment_wallet {
            for utxo in self.current_unspent(wallet) {
                owned.insert(utxo.outpoint, utxo.txout.clone());
            }
        }

        let inscription_outpoints: BTreeSet<bitcoin::OutPoint> = self
            .inscriptions
            .iter()
            .map(|inscription| inscription.satpoint.outpoint)
            .collect();
        let mut rune_candidates: Vec<_> = self.outpoint_runes.iter().collect();
        rune_candidates.sort_by_key(|(outpoint, _)| **outpoint);

        let overflow = || ZincError::WalletError("Rune balance overflow".to_string());
        let mut rune_inputs: Vec<(bitcoin::OutPoint, TxOut)> = Vec::new();
        let mut selected_rune_outpoints: BTreeSet<bitcoin::OutPoint> = BTreeSet::new();
        let mut input_rune_balances: BTreeMap<RuneId, u128> = BTreeMap::new();

        for (rune_id, amount) in &transfers {
            let canonical_id = rune_id.to_string();
            let mut rare_sat_rune_value_blocked = false;
            // An output selected for an earlier Rune may already cover this one.
            for (outpoint, held) in &rune_candidates {
                if input_rune_balances
                    .get(rune_id)
                    .copied()
                    .unwrap_or_default()
                    >= *amount
                {
                    break;
                }
                if selected_rune_outpoints.contains(*outpoint) {
                    continue;
                }
                let target_on_output = held
                    .iter()
                    .filter(|(id, _)| id == &canonical_id)
                    .try_fold(0_u128, |total, (_, value)| total.checked_add(*value))
                    .ok_or_else(overflow)?;
                if target_on_output == 0 {
                    continue;
                }
                if self.rare_sat_outpoints.contains_key(*outpoint) {
                    rare_sat_rune_value_blocked = true;
                    continue;
                }
                if inscription_outpoints.contains(*outpoint) {
                    continue;
                }
                let txout = owned.get(*outpoint).cloned().ok_or_else(|| {
                    ZincError::WalletError(format!(
                        "Rune-bearing UTXO is no longer available in the wallet: {outpoint}"
                    ))
                })?;
                for (id, value) in *held {
                    let parsed = id.parse::<RuneId>().map_err(|e| {
                        ZincError::WalletError(format!(
                            "Verified Rune cache contains invalid ID `{id}` on {outpoint}: {e}"
                        ))
                    })?;
                    let entry = input_rune_balances.entry(parsed).or_default();
                    *entry = entry.checked_add(*value).ok_or_else(overflow)?;
                }
                rune_inputs.push((**outpoint, txout));
                selected_rune_outpoints.insert(**outpoint);
            }

            let selected = input_rune_balances
                .get(rune_id)
                .copied()
                .unwrap_or_default();
            if selected < *amount {
                if rare_sat_rune_value_blocked {
                    return Err(ZincError::WalletError(
                        "Rare sats are protected and cannot be used by Rune transfer".to_string(),
                    ));
                }
                return Err(ZincError::WalletError(format!(
                    "Insufficient Rune balance for {canonical_id}: have {selected}, need {amount}"
                )));
            }
        }

        let requested: BTreeMap<RuneId, u128> = transfers.iter().copied().collect();
        let needs_rune_change = input_rune_balances != requested;

        let rune_change_address = self.peek_taproot_address(0);
        let btc_change_address = self
            .peek_payment_address(0)
            .unwrap_or_else(|| rune_change_address.clone());
        let recipient_script = recipient.script_pubkey();
        let rune_change_script = rune_change_address.script_pubkey();
        let btc_change_script = btc_change_address.script_pubkey();
        let postage = request.postage_sats.unwrap_or(546).max(
            recipient_script
                .minimal_non_dust()
                .to_sat()
                .max(rune_change_script.minimal_non_dust().to_sat()),
        );

        // Output 0 is the runestone. Unallocated Runes go to the first output
        // after it, so the wallet's Rune change sits there when it is needed.
        let first_recipient_vout: u32 = if needs_rune_change { 2 } else { 1 };
        let runestone = batch_runestone(&transfers, first_recipient_vout);
        let mut base_outputs = vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: runestone.encipher(),
        }];
        if needs_rune_change {
            base_outputs.push(TxOut {
                value: Amount::from_sat(postage),
                script_pubkey: rune_change_script,
            });
        }
        base_outputs.extend(transfers.iter().map(|_| TxOut {
            value: Amount::from_sat(postage),
            script_pubkey: recipient_script.clone(),
        }));

        let mut cardinal_candidates: Vec<(bitcoin::OutPoint, TxOut)> = owned
            .into_iter()
            .filter(|(outpoint, _)| {
                !selected_rune_outpoints.contains(outpoint)
                    && !self.inscribed_utxos.contains(outpoint)
                    && !self.outpoint_runes.contains_key(outpoint)
            })
            .collect();
        cardinal_candidates.sort_by_key(|(outpoint, _)| *outpoint);

        let mut selected_inputs = rune_inputs.clone();
        let mut cardinal_inputs = Vec::new();
        let rune_input_value = rune_inputs
            .iter()
            .try_fold(0_u64, |total, (_, txout)| {
                total.checked_add(txout.value.to_sat())
            })
            .ok_or_else(|| ZincError::WalletError("Rune postage overflow".to_string()))?;
        let postage_outputs = u64::try_from(base_outputs.len() - 1)
            .map_err(|_| ZincError::WalletError("Postage overflow".to_string()))?;
        let base_output_value = postage
            .checked_mul(postage_outputs)
            .ok_or_else(|| ZincError::WalletError("Postage overflow".to_string()))?;

        let estimate_vsize = |inputs: &[(bitcoin::OutPoint, TxOut)], outputs: &[TxOut]| -> u64 {
            let dummy_inputs = inputs
                .iter()
                .map(|(outpoint, txout)| {
                    let mut witness = Witness::new();
                    if txout.script_pubkey.is_p2tr() {
                        witness.push(vec![0_u8; 64]);
                    } else {
                        witness.push(vec![0_u8; 72]);
                        witness.push(vec![0_u8; 33]);
                    }
                    TxIn {
                        previous_output: *outpoint,
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                        witness,
                    }
                })
                .collect();
            Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: dummy_inputs,
                output: outputs.to_vec(),
            }
            .vsize() as u64
        };

        // Same funding rule as the single-Rune transfer: Rune inputs come
        // first and their postage never reaches the fee.
        let (outputs, fee_sats, vsize) = loop {
            let total_input = selected_inputs
                .iter()
                .try_fold(0_u64, |total, (_, txout)| {
                    total.checked_add(txout.value.to_sat())
                })
                .ok_or_else(|| ZincError::WalletError("Input value overflow".to_string()))?;
            let cardinal_value = total_input
                .checked_sub(rune_input_value)
                .ok_or_else(|| ZincError::WalletError("Rune postage exceeds inputs".to_string()))?;
            let no_change_vsize = estimate_vsize(&selected_inputs, &base_outputs);
            let no_change_fee = fee_rate
                .fee_vb(no_change_vsize)
                .map(Amount::to_sat)
                .ok_or_else(|| ZincError::WalletError("Fee overflow".to_string()))?;

            if total_input >= base_output_value.saturating_add(no_change_fee) {
                let mut with_change = base_outputs.clone();
                with_change.push(TxOut {
                    value: Amount::ZERO,
                    script_pubkey: btc_change_script.clone(),
                });
                let with_change_vsize = estimate_vsize(&selected_inputs, &with_change);
                let with_change_fee = fee_rate
                    .fee_vb(with_change_vsize)
                    .map(Amount::to_sat)
                    .ok_or_else(|| ZincError::WalletError("Fee overflow".to_string()))?;
                let btc_change =
                    total_input.saturating_sub(base_output_value.saturating_add(with_change_fee));
                if btc_change >= btc_change_script.minimal_non_dust().to_sat()
                    && cardinal_value >= with_change_fee
                {
                    if let Some(output) = with_change.last_mut() {
                        output.value = Amount::from_sat(btc_change);
                    }
                    break (with_change, with_change_fee, with_change_vsize);
                }

                let actual_fee = total_input.saturating_sub(base_output_value);
                if cardinal_value >= actual_fee {
                    break (base_outputs.clone(), actual_fee, no_change_vsize);
                }
            }

            if cardinal_candidates.is_empty() {
                return Err(ZincError::WalletError(format!(
                    "Insufficient cardinal BTC for Rune postage and fees at {} sat/vB",
                    request.fee_rate_sat_vb
                )));
            }
            let next = cardinal_candidates.remove(0);
            cardinal_inputs.push(next.clone());
            selected_inputs.push(next);
        };
        ensure_standard_size(vsize)?;
        base_outputs = outputs;

        let tx_inputs = selected_inputs
            .iter()
            .map(|(outpoint, _)| TxIn {
                previous_output: *outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect();
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_inputs,
            output: base_outputs,
        };
        if Runestone::decipher(&tx) != Some(Artifact::Runestone(runestone)) {
            return Err(ZincError::WalletError(
                "Constructed runestone failed canonical round-trip verification".to_string(),
            ));
        }

        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|e| {
            ZincError::WalletError(format!("Failed to build Rune batch transfer PSBT: {e}"))
        })?;
        for (index, (_, txout)) in selected_inputs.iter().enumerate() {
            psbt.inputs[index].witness_utxo = Some(txout.clone());
        }

        let intent = RuneBatchTransferIntent {
            recipient: recipient.to_string(),
            transfers: transfers
                .iter()
                .zip(first_recipient_vout..)
                .map(|((id, amount), recipient_vout)| RuneBatchTransferOutput {
                    rune_id: id.to_string(),
                    amount: amount.to_string(),
                    recipient_vout,
                })
                .collect(),
        };
        let analysis = self
            .analyze_validated_rune_batch_transfer_psbt(&psbt, &intent)
            .map_err(ZincError::WalletError)?;

        Ok(RuneBatchTransferResult {
            psbt: Self::encode_psbt_base64(&psbt),
            fee_sats,
            vsize,
            postage_sats: postage,
            rune_input_outpoints: rune_inputs
                .iter()
                .map(|(outpoint, _)| outpoint.to_string())
                .collect(),
            cardinal_input_outpoints: cardinal_inputs
                .iter()
                .map(|(outpoint, _)| outpoint.to_string())
                .collect(),
            intent,
            rune_change_vout: needs_rune_change.then_some(1),
            analysis,
        })
    }

    /// Shield analysis of a batch transfer that has passed
    /// [`Self::validate_rune_batch_transfer_psbt`].
    pub fn analyze_validated_rune_batch_transfer_psbt(
        &self,
        psbt: &Psbt,
        intent: &RuneBatchTransferIntent,
    ) -> Result<crate::ordinals::shield::AnalysisResult, String> {
        self.validate_rune_batch_transfer_psbt(psbt, intent)?;
        let analysis_json = self.analyze_psbt(&Self::encode_psbt_base64(psbt))?;
        serde_json::from_str(&analysis_json)
            .map_err(|e| format!("Failed to decode Rune Shield analysis: {e}"))
    }

    /// Re-run the Rune allocation simulation and enforce the exact batch
    /// contract. Used after construction and immediately before signing.
    ///
    /// Every approved Rune must arrive, alone and in the approved amount, on
    /// its approved recipient output. Every other output must be the runestone
    /// or belong to this wallet, and no Rune or inscription may be burned.
    pub fn validate_rune_batch_transfer_psbt(
        &self,
        psbt: &Psbt,
        intent: &RuneBatchTransferIntent,
    ) -> Result<(), String> {
        use bitcoin::ScriptBuf;

        if intent.transfers.len() < 2 {
            return Err("Rune batch transfer must approve at least two Runes".to_string());
        }
        if intent.transfers.len() > MAX_RUNE_BATCH_TRANSFERS {
            return Err("Rune batch transfer approves too many Runes".to_string());
        }
        let recipient = Address::from_str(&intent.recipient)
            .map_err(|e| format!("Invalid Rune intent recipient: {e}"))?
            .require_network(self.vault_wallet.network())
            .map_err(|e| format!("Rune intent recipient network mismatch: {e}"))?;
        let recipient_script = recipient.script_pubkey();

        // Approved (Rune, amount) by recipient output index.
        let mut approved: BTreeMap<usize, (String, u128)> = BTreeMap::new();
        let mut approved_runes: BTreeSet<String> = BTreeSet::new();
        for transfer in &intent.transfers {
            let rune_id = transfer
                .rune_id
                .parse::<RuneId>()
                .map_err(|e| format!("Invalid Rune intent ID: {e}"))?
                .to_string();
            let amount = transfer
                .amount
                .parse::<u128>()
                .map_err(|e| format!("Invalid Rune intent amount: {e}"))?;
            if amount == 0 {
                return Err("Rune transfer amount must be greater than zero".to_string());
            }
            let index = usize::try_from(transfer.recipient_vout)
                .map_err(|_| "Rune recipient output index is invalid".to_string())?;
            let output = psbt
                .unsigned_tx
                .output
                .get(index)
                .ok_or_else(|| "Rune recipient output is missing".to_string())?;
            if output.script_pubkey != recipient_script {
                return Err("Rune recipient output does not match the approved address".to_string());
            }
            if !approved_runes.insert(rune_id.clone()) {
                return Err("Rune batch transfer approves a Rune more than once".to_string());
            }
            if approved.insert(index, (rune_id, amount)).is_some() {
                return Err("Rune batch transfer approves one output more than once".to_string());
            }
        }

        let is_mine = |script: &ScriptBuf| {
            self.vault_wallet.is_mine(script.clone())
                || self
                    .payment_wallet
                    .as_ref()
                    .is_some_and(|wallet| wallet.is_mine(script.clone()))
        };
        // Nothing may leave the wallet except through an approved output.
        let mut data_outputs = 0_usize;
        for (index, output) in psbt.unsigned_tx.output.iter().enumerate() {
            if approved.contains_key(&index) {
                continue;
            }
            if output.script_pubkey.is_op_return() {
                data_outputs += 1;
            } else if !is_mine(&output.script_pubkey) {
                return Err(
                    "Rune batch transfer has an output that is neither approved nor owned by this wallet"
                        .to_string(),
                );
            }
        }
        if data_outputs != 1 {
            return Err("Rune batch transfer must carry exactly one runestone output".to_string());
        }

        let analysis_json = self.analyze_psbt(&Self::encode_psbt_base64(psbt))?;
        let analysis: crate::ordinals::shield::AnalysisResult =
            serde_json::from_str(&analysis_json)
                .map_err(|e| format!("Failed to decode Rune Shield analysis: {e}"))?;
        if !analysis.inscriptions_burned.is_empty()
            || analysis
                .inputs
                .iter()
                .any(|input| !input.inscriptions.is_empty())
        {
            return Err(
                "Rune transfers cannot spend inscription-bearing inputs or burn inscriptions"
                    .to_string(),
            );
        }
        // Input order decides which sats reach the fee. No Rune input may.
        let output_value = psbt
            .unsigned_tx
            .output
            .iter()
            .try_fold(0_u64, |total, output| {
                total.checked_add(output.value.to_sat())
            })
            .ok_or_else(|| "Rune output value overflow".to_string())?;
        let mut input_end = 0_u64;
        for input in &analysis.inputs {
            input_end = input_end
                .checked_add(input.value)
                .ok_or_else(|| "Rune input value overflow".to_string())?;
            if !input.runes.is_empty() && input_end > output_value {
                return Err("Rune postage cannot fund transaction fees".to_string());
            }
        }
        let actions = analysis
            .rune_actions
            .as_ref()
            .ok_or_else(|| "Rune transfer has no verifiable Rune allocation".to_string())?;
        if actions.is_cenotaph {
            return Err("Rune transfer is a cenotaph and would burn its inputs".to_string());
        }
        if !actions.burned.is_empty() {
            return Err("Rune transfer would burn Rune balances".to_string());
        }
        if actions.etching.is_some() || actions.mint.is_some() {
            return Err("Rune transfer unexpectedly contains an etching or mint".to_string());
        }
        if !actions.has_runestone
            || usize::try_from(actions.edict_count).ok() != Some(intent.transfers.len())
        {
            return Err("Rune batch transfer must contain exactly one edict per Rune".to_string());
        }

        let mut input_totals: BTreeMap<String, u128> = BTreeMap::new();
        for input in &analysis.inputs {
            for rune in &input.runes {
                let amount = rune
                    .amount
                    .parse::<u128>()
                    .map_err(|e| format!("Invalid analyzed Rune input amount: {e}"))?;
                let total = input_totals.entry(rune.rune_id.clone()).or_default();
                *total = total
                    .checked_add(amount)
                    .ok_or_else(|| "Analyzed Rune input amount overflow".to_string())?;
            }
        }

        let mut output_totals: BTreeMap<String, u128> = BTreeMap::new();
        let mut delivered: BTreeMap<usize, u128> = BTreeMap::new();
        for output in &analysis.outputs {
            let output_index = usize::try_from(output.vout)
                .map_err(|_| "Analyzed Rune output index is invalid".to_string())?;
            let txout = psbt
                .unsigned_tx
                .output
                .get(output_index)
                .ok_or_else(|| "Analyzed Rune output is missing".to_string())?;
            for rune in &output.runes {
                let amount = rune
                    .amount
                    .parse::<u128>()
                    .map_err(|e| format!("Invalid analyzed Rune output amount: {e}"))?;
                let total = output_totals.entry(rune.rune_id.clone()).or_default();
                *total = total
                    .checked_add(amount)
                    .ok_or_else(|| "Analyzed Rune output amount overflow".to_string())?;

                if let Some((approved_rune, _)) = approved.get(&output_index) {
                    if &rune.rune_id != approved_rune {
                        return Err(
                            "Rune recipient output would receive an unapproved Rune".to_string()
                        );
                    }
                    let sent = delivered.entry(output_index).or_default();
                    *sent = sent
                        .checked_add(amount)
                        .ok_or_else(|| "Rune recipient amount overflow".to_string())?;
                } else if !is_mine(&txout.script_pubkey) {
                    return Err(
                        "Rune change would be sent to an output not owned by this wallet"
                            .to_string(),
                    );
                }
            }
        }
        for (index, (rune_id, requested)) in &approved {
            let sent = delivered.get(index).copied().unwrap_or_default();
            if sent != *requested {
                return Err(format!(
                    "Rune recipient amount mismatch for {rune_id}: approved {requested}, transaction sends {sent}"
                ));
            }
        }
        if input_totals != output_totals {
            return Err("Rune inputs and outputs do not balance exactly".to_string());
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{ensure_standard_size, MAX_STANDARD_TX_VSIZE};

    #[test]
    fn a_transaction_over_the_standard_size_is_refused() {
        assert!(ensure_standard_size(MAX_STANDARD_TX_VSIZE).is_ok());
        let error = ensure_standard_size(MAX_STANDARD_TX_VSIZE + 1)
            .unwrap_err()
            .to_string();
        assert!(error.contains("too large for one transaction"), "{error}");
    }
}
