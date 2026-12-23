//! Coin-control PSBT builders: salvage, consolidate, send-with-salvage, rare-sat extraction.

use super::fees::{fee_for_vsize, fee_rate_from_sat_per_vb_f64};
use crate::error::ZincError;
use crate::wallet::ZincWallet;
use bdk_wallet::Wallet;
use bitcoin::psbt::Psbt;
use bitcoin::{Address, Amount, FeeRate, Transaction};
use std::str::FromStr;

impl ZincWallet {
    /// Build an unsigned "sat surgery" / salvage PSBT: spend the given inscription-bearing UTXOs and
    /// recover their cardinal (non-inscription) sats, keeping each inscription in its own
    /// `target_postage` output sent to `ordinals_address`; the recovered remainder (minus fee) goes to
    /// `destination`.
    ///
    /// Outputs are hand-ordered (postage outputs first, then recovery) so the inscription sats — assumed
    /// at offset 0 of each input — land in the padded outputs. This assumption is NOT trusted blindly:
    /// the caller MUST run the Ordinal Shield (`analyze_psbt`) on the result and refuse to sign if any
    /// inscription would move/burn (the shield uses real satpoint offsets).
    pub fn plan_salvage_tx(
        &self,
        outpoints: &[bitcoin::OutPoint],
        fee_rate: FeeRate,
        target_postage: u64,
        ordinals_address: &Address,
        destination: &Address,
    ) -> Result<Psbt, ZincError> {
        use bitcoin::{ScriptBuf, Sequence, TxIn, TxOut, Witness};

        if !self.ordinals_verified {
            return Err(ZincError::WalletError(
                "Ordinals verification failed - safety lock engaged. Please retry sync."
                    .to_string(),
            ));
        }
        if outpoints.is_empty() {
            return Err(ZincError::WalletError(
                "No UTXOs selected for salvage".to_string(),
            ));
        }

        // Dust floor: 546 sats clears every standard output type and matches our postage target.
        let dust = target_postage.max(546);

        // Resolve each selected UTXO together with the offset of its (single) inscription
        // in O(T + U + I + K) via single-pass lookup tables.
        let owned_txouts = self.owned_txouts_map();
        let inscription_offsets = self.inscription_offsets_by_outpoint();
        struct SalvageInput {
            op: bitcoin::OutPoint,
            txo: TxOut,
            offset: u64,
        }
        let mut metas: Vec<SalvageInput> = Vec::with_capacity(outpoints.len());
        for op in outpoints {
            if self.rare_sat_outpoints.contains_key(op) {
                return Err(ZincError::WalletError(
                    "Rare sats are protected and cannot be used by salvage".to_string(),
                ));
            }
            let txo = owned_txouts
                .get(op)
                .cloned()
                .ok_or_else(|| ZincError::WalletError(format!("UTXO not found in wallet: {op}")))?;
            let offsets = inscription_offsets
                .get(op)
                .map_or(&[][..], Vec::as_slice);
            // Multiple inscriptions in one UTXO can't each be padded without modelling every sat
            // boundary; refuse here (the user can salvage it alone) rather than risk moving one.
            if offsets.len() > 1 {
                return Err(ZincError::WalletError(format!(
                    "UTXO {op} holds multiple inscriptions; salvage it on its own"
                )));
            }
            let offset = offsets.first().copied().unwrap_or(0);
            let value = txo.value.to_sat();
            if offset.saturating_add(target_postage) > value {
                return Err(ZincError::WalletError(format!(
                    "Inscription in {op} sits too close to the UTXO end to pad to {target_postage} sats"
                )));
            }
            metas.push(SalvageInput {
                op: *op,
                txo,
                offset,
            });
        }

        // Place the input with the largest trailing cardinal LAST: only the final output's value is
        // reduced by the fee, and that reduction must never shift an earlier inscription's sat.
        metas.sort_by_key(|m| {
            m.txo
                .value
                .to_sat()
                .saturating_sub(m.offset + target_postage)
        });

        let ord_spk = ordinals_address.script_pubkey();
        let dest_spk = destination.script_pubkey();

        // Partition every input's sats, IN STREAM ORDER, into outputs:
        //   [lead cardinal -> dest] [postage (holds the inscription sat) -> ord] [trail cardinal -> dest]
        // Bitcoin assigns sats to outputs in input order, so this is the only layout that keeps each
        // inscription inside its own padded output. Sub-dust lead/trail is folded into that input's
        // postage (a little extra padding) — never dropped mid-stream, which would shift later sats.
        // The bool marks cardinal (dest) outputs; the fee comes out of the final one.
        let mut segments: Vec<(u64, ScriptBuf, bool)> = Vec::new();
        for m in &metas {
            let value = m.txo.value.to_sat();
            let offset = m.offset;
            let trail = value - offset - target_postage;
            let mut postage = target_postage;
            if offset >= dust {
                segments.push((offset, dest_spk.clone(), true));
            } else {
                postage += offset; // fold sub-dust lead: postage window now starts at sat 0
            }
            if trail >= dust {
                segments.push((postage, ord_spk.clone(), false));
                segments.push((trail, dest_spk.clone(), true));
            } else {
                segments.push((postage + trail, ord_spk.clone(), false)); // fold sub-dust trail
            }
        }

        // Fee from a dummy tx with the real witnesses + the real output set.
        let mut dummy_inputs: Vec<TxIn> = Vec::with_capacity(metas.len());
        for m in &metas {
            let mut input = TxIn {
                previous_output: m.op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            };
            if m.txo.script_pubkey.is_p2tr() {
                input.witness.push(vec![0u8; 64]);
            } else {
                input.witness.push(vec![0u8; 72]);
                input.witness.push(vec![0u8; 33]);
            }
            dummy_inputs.push(input);
        }
        let dummy_outputs: Vec<TxOut> = segments
            .iter()
            .map(|(v, spk, _)| TxOut {
                value: Amount::from_sat(*v),
                script_pubkey: spk.clone(),
            })
            .collect();
        let dummy_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: dummy_inputs,
            output: dummy_outputs,
        };
        let fee = fee_for_vsize(fee_rate, dummy_tx.vsize() as u64);

        // The final output must be cardinal, so the fee never touches a postage (inscription) output.
        let last_idx = segments.len() - 1;
        if !segments[last_idx].2 {
            return Err(ZincError::WalletError(
                "Selected inscriptions have no cardinal sats above the dust threshold to salvage"
                    .to_string(),
            ));
        }
        let last_after_fee = segments[last_idx].0.checked_sub(fee).ok_or_else(|| {
            ZincError::WalletError(format!(
                "Salvage is too small to cover the network fee ({fee} sats)"
            ))
        })?;

        let mut outputs: Vec<TxOut> = Vec::with_capacity(segments.len());
        for (i, (v, spk, _)) in segments.iter().enumerate() {
            if i == last_idx {
                // Drop the final cardinal output if the fee leaves it below dust (absorbed into the
                // fee); dropping the LAST output never shifts an inscription.
                if last_after_fee >= dust {
                    outputs.push(TxOut {
                        value: Amount::from_sat(last_after_fee),
                        script_pubkey: spk.clone(),
                    });
                }
            } else {
                outputs.push(TxOut {
                    value: Amount::from_sat(*v),
                    script_pubkey: spk.clone(),
                });
            }
        }
        if outputs.is_empty() {
            return Err(ZincError::WalletError(
                "Salvage produced no spendable outputs".to_string(),
            ));
        }

        let real_inputs: Vec<TxIn> = metas
            .iter()
            .map(|m| TxIn {
                previous_output: m.op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect();
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: real_inputs,
            output: outputs,
        };
        let mut psbt = Psbt::from_unsigned_tx(tx)
            .map_err(|e| ZincError::WalletError(format!("Failed to build salvage PSBT: {e}")))?;
        for (i, m) in metas.iter().enumerate() {
            psbt.inputs[i].witness_utxo = Some(m.txo.clone());
        }
        Ok(psbt)
    }

    /// Build an unsigned consolidation PSBT: sweep the given (cardinal-only) UTXOs into a single
    /// output at `destination`, minus fee. Refuses any inscription/rune-protected outpoint as a
    /// defense-in-depth check (the caller should only pass clean UTXOs).
    pub fn plan_consolidate_tx(
        &self,
        outpoints: &[bitcoin::OutPoint],
        fee_rate: FeeRate,
        destination: &Address,
    ) -> Result<Psbt, ZincError> {
        use bitcoin::{ScriptBuf, Sequence, TxIn, TxOut, Witness};

        // The inscribed-outpoint refusal below is only as good as the ord data
        // behind `inscribed_utxos`; without a verified sync that set can be
        // empty while inscriptions sit in the selection, so a sweep would burn
        // their postage. Same safety lock as plan_salvage_tx / send-with-salvage.
        if !self.ordinals_verified {
            return Err(ZincError::WalletError(
                "Ordinals verification failed - safety lock engaged. Please retry sync."
                    .to_string(),
            ));
        }
        if outpoints.is_empty() {
            return Err(ZincError::WalletError(
                "No UTXOs selected for consolidation".to_string(),
            ));
        }

        let owned_txouts = self.owned_txouts_map();
        let mut resolved: Vec<(bitcoin::OutPoint, TxOut)> = Vec::with_capacity(outpoints.len());
        for op in outpoints {
            if self.inscribed_utxos.contains(op) {
                return Err(ZincError::WalletError(format!(
                    "Refusing to consolidate a protected (inscription/rune) UTXO: {op}"
                )));
            }
            let txo = owned_txouts
                .get(op)
                .cloned()
                .ok_or_else(|| ZincError::WalletError(format!("UTXO not found in wallet: {op}")))?;
            resolved.push((*op, txo));
        }

        let total_input: u64 = resolved.iter().map(|(_, t)| t.value.to_sat()).sum();
        let dest_spk = destination.script_pubkey();

        let mut dummy_inputs = Vec::new();
        for (op, txo) in &resolved {
            let mut input = TxIn {
                previous_output: *op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            };
            if txo.script_pubkey.is_p2tr() {
                input.witness.push(vec![0u8; 64]);
            } else {
                input.witness.push(vec![0u8; 72]);
                input.witness.push(vec![0u8; 33]);
            }
            dummy_inputs.push(input);
        }
        let dummy_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: dummy_inputs.clone(),
            output: vec![TxOut {
                value: Amount::from_sat(total_input),
                script_pubkey: dest_spk.clone(),
            }],
        };
        let fee = fee_for_vsize(fee_rate, dummy_tx.vsize() as u64);

        let consolidated = total_input
            .checked_sub(fee)
            .filter(|v| *v >= 546)
            .ok_or_else(|| {
                ZincError::WalletError(format!(
                    "Insufficient funds for consolidation: input {total_input}, fee {fee}"
                ))
            })?;

        let mut inputs = dummy_inputs;
        for input in &mut inputs {
            input.witness = Witness::new();
        }
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs,
            output: vec![TxOut {
                value: Amount::from_sat(consolidated),
                script_pubkey: dest_spk,
            }],
        };

        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|e| {
            ZincError::WalletError(format!("Failed to build consolidation PSBT: {e}"))
        })?;
        for (i, (_, txo)) in resolved.iter().enumerate() {
            psbt.inputs[i].witness_utxo = Some(txo.clone());
        }
        Ok(psbt)
    }

    /// Parse string inputs and return a base64 consolidation PSBT.
    pub fn plan_consolidate_base64(
        &self,
        outpoints: &[String],
        fee_rate_sat_vb: f64,
        destination: &str,
    ) -> Result<String, ZincError> {
        let network = self.vault_wallet.network();
        let fee_rate = fee_rate_from_sat_per_vb_f64(fee_rate_sat_vb)?;
        let dest_addr = Address::from_str(destination)
            .map_err(|e| ZincError::ConfigError(format!("Invalid destination address: {e}")))?
            .require_network(network)
            .map_err(|e| {
                ZincError::ConfigError(format!("Destination address network mismatch: {e}"))
            })?;
        let mut ops = Vec::with_capacity(outpoints.len());
        for s in outpoints {
            ops.push(
                bitcoin::OutPoint::from_str(s)
                    .map_err(|e| ZincError::ConfigError(format!("Invalid outpoint {s}: {e}")))?,
            );
        }
        let psbt = self.plan_consolidate_tx(&ops, fee_rate, &dest_addr)?;
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Build an unsigned "smart send" PSBT that pays `recipient` `amount_sats`, automatically salvaging
    /// any inscription-bearing UTXOs among `input_outpoints` (their cardinal sats help fund the send).
    ///
    /// Each inscribed input is padded inside its own postage output at the inscription's real sat
    /// offset; the recipient + change are paid from the contiguous cardinal at the tail (the
    /// largest inscribed input's trailing cardinal — placed last — plus the clean inputs), and every
    /// earlier inscribed input's cardinal returns to the wallet as its own change. The caller MUST
    /// still verify the result with `analyze_psbt` before signing.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_send_with_salvage_tx(
        &self,
        input_outpoints: &[bitcoin::OutPoint],
        recipient: &Address,
        amount_sats: u64,
        fee_rate: FeeRate,
        target_postage: u64,
        ordinals_address: &Address,
        change_address: &Address,
    ) -> Result<Psbt, ZincError> {
        use bitcoin::{ScriptBuf, Sequence, TxIn, TxOut, Witness};

        if !self.ordinals_verified {
            return Err(ZincError::WalletError(
                "Ordinals verification failed - safety lock engaged. Please retry sync."
                    .to_string(),
            ));
        }
        if input_outpoints.is_empty() {
            return Err(ZincError::WalletError(
                "No inputs provided for send".to_string(),
            ));
        }
        if amount_sats == 0 {
            return Err(ZincError::WalletError(
                "Send amount must be greater than zero".to_string(),
            ));
        }

        // Resolve every input together with the offset of its inscription (clean inputs carry none)
        // in O(T + U + I + K) via single-pass lookup tables.
        let owned_txouts = self.owned_txouts_map();
        let inscription_offsets = self.inscription_offsets_by_outpoint();
        let dust = target_postage.max(546);
        struct SendInput {
            op: bitcoin::OutPoint,
            txo: TxOut,
            offset: u64,
        }
        let mut inscribed: Vec<SendInput> = Vec::new();
        let mut clean: Vec<SendInput> = Vec::new();
        for op in input_outpoints {
            if self.rare_sat_outpoints.contains_key(op) {
                return Err(ZincError::WalletError(
                    "Rare sats are protected and cannot be used by send-with-salvage".to_string(),
                ));
            }
            let txo = owned_txouts
                .get(op)
                .cloned()
                .ok_or_else(|| ZincError::WalletError(format!("UTXO not found in wallet: {op}")))?;
            if self.inscribed_utxos.contains(op) {
                let offsets = inscription_offsets
                    .get(op)
                    .map_or(&[][..], Vec::as_slice);
                if offsets.len() > 1 {
                    return Err(ZincError::WalletError(format!(
                        "UTXO {op} holds multiple inscriptions; salvage it on its own first"
                    )));
                }
                let offset = offsets.first().copied().unwrap_or(0);
                if offset.saturating_add(target_postage) > txo.value.to_sat() {
                    return Err(ZincError::WalletError(format!(
                        "Inscription in {op} sits too close to the UTXO end to pad to {target_postage} sats"
                    )));
                }
                inscribed.push(SendInput {
                    op: *op,
                    txo,
                    offset,
                });
            } else {
                clean.push(SendInput {
                    op: *op,
                    txo,
                    offset: 0,
                });
            }
        }

        // Largest trailing cardinal LAST among inscribed inputs, right before the clean inputs: only
        // that last inscribed input's trail + the clean inputs form the contiguous cardinal run the
        // recipient + change are paid from. Every earlier inscribed input's cardinal is stranded
        // between postage outputs and returns to the wallet as its own change.
        inscribed.sort_by_key(|m| {
            m.txo
                .value
                .to_sat()
                .saturating_sub(m.offset + target_postage)
        });
        let ordered: Vec<&SendInput> = inscribed.iter().chain(clean.iter()).collect();

        let ord_spk = ordinals_address.script_pubkey();
        let recipient_spk = recipient.script_pubkey();
        let change_spk = change_address.script_pubkey();

        let build_inputs = || {
            ordered
                .iter()
                .map(|m| {
                    let mut input = TxIn {
                        previous_output: m.op,
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                        witness: Witness::new(),
                    };
                    if m.txo.script_pubkey.is_p2tr() {
                        input.witness.push(vec![0u8; 64]);
                    } else {
                        input.witness.push(vec![0u8; 72]);
                        input.witness.push(vec![0u8; 33]);
                    }
                    input
                })
                .collect::<Vec<_>>()
        };

        // Leading outputs (everything before the recipient/change pool): each inscribed input's padded
        // postage in stream order, plus any stranded cardinal as self-change. The last inscribed input
        // emits only its postage — its trailing cardinal flows into the spend pool below. Sub-dust
        // lead/trail is folded into that input's postage rather than dropped (which would shift sats).
        let mut leading: Vec<TxOut> = Vec::new();
        let inscribed_count = inscribed.len();
        for (idx, m) in inscribed.iter().enumerate() {
            let value = m.txo.value.to_sat();
            let offset = m.offset;
            let trail = value - offset - target_postage;
            let mut postage = target_postage;
            if offset >= dust {
                leading.push(TxOut {
                    value: Amount::from_sat(offset),
                    script_pubkey: change_spk.clone(),
                });
            } else {
                postage += offset;
            }
            if idx + 1 == inscribed_count {
                leading.push(TxOut {
                    value: Amount::from_sat(postage),
                    script_pubkey: ord_spk.clone(),
                });
            } else if trail >= dust {
                leading.push(TxOut {
                    value: Amount::from_sat(postage),
                    script_pubkey: ord_spk.clone(),
                });
                leading.push(TxOut {
                    value: Amount::from_sat(trail),
                    script_pubkey: change_spk.clone(),
                });
            } else {
                leading.push(TxOut {
                    value: Amount::from_sat(postage + trail),
                    script_pubkey: ord_spk.clone(),
                });
            }
        }

        // Contiguous spendable pool at the tail: last inscribed input's trail + all clean inputs.
        let last_trail = inscribed
            .last()
            .map_or(0, |m| m.txo.value.to_sat() - m.offset - target_postage);
        let clean_total: u64 = clean.iter().map(|m| m.txo.value.to_sat()).sum();
        let pool = last_trail + clean_total;

        // Fee from a dummy tx with the leading outputs + recipient + a change placeholder (worst case).
        let mut dummy_out = leading.clone();
        dummy_out.push(TxOut {
            value: Amount::from_sat(amount_sats),
            script_pubkey: recipient_spk.clone(),
        });
        dummy_out.push(TxOut {
            value: Amount::from_sat(0),
            script_pubkey: change_spk.clone(),
        });
        let dummy_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: build_inputs(),
            output: dummy_out,
        };
        let fee = fee_for_vsize(fee_rate, dummy_tx.vsize() as u64);

        let change = pool.checked_sub(amount_sats + fee).ok_or_else(|| {
            ZincError::WalletError(format!(
                "Insufficient funds: the amount must be covered by the largest inscription's cardinal sats plus clean UTXOs (have {pool}, need {} = amount {amount_sats} + fee {fee})",
                amount_sats + fee
            ))
        })?;

        let mut outputs = leading;
        outputs.push(TxOut {
            value: Amount::from_sat(amount_sats),
            script_pubkey: recipient_spk,
        });
        // Keep a change output only if it clears dust; otherwise the remainder is absorbed into the fee.
        if change >= dust {
            outputs.push(TxOut {
                value: Amount::from_sat(change),
                script_pubkey: change_spk,
            });
        }

        let mut real_inputs = build_inputs();
        for input in &mut real_inputs {
            input.witness = Witness::new();
        }
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: real_inputs,
            output: outputs,
        };
        let mut psbt = Psbt::from_unsigned_tx(tx)
            .map_err(|e| ZincError::WalletError(format!("Failed to build send PSBT: {e}")))?;
        for (i, m) in ordered.iter().enumerate() {
            psbt.inputs[i].witness_utxo = Some(m.txo.clone());
        }
        Ok(psbt)
    }

    /// Parse string inputs and return a base64 smart-send (send-with-salvage) PSBT.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_send_with_salvage_base64(
        &self,
        input_outpoints: &[String],
        recipient: &str,
        amount_sats: u64,
        fee_rate_sat_vb: f64,
        target_postage: u64,
        ordinals_address: &str,
        change_address: &str,
    ) -> Result<String, ZincError> {
        let network = self.vault_wallet.network();
        let fee_rate = fee_rate_from_sat_per_vb_f64(fee_rate_sat_vb)?;
        let parse_addr = |s: &str, what: &str| -> Result<Address, ZincError> {
            Address::from_str(s)
                .map_err(|e| ZincError::ConfigError(format!("Invalid {what} address: {e}")))?
                .require_network(network)
                .map_err(|e| {
                    ZincError::ConfigError(format!("{what} address network mismatch: {e}"))
                })
        };
        let recipient_addr = parse_addr(recipient, "recipient")?;
        let ord_addr = parse_addr(ordinals_address, "ordinals")?;
        let change_addr = parse_addr(change_address, "change")?;
        let mut ops = Vec::with_capacity(input_outpoints.len());
        for s in input_outpoints {
            ops.push(
                bitcoin::OutPoint::from_str(s)
                    .map_err(|e| ZincError::ConfigError(format!("Invalid outpoint {s}: {e}")))?,
            );
        }
        let psbt = self.plan_send_with_salvage_tx(
            &ops,
            &recipient_addr,
            amount_sats,
            fee_rate,
            target_postage,
            &ord_addr,
            &change_addr,
        )?;
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Parse string inputs (outpoints `txid:vout`, addresses, fee rate) and return a base64 salvage PSBT.
    pub fn plan_salvage_base64(
        &self,
        outpoints: &[String],
        fee_rate_sat_vb: f64,
        target_postage: u64,
        ordinals_address: &str,
        destination: &str,
    ) -> Result<String, ZincError> {
        let network = self.vault_wallet.network();
        let fee_rate = fee_rate_from_sat_per_vb_f64(fee_rate_sat_vb)?;
        let ord_addr = Address::from_str(ordinals_address)
            .map_err(|e| ZincError::ConfigError(format!("Invalid ordinals address: {e}")))?
            .require_network(network)
            .map_err(|e| {
                ZincError::ConfigError(format!("Ordinals address network mismatch: {e}"))
            })?;
        let dest_addr = Address::from_str(destination)
            .map_err(|e| ZincError::ConfigError(format!("Invalid destination address: {e}")))?
            .require_network(network)
            .map_err(|e| {
                ZincError::ConfigError(format!("Destination address network mismatch: {e}"))
            })?;
        let mut ops = Vec::with_capacity(outpoints.len());
        for s in outpoints {
            ops.push(
                bitcoin::OutPoint::from_str(s)
                    .map_err(|e| ZincError::ConfigError(format!("Invalid outpoint {s}: {e}")))?,
            );
        }
        let psbt = self.plan_salvage_tx(&ops, fee_rate, target_postage, &ord_addr, &dest_addr)?;
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Build an unsigned sat-aware extraction PSBT for exactly one rare-sat UTXO.
    ///
    /// The selected output is the first input. Its complete sat stream is emitted
    /// before any fee-funding change, partitioned into cardinal prefix, one
    /// protected asset output, and cardinal suffix. The protected interval spans
    /// every rare sat and inscription in the source output, so an inscription
    /// bound to a rare sat moves with it instead of being rejected or detached.
    /// Clean wallet UTXOs appended after the protected input pay the fee.
    pub fn plan_extract_rare_sats_tx(
        &self,
        outpoint: &bitcoin::OutPoint,
        fee_rate: FeeRate,
        target_postage: u64,
        protected_address: &Address,
        change_address: &Address,
    ) -> Result<Psbt, ZincError> {
        use bitcoin::{ScriptBuf, Sequence, TxIn, TxOut, Witness};

        if !self.ordinals_verified || !self.ordinals_metadata_complete {
            return Err(ZincError::WalletError(
                "Ordinals verification failed - safety lock engaged. Please retry sync."
                    .to_string(),
            ));
        }
        if protected_address.address_type() != Some(bitcoin::AddressType::P2tr) {
            return Err(ZincError::ConfigError(
                "Rare sats must be extracted to a Taproot address".to_string(),
            ));
        }
        let selected = self.resolve_owned_txout(outpoint).ok_or_else(|| {
            ZincError::WalletError(format!("UTXO not found in wallet: {outpoint}"))
        })?;
        let rare = self.rare_sat_outpoints.get(outpoint).ok_or_else(|| {
            ZincError::WalletError(
                "Selected output does not contain verified rare sats".to_string(),
            )
        })?;
        if rare.sats.is_empty() || rare.sats.len() as u64 != rare.count {
            return Err(ZincError::WalletError(
                "Rare-sat positions are incomplete; retry Ordinals sync".to_string(),
            ));
        }
        if self
            .outpoint_runes
            .get(outpoint)
            .is_some_and(|runes| !runes.is_empty())
        {
            return Err(ZincError::WalletError(
                "This output also contains Runes; move the Runes before extracting rare sats"
                    .to_string(),
            ));
        }

        let value = selected.value.to_sat();
        let mut protected_offsets = rare.sats.iter().map(|sat| sat.offset).collect::<Vec<_>>();
        protected_offsets.extend(
            self.inscriptions
                .iter()
                .filter(|inscription| inscription.satpoint.outpoint == *outpoint)
                .map(|inscription| inscription.satpoint.offset),
        );
        protected_offsets.sort_unstable();
        let first = *protected_offsets
            .first()
            .ok_or_else(|| ZincError::WalletError("No protected sats found".to_string()))?;
        let last = *protected_offsets.last().unwrap_or(&first);
        if last >= value {
            return Err(ZincError::WalletError(
                "Protected sat offset exceeds the selected output".to_string(),
            ));
        }

        let protected_postage = target_postage.max(546);
        let dust = protected_postage;
        let zone_start = if first >= dust { first } else { 0 };
        let requested_end = last
            .checked_add(protected_postage)
            .ok_or_else(|| ZincError::WalletError("Protected postage overflow".to_string()))?;
        let mut zone_end = requested_end.min(value);
        if value.saturating_sub(zone_end) < dust {
            zone_end = value;
        }
        let protected_value = zone_end.saturating_sub(zone_start);
        if protected_value < dust {
            return Err(ZincError::WalletError(
                "Selected output is too small to create a protected rare-sat output".to_string(),
            ));
        }

        let protected_spk = protected_address.script_pubkey();
        let change_spk = change_address.script_pubkey();
        let mut selected_outputs = Vec::new();
        if zone_start > 0 {
            selected_outputs.push(TxOut {
                value: Amount::from_sat(zone_start),
                script_pubkey: change_spk.clone(),
            });
        }
        selected_outputs.push(TxOut {
            value: Amount::from_sat(protected_value),
            script_pubkey: protected_spk,
        });
        if zone_end < value {
            selected_outputs.push(TxOut {
                value: Amount::from_sat(value - zone_end),
                script_pubkey: change_spk.clone(),
            });
        }

        let mut fee_candidates = Vec::<(bitcoin::OutPoint, TxOut)>::new();
        let mut collect = |wallet: &Wallet| {
            for candidate in self.current_unspent(wallet) {
                if candidate.outpoint == *outpoint
                    || self.inscribed_utxos.contains(&candidate.outpoint)
                    || !matches!(
                        candidate.chain_position,
                        bdk_chain::ChainPosition::Confirmed { .. }
                    )
                {
                    continue;
                }
                fee_candidates.push((candidate.outpoint, candidate.txout));
            }
        };
        collect(&self.vault_wallet);
        if let Some(wallet) = &self.payment_wallet {
            collect(wallet);
        }
        fee_candidates.sort_by(|left, right| {
            left.1
                .value
                .cmp(&right.1.value)
                .then_with(|| left.0.to_string().cmp(&right.0.to_string()))
        });

        let make_input = |op: bitcoin::OutPoint, txo: &TxOut, dummy: bool| {
            let mut input = TxIn {
                previous_output: op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            };
            if dummy {
                if txo.script_pubkey.is_p2tr() {
                    input.witness.push(vec![0u8; 64]);
                } else {
                    input.witness.push(vec![0u8; 72]);
                    input.witness.push(vec![0u8; 33]);
                }
            }
            input
        };

        let mut funding = Vec::<(bitcoin::OutPoint, TxOut)>::new();
        let (fee, funding_total) = loop {
            let funding_total = funding
                .iter()
                .map(|(_, txo)| txo.value.to_sat())
                .sum::<u64>();
            let mut dummy_outputs = selected_outputs.clone();
            dummy_outputs.push(TxOut {
                value: Amount::from_sat(0),
                script_pubkey: change_spk.clone(),
            });
            let mut dummy_inputs = vec![make_input(*outpoint, &selected, true)];
            dummy_inputs.extend(funding.iter().map(|(op, txo)| make_input(*op, txo, true)));
            let dummy = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: dummy_inputs,
                output: dummy_outputs,
            };
            let fee = fee_for_vsize(fee_rate, dummy.vsize() as u64);
            if funding_total >= fee {
                break (fee, funding_total);
            }
            let next = fee_candidates.get(funding.len()).cloned().ok_or_else(|| {
                ZincError::WalletError(
                    "A clean confirmed BTC output is required to pay the extraction fee"
                        .to_string(),
                )
            })?;
            funding.push(next);
        };

        let mut outputs = selected_outputs;
        let funding_change = funding_total.saturating_sub(fee);
        if funding_change >= dust {
            outputs.push(TxOut {
                value: Amount::from_sat(funding_change),
                script_pubkey: change_spk,
            });
        }

        let mut inputs = vec![make_input(*outpoint, &selected, false)];
        inputs.extend(funding.iter().map(|(op, txo)| make_input(*op, txo, false)));
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs,
            output: outputs,
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|error| {
            ZincError::WalletError(format!("Failed to build rare-sat extraction PSBT: {error}"))
        })?;
        psbt.inputs[0].witness_utxo = Some(selected);
        for (index, (_, txo)) in funding.into_iter().enumerate() {
            psbt.inputs[index + 1].witness_utxo = Some(txo);
        }
        Ok(psbt)
    }

    /// Parse an extraction request and return a base64 unsigned PSBT.
    pub fn plan_extract_rare_sats_base64(
        &self,
        outpoint: &str,
        fee_rate_sat_vb: f64,
        target_postage: u64,
        protected_address: &str,
        change_address: &str,
    ) -> Result<String, ZincError> {
        let network = self.vault_wallet.network();
        let fee_rate = fee_rate_from_sat_per_vb_f64(fee_rate_sat_vb)?;
        let parse_address = |value: &str, label: &str| -> Result<Address, ZincError> {
            Address::from_str(value)
                .map_err(|error| {
                    ZincError::ConfigError(format!("Invalid {label} address: {error}"))
                })?
                .require_network(network)
                .map_err(|error| {
                    ZincError::ConfigError(format!("{label} address network mismatch: {error}"))
                })
        };
        let outpoint = bitcoin::OutPoint::from_str(outpoint)
            .map_err(|error| ZincError::ConfigError(format!("Invalid outpoint: {error}")))?;
        let protected_address = parse_address(protected_address, "protected")?;
        let change_address = parse_address(change_address, "change")?;
        let psbt = self.plan_extract_rare_sats_tx(
            &outpoint,
            fee_rate,
            target_postage,
            &protected_address,
            &change_address,
        )?;
        Ok(Self::encode_psbt_base64(&psbt))
    }
}
