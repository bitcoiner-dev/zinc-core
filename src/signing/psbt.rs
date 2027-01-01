//! Software PSBT signing, Ordinal Shield enrichment, batch preflight, and inscription reveal signing.

use super::external_ops::verify_external_input_signatures;
use crate::error::ZincError;
use crate::wallet::{
    wasm_now_secs, ApprovedRevealLeaf, BatchRevealInput, BitcoinTransferIntent,
    ConstructedTransactionIntent, RuneBatchTransferIntent, RuneTransferIntent, SignOptions,
    ZincWallet, ABSURD_FEE_RATE_SAT_VB, ABSURD_FEE_SATS, ABSURD_UNESTIMATED_FEE_SATS,
    LOG_TARGET_BUILDER,
};
use bdk_wallet::signer::SignersContainer;
use bdk_wallet::{KeychainKind, Wallet};
use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::{Address, Network};
use std::str::FromStr;

impl ZincWallet {
    pub(crate) fn encode_psbt_base64(psbt: &Psbt) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(psbt.serialize())
    }

    /// Resolve the prevout a PSBT input spends, from either UTXO field.
    fn declared_prevout(psbt: &Psbt, index: usize) -> Option<&bitcoin::TxOut> {
        if let Some(txout) = psbt.inputs[index].witness_utxo.as_ref() {
            return Some(txout);
        }
        let vout = psbt.unsigned_tx.input[index].previous_output.vout as usize;
        psbt.inputs[index]
            .non_witness_utxo
            .as_ref()
            .and_then(|prev| prev.output.get(vout))
    }

    /// Resolve ownership independently of the synchronized UTXO set. BDK can
    /// sign a newly received output (including an unrevealed address supplied
    /// with key origins) before that outpoint has appeared in our asset snapshot.
    /// Also recognize descriptor keys used in caller-supplied scripts/taptrees:
    /// BDK signs those keys even when the complete script differs from ours.
    /// Empty-origin inscription reveals use the separately validated reveal
    /// signer below; they must remain usable before their commit is broadcast.
    fn owns_psbt_prevout(&self, psbt: &Psbt, index: usize) -> bool {
        use bdk_wallet::miniscript::ForEachKey;
        let Some(prevout) = Self::declared_prevout(psbt, index) else {
            return false;
        };
        let input = &psbt.inputs[index];
        let mut indices = std::collections::BTreeSet::from([0]);
        for (_, path) in input
            .bip32_derivation
            .values()
            .chain(input.tap_key_origins.values().map(|(_, origin)| origin))
        {
            if let Some(bitcoin::bip32::ChildNumber::Normal { index }) = path.as_ref().last() {
                indices.insert(*index);
            }
        }
        std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .any(|wallet| {
                wallet.is_mine(prevout.script_pubkey.clone())
                    || [KeychainKind::External, KeychainKind::Internal]
                        .iter()
                        .any(|keychain| {
                            indices.iter().any(|index| {
                                wallet
                                    .public_descriptor(*keychain)
                                    .at_derivation_index(*index)
                                    .ok()
                                    .and_then(|descriptor| {
                                        descriptor.derived_descriptor(wallet.secp_ctx()).ok()
                                    })
                                    .is_some_and(|descriptor| {
                                        descriptor.script_pubkey() == prevout.script_pubkey
                                            || descriptor.for_any_key(|key| {
                                                input.bip32_derivation.contains_key(&key.inner)
                                                    || input
                                                        .tap_key_origins
                                                        .get(&key.inner.x_only_public_key().0)
                                                        .is_some_and(|(_, origin)| {
                                                            // A zero fingerprint is caller controlled. Only a
                                                            // committed inscription envelope gets the existing
                                                            // unbroadcast-reveal exception, never an arbitrary
                                                            // owned-key taptree using that marker.
                                                            *origin.0.as_bytes() != [0; 4]
                                                            || !Self::is_committed_reveal_for_key(
                                                                input, &prevout.script_pubkey,
                                                                key.inner.x_only_public_key().0,
                                                            )
                                                        })
                                            })
                                    })
                            })
                        })
            })
    }

    fn is_committed_reveal_for_key(
        input: &bitcoin::psbt::Input,
        script_pubkey: &bitcoin::ScriptBuf,
        key: bitcoin::secp256k1::XOnlyPublicKey,
    ) -> bool {
        let Some(output_key) = Self::p2tr_output_key(script_pubkey) else {
            return false;
        };
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        input
            .tap_scripts
            .iter()
            .any(|(control, (script, version))| {
                control.leaf_version == *version
                    && Self::tapscript_pushes_x_only_key(script, key)
                    && Self::tapscript_has_ord_envelope(script)
                    && control.verify_taproot_commitment(&secp, output_key, script)
            })
    }

    pub(crate) fn exact_psbt_fee_sats(psbt: &Psbt) -> Result<u64, String> {
        let total_input_sats = (0..psbt.inputs.len()).try_fold(0_u64, |total, index| {
            let value = Self::declared_prevout(psbt, index)
                .ok_or_else(|| format!("Input #{index} is missing prevout value metadata"))?
                .value
                .to_sat();
            total
                .checked_add(value)
                .ok_or_else(|| "Total PSBT input value overflows u64".to_string())
        })?;
        let total_output_sats =
            psbt.unsigned_tx
                .output
                .iter()
                .try_fold(0_u64, |total, output| {
                    total
                        .checked_add(output.value.to_sat())
                        .ok_or_else(|| "Total PSBT output value overflows u64".to_string())
                })?;
        total_input_sats
            .checked_sub(total_output_sats)
            .ok_or_else(|| {
                format!("PSBT outputs exceed inputs: {total_output_sats} > {total_input_sats} sats")
            })
    }

    /// Fill missing prevout metadata from the wallet's own UTXO set, and refuse
    /// any PSBT that describes a UTXO we own differently to how we know it.
    ///
    /// SECURITY: the enrichment pass used to backfill only when BOTH UTXO
    /// fields were absent, so a PSBT that declared a `witness_utxo` we could
    /// have corroborated was never checked against it — the wallet held the
    /// true `TxOut` in hand and never compared. A declared value higher than
    /// the real one is the fee-inflation attack: the surplus is burned to
    /// miners. Any mismatch on an outpoint we own is now a hard refusal,
    /// regardless of how the input is later signed.
    pub(crate) fn enrich_and_validate_prevouts(&self, psbt: &mut Psbt) -> Result<(), String> {
        use std::collections::HashMap;
        let mut known_utxos: HashMap<bitcoin::OutPoint, bitcoin::TxOut> = HashMap::new();

        let collect_utxos = |w: &Wallet, map: &mut HashMap<bitcoin::OutPoint, bitcoin::TxOut>| {
            for utxo in self.current_unspent(w) {
                map.insert(utxo.outpoint, utxo.txout);
            }
        };

        collect_utxos(&self.vault_wallet, &mut known_utxos);
        if let Some(w) = &self.payment_wallet {
            collect_utxos(w, &mut known_utxos);
        }

        known_utxos.extend(self.cancellation_txouts().cloned());

        let mut purchase_prevouts = self.authenticated_purchase_prevouts(psbt);
        purchase_prevouts.extend(self.authenticated_generic_prevouts(psbt));
        for i in 0..psbt.inputs.len() {
            let outpoint = psbt.unsigned_tx.input[i].previous_output;
            if psbt.inputs[i].non_witness_utxo.is_none() {
                psbt.inputs[i].non_witness_utxo = purchase_prevouts.get(&outpoint.txid).cloned();
            }
            // A full previous transaction is proof only after it is bound to
            // this outpoint. Check foreign, finalized and unselected inputs too:
            // their values still determine fees and every later ordinal offset.
            if let Some(previous) = psbt.inputs[i].non_witness_utxo.as_ref() {
                let Some(proven) = previous
                    .output
                    .get(outpoint.vout as usize)
                    .filter(|_| previous.compute_txid() == outpoint.txid)
                else {
                    return Err(format!(
                        "Security Violation: Input #{i} previous transaction does not match its outpoint"
                    ));
                };
                if psbt.inputs[i]
                    .witness_utxo
                    .as_ref()
                    .is_some_and(|declared| declared != proven)
                {
                    return Err(format!(
                        "Security Violation: Input #{i} witness value or script differs from its previous transaction"
                    ));
                }
                if psbt.inputs[i].witness_utxo.is_none() {
                    psbt.inputs[i].witness_utxo = Some(proven.clone());
                }
            }
            let Some(ours) = known_utxos.get(&outpoint) else {
                continue;
            };

            if let Some(declared) = psbt.inputs[i].witness_utxo.as_ref() {
                if declared != ours {
                    return Err(format!(
                        "Security Violation: Input #{i} declares a different value or script for \
                         an output this wallet owns (declared {} sats, wallet has {} sats)",
                        declared.value.to_sat(),
                        ours.value.to_sat()
                    ));
                }
            } else {
                psbt.inputs[i].witness_utxo = Some(ours.clone());
            }

            if let Some(prev_tx) = psbt.inputs[i].non_witness_utxo.as_ref() {
                let vout = outpoint.vout as usize;
                let matches = prev_tx.compute_txid() == outpoint.txid
                    && prev_tx.output.get(vout).is_some_and(|txout| txout == ours);
                if !matches {
                    return Err(format!(
                        "Security Violation: Input #{i} non_witness_utxo does not match the \
                         output this wallet owns"
                    ));
                }
            } else if !ours.script_pubkey.is_p2tr() {
                // Legacy and segwit-v0 inputs need the full previous
                // transaction so the declared amount can be proven rather
                // than trusted. Supply it from our own chain data.
                let from_wallet = self
                    .vault_wallet
                    .get_tx(outpoint.txid)
                    .or_else(|| {
                        self.payment_wallet
                            .as_ref()
                            .and_then(|w| w.get_tx(outpoint.txid))
                    })
                    .map(|tx| tx.tx_node.tx.as_ref().clone());
                if let Some(prev_tx) = from_wallet {
                    psbt.inputs[i].non_witness_utxo = Some(prev_tx);
                }
            }
        }

        Ok(())
    }

    /// ECDSA signatures do not commit to other inputs' amounts. Therefore a
    /// selected non-Taproot wallet signer needs authenticated values for the
    /// entire transaction, even for foreign Taproot or already-finalized inputs.
    /// Call only after enrichment has checked every supplied previous transaction.
    fn require_authenticated_prevouts_for_non_taproot(
        &self,
        psbt: &Psbt,
        input_scope: Option<&[usize]>,
    ) -> Result<(), String> {
        let signs_non_taproot = psbt.inputs.iter().enumerate().any(|(index, input)| {
            input_scope.is_none_or(|scope| scope.contains(&index))
                && input.final_script_witness.is_none()
                && input.final_script_sig.is_none()
                && Self::declared_prevout(psbt, index)
                    .is_some_and(|prevout| !prevout.script_pubkey.is_p2tr())
                && self.owns_psbt_prevout(psbt, index)
        });
        if !signs_non_taproot {
            return Ok(());
        }

        let mut known_outpoints = std::collections::HashSet::new();
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.iter()) {
            known_outpoints.extend(self.current_unspent(wallet).map(|utxo| utxo.outpoint));
        }
        known_outpoints.extend(self.cancellation_txouts().map(|(outpoint, _)| *outpoint));
        for (index, input) in psbt.inputs.iter().enumerate() {
            if input.non_witness_utxo.is_none()
                && !known_outpoints.contains(&psbt.unsigned_tx.input[index].previous_output)
            {
                return Err(format!(
                    "Security Violation: Input #{index} needs its previous transaction to verify fees and asset flow for non-taproot signing"
                ));
            }
        }
        Ok(())
    }

    /// Defense-in-depth for every signing boundary: a known rare sat may move
    /// only into a real output, never into the miner-fee tail.
    pub(crate) fn audit_rare_sat_flow(&self, psbt: &Psbt) -> Result<(), String> {
        let total_output = psbt
            .unsigned_tx
            .output
            .iter()
            .try_fold(0u64, |total, output| {
                total.checked_add(output.value.to_sat())
            })
            .ok_or_else(|| "Security Violation: output values overflow".to_string())?;
        let mut input_base = 0u64;
        for (index, txin) in psbt.unsigned_tx.input.iter().enumerate() {
            let value = Self::declared_prevout(psbt, index)
                .ok_or_else(|| {
                    format!("Security Violation: Input #{index} has no verifiable value")
                })?
                .value
                .to_sat();
            if let Some(summary) = self.signing_rare_sats().find_map(|(outpoint, summary)| {
                (*outpoint == txin.previous_output).then_some(summary)
            }) {
                for sat in &summary.sats {
                    if sat.offset >= value {
                        return Err(
                            "Security Violation: cached rare-sat offset exceeds its input"
                                .to_string(),
                        );
                    }
                    let absolute = input_base.checked_add(sat.offset).ok_or_else(|| {
                        "Security Violation: rare-sat offset overflow".to_string()
                    })?;
                    if absolute >= total_output {
                        return Err(
                            "Security Violation: transaction would pay a protected rare sat to miner fees"
                                .to_string(),
                        );
                    }
                }
            }
            input_base = input_base
                .checked_add(value)
                .ok_or_else(|| "Security Violation: input values overflow".to_string())?;
        }
        Ok(())
    }

    /// Refuse to sign a non-taproot input whose declared amount cannot be
    /// proven from the full previous transaction.
    ///
    /// The legacy P2PKH sighash does not commit to the input amount (and this
    /// wallet supports `pkh(...)` descriptors), so a falsified `witness_utxo`
    /// value produces a signature that is valid on chain while the difference
    /// between the declared and real amount is burned to miners. Only
    /// `non_witness_utxo` proves the amount. Taproot is exempt: BIP341 commits
    /// to every prevout amount and scriptPubKey, so a lie there simply yields
    /// an invalid signature.
    fn require_prevout_proof_for_non_taproot(&self, psbt: &Psbt) -> Result<(), String> {
        for i in 0..psbt.inputs.len() {
            let input = &psbt.inputs[i];
            if input.final_script_witness.is_some() || input.final_script_sig.is_some() {
                continue; // Already finalized, nothing left to sign.
            }
            if input.non_witness_utxo.is_some() {
                continue; // Amount is proven.
            }
            let Some(prevout) = Self::declared_prevout(psbt, i) else {
                continue; // Missing metadata is handled by the shield/scope checks.
            };
            if prevout.script_pubkey.is_p2tr() {
                continue;
            }
            // Only our own inputs can cost us money here; a foreign input we
            // cannot sign is not our problem, and rejecting it would break
            // legitimate multi-party PSBTs.
            let is_ours = self.owns_psbt_prevout(psbt, i);
            if !is_ours {
                continue;
            }
            return Err(format!(
                "Security Violation: Input #{i} is a non-taproot output of this wallet but the \
                 PSBT does not include its previous transaction, so the declared amount cannot \
                 be verified"
            ));
        }
        Ok(())
    }

    pub(crate) fn analyze_psbt_with_wallet_context(
        &self,
        psbt: &Psbt,
    ) -> Result<crate::ordinals::shield::AnalysisResult, String> {
        use crate::ordinals::shield::{
            analyze_psbt_with_context, KnownRareSats, KnownRunes, ShieldContext,
        };
        use std::collections::HashMap;

        let mut known_inscriptions: HashMap<(bitcoin::Txid, u32), Vec<(String, u64)>> =
            HashMap::with_capacity(self.inscriptions.len());
        for inscription in self.signing_inscriptions() {
            known_inscriptions
                .entry((
                    inscription.satpoint.outpoint.txid,
                    inscription.satpoint.outpoint.vout,
                ))
                .or_default()
                .push((inscription.id.clone(), inscription.satpoint.offset));
        }
        for inscriptions in known_inscriptions.values_mut() {
            inscriptions.sort_by_key(|(_, offset)| *offset);
        }

        let mut known_runes = KnownRunes::new();
        for (outpoint, held) in self.signing_runes() {
            known_runes.insert((outpoint.txid, outpoint.vout), held.clone());
        }
        let known_rare_sats: KnownRareSats = self
            .signing_rare_sats()
            .map(|(outpoint, summary)| ((outpoint.txid, outpoint.vout), summary.sats.clone()))
            .collect();
        let mut mint_terms = HashMap::new();
        for (id, info) in &self.rune_info_cache {
            if let Some(amount) = info
                .terms_amount
                .as_ref()
                .and_then(|value| value.parse::<u128>().ok())
            {
                mint_terms.insert(id.clone(), amount);
            }
        }

        let context = ShieldContext {
            known_inscriptions: &known_inscriptions,
            known_runes: &known_runes,
            known_rare_sats: &known_rare_sats,
            // SIGHASH_DEFAULT/ALL commits our signature to the whole
            // transaction even when the caller requests selected inputs.
            input_scope: None,
            network: self.vault_wallet.network(),
            mint_terms: &mint_terms,
            assets_verified: self.asset_state_is_current(),
        };
        let mut analysis =
            analyze_psbt_with_context(psbt, &context).map_err(|error| error.to_string())?;
        self.apply_wallet_context_to_analysis(&mut analysis);
        Ok(analysis)
    }

    fn authorize_psbt_for_signing_with_batch_outputs(
        &self,
        psbt: &Psbt,
        inputs_to_sign: Option<&[usize]>,
        allow_validated_rune_default_transfer: bool,
        extra_clean_wallet_outputs: &std::collections::BTreeMap<bitcoin::OutPoint, bitcoin::TxOut>,
    ) -> Result<(), String> {
        let selected = |index: usize| inputs_to_sign.is_none_or(|indices| indices.contains(&index));
        let mut wallet_outpoints = std::collections::HashSet::new();
        for utxo in self.current_unspent(&self.vault_wallet) {
            wallet_outpoints.insert(utxo.outpoint);
        }
        if let Some(wallet) = &self.payment_wallet {
            for utxo in self.current_unspent(wallet) {
                wallet_outpoints.insert(utxo.outpoint);
            }
        }

        let selected_wallet_outpoints: Vec<_> = psbt
            .unsigned_tx
            .input
            .iter()
            .enumerate()
            .filter(|(index, input)| {
                selected(*index)
                    && (wallet_outpoints.contains(&input.previous_output)
                        || self.owns_psbt_prevout(psbt, *index))
            })
            .map(|(index, input)| (index, input.previous_output))
            .collect();

        if !selected_wallet_outpoints.is_empty() {
            if !self.asset_state_is_current() {
                return Err(
                    "Security Violation: Asset classification is missing or stale for the current wallet state"
                        .to_string(),
                );
            }
            if let Some((_, outpoint)) =
                selected_wallet_outpoints.iter().find(|(index, outpoint)| {
                    !self.signing_input_is_classified(outpoint)
                        && psbt.spend_utxo(*index).ok().is_none_or(|prev| {
                            extra_clean_wallet_outputs.get(outpoint) != Some(prev)
                        })
                })
            {
                return Err(format!(
                    "Security Violation: Wallet input {outpoint} was not classified by the current Ord snapshot"
                ));
            }
        }

        if self.authorize_wallet_bounded_review(psbt, inputs_to_sign)? {
            return Ok(());
        }
        self.require_authenticated_prevouts_for_non_taproot(psbt, inputs_to_sign)?;
        let analysis = self.analyze_psbt_with_wallet_context(psbt)?;
        if !selected_wallet_outpoints.is_empty() && !analysis.sat_flow_reliable {
            return Err(
                "Security Violation: Exact fee and sat flow are unavailable for this wallet spend"
                    .to_string(),
            );
        }
        if analysis.sat_flow_reliable && analysis.fee_sats > ABSURD_FEE_SATS {
            let exceeds_ceiling =
                if let Some(vsize) = crate::ordinals::shield::estimate_signed_vsize(psbt) {
                    let absurd_rate_fee = ABSURD_FEE_RATE_SAT_VB.saturating_mul(vsize);
                    analysis.fee_sats > absurd_rate_fee
                } else {
                    analysis.fee_sats > ABSURD_UNESTIMATED_FEE_SATS
                };
            if exceeds_ceiling {
                return Err(crate::review_facts::blocked(
                    "fee_policy_exceeded",
                    None,
                    false,
                ));
            }
        }
        if !analysis.inscriptions_burned.is_empty() {
            return Err(crate::review_facts::blocked(
                "inscription_burn",
                None,
                false,
            ));
        }

        let spends_protected_input = psbt.unsigned_tx.input.iter().any(|input| {
            self.inscribed_utxos.contains(&input.previous_output)
                || self
                    .signing_runes()
                    .any(|(outpoint, _)| *outpoint == input.previous_output)
                || self.cancellation_assets().is_some_and(|assets| {
                    assets.protected_outpoints.contains(&input.previous_output)
                })
        });
        if spends_protected_input && !analysis.sat_flow_reliable {
            return Err(
                "Security Violation: Sat flow is incomplete for a protected wallet input"
                    .to_string(),
            );
        }

        // Apply the same postage boundary to every signer, including generic
        // requests and cancellation of inputs no longer listed as unspent.
        // Having enough cardinal value in aggregate is insufficient: input
        // order determines which sat ranges enter the miner-fee tail.
        let output_value = psbt
            .unsigned_tx
            .output
            .iter()
            .try_fold(0_u64, |total, output| {
                total.checked_add(output.value.to_sat())
            })
            .ok_or("Rune output value overflow")?;
        let mut input_end = 0_u64;
        for input in &analysis.inputs {
            input_end = input_end
                .checked_add(input.value)
                .ok_or("Rune input value overflow")?;
            if !input.runes.is_empty() && input_end > output_value {
                return Err("Security Violation: Rune postage cannot fund transaction fees".into());
            }
        }

        if let Some(actions) = &analysis.rune_actions {
            if actions.is_cenotaph || !actions.burned.is_empty() {
                return Err(
                    "Security Violation: Transaction would burn runes or create a cenotaph"
                        .to_string(),
                );
            }
            if actions.default_transfer_without_runestone && !allow_validated_rune_default_transfer
            {
                let default_target_is_mine = psbt
                    .unsigned_tx
                    .output
                    .iter()
                    .find(|output| !output.script_pubkey.is_op_return())
                    .is_some_and(|output| self.owns_output_script(&output.script_pubkey));
                if !default_target_is_mine {
                    return Err(
                        "Security Violation: Runes would default-transfer to a non-wallet output"
                            .to_string(),
                    );
                }
            }
        }

        Ok(())
    }

    /// Sign a PSBT using the wallet's internal keys.
    /// Returns the signed PSBT as base64.
    #[allow(deprecated)]
    pub fn sign_psbt(
        &mut self,
        psbt_base64: &str,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        self.sign_psbt_with_policy(psbt_base64, options, false)
    }

    /// Resolve the input scope before attaching any private signer. A supplied
    /// index never grants ownership, and an empty selection is not signing.
    pub(crate) fn selected_signing_inputs(
        &self,
        psbt: &Psbt,
        options: Option<&SignOptions>,
    ) -> Result<Vec<usize>, String> {
        let requested = options.and_then(|options| options.sign_inputs.as_ref());
        let indices = requested.cloned().unwrap_or_else(|| {
            (0..psbt.inputs.len())
                .filter(|index| {
                    let input = &psbt.inputs[*index];
                    input.final_script_sig.is_none()
                        && input.final_script_witness.is_none()
                        && (self.owns_psbt_prevout(psbt, *index)
                            || self.is_active_reveal_input(psbt, *index))
                })
                .collect()
        });
        if indices.is_empty() {
            return Err("Security Violation: No wallet signing operations selected".into());
        }
        let mut seen = std::collections::HashSet::new();
        for &index in &indices {
            let input = psbt.inputs.get(index).ok_or_else(|| {
                format!("Security Violation: sign_inputs index {index} is out of bounds")
            })?;
            if !seen.insert(index) {
                return Err(format!(
                    "Security Violation: sign_inputs index {index} is duplicated"
                ));
            }
            if Self::declared_prevout(psbt, index).is_none() {
                return Err(format!(
                    "Security Violation: Requested input #{index} is missing UTXO metadata"
                ));
            }
            if input.final_script_sig.is_some() || input.final_script_witness.is_some() {
                return Err(format!(
                    "Security Violation: Requested input #{index} is already finalized"
                ));
            }
            if !self.owns_psbt_prevout(psbt, index) && !self.is_active_reveal_input(psbt, index) {
                return Err(format!(
                    "Security Violation: Requested input #{index} is not owned by this wallet"
                ));
            }
        }
        if let Some(constraints) = options.and_then(|options| options.signing_addresses.as_ref()) {
            if constraints.len() != indices.len() {
                return Err(
                    "Security Violation: Signing addresses must cover the selected inputs".into(),
                );
            }
            let mut constrained = std::collections::HashSet::new();
            for constraint in constraints {
                let index = constraint.input_index;
                if !seen.contains(&index) || !constrained.insert(index) {
                    return Err(
                        "Security Violation: Invalid or duplicate signing address scope".into(),
                    );
                }
                let address = Address::<NetworkUnchecked>::from_str(&constraint.address)
                    .map_err(|_| {
                        format!("Security Violation: Invalid signing address for input #{index}")
                    })?
                    .require_network(self.network())
                    .map_err(|_| {
                        format!("Security Violation: Invalid signing address for input #{index}")
                    })?;
                let prevout = Self::declared_prevout(psbt, index)
                    .ok_or("Security Violation: Signing address has no prevout")?;
                if address.script_pubkey() != prevout.script_pubkey {
                    return Err(format!(
                        "Security Violation: Signing address does not match input #{index}"
                    ));
                }
            }
        }
        Ok(indices)
    }

    fn is_active_reveal_input(&self, psbt: &Psbt, index: usize) -> bool {
        let Ok(key) = self.derive_public_key_internal(
            86,
            self.network(),
            self.active_derivation_account(),
            self.active_receive_index(),
        ) else {
            return false;
        };
        let Ok(key) = bitcoin::secp256k1::XOnlyPublicKey::from_str(&key) else {
            return false;
        };
        let input = &psbt.inputs[index];
        Self::declared_prevout(psbt, index).is_some_and(|prevout| {
            input
                .tap_key_origins
                .get(&key)
                .is_some_and(|(_, origin)| *origin.0.as_bytes() == [0; 4])
                && Self::is_committed_reveal_for_key(input, &prevout.script_pubkey, key)
        })
    }

    pub(crate) fn prepare_selected_psbt(
        &self,
        psbt_base64: &str,
        options: Option<&SignOptions>,
        allow_validated_rune_default_transfer: bool,
    ) -> Result<(Psbt, Psbt, Vec<usize>), String> {
        self.prepare_selected_psbt_with_batch_outputs(
            psbt_base64,
            options,
            allow_validated_rune_default_transfer,
            &std::collections::BTreeMap::new(),
        )
    }

    pub(crate) fn prepare_selected_psbt_with_batch_outputs(
        &self,
        psbt_base64: &str,
        options: Option<&SignOptions>,
        allow_validated_rune_default_transfer: bool,
        extra_clean_wallet_outputs: &std::collections::BTreeMap<bitcoin::OutPoint, bitcoin::TxOut>,
    ) -> Result<(Psbt, Psbt, Vec<usize>), String> {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let original =
            Psbt::deserialize(&bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        if original.version != 0 {
            return Err("Security Violation: Only PSBT version 0 is supported".into());
        }
        let mut psbt = original.clone();
        // All supplied proofs are authenticated, including foreign/finalized
        // records. Their amounts still determine fees and every sat destination.
        self.enrich_and_validate_prevouts(&mut psbt)?;
        let indices = self.selected_signing_inputs(&psbt, options)?;
        self.require_prevout_proof_for_non_taproot(&psbt)?;
        let input_total = (0..psbt.inputs.len())
            .try_fold(0_u64, |total, index| {
                Self::declared_prevout(&psbt, index)
                    .and_then(|prevout| total.checked_add(prevout.value.to_sat()))
                    .filter(|value| *value <= 2_100_000_000_000_000)
            })
            .ok_or("Security Violation: Missing input value or MoneyRange overflow")?;
        let output_total = psbt
            .unsigned_tx
            .output
            .iter()
            .try_fold(0_u64, |total, output| {
                total
                    .checked_add(output.value.to_sat())
                    .filter(|value| *value <= 2_100_000_000_000_000)
            })
            .ok_or("Security Violation: Output MoneyRange overflow")?;
        if output_total > input_total {
            return Err("Security Violation: PSBT outputs exceed inputs".into());
        }

        for &index in &indices {
            let input = &mut psbt.inputs[index];
            if let Some(value) = options.and_then(|options| options.sighash) {
                let requested = bitcoin::psbt::PsbtSighashType::from_u32(u32::from(value));
                if input
                    .sighash_type
                    .is_some_and(|existing| existing != requested)
                {
                    return Err(format!(
                        "Security Violation: Conflicting sighash on input #{index}"
                    ));
                }
                input.sighash_type = Some(requested);
            }
            let value = input
                .sighash_type
                .map(bitcoin::psbt::PsbtSighashType::to_u32);
            let taproot = Self::declared_prevout(&psbt, index)
                .is_some_and(|prevout| prevout.script_pubkey.is_p2tr());
            if value.is_some_and(|value| value != 1 && !(taproot && value == 0)) {
                return Err(format!(
                    "Security Violation: Sighash type is not allowed on input #{index}"
                ));
            }
        }
        self.audit_rare_sat_flow(&psbt)?;
        self.authorize_psbt_for_signing_with_batch_outputs(
            &psbt,
            Some(&indices),
            allow_validated_rune_default_transfer,
            extra_clean_wallet_outputs,
        )?;
        let enriched = self.enrich_psbt_key_origins(&Self::encode_psbt_base64(&psbt))?;
        let enriched = base64::engine::general_purpose::STANDARD
            .decode(enriched)
            .map_err(|error| format!("Invalid enrichment: {error}"))?;
        psbt =
            Psbt::deserialize(&enriched).map_err(|error| format!("Invalid enrichment: {error}"))?;
        Ok((original, psbt, indices))
    }

    /// Unlike BDK's transaction-wide signer, this calls `InputSigner` only for
    /// the approved indices. Its per-input ALL/DEFAULT guard stays enabled.
    pub(crate) fn sign_selected_with_temporary_signers(
        &self,
        wallet: &Wallet,
        branch: crate::layout::BranchSpec,
        psbt: &mut Psbt,
        indices: &[usize],
    ) -> Result<(), String> {
        use bdk_wallet::miniscript::descriptor::DescriptorSecretKey;
        use bdk_wallet::signer::{InputSigner, SignerContext, SignerWrapper};
        let context = match branch.script {
            crate::layout::ScriptKind::Tr => SignerContext::Tap {
                is_internal_key: true,
            },
            crate::layout::ScriptKind::Wpkh | crate::layout::ScriptKind::ShWpkh => {
                SignerContext::Segwitv0
            }
            crate::layout::ScriptKind::Pkh => SignerContext::Legacy,
        };
        let (external, internal) = self.temporary_signers(wallet, branch)?;
        let options = bdk_wallet::SignOptions {
            try_finalize: false,
            ..Default::default()
        };
        for signer in [&external, &internal]
            .into_iter()
            .flat_map(SignersContainer::signers)
        {
            let secret = signer
                .descriptor_secret_key()
                .ok_or("Temporary signer key unavailable")?;
            for &index in indices {
                let result = match &secret {
                    DescriptorSecretKey::XPrv(key) => SignerWrapper::new(key.clone(), context)
                        .sign_input(psbt, index, &options, wallet.secp_ctx()),
                    DescriptorSecretKey::MultiXPrv(key) => SignerWrapper::new(key.clone(), context)
                        .sign_input(psbt, index, &options, wallet.secp_ctx()),
                    DescriptorSecretKey::Single(key) => SignerWrapper::new(key.key, context)
                        .sign_input(psbt, index, &options, wallet.secp_ctx()),
                };
                result.map_err(|error| format!("Input #{index} signing failed: {error}"))?;
            }
        }
        Ok(())
    }

    pub(crate) fn verify_selected_software_signatures(
        &self,
        psbt: &Psbt,
        index: usize,
    ) -> Result<(), String> {
        use bitcoin::secp256k1::Message;
        use bitcoin::sighash::{Prevouts, SighashCache};
        let input = &psbt.inputs[index];
        if input.tap_script_sigs.is_empty() {
            return verify_external_input_signatures(psbt, index);
        }
        let prevout = psbt.spend_utxo(index).map_err(|error| error.to_string())?;
        let output_key =
            Self::p2tr_output_key(&prevout.script_pubkey).ok_or("Invalid script-path prevout")?;
        let prevouts = (0..psbt.inputs.len())
            .map(|index| psbt.spend_utxo(index))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        let secp = self.vault_wallet.secp_ctx();
        for ((key, leaf), signature) in &input.tap_script_sigs {
            if !matches!(
                signature.sighash_type,
                bitcoin::TapSighashType::Default | bitcoin::TapSighashType::All
            ) || !input
                .tap_scripts
                .iter()
                .any(|(control, (script, version))| {
                    control.leaf_version == *version
                        && control.verify_taproot_commitment(secp, output_key, script)
                        && bitcoin::TapLeafHash::from_script(script, *version) == *leaf
                        && Self::tapscript_pushes_x_only_key(script, *key)
                })
            {
                return Err(
                    "Security Violation: Script signature is not bound to the selected prevout"
                        .into(),
                );
            }
            let hash = SighashCache::new(&psbt.unsigned_tx)
                .taproot_script_spend_signature_hash(
                    index,
                    &Prevouts::All(&prevouts),
                    *leaf,
                    signature.sighash_type,
                )
                .map_err(|error| error.to_string())?;
            secp.verify_schnorr(
                &signature.signature,
                &Message::from_digest(hash.to_byte_array()),
                key,
            )
            .map_err(|_| "Security Violation: Invalid software script signature".to_string())?;
        }
        if input.tap_key_sig.is_some() || !input.partial_sigs.is_empty() {
            let mut other = psbt.clone();
            other.inputs[index].tap_script_sigs.clear();
            verify_external_input_signatures(&other, index)?;
        }
        Ok(())
    }

    pub(crate) fn finalize_selected_inputs(
        &self,
        psbt: &mut Psbt,
        indices: &[usize],
    ) -> Result<(), String> {
        // Finalization has no private signers. Mark every unselected record as
        // complete in this private working copy so no foreign witness is built
        // or its metadata cleaned. Only selected results are copied back.
        let mut scoped = psbt.clone();
        for (index, input) in scoped.inputs.iter_mut().enumerate() {
            if !indices.contains(&index) {
                input.final_script_witness = Some(bitcoin::Witness::new());
            }
        }
        for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.iter()) {
            wallet
                .finalize_psbt(&mut scoped, bdk_wallet::SignOptions::default())
                .map_err(|error| format!("Finalization failed: {error}"))?;
        }
        for &index in indices {
            psbt.inputs[index] = scoped.inputs[index].clone();
        }
        Ok(())
    }

    fn sign_psbt_with_policy(
        &mut self,
        psbt_base64: &str,
        options: Option<SignOptions>,
        allow_validated_rune_default_transfer: bool,
    ) -> Result<String, String> {
        self.sign_psbt_with_policy_and_batch_outputs(
            psbt_base64,
            options,
            allow_validated_rune_default_transfer,
            &std::collections::BTreeMap::new(),
        )
    }

    pub(crate) fn sign_psbt_with_policy_and_batch_outputs(
        &mut self,
        psbt_base64: &str,
        options: Option<SignOptions>,
        allow_validated_rune_default_transfer: bool,
        extra_clean_wallet_outputs: &std::collections::BTreeMap<bitcoin::OutPoint, bitcoin::TxOut>,
    ) -> Result<String, String> {
        let (true, Some(layout)) = (self.signer.is_seed(), self.signing_layout) else {
            return Err(ZincError::CapabilityMissing.to_string());
        };
        if self.transaction_inputs.is_some() {
            return Err("authorization.review_required".into());
        }
        let (original, mut psbt, indices) = self.prepare_selected_psbt_with_batch_outputs(
            psbt_base64,
            options.as_ref(),
            allow_validated_rune_default_transfer,
            extra_clean_wallet_outputs,
        )?;
        self.sign_selected_with_temporary_signers(
            &self.vault_wallet,
            layout.vault,
            &mut psbt,
            &indices,
        )?;
        if let Some(wallet) = &self.payment_wallet {
            self.sign_selected_with_temporary_signers(
                wallet,
                layout
                    .payment
                    .ok_or("Payment signer metadata unavailable")?,
                &mut psbt,
                &indices,
            )?;
        }
        self.sign_inscription_script_paths(&mut psbt, Some(&indices))?;
        for &index in &indices {
            let before = &original.inputs[index];
            let after = &psbt.inputs[index];
            if before.tap_key_sig == after.tap_key_sig
                && before.tap_script_sigs == after.tap_script_sigs
                && before.partial_sigs == after.partial_sigs
            {
                return Err(format!(
                    "Security Violation: Requested input #{index} was not signed by this wallet"
                ));
            }
            self.verify_selected_software_signatures(&psbt, index)?;
        }
        if options.as_ref().is_some_and(|options| options.finalize) {
            self.finalize_selected_inputs(&mut psbt, &indices)?;
            self.finalize_inscription_script_paths(&mut psbt, &indices)?;
        }
        for (index, input) in psbt.inputs.iter_mut().enumerate() {
            if !indices.contains(&index) {
                *input = original.inputs[index].clone();
            }
        }
        psbt.outputs = original.outputs;
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Complete preflight for every entry before any temporary signer exists.
    pub fn preflight_psbt_batch(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
    ) -> Result<(), String> {
        self.preflight_psbt_batch_for_signer(request, false, &[])
    }

    fn map_batch_unconfirmed_change_authorizations(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
        authorizations: &[crate::unconfirmed_change::VerifiedUnconfirmedChangeAuthorization],
    ) -> Result<Vec<std::collections::BTreeMap<bitcoin::OutPoint, bitcoin::TxOut>>, String> {
        let mut per_entry: Vec<std::collections::BTreeMap<bitcoin::OutPoint, bitcoin::TxOut>> =
            vec![std::collections::BTreeMap::new(); request.entries.len()];
        if authorizations.is_empty() {
            return Ok(per_entry);
        }
        let mut entry_bindings = Vec::with_capacity(request.entries.len());
        for entry in &request.entries {
            let options = entry.effective_options()?;
            entry_bindings.push((
                entry,
                options.clone(),
                crate::unconfirmed_change::canonical_child_binding(&entry.psbt, Some(&options))?,
            ));
        }
        for auth in authorizations {
            let mut matched = false;
            for (pos, (entry, options, binding)) in entry_bindings.iter().enumerate() {
                if auth.child_psbt_sha256_hex() == hex::encode(binding) {
                    if entry.sale.is_some() {
                        return Err("unconfirmed_change.child_mismatch".into());
                    }
                    let verified = self.verify_unconfirmed_change_authorizations_for_child(
                        &entry.psbt,
                        Some(options),
                        std::slice::from_ref(auth),
                    )?;
                    for (op, txout) in verified {
                        if per_entry[pos].insert(op, txout).is_some() {
                            return Err("unconfirmed_change.child_mismatch".into());
                        }
                    }
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Err("unconfirmed_change.child_mismatch".into());
            }
        }
        Ok(per_entry)
    }

    fn preflight_psbt_batch_for_signer(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
        external: bool,
        extra_per_entry: &[std::collections::BTreeMap<bitcoin::OutPoint, bitcoin::TxOut>],
    ) -> Result<(), String> {
        request.validate()?;
        if external {
            use base64::Engine;
            for entry in &request.entries {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(&entry.psbt)
                    .map_err(|_| "Invalid PSBT base64")?;
                let psbt = Psbt::deserialize(&bytes).map_err(|_| "Invalid PSBT")?;
                if psbt.unsigned_tx.version.0 == 3 {
                    return Err("signing.external_transaction_version_unqualified".into());
                }
            }
        }
        crate::review_authority::ReviewAuthority::capture(self, external)?;
        if let Some(declared) = self.declared_sale_subrequest(request)? {
            self.require_sale_review(&declared)?;
        }
        if external && self.signature_authorization_required(request)? {
            return Err("signing.external_authorization_unqualified".into());
        }
        if self.is_syncing {
            return Err("Wallet busy preparing signing review".into());
        }
        let plain_batch_outputs = self.plain_batch_wallet_outputs(request, external);
        for (index, entry) in request.entries.iter().enumerate() {
            if self.signature_authorization_plan(request, index)?.is_some() || entry.sale.is_some()
            {
                continue;
            }
            if self.transaction_inputs.is_some() {
                return Err("authorization.review_required".into());
            }
            self.require_purchase_review(entry)?;
            if !self.in_batch_reveal(request, index)? {
                self.require_generic_review_if_foreign(entry)?;
            }
            let options = entry.effective_options()?;
            let mut combined_clean = plain_batch_outputs.clone();
            if let Some(extra) = extra_per_entry.get(index) {
                combined_clean.extend(extra.iter().map(|(op, out)| (*op, out.clone())));
            }
            let (_, psbt, indices) = self.prepare_selected_psbt_with_batch_outputs(
                &entry.psbt,
                Some(&options),
                false,
                &combined_clean,
            )?;
            let script_paths = self.batch_script_path_keys(&psbt, &indices, external)?;
            entry.verify_prepared_operations_with_script_paths(
                &psbt,
                &indices,
                self.network(),
                &script_paths,
            )?;
        }
        Ok(())
    }

    pub fn preflight_psbt_batch_plan(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
    ) -> Result<crate::psbt_batch::PsbtBatchSigningPlanV1, String> {
        self.preflight_psbt_batch_plan_for_signer(request, false, &[])
    }

    /// Preflight a software batch plan with scoped, entry-bound unconfirmed-change
    /// authorizations. Never mutates global `classified_outpoints`.
    pub fn preflight_psbt_batch_plan_with_unconfirmed_change(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
        authorizations: &[crate::unconfirmed_change::VerifiedUnconfirmedChangeAuthorization],
    ) -> Result<crate::psbt_batch::PsbtBatchSigningPlanV1, String> {
        request.validate()?;
        let per_entry =
            self.map_batch_unconfirmed_change_authorizations(request, authorizations)?;
        self.preflight_psbt_batch_plan_for_signer(request, false, &per_entry)
    }

    /// Resolve an exact hardware batch review without invoking any signer.
    /// A plan alone does not establish device support or authorize returned data.
    pub fn preflight_external_psbt_batch_plan(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
    ) -> Result<crate::psbt_batch::PsbtBatchSigningPlanV1, String> {
        self.preflight_psbt_batch_plan_for_signer(request, true, &[])
    }

    fn preflight_psbt_batch_plan_for_signer(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
        external: bool,
        extra_per_entry: &[std::collections::BTreeMap<bitcoin::OutPoint, bitcoin::TxOut>],
    ) -> Result<crate::psbt_batch::PsbtBatchSigningPlanV1, String> {
        use crate::psbt_batch::{
            input_key_sources, PsbtBatchSigningPlanV1, PsbtEntrySigningPlanV1,
            ResolvedPsbtOperationV1,
        };
        self.preflight_psbt_batch_for_signer(request, external, extra_per_entry)?;
        if request.entries.iter().all(|entry| entry.sale.is_some())
            && self.signature_authorization_binding(request)?.is_none()
        {
            return self.sale_signing_plan(request);
        }
        let declared = self.declared_sale_subrequest(request)?;
        let declared_plan = declared
            .as_ref()
            .map(|r| self.sale_signing_plan(r))
            .transpose()?;
        let plain_batch_outputs = self.plain_batch_wallet_outputs(request, external);
        let mut entries = Vec::with_capacity(request.entries.len());
        for (position, entry) in request.entries.iter().enumerate() {
            if let Some(plan) = self.signature_authorization_plan(request, position)? {
                entries.push(plan);
                continue;
            }
            if entry.sale.is_some() {
                entries.push(
                    declared_plan
                        .as_ref()
                        .and_then(|p| p.entries.iter().find(|e| e.id == entry.id))
                        .ok_or("sale.review_required")?
                        .clone(),
                );
                continue;
            }
            let options = entry.effective_options()?;
            let mut combined_clean = plain_batch_outputs.clone();
            if let Some(extra) = extra_per_entry.get(position) {
                combined_clean.extend(extra.iter().map(|(op, out)| (*op, out.clone())));
            }
            let (_, psbt, indices) = self.prepare_selected_psbt_with_batch_outputs(
                &entry.psbt,
                Some(&options),
                false,
                &combined_clean,
            )?;
            let script_paths = self.batch_script_path_inputs(&psbt, &indices, external)?;
            let mut operations = Vec::with_capacity(indices.len());
            for index in indices {
                if let Some(reveal) = script_paths.get(&index) {
                    let prevout = psbt
                        .spend_utxo(index)
                        .map_err(|_| "Missing signing prevout")?;
                    operations.push(ResolvedPsbtOperationV1 {
                        input_index: index,
                        public_key: reveal.leaf.pubkey.to_string(),
                        derivation_path: reveal.derivation_path.clone(),
                        address: bitcoin::Address::from_script(
                            &prevout.script_pubkey,
                            self.network(),
                        )
                        .map_err(|_| "Unsupported signing address")?
                        .to_string(),
                        outpoint: psbt.unsigned_tx.input[index].previous_output.to_string(),
                        value_sats: prevout.value.to_sat(),
                        // A distinct kind: hosts must not need a sale to accept
                        // the one script path Core approves outside a sale.
                        kind: "p2tr-inscription-reveal".into(),
                        sighash: psbt.inputs[index]
                            .sighash_type
                            .map_or(0, |value| value.to_u32() as u8),
                        leaf_hash: Some(
                            bitcoin::taproot::TapLeafHash::from_script(
                                &reveal.leaf.script,
                                reveal.leaf.leaf_version,
                            )
                            .to_string(),
                        ),
                        // The leaf pushes the reveal key itself, untweaked.
                        key_form: Some("raw".into()),
                    });
                    continue;
                }
                let keys = input_key_sources(&psbt, index)?;
                if keys.len() != 1 {
                    return Err("Ambiguous or unsupported signing key".into());
                }
                let (public_key, derivation_path) =
                    keys.into_iter().next().ok_or("Signing key unavailable")?;
                let prevout = psbt
                    .spend_utxo(index)
                    .map_err(|_| "Missing signing prevout")?;
                let taproot = prevout.script_pubkey.is_p2tr();
                let sighash = psbt.inputs[index]
                    .sighash_type
                    .map_or(u8::from(!taproot), |value| value.to_u32() as u8);
                operations.push(ResolvedPsbtOperationV1 {
                    input_index: index,
                    public_key,
                    derivation_path,
                    address: bitcoin::Address::from_script(&prevout.script_pubkey, self.network())
                        .map_err(|_| "Unsupported signing address")?
                        .to_string(),
                    outpoint: psbt.unsigned_tx.input[index].previous_output.to_string(),
                    value_sats: prevout.value.to_sat(),
                    kind: if taproot {
                        "p2tr-key-path"
                    } else {
                        "ecdsa-key"
                    }
                    .into(),
                    sighash,
                    leaf_hash: None,
                    key_form: None,
                });
            }
            let analysis = if self.in_batch_reveal(request, position)? {
                // The reveal's only foreign inputs are outputs of a plain
                // commit in this same batch, so the wallet's own classification
                // of that commit's coins is the complete review: no backend
                // can see a commit that has not been broadcast.
                let mut analysis = self.analyze_psbt_with_wallet_context(&psbt)?;
                crate::review_facts::apply_encoding_findings(&mut analysis, &entry.psbt)?;
                analysis
            } else {
                self.review_analysis_for_entry(entry, &psbt)?
            };
            let review_facts = crate::review_facts::derive_review_facts(
                &psbt,
                &analysis,
                &operations,
                |script| self.owns_output_script(script),
                false,
            );
            entries.push(PsbtEntrySigningPlanV1 {
                review_facts,
                id: entry.id.clone(),
                unsigned_txid: psbt.unsigned_tx.compute_txid().to_string(),
                input_count: psbt.inputs.len(),
                operations,
                finalize: options.finalize,
            });
        }
        let mut unbound = request.clone();
        unbound.review = None;
        let bytes = serde_json::to_vec(&unbound).map_err(|_| "Invalid batch")?;
        let state = serde_json::to_vec(&(
            self.vault_wallet
                .public_descriptor(KeychainKind::External)
                .to_string(),
            self.account_generation(),
            self.chain_state_generation(),
            self.asset_data_generation(),
            self.wallet_data_generation(),
            self.dapp_read_generation,
            self.generic_review_plan_bindings(request)?,
            self.signature_authorization_binding(request)?,
            declared_plan.as_ref().map(|p| &p.state_sha256),
            crate::review_authority::ReviewAuthority::capture(self, external)?,
        ))
        .map_err(|_| "Invalid review state")?;
        let plan = PsbtBatchSigningPlanV1 {
            version: 1,
            request_sha256: bitcoin::hashes::sha256::Hash::hash(&bytes).to_string(),
            state_sha256: bitcoin::hashes::sha256::Hash::hash(&state).to_string(),
            entries,
        };
        plan.validate()?;
        if request.review.as_ref().is_some_and(|review| {
            review.request_sha256 != plan.request_sha256 || review.state_sha256 != plan.state_sha256
        }) {
            return Err("Security Violation: Signing review is stale or changed".into());
        }
        Ok(plan)
    }

    /// Selected inputs the batch may sign through a script path: exactly one
    /// approved inscription-reveal leaf (see [`Self::approved_inscription_leaves`])
    /// and no other taproot signing data. Any other script-path input stays
    /// refused by `verify_prepared_operations_with_script_paths`. Device
    /// batches never sign script paths here.
    pub(crate) fn batch_script_path_inputs(
        &self,
        psbt: &Psbt,
        indices: &[usize],
        external: bool,
    ) -> Result<std::collections::BTreeMap<usize, BatchRevealInput>, String> {
        let mut resolved = std::collections::BTreeMap::new();
        if external || !self.signer.is_seed() {
            return Ok(resolved);
        }
        let approved = self.approved_inscription_leaves(psbt, Some(indices))?;
        let account = self.active_derivation_account();
        let index = self.key_index(0);
        let signer_key = self.derive_public_key_for_chain_internal(86, account, 0, index)?;
        let coin = u32::from(self.network() != Network::Bitcoin);
        for &input_index in indices {
            let input = &psbt.inputs[input_index];
            let mut leaves = approved
                .iter()
                .filter(|leaf| leaf.input_index == input_index);
            let (Some(leaf), None) = (leaves.next(), leaves.next()) else {
                continue;
            };
            let prevout = psbt
                .spend_utxo(input_index)
                .map_err(|_| "Missing selected prevout")?;
            if input.tap_scripts.len() != 1
                || input.tap_key_origins.len() != 1
                || !input.tap_script_sigs.is_empty()
                || input.tap_key_sig.is_some()
                || input.tap_merkle_root.is_some()
                || input.witness_script.is_some()
                || input.redeem_script.is_some()
                || !input.partial_sigs.is_empty()
                || !input.bip32_derivation.is_empty()
                || input
                    .tap_internal_key
                    .is_some_and(|key| key != leaf.control_block.internal_key)
                || !prevout.script_pubkey.is_p2tr()
                || leaf.pubkey.to_string() != signer_key
            {
                continue;
            }
            resolved.insert(
                input_index,
                BatchRevealInput {
                    leaf: leaf.clone(),
                    derivation_path: format!("m/86'/{coin}'/{account}'/0/{index}"),
                },
            );
        }
        Ok(resolved)
    }

    fn batch_script_path_keys(
        &self,
        psbt: &Psbt,
        indices: &[usize],
        external: bool,
    ) -> Result<std::collections::BTreeMap<usize, (String, String)>, String> {
        Ok(self
            .batch_script_path_inputs(psbt, indices, external)?
            .into_iter()
            .map(|(index, reveal)| {
                (
                    index,
                    (reveal.leaf.pubkey.to_string(), reveal.derivation_path),
                )
            })
            .collect())
    }

    /// True when `outpoint` is a confirmed, currently unspent, classified wallet
    /// coin carrying zero inscriptions, runes, or rare sats and matching `script`.
    pub(crate) fn is_confirmed_clean_wallet_coin(
        &self,
        outpoint: &bitcoin::OutPoint,
        script: &bitcoin::ScriptBuf,
    ) -> bool {
        if !self.asset_state_is_current()
            || !self.owns_output_script(script)
            || !self.classified_outpoints.contains(outpoint)
            || self.inscribed_utxos.contains(outpoint)
            || self.rare_sat_outpoints.contains_key(outpoint)
            || self.outpoint_runes.contains_key(outpoint)
        {
            return false;
        }
        std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .flat_map(|wallet| self.current_unspent(wallet))
            .any(|utxo| {
                utxo.outpoint == *outpoint
                    && utxo.chain_position.is_confirmed()
                    && utxo.txout.script_pubkey == *script
            })
    }

    /// True when `tx` is a software-seed plain wallet coin-prep transaction whose
    /// every input is a confirmed, unspent, classified, asset-free wallet coin,
    /// with no Runestone and valid value conservation.
    pub(crate) fn is_verified_plain_wallet_parent(&self, tx: &bitcoin::Transaction) -> bool {
        if !self.signer.is_seed()
            || !self.asset_state_is_current()
            || tx.is_coinbase()
            || tx.input.is_empty()
            || tx.output.is_empty()
            || ordinals::Runestone::decipher(tx).is_some()
        {
            return false;
        }
        let unspent: std::collections::HashMap<_, _> = std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .flat_map(|wallet| self.current_unspent(wallet))
            .filter(|utxo| utxo.chain_position.is_confirmed())
            .map(|utxo| (utxo.outpoint, utxo.txout))
            .collect();
        let mut seen = std::collections::BTreeSet::new();
        let mut input_total = 0u64;
        for input in &tx.input {
            let op = input.previous_output;
            if !seen.insert(op) {
                return false;
            }
            let Some(prev) = unspent.get(&op) else {
                return false;
            };
            if !self.owns_output_script(&prev.script_pubkey)
                || !self.classified_outpoints.contains(&op)
                || self.inscribed_utxos.contains(&op)
                || self.rare_sat_outpoints.contains_key(&op)
                || self.outpoint_runes.contains_key(&op)
            {
                return false;
            }
            let Some(sum) = input_total.checked_add(prev.value.to_sat()) else {
                return false;
            };
            input_total = sum;
        }
        let Some(output_total) = tx
            .output
            .iter()
            .try_fold(0u64, |sum, o| sum.checked_add(o.value.to_sat()))
        else {
            return false;
        };
        output_total <= input_total
    }

    /// Collect verified plain wallet parent txids and wallet outputs referenced
    /// by unconfirmed wallet-owned inputs of `psbt`.
    pub(crate) fn collect_plain_wallet_parent_outputs(
        &self,
        psbt: &Psbt,
        parent_evidence: Option<&crate::psbt_batch::ParentEvidenceV1>,
    ) -> (
        std::collections::BTreeSet<bitcoin::Txid>,
        std::collections::BTreeMap<bitcoin::OutPoint, bitcoin::TxOut>,
    ) {
        let mut txids = std::collections::BTreeSet::new();
        let mut outputs = std::collections::BTreeMap::new();
        if !self.signer.is_seed() || !self.asset_state_is_current() {
            return (txids, outputs);
        }
        let mut candidates = std::collections::BTreeMap::new();
        for (input, txin) in psbt.inputs.iter().zip(&psbt.unsigned_tx.input) {
            if let Some(parent) = &input.non_witness_utxo {
                let id = parent.compute_txid();
                if id == txin.previous_output.txid {
                    candidates.insert(id, parent.clone());
                }
            }
        }
        if let Some(ev) = parent_evidence {
            for item in &ev.transactions {
                if let (Ok(id), Ok(raw)) = (
                    item.txid.parse::<bitcoin::Txid>(),
                    hex::decode(&item.raw_tx_hex),
                ) {
                    if let Ok(tx) = bitcoin::consensus::deserialize::<bitcoin::Transaction>(&raw) {
                        if tx.compute_txid() == id {
                            candidates.entry(id).or_insert(tx);
                        }
                    }
                }
            }
        }
        for (index, txin) in psbt.unsigned_tx.input.iter().enumerate() {
            let Ok(prevout) = psbt.spend_utxo(index) else {
                continue;
            };
            let op = txin.previous_output;
            if !self.owns_output_script(&prevout.script_pubkey)
                || self.signing_input_is_classified(&op)
            {
                continue;
            }
            if let Some(parent) = candidates.get(&op.txid) {
                if parent.output.get(op.vout as usize) == Some(prevout)
                    && self.is_verified_plain_wallet_parent(parent)
                {
                    txids.insert(op.txid);
                    outputs.insert(op, prevout.clone());
                }
            }
        }
        (txids, outputs)
    }

    /// Wallet-owned outputs created by plain confirmed-coin-prep entries in
    /// this exact batch (software seed signer only).
    pub(crate) fn plain_batch_wallet_outputs(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
        external: bool,
    ) -> std::collections::BTreeMap<bitcoin::OutPoint, bitcoin::TxOut> {
        use base64::Engine;
        let mut outputs = std::collections::BTreeMap::new();
        if external || !self.signer.is_seed() || !self.asset_state_is_current() {
            return outputs;
        }
        for entry in &request.entries {
            if entry.purchase.is_some() || entry.sale.is_some() || entry.parent_evidence.is_some() {
                continue;
            }
            let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&entry.psbt) else {
                continue;
            };
            let Ok(mut psbt) = Psbt::deserialize(&bytes) else {
                continue;
            };
            if !self.is_verified_plain_wallet_parent(&psbt.unsigned_tx) {
                continue;
            }
            // Its final txid depends on each input's script type.
            if self.enrich_and_validate_prevouts(&mut psbt).is_err() {
                continue;
            }
            let Some(txid) = self.batch_final_txid(&psbt) else {
                continue;
            };
            for (vout, output) in psbt.unsigned_tx.output.iter().enumerate() {
                if self.owns_output_script(&output.script_pubkey) {
                    outputs.insert(bitcoin::OutPoint::new(txid, vout as u32), output.clone());
                }
            }
        }
        outputs
    }

    /// The redeem script of a nested `SegWit` (P2SH-P2WPKH) output this wallet
    /// owns, derived from its own descriptor.
    pub(crate) fn own_nested_redeem_script(
        &self,
        script_pubkey: &bitcoin::ScriptBuf,
    ) -> Option<bitcoin::ScriptBuf> {
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .find_map(|wallet| {
                let (keychain, index) = wallet.derivation_of_spk(script_pubkey.clone())?;
                let redeem = wallet
                    .public_descriptor(keychain)
                    .at_derivation_index(index)
                    .ok()?
                    .derived_descriptor(&secp)
                    .ok()?
                    .explicit_script()
                    .ok()?;
                (redeem.is_p2wpkh()
                    && bitcoin::ScriptBuf::new_p2sh(&redeem.script_hash()) == *script_pubkey)
                    .then_some(redeem)
            })
    }

    /// The txid `psbt` will have once this wallet signs it, which is the txid
    /// a later transaction in the batch must spend. `SegWit` and taproot inputs
    /// keep an empty scriptSig, so their txid is the unsigned one; a nested
    /// `SegWit` input's scriptSig is exactly a push of its redeem script, which
    /// the wallet derives from its own descriptor. Any other input (a legacy
    /// one, a foreign P2SH one, a redeem script that disagrees) makes the
    /// final txid unknown before signing, and this returns `None`.
    pub(crate) fn batch_final_txid(&self, psbt: &Psbt) -> Option<bitcoin::Txid> {
        let mut tx = psbt.unsigned_tx.clone();
        for (index, txin) in tx.input.iter_mut().enumerate() {
            let prevout = psbt.spend_utxo(index).ok()?;
            let script_pubkey = &prevout.script_pubkey;
            if !txin.script_sig.is_empty() {
                return None;
            }
            if script_pubkey.is_witness_program() {
                continue;
            }
            let redeem = self.own_nested_redeem_script(script_pubkey)?;
            if psbt.inputs[index]
                .redeem_script
                .as_ref()
                .is_some_and(|declared| *declared != redeem)
            {
                return None;
            }
            let push = bitcoin::script::PushBytesBuf::try_from(redeem.into_bytes()).ok()?;
            txin.script_sig = bitcoin::script::Builder::new()
                .push_slice(push)
                .into_script();
        }
        Some(tx.compute_txid())
    }

    /// A commit this batch may vouch for: every input is a classified,
    /// currently unspent wallet coin that carries no inscription, rune or rare
    /// sat, and the transaction has no runestone. Its outputs therefore hold
    /// only common sats from this wallet, at values the unsigned transaction
    /// states exactly.
    fn batch_commit_is_plain(&self, psbt: &Psbt) -> bool {
        if !self.asset_state_is_current()
            || ordinals::Runestone::decipher(&psbt.unsigned_tx).is_some()
        {
            return false;
        }
        let unspent: std::collections::HashMap<_, _> = std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .flat_map(|wallet| self.current_unspent(wallet))
            .map(|utxo| (utxo.outpoint, utxo.txout))
            .collect();
        (0..psbt.inputs.len()).all(|index| {
            let outpoint = psbt.unsigned_tx.input[index].previous_output;
            psbt.spend_utxo(index).is_ok_and(|prevout| {
                unspent.get(&outpoint) == Some(prevout)
                    && self.owns_output_script(&prevout.script_pubkey)
            }) && self.classified_outpoints.contains(&outpoint)
                && !self.inscribed_utxos.contains(&outpoint)
                && !self.rare_sat_outpoints.contains_key(&outpoint)
                && !self.outpoint_runes.contains_key(&outpoint)
        })
    }

    /// True when some input of `psbt` is a current wallet coin known to hold an
    /// inscription, runes or rare sats. A commit spending one cannot be a
    /// plain commit, and its reveal would carry the asset onto the new
    /// inscription. A coin ordinals has not classified yet, such as an
    /// unconfirmed one, is held as protected without being known to hold
    /// anything, so it never names this cause.
    fn batch_commit_spends_protected_asset(&self, psbt: &Psbt) -> bool {
        psbt.unsigned_tx.input.iter().any(|input| {
            let outpoint = input.previous_output;
            (self.classified_outpoints.contains(&outpoint)
                && self.inscribed_utxos.contains(&outpoint))
                || self.rare_sat_outpoints.contains_key(&outpoint)
                || self.outpoint_runes.contains_key(&outpoint)
        })
    }

    /// True when entry `position` is an inscription reveal whose every input
    /// that is not a wallet script spends an output of a plain commit
    /// ([`Self::batch_commit_is_plain`]) carried by another entry of this
    /// batch, through an approved reveal leaf with an ord envelope. Such an
    /// entry needs no backend review: the commit it spends is this wallet's
    /// own, and need not be broadcast yet.
    pub(crate) fn in_batch_reveal(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
        position: usize,
    ) -> Result<bool, String> {
        use base64::Engine;
        let decode = |entry: &crate::psbt_batch::PsbtSigningEntryV1| -> Option<Psbt> {
            if entry.purchase.is_some() || entry.sale.is_some() || entry.parent_evidence.is_some() {
                return None;
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&entry.psbt)
                .ok()?;
            let mut psbt = Psbt::deserialize(&bytes).ok()?;
            self.enrich_and_validate_prevouts(&mut psbt).ok()?;
            Some(psbt)
        };
        let Some(entry) = request.entries.get(position) else {
            return Ok(false);
        };
        let Some(psbt) = decode(entry) else {
            return Ok(false);
        };
        if ordinals::Runestone::decipher(&psbt.unsigned_tx).is_some() {
            return Ok(false);
        }
        let Ok(indices) = self.selected_signing_inputs(&psbt, Some(&entry.effective_options()?))
        else {
            return Ok(false);
        };
        let reveals = self.batch_script_path_inputs(&psbt, &indices, false)?;
        let mut foreign = 0usize;
        for index in 0..psbt.inputs.len() {
            let prevout = psbt
                .spend_utxo(index)
                .map_err(|_| "Missing selected prevout")?;
            if self.owns_output_script(&prevout.script_pubkey) {
                continue;
            }
            foreign += 1;
            let Some(reveal) = reveals.get(&index) else {
                return Ok(false);
            };
            if !Self::tapscript_has_ord_envelope(&reveal.leaf.script) {
                return Ok(false);
            }
            let outpoint = psbt.unsigned_tx.input[index].previous_output;
            let mut commits = request
                .entries
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != position)
                .filter_map(|(_, sibling)| decode(sibling))
                .filter(|commit| self.batch_final_txid(commit) == Some(outpoint.txid));
            let (Some(commit), None) = (commits.next(), commits.next()) else {
                return Ok(false);
            };
            if commit.unsigned_tx.output.get(outpoint.vout as usize) != Some(prevout) {
                return Ok(false);
            }
            if !self.batch_commit_is_plain(&commit) {
                // Name the one case a site can fix by choosing other coins,
                // instead of leaving the reveal to a generic refusal.
                if self.asset_state_is_current()
                    && self.batch_commit_spends_protected_asset(&commit)
                {
                    return Err(crate::review_facts::blocked(
                        "commit_spends_protected_asset",
                        None,
                        false,
                    ));
                }
                return Ok(false);
            }
        }
        Ok(foreign > 0)
    }

    /// Entry ids that the wallet reviews locally as batch reveals. Hosts skip the
    /// backend generic review for exactly these entries, and use the wallet's
    /// own analysis for their display.
    pub fn batch_reveal_entry_ids(
        &self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
    ) -> Result<Vec<String>, String> {
        request.validate()?;
        let mut ids = Vec::new();
        for (position, entry) in request.entries.iter().enumerate() {
            if self.in_batch_reveal(request, position)? {
                ids.push(entry.id.clone());
            }
        }
        Ok(ids)
    }

    /// Sign-only, synchronous and all-or-nothing at the result boundary. No
    /// transaction is broadcast and no callback receives a partial result.
    pub fn sign_psbt_batch(
        &mut self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
    ) -> Result<Vec<crate::psbt_batch::SignedPsbtEntryV1>, String> {
        self.sign_psbt_batch_with_unconfirmed_change(request, Vec::new())
    }

    /// Sign a software batch consuming one-shot entry-bound unconfirmed-change
    /// authorizations by value. Never mutates global `classified_outpoints`.
    pub fn sign_psbt_batch_with_unconfirmed_change(
        &mut self,
        request: &crate::psbt_batch::PsbtBatchRequestV1,
        authorizations: Vec<crate::unconfirmed_change::VerifiedUnconfirmedChangeAuthorization>,
    ) -> Result<Vec<crate::psbt_batch::SignedPsbtEntryV1>, String> {
        if request.review.is_none() {
            return Err("Security Violation: Batch signing review is required".into());
        }
        request.validate()?;
        let per_entry =
            self.map_batch_unconfirmed_change_authorizations(request, &authorizations)?;
        self.preflight_psbt_batch_plan_for_signer(request, false, &per_entry)?;
        // Authorizations are consumed by value here and dropped when this call finishes.
        drop(authorizations);
        if request.entries.iter().all(|entry| entry.sale.is_some())
            && self.signature_authorization_binding(request)?.is_none()
        {
            return self.sign_sale_batch(request);
        }
        let declared = self.declared_sale_subrequest(request)?;
        let declared_results = declared
            .as_ref()
            .map(|r| self.sign_sale_batch(r))
            .transpose()?
            .unwrap_or_default();
        let plain_batch_outputs = self.plain_batch_wallet_outputs(request, false);
        let mut results = Vec::with_capacity(request.entries.len());
        for (position, entry) in request.entries.iter().enumerate() {
            if let Some(prepared) = self.signature_authorization_prepared(request, position)? {
                results.push(self.sign_prepared_authorization_entry(entry, prepared)?);
                continue;
            }
            if entry.sale.is_some() {
                results.push(
                    declared_results
                        .iter()
                        .find(|r| r.id == entry.id)
                        .ok_or("sale.review_required")?
                        .clone(),
                );
                continue;
            }
            let mut combined_clean = plain_batch_outputs.clone();
            if let Some(extra) = per_entry.get(position) {
                combined_clean.extend(extra.iter().map(|(op, out)| (*op, out.clone())));
            }
            let psbt = self.sign_psbt_with_policy_and_batch_outputs(
                &entry.psbt,
                Some(entry.effective_options()?),
                false,
                &combined_clean,
            )?;
            results.push(crate::psbt_batch::SignedPsbtEntryV1 {
                id: entry.id.clone(),
                psbt,
                encoding: "base64".into(),
            });
        }
        if serde_json::to_vec(&results)
            .map_err(|_| "Batch response serialization failed")?
            .len()
            > 2 * 1024 * 1024
        {
            return Err("Batch response exceeds size bound".into());
        }
        Ok(results)
    }

    /// Sign an internally constructed Rune transfer after revalidating the
    /// exact recipient, amount, Rune change ownership, and zero-burn contract.
    pub fn sign_rune_transfer_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &RuneTransferIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|e| format!("Invalid base64: {e}"))?;
        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|e| format!("Invalid PSBT: {e}"))?;
        self.validate_rune_transfer_psbt(&psbt, intent)
            .map_err(|e| format!("Security Violation: {e}"))?;
        self.sign_psbt_with_policy(psbt_base64, options, true)
    }

    /// Sign an internally constructed batch Rune transfer after revalidating
    /// every approved delivery, wallet ownership of all other outputs, and the
    /// zero-burn contract. A batch always carries a runestone, so the Rune
    /// default-transfer allowance is not granted.
    pub fn sign_rune_batch_transfer_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &RuneBatchTransferIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|e| format!("Invalid base64: {e}"))?;
        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|e| format!("Invalid PSBT: {e}"))?;
        self.validate_rune_batch_transfer_psbt(&psbt, intent)
            .map_err(|e| format!("Security Violation: {e}"))?;
        self.sign_psbt_with_policy(psbt_base64, options, false)
    }

    /// Sign an internally constructed Bitcoin transfer only after revalidating
    /// its exact recipient, amount, input set, change ownership, and fee.
    pub fn sign_bitcoin_transfer_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &BitcoinTransferIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        self.validate_bitcoin_transfer_psbt(&psbt, intent)
            .map_err(|error| format!("Security Violation: {error}"))?;
        self.sign_psbt_with_policy(psbt_base64, options, false)
    }

    /// Sign an ordinary Companion transfer after validating its minimal wire
    /// PSBT and independently restoring derivation metadata from this wallet.
    ///
    /// The receiver cannot influence the key paths used for signing: validation
    /// happens before enrichment and enrichment consults only the phone's live
    /// wallet descriptors and owned UTXOs.
    pub fn sign_companion_bitcoin_transfer_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &BitcoinTransferIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        self.validate_bitcoin_transfer_psbt(&psbt, intent)
            .map_err(|error| format!("Security Violation: {error}"))?;
        let enriched = self.enrich_psbt_key_origins(psbt_base64)?;
        self.sign_psbt_with_policy(&enriched, options, false)
    }

    /// Sign a first-party constructed Companion transaction after validating
    /// its exact operation-specific intent and independently restoring key
    /// origins from this wallet.
    ///
    /// The receiver-supplied PSBT is treated as a minimal, hostile transport
    /// object. CPFP, cancellation, inscription transfer, and coin-control
    /// semantics are all enforced by `validate_constructed_transaction_psbt`
    /// before phone-local descriptor metadata is added.
    pub fn sign_companion_constructed_transaction_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &ConstructedTransactionIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        self.validate_constructed_transaction_psbt(&psbt, intent)
            .map_err(|error| format!("Security Violation: {error}"))?;
        let enriched = self.enrich_psbt_key_origins(psbt_base64)?;
        self.sign_psbt_with_policy(&enriched, options, false)
    }

    /// Sign a first-party Rune transfer received over the Companion boundary.
    ///
    /// Rune allocation, recipient, amount, wallet-owned change, and zero-burn
    /// invariants are checked before key origins are reconstructed from the
    /// phone wallet. The validated Rune default-transfer policy is then carried
    /// into the ordinary signing engine.
    pub fn sign_companion_rune_transfer_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &RuneTransferIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        self.validate_rune_transfer_psbt(&psbt, intent)
            .map_err(|error| format!("Security Violation: {error}"))?;
        let enriched = self.enrich_psbt_key_origins(psbt_base64)?;
        self.sign_psbt_with_policy(&enriched, options, true)
    }

    /// Sign a first-party constructed transaction only after its exact template
    /// and operation-specific invariants have been revalidated.
    pub fn sign_constructed_transaction_psbt(
        &mut self,
        psbt_base64: &str,
        intent: &ConstructedTransactionIntent,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| format!("Invalid base64: {error}"))?;
        let psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|error| format!("Invalid PSBT: {error}"))?;
        self.validate_constructed_transaction_psbt(&psbt, intent)
            .map_err(|error| format!("Security Violation: {error}"))?;
        self.sign_psbt_with_policy(psbt_base64, options, false)
    }

    /// Analyzes a PSBT for Ordinal Shield protection.
    /// Returns a JSON string containing the `AnalysisResult`.
    /// Fills display metadata (name/divisibility/symbol) onto a rune amount
    /// from the wallet's rune metadata cache.
    pub(crate) fn enrich_rune_amount(
        &self,
        id: &str,
        amount: u128,
    ) -> crate::ordinals::runes::RuneAmount {
        let mut rune_amount = crate::ordinals::runes::RuneAmount::new(id.to_string(), amount);
        if let Some(info) = self.signing_rune_info(id) {
            rune_amount.name = Some(info.spaced_rune.clone());
            rune_amount.divisibility = Some(info.divisibility);
            rune_amount.symbol.clone_from(&info.symbol);
        }
        rune_amount
    }

    fn enrich_rune_amounts(&self, amounts: &mut [crate::ordinals::runes::RuneAmount]) {
        for rune_amount in amounts {
            if let Some(info) = self.signing_rune_info(&rune_amount.rune_id) {
                rune_amount.name = Some(info.spaced_rune.clone());
                rune_amount.divisibility = Some(info.divisibility);
                rune_amount.symbol.clone_from(&info.symbol);
            }
        }
    }

    /// Post-processes an analysis with wallet ownership context: descriptor-
    /// true `is_mine` on inputs and `is_change` on outputs, rune display
    /// metadata from the cache, and the "runes default-transfer to a foreign
    /// output" Danger escalation the shield cannot decide without ownership.
    pub(crate) fn apply_wallet_context_to_analysis(
        &self,
        analysis: &mut crate::ordinals::shield::AnalysisResult,
    ) {
        use bitcoin::ScriptBuf;

        let script_is_mine = |hex: &str| -> Option<ScriptBuf> { ScriptBuf::from_hex(hex).ok() };
        let is_mine = |spk: &ScriptBuf| -> bool {
            self.vault_wallet.is_mine(spk.clone())
                || self
                    .payment_wallet
                    .as_ref()
                    .is_some_and(|wallet| wallet.is_mine(spk.clone()))
        };
        let is_change = |spk: &ScriptBuf| -> bool {
            let internal = |wallet: &Wallet| {
                wallet
                    .derivation_of_spk(spk.clone())
                    .is_some_and(|(keychain, _)| keychain == KeychainKind::Internal)
            };
            internal(&self.vault_wallet) || self.payment_wallet.as_ref().is_some_and(internal)
        };

        let observed = self.chain_observed_at_unix.is_some_and(|time| {
            time <= wasm_now_secs() && wasm_now_secs().saturating_sub(time) <= 120
        });
        use crate::review_facts::InputConfirmationStatus as Status;
        let confirmations: std::collections::HashMap<_, _> = std::iter::once(&self.vault_wallet)
            .chain(self.payment_wallet.iter())
            .flat_map(|wallet| {
                self.current_unspent(wallet).map(|u| {
                    let status = match u.chain_position {
                        bdk_chain::ChainPosition::Confirmed { .. } => Status::Confirmed,
                        bdk_chain::ChainPosition::Unconfirmed {
                            last_seen: Some(at),
                            ..
                        } if at <= wasm_now_secs() && wasm_now_secs().saturating_sub(at) <= 120 => {
                            Status::Unconfirmed
                        }
                        bdk_chain::ChainPosition::Unconfirmed { .. } => Status::Unknown,
                    };
                    (u.outpoint.to_string(), status)
                })
            })
            .collect();
        for input in &mut analysis.inputs {
            if let Some(spk) = script_is_mine(&input.script_pubkey) {
                input.is_mine = input.is_mine || is_mine(&spk);
            }
            if input.is_mine {
                use crate::review_facts::InputConfirmationStatus::Unknown;
                input.confirmation = Some(if observed {
                    confirmations
                        .get(&format!("{}:{}", input.txid, input.vout))
                        .copied()
                        .unwrap_or(Unknown)
                } else {
                    Unknown
                });
            }
            self.enrich_rune_amounts(&mut input.runes);
        }

        let mut default_transfer_target_is_mine = true;
        let mut first_non_op_return_seen = false;
        for output in &mut analysis.outputs {
            if let Some(spk) = script_is_mine(&output.script_pubkey) {
                output.is_change = output.is_change || is_change(&spk);
                if !first_non_op_return_seen && !output.is_op_return {
                    first_non_op_return_seen = true;
                    default_transfer_target_is_mine = is_mine(&spk);
                }
            }
            self.enrich_rune_amounts(&mut output.runes);
        }

        if let Some(actions) = &mut analysis.rune_actions {
            self.enrich_rune_amounts(&mut actions.burned);
            if actions.default_transfer_without_runestone && !default_transfer_target_is_mine {
                analysis.warning_level = crate::ordinals::shield::WarningLevel::Danger;
                analysis
                    .findings
                    .push(crate::review_facts::ReviewFindingV1::new(
                        crate::review_facts::FindingCode::RuneDefaultExternal,
                        crate::ordinals::shield::WarningLevel::Danger,
                        None,
                    ));
                analysis.warnings.push(
                    "Runes on the inputs would default-transfer to an output that does not belong to this wallet.".to_string(),
                );
            }
        }
    }

    /// Analyze a base64 PSBT with the wallet's full offline context
    /// (inscriptions, per-outpoint rune holdings, cached mint terms,
    /// descriptor ownership) and return the analysis as JSON.
    pub fn analyze_psbt(&self, psbt_base64: &str) -> Result<String, String> {
        // Use explicit path to avoid re-export issues if any
        use base64::Engine;

        // Decode PSBT
        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|e| format!("Invalid base64: {e}"))?;

        let mut psbt = match Psbt::deserialize(&psbt_bytes) {
            Ok(p) => p,
            Err(e) => {
                return Err(format!("Invalid PSBT: {e}"));
            }
        };

        // Review rejects contradictory supplied proofs just as signing does.
        // This diagnostic API has no signing scope: the additional requirement
        // for missing foreign proofs belongs to the final selected signer policy,
        // so an unselected ECDSA input cannot block a Taproot-only request here.
        self.enrich_and_validate_prevouts(&mut psbt)?;

        let mut result = self.analyze_psbt_with_wallet_context(&psbt)?;
        crate::review_facts::apply_encoding_findings(&mut result, psbt_base64)?;

        serde_json::to_string(&result).map_err(|e| e.to_string())
    }

    /// True when `script` contains a data push of exactly `key`'s 32-byte
    /// x-only serialization. A tapscript that never pushes our key cannot
    /// require our signature, so signing it would be blind signing.
    fn tapscript_pushes_x_only_key(
        script: &bitcoin::Script,
        key: bitcoin::secp256k1::XOnlyPublicKey,
    ) -> bool {
        let needle = key.serialize();
        script.instructions().flatten().any(|instruction| {
            matches!(instruction, bitcoin::script::Instruction::PushBytes(bytes)
                if bytes.as_bytes() == needle)
        })
    }

    /// True when `script` carries an ordinals envelope (`OP_FALSE OP_IF "ord"`).
    /// This is the signature of a genuine inscription-reveal tapscript.
    fn tapscript_has_ord_envelope(script: &bitcoin::Script) -> bool {
        const ENVELOPE_MARKER: [u8; 6] = [0x00, 0x63, 0x03, 0x6f, 0x72, 0x64];
        script
            .as_bytes()
            .windows(ENVELOPE_MARKER.len())
            .any(|window| window == ENVELOPE_MARKER)
    }

    /// Extract the taproot output key committed to by a P2TR scriptPubKey.
    fn p2tr_output_key(
        script_pubkey: &bitcoin::Script,
    ) -> Option<bitcoin::secp256k1::XOnlyPublicKey> {
        if !script_pubkey.is_p2tr() {
            return None;
        }
        let bytes = script_pubkey.as_bytes();
        // P2TR spk is exactly OP_1 <32-byte push> — 34 bytes total.
        if bytes.len() != 34 {
            return None;
        }
        bitcoin::secp256k1::XOnlyPublicKey::from_slice(&bytes[2..34]).ok()
    }

    /// The (input, key, leaf) triples the reveal signer may sign. Read-only:
    /// the single-PSBT signer, the batch planner and the finalizer all use
    /// this one decision, so none of them can approve a leaf the others would
    /// refuse.
    ///
    /// SECURITY: an empty [0,0,0,0] origin fingerprint is chosen by whoever
    /// authored the PSBT and our reveal pubkey is public, so neither proves
    /// anything. Every leaf approved here must be cryptographically bound to
    /// the prevout being spent, or the signer is a blind-signing oracle that
    /// will sign an arbitrary tapscript against an arbitrary sighash.
    pub(crate) fn approved_inscription_leaves(
        &self,
        psbt: &Psbt,
        indices: Option<&[usize]>,
    ) -> Result<Vec<ApprovedRevealLeaf>, String> {
        use bitcoin::secp256k1::Secp256k1;

        let secp = Secp256k1::verification_only();
        let network = self.vault_wallet.network();

        let mut prevouts = Vec::with_capacity(psbt.unsigned_tx.input.len());
        for (i, input) in psbt.inputs.iter().enumerate() {
            let utxo = input
                .witness_utxo
                .as_ref()
                .or_else(|| {
                    input.non_witness_utxo.as_ref().and_then(|tx| {
                        tx.output
                            .get(psbt.unsigned_tx.input.get(i)?.previous_output.vout as usize)
                    })
                })
                .ok_or_else(|| format!("Missing witness_utxo for input #{i}"))?;
            prevouts.push(utxo.clone());
        }

        // Outpoints the wallet can actually see as its own. An inscription
        // commit that has not been broadcast yet will NOT be in here, which is
        // exactly why the ownership gate below also accepts a genuine
        // ordinals reveal envelope.
        let mut wallet_outpoints: std::collections::HashSet<bitcoin::OutPoint> =
            std::collections::HashSet::new();
        for utxo in self.current_unspent(&self.vault_wallet) {
            wallet_outpoints.insert(utxo.outpoint);
        }
        if let Some(wallet) = &self.payment_wallet {
            for utxo in self.current_unspent(wallet) {
                wallet_outpoints.insert(utxo.outpoint);
            }
        }

        let account = self.active_derivation_account();
        let effective_index = self.active_receive_index();
        let derived_pubkey_hex =
            self.derive_public_key_internal(86, network, account, effective_index)?;

        let mut approved = Vec::new();
        for (i, input) in psbt.inputs.iter().enumerate() {
            if indices.is_some_and(|allowed| !allowed.contains(&i)) {
                continue;
            }

            // The prevout must be taproot, and its output key is the anchor
            // every control block has to prove a commitment to.
            let Some(output_key) = Self::p2tr_output_key(&prevouts[i].script_pubkey) else {
                continue;
            };

            let outpoint = psbt.unsigned_tx.input[i].previous_output;
            let outpoint_is_wallet_utxo = wallet_outpoints.contains(&outpoint);

            for (pubkey, (_, origin)) in &input.tap_key_origins {
                // Heuristic: reveal inputs use the reveal key directly in the
                // script path and carry an empty fingerprint in the PSBT origin.
                // This only selects candidates — it grants no authority.
                if *origin.0.as_bytes() != [0, 0, 0, 0] {
                    continue;
                }
                if pubkey.to_string() != derived_pubkey_hex {
                    continue;
                }

                for (control_block, (script, leaf_version)) in &input.tap_scripts {
                    // (a) The leaf must actually require our key. Signing a leaf
                    // that never pushes our pubkey is signing something we have
                    // not understood.
                    if !Self::tapscript_pushes_x_only_key(script, *pubkey) {
                        zinc_log_debug!(
                            target: LOG_TARGET_BUILDER,
                            "Reveal signer: input #{i} leaf does not push our key, skipping"
                        );
                        continue;
                    }

                    // (b) The control block must prove this leaf is really in
                    // the taptree committed to by the prevout's scriptPubKey.
                    // This is the check that makes the discarded control block
                    // load-bearing again.
                    if control_block.leaf_version != *leaf_version {
                        continue;
                    }
                    if !control_block.verify_taproot_commitment(&secp, output_key, script) {
                        zinc_log_debug!(
                            target: LOG_TARGET_BUILDER,
                            "Reveal signer: input #{i} control block does not commit to the prevout, skipping"
                        );
                        continue;
                    }

                    // (c) Ownership. A confirmed wallet UTXO proves it outright;
                    // an un-broadcast commit does not appear in list_unspent, so
                    // accept only a real ordinals reveal envelope — the flow
                    // this signer exists for. An owned internal key alone must
                    // not bypass classification for an arbitrary taptree.
                    let looks_like_reveal = Self::tapscript_has_ord_envelope(script);
                    if !(outpoint_is_wallet_utxo || looks_like_reveal) {
                        zinc_log_debug!(
                            target: LOG_TARGET_BUILDER,
                            "Reveal signer: input #{i} is not a wallet-owned or reveal-shaped input, skipping"
                        );
                        continue;
                    }

                    approved.push(ApprovedRevealLeaf {
                        input_index: i,
                        pubkey: *pubkey,
                        script: script.clone(),
                        leaf_version: *leaf_version,
                        control_block: control_block.clone(),
                    });
                }
            }
        }
        Ok(approved)
    }

    fn sign_inscription_script_paths(
        &self,
        psbt: &mut Psbt,
        indices: Option<&[usize]>,
    ) -> Result<(), String> {
        use bitcoin::secp256k1::{Message, Secp256k1};
        use bitcoin::sighash::{Prevouts, SighashCache};

        // Decide which (input, key, leaf) triples we are allowed to sign.
        // An input that already carries a signature is left alone.
        let approved: Vec<_> = self
            .approved_inscription_leaves(psbt, indices)?
            .into_iter()
            .filter(|leaf| {
                let input = &psbt.inputs[leaf.input_index];
                input.tap_key_sig.is_none() && input.tap_script_sigs.is_empty()
            })
            .collect();
        if approved.is_empty() {
            return Ok(());
        }

        let secp = Secp256k1::new();
        let prevouts: Vec<_> = (0..psbt.inputs.len())
            .map(|i| {
                Self::declared_prevout(psbt, i)
                    .cloned()
                    .ok_or_else(|| format!("Missing witness_utxo for input #{i}"))
            })
            .collect::<Result<_, _>>()?;
        let prevouts_all = Prevouts::All(&prevouts);

        // Sign the approved leaves.
        let priv_key = self.derive_private_key(86, 0, 0)?;
        let keypair = priv_key.keypair(&secp);
        let mut cache = SighashCache::new(&psbt.unsigned_tx);

        for leaf in &approved {
            let i = leaf.input_index;
            let leaf_hash =
                bitcoin::taproot::TapLeafHash::from_script(&leaf.script, leaf.leaf_version);

            let sighash_type = psbt.inputs[i]
                .sighash_type
                .unwrap_or(bitcoin::psbt::PsbtSighashType::from_u32(0)); // DEFAULT

            // Convert PsbtSighashType to TapSighashType
            let tap_sighash_type = match sighash_type.to_u32() {
                1 => bitcoin::sighash::TapSighashType::All,
                2 => bitcoin::sighash::TapSighashType::None,
                3 => bitcoin::sighash::TapSighashType::Single,
                0x81 => bitcoin::sighash::TapSighashType::AllPlusAnyoneCanPay,
                0x82 => bitcoin::sighash::TapSighashType::NonePlusAnyoneCanPay,
                0x83 => bitcoin::sighash::TapSighashType::SinglePlusAnyoneCanPay,
                _ => bitcoin::sighash::TapSighashType::Default,
            };

            let sighash = cache
                .taproot_script_spend_signature_hash(i, &prevouts_all, leaf_hash, tap_sighash_type)
                .map_err(|e| format!("Sighash calculation failed: {e}"))?;

            let msg = Message::from_digest(sighash.to_byte_array());
            let sig = secp.sign_schnorr(&msg, &keypair);

            let mut final_sig = sig.as_ref().to_vec();
            if tap_sighash_type != bitcoin::sighash::TapSighashType::Default {
                final_sig.push(tap_sighash_type as u8);
            }

            // SECURITY: avoid panic if the assembled taproot signature
            // is malformed; surface an error instead of aborting.
            let tap_sig = bitcoin::taproot::Signature::from_slice(&final_sig)
                .map_err(|e| format!("Invalid taproot signature: {e}"))?;
            psbt.inputs[i]
                .tap_script_sigs
                .insert((leaf.pubkey, leaf_hash), tap_sig);
        }

        Ok(())
    }

    /// True when `script` is exactly `<key> OP_CHECKSIG` followed by one or
    /// more ordinals envelopes (`OP_FALSE OP_IF <pushes> OP_ENDIF`). Our one
    /// signature is then the whole witness stack; any other leaf may need
    /// more than we know how to supply, so it is never finalized here.
    fn is_single_key_reveal_leaf(
        script: &bitcoin::Script,
        key: bitcoin::secp256k1::XOnlyPublicKey,
    ) -> bool {
        use bitcoin::opcodes::all::{OP_CHECKSIG, OP_ENDIF, OP_IF};
        use bitcoin::script::Instruction;
        let Ok(instructions) = script.instructions().collect::<Result<Vec<_>, _>>() else {
            return false;
        };
        let needle = key.serialize();
        let [Instruction::PushBytes(first), Instruction::Op(checksig), rest @ ..] =
            instructions.as_slice()
        else {
            return false;
        };
        if first.as_bytes() != needle || *checksig != OP_CHECKSIG || rest.is_empty() {
            return false;
        }
        let mut cursor = rest;
        while !cursor.is_empty() {
            let [Instruction::PushBytes(empty), Instruction::Op(op_if), tail @ ..] = cursor else {
                return false;
            };
            if !empty.is_empty() || *op_if != OP_IF {
                return false;
            }
            let Some(end) = tail
                .iter()
                .position(|instruction| *instruction == Instruction::Op(OP_ENDIF))
            else {
                return false;
            };
            if !tail[..end].iter().all(|instruction| match instruction {
                Instruction::PushBytes(_) => true,
                Instruction::Op(op) => matches!(
                    op.classify(bitcoin::opcodes::ClassifyContext::TapScript),
                    bitcoin::opcodes::Class::PushNum(_)
                ),
            }) {
                return false;
            }
            cursor = &tail[end + 1..];
        }
        true
    }

    /// Complete the witness of each selected reveal input this wallet signed:
    /// `[signature, leaf script, control block]` (BIP 341 script path). Only
    /// an approved single-key reveal leaf with exactly our one signature is
    /// finalized; anything else is left as it was signed.
    fn finalize_inscription_script_paths(
        &self,
        psbt: &mut Psbt,
        indices: &[usize],
    ) -> Result<(), String> {
        for leaf in self.approved_inscription_leaves(psbt, Some(indices))? {
            let input = &psbt.inputs[leaf.input_index];
            let leaf_hash =
                bitcoin::taproot::TapLeafHash::from_script(&leaf.script, leaf.leaf_version);
            let Some(signature) = input.tap_script_sigs.get(&(leaf.pubkey, leaf_hash)) else {
                continue;
            };
            if input.final_script_witness.is_some()
                || input.final_script_sig.is_some()
                || input.tap_scripts.len() != 1
                || input.tap_script_sigs.len() != 1
                || input.tap_key_sig.is_some()
                || !input.partial_sigs.is_empty()
                || leaf.leaf_version != bitcoin::taproot::LeafVersion::TapScript
                || !Self::is_single_key_reveal_leaf(&leaf.script, leaf.pubkey)
            {
                continue;
            }
            let witness = bitcoin::Witness::from_slice(&[
                signature.to_vec(),
                leaf.script.to_bytes(),
                leaf.control_block.serialize(),
            ]);
            let input = &mut psbt.inputs[leaf.input_index];
            // BIP 174 finalizer: keep the UTXO and unknown records, drop the
            // signing data the final witness now carries.
            *input = bitcoin::psbt::Input {
                non_witness_utxo: input.non_witness_utxo.take(),
                witness_utxo: input.witness_utxo.take(),
                final_script_witness: Some(witness),
                unknown: std::mem::take(&mut input.unknown),
                proprietary: std::mem::take(&mut input.proprietary),
                ..Default::default()
            };
        }
        Ok(())
    }
}
