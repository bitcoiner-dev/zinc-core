//! External/hardware PSBT preparation, key-origin enrichment, and signature verification.

use crate::wallet::{
    BitcoinTransferIntent, ConstructedTransactionIntent, RuneBatchTransferIntent,
    RuneTransferIntent, SignOptions, ZincWallet,
};
use bdk_wallet::Wallet;
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;

pub(super) fn verify_external_input_signatures(
    psbt: &Psbt,
    input_index: usize,
) -> Result<(), String> {
    use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
    use bitcoin::sighash::{Prevouts, SighashCache};

    let input = psbt
        .inputs
        .get(input_index)
        .ok_or_else(|| format!("Security Violation: input #{input_index} is missing"))?;
    let prevout = psbt
        .spend_utxo(input_index)
        .map_err(|e| format!("Security Violation: input #{input_index} has no spend UTXO: {e}"))?;
    let secp = Secp256k1::verification_only();
    let mut verified_count = 0usize;
    // The signature's own mode establishes what it actually commits to. It
    // must also equal the mode in the caller-approved PSBT (including the
    // standard absent-field default); returned metadata cannot redefine it.
    let expected_sighash = input.sighash_type.map_or(
        u32::from(!prevout.script_pubkey.is_p2tr()),
        bitcoin::psbt::PsbtSighashType::to_u32,
    );
    let require_approved_sighash = |actual: u32| -> Result<(), String> {
        if actual != expected_sighash {
            return Err(format!(
                "Security Violation: input #{input_index} signature does not match approved sighash {expected_sighash:#04x}"
            ));
        }
        Ok(())
    };
    let nested_redeem = input.redeem_script.as_ref().filter(|script| {
        prevout.script_pubkey.is_p2sh()
            && script.is_p2wpkh()
            && script.to_p2sh() == prevout.script_pubkey
    });
    if let Some(script_sig) = input.final_script_sig.as_ref().filter(|s| !s.is_empty()) {
        let redeem = nested_redeem.ok_or_else(|| {
            format!("Security Violation: input #{input_index} has an unsupported final scriptSig")
        })?;
        let push = bitcoin::script::PushBytesBuf::try_from(redeem.as_bytes().to_vec())
            .map_err(|_| "Security Violation: Invalid nested witness program".to_string())?;
        let expected = bitcoin::script::Builder::new()
            .push_slice(push)
            .into_script();
        if *script_sig != expected {
            return Err(format!(
                "Security Violation: input #{input_index} final scriptSig changed the approved redeem script"
            ));
        }
    }
    if input.final_script_witness.is_some()
        && nested_redeem.is_some()
        && input
            .final_script_sig
            .as_ref()
            .is_none_or(|script| script.is_empty())
    {
        return Err(format!(
            "Security Violation: input #{input_index} finalized nested witness is missing its redeem script"
        ));
    }

    if let Some(signature) = input.tap_key_sig {
        require_approved_sighash(u32::from(signature.sighash_type as u8))?;
        if !prevout.script_pubkey.is_p2tr() {
            return Err(format!(
                "Security Violation: input #{input_index} has a Taproot key signature for a non-P2TR prevout"
            ));
        }
        let output_key = XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..34])
            .map_err(|e| format!("Security Violation: invalid P2TR output key: {e}"))?;
        let spend_utxos = (0..psbt.inputs.len())
            .map(|index| psbt.spend_utxo(index))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Security Violation: missing Taproot prevout: {e}"))?;
        let prevouts = if (signature.sighash_type as u8) & 0x80 != 0 {
            Prevouts::One(input_index, prevout)
        } else {
            Prevouts::All(&spend_utxos)
        };
        let sighash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_key_spend_signature_hash(input_index, &prevouts, signature.sighash_type)
            .map_err(|e| format!("Security Violation: Taproot sighash failed: {e}"))?;
        let message = Message::from_digest(sighash.to_byte_array());
        secp.verify_schnorr(&signature.signature, &message, &output_key)
            .map_err(|_| {
                format!("Security Violation: input #{input_index} has an invalid Taproot signature")
            })?;
        verified_count += 1;
    }

    if !input.tap_script_sigs.is_empty() {
        return Err(format!(
            "Security Violation: input #{input_index} uses unsupported external Taproot script-path signatures"
        ));
    }

    for (pubkey, signature) in &input.partial_sigs {
        require_approved_sighash(signature.sighash_type as u32)?;
        let signing_script = if prevout.script_pubkey.is_p2wpkh()
            || prevout.script_pubkey.is_p2pkh()
        {
            &prevout.script_pubkey
        } else if prevout.script_pubkey.is_p2sh()
            && input
                .redeem_script
                .as_ref()
                .is_some_and(|script| script.is_p2wpkh())
        {
            let redeem_script = input.redeem_script.as_ref().expect("checked redeem script");
            if redeem_script.to_p2sh() != prevout.script_pubkey {
                return Err(format!(
                    "Security Violation: input #{input_index} redeem script is not authorized by the prevout"
                ));
            }
            redeem_script
        } else {
            return Err(format!(
                "Security Violation: input #{input_index} uses unsupported external ECDSA script type"
            ));
        };
        let expected_script = if signing_script.is_p2pkh() {
            bitcoin::ScriptBuf::new_p2pkh(&pubkey.pubkey_hash())
        } else {
            bitcoin::ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().map_err(|error| {
                format!("Security Violation: uncompressed external pubkey: {error}")
            })?)
        };
        if expected_script.as_script() != signing_script.as_script() {
            return Err(format!(
                "Security Violation: input #{input_index} ECDSA pubkey is not authorized by the prevout"
            ));
        }
        let mut signature_psbt = psbt.clone();
        signature_psbt.inputs[input_index].sighash_type = Some(signature.sighash_type.into());
        let (message, _) = signature_psbt
            .sighash_ecdsa(input_index, &mut SighashCache::new(&psbt.unsigned_tx))
            .map_err(|e| format!("Security Violation: ECDSA sighash failed: {e}"))?;
        secp.verify_ecdsa(&message, &signature.signature, &pubkey.inner)
            .map_err(|_| {
                format!("Security Violation: input #{input_index} has an invalid ECDSA signature")
            })?;
        verified_count += 1;
    }

    if let Some(witness) = &input.final_script_witness {
        let items: Vec<&[u8]> = witness.iter().collect();
        if prevout.script_pubkey.is_p2tr() && items.len() == 1 {
            let signature = bitcoin::taproot::Signature::from_slice(items[0]).map_err(|e| {
                format!("Security Violation: invalid finalized Taproot signature: {e}")
            })?;
            require_approved_sighash(u32::from(signature.sighash_type as u8))?;
            let output_key =
                XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..34])
                    .map_err(|e| format!("Security Violation: invalid P2TR output key: {e}"))?;
            let spend_utxos = (0..psbt.inputs.len())
                .map(|index| psbt.spend_utxo(index))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("Security Violation: missing Taproot prevout: {e}"))?;
            let prevouts = if (signature.sighash_type as u8) & 0x80 != 0 {
                Prevouts::One(input_index, prevout)
            } else {
                Prevouts::All(&spend_utxos)
            };
            let sighash = SighashCache::new(&psbt.unsigned_tx)
                .taproot_key_spend_signature_hash(input_index, &prevouts, signature.sighash_type)
                .map_err(|e| format!("Security Violation: Taproot sighash failed: {e}"))?;
            let message = Message::from_digest(sighash.to_byte_array());
            secp.verify_schnorr(&signature.signature, &message, &output_key)
                .map_err(|_| {
                    format!("Security Violation: input #{input_index} has an invalid finalized Taproot signature")
                })?;
            verified_count += 1;
        } else if (prevout.script_pubkey.is_p2wpkh()
            || (prevout.script_pubkey.is_p2sh()
                && input
                    .redeem_script
                    .as_ref()
                    .is_some_and(|script| script.is_p2wpkh())))
            && items.len() == 2
        {
            let signature = bitcoin::ecdsa::Signature::from_slice(items[0]).map_err(|e| {
                format!("Security Violation: invalid finalized ECDSA signature: {e}")
            })?;
            require_approved_sighash(signature.sighash_type as u32)?;
            let pubkey = bitcoin::PublicKey::from_slice(items[1])
                .map_err(|e| format!("Security Violation: invalid finalized ECDSA pubkey: {e}"))?;
            let signing_script = input
                .redeem_script
                .as_ref()
                .filter(|_| prevout.script_pubkey.is_p2sh())
                .unwrap_or(&prevout.script_pubkey);
            if prevout.script_pubkey.is_p2sh() && signing_script.to_p2sh() != prevout.script_pubkey
            {
                return Err(format!(
                    "Security Violation: input #{input_index} finalized redeem script is not authorized by the prevout"
                ));
            }
            let expected_script =
                bitcoin::ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().map_err(|e| {
                    format!("Security Violation: uncompressed finalized pubkey: {e}")
                })?);
            if expected_script.as_script() != signing_script.as_script() {
                return Err(format!(
                    "Security Violation: input #{input_index} finalized pubkey is not authorized by the prevout"
                ));
            }
            let mut signature_psbt = psbt.clone();
            signature_psbt.inputs[input_index].sighash_type = Some(signature.sighash_type.into());
            let (message, _) = signature_psbt
                .sighash_ecdsa(input_index, &mut SighashCache::new(&psbt.unsigned_tx))
                .map_err(|e| format!("Security Violation: ECDSA sighash failed: {e}"))?;
            secp.verify_ecdsa(&message, &signature.signature, &pubkey.inner)
                .map_err(|_| {
                    format!("Security Violation: input #{input_index} has an invalid finalized ECDSA signature")
                })?;
            verified_count += 1;
        } else {
            return Err(format!(
                "Security Violation: input #{input_index} has an unsupported finalized witness"
            ));
        }
    }

    if verified_count == 0 {
        return Err(format!(
            "Security Violation: Required input #{input_index} has no cryptographically verifiable signature"
        ));
    }
    Ok(())
}

impl ZincWallet {
    /// Prepare a PSBT for external signing (e.g. on a hardware wallet).
    ///
    /// Performs the pre-sign checks and enrichment that `sign_psbt` does
    /// (UTXO enrichment, sighash validation, bounds checks, Ordinal Shield),
    /// then returns the enriched PSBT as base64 for device signing.
    pub fn prepare_external_sign_psbt(
        &self,
        psbt_base64: &str,
        options: Option<SignOptions>,
    ) -> Result<String, String> {
        self.prepare_external_sign_psbt_with_policy(psbt_base64, options, false)
    }

    fn prepare_external_sign_psbt_with_policy(
        &self,
        psbt_base64: &str,
        options: Option<SignOptions>,
        allow_validated_rune_default_transfer: bool,
    ) -> Result<String, String> {
        let (original, mut psbt, indices) = self.prepare_selected_psbt(
            psbt_base64,
            options.as_ref(),
            allow_validated_rune_default_transfer,
        )?;
        for (index, input) in psbt.inputs.iter_mut().enumerate() {
            if !indices.contains(&index) {
                *input = original.inputs[index].clone();
            }
        }
        // Output enrichment is public metadata for device change recognition.
        Ok(Self::encode_psbt_base64(&psbt))
    }

    /// Prepare a PSBT and enforce an adapter-supplied signer capability set.
    ///
    /// New hardware-wallet integrations should use this method instead of
    /// dispatching the output of [`Self::prepare_external_sign_psbt`] directly.
    /// Requirements are derived from the exact enriched PSBT and checked before
    /// the caller can send it to a device.
    pub fn prepare_external_signing_request(
        &self,
        psbt_base64: &str,
        options: Option<SignOptions>,
        capabilities: &crate::external_signing::ExternalSignerCapabilitiesV2,
    ) -> Result<
        crate::external_signing::PreparedExternalSigningRequestV2,
        crate::external_signing::PrepareExternalSigningErrorV2,
    > {
        self.prepare_external_signing_request_with_policy(psbt_base64, options, capabilities, false)
    }

    /// Validate an exact Rune transfer intent before permitting its intentional
    /// default-transfer allocation to cross an external signer boundary.
    pub fn prepare_external_rune_transfer_signing_request(
        &self,
        psbt_base64: &str,
        intent: &RuneTransferIntent,
        options: Option<SignOptions>,
        capabilities: &crate::external_signing::ExternalSignerCapabilitiesV2,
    ) -> Result<
        crate::external_signing::PreparedExternalSigningRequestV2,
        crate::external_signing::PrepareExternalSigningErrorV2,
    > {
        use crate::external_signing::PrepareExternalSigningErrorV2;
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid base64: {error}"),
            })?;
        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|error| {
            PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid PSBT: {error}"),
            }
        })?;
        self.validate_rune_transfer_psbt(&psbt, intent)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Security Violation: {error}"),
            })?;

        self.prepare_external_signing_request_with_policy(psbt_base64, options, capabilities, true)
    }

    /// Validate an exact batch Rune transfer intent before its PSBT may cross
    /// an external signer boundary. A batch always carries a runestone, so the
    /// Rune default-transfer allowance is not granted.
    pub fn prepare_external_rune_batch_transfer_signing_request(
        &self,
        psbt_base64: &str,
        intent: &RuneBatchTransferIntent,
        options: Option<SignOptions>,
        capabilities: &crate::external_signing::ExternalSignerCapabilitiesV2,
    ) -> Result<
        crate::external_signing::PreparedExternalSigningRequestV2,
        crate::external_signing::PrepareExternalSigningErrorV2,
    > {
        use crate::external_signing::PrepareExternalSigningErrorV2;
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid base64: {error}"),
            })?;
        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|error| {
            PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid PSBT: {error}"),
            }
        })?;
        self.validate_rune_batch_transfer_psbt(&psbt, intent)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Security Violation: {error}"),
            })?;

        self.prepare_external_signing_request_with_policy(psbt_base64, options, capabilities, false)
    }

    /// Validate an exact ordinary Bitcoin transfer before allowing it to cross
    /// an external signer boundary.
    pub fn prepare_external_bitcoin_transfer_signing_request(
        &self,
        psbt_base64: &str,
        intent: &BitcoinTransferIntent,
        options: Option<SignOptions>,
        capabilities: &crate::external_signing::ExternalSignerCapabilitiesV2,
    ) -> Result<
        crate::external_signing::PreparedExternalSigningRequestV2,
        crate::external_signing::PrepareExternalSigningErrorV2,
    > {
        use crate::external_signing::PrepareExternalSigningErrorV2;
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid base64: {error}"),
            })?;
        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|error| {
            PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid PSBT: {error}"),
            }
        })?;
        self.validate_bitcoin_transfer_psbt(&psbt, intent)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Security Violation: {error}"),
            })?;
        self.prepare_external_signing_request_with_policy(psbt_base64, options, capabilities, false)
    }

    /// Validate an exact first-party construction before allowing it to cross
    /// an external signer boundary.
    pub fn prepare_external_constructed_transaction_signing_request(
        &self,
        psbt_base64: &str,
        intent: &ConstructedTransactionIntent,
        options: Option<SignOptions>,
        capabilities: &crate::external_signing::ExternalSignerCapabilitiesV2,
    ) -> Result<
        crate::external_signing::PreparedExternalSigningRequestV2,
        crate::external_signing::PrepareExternalSigningErrorV2,
    > {
        use crate::external_signing::PrepareExternalSigningErrorV2;
        use base64::Engine;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid base64: {error}"),
            })?;
        let psbt = Psbt::deserialize(&psbt_bytes).map_err(|error| {
            PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Invalid PSBT: {error}"),
            }
        })?;
        self.validate_constructed_transaction_psbt(&psbt, intent)
            .map_err(|error| PrepareExternalSigningErrorV2::PreparationFailed {
                message: format!("Security Violation: {error}"),
            })?;
        self.prepare_external_signing_request_with_policy(psbt_base64, options, capabilities, false)
    }

    fn prepare_external_signing_request_with_policy(
        &self,
        psbt_base64: &str,
        options: Option<SignOptions>,
        capabilities: &crate::external_signing::ExternalSignerCapabilitiesV2,
        allow_validated_rune_default_transfer: bool,
    ) -> Result<
        crate::external_signing::PreparedExternalSigningRequestV2,
        crate::external_signing::PrepareExternalSigningErrorV2,
    > {
        use crate::external_signing::{
            check_external_signer_compatibility_v2, derive_external_signing_operation_plan_v1,
            derive_external_signing_requirements_v2, PrepareExternalSigningErrorV2,
            PreparedExternalSigningRequestV2, EXTERNAL_SIGNING_SCHEMA_V2,
        };
        use base64::Engine;

        let selected_options = options.clone();
        let prepared_psbt_base64 = self
            .prepare_external_sign_psbt_with_policy(
                psbt_base64,
                options,
                allow_validated_rune_default_transfer,
            )
            .map_err(|message| PrepareExternalSigningErrorV2::PreparationFailed { message })?;
        let prepared_psbt_base64 = self
            .enrich_psbt_key_origins(&prepared_psbt_base64)
            .map_err(|message| PrepareExternalSigningErrorV2::PreparationFailed { message })?;
        let prepared_bytes = base64::engine::general_purpose::STANDARD
            .decode(&prepared_psbt_base64)
            .map_err(|error| PrepareExternalSigningErrorV2::RequirementsInvalid {
                message: format!("prepared PSBT base64 is invalid: {error}"),
            })?;
        let prepared_psbt = Psbt::deserialize(&prepared_bytes).map_err(|error| {
            PrepareExternalSigningErrorV2::RequirementsInvalid {
                message: format!("prepared PSBT is invalid: {error}"),
            }
        })?;
        // Selection comes from wallet ownership, even when the caller omitted
        // sign_inputs. A foreign input is never a requested device operation.
        let required_input_indices = self
            .selected_signing_inputs(&prepared_psbt, selected_options.as_ref())
            .map_err(|message| PrepareExternalSigningErrorV2::PreparationFailed { message })?;
        let requirements =
            derive_external_signing_requirements_v2(&prepared_psbt, Some(&required_input_indices))
                .map_err(|error| PrepareExternalSigningErrorV2::RequirementsInvalid {
                    message: error.to_string(),
                })?;
        let compatibility = check_external_signer_compatibility_v2(&requirements, capabilities);
        if !compatibility.compatible {
            return Err(PrepareExternalSigningErrorV2::CapabilityRejected {
                requirements,
                compatibility,
            });
        }
        let signing_plan = self
            .external_signing_plan_for_device(&prepared_psbt)
            .map_err(|message| PrepareExternalSigningErrorV2::RequirementsInvalid { message })?;
        let operation_plan = derive_external_signing_operation_plan_v1(
            &prepared_psbt,
            &required_input_indices,
            selected_options
                .as_ref()
                .is_some_and(|options| options.finalize),
            self.network(),
        )
        .map_err(|error| PrepareExternalSigningErrorV2::RequirementsInvalid {
            message: error.to_string(),
        })?;
        let device_signing_passes = crate::external_passes::derive_device_signing_passes(
            &prepared_psbt,
            &operation_plan,
            &signing_plan,
        )
        .map_err(|error| PrepareExternalSigningErrorV2::RequirementsInvalid {
            message: error.to_string(),
        })?;

        Ok(PreparedExternalSigningRequestV2 {
            schema_version: EXTERNAL_SIGNING_SCHEMA_V2,
            prepared_psbt_base64,
            requirements,
            signing_plan,
            operation_plan,
            device_signing_passes,
        })
    }

    fn external_signing_plan_for_device(
        &self,
        prepared_psbt: &Psbt,
    ) -> Result<crate::external_signing::ExternalSigningPlanV2, String> {
        let mut signing_plan =
            crate::external_signing::derive_external_signing_plan_v2(prepared_psbt, self.network())
                .map_err(|error| error.to_string())?;
        // Public PSBT origins do not prove change ownership. Preserve those
        // records in the canonical PSBT, but never turn a foreign output into
        // path-based device change merely because it carries an origin hint.
        for output in &mut signing_plan.outputs {
            let script = prepared_psbt.unsigned_tx.output[output.index]
                .script_pubkey
                .clone();
            if !std::iter::once(&self.vault_wallet)
                .chain(self.payment_wallet.iter())
                .any(|wallet| wallet.derivation_of_spk(script.clone()).is_some())
            {
                output.derivation = None;
            }
        }
        Ok(signing_plan)
    }

    /// Fill the derivation metadata an external signer (e.g. a Ledger) needs on
    /// every wallet-owned input:
    /// - taproot inputs gain `tap_internal_key` + `tap_key_origins`,
    /// - segwit-v0 inputs gain `bip32_derivation` **and** `non_witness_utxo`
    ///   (the Ledger Bitcoin app refuses to sign a segwit-v0 input that carries
    ///   only `witness_utxo` — a fee-attack defense).
    ///
    /// `witness_utxo` is backfilled from owned UTXOs first so the script can be
    /// resolved. Inputs whose script the wallet does not own are left untouched.
    /// Idempotent: a PSBT already built by BDK (whose descriptors carry the key
    /// origins) is unchanged. Needed because the hand-rolled planners
    /// (`plan_consolidate_tx`, `plan_salvage_tx`, `create_rune_transfer`) attach
    /// only `witness_utxo`.
    pub fn enrich_psbt_key_origins(&self, psbt_base64: &str) -> Result<String, String> {
        use base64::Engine;
        use bdk_wallet::miniscript::psbt::PsbtExt;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(psbt_base64)
            .map_err(|e| format!("Invalid base64: {e}"))?;
        let mut psbt = Psbt::deserialize(&psbt_bytes).map_err(|e| format!("Invalid PSBT: {e}"))?;

        // Backfill witness_utxo from owned UTXOs so the spk resolves (mirrors
        // prepare_external_sign_psbt's known-utxo pass).
        let mut known_utxos = std::collections::HashMap::new();
        let collect_utxos =
            |w: &Wallet, map: &mut std::collections::HashMap<bitcoin::OutPoint, bitcoin::TxOut>| {
                for utxo in self.current_unspent(w) {
                    map.insert(utxo.outpoint, utxo.txout);
                }
            };
        collect_utxos(&self.vault_wallet, &mut known_utxos);
        if let Some(w) = &self.payment_wallet {
            collect_utxos(w, &mut known_utxos);
        }

        let input_count = psbt.unsigned_tx.input.len();
        for i in 0..input_count {
            let outpoint = psbt.unsigned_tx.input[i].previous_output;
            if psbt.inputs[i].witness_utxo.is_none() && psbt.inputs[i].non_witness_utxo.is_none() {
                if let Some(txout) = known_utxos.get(&outpoint) {
                    psbt.inputs[i].witness_utxo = Some(txout.clone());
                }
            }

            // Resolve this input's script_pubkey.
            let Some(spk) = psbt.inputs[i]
                .witness_utxo
                .as_ref()
                .map(|txout| txout.script_pubkey.clone())
                .or_else(|| {
                    psbt.inputs[i]
                        .non_witness_utxo
                        .as_ref()
                        .and_then(|tx| tx.output.get(outpoint.vout as usize))
                        .map(|txout| txout.script_pubkey.clone())
                })
            else {
                continue; // foreign / unresolvable input
            };

            // Find the owning wallet (vault first, then payment) and its
            // definite descriptor for this spk, then let miniscript populate the
            // key-origin / internal-key metadata (checked: it re-derives the spk).
            for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.as_ref()) {
                let Some((keychain, child)) = wallet.derivation_of_spk(spk.clone()) else {
                    continue;
                };
                let descriptor = wallet.public_descriptor(keychain);
                let derived = descriptor
                    .at_derivation_index(child)
                    .map_err(|e| format!("Derivation index error: {e}"))?;
                let is_taproot = matches!(
                    derived.desc_type(),
                    bdk_wallet::miniscript::descriptor::DescriptorType::Tr
                );
                psbt.update_input_with_descriptor(i, &derived)
                    .map_err(|e| format!("Failed to enrich input {i}: {e}"))?;

                // Non-taproot inputs additionally need the full previous tx.
                if !is_taproot {
                    if let Some(wallet_tx) = wallet.get_tx(outpoint.txid) {
                        psbt.inputs[i].non_witness_utxo =
                            Some(wallet_tx.tx_node.tx.as_ref().clone());
                    }
                }
                break;
            }
        }

        // Change recognition is part of the device safety model. Enrich every
        // wallet-owned output with the exact derivation so non-PSBT transports
        // can send a path instead of presenting change as an external payment.
        let output_count = psbt.unsigned_tx.output.len();
        for i in 0..output_count {
            let spk = psbt.unsigned_tx.output[i].script_pubkey.clone();
            for wallet in std::iter::once(&self.vault_wallet).chain(self.payment_wallet.as_ref()) {
                let Some((keychain, child)) = wallet.derivation_of_spk(spk.clone()) else {
                    continue;
                };
                let descriptor = wallet.public_descriptor(keychain);
                let derived = descriptor
                    .at_derivation_index(child)
                    .map_err(|e| format!("Derivation index error: {e}"))?;
                psbt.update_output_with_descriptor(i, &derived)
                    .map_err(|e| format!("Failed to enrich output {i}: {e}"))?;
                break;
            }
        }

        Ok(base64::engine::general_purpose::STANDARD.encode(psbt.serialize()))
    }

    /// Merge the finalized scripts/witnesses from a signer-returned raw
    /// transaction into the exact prepared PSBT.
    ///
    /// Some hardware APIs (notably Trezor Connect) return a signed transaction
    /// rather than a signed PSBT. Every unsigned field is compared before any
    /// witness data is accepted; the normal external-PSBT verifier still runs
    /// afterwards and enforces the requested signing scope.
    pub fn apply_external_signed_transaction(
        &self,
        prepared_psbt_base64: &str,
        signed_transaction_hex: &str,
    ) -> Result<String, String> {
        use base64::Engine;
        use bitcoin::consensus::deserialize;

        let psbt_bytes = base64::engine::general_purpose::STANDARD
            .decode(prepared_psbt_base64)
            .map_err(|e| format!("Invalid prepared PSBT base64: {e}"))?;
        let mut psbt =
            Psbt::deserialize(&psbt_bytes).map_err(|e| format!("Invalid prepared PSBT: {e}"))?;
        let signed_bytes = hex::decode(signed_transaction_hex)
            .map_err(|e| format!("Invalid signed transaction hex: {e}"))?;
        let signed_tx: bitcoin::Transaction =
            deserialize(&signed_bytes).map_err(|e| format!("Invalid signed transaction: {e}"))?;
        let unsigned_tx = &psbt.unsigned_tx;

        if signed_tx.version != unsigned_tx.version
            || signed_tx.lock_time != unsigned_tx.lock_time
            || signed_tx.input.len() != unsigned_tx.input.len()
            || signed_tx.output != unsigned_tx.output
        {
            return Err("Security Violation: Device returned a modified transaction.".to_string());
        }

        for (index, (signed_input, unsigned_input)) in signed_tx
            .input
            .iter()
            .zip(unsigned_tx.input.iter())
            .enumerate()
        {
            if signed_input.previous_output != unsigned_input.previous_output
                || signed_input.sequence != unsigned_input.sequence
            {
                return Err(format!(
                    "Security Violation: Device modified input #{index}."
                ));
            }
            if signed_input.script_sig.is_empty() && signed_input.witness.is_empty() {
                continue;
            }
            if !signed_input.script_sig.is_empty() {
                psbt.inputs[index].final_script_sig = Some(signed_input.script_sig.clone());
            }
            if !signed_input.witness.is_empty() {
                psbt.inputs[index].final_script_witness = Some(signed_input.witness.clone());
            }
        }

        Ok(base64::engine::general_purpose::STANDARD.encode(psbt.serialize()))
    }

    /// Verify independent SDK-scoped passes against the original canonical
    /// PSBT, then merge only their exact selected signatures. No partial result
    /// is returned if any pass, metadata or cryptographic check fails.
    pub fn verify_external_signing_passes(
        &self,
        canonical_psbt_base64: &str,
        signed_passes: &[String],
        required_input_indices: Option<&[usize]>,
        finalize: bool,
    ) -> Result<String, String> {
        use crate::external_passes::{
            derive_device_signing_passes, validate_device_return_metadata,
        };
        use crate::external_signing::derive_external_signing_operation_plan_v1;
        use base64::{engine::general_purpose::STANDARD, Engine};
        let decode = |encoded: &str| -> Result<Psbt, String> {
            if encoded.len() > 4 * (4usize * 1024 * 1024).div_ceil(3) {
                return Err("Device PSBT exceeds the resource limit".into());
            }
            let bytes = STANDARD
                .decode(encoded)
                .map_err(|_| "Invalid device PSBT base64")?;
            Psbt::deserialize(&bytes).map_err(|_| "Invalid device PSBT".into())
        };
        if signed_passes.is_empty() || signed_passes.len() > 8 {
            return Err("Security Violation: Invalid device signing pass count".into());
        }
        let original = decode(canonical_psbt_base64)?;
        let selected = self.selected_signing_inputs(
            &original,
            Some(&SignOptions {
                sign_inputs: required_input_indices.map(<[usize]>::to_vec),
                ..Default::default()
            }),
        )?;
        let operations = derive_external_signing_operation_plan_v1(
            &original,
            &selected,
            finalize,
            self.network(),
        )
        .map_err(|error| error.to_string())?;
        let signing = self.external_signing_plan_for_device(&original)?;
        let passes = derive_device_signing_passes(&original, &operations, &signing)
            .map_err(|error| error.to_string())?;
        if passes.len() != signed_passes.len() {
            return Err("Security Violation: Device signing pass coverage changed".into());
        }
        let mut merged = original.clone();
        for (pass, returned) in passes.iter().zip(signed_passes) {
            let before = decode(&pass.psbt_base64)?;
            if returned.len() > 4 * (4usize * 1024 * 1024).div_ceil(3) {
                return Err("Device PSBT exceeds the resource limit".into());
            }
            let bytes = STANDARD
                .decode(returned)
                .map_err(|_| "Invalid device PSBT base64")?;
            let after = crate::device_psbt_v2::decode_return(&bytes, &before)?;
            validate_device_return_metadata(&before, &after, &pass.input_indices)?;
            let normalized = STANDARD.encode(after.serialize());
            let checked = self.verify_external_signed_psbt(
                &pass.psbt_base64,
                &normalized,
                Some(&pass.input_indices),
                false,
            )?;
            let checked = decode(&checked)?;
            for &index in &pass.input_indices {
                let target = &mut merged.inputs[index];
                let verified = &checked.inputs[index];
                target.partial_sigs.clone_from(&verified.partial_sigs);
                target.tap_key_sig = verified.tap_key_sig;
                target.tap_script_sigs.clone_from(&verified.tap_script_sigs);
                target
                    .final_script_sig
                    .clone_from(&verified.final_script_sig);
                target
                    .final_script_witness
                    .clone_from(&verified.final_script_witness);
            }
        }
        let merged = STANDARD.encode(merged.serialize());
        let verified = self.verify_external_signed_psbt(
            canonical_psbt_base64,
            &merged,
            Some(&selected),
            finalize,
        )?;
        if finalize {
            return Ok(verified);
        }
        // This route uses separate SDK copies: selected origins in the
        // canonical result no longer need the legacy multi-pass cleanup.
        let mut result = decode(&verified)?;
        for &index in &selected {
            result.inputs[index]
                .bip32_derivation
                .clone_from(&original.inputs[index].bip32_derivation);
            result.inputs[index]
                .tap_key_origins
                .clone_from(&original.inputs[index].tap_key_origins);
        }
        Ok(STANDARD.encode(result.serialize()))
    }

    /// Verify a PSBT that was signed externally (e.g. by a hardware wallet).
    ///
    /// Ensures unsigned transaction bytes are unchanged and only expected inputs
    /// gained signatures, then optionally finalizes and returns base64.
    pub fn verify_external_signed_psbt(
        &self,
        original_psbt_base64: &str,
        signed_psbt_base64: &str,
        required_input_indices: Option<&[usize]>,
        finalize: bool,
    ) -> Result<String, String> {
        use base64::Engine;
        use bitcoin::consensus::Encodable;

        let decode = |b64: &str, label: &str| -> Result<Psbt, String> {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| format!("Invalid base64 in {label}: {e}"))?;
            Psbt::deserialize(&bytes).map_err(|e| format!("Invalid PSBT in {label}: {e}"))
        };

        let original = decode(original_psbt_base64, "original")?;
        let mut signed = decode(signed_psbt_base64, "signed")?;

        let mut orig_tx_bytes = Vec::new();
        original
            .unsigned_tx
            .consensus_encode(&mut orig_tx_bytes)
            .map_err(|e| format!("Failed to encode original tx: {e}"))?;

        let mut signed_tx_bytes = Vec::new();
        signed
            .unsigned_tx
            .consensus_encode(&mut signed_tx_bytes)
            .map_err(|e| format!("Failed to encode signed tx: {e}"))?;

        if orig_tx_bytes != signed_tx_bytes {
            return Err(
                "Security Violation: Device returned a PSBT with a modified transaction. \
                 The unsigned_tx bytes do not match the original."
                    .to_string(),
            );
        }

        let check_indices = match required_input_indices {
            Some(indices) => indices.to_vec(),
            None => self.selected_signing_inputs(&original, None)?,
        };
        let selected: std::collections::HashSet<_> = check_indices.iter().copied().collect();
        if selected.len() != check_indices.len() {
            return Err("Security Violation: Duplicate required input index".into());
        }
        for (index, (before, after)) in original.inputs.iter().zip(&signed.inputs).enumerate() {
            if !selected.contains(&index) && before != after {
                return Err(format!("Security Violation: Input #{index} received an unauthorized signature or metadata change (not in required_input_indices)"));
            }
            if before
                .tap_key_sig
                .is_some_and(|signature| after.tap_key_sig != Some(signature))
                || before
                    .partial_sigs
                    .iter()
                    .any(|(key, signature)| after.partial_sigs.get(key) != Some(signature))
                || before
                    .tap_script_sigs
                    .iter()
                    .any(|(key, signature)| after.tap_script_sigs.get(key) != Some(signature))
                || before
                    .final_script_sig
                    .as_ref()
                    .is_some_and(|script| after.final_script_sig.as_ref() != Some(script))
                || before
                    .final_script_witness
                    .as_ref()
                    .is_some_and(|witness| after.final_script_witness.as_ref() != Some(witness))
            {
                return Err(
                    "Security Violation: Existing signature or witness was removed or changed"
                        .into(),
                );
            }
        }
        if check_indices.is_empty() {
            return Err("Security Violation: No wallet signing operations selected".into());
        }

        // Verify signatures against the caller-approved PSBT metadata, never metadata
        // returned by the untrusted device. A signer may add signatures/final witnesses,
        // but it cannot redefine prevout values or scripts to make a bogus signature pass.
        let mut verification_psbt = original.clone();
        for (verification_input, signed_input) in verification_psbt
            .inputs
            .iter_mut()
            .zip(signed.inputs.iter())
        {
            verification_input.tap_key_sig = signed_input.tap_key_sig;
            verification_input
                .tap_script_sigs
                .clone_from(&signed_input.tap_script_sigs);
            verification_input
                .partial_sigs
                .clone_from(&signed_input.partial_sigs);
            verification_input
                .final_script_witness
                .clone_from(&signed_input.final_script_witness);
            verification_input
                .final_script_sig
                .clone_from(&signed_input.final_script_sig);
        }

        for &idx in &check_indices {
            if idx >= signed.inputs.len() {
                return Err(format!(
                    "Security Violation: required input index {idx} is out of bounds"
                ));
            }

            let input = &signed.inputs[idx];
            let has_signature = input.tap_key_sig.is_some()
                || !input.tap_script_sigs.is_empty()
                || !input.partial_sigs.is_empty()
                || input.final_script_witness.is_some()
                || input.final_script_sig.is_some();

            if !has_signature {
                return Err(format!(
                    "Security Violation: Required input #{idx} was not signed by the device"
                ));
            }

            verify_external_input_signatures(&verification_psbt, idx)?;
        }

        // Return approved metadata, with only the selected signature fields
        // copied from the device. Foreign records and output metadata survive
        // byte-for-byte; a signer cannot redefine the transaction's facts.
        signed = verification_psbt;
        if finalize {
            self.finalize_selected_inputs(&mut signed, &check_indices)?;
        } else {
            // Retain the established selected-input hardware multi-pass cleanup.
            for &index in &check_indices {
                signed.inputs[index].bip32_derivation.clear();
                signed.inputs[index].tap_key_origins.clear();
            }
        }

        let verified_bytes = signed.serialize();
        Ok(base64::engine::general_purpose::STANDARD.encode(&verified_bytes))
    }
}
