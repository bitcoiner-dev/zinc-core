//! Explicit carrier-disposal authority for an owned BTC return. This does not
//! claim inscription preservation or an exclusive return payment across future
//! ANYONECANPAY completions. Compatible authorizations can share one output.
use super::{
    conditional, PreparedSaleEntry, ResolvedSaleKey, SaleActionSemanticsV1, SaleEntryReviewV1,
    SaleScriptOperationV1,
};
use crate::builder::ZincWallet;
use crate::ordinals::shield::{
    analyze_psbt_with_context, KnownRareSats, KnownRunes, ShieldContext, WarningLevel,
};
use crate::psbt_batch::{PsbtBatchRequestV1, PsbtSigningEntryV1};
use crate::review_facts::{FindingCode, ReviewFindingV1};
use crate::sale_script::SaleLeaf;
use bitcoin::{Psbt, ScriptBuf, Txid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConditionalRecoveryV1 {
    pub source_outpoint: String,
    pub carrier_sats: u64,
    pub assets: Vec<conditional::AuthorizedInscriptionV1>,
    pub return_address: String,
    pub return_sats: u64,
    pub carrier_disposal_authorized: bool,
    pub inscription_return: String,
    pub payment_reuse: String,
    pub future_miner_fee: String,
    pub signature_expiry: String,
}
#[derive(Clone)]
pub(crate) struct PreparedRecovery {
    pub key: ResolvedSaleKey,
    pub merkle_root: Option<bitcoin::TapNodeHash>,
    pub sighash: bitcoin::TapSighashType,
}
pub(super) fn requested(entry: &PsbtSigningEntryV1) -> bool {
    entry
        .sale
        .as_ref()
        .is_some_and(|sale| sale.action == "recover-piece")
        && entry.options.sighash == Some(0x81)
}
impl ZincWallet {
    pub(super) fn prepare_return_authorization(
        &self,
        entry: &PsbtSigningEntryV1,
        psbt: &Psbt,
        request: &PsbtBatchRequestV1,
        originals: &[Psbt],
    ) -> Result<PreparedRecovery, String> {
        let sale = entry.sale.as_ref().ok_or("recovery.invalid_shape")?;
        if !requested(entry)
            || entry.options.finalize
            || entry.options.sign_inputs.as_deref() != Some(&[0])
            || entry.options.signing_addresses.is_some()
            || entry.operations.is_some()
            || sale.script_operations.is_some()
            || sale.offer.is_some()
            || sale.payout.is_some()
            || sale.package.is_none()
            || sale.parent_entry_id.is_some()
            || sale.miner_fee_sats != 0
            || sale.max_cardinal_contribution_sats != 0
            || psbt.inputs.len() != 1
            || psbt.outputs.len() != 1
            || psbt.unsigned_tx.lock_time != bitcoin::absolute::LockTime::ZERO
            || psbt
                .unsigned_tx
                .input
                .first()
                .is_some_and(|i| i.sequence.0 < 0xffff_fffd)
        {
            return Err("recovery.invalid_shape".into());
        }
        let input = &psbt.inputs[0];
        if input
            .sighash_type
            .map(bitcoin::psbt::PsbtSighashType::to_u32)
            != Some(0x81)
            || input.tap_key_sig.is_some()
            || !input.tap_script_sigs.is_empty()
            || !input.partial_sigs.is_empty()
            || input.final_script_sig.is_some()
            || input.final_script_witness.is_some()
            || !input.tap_scripts.is_empty()
            || !input.tap_key_origins.is_empty()
            || !input.bip32_derivation.is_empty()
            || input.redeem_script.is_some()
            || input.witness_script.is_some()
        {
            return Err("recovery.conflicting_input".into());
        }
        let internal = input.tap_internal_key.ok_or("recovery.missing_key")?;
        let root = input.tap_merkle_root.ok_or("recovery.missing_tree")?;
        let prevout = psbt.spend_utxo(0).map_err(|_| "recovery.missing_prevout")?;
        let expected = ScriptBuf::new_p2tr(
            &bitcoin::secp256k1::Secp256k1::verification_only(),
            internal,
            Some(root),
        );
        if prevout.script_pubkey != expected
            || prevout.value.to_sat() == 0
            || psbt.unsigned_tx.output[0].value != prevout.value
            || !self
                .vault_wallet
                .is_mine(psbt.unsigned_tx.output[0].script_pubkey.clone())
        {
            return Err("recovery.invalid_return".into());
        }
        let source = psbt.unsigned_tx.input[0].previous_output;
        // Require a disclosed sale sibling for this exact carrier. Its complete
        // tree is authenticated below; a caller-provided merkle root is not proof.
        let siblings: Vec<_> = request
            .entries
            .iter()
            .zip(originals)
            .filter(|(other, tx)| {
                other.id != entry.id
                    && other
                        .sale
                        .as_ref()
                        .is_some_and(|s| s.action == "authorize-sale")
                    && tx.inputs.len() == 1
                    && tx.unsigned_tx.input[0].previous_output == source
            })
            .collect();
        if siblings.len() != 1 {
            return Err("recovery.missing_sale_sibling".into());
        }
        let (sibling, sibling_psbt) = siblings[0];
        let graph = sale.package.as_ref().ok_or("recovery.invalid_shape")?;
        let sibling_sale = sibling
            .sale
            .as_ref()
            .ok_or("recovery.missing_sale_sibling")?;
        if graph.parents.len() != 1
            || graph.alternatives != [sibling.id.clone()]
            || sibling_sale
                .package
                .as_ref()
                .is_none_or(|p| p.parents != graph.parents || p.alternatives != [entry.id.clone()])
            || sale.inscription_ids.iter().collect::<BTreeSet<_>>()
                != sibling_sale.inscription_ids.iter().collect()
            || !request.entries.iter().zip(originals).any(|(parent, tx)| {
                parent.id == graph.parents[0]
                    && parent
                        .sale
                        .as_ref()
                        .is_some_and(|s| s.action == "move-into-sale-script")
                    && tx.unsigned_tx.compute_txid() == source.txid
                    && tx.unsigned_tx.output.get(source.vout as usize) == Some(prevout)
            })
        {
            return Err("recovery.invalid_package".into());
        }
        let mut proof = psbt.clone();
        proof.inputs[0].tap_scripts = sibling_psbt.inputs[0].tap_scripts.clone();
        self.verify_conditional_sale_control(&proof, 0)?;
        let leaves = SaleLeaf::complete_tree(&proof, 0)?;
        if leaves
            .iter()
            .any(|leaf| leaf.control.internal_key != internal)
        {
            return Err("recovery.invalid_tree".into());
        }
        let mut keys = Vec::new();
        for form in ["raw", "bip86"] {
            if let Ok(key) = self.resolve_sale_key(
                &proof,
                &SaleScriptOperationV1 {
                    input_index: 0,
                    public_key: internal.to_string(),
                    leaf_hash: leaves[0].hash.to_string(),
                    key_form: form.into(),
                    sighash: 0x81,
                    derivation_path: None,
                },
            ) {
                keys.push(key);
            }
        }
        if keys.len() != 1 {
            return Err("recovery.key_not_owned".into());
        }
        Ok(PreparedRecovery {
            key: keys.remove(0),
            merkle_root: Some(root),
            sighash: bitcoin::TapSighashType::AllPlusAnyoneCanPay,
        })
    }
    pub(super) fn review_return_authorization(
        &self,
        entry: &PsbtSigningEntryV1,
        prepared: &PreparedSaleEntry,
        known: &HashMap<(Txid, u32), Vec<(String, u64)>>,
        request: &PsbtBatchRequestV1,
        position: usize,
        graph: &crate::sale_package::PackageGraph,
    ) -> Result<SaleEntryReviewV1, String> {
        let psbt = &prepared.psbt;
        let sale = entry.sale.as_ref().ok_or("recovery.invalid_shape")?;
        let source = psbt.unsigned_tx.input[0].previous_output;
        let value = psbt
            .spend_utxo(0)
            .map_err(|_| "recovery.missing_prevout")?
            .value
            .to_sat();
        let assets = known
            .get(&(source.txid, source.vout))
            .ok_or("recovery.asset_set_mismatch")?;
        if prepared.recovery.is_none()
            || assets.is_empty()
            || assets.iter().map(|(id, _)| id).collect::<BTreeSet<_>>()
                != sale.inscription_ids.iter().collect()
            || assets.len() != sale.inscription_ids.len()
            || assets.iter().any(|(_, offset)| *offset >= value)
            || graph.parents[position].len() != 1
            || graph.alternatives[position].len() != 1
        {
            return Err("recovery.asset_set_mismatch".into());
        }
        let address = bitcoin::Address::from_script(
            &psbt.unsigned_tx.output[0].script_pubkey,
            self.network(),
        )
        .map_err(|_| "recovery.invalid_return")?
        .to_string();
        let mut analysis = analyze_psbt_with_context(
            psbt,
            &ShieldContext {
                known_inscriptions: known,
                known_runes: &KnownRunes::new(),
                known_rare_sats: &KnownRareSats::new(),
                input_scope: None,
                network: self.network(),
                mint_terms: &HashMap::new(),
                assets_verified: true,
            },
        )
        .map_err(|_| "recovery.analysis_failed")?;
        self.apply_wallet_context_to_analysis(&mut analysis);
        analysis.inputs[0].is_mine = true;
        analysis.warning_level = WarningLevel::Warn;
        analysis.sat_flow_reliable = false;
        analysis.inscription_destinations.clear();
        analysis.inscriptions_burned.clear();
        analysis.new_inscriptions.clear();
        for output in &mut analysis.outputs {
            output.inscriptions.clear();
        }
        analysis.fee_sats = 0;
        analysis.fee_rate_sat_vb = None;
        analysis.warnings.clear();
        analysis.findings = vec![ReviewFindingV1::new(
            FindingCode::AnyoneCanPay,
            WarningLevel::Warn,
            Some(0),
        )];
        crate::review_facts::apply_encoding_findings(&mut analysis, &entry.psbt)?;
        Ok(SaleEntryReviewV1 {
            id: entry.id.clone(),
            analysis,
            action: SaleActionSemanticsV1 {
                conditional_sale: None,
                conditional_recovery: Some(ConditionalRecoveryV1 {
                    source_outpoint: source.to_string(),
                    carrier_sats: value,
                    assets: assets
                        .iter()
                        .map(|(id, offset)| conditional::AuthorizedInscriptionV1 {
                            id: id.clone(),
                            source_offset: *offset,
                        })
                        .collect(),
                    return_address: address.clone(),
                    return_sats: value,
                    carrier_disposal_authorized: true,
                    inscription_return: "not-guaranteed".into(),
                    payment_reuse: "possible-across-authorizations".into(),
                    future_miner_fee: "determined-at-completion".into(),
                    signature_expiry: "until-outpoint-spent".into(),
                }),
                version: 1,
                action: sale.action.clone(),
                evidence_status: "verified-current-sources".into(),
                unsigned_txid: psbt.unsigned_tx.compute_txid().to_string(),
                inscriptions: vec![],
                payout_address: Some(address),
                payout_sats: value,
                miner_fee_sats: 0,
                cardinal_contribution_sats: 0,
                max_cardinal_contribution_sats: 0,
                commitment_scope: "named-carrier-disposal-for-owned-return".into(),
                outcome: "authorization-requested".into(),
                parent_entry_id: None,
                mutually_exclusive_with: sale.package.as_ref().unwrap().alternatives.clone(),
                script_conditions: vec![],
                package: graph.facts(request, position),
                offer: None,
            },
        })
    }
}
