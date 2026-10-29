//! Named-carrier disposal for a committed owned payment. This is deliberately
//! separate from exact-transaction sale and recovery authority.
use super::{PreparedSaleEntry, SaleActionSemanticsV1, SaleEntryReviewV1, SaleScriptOperationV1};
use crate::builder::ZincWallet;
use crate::ordinals::shield::{
    analyze_psbt_with_context, KnownRareSats, KnownRunes, ShieldContext, WarningLevel,
};
use crate::psbt_batch::{PsbtBatchRequestV1, PsbtSigningEntryV1};
use crate::review_facts::{FindingCode, ReviewFindingV1};
use crate::sale_script::SaleLeaf;
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::{Psbt, TapSighashType, Txid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizedInscriptionV1 {
    pub id: String,
    pub source_offset: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConditionalSaleV1 {
    pub source_outpoint: String,
    pub carrier_sats: u64,
    pub assets: Vec<AuthorizedInscriptionV1>,
    pub minimum_payout_sats: u64,
    pub minimum_proceeds_sats: u64,
    pub payout_address: String,
    pub carrier_disposal_authorized: bool,
    pub future_destination: String,
    pub future_miner_fee: String,
    pub signature_expiry: String,
}
impl ZincWallet {
    /// Every disclosed script branch still requires a wallet key, and the
    /// internal key is wallet-controlled. A foreign co-signer is not trusted
    /// with a bypass branch. Opaque siblings and optional wallet keys refuse.
    pub(super) fn verify_conditional_sale_control(
        &self,
        psbt: &Psbt,
        index: usize,
    ) -> Result<(), String> {
        let leaves = SaleLeaf::complete_tree(psbt, index)?;
        let mut proof = psbt.clone();
        proof.inputs[index].tap_key_origins.clear();
        let owns = |key: XOnlyPublicKey, leaf: &SaleLeaf| {
            ["raw", "bip86"].into_iter().any(|form| {
                self.resolve_sale_key(
                    &proof,
                    &SaleScriptOperationV1 {
                        input_index: index,
                        public_key: key.to_string(),
                        leaf_hash: leaf.hash.to_string(),
                        key_form: form.into(),
                        sighash: 0,
                        derivation_path: None,
                    },
                )
                .is_ok()
            })
        };
        if leaves.is_empty() || !owns(leaves[0].control.internal_key, &leaves[0]) {
            return Err("sale.unverified_parent_control".into());
        }
        for leaf in &leaves {
            if !leaf.mandatory_keys()?.iter().any(|key| owns(*key, leaf)) {
                return Err("sale.unverified_parent_control".into());
            }
        }
        Ok(())
    }

    pub(super) fn review_conditional_sale(
        &self,
        entry: &PsbtSigningEntryV1,
        prepared: &PreparedSaleEntry,
        known: &HashMap<(Txid, u32), Vec<(String, u64)>>,
        request: &PsbtBatchRequestV1,
        position: usize,
        graph: &crate::sale_package::PackageGraph,
    ) -> Result<SaleEntryReviewV1, String> {
        let sale = entry.sale.as_ref().ok_or("sale.invalid_declaration")?;
        let psbt = &prepared.psbt;
        // One carrier per authorization. Multiple/co-located inscriptions are
        // supported; multiple carriers use independently checked batch entries.
        if sale.action != "authorize-sale"
            || psbt.inputs.len() != 1
            || psbt.outputs.len() != 1
            || entry.options.finalize
            || entry.options.sighash.is_some()
            || entry.options.sign_inputs.as_deref() != Some(&[0])
            || !prepared.standard_indices.is_empty()
            || prepared.scripts.len() != 1
            || prepared.scripts[0].input_index != 0
            || prepared.scripts[0].operations.len() != 1
            || prepared.scripts[0].operations[0].1 != TapSighashType::SinglePlusAnyoneCanPay
            || sale.miner_fee_sats != 0
            || sale.max_cardinal_contribution_sats != 0
        {
            return Err("sale.unsupported_conditional_shape".into());
        }
        self.verify_conditional_sale_control(psbt, 0)?;
        let input = &psbt.inputs[0];
        if input.tap_key_sig.is_some()
            || input.final_script_sig.is_some()
            || input.final_script_witness.is_some()
            || !input.partial_sigs.is_empty()
            || !input.tap_script_sigs.is_empty()
        {
            return Err("sale.preexisting_authorization".into());
        }
        let source = psbt.unsigned_tx.input[0].previous_output;
        let carrier = psbt
            .spend_utxo(0)
            .map_err(|_| "sale.missing_prevout")?
            .value
            .to_sat();
        let assets = known
            .get(&(source.txid, source.vout))
            .ok_or("sale.asset_set_mismatch")?;
        let ids: BTreeSet<_> = assets.iter().map(|(id, _)| id.clone()).collect();
        if ids.is_empty()
            || ids.len() != assets.len()
            || ids != sale.inscription_ids.iter().cloned().collect()
            || assets.iter().any(|(_, offset)| *offset >= carrier)
        {
            return Err("sale.asset_set_mismatch".into());
        }
        let payout = sale.payout.as_ref().ok_or("sale.invalid_payout")?;
        let output = &psbt.unsigned_tx.output[0];
        if payout.output_index != 0
            || output.value.to_sat() != payout.amount_sats
            || !self.owns_output_script(&output.script_pubkey)
            || payout.amount_sats <= carrier
        {
            return Err("sale.invalid_conditional_payout".into());
        }
        let address = bitcoin::Address::from_script(&output.script_pubkey, self.network())
            .map_err(|_| "sale.invalid_payout")?
            .to_string();
        let conditional = ConditionalSaleV1 {
            source_outpoint: source.to_string(),
            carrier_sats: carrier,
            assets: assets
                .iter()
                .map(|(id, source_offset)| AuthorizedInscriptionV1 {
                    id: id.clone(),
                    source_offset: *source_offset,
                })
                .collect(),
            minimum_payout_sats: payout.amount_sats,
            minimum_proceeds_sats: payout.amount_sats - carrier,
            payout_address: address.clone(),
            carrier_disposal_authorized: true,
            future_destination: "not-committed".into(),
            future_miner_fee: "determined-at-completion".into(),
            signature_expiry: "until-outpoint-spent".into(),
        };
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
        .map_err(|_| "sale.analysis_failed")?;
        self.apply_wallet_context_to_analysis(&mut analysis);
        // This is an authorization, not a fully funded transaction. Source
        // classification is proven; future sat destinations/fees are not.
        analysis.warning_level = WarningLevel::Warn;
        analysis.sat_flow_reliable = false;
        analysis.fee_sats = 0;
        analysis.fee_rate_sat_vb = None;
        analysis.inscriptions_burned.clear();
        analysis.inscription_destinations.clear();
        analysis.new_inscriptions.clear();
        analysis.inputs[0].is_mine = true;
        for output in &mut analysis.outputs {
            output.inscriptions.clear();
        }
        analysis.warnings.clear();
        analysis.findings = vec![
            ReviewFindingV1::new(FindingCode::AnyoneCanPay, WarningLevel::Warn, Some(0)),
            ReviewFindingV1::new(FindingCode::SighashSingle, WarningLevel::Warn, Some(0)),
        ];
        crate::review_facts::apply_encoding_findings(&mut analysis, &entry.psbt)?;
        let alternatives = sale.package.as_ref().map_or_else(
            || {
                if sale.parent_entry_id.is_some() {
                    request
                        .entries
                        .iter()
                        .filter(|other| {
                            other.id != entry.id
                                && other
                                    .sale
                                    .as_ref()
                                    .is_some_and(|s| s.parent_entry_id == sale.parent_entry_id)
                        })
                        .map(|e| e.id.clone())
                        .collect()
                } else {
                    vec![]
                }
            },
            |p| p.alternatives.clone(),
        );
        Ok(SaleEntryReviewV1 {
            id: entry.id.clone(),
            analysis,
            action: SaleActionSemanticsV1 {
                conditional_sale: Some(conditional),
                conditional_recovery: None,
                version: 1,
                action: sale.action.clone(),
                evidence_status: "verified-current-sources".into(),
                unsigned_txid: psbt.unsigned_tx.compute_txid().to_string(),
                inscriptions: vec![],
                payout_address: Some(address),
                payout_sats: payout.amount_sats,
                miner_fee_sats: 0,
                cardinal_contribution_sats: 0,
                max_cardinal_contribution_sats: 0,
                commitment_scope: "named-carrier-disposal-for-committed-payment".into(),
                outcome: "authorization-requested".into(),
                parent_entry_id: sale.parent_entry_id.clone(),
                mutually_exclusive_with: alternatives,
                script_conditions: vec![],
                package: sale
                    .package
                    .as_ref()
                    .map(|_| crate::sale_package::PackageFactsV1 {
                        entry_id: entry.id.clone(),
                        parents: graph.parents[position]
                            .iter()
                            .map(|i| request.entries[*i].id.clone())
                            .collect(),
                        alternatives: graph.alternatives[position]
                            .iter()
                            .map(|i| request.entries[*i].id.clone())
                            .collect(),
                        depth: graph.depths[position],
                        relay_status: "not-established-by-signatures".into(),
                    }),
                offer: None,
            },
        })
    }
}
