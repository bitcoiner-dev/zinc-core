//! Sealed purchase review from configured chain/indexer observations. Site
//! captions, images and role labels are never evidence of asset identity.
#[cfg(feature = "network")]
use crate::builder::configured_esplora_client;
use crate::builder::{wasm_now_secs, ZincWallet};
use crate::ordinals::shield::{
    analyze_psbt_with_context, AnalysisResult, KnownRareSats, KnownRunes, ShieldContext,
};
use crate::ordinals::types::ResolvedAssets;
use crate::psbt_batch::{PsbtBatchRequestV1, PsbtSigningEntryV1};
use crate::review_authority::{review_evidence_is_fresh, ReviewAuthority};
use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{OutPoint, Psbt, Transaction, Txid};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(super) const MAX_GENERIC_PARENT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PurchaseDeclarationV1 {
    pub inscription_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_id: Option<String>,
}
impl PurchaseDeclarationV1 {
    pub fn validate(&self) -> Result<(), String> {
        let ids: BTreeSet<_> = self.inscription_ids.iter().collect();
        if ids.is_empty()
            || ids.len() != self.inscription_ids.len()
            || ids.len() > 128
            || self.review_id.as_ref().is_some_and(|id| {
                id.len() != 64
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
        {
            return Err("purchase.invalid_declaration".into());
        }
        for id in &self.inscription_ids {
            let Some((txid, index)) = id.split_once('i') else {
                return Err("purchase.invalid_declaration".into());
            };
            if txid.len() != 64
                || !txid
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                || index
                    .parse::<u32>()
                    .ok()
                    .is_none_or(|parsed| parsed.to_string() != index)
            {
                return Err("purchase.invalid_declaration".into());
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcquiredInscriptionV1 {
    pub id: String,
    pub source_outpoint: String,
    pub source_offset: u64,
    pub destination_vout: u32,
    pub destination_offset: u64,
    pub destination_address: String,
    pub output_value_sats: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PurchaseActionSemanticsV1 {
    pub version: u8,
    pub action: String,
    pub evidence_status: String,
    pub review_id: String,
    pub request_sha256: String,
    pub unsigned_txid: String,
    pub inscriptions: Vec<AcquiredInscriptionV1>,
    pub item_count: usize,
    pub input_lot_count: usize,
    pub distinct_sat_count: usize,
    pub wallet_inputs_sats: u64,
    pub wallet_outputs_sats: u64,
    pub wallet_value_delta_sats: i64,
    pub acquired_output_value_sats: u64,
    pub miner_fee_sats: u64,
    pub payment_allocation_status: String,
    pub commitment_scope: String,
    pub outcome: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PurchaseReviewV1 {
    pub analysis: AnalysisResult,
    pub action: PurchaseActionSemanticsV1,
}

// These proof owners intentionally have no public constructor or serde decoder.
// A caller can request a lookup but cannot manufacture verified asset facts.
pub(super) struct PurchaseContext {
    authority: ReviewAuthority,
    read_generation: u64,
    identity: String,
    account: u64,
    chain: u64,
    assets: u64,
    observed_chain: Option<u64>,
    observed_assets: Option<u64>,
    height: u32,
    tip_hash: bitcoin::BlockHash,
}
pub struct PurchaseReviewCapture {
    pub(super) context: PurchaseContext,
    pub(super) entry: PsbtSigningEntryV1,
    pub(super) psbt: Psbt,
    pub(super) foreign: BTreeMap<OutPoint, bitcoin::TxOut>,
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    pub(super) plain_wallet_parent_txids: BTreeSet<Txid>,
    pub(super) plain_wallet_outputs: BTreeMap<OutPoint, bitcoin::TxOut>,
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    pub(super) network: bitcoin::Network,
    pub(super) generic_capture_id: Option<String>,
}
pub(super) struct UnconfirmedEvidence {
    pub(super) ancestors: Vec<String>,
    pub(super) root_outpoints: Vec<(OutPoint, bitcoin::ScriptBuf)>,
}
pub struct ResolvedPurchaseReview {
    pub(super) limited: bool,
    pub(super) confirmations: BTreeMap<Txid, crate::review_facts::InputConfirmationStatus>,
    pub(super) unconfirmed: Option<UnconfirmedEvidence>,
    pub(super) capture: PurchaseReviewCapture,
    pub(super) foreign_transactions: BTreeMap<Txid, Transaction>,
    pub(super) foreign_assets: ResolvedAssets,
    pub(super) observed_at: u64,
    pub(super) sources_sha256: String,
}
pub(crate) struct VerifiedPurchaseReview {
    context: PurchaseContext,
    entry_psbt: String,
    request_hash: String,
    foreign_transactions: BTreeMap<Txid, Transaction>,
    observed_at: u64,
    review: PurchaseReviewV1,
    sources_sha256: String,
}
pub(super) fn entry_hash(entry: &PsbtSigningEntryV1) -> Result<String, String> {
    let mut entry = entry.clone();
    if let Some(purchase) = &mut entry.purchase {
        purchase.review_id = None;
    }
    let bytes = serde_json::to_vec(&entry).map_err(|_| "purchase.invalid_request")?;
    Ok(sha256::Hash::hash(&bytes).to_string())
}
pub(super) fn identity(wallet: &ZincWallet) -> String {
    wallet
        .vault_wallet
        .public_descriptor(bdk_wallet::KeychainKind::External)
        .to_string()
}
pub(super) fn fresh(wallet: &ZincWallet) -> bool {
    let now = wasm_now_secs();
    !wallet.is_syncing
        && wallet.asset_state_is_current()
        && [
            wallet.chain_observed_at_unix,
            wallet.ordinals_observed_at_unix,
        ]
        .iter()
        .all(|at| at.is_some_and(|at| review_evidence_is_fresh(at, now)))
}
pub(super) fn context_current(wallet: &ZincWallet, context: &PurchaseContext) -> bool {
    fresh(wallet)
        && context.authority.matches(wallet)
        && context.read_generation == wallet.dapp_read_generation
        && context.identity == identity(wallet)
        && context.account == wallet.account_generation()
        && context.chain == wallet.chain_state_generation()
        && context.assets == wallet.asset_data_generation()
        && context.observed_chain == wallet.chain_observed_at_unix
        && context.observed_assets == wallet.ordinals_observed_at_unix
        && context.height == wallet.chain_tip_height()
        && context.tip_hash == wallet.vault_wallet.local_chain().tip().hash()
}
impl ZincWallet {
    pub fn capture_purchase_review(
        &mut self,
        entry: &PsbtSigningEntryV1,
    ) -> Result<PurchaseReviewCapture, String> {
        self.capture_foreign_review(entry, false, true)
    }

    /// Capture the same current-source purchase facts for a public hardware
    /// profile. This does not sign, invoke a device or enable software batches.
    pub fn capture_external_purchase_review(
        &mut self,
        entry: &PsbtSigningEntryV1,
    ) -> Result<PurchaseReviewCapture, String> {
        self.capture_foreign_review(entry, true, true)
    }

    pub(super) fn capture_foreign_review(
        &mut self,
        entry: &PsbtSigningEntryV1,
        external: bool,
        purchase: bool,
    ) -> Result<PurchaseReviewCapture, String> {
        PsbtBatchRequestV1 {
            review: None,
            version: 1,
            entries: vec![entry.clone()],
        }
        .validate()?;
        if purchase {
            entry
                .purchase
                .as_ref()
                .ok_or("purchase.invalid_declaration")?
                .validate()?;
        } else if entry.purchase.is_some() || entry.sale.is_some() {
            return Err("generic.invalid_request".into());
        }
        if !fresh(self) {
            return Err("purchase.unavailable".into());
        }
        let authority =
            ReviewAuthority::capture(self, external).map_err(|_| "purchase.unavailable")?;
        let bytes = STANDARD
            .decode(&entry.psbt)
            .map_err(|_| "purchase.invalid_request")?;
        let mut psbt = Psbt::deserialize(&bytes).map_err(|_| "purchase.invalid_request")?;
        self.enrich_and_validate_prevouts(&mut psbt)?;
        let mut foreign = BTreeMap::new();
        for (index, input) in psbt.unsigned_tx.input.iter().enumerate() {
            let prevout = psbt
                .spend_utxo(index)
                .map_err(|_| "purchase.missing_prevout")?;
            if !self.owns_output_script(&prevout.script_pubkey)
                && foreign
                    .insert(input.previous_output, prevout.clone())
                    .is_some()
            {
                return Err("purchase.duplicate_input".into());
            }
        }
        if (foreign.is_empty()
            && ordinals::Runestone::decipher(&psbt.unsigned_tx)
                .and_then(|a| a.mint())
                .is_none())
            || foreign.len() > 32
        {
            return Err(crate::review_facts::blocked(
                "unsupported_request",
                None,
                false,
            ));
        }
        let (plain_wallet_parent_txids, plain_wallet_outputs) =
            if !external && !purchase && entry.sale.is_none() {
                self.collect_plain_wallet_parent_outputs(&psbt, entry.parent_evidence.as_ref())
            } else {
                (BTreeSet::new(), BTreeMap::new())
            };
        // Refreshing this same request retires its earlier visualization authority.
        let hash = entry_hash(entry)?;
        self.purchase_reviews.retain(|_, proof| {
            proof.request_hash != hash && context_current_fields(proof, wasm_now_secs())
        });
        Ok(PurchaseReviewCapture {
            context: PurchaseContext {
                authority,
                read_generation: self.dapp_read_generation,
                identity: identity(self),
                account: self.account_generation(),
                chain: self.chain_state_generation(),
                assets: self.asset_data_generation(),
                observed_chain: self.chain_observed_at_unix,
                observed_assets: self.ordinals_observed_at_unix,
                height: self.chain_tip_height(),
                tip_hash: self.vault_wallet.local_chain().tip().hash(),
            },
            entry: entry.clone(),
            psbt,
            foreign,
            plain_wallet_parent_txids,
            plain_wallet_outputs,
            network: self.network(),
            generic_capture_id: None,
        })
    }
    pub(super) fn analyze_authenticated_foreign_review(
        &self,
        capture: &PurchaseReviewCapture,
        foreign_transactions: &BTreeMap<Txid, Transaction>,
        foreign_assets: &ResolvedAssets,
        confirmations: &BTreeMap<Txid, crate::review_facts::InputConfirmationStatus>,
    ) -> Result<(Psbt, AnalysisResult), String> {
        let mut psbt = capture.psbt.clone();
        for (index, input) in psbt.inputs.iter_mut().enumerate() {
            let txid = psbt.unsigned_tx.input[index].previous_output.txid;
            if input.non_witness_utxo.is_none() {
                input.non_witness_utxo = foreign_transactions.get(&txid).cloned();
            }
        }
        let options = capture.entry.effective_options()?;
        let (_, prepared, indices) = self.prepare_selected_psbt_with_batch_outputs(
            &Self::encode_psbt_base64(&psbt),
            Some(&options),
            false,
            &capture.plain_wallet_outputs,
        )?;
        // A generic review may cover an approved inscription reveal; a
        // purchase or sale never signs a script path here.
        let script_paths = if capture.entry.purchase.is_none() && capture.entry.sale.is_none() {
            self.batch_script_path_inputs(&prepared, &indices, false)?
                .into_iter()
                .map(|(index, reveal)| {
                    (
                        index,
                        (reveal.leaf.pubkey.to_string(), reveal.derivation_path),
                    )
                })
                .collect()
        } else {
            std::collections::BTreeMap::new()
        };
        capture.entry.verify_prepared_operations_with_script_paths(
            &prepared,
            &indices,
            self.network(),
            &script_paths,
        )?;
        let analysis = self.run_shared_foreign_asset_analysis(
            &prepared,
            &capture.entry.psbt,
            foreign_assets,
            confirmations,
            &capture.plain_wallet_outputs,
            true,
        )?;
        Ok((prepared, analysis))
    }

    /// Single shared authenticated asset-analysis implementation used by signing
    /// reviews (`generic`, `purchase`) and read-only PSBT inspection (`inspect`).
    ///
    /// Takes `&self`: strictly read-only and never grants signing authority or
    /// mutates `classified_outpoints` or review caches.
    pub(super) fn run_shared_foreign_asset_analysis(
        &self,
        prepared: &Psbt,
        raw_psbt_base64: &str,
        foreign_assets: &ResolvedAssets,
        confirmations: &BTreeMap<Txid, crate::review_facts::InputConfirmationStatus>,
        plain_wallet_outputs: &BTreeMap<OutPoint, bitcoin::TxOut>,
        assets_verified: bool,
    ) -> Result<AnalysisResult, String> {
        let mut known = HashMap::<(Txid, u32), Vec<(String, u64)>>::new();
        for inscription in self
            .inscriptions
            .iter()
            .chain(foreign_assets.inscriptions.iter())
        {
            known
                .entry((
                    inscription.satpoint.outpoint.txid,
                    inscription.satpoint.outpoint.vout,
                ))
                .or_default()
                .push((inscription.id.clone(), inscription.satpoint.offset));
        }
        let mut runes = KnownRunes::new();
        for (outpoint, held) in self
            .outpoint_runes
            .iter()
            .chain(foreign_assets.outpoint_runes.iter())
        {
            runes.insert((outpoint.txid, outpoint.vout), held.clone());
        }
        let mut rare = KnownRareSats::new();
        for (outpoint, summary) in self
            .rare_sat_outpoints
            .iter()
            .chain(foreign_assets.rare_sat_outpoints.iter())
        {
            rare.insert((outpoint.txid, outpoint.vout), summary.sats.clone());
        }
        let mut mint_terms: HashMap<String, u128> = self
            .rune_info_cache
            .iter()
            .chain(foreign_assets.rune_infos.iter())
            .filter_map(|(id, info)| {
                info.terms_amount
                    .as_ref()
                    .and_then(|amount| amount.parse::<u128>().ok())
                    .map(|amount| (id.clone(), amount))
            })
            .collect();
        // The requested mint's terms belong to this configured-source read,
        // never to an old holdings/display cache. Missing terms stay unknown.
        if let Some(id) =
            ordinals::Runestone::decipher(&prepared.unsigned_tx).and_then(|a| a.mint())
        {
            let id = id.to_string();
            mint_terms.remove(&id);
            if let Some(amount) = foreign_assets
                .rune_infos
                .get(&id)
                .filter(|info| info.mintable && info.divisibility <= 38)
                .and_then(|info| info.terms_amount.as_ref())
                .and_then(|amount| amount.parse::<u128>().ok())
            {
                mint_terms.insert(id, amount);
            }
        }
        let mut analysis = analyze_psbt_with_context(
            prepared,
            &ShieldContext {
                known_inscriptions: &known,
                known_runes: &runes,
                known_rare_sats: &rare,
                input_scope: None,
                network: self.network(),
                mint_terms: &mint_terms,
                assets_verified,
            },
        )
        .map_err(|_| "purchase.analysis_failed")?;
        self.apply_wallet_context_to_analysis(&mut analysis);
        for (idx, input) in analysis.inputs.iter_mut().enumerate() {
            if !input.is_mine {
                input.confirmation = Some(
                    input
                        .txid
                        .parse::<Txid>()
                        .ok()
                        .and_then(|txid| confirmations.get(&txid).copied())
                        .unwrap_or(crate::review_facts::InputConfirmationStatus::Unknown),
                );
            } else if let Some(txin) = prepared.unsigned_tx.input.get(idx) {
                if plain_wallet_outputs.contains_key(&txin.previous_output) {
                    input.confirmation =
                        Some(crate::review_facts::InputConfirmationStatus::Unconfirmed);
                }
            }
        }
        // Mint display metadata must come from the same terms read too.
        if let Some(mint) = analysis.rune_actions.as_ref().and_then(|a| a.mint.as_ref()) {
            for rune in analysis.outputs.iter_mut().flat_map(|out| &mut out.runes) {
                if rune.rune_id == mint.rune_id {
                    rune.name = None;
                    rune.divisibility = None;
                    rune.symbol = None;
                }
            }
        }
        // The resolver already fetched names for the counterparty's runes;
        // carry them so hosts need no second lookup.
        crate::ordinals::runes::annotate_analysis_runes(&mut analysis, &foreign_assets.rune_infos);
        crate::review_facts::apply_encoding_findings(&mut analysis, raw_psbt_base64)?;
        Ok(analysis)
    }

    /// Shared foreign prevout & asset-identity validation used by both generic
    /// signing reviews and read-only PSBT inspection.
    pub(super) fn validate_resolved_foreign_assets(
        foreign: &BTreeMap<OutPoint, bitcoin::TxOut>,
        foreign_transactions: &BTreeMap<Txid, Transaction>,
        foreign_assets: &ResolvedAssets,
    ) -> Result<(), &'static str> {
        foreign_transactions
            .values()
            .try_fold(0usize, |total, parent| {
                total
                    .checked_add(parent.total_size())
                    .filter(|bytes| *bytes <= MAX_GENERIC_PARENT_BYTES)
            })
            .ok_or("parent_resource_limit")?;
        for (outpoint, expected) in foreign {
            let parent = foreign_transactions
                .get(&outpoint.txid)
                .filter(|parent| parent.compute_txid() == outpoint.txid)
                .ok_or("prevout_unverified")?;
            if parent.output.get(outpoint.vout as usize) != Some(expected) {
                return Err("prevout_unverified");
            }
        }
        if foreign_assets.inscriptions.iter().any(|asset| {
            foreign
                .get(&asset.satpoint.outpoint)
                .is_none_or(|out| asset.satpoint.offset >= out.value.to_sat())
        }) || foreign_assets
            .rare_sat_outpoints
            .iter()
            .any(|(outpoint, summary)| {
                foreign.get(outpoint).is_none_or(|out| {
                    summary
                        .sats
                        .iter()
                        .any(|sat| sat.offset >= out.value.to_sat())
                })
            })
            || foreign_assets
                .outpoint_runes
                .iter()
                .any(|(outpoint, held)| {
                    let mut seen = BTreeSet::new();
                    !foreign.contains_key(outpoint)
                        || held.is_empty()
                        || held.iter().any(|(id, amount)| {
                            *amount == 0
                                || !seen.insert(id.as_str())
                                || id.parse::<ordinals::RuneId>().ok().is_none_or(|parsed| {
                                    parsed == ordinals::RuneId::default()
                                        || parsed.to_string() != *id
                                })
                        })
                })
        {
            return Err("asset_identity_unverified");
        }
        Ok(())
    }

    /// Shared foreign inscription postage-preservation check used by both generic
    /// signing reviews and read-only PSBT inspection.
    pub(super) fn check_foreign_inscription_postage(
        &self,
        prepared: &Psbt,
        foreign_assets: &ResolvedAssets,
        analysis: &AnalysisResult,
    ) -> Result<(), &'static str> {
        let mut start = 0u64;
        for (index, input) in prepared.unsigned_tx.input.iter().enumerate() {
            let value = prepared
                .spend_utxo(index)
                .map_err(|_| "missing_prevout")?
                .value
                .to_sat();
            let end = start.checked_add(value).ok_or("money_overflow")?;
            let mut dest_vouts = BTreeSet::new();
            for asset in foreign_assets
                .inscriptions
                .iter()
                .filter(|asset| asset.satpoint.outpoint == input.previous_output)
            {
                let destination = analysis
                    .inscription_destinations
                    .get(&asset.id)
                    .and_then(|dest| dest.vout)
                    .ok_or("asset_preservation_failed")? as usize;
                dest_vouts.insert(destination);
            }
            if dest_vouts.len() == 1 {
                let destination = *dest_vouts.iter().next().unwrap();
                let output_start = prepared
                    .unsigned_tx
                    .output
                    .iter()
                    .take(destination)
                    .try_fold(0u64, |total, output| {
                        total.checked_add(output.value.to_sat())
                    })
                    .ok_or("money_overflow")?;
                let output_end = output_start
                    .checked_add(prepared.unsigned_tx.output[destination].value.to_sat())
                    .ok_or("money_overflow")?;
                if start < output_start || end > output_end {
                    return Err("postage_not_preserved");
                }
            } else if dest_vouts.len() > 1 {
                let mut output_start = 0u64;
                let mut preserved = 0u64;
                for (vout, output) in prepared.unsigned_tx.output.iter().enumerate() {
                    let output_end = output_start
                        .checked_add(output.value.to_sat())
                        .ok_or("money_overflow")?;
                    let overlap = end.min(output_end).saturating_sub(start.max(output_start));
                    if overlap > 0 {
                        if !dest_vouts.contains(&vout)
                            || !self.vault_wallet.is_mine(output.script_pubkey.clone())
                            || output.script_pubkey.is_op_return()
                            || analysis.outputs.get(vout).is_none_or(|row| row.is_dust)
                        {
                            return Err("postage_not_preserved");
                        }
                        preserved = preserved.checked_add(overlap).ok_or("money_overflow")?;
                    }
                    output_start = output_end;
                }
                if preserved != value {
                    return Err("postage_not_preserved");
                }
            }
            start = end;
        }
        Ok(())
    }
    pub(super) fn apply_unconfirmed_delivery(
        &self,
        capture: &PurchaseReviewCapture,
        evidence: Option<&UnconfirmedEvidence>,
        assets: &ResolvedAssets,
        psbt: &Psbt,
        analysis: &mut AnalysisResult,
    ) -> Result<(), String> {
        let Some(evidence) = evidence else {
            return Ok(());
        };
        // New pending-ancestry device signing needs its own qualification. Keep
        // the existing confirmed hardware review behavior unchanged.
        if !self.signer.is_seed() {
            return Err(capture.blocked("unsupported_request", None));
        }
        // Foreign ancestry cannot dispose of protected wallet roots or unverified
        // wallet funding. For generic staged-batch buys (non-Rune), allow confirmed,
        // unspent, classified, asset-free wallet coins spent through a verified
        // plain wallet coin-prep parent.
        let allow_clean_staged_wallet_funding =
            capture.entry.purchase.is_none() && assets.outpoint_runes.is_empty();
        if evidence.root_outpoints.iter().any(|(op, script)| {
            self.owns_output_script(script)
                && !(allow_clean_staged_wallet_funding
                    && self.is_confirmed_clean_wallet_coin(op, script))
        }) {
            return Err(capture.blocked("unsupported_request", None));
        }
        let snapshots = self.collect_utxo_snapshots();
        for (index, input) in psbt.unsigned_tx.input.iter().enumerate() {
            let prevout = psbt
                .spend_utxo(index)
                .map_err(|_| "purchase.missing_prevout")?;
            if self.owns_output_script(&prevout.script_pubkey)
                && !snapshots.iter().any(|(op, height, _)| {
                    *op == input.previous_output.to_string() && height.is_some()
                })
                && !(allow_clean_staged_wallet_funding
                    && capture.plain_wallet_outputs.get(&input.previous_output) == Some(prevout))
            {
                return Err(capture.blocked("unsupported_request", Some(&input.previous_output)));
            }
        }
        if assets.inscriptions.len() > 128 {
            return Err(capture.blocked("parent_resource_limit", None));
        }
        if assets.inscriptions.is_empty() && assets.outpoint_runes.is_empty() {
            return Err(capture.blocked("asset_identity_unverified", None));
        }
        let total_rare_sats: usize = assets
            .rare_sat_outpoints
            .values()
            .try_fold(0usize, |sum, summary| sum.checked_add(summary.sats.len()))
            .ok_or_else(|| capture.blocked("parent_resource_limit", None))?;
        if total_rare_sats > 128 {
            return Err(capture.blocked("parent_resource_limit", None));
        }
        if !analysis.rare_sats_burned.is_empty() {
            return Err(capture.blocked("unsupported_request", None));
        }
        // Unconfirmed ancestry never admits cenotaphs, burns, etchings or mints
        // in the checkout transaction.
        if let Some(actions) = analysis.rune_actions.as_ref() {
            if actions.is_cenotaph
                || !actions.burned.is_empty()
                || actions.etching.is_some()
                || actions.mint.is_some()
                || actions.mint_amount_unknown
            {
                return Err(capture.blocked("unsupported_request", None));
            }
        }
        let mut delivered_runes: Vec<crate::ordinals::runes::RuneAmount> = Vec::new();
        if !assets.outpoint_runes.is_empty() {
            // Never mix confirmed wallet runes with unconfirmed foreign runes.
            if analysis
                .inputs
                .iter()
                .any(|input| input.is_mine && !input.runes.is_empty())
            {
                return Err(capture.blocked("unsupported_request", None));
            }
            let mut input_rune_totals: BTreeMap<ordinals::RuneId, u128> = BTreeMap::new();
            for (op, held) in &assets.outpoint_runes {
                if !capture.foreign.contains_key(op) || held.is_empty() {
                    return Err(capture.blocked("asset_identity_unverified", None));
                }
                let mut seen_on_op = BTreeSet::new();
                for (id_str, amount) in held {
                    let rune_id = id_str
                        .parse::<ordinals::RuneId>()
                        .map_err(|_| capture.blocked("asset_identity_unverified", None))?;
                    if rune_id == ordinals::RuneId::default()
                        || rune_id.to_string() != *id_str
                        || *amount == 0
                        || !seen_on_op.insert(rune_id)
                    {
                        return Err(capture.blocked("asset_identity_unverified", None));
                    }
                    let entry = input_rune_totals.entry(rune_id).or_insert(0);
                    *entry = entry
                        .checked_add(*amount)
                        .ok_or_else(|| capture.blocked("evidence_inconsistent", None))?;
                }
            }
            if input_rune_totals.len() > 128 {
                return Err(capture.blocked("parent_resource_limit", None));
            }
            let actions = analysis
                .rune_actions
                .as_ref()
                .ok_or_else(|| capture.blocked("unsupported_request", None))?;
            let mut output_rune_totals: BTreeMap<ordinals::RuneId, u128> = BTreeMap::new();
            let mut vault_delivered_runes: BTreeMap<ordinals::RuneId, u128> = BTreeMap::new();
            let mut any_external_rune_output = false;
            for output in &analysis.outputs {
                if output.runes.is_empty() {
                    continue;
                }
                let vout = output.vout as usize;
                let txout = psbt
                    .unsigned_tx
                    .output
                    .get(vout)
                    .ok_or("purchase.asset_identity_unverified")?;
                if txout.script_pubkey.is_op_return() {
                    return Err(capture.blocked("unsupported_request", None));
                }
                let is_owned = self.owns_output_script(&txout.script_pubkey);
                if is_owned {
                    // Dual-wallet safety: incoming unconfirmed runes may land
                    // only in the ordinals/vault wallet, never payment_wallet
                    // or dust outputs.
                    if !self.vault_wallet.is_mine(txout.script_pubkey.clone()) || output.is_dust {
                        return Err(capture.blocked("unsupported_request", None));
                    }
                } else {
                    any_external_rune_output = true;
                }
                for rune in &output.runes {
                    let rune_id = rune
                        .rune_id
                        .parse::<ordinals::RuneId>()
                        .map_err(|_| capture.blocked("evidence_inconsistent", None))?;
                    let units = rune
                        .amount
                        .parse::<u128>()
                        .map_err(|_| capture.blocked("evidence_inconsistent", None))?;
                    if rune_id == ordinals::RuneId::default()
                        || rune_id.to_string() != rune.rune_id
                        || units == 0
                    {
                        return Err(capture.blocked("evidence_inconsistent", None));
                    }
                    let total_entry = output_rune_totals.entry(rune_id).or_insert(0);
                    *total_entry = total_entry
                        .checked_add(units)
                        .ok_or_else(|| capture.blocked("evidence_inconsistent", None))?;
                    if is_owned {
                        let vault_entry = vault_delivered_runes.entry(rune_id).or_insert(0);
                        *vault_entry = vault_entry
                            .checked_add(units)
                            .ok_or_else(|| capture.blocked("evidence_inconsistent", None))?;
                    }
                }
            }
            // Any split that routes runes to a non-wallet output must use an
            // explicit Runestone, never a protocol default transfer.
            if any_external_rune_output
                && (!actions.has_runestone || actions.default_transfer_without_runestone)
            {
                return Err(capture.blocked("unsupported_request", None));
            }
            if output_rune_totals != input_rune_totals {
                return Err(capture.blocked("unsupported_request", None));
            }
            if assets.inscriptions.is_empty() && vault_delivered_runes.is_empty() {
                return Err(capture.blocked("unsupported_request", None));
            }
            delivered_runes = vault_delivered_runes
                .into_iter()
                .map(|(id, amount)| crate::ordinals::runes::RuneAmount::new(id.to_string(), amount))
                .collect();
            delivered_runes.sort_by(|a, b| a.rune_id.cmp(&b.rune_id));
        }
        let carriers: BTreeSet<_> = assets
            .inscriptions
            .iter()
            .map(|asset| asset.satpoint.outpoint)
            .chain(assets.rare_sat_outpoints.keys().copied())
            .collect();
        if !carriers.iter().all(|op| {
            psbt.unsigned_tx
                .input
                .iter()
                .any(|i| i.previous_output == *op)
        }) {
            return Err(capture.blocked("asset_identity_unverified", None));
        }
        let mut start = 0u64;
        for (index, input) in psbt.unsigned_tx.input.iter().enumerate() {
            let value = psbt
                .spend_utxo(index)
                .map_err(|_| "purchase.missing_prevout")?
                .value
                .to_sat();
            let end = start.checked_add(value).ok_or("purchase.money_overflow")?;
            if carriers.contains(&input.previous_output) {
                let mut cursor = 0u64;
                let mut preserved = 0u64;
                for output in &psbt.unsigned_tx.output {
                    let output_end = cursor
                        .checked_add(output.value.to_sat())
                        .ok_or("purchase.money_overflow")?;
                    let overlap = end.min(output_end).saturating_sub(start.max(cursor));
                    if overlap > 0 {
                        if !self.vault_wallet.is_mine(output.script_pubkey.clone()) {
                            return Err(capture
                                .blocked("unsupported_request", Some(&input.previous_output)));
                        }
                        preserved = preserved
                            .checked_add(overlap)
                            .ok_or("purchase.money_overflow")?;
                    }
                    cursor = output_end;
                }
                if preserved != value {
                    return Err(
                        capture.blocked("unsupported_request", Some(&input.previous_output))
                    );
                }
            }
            start = end;
        }
        // Every known inscription in this initial class is an incoming named
        // asset. Other counterparty inputs remain their disposal responsibility;
        // none of this clears protection on any wallet output or descendant.
        let mut ids = Vec::new();
        for asset in &assets.inscriptions {
            let destination = analysis
                .inscription_destinations
                .get(&asset.id)
                .ok_or("purchase.asset_identity_unverified")?;
            let output = destination
                .vout
                .and_then(|vout| psbt.unsigned_tx.output.get(vout as usize))
                .ok_or("purchase.asset_preservation_failed")?;
            if !self.vault_wallet.is_mine(output.script_pubkey.clone()) {
                return Err(capture.blocked("unsupported_request", Some(&asset.satpoint.outpoint)));
            }
            ids.push(asset.id.clone());
        }
        ids.sort();
        ids.dedup();
        let delivery = crate::review_facts::UnconfirmedDeliveryV1 {
            version: 1,
            ancestor_txids: evidence.ancestors.clone(),
            inscription_ids: ids,
            runes: delivered_runes,
            incomplete_output_classification: true,
        };
        delivery.validate()?;
        analysis.unconfirmed_delivery = Some(delivery);
        analysis.assets_verified = false;
        if analysis.warning_level == crate::ordinals::shield::WarningLevel::Safe {
            analysis.warning_level = crate::ordinals::shield::WarningLevel::Warn;
        }
        analysis
            .findings
            .push(crate::review_facts::ReviewFindingV1::new(
                crate::review_facts::FindingCode::UnconfirmedAncestry,
                crate::ordinals::shield::WarningLevel::Warn,
                None,
            ));
        Ok(())
    }
    pub fn apply_purchase_review(
        &mut self,
        resolved: ResolvedPurchaseReview,
    ) -> Result<PurchaseReviewV1, String> {
        let capture = resolved.capture;
        if !context_current(self, &capture.context)
            || !review_evidence_is_fresh(resolved.observed_at, wasm_now_secs())
        {
            return Err(crate::review_facts::blocked("review_stale", None, false));
        }
        // Bind amount enrichment to the original caller bytes, as generic review
        // does. capture.psbt may already contain wallet-owned parent enrichment.
        let entry_psbt = capture.entry.psbt.clone();
        let (prepared, mut analysis) = self.analyze_authenticated_foreign_review(
            &capture,
            &resolved.foreign_transactions,
            &resolved.foreign_assets,
            &resolved.confirmations,
        )?;
        self.apply_unconfirmed_delivery(
            &capture,
            resolved.unconfirmed.as_ref(),
            &resolved.foreign_assets,
            &prepared,
            &mut analysis,
        )?;
        if !analysis.sat_flow_reliable
            || !analysis.inscriptions_burned.is_empty()
            || !analysis.rare_sats_burned.is_empty()
            || analysis
                .rune_actions
                .as_ref()
                .is_some_and(|actions| actions.is_cenotaph || !actions.burned.is_empty())
        {
            return Err("purchase.asset_preservation_failed".into());
        }
        let mut acquired = Vec::new();
        let mut acquired_outputs = BTreeSet::new();
        for inscription in &resolved.foreign_assets.inscriptions {
            let destination = analysis
                .inscription_destinations
                .get(&inscription.id)
                .ok_or("purchase.asset_identity_unverified")?;
            let vout = destination
                .vout
                .ok_or("purchase.asset_preservation_failed")?;
            let output = prepared
                .unsigned_tx
                .output
                .get(vout as usize)
                .ok_or("purchase.asset_identity_unverified")?;
            if !self.vault_wallet.is_mine(output.script_pubkey.clone()) {
                return Err("purchase.asset_destination_not_owned".into());
            }
            let address = bitcoin::Address::from_script(&output.script_pubkey, self.network())
                .map_err(|_| "purchase.asset_destination_not_owned")?;
            acquired_outputs.insert(vout);
            acquired.push(AcquiredInscriptionV1 {
                id: inscription.id.clone(),
                source_outpoint: inscription.satpoint.outpoint.to_string(),
                source_offset: inscription.satpoint.offset,
                destination_vout: vout,
                destination_offset: destination.offset,
                destination_address: address.to_string(),
                output_value_sats: output.value.to_sat(),
            });
        }
        let declaration = capture
            .entry
            .purchase
            .as_ref()
            .ok_or("purchase.invalid_declaration")?;
        let wanted: BTreeSet<_> = declaration.inscription_ids.iter().collect();
        let received: BTreeSet<_> = acquired.iter().map(|asset| &asset.id).collect();
        if wanted != received {
            return Err("purchase.asset_set_mismatch".into());
        }
        // Every sat in an inscription-bearing foreign input must remain in
        // wallet Ordinals outputs. An offset-only check would miss postage fees.
        let inscribed: BTreeSet<_> = resolved
            .foreign_assets
            .inscriptions
            .iter()
            .map(|asset| asset.satpoint.outpoint)
            .collect();
        let mut start = 0u64;
        for (index, input) in prepared.unsigned_tx.input.iter().enumerate() {
            let end = start
                .checked_add(
                    prepared
                        .spend_utxo(index)
                        .map_err(|_| "purchase.missing_prevout")?
                        .value
                        .to_sat(),
                )
                .ok_or("purchase.money_overflow")?;
            if inscribed.contains(&input.previous_output) {
                let mut output_start = 0u64;
                let mut preserved = 0u64;
                for output in &prepared.unsigned_tx.output {
                    let output_end = output_start
                        .checked_add(output.value.to_sat())
                        .ok_or("purchase.money_overflow")?;
                    let overlap = end.min(output_end).saturating_sub(start.max(output_start));
                    if overlap > 0 {
                        if !self.vault_wallet.is_mine(output.script_pubkey.clone()) {
                            return Err("purchase.postage_not_preserved".into());
                        }
                        preserved = preserved
                            .checked_add(overlap)
                            .ok_or("purchase.money_overflow")?;
                    }
                    output_start = output_end;
                }
                if preserved != end - start {
                    return Err("purchase.postage_not_preserved".into());
                }
            }
            start = end;
        }
        let sum = |values: Vec<u64>| {
            values
                .into_iter()
                .try_fold(0u64, |total, value| {
                    total
                        .checked_add(value)
                        .filter(|total| *total <= 2_100_000_000_000_000)
                })
                .ok_or("purchase.money_overflow")
        };
        let wallet_inputs = sum(analysis
            .inputs
            .iter()
            .filter(|input| input.is_mine)
            .map(|input| input.value)
            .collect())?;
        let wallet_outputs = sum(prepared
            .unsigned_tx
            .output
            .iter()
            .filter(|output| self.owns_output_script(&output.script_pubkey))
            .map(|output| output.value.to_sat())
            .collect())?;
        let acquired_value = sum(acquired_outputs
            .iter()
            .map(|index| prepared.unsigned_tx.output[*index as usize].value.to_sat())
            .collect())?;
        let external_payment = prepared.unsigned_tx.output.iter().any(|output| {
            output.value.to_sat() > 0
                && !output.script_pubkey.is_op_return()
                && !self.owns_output_script(&output.script_pubkey)
        });
        if !external_payment
            || wallet_inputs
                .checked_add(acquired_value)
                .is_none_or(|value| value <= wallet_outputs)
        {
            return Err("purchase.economics_unverified".into());
        }
        let lots: BTreeSet<_> = acquired
            .iter()
            .map(|asset| &asset.source_outpoint)
            .collect();
        let sats: BTreeSet<_> = acquired
            .iter()
            .map(|asset| (&asset.source_outpoint, asset.source_offset))
            .collect();
        let mut random = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let review_id = hex::encode(random);
        let hash = entry_hash(&capture.entry)?;
        let action = PurchaseActionSemanticsV1 {
            version: 1,
            action: "purchase".into(),
            evidence_status: "verified".into(),
            review_id: review_id.clone(),
            request_sha256: hash.clone(),
            unsigned_txid: prepared.unsigned_tx.compute_txid().to_string(),
            item_count: acquired.len(),
            input_lot_count: lots.len(),
            distinct_sat_count: sats.len(),
            inscriptions: acquired,
            wallet_inputs_sats: wallet_inputs,
            wallet_outputs_sats: wallet_outputs,
            wallet_value_delta_sats: i64::try_from(wallet_outputs)
                .map_err(|_| "purchase.money_overflow")?
                - i64::try_from(wallet_inputs).map_err(|_| "purchase.money_overflow")?,
            acquired_output_value_sats: acquired_value,
            miner_fee_sats: analysis.fee_sats,
            payment_allocation_status: "unknown-role-attribution".into(),
            commitment_scope: "selected-wallet-ALL-or-DEFAULT".into(),
            outcome: "requested".into(),
        };
        let review = PurchaseReviewV1 { analysis, action };
        self.purchase_reviews
            .retain(|_, proof| context_current_fields(proof, wasm_now_secs()));
        if self.purchase_reviews.len() >= 16 {
            return Err("purchase.review_capacity".into());
        }
        self.purchase_reviews.insert(
            review_id,
            VerifiedPurchaseReview {
                context: capture.context,
                entry_psbt,
                request_hash: hash,
                foreign_transactions: resolved.foreign_transactions,
                observed_at: resolved.observed_at,
                review: review.clone(),
                sources_sha256: resolved.sources_sha256,
            },
        );
        Ok(review)
    }
    pub(crate) fn require_purchase_review(
        &self,
        entry: &PsbtSigningEntryV1,
    ) -> Result<Option<&PurchaseReviewV1>, String> {
        let Some(declaration) = &entry.purchase else {
            return Ok(None);
        };
        declaration.validate()?;
        let id = declaration
            .review_id
            .as_ref()
            .ok_or("purchase.review_required")?;
        let proof = self
            .purchase_reviews
            .get(id)
            .ok_or_else(|| crate::review_facts::blocked("review_stale", None, false))?;
        if !context_current(self, &proof.context)
            || !context_current_fields(proof, wasm_now_secs())
            || proof.request_hash != entry_hash(entry)?
        {
            return Err(crate::review_facts::blocked("review_stale", None, false));
        }
        Ok(Some(&proof.review))
    }
    pub(crate) fn authenticated_purchase_prevouts(
        &self,
        psbt: &Psbt,
    ) -> BTreeMap<Txid, Transaction> {
        let encoded = Self::encode_psbt_base64(psbt);
        self.purchase_reviews
            .values()
            .filter(|proof| {
                proof.entry_psbt == encoded
                    && context_current(self, &proof.context)
                    && context_current_fields(proof, wasm_now_secs())
            })
            .flat_map(|proof| {
                proof
                    .foreign_transactions
                    .iter()
                    .map(|(txid, tx)| (*txid, tx.clone()))
            })
            .collect()
    }

    /// Materialize only the exact review's authenticated foreign parents for
    /// devices that must independently hash every amount. Original site fields
    /// remain unchanged; missing proofs come only from the current sealed read.
    pub(crate) fn external_purchase_psbt(
        &self,
        entry: &PsbtSigningEntryV1,
    ) -> Result<String, String> {
        let review = self
            .require_purchase_review(entry)?
            .ok_or("purchase.review_required")?;
        let proof = self
            .purchase_reviews
            .get(&review.action.review_id)
            .ok_or_else(|| crate::review_facts::blocked("review_stale", None, false))?;
        self.materialize_foreign_parents(entry, &proof.foreign_transactions)
    }
    pub(super) fn materialize_foreign_parents(
        &self,
        entry: &PsbtSigningEntryV1,
        verified_parents: &BTreeMap<Txid, Transaction>,
    ) -> Result<String, String> {
        let mut psbt = Psbt::deserialize(
            &STANDARD
                .decode(&entry.psbt)
                .map_err(|_| "purchase.invalid_request")?,
        )
        .map_err(|_| "purchase.invalid_request")?;
        // Match the existing external-pass decoder limit. Count the exact new
        // PSBT key/value costs before cloning potentially repeated parents.
        const MAX_PROOF_PSBT_BYTES: usize = 4 * 1024 * 1024;
        let mut size = psbt.serialize().len();
        let mut parents = Vec::new();
        for (index, input) in psbt.inputs.iter().enumerate() {
            if input.non_witness_utxo.is_none() {
                if let Some(parent) =
                    verified_parents.get(&psbt.unsigned_tx.input[index].previous_output.txid)
                {
                    let bytes = parent.total_size();
                    let added = bytes
                        .checked_add(2 + bitcoin::VarInt(bytes as u64).size())
                        .ok_or("purchase.external_proof_resource_limit")?;
                    size = size
                        .checked_add(added)
                        .filter(|size| *size <= MAX_PROOF_PSBT_BYTES)
                        .ok_or("purchase.external_proof_resource_limit")?;
                    parents.push((index, parent));
                }
            }
        }
        for (index, parent) in parents {
            psbt.inputs[index].non_witness_utxo = Some(parent.clone());
        }
        self.enrich_and_validate_prevouts(&mut psbt)?;
        let bytes = psbt.serialize();
        if bytes.len() > MAX_PROOF_PSBT_BYTES {
            return Err("purchase.external_proof_resource_limit".into());
        }
        Ok(STANDARD.encode(bytes))
    }
    pub fn purchase_review_for_sources(
        &self,
        entry: &PsbtSigningEntryV1,
        ord_url: &str,
        esplora_url: &str,
    ) -> Result<PurchaseReviewV1, String> {
        let review = self.purchase_review(entry)?;
        let proof = self
            .purchase_reviews
            .get(&review.action.review_id)
            .ok_or_else(|| crate::review_facts::blocked("review_stale", None, false))?;
        if proof.sources_sha256 != sources_hash(ord_url, esplora_url) {
            return Err(crate::review_facts::blocked("review_stale", None, false));
        }
        Ok(review)
    }

    pub fn purchase_review(&self, entry: &PsbtSigningEntryV1) -> Result<PurchaseReviewV1, String> {
        self.require_purchase_review(entry)?
            .cloned()
            .ok_or_else(|| "purchase.review_required".into())
    }
}
pub(super) fn sources_hash(ord_url: &str, esplora_url: &str) -> String {
    let mut bytes = b"zinc-purchase-sources-v1".to_vec();
    for source in [ord_url, esplora_url] {
        let source = source.trim_end_matches('/');
        bytes.extend_from_slice(&(source.len() as u64).to_le_bytes());
        bytes.extend_from_slice(source.as_bytes());
    }
    sha256::Hash::hash(&bytes).to_string()
}
fn context_current_fields(proof: &VerifiedPurchaseReview, now: u64) -> bool {
    review_evidence_is_fresh(proof.observed_at, now)
}
#[cfg(feature = "network")]
pub(super) struct ForeignNetworkResolution {
    pub(super) limited: bool,
    pub(super) confirmations: BTreeMap<Txid, crate::review_facts::InputConfirmationStatus>,
    pub(super) unconfirmed: Option<UnconfirmedEvidence>,
    pub(super) foreign_transactions: BTreeMap<Txid, Transaction>,
    pub(super) foreign_assets: ResolvedAssets,
    pub(super) observed_at: u64,
    pub(super) sources_sha256: String,
}

#[cfg(feature = "network")]
pub(super) struct ForeignNetworkError {
    pub(super) code: &'static str,
    pub(super) origin: Option<OutPoint>,
}

/// Shared Esplora + Ord foreign-input resolution used by both signing reviews
/// (`PurchaseReviewCapture`) and read-only PSBT inspection (`PsbtInspectionCapture`).
#[cfg(feature = "network")]
#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_foreign_network_evidence(
    psbt: &Psbt,
    foreign: &BTreeMap<OutPoint, bitcoin::TxOut>,
    plain_wallet_parent_txids: &BTreeSet<Txid>,
    parent_evidence: Option<&crate::psbt_batch::ParentEvidenceV1>,
    allow_limited_on_parent_unavailable: bool,
    declared_inscriptions: &[String],
    context_height: u32,
    context_tip_hash: bitcoin::BlockHash,
    network: bitcoin::Network,
    ord: &crate::ordinals::OrdClient,
    esplora_url: &str,
) -> Result<ForeignNetworkResolution, ForeignNetworkError> {
    let err = |code: &'static str, origin: Option<OutPoint>| ForeignNetworkError { code, origin };
    let chain =
        configured_esplora_client(esplora_url).map_err(|_| err("backend_unavailable", None))?;
    let (chain_height, ord_height) =
        crate::ancestry::indexed_chain_tip(&chain, ord, context_height)
            .await
            .map_err(|error| err(error.0, None))?;
    if chain_height < context_height || chain_height > context_height.saturating_add(2) {
        return Err(err("review_stale", None));
    }
    let read_hash = |height| crate::ancestry::block_hash(&chain, height);
    let (genesis_res, context_tip_res) =
        futures_util::future::join(read_hash(0), read_hash(context_height)).await;
    if genesis_res.map_err(|error| err(error.0, None))?
        != bitcoin::blockdata::constants::genesis_block(network).block_hash()
        || context_tip_res.map_err(|error| err(error.0, None))? != context_tip_hash
    {
        return Err(err("chain_mismatch", None));
    }
    let stable_tip = Some(
        read_hash(chain_height)
            .await
            .map_err(|error| err(error.0, None))?,
    );
    let supplied = crate::ancestry::SuppliedParents::collect(psbt, parent_evidence)
        .map_err(|error| err(error.0, None))?;
    let evidence = crate::ancestry::AncestryEvidence::resolve_with_exempt_required(
        &chain,
        foreign,
        chain_height,
        ord_height,
        &supplied,
        plain_wallet_parent_txids,
    )
    .await;
    let evidence = match evidence {
        Ok(evidence) => evidence,
        Err(error) if error.code == "parent_unavailable" && allow_limited_on_parent_unavailable => {
            let confirmations = crate::ancestry::AncestryEvidence::observe_direct_confirmations(
                &chain,
                foreign,
                chain_height,
            )
            .await;
            return Ok(ForeignNetworkResolution {
                limited: true,
                confirmations,
                unconfirmed: None,
                foreign_transactions: BTreeMap::new(),
                foreign_assets: ResolvedAssets::default(),
                observed_at: wasm_now_secs(),
                sources_sha256: sources_hash(ord.configured_base_url(), esplora_url),
            });
        }
        Err(error) => return Err(err(error.code, error.origin)),
    };
    if !evidence.unconfirmed.is_empty() {
        for id in declared_inscriptions {
            let reveal = id
                .split_once('i')
                .and_then(|(id, _)| id.parse::<Txid>().ok())
                .ok_or_else(|| err("asset_identity_unverified", None))?;
            evidence
                .verify_named_reveal(&chain, reveal, chain_height, ord_height)
                .await
                .map_err(|error| err(error.0, None))?;
        }
    }
    let utxos = evidence
        .roots
        .iter()
        .map(|(op, out)| (op.to_string(), out.value.to_sat()))
        .collect::<Vec<_>>();
    let scripts = evidence
        .roots
        .iter()
        .map(|(op, out)| (op.to_string(), out.script_pubkey.clone()))
        .collect();
    let mut assets = ord
        .clone()
        .with_bounded_ancestry_assets()
        .resolve_assets_for_owned_utxos(&utxos, &scripts, network)
        .await
        .map_err(|_| err("asset_identity_unverified", None))?;
    if let Some(id) = ordinals::Runestone::decipher(&psbt.unsigned_tx).and_then(|a| a.mint()) {
        let id = id.to_string();
        assets.rune_infos.remove(&id);
        if let Ok(info) = ord
            .clone()
            .with_bounded_ancestry_assets()
            .get_rune_info(&id)
            .await
        {
            if info.id == id
                && info.mintable
                && info.divisibility <= 38
                && info
                    .terms_amount
                    .as_ref()
                    .is_some_and(|amount| amount.parse::<u128>().is_ok())
            {
                assets.rune_infos.insert(id, info);
            }
        }
    }
    let unconfirmed = if evidence.unconfirmed.is_empty() {
        None
    } else {
        let remapped_runes = evidence
            .trace_runes(&assets.outpoint_runes, foreign)
            .map_err(|error| err(error.0, None))?;
        if remapped_runes
            .values()
            .flat_map(|held| held.iter())
            .any(|(id, _)| !assets.rune_infos.contains_key(id))
        {
            return Err(err("asset_identity_unverified", None));
        }
        if assets.inscriptions.len() > 128 {
            return Err(err("parent_resource_limit", None));
        }
        let total_rare_sats: usize = assets
            .rare_sat_outpoints
            .values()
            .try_fold(0usize, |sum, summary| sum.checked_add(summary.sats.len()))
            .ok_or_else(|| err("parent_resource_limit", None))?;
        if total_rare_sats > 128 {
            return Err(err("parent_resource_limit", None));
        }
        let mut carried = Vec::new();
        let mut reveals = BTreeSet::new();
        for mut inscription in std::mem::take(&mut assets.inscriptions) {
            if let Some((outpoint, offset)) = evidence
                .trace(
                    inscription.satpoint.outpoint,
                    inscription.satpoint.offset,
                    foreign,
                )
                .map_err(|error| err(error.0, None))?
            {
                let reveal = inscription
                    .id
                    .split_once('i')
                    .and_then(|(id, _)| id.parse::<Txid>().ok())
                    .ok_or_else(|| err("asset_identity_unverified", None))?;
                if reveals.insert(reveal) {
                    evidence
                        .verify_named_reveal(&chain, reveal, chain_height, ord_height)
                        .await
                        .map_err(|error| err(error.0, None))?;
                }
                inscription.satpoint.outpoint = outpoint;
                inscription.satpoint.offset = offset;
                inscription.value = Some(foreign[&outpoint].value.to_sat());
                carried.push(inscription);
            } else {
                return Err(err("unsupported_request", None));
            }
        }
        if carried.is_empty() && remapped_runes.is_empty() {
            return Err(err("asset_identity_unverified", None));
        }
        let mut carried_rare_sats: HashMap<OutPoint, Vec<crate::ordinals::types::RareSatLocation>> =
            HashMap::new();
        let mut seen_rare_sats = BTreeSet::new();
        for (root_outpoint, summary) in std::mem::take(&mut assets.rare_sat_outpoints) {
            if summary.sats.is_empty()
                || u64::try_from(summary.sats.len()).ok() != Some(summary.count)
            {
                return Err(err("asset_identity_unverified", None));
            }
            for mut sat in summary.sats {
                if !seen_rare_sats.insert(sat.number) {
                    return Err(err("evidence_inconsistent", None));
                }
                if ordinals::Sat(sat.number).rarity() == ordinals::Rarity::Common {
                    return Err(err("asset_identity_unverified", None));
                }
                if let Some((outpoint, offset)) = evidence
                    .trace(root_outpoint, sat.offset, foreign)
                    .map_err(|error| err(error.0, None))?
                {
                    sat.offset = offset;
                    carried_rare_sats.entry(outpoint).or_default().push(sat);
                } else {
                    return Err(err("unsupported_request", None));
                }
            }
        }
        let mut remapped_rare_sats = HashMap::with_capacity(carried_rare_sats.len());
        for (outpoint, mut sats) in carried_rare_sats {
            sats.sort_unstable_by_key(|sat| (sat.offset, sat.number));
            let highest = sats.iter().fold(ordinals::Rarity::Common, |highest, sat| {
                let rarity = ordinals::Sat(sat.number).rarity();
                if rarity > highest {
                    rarity
                } else {
                    highest
                }
            });
            let count = sats.len() as u64;
            remapped_rare_sats.insert(
                outpoint,
                crate::ordinals::types::RareSatSummary {
                    count,
                    highest_rarity: highest.to_string(),
                    sats,
                },
            );
        }
        assets.inscriptions = carried;
        assets.outpoint_runes = remapped_runes;
        assets.rare_sat_outpoints = remapped_rare_sats;
        assets.protected_outpoints = assets
            .inscriptions
            .iter()
            .map(|i| i.satpoint.outpoint)
            .chain(assets.outpoint_runes.keys().copied())
            .chain(assets.rare_sat_outpoints.keys().copied())
            .collect();
        Some(UnconfirmedEvidence {
            ancestors: evidence
                .unconfirmed
                .iter()
                .map(ToString::to_string)
                .collect(),
            root_outpoints: evidence
                .roots
                .iter()
                .map(|(op, out)| (*op, out.script_pubkey.clone()))
                .collect(),
        })
    };
    let confirmations = foreign
        .keys()
        .map(|op| (op.txid, evidence.confirmation(&op.txid)))
        .collect();
    let transactions = evidence.transactions;
    if let Some(tip) = stable_tip {
        if crate::ancestry::height(&chain)
            .await
            .map_err(|error| err(error.0, None))?
            != chain_height
            || crate::ancestry::block_hash(&chain, chain_height)
                .await
                .map_err(|error| err(error.0, None))?
                != tip
        {
            return Err(err("review_stale", None));
        }
    }
    Ok(ForeignNetworkResolution {
        limited: false,
        confirmations,
        unconfirmed,
        foreign_transactions: transactions,
        foreign_assets: assets,
        observed_at: wasm_now_secs(),
        sources_sha256: sources_hash(ord.configured_base_url(), esplora_url),
    })
}

impl PurchaseReviewCapture {
    pub(super) fn blocked(&self, code: &'static str, outpoint: Option<&OutPoint>) -> String {
        let index = outpoint.and_then(|point| {
            self.psbt
                .unsigned_tx
                .input
                .iter()
                .position(|input| input.previous_output == *point)
        });
        crate::review_facts::blocked(code, index, false)
    }
    #[cfg(feature = "network")]
    pub async fn resolve(
        self,
        ord: &crate::ordinals::OrdClient,
        esplora_url: &str,
    ) -> Result<ResolvedPurchaseReview, String> {
        use esplora_client::Sleeper;
        match futures_util::future::select(
            Box::pin(self.resolve_inner(ord, esplora_url)),
            Box::pin(crate::builder::SyncSleeper::sleep(
                std::time::Duration::from_secs(120),
            )),
        )
        .await
        {
            futures_util::future::Either::Left((result, _)) => result,
            futures_util::future::Either::Right(_) => {
                Err(crate::review_facts::blocked("review_stale", None, false))
            }
        }
    }
    #[cfg(feature = "network")]
    async fn resolve_inner(
        self,
        ord: &crate::ordinals::OrdClient,
        esplora_url: &str,
    ) -> Result<ResolvedPurchaseReview, String> {
        let allow_limited = self.entry.purchase.is_none()
            && self.entry.sale.is_none()
            && self.entry.parent_evidence.is_none();
        let declared_inscriptions: Vec<String> = self
            .entry
            .purchase
            .iter()
            .flat_map(|declaration| declaration.inscription_ids.iter().cloned())
            .collect();
        let res = resolve_foreign_network_evidence(
            &self.psbt,
            &self.foreign,
            &self.plain_wallet_parent_txids,
            self.entry.parent_evidence.as_ref(),
            allow_limited,
            &declared_inscriptions,
            self.context.height,
            self.context.tip_hash,
            self.network,
            ord,
            esplora_url,
        )
        .await
        .map_err(|error| self.blocked(error.code, error.origin.as_ref()))?;
        Ok(ResolvedPurchaseReview {
            limited: res.limited,
            confirmations: res.confirmations,
            unconfirmed: res.unconfirmed,
            capture: self,
            foreign_transactions: res.foreign_transactions,
            foreign_assets: res.foreign_assets,
            observed_at: res.observed_at,
            sources_sha256: res.sources_sha256,
        })
    }
}

#[cfg(test)]
mod tests;
